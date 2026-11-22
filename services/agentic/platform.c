/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Linux seams; action protocol remains the carried W1 client. */
#define _GNU_SOURCE
#define main way_agentic_legacy_cli_main
#include "../gate/wayagent_cli.c"
#undef main
#include "../compat/way_audit.h"
#include "../compat/way_rights.h"
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <grp.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef WAY_KERNEL
#include <sys/ioctl.h>
#include <endian.h>
#endif

static volatile sig_atomic_t stopping;
static volatile sig_atomic_t reloading;
static way_endpoint_t *events;
static way_msg_t event;
static int pending;
static int event_uid = -1;
#ifdef WAY_KERNEL
static void fail(const char *what) { perror(what); _exit(126); }
#include "../tools/way_agent_confine.h"
#endif
static void stop(int sig) { (void)sig; stopping = 1; }
static void reload(int sig) { (void)sig; reloading = 1; }
int ag_stopping(void) { return stopping; }
int ag_take_reload(void) { int value = reloading; reloading = 0; return value; }
int ag_open_flags(int nonblock) { return O_NOFOLLOW | (nonblock ? O_NONBLOCK : 0); }
uint64_t ag_now(void) { return way_clock_ms(); }
int ag_init(int role, unsigned uid, unsigned gid)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGTERM, stop); signal(SIGINT, stop); signal(SIGHUP, reload); signal(SIGPIPE, SIG_IGN);
#ifdef WAY_KERNEL
    /* System events never borrow a login account or the generic agent uid. */
    if (role == 4 || role == 6) {
        uid_t worker = role == 4 ? 61112 : uid;
        gid_t group = role == 4 ? 61112 : gid;
        if (role == 6 && (uid < 1000 || uid > 60000 || geteuid() != 0)) return -1;
        if (role == 6 && (!gid || gid > 60000)) return -1;
        /* The one supplementary group a worker keeps: way-requesters (fixed gid
         * 61111 in the image's sysusers file), to which the image's device rule
         * (image/guest/provision-prompt.sh) gives /dev/way and /dev/way-consent;
         * each call is still judged by the kernel against the agent's rights. */
        const gid_t requesters = 61111;
        if (setgroups(1, &requesters) || setresgid(group,group,group) ||
            setresuid(worker,worker,worker)) return -1;
    }
    uint64_t rights = role == 5 ? WAY_RIGHT_MINT | WAY_RIGHT_CONSENT_ISSUE | WAY_RIGHT_AUDIT_WRITE :
                      role == 2 ? WAY_RIGHT_POLICY_ADMIN | WAY_RIGHT_AUDIT_READ :
                      role == 3 ? WAY_RIGHT_POLICY_ADMIN :
                      WAY_RIGHT_CONSENT_ISSUE | WAY_RIGHT_AUDIT_WRITE;
    if (way_kernel_set(role == 4 || role == 6 ? WAY_OP_MINT_AGENT : WAY_OP_DROP, rights)) return -1;
    struct way_principal p;
    if (way_kernel_self(&p) || p.rights != rights ||
        p.flags != (role == 4 || role == 6 ? WAY_PRINCIPAL_AGENT : 0) ||
        ((role == 4 || role == 6) && p.acts_for != (role == 4 ? 61112u : uid))) return -1;
    if (role == 4 || role == 6) {
        way_agent_confine();
        /* /etc/passwd is world-readable, so EACCES here proves the worker's
         * Landlock read boundary, independently of its systemd sandbox. */
        int probe = open("/etc/passwd", O_RDONLY | O_CLOEXEC);
        if (probe >= 0) { close(probe); return -1; }
        if (errno != EACCES) return -1;
        fprintf(stderr, "way-agentic: %s worker Landlock refused /etc/passwd (EACCES)\n",
                role == 4 ? "system" : "user");
    }
#else
    (void)role; (void)uid; (void)gid;
#endif
    return 0;
}
int ag_audit(const char *key, const char *val)
{
    return way_audit_emit(WAUD_AGENT, WAUD_INFO, key, val);
}
int ag_dispatch(const char *verb, const char *arg, unsigned budget)
{
    int rc = cmd_ask(budget, 0, 0, verb, arg);
#ifdef WAY_KERNEL
    if (ticket_fd >= 0) { close(ticket_fd); ticket_fd = -1; }
#endif
    return rc;
}
int ag_listen(int uid)
{
    int rc = way_endpoint_create("way-events", &events);
    if (rc || uid < 0) { event_uid = uid; return rc; }
    const char *dir = getenv("WAY_RUNTIME_DIR");
    char path[108];
    if (!dir || snprintf(path, sizeof path, "%s/way-events.sock", dir) >= (int)sizeof path ||
        chown(path, uid, uid) || chmod(path, 0600)) {
        way_endpoint_close(events); events = NULL; return -1;
    }
    event_uid = uid;
    return 0;
}
void ag_reply(int status)
{
    if (pending) { way_reply(&event, &status, sizeof status); way_msg_done(&event); pending = 0; }
}
void ag_close(void) { ag_reply(-125); if (events) way_endpoint_close(events); }
int ag_receive(char *text, unsigned cap)
{
    int rc = way_receive(events, &event, 100);
    if (rc <= 0) return rc;
    pending = 1;
    int allowed = 0;
#ifdef WAY_KERNEL
    /* Both Linux credentials and the Way principal come from the kernel.
     * An agent with uid 0 or a message claiming uid 0 is never a producer. */
    struct way_principal p;
    struct ucred cred; socklen_t size = sizeof cred;
    if (!getsockopt(event.reply.fd, SOL_SOCKET, SO_PEERCRED, &cred, &size) &&
        !way_kernel_peer(event.sender.pidfd, &p) && !p.flags &&
        ((cred.uid == 0 && (p.rights & WAY_RIGHT_POLICY_ADMIN)) ||
         (event_uid >= 1000 && cred.uid == (uid_t)event_uid &&
          p.acts_for == (unsigned)event_uid))) allowed = 1;
#else
    uint32_t rights = 0;
    allowed = event.sender.uid == (uint32_t)geteuid() &&
              !way_rights_of(event.sender.pidfd, &rights) && (rights & WAY_SVC_RIGHT_SESSION);
#endif
    if (!allowed || event.attached >= 0) {
        char value[80];
        snprintf(value, sizeof value, "proc=%llu uid=%u loop_uid=%u refused",
                 (unsigned long long)event.sender.proc, event.sender.uid,
                 event_uid < 0 ? 0u : (unsigned)event_uid);
        ag_audit("wayloop.event.refused", value);
        ag_reply(-13); return 0;
    }
    if (!event.len || event.len >= cap || memchr(event.data, 0, event.len)) {
        ag_audit("wayloop.event.invalid", "invalid event frame"); ag_reply(-22); return 0;
    }
    memcpy(text, event.data, event.len); text[event.len] = 0;
    return event.len;
}
int ag_event(const char *text)
{
    int result = -5;
    int64_t n = way_call_bounded("way-events", text, strlen(text), &result, sizeof result, -1, 2000);
    return n == sizeof result ? result : n < 0 ? (int)n : -5;
}
/* A bounded cursor through native refusal records, never through USER text.
 * Overrun is an error, not a fabricated refusal count. */
int ag_refusals(uint32_t *uids, unsigned cap)
{
#ifdef WAY_KERNEL
    static uint64_t next;
    int fd = open("/dev/way", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct way_audit_status st;
    if (ioctl(fd, WAY_IOC_AUDIT_STATUS, &st)) { close(fd); return -1; }
    if (!next) next = st.head_seq + 1;
    if (next < st.oldest_seq) { next = st.oldest_seq; close(fd); return -75; }
    struct way_audit_entry entries[64];
    struct way_audit_read rd = { .seq = next, .count = 64, .buf = (uint64_t)(uintptr_t)entries };
    if (ioctl(fd, WAY_IOC_AUDIT_READ, &rd)) { close(fd); return -1; }
    close(fd);
    if (rd.count && rd.seq != next) return -75;
    int count = 0;
    for (unsigned i = 0; i < rd.count; ++i) {
        unsigned kind = entries[i].rec.kind;
        /* Refusals are the kinds from MODULE_LOAD up to where consent begins. */
        if (kind >= WAY_AUDIT_REFUSE_MODULE_LOAD && kind < WAY_AUDIT_CONSENT_ISSUED) {
            if ((unsigned)count >= cap) return -75;
            uids[count++] = le32toh(entries[i].rec.subject.acts_for);
        }
        next = entries[i].rec.seq + 1;
    }
    return count;
#else
    (void)uids; (void)cap; return -95;
#endif
}
