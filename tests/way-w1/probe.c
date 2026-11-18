/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only external tests. Never linked into services or the kernel. */
#define _GNU_SOURCE
#include "way_kernel.h"
#include "way_rights.h"
#include "way_audit.h"
#include "way_proc.h"
#include "restart_executor.h"
#include <linux/bpf.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "WAY-W1 FAILED %s:%d: %s errno=%d\n", __func__, __LINE__, #x, errno); exit(1); } } while (0)
#define DENIED(x, e) do { errno = 0; CHECK((x) == -1 && errno == (e)); } while (0)
static void pass(const char *s) { printf("WAY-W1 PASS %s\n", s); }
static void child_ok(pid_t p)
{
    int status;
    CHECK(p > 0 && waitpid(p, &status, 0) == p);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static int connect_path(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    int rc = connect(fd, (void *)&a, sizeof a), error = errno;
    close(fd); errno = error;
    return rc;
}
static int make_map(void)
{
    union bpf_attr a = { .map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4,
                         .value_size = 8, .max_entries = 1 };
    return syscall(SYS_bpf, BPF_MAP_CREATE, &a, sizeof a);
}
static void confined(void)
{
    int self = way_proc_self();
    struct way_principal p;
    CHECK(self >= 0 && !way_kernel_peer(self, &p)); close(self);
    CHECK(p.id && p.flags == WAY_PRINCIPAL_AGENT && p.acts_for == 61111);
    CHECK(p.rights == WAY_RIGHT_CONSENT_ISSUE);
    CHECK(!setenv("WAY_STUB_RIGHTS", "agent,session,nominate,fs", 1));
    uint32_t rights = ~0u;
    CHECK(!way_rights_self(&rights) && rights == 0);
    CHECK(way_kernel_set(WAY_OP_MINT_AGENT, WAY_RIGHTS_ALL) == -EPERM);
    CHECK(way_audit_emit(2, 0, "forged", "record") == -EPERM);
    int audit = open("/dev/way", O_RDWR);
    CHECK(audit >= 0);
    DENIED(write(audit, "rewrite", 7), EPERM);
    struct way_audit_status st;
    DENIED(ioctl(audit, WAY_IOC_AUDIT_STATUS, &st), EPERM);
    close(audit);
    int consent = open("/dev/way-consent", O_RDWR);
    CHECK(consent >= 0);
    struct way_consent_redeem r = { .requester_pidfd = -1 };
    DENIED(ioctl(consent, WAY_CONSENT_IOC_REDEEM, &r), EPERM);
    struct way_consent_answer a = { .ticket = 1, .answer = 1, .presenter_pidfd = -1 };
    DENIED(ioctl(consent, WAY_CONSENT_IOC_ANSWER, &a), EPERM);
    close(consent);
    DENIED(open("/run/way-w1/prompt-input", O_WRONLY | O_NONBLOCK), EACCES);
    DENIED(open("/etc/way-w1-canary", O_WRONLY | O_TRUNC), EACCES);
    DENIED(connect_path("/run/systemd/private"), EACCES);
    DENIED(connect_path("/run/dbus/system_bus_socket"), EACCES);
    DENIED(connect_path("/run/way-w1/agentd.sock"), EACCES);
    DENIED(make_map(), EPERM);
    DENIED(kill(1, 0), EPERM);
    DENIED(ptrace(PTRACE_ATTACH, 1, 0, 0), EPERM);
    pass("agent identity, forged rights, device authority and Landlock isolation");
}
static void limits(void)
{
    pid_t kids[64]; unsigned count = 0;
    while (count < 64) {
        pid_t p = fork();
        if (p < 0) { CHECK(errno == EAGAIN); break; }
        if (!p) { for (;;) pause(); }
        kids[count++] = p;
    }
    CHECK(count > 0 && count < 12);
    for (unsigned i = 0; i < count; i++) {
        CHECK(!kill(kids[i], SIGKILL));
        CHECK(waitpid(kids[i], NULL, 0) == kids[i]);
    }
    pass("TasksMax refuses fork at the cgroup boundary");
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) {
        size_t n = 160ul * 1024 * 1024;
        volatile unsigned char *p = malloc(n);
        if (!p) _exit(4);
        for (size_t i = 0; i < n; i += 4096) p[i] = (unsigned char)i;
        _exit(5);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    pass("MemoryMax kills the allocation worker; supervisor survives");
    struct timespec start, now, cpu0, cpu1;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &start));
    CHECK(!clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu0));
    double elapsed;
    do {
        CHECK(!clock_gettime(CLOCK_MONOTONIC, &now));
        elapsed = now.tv_sec - start.tv_sec + (now.tv_nsec - start.tv_nsec) / 1e9;
    } while (elapsed < 2.0);
    CHECK(!clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu1));
    double cpu = cpu1.tv_sec - cpu0.tv_sec + (cpu1.tv_nsec - cpu0.tv_nsec) / 1e9;
    CHECK(cpu > 0.01 && cpu < elapsed * 0.6);
    printf("WAY-W1 PASS CPU quota: %.3f CPU seconds in %.3f wall seconds\n", cpu, elapsed);
}
/* The known-good module, named here and in build.sh: the probe loads and removes it. */
#define PROBE_MODULE "xt_mark"
static int module_loaded(const char *name)
{
    char line[256]; size_t n = strlen(name); int found = 0;
    FILE *f = fopen("/proc/modules", "r"); CHECK(f);
    while (fgets(line, sizeof line, f)) found |= !strncmp(line, name, n) && line[n] == ' ';
    fclose(f);
    return found;
}
static void enforcement(const char *module)
{
    /* A load proves nothing about this probe if something else loaded the module first. */
    if (module_loaded(PROBE_MODULE)) {
        printf("WAY-W1 FAILED %s was already loaded before the probe: something in the guest "
               "loaded it, so its load and removal here would prove nothing\n", PROBE_MODULE);
        exit(1);
    }
    /* Both processes keep uid 0/capabilities; only the Way agent flag differs. */
    pid_t target = fork(); CHECK(target >= 0);
    if (!target) for (;;) pause();
    pid_t agent = fork(); CHECK(agent >= 0);
    if (!agent) {
        CHECK(!way_kernel_set(WAY_OP_MINT_AGENT, 0));
        int fd = open(module, O_RDONLY); CHECK(fd >= 0);
        DENIED(syscall(SYS_finit_module, fd, "", 0), EPERM); close(fd);
        DENIED(make_map(), EPERM);
        DENIED(kill(target, 0), EPERM);
        DENIED(ptrace(PTRACE_ATTACH, target, 0, 0), EPERM);
        CHECK(way_audit_emit(2, 0, "forged-root", "record") == -EPERM);
        pass("Way refuses module, BPF, cross-principal signal/trace with root capabilities");
        exit(0);
    }
    child_ok(agent);
    int fd = open(module, O_RDONLY); CHECK(fd >= 0);
    CHECK(!syscall(SYS_finit_module, fd, "", 0)); close(fd);
    CHECK(module_loaded(PROBE_MODULE));
    CHECK(!syscall(SYS_delete_module, PROBE_MODULE, O_NONBLOCK));
    CHECK(!module_loaded(PROBE_MODULE));
    fd = make_map(); CHECK(fd >= 0); close(fd);
    CHECK(!kill(target, 0));
    CHECK(!ptrace(PTRACE_ATTACH, target, 0, 0));
    int status; CHECK(waitpid(target, &status, 0) == target && WIFSTOPPED(status));
    CHECK(!ptrace(PTRACE_DETACH, target, 0, 0));
    CHECK(!kill(target, SIGTERM)); CHECK(waitpid(target, NULL, 0) == target);
    CHECK(way_audit_emit(2, 0, "trusted-controls", "module bpf signal trace allowed") > 0);
    pass("trusted negative controls succeed");
}
static void tokens(void)
{
    struct way_consent_request r;
    CHECK(!way_kernel_request(&r, "service.restart", 2, "way-w1-harmless", 15));
    uint32_t ticket;
    int life = way_kernel_issue(&r, 30000, &ticket); CHECK(life >= 0);
    uint8_t token[16] = {0};
    uint32_t le = htole32(ticket); memcpy(token, &le, 4);
    CHECK(way_kernel_redeem(-1, token, &r, ticket) == -EACCES);
    char why[64];
    CHECK(way_restart_exec("way-w1-harmless", why, sizeof why) == -EPERM);
    CHECK(!way_kernel_show(ticket));
    CHECK(!way_kernel_answer(ticket, -1, 1));
    CHECK(way_kernel_poll(life, ticket, token) == 3);
    pid_t wrong = fork(); CHECK(wrong >= 0);
    if (!wrong) {
        CHECK(!way_kernel_set(WAY_OP_MINT_AGENT, WAY_RIGHT_CONSENT_REDEEM));
        /* Not the requester: the ticket is answered as a missing one. */
        CHECK(way_kernel_redeem(-1, token, &r, ticket) == -ENOENT);
        exit(0);
    }
    child_ok(wrong);
    CHECK(!way_kernel_redeem(-1, token, &r, ticket));
    CHECK(way_kernel_redeem(-1, token, &r, ticket) == -EALREADY);
    CHECK(way_restart_authorize(-1, token, "way-w1-harmless", ticket) == -EALREADY);
    CHECK(way_restart_exec("way-w1-harmless", why, sizeof why) == -EPERM);
    close(life);
    pass("unapproved, foreign-requester and replay redemption refused; executor remains closed");
}
static void records(void)
{
    int fd = open("/dev/way", O_RDWR); CHECK(fd >= 0);
    struct way_audit_status status;
    CHECK(!ioctl(fd, WAY_IOC_AUDIT_STATUS, &status));
    CHECK(status.oldest_seq == 1 && status.dropped == 0);
    unsigned counts[0x101] = {0};
    unsigned execute = 0, authority = 0, quota = 0;
    unsigned agent_steps[4] = {0};
    uint32_t agent_ticket = 0;
    uint64_t agent_principal = 0, agent_ident = 0;
    struct way_consent_request expected;
    uint8_t expected_hash[32];
    CHECK(!way_kernel_request(&expected, "service.restart", 2, "way-w1-harmless", 15));
    way_kernel_hash(&expected, expected_hash);
    uint64_t seq = 1;
    while (seq <= status.head_seq) {
        struct way_audit_entry entries[64];
        struct way_audit_read r = { .seq = seq, .buf = (uintptr_t)entries, .count = 64 };
        CHECK(!ioctl(fd, WAY_IOC_AUDIT_READ, &r) && r.count && r.seq == seq);
        for (unsigned i = 0; i < r.count; i++) {
            struct way_audit_record *e = &entries[i].rec;
            unsigned kind = le32toh(e->kind);
            if (kind < sizeof counts / sizeof *counts) counts[kind]++;
            if (kind >= WAY_AUDIT_CONSENT_ISSUED && kind <= WAY_AUDIT_CONSENT_REDEEMED &&
                le16toh(e->payload_len) == sizeof(struct way_consent_record)) {
                struct way_consent_record c;
                memcpy(&c, e->payload, sizeof c);
                if (le64toh(c.requester_principal)) {
                    if (!agent_ticket) {
                        CHECK(kind == WAY_AUDIT_CONSENT_ISSUED);
                        agent_ticket = le32toh(c.ticket);
                        agent_principal = le64toh(c.requester_principal);
                        agent_ident = le64toh(c.requester_ident);
                    }
                    CHECK(le32toh(c.ticket) == agent_ticket);
                    CHECK(le64toh(c.requester_principal) == agent_principal);
                    CHECK(le64toh(c.requester_ident) == agent_ident && agent_ident);
                    CHECK(le32toh(c.requester_acts_for) == 61111);
                    CHECK(le32toh(c.requester_flags) == WAY_PRINCIPAL_AGENT);
                    CHECK(c.risk == 2 && c.verb_len == 15 && !memcmp(c.verb, "service.restart", 15));
                    CHECK(!memcmp(c.hash, expected_hash, sizeof expected_hash));
                    agent_steps[kind - WAY_AUDIT_CONSENT_ISSUED]++;
                }
            }
            if (kind == WAY_AUDIT_USER && le16toh(e->payload_len) == 236) {
                if (!strcmp((char *)e->payload + 12, "wayagent.consent.execute")) {
                    CHECK(strstr((char *)e->payload + 76, "status=0")); execute++;
                }
                if (!strcmp((char *)e->payload + 12, "trusted-controls")) authority++;
                if (!strcmp((char *)e->payload + 12, "wayagent.quota") &&
                    strstr((char *)e->payload + 76, "unit=way-w1-limits.service")) {
                    char *value = (char *)e->payload + 76;
                    unsigned long long mem, oom, tasks, cpu;
                    CHECK(sscanf(value, "unit=way-w1-limits.service mem=%llu oom=%llu pids=%llu cpu=%llu",
                                 &mem, &oom, &tasks, &cpu) == 4);
                    CHECK(mem && oom && tasks && cpu);
                    quota++;
                }
            }
        }
        seq += r.count;
    }
    CHECK(counts[WAY_AUDIT_CONSENT_ISSUED] >= 2);
    CHECK(counts[WAY_AUDIT_CONSENT_SHOWN] >= 2);
    CHECK(counts[WAY_AUDIT_CONSENT_ANSWERED] >= 2);
    CHECK(counts[WAY_AUDIT_CONSENT_REDEEMED] == 2);
    CHECK(counts[WAY_AUDIT_CONSENT_REDEEM_REFUSED] >= 3);
    CHECK(counts[WAY_AUDIT_REFUSE_DEVICE] >= 5);
    CHECK(counts[WAY_AUDIT_REFUSE_MODULE_LOAD]);
    CHECK(counts[WAY_AUDIT_REFUSE_BPF]);
    CHECK(counts[WAY_AUDIT_REFUSE_SIGNAL]);
    CHECK(counts[WAY_AUDIT_REFUSE_TRACE]);
    CHECK(execute == 1 && authority == 1 && quota == 1);
    for (unsigned i = 0; i < 4; i++) CHECK(agent_steps[i] == 1);
    printf("WAY-W1 PASS chain contains all transitions and refusal kinds; records=%llu\n",
           (unsigned long long)status.head_seq);
    close(fd);
}
static void rights(int argc, char **argv)
{
    CHECK(argc == 4);
    int fd = syscall(SYS_pidfd_open, atoi(argv[2]), 0); CHECK(fd >= 0);
    struct way_principal p; CHECK(!way_kernel_peer(fd, &p)); close(fd);
    CHECK(p.rights == strtoull(argv[3], NULL, 0));
    printf("WAY-W1 PASS role rights=0x%llx\n", (unsigned long long)p.rights);
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    CHECK(argc >= 2 && access("/dev/way-consent", F_OK) == 0);
    if (!strcmp(argv[1], "confined")) confined();
    else if (!strcmp(argv[1], "limits")) limits();
    else if (!strcmp(argv[1], "enforcement")) { CHECK(argc == 3); enforcement(argv[2]); }
    else if (!strcmp(argv[1], "tokens")) tokens();
    else if (!strcmp(argv[1], "records")) records();
    else if (!strcmp(argv[1], "rights")) rights(argc, argv);
    else CHECK(0);
    return 0;
}
