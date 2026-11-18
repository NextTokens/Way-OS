// SPDX-License-Identifier: GPL-3.0-or-later
/* Behavioural tests: this program is run only inside the project guest. */
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <linux/way_consent.h>
#include "way_sys.h"
#include "wa_chain.h"

static const char *name;
static int fd;
#define CHECK(c) do { if (!(c)) { \
    dprintf(1, "WAY-CONSENT FAILED %s:%d: %s (errno=%d)\n", name, __LINE__, #c, errno); \
    _exit(1); } } while (0)
#define OK(c) CHECK((c) >= 0)
#define ERR(c, e) do { errno = 0; long r_ = (c); CHECK(r_ == -1 && errno == (e)); } while (0)

static struct way_consent_issue request(void)
{
    struct way_consent_issue r = { .ttl_ms = 60000 };
    memcpy(r.request.verb, "service.restart", 15);
    r.request.risk = WAY_CONSENT_RISK_SYSTEM;
    r.request.nargs = 1;
    r.request.args[0].len = 5;
    memcpy(r.request.args[0].text, "nginx", 5);
    return r;
}
static uint32_t issue(unsigned ttl)
{
    struct way_consent_issue r = request();
    r.ttl_ms = ttl;
    OK(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r));
    CHECK(r.ticket > 0);
    return r.ticket;
}
static int show(uint32_t id)
{
    struct way_consent_ref r = { .ticket = id };
    return ioctl(fd, WAY_CONSENT_IOC_SHOW, &r);
}
static int answer(uint32_t id, int yes)
{
    struct way_consent_answer r = { .ticket = id, .answer = yes,
                                    .presenter_pidfd = -1 };
    return ioctl(fd, WAY_CONSENT_IOC_ANSWER, &r);
}
static int withdraw(uint32_t id)
{
    struct way_consent_ref r = { .ticket = id };
    return ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &r);
}
static struct way_consent_poll outcome(uint32_t id)
{
    struct way_consent_poll p = { .ticket = id };
    OK(ioctl(fd, WAY_CONSENT_IOC_POLL, &p));
    return p;
}
static struct way_consent_info info(uint32_t id)
{
    struct way_consent_info r = { .ticket = id };
    OK(ioctl(fd, WAY_CONSENT_IOC_READ, &r));
    return r;
}
static struct way_consent_redeem redemption(uint32_t id)
{
    struct way_consent_poll p = outcome(id);
    struct way_consent_info i = info(id);
    struct way_consent_redeem r = { .requester_pidfd = -1 };
    memcpy(r.token, p.token, sizeof(r.token));
    memcpy(r.verb, i.request.verb, sizeof(r.verb));
    memcpy(r.hash, i.hash, sizeof(r.hash));
    return r;
}
static uint32_t approve(void)
{
    uint32_t id = issue(60000);
    OK(show(id));
    OK(answer(id, WAY_CONSENT_APPROVE));
    return id;
}
static void reap(pid_t p)
{
    int status;
    CHECK(waitpid(p, &status, 0) == p);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static void pause_ms(unsigned ms)
{
    struct timespec t = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000 };
    while (nanosleep(&t, &t) && errno == EINTR) {}
}
static unsigned long long calls(void)
{
    unsigned long long n;
    FILE *f = fopen("/sys/kernel/debug/way-consent/audit_calls", "r");
    CHECK(f != NULL);
    CHECK(fscanf(f, "%llu", &n) == 1);
    fclose(f);
    return n;
}
static void fail_audit(int yes)
{
    int f = open("/sys/kernel/debug/way-consent/audit_fail", O_WRONLY);
    OK(f);
    CHECK(write(f, yes ? "1" : "0", 1) == 1);
    OK(close(f));
}
/* Read and independently hash-check the real chain through /dev/way. */
static unsigned event_count(uint32_t id, unsigned kind, int result, int state)
{
    int audit = wa_open(); OK(audit);
    struct wa_view view;
    struct wa_report report;
    OK(wa_load(audit, &view));
    wa_check(&view, &report);
    CHECK(report.chain_ok && report.anchor_ok);
    unsigned count = 0;
    for (size_t n = 0; n < view.count; ++n) {
        const struct way_audit_record *r = &view.entries[n].rec;
        if (le32toh(r->kind) != kind) continue;
        CHECK(le16toh(r->payload_len) == sizeof(struct way_consent_record));
        struct way_consent_record p;
        memcpy(&p, r->payload, sizeof(p));
        if (le32toh(p.ticket) != id || p.state != state ||
            (int32_t)le32toh(r->result) != result) continue;
        CHECK(p.verb_len == 15 && !memcmp(p.verb, "service.restart", 15));
        CHECK(p.risk == WAY_CONSENT_RISK_SYSTEM);
        CHECK(le32toh(p.requester_acts_for) == getuid());
        CHECK(le32toh(r->subject.acts_for) == getuid());
        CHECK(le64toh(p.requester_ident) != 0);
        if (kind == WAY_AUDIT_CONSENT_EXPIRED) {
            CHECK(le64toh(p.actor_ident) == 0);
        } else {
            /* Close cancellation can be completed by the retry worker. */
            if (kind != WAY_AUDIT_CONSENT_WITHDRAWN)
                CHECK(le32toh(r->pid) == (unsigned)getpid());
            CHECK(le64toh(p.actor_ident) != 0);
        }
        ++count;
    }
    wa_free(&view); close(audit);
    return count;
}
struct racing { struct way_consent_redeem r; int result, error; };
static void *redeem_thread(void *arg)
{
    struct racing *r = arg;
    r->result = ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r->r);
    r->error = errno;
    return NULL;
}
static void lifecycle(void)
{
    uint32_t id = issue(60000);
    struct way_consent_list list = {0};
    struct way_consent_poll p = outcome(id);
    struct way_consent_info i = info(id);
    struct stat st;
    int peer = sys_pidfd_open(getpid());
    OK(peer);
    OK(fstat(peer, &st));
    CHECK(i.requester.ident == st.st_ino && i.requester.pid == getpid());
    CHECK(i.requester.acts_for == getuid() && i.requester.reserved == 0);
    CHECK(p.state == WAY_CONSENT_ISSUED && p.remaining_ms > 0);
    CHECK(!memcmp(p.token, (unsigned char[16]){0}, 16));
    /* Independently generated SHA-256 canonical vector; not echoed from READ. */
    static const unsigned char hash[32] = {
        0x46, 0x4e, 0xc1, 0xc0, 0x70, 0xbf, 0x45, 0x80, 0x56, 0xaa, 0xc9, 0x4f, 0xcd, 0x7a, 0x54, 0x64, 0xcd, 0x64, 0xc6, 0xee, 0xee, 0xeb, 0xfa, 0x81, 0xec, 0x6b, 0xe3, 0xaf, 0xa0, 0x0c, 0x64, 0x73
    };
    CHECK(!memcmp(i.hash, hash, 32));
    OK(ioctl(fd, WAY_CONSENT_IOC_LIST, &list));
    CHECK(list.count == 1 && list.entries[0].ticket == id);
    ERR(answer(id, WAY_CONSENT_APPROVE), ESTALE);
    OK(show(id));
    CHECK(outcome(id).state == WAY_CONSENT_SHOWN);
    OK(answer(id, WAY_CONSENT_APPROVE));
    CHECK(outcome(id).state == WAY_CONSENT_APPROVED);
    ERR(answer(id, WAY_CONSENT_DENY), ESTALE);
    struct racing r[8];
    pthread_t threads[8];
    struct way_consent_redeem base = redemption(id);
    for (unsigned n = 0; n < 8; ++n) {
        r[n].r = base;
        CHECK(pthread_create(&threads[n], NULL, redeem_thread, &r[n]) == 0);
    }
    unsigned granted = 0;
    for (unsigned n = 0; n < 8; ++n) {
        CHECK(pthread_join(threads[n], NULL) == 0);
        if (r[n].result == 0) ++granted;
        else CHECK(r[n].result == -1 && r[n].error == EALREADY);
    }
    CHECK(granted == 1 && outcome(id).state == WAY_CONSENT_REDEEMED);
    CHECK(!memcmp(outcome(id).token, (unsigned char[16]){0}, 16));
    close(peer);
}
static void binding(void)
{
    for (unsigned n = 0; n < 3; ++n) {
        uint32_t id = approve();
        struct way_consent_redeem r = redemption(id), good = r;
        if (n == 0) r.verb[0] = 'x';
        if (n == 1) r.hash[31] ^= 1;
        if (n == 2) r.token[15] ^= 1;
        ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r),
            n == 0 ? EBADRQC : n == 1 ? EBADMSG : EKEYREJECTED);
        CHECK(outcome(id).state == WAY_CONSENT_WITHDRAWN);
        ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &good), EACCES);
    }
}
static void identity_rights(void)
{
    OK(way_mint_agent(WAY_RIGHTS_ALL));
    uint32_t id = issue(60000);
    struct way_consent_info own = { .ticket = id };
    struct way_consent_redeem r = { .requester_pidfd = -1 };
    struct way_consent_list list;
    /* An agent can request consent but cannot present its own card. */
    ERR(ioctl(fd, WAY_CONSENT_IOC_READ, &own), ENOENT);
    ERR(show(id), ENOENT);
    ERR(answer(id, WAY_CONSENT_DENY), ENOENT);
    OK(ioctl(fd, WAY_CONSENT_IOC_LIST, &list));
    CHECK(list.count == 0);
    pid_t child = fork();
    OK(child);
    if (!child) {
        struct way_consent_poll p = { .ticket = id };
        /* Another process's ticket is answered as a missing one. */
        ERR(ioctl(fd, WAY_CONSENT_IOC_POLL, &p), ENOENT);
        ERR(withdraw(id), ENOENT);
        OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_CONSENT_PRESENT));
        struct way_consent_info i = { .ticket = id };
        ERR(ioctl(fd, WAY_CONSENT_IOC_LIST, &list), EPERM);
        ERR(ioctl(fd, WAY_CONSENT_IOC_READ, &i), EPERM);
        ERR(show(id), EPERM);
        ERR(answer(id, WAY_CONSENT_DENY), EPERM);
        OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_CONSENT_REDEEM));
        ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EPERM);
        OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_CONSENT_ISSUE));
        struct way_consent_issue req = request();
        ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &req), EPERM);
        _exit(0);
    }
    reap(child);
    CHECK(outcome(id).state == WAY_CONSENT_ISSUED);
    OK(withdraw(id));
}
static void limits(void)
{
    uint32_t previous = 0;
    for (unsigned n = 0; n < 3; ++n) {
        uint32_t id = issue(60000);
        CHECK(id > previous);
        previous = id;
        struct way_consent_issue r = request();
        ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EBUSY);
        pid_t child = fork();
        OK(child);
        if (!child) {
            ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EBUSY);
            _exit(0);
        }
        reap(child);
        OK(withdraw(id));
        /* Reopening cannot erase a user's rate history. */
        OK(close(fd));
        fd = open("/dev/way-consent", O_RDWR);
        OK(fd);
    }
    struct way_consent_issue r = request();
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EAGAIN);
}
static void endings(void)
{
    uint32_t denied = issue(60000);
    OK(show(denied));
    OK(answer(denied, WAY_CONSENT_DENY));
    CHECK(outcome(denied).state == WAY_CONSENT_DENIED);
    ERR(withdraw(denied), EALREADY);
    uint32_t withdrawn = approve();
    OK(withdraw(withdrawn));
    CHECK(outcome(withdrawn).state == WAY_CONSENT_WITHDRAWN);
    uint32_t closed = issue(60000);
    int observer = open("/dev/way-consent", O_RDWR);
    OK(observer);
    int duplicate = dup(fd);
    OK(duplicate);
    OK(close(fd));
    fd = duplicate;
    CHECK(outcome(closed).state == WAY_CONSENT_ISSUED);
    OK(close(fd));
    fd = observer;
    struct way_consent_info i = { .ticket = closed };
    ERR(ioctl(fd, WAY_CONSENT_IOC_READ, &i), ENOENT);
}
static void expiry(void)
{
    uint32_t id = issue(5000);
    OK(show(id));
    OK(answer(id, WAY_CONSENT_APPROVE));
    struct way_consent_redeem r = redemption(id);
    uint32_t waiting = issue(5000);
    pause_ms(6200);
    CHECK(outcome(id).state == WAY_CONSENT_EXPIRED);
    CHECK(outcome(waiting).state == WAY_CONSENT_EXPIRED);
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), ETIMEDOUT);
    ERR(answer(waiting, WAY_CONSENT_APPROVE), ESTALE);
}
static void malformed(void)
{
    struct way_consent_issue r = request();
    ERR(ioctl(fd, 0, &r), ENOTTY);
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, NULL), EFAULT);
    r.request.verb[31] = 'x';
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EINVAL);
    r = request(); r.request.args[0].text[10] = 'x';
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EINVAL);
    r = request(); r.request.args[0].text[0] = '\n';
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EINVAL);
    r = request(); r.request.nargs = 5;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EINVAL);
    r = request(); r.request.risk = 0;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EINVAL);
    r = request(); r.ttl_ms = 120001;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EINVAL);
    r.ttl_ms = 4999;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EINVAL);
    void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(page != MAP_FAILED);
    r = request(); memcpy(page, &r, sizeof(r));
    OK(mprotect(page, 4096, PROT_READ));
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, page), EFAULT);
    struct way_consent_list l;
    OK(ioctl(fd, WAY_CONSENT_IOC_LIST, &l));
    CHECK(l.count == 0);
    OK(munmap(page, 4096));
    /* Node permissions admit non-root; rights, not the opener's uid, decide. */
    OK(setresuid(getuid(), getuid(), getuid()));
    OK(close(fd)); fd = open("/dev/way-consent", O_RDWR); OK(fd);
    uint32_t id = issue(120000);
    OK(withdraw(id));
}
static void delegated(void)
{
    uint32_t id = issue(60000);
    OK(show(id));
    int self = sys_pidfd_open(getpid()); OK(self);
    struct way_consent_answer a = { .ticket = id, .answer = WAY_CONSENT_APPROVE,
                                   .presenter_pidfd = fd };
    ERR(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a), EBADF);
    a.presenter_pidfd = self;
    OK(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a));
    struct way_consent_redeem r = redemption(id);
    pid_t child = fork(); OK(child);
    if (!child) {
        int own = sys_pidfd_open(getpid()); OK(own);
        r.requester_pidfd = own;
        ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), ENOENT);
        r.requester_pidfd = fd;
        ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EBADF);
        r.requester_pidfd = self;
        OK(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r));
        CHECK(r.requester.pid == getppid());
        _exit(0);
    }
    reap(child);
    CHECK(outcome(id).state == WAY_CONSENT_REDEEMED);
    /* The nominated presenter must itself still hold PRESENT. */
    id = issue(60000); OK(show(id));
    int sync[2], ready[2]; OK(pipe(sync)); OK(pipe(ready));
    child = fork(); OK(child);
    if (!child) {
        close(sync[1]); close(ready[0]);
        OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_CONSENT_PRESENT));
        CHECK(write(ready[1], "r", 1) == 1);
        char b; CHECK(read(sync[0], &b, 1) == 0); _exit(0);
    }
    close(sync[0]); close(ready[1]);
    char b; CHECK(read(ready[0], &b, 1) == 1); close(ready[0]);
    int dead = sys_pidfd_open(child); OK(dead);
    a.ticket = id; a.presenter_pidfd = dead;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a), EPERM);
    CHECK(outcome(id).state == WAY_CONSENT_SHOWN);
    close(sync[1]); reap(child);
    /* Dead descriptors identify no live presenter. */
    ERR(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a), ESRCH);
    a.presenter_pidfd = self;
    OK(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a));
    close(dead); close(self);
}

static void nonroot_uids_cannot_present(void)
{
    const uid_t uids[] = { 500, 2000, 60100, 65534, 100000 };
    for (size_t i = 0; i < sizeof(uids) / sizeof(uids[0]); ++i) {
        pid_t child = fork(); OK(child);
        if (!child) {
            struct way_principal self;
            OK(setresuid(uids[i], uids[i], uids[i]));
            OK(way_get(&self));
            CHECK(self.id == 0 && self.acts_for == uids[i] &&
                  self.rights == (WAY_RIGHT_MINT | WAY_RIGHT_CONSENT_ISSUE |
                                  WAY_RIGHT_AUDIT_READ | WAY_RIGHT_AUDIT_WRITE |
                                  WAY_RIGHT_DECIDE | WAY_RIGHT_MODEL_USE));
            /* The root-opened descriptor is intentionally handed across uid change. */
            ERR(show(1), EPERM);
            ERR(answer(1, WAY_CONSENT_APPROVE), EPERM);
            dprintf(1, "WAY-CONSENT uid=%u rights=%llu SHOW=EPERM ANSWER=EPERM\n",
                    uids[i], (unsigned long long)self.rights);
            _exit(0);
        }
        reap(child);
    }
    int audit = wa_open(); OK(audit);
    struct wa_view view;
    struct wa_report report;
    OK(wa_load(audit, &view));
    wa_check(&view, &report);
    CHECK(report.chain_ok && report.anchor_ok);
    unsigned show_refused[sizeof(uids) / sizeof(uids[0])] = {0};
    unsigned answer_refused[sizeof(uids) / sizeof(uids[0])] = {0};
    for (size_t n = 0; n < view.count; ++n) {
        const struct way_audit_record *r = &view.entries[n].rec;
        if (le32toh(r->kind) != WAY_AUDIT_REFUSE_DEVICE ||
            (int32_t)le32toh(r->result) != -EPERM ||
            le16toh(r->payload_len) != 8)
            continue;
        uint32_t words[2];
        memcpy(words, r->payload, sizeof(words));
        if (le32toh(words[0]) != 2) continue;
        for (size_t i = 0; i < sizeof(uids) / sizeof(uids[0]); ++i) {
            if (le32toh(r->subject.acts_for) != uids[i]) continue;
            if (le32toh(words[1]) == WAY_CONSENT_IOC_SHOW) show_refused[i]++;
            if (le32toh(words[1]) == WAY_CONSENT_IOC_ANSWER) answer_refused[i]++;
        }
    }
    wa_free(&view); close(audit);
    for (size_t i = 0; i < sizeof(uids) / sizeof(uids[0]); ++i)
        CHECK(show_refused[i] && answer_refused[i]);
}

/* A consent peer is a process, never one thread: every call that takes a
 * process descriptor refuses a thread's (PIDFD_THREAD) with EINVAL, whichever
 * thread it names and before anything else is said about that peer.
 */
#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif
#ifndef PIDFD_SELF_THREAD
#define PIDFD_SELF_THREAD (-10000)
#define PIDFD_SELF_THREAD_GROUP (-10001)
#endif
/* A thread that tells its id and waits to be let go. */
struct parked { int told[2], hold[2]; pthread_t thread; pid_t tid; };
static void *park(void *arg)
{
    struct parked *p = arg;
    pid_t tid = syscall(SYS_gettid);
    char b;
    CHECK(write(p->told[1], &tid, sizeof(tid)) == sizeof(tid));
    CHECK(read(p->hold[0], &b, 1) == 0);
    return NULL;
}
static void park_start(struct parked *p)
{
    OK(pipe(p->told)); OK(pipe(p->hold));
    CHECK(!pthread_create(&p->thread, NULL, park, p));
    CHECK(read(p->told[0], &p->tid, sizeof(p->tid)) == sizeof(p->tid));
}
static void park_end(struct parked *p)
{
    OK(close(p->hold[1]));
    CHECK(!pthread_join(p->thread, NULL));
    close(p->hold[0]); close(p->told[0]); close(p->told[1]);
}
static int thread_fd(pid_t tid)
{
    int f = syscall(__NR_pidfd_open, tid, PIDFD_THREAD);
    OK(f);
    return f;
}
enum { OWN_LEADER, OWN_SECOND, OWN_ENDED, OTHER_LEADER, OTHER_SECOND, SHAPES };
static const char *const shape[SHAPES] = {
    "own_leader", "own_second", "own_ended", "other_leader", "other_second" };
enum { BY_ANSWER, BY_REDEEM, BY_PEER, CALLS };
static const char *const call[CALLS] = { "ANSWER", "REDEEM", "WAY_IOC_PEER" };
/* What each probe was answered is printed before any of it is judged, so a
 * kernel that answers otherwise shows all of its answers.
 */
static void told(int by, const int *seen)
{
    printf("WAY-CONSENT note thread_descriptors %s errno:", call[by]);
    for (int s = 0; s < SHAPES; ++s) printf(" %s=%d", shape[s], seen[s]);
    printf("\n"); fflush(stdout);
}
static void thread_descriptors(void)
{
    int seen[CALLS][SHAPES], wrote = 0, tfd[SHAPES], up[2], hold[2];
    struct parked second, ended;
    pid_t other_tid;

    /* Another process, with a second thread of its own. As a peer it would
     * be refused each call for a reason of its own: it holds no PRESENT, it
     * asked for no ticket, and it is another user's.
     */
    OK(pipe(up)); OK(pipe(hold));
    pid_t other = fork(); OK(other);
    if (!other) {
        struct parked t;
        char b;
        close(up[0]); close(hold[1]);
        OK(way_drop(WAY_RIGHTS_ALL & ~WAY_RIGHT_CONSENT_PRESENT));
        OK(setresuid(4242, 4242, 4242));
        park_start(&t);
        CHECK(write(up[1], &t.tid, sizeof(t.tid)) == sizeof(t.tid));
        CHECK(read(hold[0], &b, 1) == 0);
        _exit(0);
    }
    close(up[1]); close(hold[0]);
    CHECK(read(up[0], &other_tid, sizeof(other_tid)) == sizeof(other_tid));
    CHECK(other_tid != other);

    park_start(&second); park_start(&ended);
    CHECK(second.tid != getpid() && ended.tid != getpid());
    tfd[OWN_LEADER] = thread_fd(getpid());
    tfd[OWN_SECOND] = thread_fd(second.tid);
    tfd[OWN_ENDED] = thread_fd(ended.tid);
    tfd[OTHER_LEADER] = thread_fd(other);
    tfd[OTHER_SECOND] = thread_fd(other_tid);
    /* The descriptor of a thread that has ended still names a thread. */
    park_end(&ended);
    struct pollfd gone = { .fd = tfd[OWN_ENDED], .events = POLLIN };
    CHECK(poll(&gone, 1, 5000) == 1);
    int own = sys_pidfd_open(getpid()); OK(own);
    int stranger = sys_pidfd_open(other); OK(stranger);

    /* The presenter nomination. Nothing is answered for the card. */
    uint32_t id = issue(60000);
    OK(show(id));
    struct way_consent_answer a = { .ticket = id, .answer = WAY_CONSENT_APPROVE };
    for (int s = 0; s < SHAPES; ++s) {
        a.presenter_pidfd = tfd[s];
        seen[BY_ANSWER][s] = ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) ? errno : 0;
    }
    told(BY_ANSWER, seen[BY_ANSWER]);
    CHECK(outcome(id).state == WAY_CONSENT_SHOWN);
    a.presenter_pidfd = PIDFD_SELF_THREAD;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a), EINVAL);
    a.presenter_pidfd = PIDFD_SELF_THREAD_GROUP;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a), EINVAL);
    /* The same peers by their process descriptors: the other one is refused
     * for what it is, this one answers although it has two threads.
     */
    a.presenter_pidfd = stranger;
    ERR(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a), EPERM);
    CHECK(outcome(id).state == WAY_CONSENT_SHOWN);
    a.presenter_pidfd = own;
    OK(ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a));

    /* REDEEM. The approval is neither spent nor burnt. */
    struct way_consent_redeem r = redemption(id);
    for (int s = 0; s < SHAPES; ++s) {
        r.requester_pidfd = tfd[s];
        seen[BY_REDEEM][s] = ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r) ? errno : 0;
    }
    told(BY_REDEEM, seen[BY_REDEEM]);
    struct way_consent_poll p = outcome(id);
    CHECK(p.state == WAY_CONSENT_APPROVED && !memcmp(p.token, r.token, sizeof(r.token)));
    r.requester_pidfd = PIDFD_SELF_THREAD;
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EINVAL);
    r.requester_pidfd = PIDFD_SELF_THREAD_GROUP;
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EINVAL);
    r.requester_pidfd = stranger;
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), ENOENT);
    CHECK(outcome(id).state == WAY_CONSENT_APPROVED);
    r.requester_pidfd = own;
    OK(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r));
    CHECK(r.ticket == id && r.requester.pid == getpid());
    CHECK(outcome(id).state == WAY_CONSENT_REDEEMED);

    /* The peer query of /dev/way, asked as an ordinary user. */
    int way = open("/dev/way", O_RDONLY | O_CLOEXEC); OK(way);
    struct way_principal self, untouched;
    struct way_peer peer;
    OK(way_get(&self));
    memset(&untouched, 0xff, sizeof(untouched));
    for (int s = 0; s < SHAPES; ++s) {
        memset(&peer, 0xff, sizeof(peer));
        peer.pidfd = tfd[s]; peer.reserved = 0;
        seen[BY_PEER][s] = ioctl(way, WAY_IOC_PEER, &peer) ? errno : 0;
        if (memcmp(&peer.principal, &untouched, sizeof(untouched))) wrote |= 1 << s;
    }
    told(BY_PEER, seen[BY_PEER]);
    memset(&peer, 0xff, sizeof(peer));
    peer.reserved = 0;
    peer.pidfd = PIDFD_SELF_THREAD;
    ERR(ioctl(way, WAY_IOC_PEER, &peer), EINVAL);
    peer.pidfd = PIDFD_SELF_THREAD_GROUP;
    ERR(ioctl(way, WAY_IOC_PEER, &peer), EINVAL);
    peer.pidfd = stranger;
    ERR(ioctl(way, WAY_IOC_PEER, &peer), EACCES);
    CHECK(!memcmp(&peer.principal, &untouched, sizeof(untouched)));
    peer.pidfd = own;
    OK(ioctl(way, WAY_IOC_PEER, &peer));
    CHECK(peer.principal.id == self.id && peer.principal.acts_for == self.acts_for);

    /* The verdict: every thread descriptor, on every call, EINVAL. */
    int bad = 0;
    for (int by = 0; by < CALLS; ++by)
        for (int s = 0; s < SHAPES; ++s)
            if (seen[by][s] != EINVAL) {
                printf("WAY-CONSENT FAILED %s: %s answers the thread descriptor %s "
                       "errno=%d, documented EINVAL (%d)\n",
                       name, call[by], shape[s], seen[by][s], EINVAL);
                bad = 1;
            }
    if (wrote) {
        printf("WAY-CONSENT FAILED %s: WAY_IOC_PEER wrote an answer for a thread "
               "descriptor (mask %#x)\n", name, wrote);
        bad = 1;
    }
    fflush(stdout);
    if (bad) _exit(1);

    park_end(&second);
    OK(close(hold[1])); reap(other);
    for (int s = 0; s < SHAPES; ++s) close(tfd[s]);
    close(own); close(stranger); close(way); close(up[0]);
}

static void audit_answers(void)
{
    struct way_consent_issue r = request();
    unsigned long long n = calls();
    fail_audit(1);
    ERR(ioctl(fd, WAY_CONSENT_IOC_ISSUE, &r), EIO);
    CHECK(calls() == n + 1);
    struct way_consent_list l;
    OK(ioctl(fd, WAY_CONSENT_IOC_LIST, &l)); CHECK(l.count == 0);
    fail_audit(0);
    uint32_t id = issue(60000);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_ISSUED, 0, WAY_CONSENT_ISSUED) == 1);
    n = calls(); fail_audit(1);
    ERR(show(id), EIO); CHECK(calls() == n + 1);
    CHECK(outcome(id).state == WAY_CONSENT_ISSUED);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_SHOWN, 0, WAY_CONSENT_SHOWN) == 0);
    fail_audit(0); OK(show(id));
    CHECK(event_count(id, WAY_AUDIT_CONSENT_SHOWN, 0, WAY_CONSENT_SHOWN) == 1);
    n = calls(); fail_audit(1);
    ERR(answer(id, WAY_CONSENT_APPROVE), EIO); CHECK(calls() == n + 1);
    CHECK(outcome(id).state == WAY_CONSENT_SHOWN);
    CHECK(!memcmp(outcome(id).token, (unsigned char[16]){0}, 16));
    fail_audit(0); OK(answer(id, WAY_CONSENT_APPROVE));
    CHECK(event_count(id, WAY_AUDIT_CONSENT_APPROVED, 0, WAY_CONSENT_APPROVED) == 1);
    uint32_t no = issue(60000); OK(show(no));
    n = calls(); fail_audit(1);
    ERR(answer(no, WAY_CONSENT_DENY), EIO); CHECK(calls() == n + 1);
    CHECK(outcome(no).state == WAY_CONSENT_SHOWN);
    fail_audit(0); OK(answer(no, WAY_CONSENT_DENY));
    CHECK(event_count(no, WAY_AUDIT_CONSENT_DENIED, 0, WAY_CONSENT_DENIED) == 1);
}
static void audit_redeem(void)
{
    uint32_t id = approve();
    struct way_consent_redeem r = redemption(id);
    unsigned long long n = calls(); fail_audit(1);
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EIO); CHECK(calls() == n + 1);
    CHECK(outcome(id).state == WAY_CONSENT_APPROVED);
    fail_audit(0); OK(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r));
    CHECK(event_count(id, WAY_AUDIT_CONSENT_REDEEMED, 0, WAY_CONSENT_REDEEMED) == 1);
    id = approve(); r = redemption(id); r.hash[0] ^= 1;
    n = calls(); fail_audit(1);
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EIO); CHECK(calls() == n + 1);
    CHECK(outcome(id).state == WAY_CONSENT_APPROVED);
    fail_audit(0); ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EBADMSG);
    CHECK(outcome(id).state == WAY_CONSENT_WITHDRAWN);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_REDEEM_REFUSED, -EBADMSG, WAY_CONSENT_WITHDRAWN) == 1);
    id = approve(); n = calls(); fail_audit(1);
    ERR(withdraw(id), EIO); CHECK(calls() == n + 1);
    CHECK(outcome(id).state == WAY_CONSENT_APPROVED);
    fail_audit(0); OK(withdraw(id));
    CHECK(event_count(id, WAY_AUDIT_CONSENT_WITHDRAWN, 0, WAY_CONSENT_WITHDRAWN) == 1);
}
static void audit_expiry(void)
{
    uint32_t id = issue(5000);
    unsigned long long n = calls();
    fail_audit(1); pause_ms(5300);
    CHECK(calls() > n);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_EXPIRED, 0, WAY_CONSENT_EXPIRED) == 0);
    struct way_consent_poll p = { .ticket = id };
    ERR(ioctl(fd, WAY_CONSENT_IOC_POLL, &p), EIO);
    fail_audit(0); pause_ms(1100);
    /* No consent call has triggered expiry since the chain recovered. */
    CHECK(event_count(id, WAY_AUDIT_CONSENT_EXPIRED, 0, WAY_CONSENT_EXPIRED) == 1);
    CHECK(outcome(id).state == WAY_CONSENT_EXPIRED);
}
static void audit_close(void)
{
    uint32_t id = approve();
    struct way_consent_redeem r = redemption(id);
    int observer = open("/dev/way-consent", O_RDWR); OK(observer);
    fail_audit(1); OK(close(fd)); fd = observer;
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EIO);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_WITHDRAWN, 0, WAY_CONSENT_WITHDRAWN) == 0);
    fail_audit(0);
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), ENOENT);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_WITHDRAWN, 0, WAY_CONSENT_WITHDRAWN) == 1);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_REDEEMED, 0, WAY_CONSENT_REDEEMED) == 0);
}
static void audit_throttle(void)
{
    uint32_t id = approve();
    struct way_consent_redeem r = redemption(id);
    int audit = wa_open(); OK(audit);
    struct way_audit_emit e = { .len = 1, .payload = { 'x' } };
    unsigned emitted = 0;
    while (ioctl(audit, WAY_IOC_AUDIT_EMIT, &e) == 0) {
        CHECK(++emitted < 1000);
    }
    CHECK(errno == EAGAIN && emitted > 0);
    ERR(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r), EAGAIN);
    CHECK(outcome(id).state == WAY_CONSENT_APPROVED);
    CHECK(event_count(id, WAY_AUDIT_CONSENT_REDEEMED, 0, WAY_CONSENT_REDEEMED) == 0);
    pause_ms(250);
    OK(ioctl(fd, WAY_CONSENT_IOC_REDEEM, &r));
    CHECK(event_count(id, WAY_AUDIT_CONSENT_REDEEMED, 0, WAY_CONSENT_REDEEMED) == 1);
    close(audit);
}
struct test { const char *name; void (*run)(void); };
static const struct test normal[] = {
    {"lifecycle_and_concurrent_single_use", lifecycle},
    {"verb_hash_secret_binding", binding},
    {"identity_and_current_rights", identity_rights},
    {"per_user_wait_and_rate", limits},
    {"deny_withdraw_last_close", endings},
    {"expiry_waiting_and_approved", expiry},
    {"malformed_and_nonroot", malformed},
    {"delegated_peer_descriptors", delegated},
    {"thread_descriptors_refused", thread_descriptors},
    {"nonroot_uids_show_answer_refused_and_audited", nonroot_uids_cannot_present},
};
static const struct test audited[] = {
    {"audit_before_issue_show_answers", audit_answers},
    {"audit_before_redeem_burn_withdraw", audit_redeem},
    {"audit_before_autonomous_expiry", audit_expiry},
    {"close_failure_blocks_approval", audit_close},
    {"real_chain_throttling_blocks_transition", audit_throttle},
};
int main(int argc, char **argv)
{
    CHECK(argc == 2);
    const int audit = !strcmp(argv[1], "audit");
    const struct test *tests = audit ? audited : normal;
    size_t count = audit ? sizeof(audited)/sizeof(*audited) : sizeof(normal)/sizeof(*normal);
    for (size_t i = 0; i < count; ++i) {
        name = tests[i].name;
        pid_t p = fork(); OK(p);
        if (!p) {
            alarm(40);
            /* The kernel keeps the issue rate of eight users, three tickets
             * a minute each: a ninth scenario asks as the first one's user,
             * and the two of them issue two tickets between them.
             */
            OK(setresuid(1000 + i % 8, 0, 0));
            fd = open("/dev/way-consent", O_RDWR); OK(fd);
            tests[i].run();
            OK(close(fd));
            _exit(0);
        }
        reap(p);
        printf("WAY-CONSENT ok %s\n", name); fflush(stdout);
    }
    int audit_fd = wa_open(); OK(audit_fd);
    struct wa_view view; struct wa_report report;
    OK(wa_load(audit_fd, &view)); wa_check(&view, &report);
    CHECK(report.chain_ok && report.anchor_ok);
    printf("WAY-CONSENT ok real_chain_hashes (%zu records)\n", view.count);
    wa_free(&view); close(audit_fd);
    printf("WAY-CONSENT %zu tests, 0 failed\n", count);
    return 0;
}
