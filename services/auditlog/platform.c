/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Linux ABI glue; journal, collection and verification policy live in Rust. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <sys/prctl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(struct way_audit_status) == 192, "status ABI");
_Static_assert(sizeof(struct way_audit_entry) == 352, "entry ABI");
static volatile sig_atomic_t stopped;
static void stop(int sig) { (void)sig; stopped = 1; }
int al_stopped(void) { return stopped; }
int al_signals(void)
{
    struct sigaction sa = { .sa_handler = stop };
    sigemptyset(&sa.sa_mask);
    return sigaction(SIGTERM, &sa, NULL) || sigaction(SIGINT, &sa, NULL) ? -errno : 0;
}
int al_lock(int fd)
{
    const struct timespec pause = { .tv_nsec = 1000000 };
    /* A verifier briefly holds LOCK_SH while probing for the collector. */
    for (int attempt = 0; attempt < 100; attempt++) {
        if (!flock(fd, LOCK_EX | LOCK_NB)) return 0;
        if (errno != EWOULDBLOCK) return -errno;
        nanosleep(&pause, NULL);
    }
    return -EWOULDBLOCK;
}
int al_collector_running(int fd)
{
    if (flock(fd, LOCK_SH | LOCK_NB))
        return errno == EWOULDBLOCK ? 1 : -errno;
    if (flock(fd, LOCK_UN)) return -errno;
    return 0;
}
int al_lock_wait(int fd) { return flock(fd, LOCK_EX) ? -errno : 0; }
int al_open_enrolment(const char *path, int writable)
{
    int fd = open(path, (writable ? O_RDWR : O_RDONLY) |
                  O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}
int al_drop(uint64_t keep)
{
    struct { struct lsm_ctx ctx; struct way_op op; } b = {
        .ctx = { .id = LSM_ID_WAY, .ctx_len = sizeof(struct way_op) },
        .op = { .op = WAY_OP_DROP, .rights = keep },
    };
    b.ctx.len = sizeof b;
    if (syscall(__NR_lsm_set_self_attr, LSM_ATTR_CURRENT, &b, sizeof b, 0)) return -errno;
    int pidfd = syscall(SYS_pidfd_open, getpid(), 0);
    if (pidfd < 0) return -errno;
    int fd = open("/dev/way", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { int e = errno; close(pidfd); return -e; }
    struct way_peer p = { .pidfd = pidfd };
    int rc = ioctl(fd, WAY_IOC_PEER, &p) ? -errno : 0;
    close(fd); close(pidfd);
    return rc ? rc : p.principal.rights == keep && !p.principal.flags ? 0 : -EPERM;
}
/* The unit grants CAP_AUDIT_WRITE for the boot-link helper only. The
 * collector gives it up for good before it reads anything: without
 * CAP_SETPCAP the bounding set stays, but NoNewPrivileges and a non-root
 * account mean a cleared permitted set cannot be refilled. */
int al_drop_audit_write(void)
{
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct d[2];
    const unsigned word = CAP_AUDIT_WRITE / 32;
    const uint32_t bit = 1u << (CAP_AUDIT_WRITE % 32);

    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, CAP_AUDIT_WRITE, 0, 0)) return -errno;
    if (syscall(SYS_capget, &h, d)) return -errno;
    d[word].effective &= ~bit;
    d[word].permitted &= ~bit;
    d[word].inheritable &= ~bit;
    if (syscall(SYS_capset, &h, d)) return -errno;
    if (syscall(SYS_capget, &h, d)) return -errno;
    if ((d[word].effective | d[word].permitted | d[word].inheritable) & bit) return -EPERM;
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_AUDIT_WRITE, 0, 0) != 0) return -EPERM;
    return 0;
}
int al_status(int fd, uint8_t out[192])
{
    struct way_audit_status s = {0};
    if (ioctl(fd, WAY_IOC_AUDIT_STATUS, &s)) return -errno;
    memcpy(out, &s, sizeof s);
    return 0;
}
int al_read(int fd, uint64_t seq, uint8_t *out, uint64_t *first)
{
    struct way_audit_read r = { .seq = seq, .buf = (uintptr_t)out, .count = 64 };
    if (ioctl(fd, WAY_IOC_AUDIT_READ, &r)) return -errno;
    if (r.count > 64) return -EPROTO;
    *first = r.seq;
    return r.count;
}
int al_emit(int fd, const uint8_t *data, unsigned len)
{
    struct way_audit_emit e = { .len = len };
    if (len > sizeof e.payload) return -EINVAL;
    memcpy(e.payload, data, len);
    return ioctl(fd, WAY_IOC_AUDIT_EMIT, &e) ? -errno : 0;
}
/* PCR_Read only, based on tests/way-audit/verify/wa_tpm.c. No TPM write
 * command is exposed here. This is called only inside the guest. */
int al_pcr(unsigned pcr, uint8_t value[32])
{
    uint8_t cmd[20] = {0x80,1,0,0,0,20,0,0,1,0x7e,0,0,0,1,0,0x0b,3,0,0,0};
    uint8_t answer[128];
    if (pcr >= 24) return -EINVAL;
    cmd[17 + pcr / 8] = 1 << (pcr % 8);
    int fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, cmd, sizeof cmd);
    if (n == sizeof cmd) n = read(fd, answer, sizeof answer);
    int e = errno;
    close(fd);
    if (n < 0) return -e;
    if (n >= 10 && answer[0] == 0x80 && answer[1] == 1 &&
        ((uint32_t)answer[2] << 24 | (uint32_t)answer[3] << 16 |
         (uint32_t)answer[4] << 8 | answer[5]) == (uint32_t)n) {
        uint32_t code = (uint32_t)answer[6] << 24 | (uint32_t)answer[7] << 16 |
                        (uint32_t)answer[8] << 8 | answer[9];
        if (code == 0x908 || code == 0x90a || code == 0x922) return -EAGAIN;
        if (code) return -EIO;
    }
    if (n != 62 || answer[0] != 0x80 || answer[1] != 1 ||
        memcmp(answer + 2, (uint8_t[]){0,0,0,62,0,0,0,0}, 8) ||
        memcmp(answer + 14, cmd + 10, 10) ||
        memcmp(answer + 24, (uint8_t[]){0,0,0,1,0,32}, 6)) return -EPROTO;
    memcpy(value, answer + 30, 32);
    return 0;
}
