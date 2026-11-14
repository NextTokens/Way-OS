/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "../compat/way_kernel.h"
#include "../compat/way_proc.h"
#include <linux/landlock.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fail(const char *what)
{
    perror(what);
    exit(126);
}
static void allow(int rules, const char *path, uint64_t access)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) fail(path);
    struct landlock_path_beneath_attr rule = { .allowed_access = access,
                                              .parent_fd = fd };
    if (syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH,
                &rule, 0)) fail("landlock_add_rule");
    close(fd);
}
static void confine(void)
{
    /* Require pathname UNIX socket mediation (ABI 9) and UDP (ABI 10).
     * Failure is fatal; never silently weaken the rules on an older kernel. */
    if (syscall(SYS_landlock_create_ruleset, NULL, 0,
                LANDLOCK_CREATE_RULESET_VERSION) < 10) {
        errno = ENOTSUP;
        fail("Landlock ABI 10 required");
    }
    struct landlock_ruleset_attr rules = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,
        .handled_access_net = (LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP << 1) - 1,
        .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
    };
    int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof rules, 0);
    if (fd < 0) fail("landlock_create_ruleset");
    uint64_t read = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    allow(fd, "/usr/lib/way-w1", read | LANDLOCK_ACCESS_FS_EXECUTE);
    allow(fd, "/proc", read);
    allow(fd, "/dev/way", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                           LANDLOCK_ACCESS_FS_IOCTL_DEV);
    allow(fd, "/dev/way-consent", LANDLOCK_ACCESS_FS_READ_FILE |
             LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV);
    allow(fd, "/run/way-w1/wayagent.sock", LANDLOCK_ACCESS_FS_RESOLVE_UNIX);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("no_new_privs");
    if (syscall(SYS_landlock_restrict_self, fd, 0)) fail("landlock_restrict_self");
    close(fd);
}
int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: way-launch ROLE [--uid UID] PROGRAM [ARGS]\n"); return 2; }
    uint64_t keep;
    unsigned op = WAY_OP_DROP;
    int agent = !strcmp(argv[1], "agent");
    int program = 2;
    uid_t agent_uid = 61111;
    if (agent && argc >= 5 && !strcmp(argv[2], "--uid")) {
        char *end;
        unsigned long parsed = strtoul(argv[3], &end, 10);
        if (!argv[3][0] || *end || parsed < 1000 || parsed > 60000 || geteuid() != 0) {
            fprintf(stderr, "invalid agent uid\n");
            return 2;
        }
        agent_uid = (uid_t)parsed;
        program = 4;
    }
    if (argc <= program) return 2;
    if (!strcmp(argv[1], "plane")) keep = WAY_RIGHT_CONSENT_PRESENT | WAY_RIGHT_AUDIT_WRITE;
    else if (!strcmp(argv[1], "gate")) keep = WAY_RIGHT_CONSENT_REDEEM | WAY_RIGHT_AUDIT_WRITE;
    else if (!strcmp(argv[1], "session")) keep = WAY_RIGHT_POLICY_ADMIN | WAY_RIGHT_CONSENT_PRESENT;
    else if (!strcmp(argv[1], "presenter")) keep = WAY_RIGHT_CONSENT_PRESENT;
    else if (!strcmp(argv[1], "monitor")) keep = WAY_RIGHT_AUDIT_WRITE;
    else if (!strcmp(argv[1], "reader")) keep = WAY_RIGHT_AUDIT_READ;
    else if (!strcmp(argv[1], "ordinary")) keep = 0;
    else if (agent) { keep = WAY_RIGHT_CONSENT_ISSUE; op = WAY_OP_MINT_AGENT; }
    else { fprintf(stderr, "unknown role\n"); return 2; }
    /* Never pass inherited descriptors, privileges, or governance authority
     * from the launcher to an agent. systemd supplies cgroup membership. */
    if (syscall(SYS_close_range, 3u, ~0u, 0)) fail("close_range");
    if (agent) {
        if (setgroups(0, NULL) || setresgid(61111, 61111, 61111) ||
            setresuid(agent_uid, agent_uid, agent_uid)) fail("agent uid");
    }
    int rc = way_kernel_set(op, keep);
    if (rc) { errno = -rc; fail("Way principal"); }
    struct way_principal p;
    rc = way_kernel_self(&p);
    if (rc || p.rights != keep) { errno = EPERM; fail("role rights"); }
    if (agent) confine();
    execv(argv[program], &argv[program]);
    fail("exec");
}
