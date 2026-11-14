/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WAY_AGENT_CONFINE_H
#define WAY_AGENT_CONFINE_H
#include <linux/landlock.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static void way_confine_allow(int rules, const char *path, uint64_t access)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) fail(path);
    struct landlock_path_beneath_attr rule = { .allowed_access = access,
                                              .parent_fd = fd };
    if (syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH,
                &rule, 0)) fail("landlock_add_rule");
    close(fd);
}
static void way_agent_confine(void)
{
    /* Require pathname UNIX socket mediation and UDP mediation. */
    if (syscall(SYS_landlock_create_ruleset, NULL, 0,
                LANDLOCK_CREATE_RULESET_VERSION) < 10) {
        errno = ENOTSUP;
        fail("Landlock ABI 10 required");
    }
    struct landlock_ruleset_attr rules = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,
        .handled_access_net = (LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP << 1) - 1,
        .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
    };
    int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof rules, 0);
    if (fd < 0) fail("landlock_create_ruleset");
    uint64_t read = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    way_confine_allow(fd, "/usr/lib/way-w1", read | LANDLOCK_ACCESS_FS_EXECUTE);
    way_confine_allow(fd, "/proc", read);
    way_confine_allow(fd, "/dev/way", LANDLOCK_ACCESS_FS_READ_FILE |
                      LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV);
    way_confine_allow(fd, "/dev/way-consent", LANDLOCK_ACCESS_FS_READ_FILE |
                      LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV);
    way_confine_allow(fd, "/run/way-w1/wayagent.sock", LANDLOCK_ACCESS_FS_RESOLVE_UNIX);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("no_new_privs");
    if (syscall(SYS_landlock_restrict_self, fd, 0)) fail("landlock_restrict_self");
    close(fd);
}
#endif
