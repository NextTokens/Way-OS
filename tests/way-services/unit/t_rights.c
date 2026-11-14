/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The stand-in behind way_rights.h.  It is no protection; these checks pin
 * down only what the services rely on: a lookup that fails gives no rights,
 * rights pass to children and shrink, and the read check refuses when it
 * cannot be sure.  Run with WAY_STUB_RIGHTS=agent,fs,bogus.
 */
#define _GNU_SOURCE
#include "../../../services/compat/way_rights.h"
#include "../../../services/compat/way_proc.h"
#include "t_common.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_rights(char *self_path)
{
    uint32_t rights = 99;
    CHECK_EQ(way_rights_self(&rights), 0);
    /* a name nobody defined grants nothing */
    CHECK_EQ(rights, WAY_SVC_RIGHT_AGENT | WAY_SVC_RIGHT_FS);
    CHECK_EQ(way_rights_of(-1, &rights), -EBADF);
    CHECK_EQ(rights, 0);

    /* a child started after a shrink holds only what was kept, and this
     * process can ask about it through a descriptor */
    int hold[2];
    CHECK_EQ(pipe(hold), 0);
    pid_t child = fork();
    if (child == 0) {
        char *argv[] = { self_path, "child", NULL };
        close(hold[1]);
        dup2(hold[0], 0);
        if (way_rights_shrink(WAY_SVC_RIGHT_FS | WAY_SVC_RIGHT_NET) != 0)
            _exit(9);
        execv(self_path, argv);
        _exit(8);
    }
    close(hold[0]);
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    CHECK(pidfd >= 0);
    /* wait until the child has become the new program */
    for (int i = 0; i < 200; i++) {
        rights = 0;
        if (way_rights_of(pidfd, &rights) == 0 && rights == WAY_SVC_RIGHT_FS)
            break;
        way_sleep_ms(10);
    }
    CHECK_EQ(rights, WAY_SVC_RIGHT_FS);
    close(hold[1]);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status));
    CHECK_EQ(WEXITSTATUS(status), 0);
    /* a process that is gone has no rights */
    CHECK(way_rights_of(pidfd, &rights) != 0);
    CHECK_EQ(rights, 0);
    close(pidfd);
}

static void test_policy(void)
{
    unsetenv("WAY_STUB_POLICY_DENY");
    unsetenv("WAY_STUB_POLICY_APPROVE");
    CHECK_EQ(way_policy_check("fs.observe", 0), 1);
    CHECK_EQ(way_policy_check("", 0), 0);
    CHECK_EQ(way_policy_check(NULL, 0), 0);
    setenv("WAY_STUB_POLICY_DENY", "sys.observe,fs.mutate", 1);
    setenv("WAY_STUB_POLICY_APPROVE", "fs.observe", 1);
    CHECK_EQ(way_policy_check("sys.observe", 0), 0);
    CHECK_EQ(way_policy_check("fs.mutate", 2), 0);
    CHECK_EQ(way_policy_check("fs.observe", 0), -1);
    CHECK_EQ(way_policy_check("fs", 0), 1);          /* no prefix matches */
    CHECK_EQ(way_policy_check("proc.observe", 0), 1);
}

static void test_may_read(void)
{
    way_peer_t me = { (uint32_t)getpid(), (uint32_t)geteuid(),
                      (uint32_t)getegid(), 1, -1 };
    way_peer_t other = me, nobody = me, root = me, unnamed = me;
    other.uid = me.uid + 1;
    other.gid = me.gid + 1;
    nobody.uid = WAY_ID_NOBODY;
    root.uid = 0;
    unnamed.proc = 0;

    /* readable by its owner alone */
    int own = open("/proc/self/environ", O_RDONLY | O_CLOEXEC);
    CHECK(own >= 0);
    CHECK_EQ(way_peer_may_read(&me, own), 1);
    CHECK_EQ(way_peer_may_read(&other, own), 0);
    CHECK_EQ(way_peer_may_read(&nobody, own), 0);
    CHECK_EQ(way_peer_may_read(&unnamed, own), 0);
    CHECK_EQ(way_peer_may_read(&root, own), 1);
    CHECK_EQ(way_peer_may_read(NULL, own), 0);
    CHECK_EQ(way_peer_may_read(&me, -1), 0);
    close(own);

    /* readable by everyone */
    int all = open("/proc/version", O_RDONLY | O_CLOEXEC);
    CHECK(all >= 0);
    CHECK_EQ(way_peer_may_read(&other, all), 1);
    close(all);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        /* the program a shrunken parent started: report, then wait to be
         * looked at */
        uint32_t rights = 0;
        char c;
        int ok = way_rights_self(&rights) == 0 && rights == WAY_SVC_RIGHT_FS;
        while (read(0, &c, 1) > 0)
            ;
        return ok ? 0 : 1;
    }
    test_rights(argv[0]);
    test_policy();
    test_may_read();
    return t_done("rights stand-in");
}
