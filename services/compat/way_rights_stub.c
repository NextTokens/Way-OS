/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The stand-in behind way_rights.h.  It protects nothing: any process can
 * start another with any environment.  It exists so that the ported services
 * run, and so that a test can say which process holds which right, until the
 * kernel's security module answers these questions.
 *
 * Rights: the comma-separated names in WAY_STUB_RIGHTS, read from the
 * environment the process was started with (/proc/<pid>/environ).  Like the
 * rights the module will keep, they pass to children and a parent can start a
 * child with fewer.  A process without the variable holds none.
 *
 * Policy: allow, except for the domains the agent's own WAY_STUB_POLICY_DENY
 * lists (deny) or WAY_STUB_POLICY_APPROVE lists (only with approval).
 *
 * Read permission: owner, group and other bits against the peer's uid and
 * primary gid, refusing where it cannot be sure.
 */
#define _GNU_SOURCE
#include "way_rights.h"
#include "way_proc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static const struct {
    const char *name;
    uint32_t    bit;
} right_names[] = {
    { "process",  WAY_SVC_RIGHT_PROCESS },
    { "ipc",      WAY_SVC_RIGHT_IPC },
    { "ai",       WAY_SVC_RIGHT_AI },
    { "net",      WAY_SVC_RIGHT_NET },
    { "fs",       WAY_SVC_RIGHT_FS },
    { "agent",    WAY_SVC_RIGHT_AGENT },
    { "session",  WAY_SVC_RIGHT_SESSION },
    { "nominate", WAY_SVC_RIGHT_NOMINATE },
};

/* 1 when the comma-separated `list` holds exactly `word`. */
static int list_has(const char *list, const char *word, size_t word_len)
{
    while (list && *list) {
        const char *end = strchr(list, ',');
        size_t n = end ? (size_t)(end - list) : strlen(list);
        if (n == word_len && memcmp(list, word, n) == 0)
            return 1;
        list = end ? end + 1 : NULL;
    }
    return 0;
}

static uint32_t parse_rights(const char *list)
{
    uint32_t rights = 0;
    for (size_t i = 0; i < sizeof right_names / sizeof right_names[0]; i++)
        if (list_has(list, right_names[i].name, strlen(right_names[i].name)))
            rights |= right_names[i].bit;
    return rights;
}

/* The value of WAY_STUB_RIGHTS in the environment pid was started with. */
static int rights_of_pid(uint32_t pid, uint32_t *rights)
{
    static const char var[] = "WAY_STUB_RIGHTS=";
    char path[48], entry[256], chunk[4096];
    size_t have = 0;
    int skipping = 0, found = 0;

    snprintf(path, sizeof path, "/proc/%u/environ", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n && !found; i++) {
            char c = chunk[i];
            if (c != '\0') {
                if (have + 1 < sizeof entry)
                    entry[have++] = c;
                else
                    skipping = 1; /* longer than any value this reads */
                continue;
            }
            entry[have] = '\0';
            if (!skipping && strncmp(entry, var, sizeof var - 1) == 0) {
                *rights = parse_rights(entry + sizeof var - 1);
                found = 1;
            }
            have = 0;
            skipping = 0;
        }
        if (found)
            break;
    }
    close(fd);
    return 0;
}

int way_rights_of(int pidfd, uint32_t *rights)
{
    way_peer_t who;
    *rights = 0;
    int rc = way_proc_of_pidfd(pidfd, &who);
    if (rc != 0)
        return rc;
    uint32_t got = 0;
    rc = who.pid ? rights_of_pid(who.pid, &got) : -ESRCH;
    /* still the same process: the pid was not handed to another meanwhile */
    if (rc == 0 && !way_proc_alive(who.pidfd))
        rc = -ESRCH;
    way_peer_close(&who);
    if (rc == 0)
        *rights = got;
    return rc;
}

int way_rights_self(uint32_t *rights)
{
    *rights = 0;
    int self = way_proc_self();
    if (self < 0)
        return self;
    int rc = way_rights_of(self, rights);
    way_proc_drop(self);
    return rc;
}

/* Only what is passed on shrinks here: the stub reads a process's rights
 * from the environment it was started with, which cannot be taken back. */
int way_rights_shrink(uint32_t keep)
{
    char list[128] = "";
    uint32_t have = 0;
    size_t at = 0;
    int rc = way_rights_self(&have);
    if (rc != 0)
        return rc;
    for (size_t i = 0; i < sizeof right_names / sizeof right_names[0]; i++) {
        if (!(have & keep & right_names[i].bit))
            continue;
        at += (size_t)snprintf(list + at, sizeof list - at, "%s%s",
                               at ? "," : "", right_names[i].name);
    }
    return setenv("WAY_STUB_RIGHTS", list, 1) == 0 ? 0 : -errno;
}

int way_policy_check(const char *domain, uint32_t risk)
{
    (void)risk;
    if (!domain || !domain[0])
        return 0;
    size_t n = strlen(domain);
    if (list_has(getenv("WAY_STUB_POLICY_DENY"), domain, n))
        return 0;
    if (list_has(getenv("WAY_STUB_POLICY_APPROVE"), domain, n))
        return -1;
    return 1;
}

int way_peer_may_read(const way_peer_t *peer, int fd)
{
    struct stat st;
    if (!peer || !peer->proc || peer->uid == WAY_ID_NOBODY ||
        fstat(fd, &st) != 0)
        return 0;
    if (peer->uid == 0)
        return 1;
    if (st.st_uid == peer->uid)
        return (st.st_mode & S_IRUSR) != 0;
    /* an access list can give one user less than the mode bits show */
    if (fgetxattr(fd, "system.posix_acl_access", NULL, 0) > 0)
        return 0;
    if (st.st_gid == peer->gid)
        return (st.st_mode & S_IRGRP) != 0;
    /* the peer's other groups are not known here: both must allow */
    return (st.st_mode & S_IRGRP) && (st.st_mode & S_IROTH);
}
