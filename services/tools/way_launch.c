/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "../compat/way_kernel.h"
#include "../compat/way_proc.h"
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
#include "way_agent_confine.h"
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
    if (agent) way_agent_confine();
    execv(argv[program], &argv[program]);
    fail("exec");
}
