/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * One raw request to the consent plane from whatever process this is: the
 * way a stranger, or a program that is not the nominated prompt, would try.
 * Prints the plane's status.
 *
 *   t_rawcall next <after> | approve <task> | reject <task> | cancel <task>
 *   t_rawcall poll <task> | begin <task> <corr> | done <task> <result>
 *   t_rawcall nominate <pid> | session <uid> <serial>
 */
#define _GNU_SOURCE
#include "../../../services/consent/agentd_consent.h"
#include "../../../services/compat/way_ipc.h"
#include "../../../services/compat/way_proc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    uint8_t req[64], reply[512];
    uint32_t len = 4, a = argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 10) : 0;
    uint32_t b = argc > 3 ? (uint32_t)strtol(argv[3], NULL, 10) : 0;
    int32_t verb = -1, status;
    int attach = -1;
    const char *what = argc > 1 ? argv[1] : "";

    memset(req, 0, sizeof req);
    if (!strcmp(what, "next")) verb = AGENTD_CONSENT_NEXT;
    else if (!strcmp(what, "approve")) verb = AGENTD_TASK_APPROVE;
    else if (!strcmp(what, "reject")) verb = AGENTD_TASK_REJECT;
    else if (!strcmp(what, "cancel")) verb = AGENTD_TASK_CANCEL;
    else if (!strcmp(what, "poll")) verb = AGENTD_CONSENT_POLL;
    if (verb >= 0) {
        memcpy(req + 4, &a, 4);
        len = 8;
    } else if (!strcmp(what, "begin")) {
        consent_begin_req_t r = { a, b, 0 };
        verb = AGENTD_CONSENT_BEGIN;
        memcpy(req + 4, &r, sizeof r);
        len = 4 + sizeof r;
    } else if (!strcmp(what, "done")) {
        consent_done_req_t r = { a, (int32_t)b };
        verb = AGENTD_CONSENT_DONE;
        memcpy(req + 4, &r, sizeof r);
        len = 4 + sizeof r;
    } else if (!strcmp(what, "nominate")) {
        verb = AGENTD_CONSENT_NOMINATE;
        memcpy(req + 4, &a, 4);
        len = 8;
        attach = a ? (int)syscall(SYS_pidfd_open, (pid_t)a, 0) : -1;
    } else if (!strcmp(what, "session")) {
        agentd_session_update_t r = { 1, a, (uint32_t)getpid(), 0, b };
        verb = AGENTD_SESSION_UPDATE;
        memcpy(req + 4, &r, sizeof r);
        len = 4 + sizeof r;
        attach = way_proc_self();
    } else {
        fprintf(stderr, "t_rawcall: unknown request\n");
        return 2;
    }
    memcpy(req, &verb, 4);
    int64_t n = way_call(AGENTD_ENDPOINT, req, len, reply, sizeof reply, attach);
    if (n < 4) {
        printf("status=unreachable(%lld)\n", (long long)n);
        return 1;
    }
    memcpy(&status, reply, 4);
    printf("status=%d\n", status);
    return 0;
}
