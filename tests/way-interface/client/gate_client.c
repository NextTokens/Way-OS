/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A client of the action gate that is not part of waylinux: it includes the
 * gate's interface header and system headers, links nothing of the project's,
 * and speaks the wire as that header describes it.
 *
 *   gate-client ping
 *   gate-client list
 *   gate-client observe VERB ARG     one DISPATCH with an observe-only budget
 *
 * Prints one line "<request> status=<n> version=<v> ..." per request, with the
 * gate's error text when it refused.  Exit 0 when every reply was WAYAGENT_OK.
 */
#include "wayagent.h"
#include "transport.h"

#include <stdio.h>
#include <string.h>

static unsigned char reply[4096];

static int show(const char *what, ssize_t n)
{
    if (n < (ssize_t)sizeof(wayagent_dispatch_resp_t)) {
        printf("%s transport=%zd\n", what, n);
        return 1;
    }
    wayagent_dispatch_resp_t r;
    memcpy(&r, reply, sizeof r);
    r.error_msg[sizeof r.error_msg - 1] = 0;
    r.output[sizeof r.output - 1] = 0;
    printf("%s status=%d version=%u type=0x%x error=\"%s\" output=\"%s\"\n", what,
           (int)r.status, (unsigned)r.hdr.version, (unsigned)r.hdr.type, r.error_msg,
           r.output);
    return r.status != WAYAGENT_OK;
}

int main(int argc, char **argv)
{
    printf("client wire version=%u\n", (unsigned)WAYAGENT_VERSION);
    if (argc >= 2 && !strcmp(argv[1], "ping")) {
        wayagent_hdr_t q = { WAYAGENT_VERSION, WAYAGENT_REQ_PING, 1, 0, 0 };
        return show("ping", wl_call(WAYAGENT_ENDPOINT, &q, sizeof q, reply, sizeof reply, -1, 5000));
    }
    if (argc >= 2 && !strcmp(argv[1], "list")) {
        wayagent_hdr_t q = { WAYAGENT_VERSION, WAYAGENT_REQ_LIST_VERBS, 2, 0, 0 };
        ssize_t n = wl_call(WAYAGENT_ENDPOINT, &q, sizeof q, reply, sizeof reply, -1, 5000);
        if (n < (ssize_t)sizeof(wayagent_list_verbs_resp_t))
            return show("list", n);
        wayagent_list_verbs_resp_t r;
        memcpy(&r, reply, sizeof r);
        if (r.status != WAYAGENT_OK)  /* a refusal is a dispatch frame */
            return show("list", n);
        printf("list status=%d version=%u total=%u returned=%u first=\"%.*s\"\n", (int)r.status,
               (unsigned)r.hdr.version, (unsigned)r.total_verbs, (unsigned)r.returned,
               (int)WAYAGENT_VERB_MAX, r.returned ? r.names[0] : "");
        return r.status != WAYAGENT_OK;
    }
    if (argc == 4 && !strcmp(argv[1], "observe")) {
        wayagent_dispatch_req_t q;
        memset(&q, 0, sizeof q);
        q.hdr.version = WAYAGENT_VERSION;
        q.hdr.type = WAYAGENT_REQ_DISPATCH;
        q.hdr.req_id = 3;
        q.hdr.flags = WAYAGENT_RISK_OBSERVE;  /* the budget: observe only */
        size_t vl = strlen(argv[2]), al = strlen(argv[3]);
        if (vl >= sizeof q.verb || al > sizeof q.arg)
            return 2;
        memcpy(q.verb, argv[2], vl);
        memcpy(q.arg, argv[3], al);
        q.arg_len = (uint32_t)al;
        return show("observe", wl_call(WAYAGENT_ENDPOINT, &q, sizeof q, reply, sizeof reply, -1, 10000));
    }
    fprintf(stderr, "usage: gate-client ping | list | observe VERB ARG\n");
    return 2;
}
