/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayagent-cli: ask the action gate for one verb and wait for the outcome.
 * A small client for tests and demonstrations; it holds no right and sends
 * no identity: the gate learns who is asking from the kernel.
 *
 *   wayagent-cli ping
 *   wayagent-cli verbs
 *   wayagent-cli ask [--budget N] [--hold] [--repoll N] <verb> [arg]
 *   wayagent-cli poll <task> <corr>
 *
 * ask prints the gate's answer.  When the gate raised a consent card it
 * prints "asked task=T corr=C" and then collects the decision, as the
 * original requester must: every 500 ms, in this same process.  --hold waits
 * for a line on standard input before it starts collecting.  --repoll asks
 * again N times after the outcome, which must not run anything again.
 *
 * Exit status: 0 the verb ran, 3 the gate refused or the action failed (its
 * status is printed), 2 the gate could not be reached or misuse.
 */
#include "wayagent.h"
#include "../compat/way_ipc.h"
#include "../compat/way_proc.h"
#ifdef WAY_KERNEL
#include "../compat/way_kernel.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef WAY_KERNEL
static int ticket_fd = -1;
#endif
#define POLL_EVERY_MS 500u
#define POLL_FOR_MS   150000u   /* past the consent plane's longest wait */

static uint32_t next_req_id(void)
{
    static uint32_t id;
    return ++id;
}

/* One exchange.  The reply's frame goes to *resp and any output that follows
 * it to `tail`.  Returns 0, or a negative errno. */
static int exchange(const void *req, uint32_t req_len,
                    wayagent_dispatch_resp_t *resp, char *tail, uint32_t cap)
{
    static uint8_t reply[WAY_MSG_MAX];
    int64_t n = way_call(WAYAGENT_ENDPOINT, req, req_len, reply, sizeof reply, -1);
    if (n < 0)
        return (int)n;
    if (n < (int64_t)sizeof *resp)
        return -5;
    memcpy(resp, reply, sizeof *resp);
    uint32_t extra = (uint32_t)n - (uint32_t)sizeof *resp;
    if (tail && cap) {
        if (extra >= cap)
            extra = cap - 1;
        memcpy(tail, reply + sizeof *resp, extra);
        tail[extra] = '\0';
    }
    return 0;
}

static void print_reply(const char *label, const wayagent_dispatch_resp_t *r,
                        const char *tail)
{
    printf("%s status=%d risk=%u audit=%u flags=0x%x\n", label, r->status,
           r->risk_class, r->audit_seq, r->hdr.flags);
    if (r->hdr.flags & WAYAGENT_REPLY_OUTPUT_FOLLOWS)
        printf("output: %s\n", tail);
    else if (r->output_len)
        printf("output: %.*s\n", WAYAGENT_OUTPUT_INLINE - 1, r->output);
    if (r->hdr.flags & WAYAGENT_REPLY_CUT_LENGTH)
        printf("cut: the output met the size bound\n");
    if (r->error_msg[0])
        printf("error: %.*s\n", WAYAGENT_ERROR_MSG_MAX - 1, r->error_msg);
}

static int transport_failed(int rc)
{
    fprintf(stderr, "wayagent-cli: the gate did not answer: %s\n", strerror(-rc));
    return 2;
}

static int poll_once(uint32_t task_id, uint32_t corr,
                     wayagent_dispatch_resp_t *resp)
{
    wayagent_consent_poll_req_t req;
    memset(&req, 0, sizeof req);
    req.hdr.version = WAYAGENT_VERSION;
    req.hdr.type = WAYAGENT_REQ_CONSENT_POLL;
    req.hdr.req_id = next_req_id();
    req.task_id = task_id;
    req.corr = corr;
#ifdef WAY_KERNEL
    if (ticket_fd >= 0) {
        int state = way_kernel_poll(ticket_fd, task_id, req.token);
        if (state < 0) return state;
    }
#endif
    return exchange(&req, sizeof req, resp, NULL, 0);
}

static int cmd_ping(void)
{
    wayagent_hdr_t req = { WAYAGENT_VERSION, WAYAGENT_REQ_PING, next_req_id(), 0, 0 };
    wayagent_dispatch_resp_t resp;
    int rc = exchange(&req, sizeof req, &resp, NULL, 0);
    if (rc != 0)
        return transport_failed(rc);
    printf("pong version=%u\n", resp.hdr.version);
    return 0;
}

static int cmd_verbs(void)
{
    static const char *const risk[] = { "OBSERVE", "MUTATE", "SYSTEM", "DESTRUCT" };
    for (uint32_t start = 0;;) {
        wayagent_hdr_t req = { WAYAGENT_VERSION, WAYAGENT_REQ_LIST_VERBS,
                               next_req_id(), 0, start };
        static uint8_t reply[WAY_MSG_MAX];
        wayagent_list_verbs_resp_t page;
        int64_t n = way_call(WAYAGENT_ENDPOINT, &req, sizeof req, reply,
                             sizeof reply, -1);
        if (n < 0)
            return transport_failed((int)n);
        if (n < (int64_t)sizeof page)
            return transport_failed(-5);
        memcpy(&page, reply, sizeof page);
        for (uint32_t i = 0; i < page.returned && i < WAYAGENT_LIST_PAGE; i++)
            printf("%-16.*s %s\n", WAYAGENT_VERB_MAX, page.names[i],
                   page.risk[i] < 4 ? risk[page.risk[i]] : "?");
        start += page.returned;
        if (!page.returned || start >= page.total_verbs)
            return 0;
    }
}

static int cmd_poll(uint32_t task_id, uint32_t corr)
{
    wayagent_dispatch_resp_t resp;
    int rc = poll_once(task_id, corr, &resp);
    if (rc != 0)
        return transport_failed(rc);
    print_reply("poll", &resp, "");
    return resp.status == WAYAGENT_OK ? 0 : 3;
}

static int cmd_ask(uint32_t budget, int hold, unsigned repoll, const char *verb,
                   const char *arg)
{
    static char tail[WAY_MSG_MAX];
    wayagent_dispatch_req_t req;
    wayagent_dispatch_resp_t resp;
    size_t arg_len = strlen(arg);

    if (strlen(verb) >= sizeof req.verb || arg_len > sizeof req.arg) {
        fprintf(stderr, "wayagent-cli: verb or argument too long\n");
        return 2;
    }
    memset(&req, 0, sizeof req);
    req.hdr.version = WAYAGENT_VERSION;
    req.hdr.type = WAYAGENT_REQ_DISPATCH;
    req.hdr.req_id = next_req_id();
    req.hdr.flags = budget & 0xFu;
    memcpy(req.verb, verb, strlen(verb));
    memcpy(req.arg, arg, arg_len);
    req.arg_len = (uint32_t)arg_len;
#ifdef WAY_KERNEL
    if (!strcmp(verb, "service.restart")) {
        struct way_consent_request request;
        int rc = way_kernel_request(&request, verb, WAYAGENT_RISK_SYSTEM,
                                     arg, arg_len);
        if (rc) return transport_failed(rc);
        ticket_fd = way_kernel_issue(&request, 120000, &req._pad[0]);
        if (ticket_fd < 0) return transport_failed(ticket_fd);
    }
#endif

    int rc = exchange(&req, sizeof req, &resp, tail, sizeof tail);
    if (rc != 0)
        return transport_failed(rc);
    if (!(resp.hdr.flags & WAYAGENT_REPLY_CONSENT_ASKED)) {
        print_reply("reply", &resp, tail);
        return resp.status == WAYAGENT_OK ? 0 : 3;
    }

    uint32_t task_id = resp.consent.task_id, corr = resp.audit_seq;
    printf("asked task=%u corr=%u\n", task_id, corr);
    if (hold) {
        char line[16];
        if (!fgets(line, sizeof line, stdin))
            line[0] = '\0';
    }
    uint64_t give_up = way_clock_ms() + POLL_FOR_MS;
    for (;;) {
        rc = poll_once(task_id, corr, &resp);
        if (rc != 0)
            return transport_failed(rc);
        if (!(resp.hdr.flags & WAYAGENT_REPLY_CONSENT_WAITING))
            break;
        if (way_clock_ms() >= give_up) {
            printf("outcome status=%d\nerror: still waiting; gave up\n",
                   WAYAGENT_ERR_TIMEOUT);
            return 3;
        }
        way_sleep_ms(POLL_EVERY_MS);
    }
    print_reply("outcome", &resp, "");
    int final = resp.status;
    for (unsigned i = 0; i < repoll; i++) {
        rc = poll_once(task_id, corr, &resp);
        if (rc != 0)
            return transport_failed(rc);
        print_reply("repoll", &resp, "");
    }
    return final == WAYAGENT_OK ? 0 : 3;
}

static int usage(void)
{
    fprintf(stderr,
            "usage: wayagent-cli ping\n"
            "       wayagent-cli verbs\n"
            "       wayagent-cli ask [--budget N] [--hold] [--repoll N] <verb> [arg]\n"
            "       wayagent-cli poll <task> <corr>\n");
    return 2;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 2 && strcmp(argv[1], "ping") == 0)
        return cmd_ping();
    if (argc >= 2 && strcmp(argv[1], "verbs") == 0)
        return cmd_verbs();
    if (argc == 4 && strcmp(argv[1], "poll") == 0)
        return cmd_poll((uint32_t)strtoul(argv[2], NULL, 10),
                        (uint32_t)strtoul(argv[3], NULL, 10));
    if (argc >= 3 && strcmp(argv[1], "ask") == 0) {
        uint32_t budget = 0;
        unsigned repoll = 0;
        int hold = 0, i = 2;
        for (; i < argc && argv[i][0] == '-' && argv[i][1] == '-'; i++) {
            if (strcmp(argv[i], "--budget") == 0 && i + 1 < argc)
                budget = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--repoll") == 0 && i + 1 < argc)
                repoll = (unsigned)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--hold") == 0)
                hold = 1;
            else
                return usage();
        }
        if (i >= argc || i + 2 < argc)
            return usage();
        return cmd_ask(budget, hold, repoll, argv[i],
                       i + 1 < argc ? argv[i + 1] : "");
    }
    return usage();
}
