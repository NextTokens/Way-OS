/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A client of the broker that is not part of waylinux: it includes the
 * broker's interface header and system headers and links nothing of the
 * project's (not protocol.c's way_ask_call: that is the project's GPL helper,
 * not interface).
 *
 *   broker-client PROVIDER PROMPT    one synchronous answer
 *
 * Prints "answer status=<n> version=<v> provenance=<p> text=..." and exits 0
 * on WAYLLM_OK.
 */
#include "protocol.h"
#include "transport.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static way_ask_request q;
static way_ask_response r;

int main(int argc, char **argv)
{
    if (argc != 3 || strlen(argv[1]) >= sizeof q.provider || !argv[2][0] ||
        strlen(argv[2]) > WAY_ASK_PROMPT_MAX) {
        fprintf(stderr, "usage: broker-client PROVIDER PROMPT\n");
        return 2;
    }
    struct timespec now;
    clock_gettime(CLOCK_BOOTTIME, &now);
    q.version = WAY_ASK_VERSION;
    q.type = WAY_ASK_INVOKE;
    q.req_id = 7;
    q.deadline_ms = (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u + 5000u;
    q.max_tokens = 64;
    q.prompt_len = (uint32_t)strlen(argv[2]);
    memcpy(q.provider, argv[1], strlen(argv[1]));
    memcpy(q.prompt, argv[2], q.prompt_len);
    ssize_t n = wl_call(WAY_ASK_BROKER_ENDPOINT, &q, WAY_ASK_REQUEST_HEAD + q.prompt_len,
                        &r, sizeof r, -1, 10000);
    if (n < (ssize_t)WAY_ASK_RESPONSE_HEAD) {
        printf("answer transport=%zd\n", n);
        return 1;
    }
    r.error[sizeof r.error - 1] = 0;
    printf("answer status=%d version=%u provenance=%u error=\"%s\" text=\"%.*s\"\n",
           (int)r.status, (unsigned)r.version, (unsigned)r.provenance, r.error,
           (int)(r.text_len < 60 ? r.text_len : 60), r.text);
    return r.status != WAYLLM_OK;
}
