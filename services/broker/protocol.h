/* SPDX-License-Identifier: Apache-2.0 */
/* Linux adaptation of userland/libc/include/wayos/wayllm_broker.h,
 * userland/servers/wayagent/planner.c and waysh/waysh.c at a581659e.
 * Version 3 deliberately cannot be mistaken for the old port-message ABI.
 * Interface header, Apache-2.0 (decision 12 of docs/DECISIONS.md): the WAYLLM_*
 * names and values come from the Apache-2.0 wayllm_broker.h (NOTICE), the rest
 * is new.  The four functions declared at the end are not interface: they are
 * implemented in the GPL-3.0-or-later protocol.c; a client writes its own call
 * (the transport is in docs/interfaces/way-services.md). */
#ifndef WAY_ASK_PROTOCOL_H
#define WAY_ASK_PROTOCOL_H
#include <stdint.h>
#include <stddef.h>
#define WAY_ASK_VERSION 3u
#define WAY_ASK_INVOKE 0x11u
#define WAY_ASK_PROMPT_MAX 3072u
#define WAY_ASK_ANSWER_MAX 1023u
#define WAY_ASK_WAIT_MS 30000u
#define WAY_ASK_DECODE_MS 27000u
#define WAYLLM_TEMPERATURE_Q8_MAX 256u
#define WAY_ASK_BRIEF 1u
#define WAY_ASK_COMMAND_REQUEST 2u
#define WAY_ASK_CUT_LENGTH 1u
#define WAY_ASK_MOCK 1u
#define WAY_ASK_MODEL 2u
#define WAY_ASK_LOCAL_FACT 3u
#define WAY_ASK_COMMAND_READY 4u
/* The original typed errors keep their numbers. Transport failures are refined. */
enum {
    WAYLLM_OK = 0, WAYLLM_ERR_BAD_REQUEST = -1, WAYLLM_ERR_PROVIDER = -2,
    WAYLLM_ERR_NO_PROVIDER = -3, WAYLLM_ERR_QUOTA_EXCEEDED = -4,
    WAYLLM_ERR_NO_KEY = -5, WAYLLM_ERR_TIMEOUT = -6, WAYLLM_ERR_INTERNAL = -7,
    WAYLLM_ERR_PERM = -8, WAYLLM_ERR_DENIED = -11,
    WAYLLM_ERR_TLS = -18, WAYLLM_ERR_JSON = -19, WAYLLM_ERR_OVERSIZE = -20,
    WAYLLM_ERR_NOT_CONFIGURED = -21
};
typedef struct {
    uint16_t version, type;
    uint32_t req_id;
    uint64_t deadline_ms; /* CLOCK_BOOTTIME, includes every queue; never extended */
    uint32_t max_tokens, temperature_q8, flags, prompt_len;
    char provider[16], model[48];
    char prompt[WAY_ASK_PROMPT_MAX]; /* exact prompt_len bytes follow the header */
} way_ask_request;
typedef struct {
    uint16_t version, type;
    uint32_t req_id;
    int32_t status;
    uint32_t flags, provenance, text_len;
    char provider[16], model[48], error[64];
    char text[WAY_ASK_ANSWER_MAX + 1];
} way_ask_response;
#define WAY_ASK_REQUEST_HEAD offsetof(way_ask_request, prompt)
#define WAY_ASK_RESPONSE_HEAD offsetof(way_ask_response, text)
_Static_assert(sizeof(way_ask_request) <= 4096, "request fits shim");
_Static_assert(sizeof(way_ask_response) <= 4096, "answer fits shim");
void way_ask_error(way_ask_response *r, int status, const char *why);
int way_ask_valid(const way_ask_request *q, unsigned len);
int way_ask_response_valid(const way_ask_request *q, const way_ask_response *r, int len);
int way_ask_call(const char *endpoint, const way_ask_request *q,
                 way_ask_response *r, int attached);
/* The endpoints that speak this protocol (way-services.md): the broker itself, and the answer
 * route in front of it. */
#define WAY_ASK_BROKER_ENDPOINT "wayllm-broker"
#define WAY_ASK_ROUTE_ENDPOINT "way-ask"
#endif
