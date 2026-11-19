/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayagent wire protocol: the agent action gate.
 *
 * Origin: userland/libc/include/wayos/wayagent.h of the old WayOS tree at
 * commit a581659e.  Request and reply numbers, status codes, risk classes
 * and the 240-byte frames are the old ones.  Those names, numbers, bounds and
 * the frame layout are the portions that keep their Apache-2.0 origin (see
 * NOTICE); the comments and the changes listed below are this project's.
 *
 * The gate is the boundary between a proposed action and the system.  Callers
 * speak verbs from a fixed registry; the gate checks its own rights, the
 * caller's risk budget, who is asking, policy, and consent where the verb's
 * risk class calls for it, then runs the handler and records every decision.
 * A finite set of verbs with declared effects is what lets policy be read by
 * people and lets the audit chain say "agent X restarted service Y".
 *
 * Changed in the port:
 *   - Output longer than the frame's 79 inline bytes follows the frame in the
 *     same message (WAYAGENT_REPLY_OUTPUT_FOLLOWS) instead of being spilled
 *     to a file whose path was returned; the 256-byte message that forced
 *     the file was the old kernel's.  The `output_file` bytes are reserved.
 *   - Request types that belong to parts not carried yet (runbooks, tools,
 *     the natural-language route, reload, shutdown) keep their numbers and
 *     are answered with WAYAGENT_ERR_BAD_REQUEST.
 */
#ifndef WAY_WAYAGENT_H
#define WAY_WAYAGENT_H

#include <stdint.h>

#define WAYAGENT_ENDPOINT         "wayagent"
#ifdef WAY_KERNEL
#define WAYAGENT_VERSION          2u /* DISPATCH._pad[0] = ticket; POLL has token */
#else
#define WAYAGENT_VERSION          1u
#endif

#define WAYAGENT_VERB_MAX         32     /* verb name length cap */
#define WAYAGENT_ARG_MAX          160    /* inline arg payload */
#define WAYAGENT_PATH_MAX         64
#define WAYAGENT_ERROR_MSG_MAX    64

/* Request types. */
enum {
    WAYAGENT_REQ_PING        = 0x10,
    WAYAGENT_REQ_LIST_VERBS  = 0x11,   /* enumerate verbs the gate offers */
    WAYAGENT_REQ_DISPATCH    = 0x12,   /* run one verb */
    WAYAGENT_REQ_RUN_BOOK    = 0x13,   /* not carried */
    WAYAGENT_REQ_LIST_BOOKS  = 0x14,   /* not carried */
    WAYAGENT_REQ_RELOAD      = 0x15,   /* not carried */
    WAYAGENT_REQ_LIST_TOOLS  = 0x16,   /* not carried */
    WAYAGENT_REQ_CALL_TOOL   = 0x17,   /* not carried */
    WAYAGENT_REQ_RELOAD_TOOLS= 0x18,   /* not carried */
    WAYAGENT_REQ_DISPATCH_NL = 0x19,   /* not carried */
    WAYAGENT_REQ_CONSENT_POLL = 0x1A,  /* same live asker collects one decision */
    WAYAGENT_REQ_SHUTDOWN    = 0x1F,   /* not carried */
};

/* Status codes. */
enum {
    WAYAGENT_OK              =  0,
    WAYAGENT_ERR_BAD_REQUEST = -1,
    WAYAGENT_ERR_UNKNOWN_VERB= -2,
    WAYAGENT_ERR_CAP_DENIED  = -3,
    WAYAGENT_ERR_POLICY_DENY = -4,
    WAYAGENT_ERR_NEEDS_CONFIRM = -5,    /* verb requires user-side confirm */
    WAYAGENT_ERR_DISPATCH    = -6,      /* the underlying operation failed */
    WAYAGENT_ERR_TIMEOUT     = -7,
    WAYAGENT_ERR_INTERNAL    = -8,
    WAYAGENT_ERR_NO_RUNBOOK  = -9,
    WAYAGENT_ERR_PLANNER_REFUSED = -10,
    WAYAGENT_ERR_CONSENT_DENIED = -11,
    WAYAGENT_ERR_CONSENT_BUSY = -12,
    WAYAGENT_ERR_CONSENT_UNAVAILABLE = -13,
    WAYAGENT_ERR_DISABLED = -14,       /* the owner's explicit setup answer */
};

/* Risk classes: drive the per-verb confirmation policy. */
enum {
    WAYAGENT_RISK_OBSERVE = 0,   /* read-only, no side effects */
    WAYAGENT_RISK_MUTATE  = 1,   /* writes user data */
    WAYAGENT_RISK_SYSTEM  = 2,   /* writes system files / changes services */
    WAYAGENT_RISK_DESTRUCT= 3,   /* irreversible */
};

/* Common 16-byte header.  A request's low four flag bits are the risk budget
 * its caller allows: 0 observe only, 3 destructive allowed.  The budget is
 * never approval; it is one more thing that can refuse. */
typedef struct {
    uint16_t version;
    uint16_t type;
    uint32_t req_id;
    uint32_t flags;
    uint32_t reserved;  /* replies: WAYAGENT_PROVENANCE_*; LIST_VERBS request: start index */
} wayagent_hdr_t;

/* Reply flags.  ASKED: a consent card was raised and `consent.task_id` and
 * `audit_seq` (the card's correlation) name it; WAYAGENT_OK then means
 * "waiting for approval", not "done".  WAITING: the card is still undecided.
 * OUTPUT_FOLLOWS: `output_len` bytes of output follow the 240-byte frame.
 * CUT_LENGTH rides beside the output and never inside it. */
#define WAYAGENT_REPLY_CUT_LENGTH       (1u << 16)  /* the output met a size bound: it is not all there is */
#define WAYAGENT_REPLY_CONSENT_ASKED    (1u << 24)
#define WAYAGENT_REPLY_CONSENT_WAITING  (1u << 25)
#define WAYAGENT_REPLY_OUTPUT_FOLLOWS   (1u << 26)

enum {
    WAYAGENT_PROVENANCE_MODEL     = 1, /* a model proposed the action */
    WAYAGENT_PROVENANCE_HEURISTIC = 2, /* a deterministic planner did */
    WAYAGENT_PROVENANCE_BUILTIN   = 3, /* an explicit verb request */
    WAYAGENT_PROVENANCE_MOCK      = 4,
};

static inline const char *wayagent_provenance_name(uint32_t provenance)
{
    switch (provenance) {
    case WAYAGENT_PROVENANCE_MODEL:     return "MODEL";
    case WAYAGENT_PROVENANCE_HEURISTIC: return "HEURISTIC";
    case WAYAGENT_PROVENANCE_BUILTIN:   return "BUILTIN";
    case WAYAGENT_PROVENANCE_MOCK:      return "MOCK";
    default:                            return "BUILTIN"; /* fail-safe label */
    }
}

/* Dispatch one verb. */
typedef struct {
    wayagent_hdr_t hdr;                              /* 16 */
    char           verb[WAYAGENT_VERB_MAX];          /* 32 */
    char           arg[WAYAGENT_ARG_MAX];            /* 160 */
    uint32_t       arg_len;                          /*  4 */
    uint32_t       _pad[7];                          /* 28 -> 240 total */
} wayagent_dispatch_req_t;

typedef struct {
    wayagent_hdr_t hdr;
    uint32_t task_id;
    uint32_t corr;
#ifdef WAY_KERNEL
    uint8_t token[16];
#endif
} wayagent_consent_poll_req_t;

#define WAYAGENT_OUTPUT_INLINE 80
/* The most output one verb returns: what fits a message after the frame. */
#define WAYAGENT_OUTPUT_MAX    3072u

typedef struct {
    wayagent_hdr_t hdr;                              /* 16 */
    int32_t        status;                           /*  4 */
    uint32_t       risk_class;                       /*  4 */
    uint32_t       audit_seq;                        /*  4 */
    uint32_t       output_len;                       /*  4 */
    char           output[WAYAGENT_OUTPUT_INLINE];   /* 80: the first bytes, NUL-terminated */
    union {
        uint8_t    reserved[WAYAGENT_PATH_MAX];      /* 64: was output_file */
        struct {
            uint32_t task_id;
            uint8_t  _pad[WAYAGENT_PATH_MAX - 4];
        } consent;
    };
    char           error_msg[WAYAGENT_ERROR_MSG_MAX];/* 64 */
} wayagent_dispatch_resp_t;                          /* 240 total */

_Static_assert(sizeof(wayagent_dispatch_req_t) == 240 &&
               sizeof(wayagent_dispatch_resp_t) == 240,
               "the dispatch frames keep their old size");

/* List verbs: a small page of verb names and risk classes.  The caller pages
 * with the request header's `reserved` as the start index. */
#define WAYAGENT_LIST_PAGE 6
typedef struct {
    wayagent_hdr_t hdr;
    int32_t        status;
    uint32_t       total_verbs;
    uint32_t       returned;
    uint32_t       start_index;
    char           names[WAYAGENT_LIST_PAGE][WAYAGENT_VERB_MAX];
    uint8_t        risk[WAYAGENT_LIST_PAGE];
    uint8_t        _pad[240 - 16 - 4 - 4*3 -
                        (WAYAGENT_LIST_PAGE * WAYAGENT_VERB_MAX) -
                        WAYAGENT_LIST_PAGE];
} wayagent_list_verbs_resp_t;

_Static_assert(sizeof(wayagent_list_verbs_resp_t) == 240,
               "the verb list keeps its old size");

#endif
