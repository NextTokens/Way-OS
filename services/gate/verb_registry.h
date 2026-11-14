/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayagent verb registry.
 *
 * Origin: userland/servers/wayagent/verb_registry.h of the old WayOS tree at
 * commit a581659e.
 *
 * The registry is the catalogue of actions an agent may propose.  Each verb
 * is a thin wrapper around something the system already does, with declared
 * metadata so the gate can apply policy uniformly.
 *
 * Verbs are static: they ship with the system, not with packages.  Adding a
 * verb is a deliberate review-the-action-space decision, not a plug-in.  New
 * verbs require a row in verb_registry.c and a handler in verb_handlers.c.
 */
#ifndef WAY_VERB_REGISTRY_H
#define WAY_VERB_REGISTRY_H

#include <stdint.h>
#include "wayagent.h"

#define VERB_NAME_MAX   32
#define VERB_OUTPUT_MAX WAYAGENT_OUTPUT_MAX

typedef struct {
    int32_t    status;          /* WAYAGENT_OK or WAYAGENT_ERR_* */
    uint32_t   output_len;      /* bytes in `output`, without its NUL */
    char       output[VERB_OUTPUT_MAX];
    char       error_msg[64];
    int        cut;             /* the output met the size bound */
} verb_result_t;

/* The handler signature: receives the inline arg, fills in result.  Must not
 * block for long: the gate serves one request at a time. */
typedef int (*verb_handler_fn)(const char *arg, uint32_t arg_len,
                                verb_result_t *out);

/* Wayagent is an explicit privileged broker: handlers execute in the daemon's
 * process, never in the requester's.  Every verb must therefore opt in to the
 * authority it is allowed to borrow.  Zero is deliberately NONE so a registry
 * row that omits this field fails closed.  The rows of verbs whose handlers
 * have not been carried to Linux are kept, with their risk classes, at NONE. */
typedef enum {
    VERB_AUTHORITY_NONE            = 0,
    VERB_AUTHORITY_EFFECTIVE_AGENT = 1,
} verb_authority_t;

/* Identifies the entry path in authority audit records.  Only DIRECT is
 * served today; the others are where the routes not carried yet come in, and
 * they must come in through wayagent_execute_verb like DIRECT does. */
typedef enum {
    WA_VERB_ENTRY_DIRECT  = 1,
    WA_VERB_ENTRY_RUNBOOK = 2,
    WA_VERB_ENTRY_TOOL    = 3,
    WA_VERB_ENTRY_PLANNER = 4,
    WA_VERB_ENTRY_NL      = 5,
} wa_verb_entry_t;

typedef struct {
    const char       *name;             /* e.g. "fs.read" */
    uint32_t          required_rights;  /* OR of WAY_SVC_RIGHT_* the agent must hold */
    uint8_t           risk_class;       /* WAYAGENT_RISK_* */
    /* If the caller's risk budget is below this the verb returns
     * WAYAGENT_ERR_NEEDS_CONFIRM before anything else is asked. */
    uint8_t           min_risk_budget;
    uint8_t           authority;        /* verb_authority_t; explicit opt-in */
    const char       *policy_target;    /* bounded policy domain */
    const char       *summary;          /* one-line description */
    verb_handler_fn   handler;
} verb_t;

/* Get the global verb table. Returns the count via `*out_n`. */
const verb_t *verb_registry_get(uint32_t *out_n);

/* Lookup a verb by name; NULL if not found. */
const verb_t *verb_registry_find(const char *name);

/* The rights of the process that will actually run a handler: wayagent's
 * own, not a mask its requester claims.  Returns 0 on success and -1 on
 * lookup failure; failures never synthesize authority. */
int wayagent_effective_rights(uint32_t *out_rights);

/* The only supported handler-execution seam.  Every route calls this
 * function so rights, requester, risk and policy checks cannot drift apart. */
int32_t wayagent_execute_verb(wa_verb_entry_t entry,
                              const char *verb,
                              const char *arg,
                              uint32_t arg_len,
                              uint32_t risk_budget,
                              uint32_t provenance,
                              verb_result_t *out);

/* 1 when `name` is a service name the gate will put on a card: at most 20
 * letters, digits, '-' or '_'. */
int wayagent_service_name_ok(const char *name, uint32_t len);

/* May the asker of the request in hand read the object open on `fd`?  0 yes.
 * A handler shows a caller nothing the caller could not have opened. */
int wayagent_observe_fd_admit(int fd);

#endif

/* Why an old authority model is refused on Linux. */
const char *verb_linux_refusal(const char *name);
