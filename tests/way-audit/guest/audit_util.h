/* SPDX-License-Identifier: GPL-3.0-or-later */
/* What the audit tests share: the chain as a program reads and checks it. */
#ifndef AUDIT_UTIL_H
#define AUDIT_UTIL_H

#include <stdint.h>

#include "harness.h"
#include "wa_chain.h"
#include "wa_tpm.h"

/* How the guest was started: /way/mode. */
enum { MODE_NORMAL, MODE_TAMPER, MODE_NOTPM };
extern int mode;

/* /dev/way, opened once by the first process and inherited by all. */
extern int way_fd;

/* Any principal id, for au_find() and au_count(). */
#define ANY_ID (~0ULL)

/* The newest record's number right now. */
uint64_t au_head(void);
/* The whole ring; a failure to read it fails the test. The caller frees. */
void au_load(struct wa_view *view);
/* The first record after @after of @kind whose subject has id @id. */
const struct way_audit_entry *au_find(const struct wa_view *view, uint64_t after,
				      uint32_t kind, uint64_t id);
/* The same, but found by the process that acted. */
const struct way_audit_entry *au_find_pid(const struct wa_view *view,
					  uint64_t after, uint32_t kind,
					  pid_t pid);
unsigned int au_count(const struct wa_view *view, uint64_t after, uint32_t kind,
		      uint64_t id);

/* Add a record of the caller's own. 0, or -1 with errno. */
int au_emit(const void *payload, uint32_t len, uint64_t *seq);

/*
 * Wait until every record is in the register and the register holds what
 * the records say (at once without a TPM), then load and check. False when
 * that did not happen within @ms; @view and @report are filled either way.
 */
int au_settle(struct wa_view *view, struct wa_report *report, int ms);

/* Run the verifier as an administrator would; its exit status. */
int au_verify(const char *option, const char *value);

#endif /* AUDIT_UTIL_H */
