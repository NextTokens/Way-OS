/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Reading the Way audit chain from /dev/way and checking it: the part of
 * the verifier that the guest tests also use.
 */
#ifndef WA_CHAIN_H
#define WA_CHAIN_H

#include <endian.h>
#include <stddef.h>
#include <stdint.h>

#include <linux/way.h>

#include "sha256.h"

/* The chain's state and every record that was in the ring at that moment. */
struct wa_view {
	struct way_audit_status st;
	struct way_audit_entry *entries;	/* record st.oldest_seq first */
	size_t count;
};

/* What checking a view found. */
struct wa_report {
	/* The records and their hashes. */
	int chain_ok;
	uint64_t bad_seq;	/* where the first fault is, 0 if not in a record */
	char why[200];		/* the first fault, in words */
	int complete;		/* the view starts at the first record of the boot */

	/* The extensions into the register, as the records state them. */
	int anchor_ok;
	unsigned int anchors;		/* anchor records in the view */
	unsigned int failures;		/* failed extensions in the view */
	uint32_t anchor_index;		/* of the newest extension */
	uint32_t breaks;		/* as the newest extension states */
	uint64_t anchored_seq;		/* the record the newest one covers */
	uint64_t pending;		/* later records that still want one */
	uint8_t expected[WA_HASH_SIZE];	/* what the register must hold */
	int have_base;			/* the first extension is in the view */
	uint8_t base[WA_HASH_SIZE];	/* what the register held before it */

	/* What the limit per principal kept off the chain. */
	uint64_t gap_records;
	uint64_t gap_dropped;
};

int wa_open(void);
int wa_status(int fd, struct way_audit_status *st);
/* Records from @seq on, at most @room. The number read, or -1 with errno. */
long wa_read(int fd, uint64_t seq, struct way_audit_entry *out, uint32_t room,
	     uint64_t *first);
/* The whole ring at one moment. 0, or -1 with errno. */
int wa_load(int fd, struct wa_view *view);
void wa_free(struct wa_view *view);
const struct way_audit_entry *wa_find(const struct wa_view *view, uint64_t seq);
void wa_check(const struct wa_view *view, struct wa_report *report);

const char *wa_kind_name(uint32_t kind);
const char *wa_watch_name(uint32_t arg);
void wa_hex(const uint8_t *bytes, size_t len, char *out);

static inline uint32_t wa_kind(const struct way_audit_entry *e)
{
	return le32toh(e->rec.kind);
}

static inline uint64_t wa_seq(const struct way_audit_entry *e)
{
	return le64toh(e->rec.seq);
}

#endif /* WA_CHAIN_H */
