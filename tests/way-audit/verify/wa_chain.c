// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Reading the Way audit chain and checking it.
 *
 * The check trusts nothing the kernel says about the chain beyond the
 * records themselves: it works every hash out again, and it works out from
 * the anchor records what the TPM register must hold. Comparing that with
 * the register is the caller's part (wa_tpm.h).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "wa_chain.h"

int wa_open(void)
{
	return open("/dev/way", O_RDONLY | O_CLOEXEC);
}

int wa_status(int fd, struct way_audit_status *st)
{
	memset(st, 0, sizeof(*st));
	return ioctl(fd, WAY_IOC_AUDIT_STATUS, st);
}

long wa_read(int fd, uint64_t seq, struct way_audit_entry *out, uint32_t room,
	     uint64_t *first)
{
	struct way_audit_read req = {
		.seq = seq,
		.buf = (uintptr_t)out,
		.count = room,
	};

	if (ioctl(fd, WAY_IOC_AUDIT_READ, &req) < 0)
		return -1;
	if (first)
		*first = req.seq;
	return req.count;
}

void wa_free(struct wa_view *view)
{
	free(view->entries);
	view->entries = NULL;
	view->count = 0;
}

/* One attempt. 1: the ring moved on while it was read, try again. */
static int load_once(int fd, struct wa_view *view)
{
	uint64_t want, first;
	size_t total;
	long got;

	if (wa_status(fd, &view->st) < 0)
		return -1;
	if (view->st.version != WAY_AUDIT_VERSION ||
	    view->st.record_size != sizeof(struct way_audit_record)) {
		errno = EPROTO;
		return -1;
	}
	total = view->st.head_seq - view->st.oldest_seq + 1;
	view->entries = calloc(total, sizeof(*view->entries));
	if (!view->entries)
		return -1;

	while (view->count < total) {
		want = view->st.oldest_seq + view->count;
		got = wa_read(fd, want, view->entries + view->count,
			      total - view->count > WAY_AUDIT_READ_MAX ?
			      WAY_AUDIT_READ_MAX : total - view->count, &first);
		if (got < 0)
			return -1;
		if (got == 0 || first != want)
			return 1;
		view->count += got;
	}
	return 0;
}

int wa_load(int fd, struct wa_view *view)
{
	int tries, rc;

	for (tries = 0; tries < 50; tries++) {
		memset(view, 0, sizeof(*view));
		rc = load_once(fd, view);
		if (rc <= 0) {
			if (rc < 0)
				wa_free(view);
			return rc;
		}
		wa_free(view);
		usleep(20000);
	}
	errno = EBUSY;
	return -1;
}

const struct way_audit_entry *wa_find(const struct wa_view *view, uint64_t seq)
{
	if (seq < view->st.oldest_seq || seq - view->st.oldest_seq >= view->count)
		return NULL;
	return &view->entries[seq - view->st.oldest_seq];
}

void wa_hex(const uint8_t *bytes, size_t len, char *out)
{
	size_t i;

	for (i = 0; i < len; i++)
		sprintf(out + 2 * i, "%02x", bytes[i]);
}

const char *wa_kind_name(uint32_t kind)
{
	switch (kind) {
	case WAY_AUDIT_CHAIN_START:		return "chain-start";
	case WAY_AUDIT_ANCHOR:			return "anchor";
	case WAY_AUDIT_ANCHOR_FAILED:		return "anchor-failed";
	case WAY_AUDIT_GAP:			return "gap";
	case WAY_AUDIT_MINT:			return "mint";
	case WAY_AUDIT_DROP:			return "drop";
	case WAY_AUDIT_REFUSE_MODULE_LOAD:	return "refuse-module-load";
	case WAY_AUDIT_REFUSE_MODULE_REQUEST:	return "refuse-module-request";
	case WAY_AUDIT_REFUSE_BPF:		return "refuse-bpf";
	case WAY_AUDIT_REFUSE_TRACE:		return "refuse-trace";
	case WAY_AUDIT_REFUSE_SIGNAL:		return "refuse-signal";
	case WAY_AUDIT_REFUSE_IO_SIGNAL:	return "refuse-io-signal";
	case WAY_AUDIT_REFUSE_DEVICE:		return "refuse-device";
	case WAY_AUDIT_REFUSE_MODULE_UNLOAD:	return "refuse-module-unload";
	case WAY_AUDIT_REFUSE_KERNEL:		return "refuse-kernel";
	case WAY_AUDIT_REFUSE_WATCH:		return "refuse-watch";
	case WAY_AUDIT_CONSENT_ISSUED:		return "consent-issued";
	case WAY_AUDIT_CONSENT_SHOWN:		return "consent-shown";
	case WAY_AUDIT_CONSENT_ANSWERED:	return "consent-answered";
	case WAY_AUDIT_CONSENT_REDEEMED:	return "consent-redeemed";
	case WAY_AUDIT_CONSENT_EXPIRED:		return "consent-expired";
	case WAY_AUDIT_CONSENT_WITHDRAWN:	return "consent-withdrawn";
	case WAY_AUDIT_CONSENT_REDEEM_REFUSED:	return "consent-redeem-refused";
#ifdef WAY_AUDIT_CONSENT_DISPLACED	/* kernel trees with turns for the shown card */
	case WAY_AUDIT_CONSENT_DISPLACED:	return "consent-displaced";
#endif
	case WAY_AUDIT_DECISION:		return "decision";
	case WAY_AUDIT_DECIDE_BIND:		return "decide-bind";
	case WAY_AUDIT_DECIDE_REFUSED:		return "decide-refused";
	case WAY_AUDIT_USER:			return "user";
	default:				return "unknown";
	}
}

/* What a REFUSE_WATCH record's arg says was to be watched. */
const char *wa_watch_name(uint32_t arg)
{
	switch (arg) {
	case WAY_AUDIT_WATCH_PERMISSION:	return "permission";
	case WAY_AUDIT_WATCH_MOUNT:		return "mount";
	case WAY_AUDIT_WATCH_FILESYSTEM:	return "filesystem";
	case WAY_AUDIT_WATCH_MOUNT_NS:		return "mount-ns";
	case WAY_AUDIT_WATCH_GROUP:		return "group";
#ifdef WAY_AUDIT_WATCH_READ	/* kernel trees that judge who uses a fanotify group */
	case WAY_AUDIT_WATCH_READ:		return "read";
	case WAY_AUDIT_WATCH_RESPONSE:		return "response";
	case WAY_AUDIT_WATCH_UNMARK:		return "unmark";
#endif
	default:				return "unknown";
	}
}

/* Keep the first fault only: later ones usually follow from it. */
static int fault(struct wa_report *r, uint64_t seq, const char *fmt, ...)
{
	va_list ap;

	if (r->why[0])
		return 0;
	r->bad_seq = seq;
	va_start(ap, fmt);
	vsnprintf(r->why, sizeof(r->why), fmt, ap);
	va_end(ap);
	return 0;
}

/* Numbering, sizes and hashes of every record, and the two ends. */
static int check_records(const struct wa_view *v, struct wa_report *r)
{
	const uint8_t *prev = v->st.oldest_prev_hash;
	static const uint8_t zero[WA_HASH_SIZE];
	uint8_t hash[WA_HASH_SIZE];
	size_t i;

	if (!v->count)
		return fault(r, 0, "the chain has no records");
	if (v->st.oldest_seq == 1 && memcmp(prev, zero, sizeof(zero)))
		return fault(r, 1, "the first record does not chain from zero");

	for (i = 0; i < v->count; i++) {
		const struct way_audit_entry *e = &v->entries[i];
		uint64_t seq = v->st.oldest_seq + i;

		if (wa_seq(e) != seq)
			return fault(r, seq, "record %llu is numbered %llu",
				     (unsigned long long)seq,
				     (unsigned long long)wa_seq(e));
		if (le16toh(e->rec.version) != WAY_AUDIT_VERSION ||
		    le16toh(e->rec.size) != sizeof(e->rec) ||
		    le16toh(e->rec.payload_len) > WAY_AUDIT_PAYLOAD_MAX)
			return fault(r, seq, "record %llu has a bad header",
				     (unsigned long long)seq);
		if (memcmp(e->rec.boot_id, v->st.boot_id, sizeof(v->st.boot_id)))
			return fault(r, seq, "record %llu is from another boot",
				     (unsigned long long)seq);
		wa_sha256_pair(prev, WA_HASH_SIZE, &e->rec, sizeof(e->rec), hash);
		if (memcmp(hash, e->hash, sizeof(hash)))
			return fault(r, seq,
				     "record %llu does not match its hash",
				     (unsigned long long)seq);
		prev = e->hash;
	}
	if (memcmp(prev, v->st.head_hash, WA_HASH_SIZE))
		return fault(r, v->st.head_seq,
			     "the newest record is not the head the kernel states");
	if (wa_kind(&v->entries[0]) != WAY_AUDIT_CHAIN_START &&
	    v->st.oldest_seq == 1)
		return fault(r, 1, "record 1 is not the start of a chain");
	return 1;
}

static const struct way_audit_anchor *anchor_of(const struct way_audit_entry *e)
{
	return (const struct way_audit_anchor *)e->rec.payload;
}

/* One extension: is it what its record says, and does it build on @prev? */
static int check_anchor(const struct wa_view *v, const struct way_audit_entry *e,
			const struct way_audit_anchor *prev, struct wa_report *r)
{
	const struct way_audit_anchor *a = anchor_of(e);
	uint64_t seq = wa_seq(e), anchored = le64toh(a->anchored_seq);
	int base = le32toh(a->flags) & WAY_AUDIT_ANCHOR_BASE;
	const struct way_audit_entry *covered;
	uint8_t after[WA_HASH_SIZE];

	if (le16toh(e->rec.payload_len) != sizeof(*a) ||
	    le32toh(a->pcr) != v->st.pcr || anchored >= seq)
		return fault(r, seq, "anchor record %llu is malformed",
			     (unsigned long long)seq);

	covered = wa_find(v, anchored);
	if (covered) {
		wa_sha256_pair(a->before, WA_HASH_SIZE, covered->hash,
			       WA_HASH_SIZE, after);
		if (memcmp(after, a->after, sizeof(after)))
			return fault(r, seq,
				     "anchor record %llu: the register would not hold what it states after extending record %llu",
				     (unsigned long long)seq,
				     (unsigned long long)anchored);
	}

	if (!prev) {
		if (r->complete && (le32toh(a->index) != 1 || !base))
			return fault(r, seq,
				     "anchor record %llu is not the first extension of the boot",
				     (unsigned long long)seq);
		if (le32toh(a->index) == 1) {
			if (le32toh(a->breaks))
				return fault(r, seq,
					     "anchor record %llu miscounts the breaks",
					     (unsigned long long)seq);
			r->have_base = 1;
			memcpy(r->base, a->before, sizeof(r->base));
		}
		return 1;
	}
	if (le32toh(a->index) != le32toh(prev->index) + 1 ||
	    anchored <= le64toh(prev->anchored_seq))
		return fault(r, seq, "anchor record %llu is out of order",
			     (unsigned long long)seq);
	if (!base && memcmp(a->before, prev->after, WA_HASH_SIZE))
		return fault(r, seq,
			     "anchor record %llu does not build on the extension before it",
			     (unsigned long long)seq);
	if (le32toh(a->breaks) != le32toh(prev->breaks) + (base ? 1 : 0))
		return fault(r, seq, "anchor record %llu miscounts the breaks",
			     (unsigned long long)seq);
	return 1;
}

static int wants_anchor(uint32_t kind)
{
	return kind != WAY_AUDIT_ANCHOR && kind != WAY_AUDIT_ANCHOR_FAILED;
}

static int check_anchors(const struct wa_view *v, struct wa_report *r)
{
	const struct way_audit_anchor *prev = NULL;
	uint64_t last_wanting = 0;
	size_t i;

	for (i = 0; i < v->count; i++) {
		const struct way_audit_entry *e = &v->entries[i];
		const struct way_audit_gap *gap = (const void *)e->rec.payload;

		switch (wa_kind(e)) {
		case WAY_AUDIT_ANCHOR:
			if (!check_anchor(v, e, prev, r))
				return 0;
			prev = anchor_of(e);
			r->anchors++;
			break;
		case WAY_AUDIT_ANCHOR_FAILED:
			r->failures++;
			break;
		case WAY_AUDIT_GAP:
			r->gap_records++;
			r->gap_dropped += le64toh(gap->dropped);
			break;
		}
		if (wants_anchor(wa_kind(e)))
			last_wanting = wa_seq(e);
	}
	if (!prev)
		return 1;

	r->anchor_index = le32toh(prev->index);
	r->breaks = le32toh(prev->breaks);
	r->anchored_seq = le64toh(prev->anchored_seq);
	memcpy(r->expected, prev->after, sizeof(r->expected));
	if (last_wanting > r->anchored_seq)
		r->pending = last_wanting - r->anchored_seq;

	/* The newest extension must be one this view can work out itself. */
	if (!wa_find(v, r->anchored_seq))
		return fault(r, 0,
			     "the record the newest extension covers has left the ring");
	/* What the kernel states apart from the records must agree with them. */
	if (v->st.anchored_seq != r->anchored_seq ||
	    v->st.anchor_count != r->anchor_index ||
	    v->st.anchor_breaks != r->breaks ||
	    memcmp(v->st.pcr_expected, r->expected, WA_HASH_SIZE))
		return fault(r, 0,
			     "the kernel's statement of the anchor differs from its records");
	return 1;
}

void wa_check(const struct wa_view *view, struct wa_report *report)
{
	memset(report, 0, sizeof(*report));
	report->complete = view->st.oldest_seq == 1;
	report->chain_ok = check_records(view, report);
	if (report->chain_ok)
		report->anchor_ok = check_anchors(view, report);
}
