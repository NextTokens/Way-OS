// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * way-audit-verify: check the Way audit chain of the running system.
 *
 * Reads every record the kernel holds, works every hash out again, works out
 * from the records what the TPM register must hold, and asks the TPM what it
 * does hold. Needs WAY_RIGHT_AUDIT_READ, and access to the TPM device when
 * the chain is anchored.
 *
 * Exit status:
 *   0  the chain is whole and the register holds what the records say
 *   1  it is not: a record was changed, the register holds something else,
 *      its continuity was broken, or records wait for the TPM too long
 *   2  the chain is whole but is not anchored in a TPM
 *   3  the check could not be made (no right, no device, bad usage)
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "wa_chain.h"
#include "wa_dump.h"
#include "wa_tpm.h"

enum { VERIFIED = 0, FAILED = 1, UNANCHORED = 2, UNCHECKED = 3 };

struct options {
	int dump;
	int quiet;
	int base_ok;	/* accept a register that was not zero at the start */
	long wait_ms;	/* how long to let the TPM worker catch up */
};

struct findings {
	struct wa_view view;
	struct wa_report report;
	int tpm_asked;			/* the register was read */
	int tpm_errno;			/* why it could not be read */
	uint8_t pcr[WA_HASH_SIZE];	/* what it holds */
};

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* True while only the worker's timing can explain what was found. */
static int may_settle(const struct findings *f)
{
	const struct wa_report *r = &f->report;

	if (!r->chain_ok || !r->anchor_ok || !r->anchors)
		return 0;
	return r->pending ||
	       (f->tpm_asked && memcmp(f->pcr, r->expected, WA_HASH_SIZE));
}

/* Read the chain and the register at a moment when both are at rest. */
static int look(int fd, struct findings *f, long wait_ms)
{
	long deadline = now_ms() + wait_ms;

	for (;;) {
		memset(f, 0, sizeof(*f));
		if (wa_load(fd, &f->view) < 0)
			return -1;
		wa_check(&f->view, &f->report);
		if (f->report.anchors) {
			if (wa_tpm_pcr_read(f->view.st.pcr, f->pcr) == 0)
				f->tpm_asked = 1;
			else
				f->tpm_errno = errno;
		}
		if (!may_settle(f) || now_ms() >= deadline)
			return 0;
		wa_free(&f->view);
		usleep(50000);
	}
}

static void say(const struct options *o, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static void say(const struct options *o, const char *fmt, ...)
{
	va_list ap;

	if (o->quiet)
		return;
	va_start(ap, fmt);
	printf("way-audit: ");
	vprintf(fmt, ap);
	putchar('\n');
	va_end(ap);
}

static int unanchored(const struct options *o, const struct findings *f)
{
	const struct way_audit_status *st = &f->view.st;

	if (st->anchor == WAY_AUDIT_ANCHOR_FAILING) {
		say(o, "FAILED: the TPM refuses the chain (error %d)",
		    st->anchor_error);
		return FAILED;
	}
	say(o, "anchor: none (%s)",
	    st->anchor == WAY_AUDIT_UNANCHORED_NO_BANK ?
	    "the TPM has no SHA-256 bank" : "no TPM");
	say(o, "UNANCHORED: the chain is whole, but only the kernel vouches for it");
	return UNANCHORED;
}

static int judge_anchor(const struct options *o, const struct findings *f)
{
	static const uint8_t zero[WA_HASH_SIZE];
	char want[2 * WA_HASH_SIZE + 1], have[2 * WA_HASH_SIZE + 1];
	const struct way_audit_status *st = &f->view.st;
	const struct wa_report *r = &f->report;

	wa_hex(r->expected, WA_HASH_SIZE, want);
	say(o, "anchor: register %u, %u extensions, the newest covers record %llu",
	    st->pcr, r->anchor_index, (unsigned long long)r->anchored_seq);

	if (r->breaks) {
		say(o, "FAILED: %u times since boot the register did not hold what the chain had left in it",
		    r->breaks);
		return FAILED;
	}
	if (st->anchor == WAY_AUDIT_ANCHOR_FAILING) {
		say(o, "FAILED: the TPM refuses the chain (error %d)",
		    st->anchor_error);
		return FAILED;
	}
	if (r->pending) {
		say(o, "FAILED: %llu records after record %llu are not in the register",
		    (unsigned long long)r->pending,
		    (unsigned long long)r->anchored_seq);
		return FAILED;
	}
	if (!f->tpm_asked) {
		say(o, "UNCHECKED: the TPM could not be asked: %s",
		    strerror(f->tpm_errno));
		return UNCHECKED;
	}
	wa_hex(f->pcr, WA_HASH_SIZE, have);
	if (memcmp(f->pcr, r->expected, WA_HASH_SIZE)) {
		say(o, "FAILED: register %u holds %s, the records lead to %s",
		    st->pcr, have, want);
		return FAILED;
	}
	say(o, "register: matches (sha256:%s)", have);

	if (r->have_base && memcmp(r->base, zero, sizeof(zero))) {
		say(o, "base: not zero: the register was used before this chain");
		if (!o->base_ok) {
			say(o, "FAILED: something extended register %u before the chain did (--base-ok accepts that)",
			    st->pcr);
			return FAILED;
		}
	} else if (r->have_base) {
		say(o, "base: zero: nothing but this chain is in the register");
	}
	return VERIFIED;
}

static int judge(const struct options *o, const struct findings *f)
{
	const struct way_audit_status *st = &f->view.st;
	const struct wa_report *r = &f->report;
	char boot[2 * WAY_AUDIT_BOOT_ID_SIZE + 1];
	int verdict;

	wa_hex(st->boot_id, sizeof(st->boot_id), boot);
	say(o, "boot %s, records %llu to %llu, ring of %u", boot,
	    (unsigned long long)st->oldest_seq,
	    (unsigned long long)st->head_seq, st->ring_size);
	if (!r->chain_ok || !r->anchor_ok) {
		say(o, "FAILED: %s", r->why);
		return FAILED;
	}
	say(o, "chain: every hash holds");
	if (r->complete)
		say(o, "history: complete since boot");
	else
		say(o, "history: starts at record %llu; older records have left the ring and are covered only by the hashes",
		    (unsigned long long)st->oldest_seq);
	say(o, "dropped: %llu events in %llu gap records, %llu not yet stated",
	    (unsigned long long)r->gap_dropped,
	    (unsigned long long)r->gap_records,
	    (unsigned long long)st->dropped_unstated);
	if (r->failures)
		say(o, "note: %u failed extensions are on record", r->failures);

	verdict = r->anchors ? judge_anchor(o, f) : unanchored(o, f);
	if (verdict == VERIFIED)
		say(o, "VERIFIED");
	return verdict;
}

static int usage(void)
{
	fprintf(stderr,
		"usage: way-audit-verify [--dump] [--quiet] [--base-ok] [--wait MS]\n"
		"  --dump     print every record before the verdict\n"
		"  --quiet    print nothing; the exit status is the verdict\n"
		"  --base-ok  accept a register that was not zero when the chain started\n"
		"  --wait MS  how long to wait for records on their way into the TPM\n"
		"             (default 2000)\n");
	return UNCHECKED;
}

int main(int argc, char **argv)
{
	struct options o = { .wait_ms = 2000 };
	struct findings f;
	int i, fd, verdict;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--dump"))
			o.dump = 1;
		else if (!strcmp(argv[i], "--quiet"))
			o.quiet = 1;
		else if (!strcmp(argv[i], "--base-ok"))
			o.base_ok = 1;
		else if (!strcmp(argv[i], "--wait") && i + 1 < argc)
			o.wait_ms = atol(argv[++i]);
		else
			return usage();
	}

	fd = wa_open();
	if (fd < 0 || look(fd, &f, o.wait_ms) < 0) {
		fprintf(stderr, "way-audit-verify: %s: %s\n",
			fd < 0 ? "/dev/way" : "reading the chain",
			strerror(errno));
		return UNCHECKED;
	}
	if (o.dump && !o.quiet)
		wa_dump(&f.view);
	verdict = judge(&o, &f);
	wa_free(&f.view);
	close(fd);
	return verdict;
}
