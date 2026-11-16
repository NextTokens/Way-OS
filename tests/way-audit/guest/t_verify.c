// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The chain as a whole: every hash holds, the TPM register holds what the
 * records lead to, the chain goes on when old records leave the ring, and
 * an extension of the register by anything else is seen.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

#include "audit_util.h"
#include "tests.h"

/* Verifier exit statuses. */
#define VERIFIED	0
#define FAILED		1
#define UNANCHORED	2

void t_chain_verifies(void)
{
	static const uint8_t zero[WA_HASH_SIZE];
	struct wa_report report;
	struct wa_view view;

	EXPECT_OK(au_emit("something to anchor", 19, NULL));
	EXPECT(au_settle(&view, &report, 5000));
	EXPECT(report.chain_ok);
	EXPECT(report.anchor_ok);
	if (!report.chain_ok || !report.anchor_ok)
		test_fail(__FILE_NAME__, __LINE__, "the check says: %s",
			  report.why);
	EXPECT(report.complete);

	if (mode == MODE_NOTPM) {
		EXPECT_EQ(au_verify("--wait", "3000"), UNANCHORED);
	} else {
		EXPECT(report.anchors > 0);
		EXPECT_EQ(view.st.anchor, WAY_AUDIT_ANCHORED);
		EXPECT_EQ(report.pending, 0);
		EXPECT_EQ(report.breaks, 0);
		EXPECT_EQ(report.failures, 0);
		/* The register held nothing before the chain's first record. */
		EXPECT(report.have_base);
		EXPECT(!memcmp(report.base, zero, sizeof(zero)));
		EXPECT_EQ(au_verify("--wait", "3000"), VERIFIED);
	}
	wa_free(&view);
}

/* What the kernel shows of the register, for comparison with the TPM's answer. */
static int sysfs_pcr(unsigned int pcr, uint8_t value[WA_HASH_SIZE])
{
	char path[80], text[2 * WA_HASH_SIZE + 2];
	unsigned int byte;
	ssize_t len;
	int fd, i;

	snprintf(path, sizeof(path), "/sys/class/tpm/tpm0/pcr-sha256/%u", pcr);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	len = read(fd, text, sizeof(text) - 1);
	close(fd);
	if (len < 2 * WA_HASH_SIZE)
		return -1;
	for (i = 0; i < WA_HASH_SIZE; i++) {
		if (sscanf(text + 2 * i, "%2x", &byte) != 1)
			return -1;
		value[i] = byte;
	}
	return 0;
}

/*
 * Work the register out from nothing but the records: start from zero and,
 * for each extension on record, extend with the hash of the record it
 * covers. wa_check() has already worked those hashes out from the records.
 * What the anchor records claim the register held is not used at all.
 */
void t_register_matches_the_records(void)
{
	uint8_t pcr[WA_HASH_SIZE] = { 0 }, tpm[WA_HASH_SIZE], sysfs[WA_HASH_SIZE];
	const struct way_audit_anchor *anchor;
	const struct way_audit_entry *covered;
	unsigned int extensions = 0;
	struct wa_report report;
	struct wa_view view;
	size_t i;

	EXPECT_OK(au_emit("one more record", 15, NULL));
	EXPECT(au_settle(&view, &report, 5000));
	EXPECT(report.chain_ok && report.complete);

	for (i = 0; i < view.count; i++) {
		if (wa_kind(&view.entries[i]) != WAY_AUDIT_ANCHOR)
			continue;
		anchor = (const void *)view.entries[i].rec.payload;
		covered = wa_find(&view, le64toh(anchor->anchored_seq));
		EXPECT(covered != NULL);
		if (!covered)
			break;
		wa_sha256_pair(pcr, sizeof(pcr), covered->hash, WA_HASH_SIZE, pcr);
		extensions++;
	}
	EXPECT(extensions > 0);
	EXPECT_EQ(extensions, view.st.anchor_count);

	EXPECT_OK(wa_tpm_pcr_read(view.st.pcr, tpm));
	EXPECT(!memcmp(pcr, tpm, sizeof(pcr)));
	EXPECT_OK(sysfs_pcr(view.st.pcr, sysfs));
	EXPECT(!memcmp(pcr, sysfs, sizeof(pcr)));
	/* And the kernel's own statement agrees. */
	EXPECT(!memcmp(pcr, view.st.pcr_expected, sizeof(pcr)));
	/* The newest extension covers everything but its own record. */
	EXPECT_EQ(view.st.anchored_seq + 1, view.st.head_seq);
	wa_free(&view);
}

void t_without_a_tpm_the_chain_says_unanchored(void)
{
	static const uint8_t zero[WA_HASH_SIZE];
	struct wa_report report;
	struct wa_view view;

	EXPECT(access("/dev/tpm0", F_OK) != 0);
	EXPECT_OK(au_emit("no register to extend", 21, NULL));
	usleep(300000);
	au_load(&view);
	wa_check(&view, &report);
	EXPECT(report.chain_ok && report.anchor_ok);
	EXPECT_EQ(view.st.anchor, WAY_AUDIT_UNANCHORED_NO_TPM);
	EXPECT_EQ(view.st.anchored_seq, 0);
	EXPECT_EQ(view.st.anchor_count, 0);
	EXPECT(!memcmp(view.st.pcr_expected, zero, sizeof(zero)));
	EXPECT_EQ(au_count(&view, 0, WAY_AUDIT_ANCHOR, ANY_ID), 0);
	EXPECT_EQ(au_count(&view, 0, WAY_AUDIT_ANCHOR_FAILED, ANY_ID), 0);
	EXPECT_EQ(au_verify("--wait", "0"), UNANCHORED);
	wa_free(&view);
}

/* ---- the ring ---------------------------------------------------------- */

struct filler {
	pid_t other;
	uid_t user;
};

/*
 * As many refusals as one principal may record at once. The agents acting
 * for one user share that much between them, so each acts for its own user
 * (real uid; the effective uid stays 0, so the refusal is the Way module's).
 */
static void agent_fills_its_account(void *arg)
{
	const struct filler *f = arg;
	int i;

	EXPECT_OK(setresuid(f->user, 0, 0));
	EXPECT_OK(way_mint_agent(~0ULL));
	for (i = 0; i < 100; i++)
		EXPECT_ERRNO(kill(f->other, 0), EPERM);
}

void t_old_records_leave_the_ring_and_the_chain_goes_on(void)
{
	struct way_audit_status st0, st1;
	static const uint8_t zero[WA_HASH_SIZE];
	struct way_audit_entry entry;
	struct filler filler = { .other = idler_start(), .user = 5000 };
	struct wa_report report;
	struct wa_view view;
	uint64_t first = 0;
	int agents;

	EXPECT_OK(wa_status(way_fd, &st0));
	EXPECT_EQ(st0.oldest_seq, 1);
	/* Each agent is good for a hundred records; go well past the ring. */
	for (agents = st0.ring_size / 100 + 5; agents > 0; agents--) {
		run(agent_fills_its_account, &filler);
		filler.user++;
	}
	idler_stop(filler.other);

	EXPECT(au_settle(&view, &report, 10000));
	st1 = view.st;
	/* The numbering went on; only the oldest records are gone. */
	EXPECT(st1.head_seq > st0.head_seq + st0.ring_size);
	EXPECT_EQ(st1.oldest_seq, st1.head_seq - st1.ring_size + 1);
	EXPECT_EQ(view.count, st1.ring_size);
	EXPECT(!memcmp(st1.boot_id, st0.boot_id, sizeof(st0.boot_id)));
	EXPECT(memcmp(st1.oldest_prev_hash, zero, sizeof(zero)) != 0);
	/* Asking for a record that is gone gives the oldest that is left. */
	EXPECT(wa_read(way_fd, 1, &entry, 1, &first) == 1);
	EXPECT(first >= st1.oldest_seq);
	EXPECT_EQ(wa_seq(&entry), first);

	/* What is left still verifies, against the same register. */
	EXPECT(report.chain_ok && report.anchor_ok);
	if (!report.chain_ok || !report.anchor_ok)
		test_fail(__FILE_NAME__, __LINE__, "the check says: %s",
			  report.why);
	EXPECT(!report.complete);
	if (mode != MODE_NOTPM) {
		EXPECT_EQ(report.breaks, 0);
		EXPECT_EQ(report.pending, 0);
	}
	EXPECT_EQ(au_verify("--wait", "3000"),
		  mode == MODE_NOTPM ? UNANCHORED : VERIFIED);
	wa_free(&view);
}

/* ---- the register ------------------------------------------------------ */

/*
 * Anything with access to the TPM can extend the register. That cannot make
 * a false history pass; it makes the true one fail, and it stays on record.
 * Nothing after this test can verify, so it runs last.
 */
void t_a_foreign_extension_is_noticed(void)
{
	static const uint8_t foreign[WA_HASH_SIZE] = "not the audit chain";
	const struct way_audit_anchor *anchor;
	const struct way_audit_entry *e = NULL;
	struct wa_report report;
	struct wa_view view;
	unsigned int pcr;
	uint64_t before;
	size_t i;

	EXPECT(au_settle(&view, &report, 5000));
	pcr = view.st.pcr;
	wa_free(&view);
	EXPECT_EQ(au_verify("--wait", "3000"), VERIFIED);

	EXPECT_OK(wa_tpm_pcr_extend(pcr, foreign));
	EXPECT_EQ(au_verify("--wait", "300"), FAILED);

	/* The kernel sees it at its next extension and writes it down. */
	before = au_head();
	EXPECT_OK(au_emit("after the foreign extension", 27, NULL));
	EXPECT(au_settle(&view, &report, 5000));
	EXPECT(report.chain_ok && report.anchor_ok);
	EXPECT_EQ(report.breaks, 1);
	EXPECT_EQ(view.st.anchor_breaks, 1);
	for (i = 0; i < view.count; i++)
		if (wa_seq(&view.entries[i]) > before &&
		    wa_kind(&view.entries[i]) == WAY_AUDIT_ANCHOR)
			e = e ? e : &view.entries[i];
	EXPECT(e != NULL);
	if (e) {
		anchor = (const void *)e->rec.payload;
		EXPECT(le32toh(anchor->flags) & WAY_AUDIT_ANCHOR_BASE);
		EXPECT_EQ(le32toh(anchor->breaks), 1);
	}
	wa_free(&view);

	/* The register matches the records again, and the break still shows. */
	EXPECT_EQ(au_verify("--wait", "3000"), FAILED);

	/* Even after the record of the break leaves the ring, it must show. */
	{
		struct way_audit_status st;
		struct filler filler = { .other = idler_start(), .user = 5100 };
		unsigned int agents;

		/* The ring test just emptied the pools of 46 users; a pool
		 * refills in ten seconds and is then free for others. Without
		 * the wait the table of 256 accounts sends some of these users
		 * to the shared account. */
		sleep(11);
		before = au_head();
		for (agents = 0; agents < 100; agents++) {
			EXPECT_OK(wa_status(way_fd, &st));
			if (st.oldest_seq > before)
				break;
			run(agent_fills_its_account, &filler);
			filler.user++;
		}
		idler_stop(filler.other);
		EXPECT(au_settle(&view, &report, 10000));
		EXPECT(view.st.oldest_seq > before);
		EXPECT(report.chain_ok && report.anchor_ok);
		EXPECT_EQ(report.breaks, 1);
		EXPECT_EQ(view.st.anchor_breaks, 1);
		for (i = 0; i < view.count; i++) {
			if (wa_kind(&view.entries[i]) != WAY_AUDIT_ANCHOR)
				continue;
			anchor = (const void *)view.entries[i].rec.payload;
			EXPECT_EQ(le32toh(anchor->flags) & WAY_AUDIT_ANCHOR_BASE, 0);
		}
		wa_free(&view);
		EXPECT_EQ(au_verify("--wait", "3000"), FAILED);
	}
}
