// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Damage to stored records must be found. The test image has a hook that
 * changes bytes of the ring from inside the kernel, as an attacker who can
 * write kernel memory would; the normal image must not have it.
 */
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "audit_util.h"
#include "tests.h"

#define TAMPER "/sys/kernel/debug/way/audit_tamper"

void t_the_normal_image_has_no_way_to_tamper(void)
{
	/* The directory that would hold the hook can be seen at all. */
	EXPECT(access("/sys/kernel/debug/tracing", F_OK) == 0 ||
	       access("/sys/kernel/debug/kunit", F_OK) == 0);
	EXPECT(access(TAMPER, F_OK) != 0);
	EXPECT(access("/sys/kernel/debug/way", F_OK) != 0);
}

static int tamper(uint64_t seq, unsigned int offset, unsigned int xor,
		  int rechain)
{
	char text[64];
	int fd = open(TAMPER, O_WRONLY), len, ok;

	if (fd < 0)
		return -1;
	len = snprintf(text, sizeof(text), "%llu %u %x%s",
		       (unsigned long long)seq, offset, xor,
		       rechain ? " rechain" : "");
	ok = write(fd, text, len) == len;
	close(fd);
	return ok ? 0 : -1;
}

/* Check the chain as it is now. */
static void check_now(struct wa_report *report)
{
	struct wa_view view;

	au_load(&view);
	wa_check(&view, report);
	wa_free(&view);
}

/* Three records of our own, anchored; the middle one is the victim. */
static uint64_t make_victim(void)
{
	struct wa_report report;
	struct wa_view view;
	uint64_t victim = 0;

	EXPECT_OK(au_emit("the record before", 17, NULL));
	EXPECT_OK(au_emit("the record that will be changed", 31, &victim));
	EXPECT_OK(au_emit("the record after", 16, NULL));
	EXPECT(au_settle(&view, &report, 5000));
	EXPECT(report.chain_ok && report.anchor_ok);
	EXPECT(report.anchored_seq > victim);
	wa_free(&view);
	return victim;
}

/* Change one byte, see that the check names the record, change it back. */
static void flip_is_found(uint64_t seq, unsigned int offset)
{
	struct wa_report report;

	EXPECT_OK(tamper(seq, offset, 1U << (offset % 8), 0));
	check_now(&report);
	if (report.chain_ok || report.bad_seq != seq)
		test_fail(__FILE_NAME__, __LINE__,
			  "a changed byte %u of record %llu was not found (%s)",
			  offset, (unsigned long long)seq, report.why);
	EXPECT_OK(tamper(seq, offset, 1U << (offset % 8), 0));
}

void t_any_changed_byte_is_found(void)
{
	uint64_t victim = make_victim(), head;
	struct wa_report report;
	unsigned int offset;

	/* Every byte of one stored entry: the record, then its hash. */
	for (offset = 0; offset < sizeof(struct way_audit_entry); offset++)
		flip_is_found(victim, offset);

	/* The two ends of the ring, a byte of the record and one of the hash. */
	check_now(&report);
	EXPECT(report.chain_ok && report.anchor_ok);
	head = au_head();
	flip_is_found(head, 100);
	flip_is_found(head, sizeof(struct way_audit_record) + 5);
	flip_is_found(head - 4000 > 0 && head > 4096 ? head - 4000 : 1, 9);

	/* The verifier says the same, and is content once the byte is back. */
	EXPECT_OK(tamper(victim, 90, 0x20, 0));
	EXPECT_EQ(au_verify("--wait", "0"), 1);
	EXPECT_OK(tamper(victim, 90, 0x20, 0));
	EXPECT_EQ(au_verify("--wait", "3000"), 0);

	/* Dumping a corrupt length must report failure without reading past it. */
	EXPECT_OK(tamper(victim,
			offsetof(struct way_audit_record, payload_len) + 1, 0xff, 0));
	{
		int status;
		pid_t child = fork();

		EXPECT(child >= 0);
		if (!child) {
			int fd = open("/dev/null", O_WRONLY);

			if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0)
				_exit(127);
			execl("/way/way-audit-verify", "way-audit-verify",
			      "--dump", "--wait", "0", (char *)NULL);
			_exit(127);
		}
		if (child > 0) {
			EXPECT(waitpid(child, &status, 0) == child);
			EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 1);
		}
	}
	EXPECT_OK(tamper(victim,
			offsetof(struct way_audit_record, payload_len) + 1, 0xff, 0));
	EXPECT_EQ(au_verify("--wait", "3000"), 0);

	/* The hook itself refuses what is not in the ring. */
	EXPECT(tamper(head + 100000, 0, 1, 0) < 0);
	EXPECT(tamper(victim, sizeof(struct way_audit_entry), 1, 0) < 0);
}

/*
 * The attack the anchor is for: change a record, then work every later hash
 * out again, and with them what the anchor records and the kernel claim the
 * register holds. All the kernel can show is then consistent. The register
 * is not: it was extended with the true hashes and cannot be set.
 */
void t_a_consistent_rewrite_is_caught_by_the_register(void)
{
	/* A byte of the payload: the text the record carries. */
	const unsigned int offset = offsetof(struct way_audit_record, payload) + 4;
	uint8_t pcr[WA_HASH_SIZE], true_claim[WA_HASH_SIZE];
	uint64_t victim = make_victim();
	struct wa_report report;
	struct wa_view view;

	au_load(&view);
	memcpy(true_claim, view.st.pcr_expected, sizeof(true_claim));
	wa_free(&view);

	EXPECT_OK(tamper(victim, offset, 0xff, 1));

	au_load(&view);
	wa_check(&view, &report);
	/* Every hash holds and the anchor records agree with them... */
	EXPECT(report.chain_ok);
	EXPECT(report.anchor_ok);
	if (!report.chain_ok || !report.anchor_ok)
		test_fail(__FILE_NAME__, __LINE__, "the check says: %s",
			  report.why);
	EXPECT_EQ(report.pending, 0);
	/* ...for a history that is not the true one... */
	EXPECT(memcmp(report.expected, true_claim, sizeof(true_claim)) != 0);
	/* ...and the register tells them apart. */
	EXPECT_OK(wa_tpm_pcr_read(view.st.pcr, pcr));
	EXPECT(!memcmp(pcr, true_claim, sizeof(pcr)));
	EXPECT(memcmp(pcr, report.expected, sizeof(pcr)) != 0);
	wa_free(&view);
	EXPECT_EQ(au_verify("--wait", "200"), 1);

	/* Undone the same way, the true history verifies again. */
	EXPECT_OK(tamper(victim, offset, 0xff, 1));
	au_load(&view);
	wa_check(&view, &report);
	EXPECT(report.chain_ok && report.anchor_ok);
	EXPECT(!memcmp(report.expected, true_claim, sizeof(true_claim)));
	wa_free(&view);
	EXPECT_EQ(au_verify("--wait", "3000"), 0);
}
