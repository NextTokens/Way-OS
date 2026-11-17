// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Guest test of the Way audit chain. Runs as root inside the development
 * guest and judges the chain only from outside: through /dev/way, the LSM
 * attribute system calls, the TPM device and the verifier program.
 *
 * Usage: way_audit_guest normal|tamper|notpm
 *   normal  the normal image with a software TPM attached
 *   tamper  the test image (it has the hook that damages records), with TPM
 *   notpm   the normal image without a TPM
 *
 * Prints one "WAY-AUDITTEST ok <test>" or "WAY-AUDITTEST FAILED <test> ..."
 * line per test and exits non-zero if any failed.
 */
#include <stdio.h>
#include <string.h>

#include "audit_util.h"
#include "tests.h"

#define TPM	(1 << MODE_NORMAL | 1 << MODE_TAMPER)
#define ALL	(TPM | 1 << MODE_NOTPM)

#define TEST(fn, modes) { #fn, fn, modes }

/*
 * In this order: the first tests need the ring to hold everything since
 * boot, the ring test ends that, and the last one breaks the anchor for
 * the rest of the boot.
 */
static const struct {
	const char *name;
	void (*fn)(void);
	int modes;
} tests[] = {
	TEST(t_the_normal_image_has_no_way_to_tamper, ALL & ~(1 << MODE_TAMPER)),
	TEST(t_chain_starts_with_a_start_record, ALL),
	TEST(t_mint_is_recorded, ALL),
	TEST(t_refused_mint_is_recorded, ALL),
	TEST(t_drop_is_recorded, ALL),
	TEST(t_each_refusal_is_recorded, ALL),
	TEST(t_delegated_refusal_names_the_agent, ALL),
	TEST(t_user_record_carries_the_kernels_view_of_its_writer, ALL),
	TEST(t_user_record_of_an_agent_names_the_agent, ALL),
	TEST(t_unprivileged_agent_emits_with_its_way_right, ALL),
	TEST(t_writing_needs_the_right, ALL),
	TEST(t_reading_needs_the_right, ALL),
	TEST(t_malformed_requests_are_refused, ALL),
	TEST(t_chain_verifies, ALL),
	TEST(t_register_matches_the_records, TPM),
	TEST(t_without_a_tpm_the_chain_says_unanchored, 1 << MODE_NOTPM),
	TEST(t_flood_is_bounded_and_counted, ALL),
	TEST(t_a_writer_over_its_limit_is_told, ALL),
	TEST(t_one_users_agents_leave_other_users_alone, ALL),
	TEST(t_any_changed_byte_is_found, 1 << MODE_TAMPER),
	TEST(t_a_consistent_rewrite_is_caught_by_the_register, 1 << MODE_TAMPER),
	TEST(t_old_records_leave_the_ring_and_the_chain_goes_on, ALL),
	TEST(t_a_foreign_extension_is_noticed, TPM),
};

static int mode_of(const char *name)
{
	if (!strcmp(name, "normal"))
		return MODE_NORMAL;
	if (!strcmp(name, "tamper"))
		return MODE_TAMPER;
	if (!strcmp(name, "notpm"))
		return MODE_NOTPM;
	return -1;
}

int main(int argc, char **argv)
{
	const unsigned int count = sizeof(tests) / sizeof(tests[0]);
	unsigned int i, ran = 0, failed = 0;

	mode = argc > 1 ? mode_of(argv[1]) : -1;
	if (mode < 0) {
		dprintf(2, "usage: way_audit_guest normal|tamper|notpm\n");
		return 2;
	}
	way_fd = wa_open();
	if (way_fd < 0) {
		dprintf(1, "WAY-AUDITTEST FAILED setup: /dev/way: %s\n",
			strerror(errno));
		return 1;
	}

	for (i = 0; i < count; i++) {
		if (!(tests[i].modes & 1 << mode))
			continue;
		test_name = tests[i].name + 2;
		test_failed = 0;
		tests[i].fn();
		ran++;
		if (test_failed)
			failed++;
		else
			dprintf(1, "WAY-AUDITTEST ok %s\n", test_name);
	}
	dprintf(1, "WAY-AUDITTEST %u tests, %u failed\n", ran, failed);
	return failed ? 1 : 0;
}
