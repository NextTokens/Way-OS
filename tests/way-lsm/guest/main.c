// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Guest test of the Way security module. Runs as root inside the development
 * guest and judges the module only through its interface: the LSM attribute
 * system calls, /dev/way, and what the kernel then allows or refuses.
 *
 * Prints one "WAY-LSMTEST ok <test>" or "WAY-LSMTEST FAILED <test> ..." line
 * per test and exits non-zero if any failed. With --show it only writes its
 * own principal to standard output, for the checks that cross an exec.
 */
#include <stdio.h>
#include <string.h>

#include "harness.h"
#include "tests.h"

#define TEST(fn) { #fn, fn }

static const struct {
	const char *name;
	void (*fn)(void);
} tests[] = {
	TEST(t_module_is_listed),
	TEST(t_first_process_holds_every_right),
	TEST(t_get_follows_the_lsm_calls),
	TEST(t_set_refuses_malformed_requests),
	TEST(t_drop_cannot_be_undone),
	TEST(t_mint_needs_the_right),
	TEST(t_mint_needs_a_single_thread),
	TEST(t_mint_makes_distinct_agents_that_cannot_mint),
	TEST(t_setuid_program_keeps_the_principal),
	TEST(t_refusals_are_reported_routine_looks_are_not),
	TEST(t_agent_cannot_load_modules),
	TEST(t_agent_cannot_request_modules),
	TEST(t_agent_cannot_use_bpf),
	TEST(t_agent_cannot_trace_other_principals),
	TEST(t_agent_cannot_signal_other_principals),
	TEST(t_agent_cannot_signal_through_a_file),
	TEST(t_peer_query_returns_the_peers_principal),
	TEST(t_peer_query_works_for_a_socket_peer),
	TEST(t_peer_query_fails_cleanly),
};

int main(int argc, char **argv)
{
	unsigned int i, failed = 0;
	const unsigned int count = sizeof(tests) / sizeof(tests[0]);

	if (argc > 1 && !strcmp(argv[1], "--show"))
		return show_principal();

	for (i = 0; i < count; i++) {
		test_name = tests[i].name + 2;
		test_failed = 0;
		tests[i].fn();
		if (test_failed)
			failed++;
		else
			dprintf(1, "WAY-LSMTEST ok %s\n", test_name);
	}
	dprintf(1, "WAY-LSMTEST %u tests, %u failed\n", count, failed);
	return failed ? 1 : 0;
}
