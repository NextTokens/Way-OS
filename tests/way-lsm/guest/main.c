// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Guest test of the Way security module. Runs as root inside the development
 * guest and judges the module only through its interface: the LSM attribute
 * system calls, /dev/way, and what the kernel then allows or refuses.
 *
 * Prints one "WAY-LSMTEST ok <test>" or "WAY-LSMTEST FAILED <test> ..." line
 * per test and exits non-zero if any failed. With --show it only writes its
 * own principal to standard output, for the checks that cross an exec. With
 * --routes it runs only the tests of t_routes.c and t_handed.c, each of
 * which then needs its route built (the red-team kernel has them all).
 */
#include <stdio.h>
#include <stdlib.h>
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
	TEST(t_agent_cannot_join_the_process_connector),
	TEST(t_agent_cannot_unload_a_kexec_image),
	TEST(t_agent_fanotify_group_names_nobody),
	TEST(t_agent_reads_a_handed_fanotify_group_as_its_own),
	TEST(t_agent_decides_nothing_through_a_handed_permission_group),
	TEST(t_event_read_before_minting_is_not_answered_after),
	TEST(t_agent_gains_nothing_through_a_ring_personality),
	TEST(t_agent_cannot_use_foreign_ring_personality),
	TEST(t_mint_refuses_a_deferred_ring_request),
	TEST(t_mint_refuses_a_task_context_only_ring),
	TEST(t_mint_requires_releasing_all_ring_holders),
	TEST(t_mint_refuses_an_inherited_sqpoll_ring),
	TEST(t_agent_cannot_use_a_kept_or_handed_perf_event),
	TEST(t_peer_query_returns_the_peers_principal),
	TEST(t_peer_query_works_for_a_socket_peer),
	TEST(t_peer_query_fails_cleanly),
};

static int is_route_test(void (*fn)(void))
{
	return fn == t_agent_cannot_join_the_process_connector ||
	       fn == t_agent_cannot_unload_a_kexec_image ||
	       fn == t_agent_fanotify_group_names_nobody ||
	       fn == t_agent_reads_a_handed_fanotify_group_as_its_own ||
	       fn == t_agent_decides_nothing_through_a_handed_permission_group ||
	       fn == t_event_read_before_minting_is_not_answered_after ||
	       fn == t_agent_gains_nothing_through_a_ring_personality ||
	       fn == t_agent_cannot_use_foreign_ring_personality ||
	       fn == t_mint_refuses_a_deferred_ring_request ||
	       fn == t_mint_refuses_a_task_context_only_ring ||
	       fn == t_mint_requires_releasing_all_ring_holders ||
	       fn == t_mint_refuses_an_inherited_sqpoll_ring ||
	       fn == t_agent_cannot_use_a_kept_or_handed_perf_event;
}

int main(int argc, char **argv)
{
	unsigned int i, ran = 0, failed = 0;
	const unsigned int count = sizeof(tests) / sizeof(tests[0]);

	if (argc > 1 && !strcmp(argv[1], "--show"))
		return show_principal();
	if (argc > 2 && !strcmp(argv[1], "--ring-exec"))
		return ring_exec_holder(atoi(argv[2]));
	if (argc > 1 && !strcmp(argv[1], "--taskctx")) {
		int sqpoll_failed;

		/* Baseline identity: SQPOLL is refused while the plain ring leaks. */
		test_name = "mint_refuses_an_inherited_sqpoll_ring";
		t_mint_refuses_an_inherited_sqpoll_ring();
		sqpoll_failed = test_failed;
		test_failed = 0;
		test_name = "mint_refuses_a_task_context_only_ring";
		t_mint_refuses_a_task_context_only_ring();
		return sqpoll_failed || test_failed ? 1 : 0;
	}
	routes_strict = argc > 1 && !strcmp(argv[1], "--routes");

	for (i = 0; i < count; i++) {
		if (routes_strict && !is_route_test(tests[i].fn))
			continue;
		test_name = tests[i].name + 2;
		test_failed = 0;
		tests[i].fn();
		ran++;
		if (test_failed)
			failed++;
		else
			dprintf(1, "WAY-LSMTEST ok %s\n", test_name);
	}
	dprintf(1, "WAY-LSMTEST %u tests, %u failed\n", ran, failed);
	return failed ? 1 : 0;
}
