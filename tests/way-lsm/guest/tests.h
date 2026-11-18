/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Every test of the guest program. main.c runs them in this order. */
#ifndef TESTS_H
#define TESTS_H

/* t_attr.c */
void t_module_is_listed(void);
void t_first_process_holds_every_right(void);
void t_get_follows_the_lsm_calls(void);
void t_set_refuses_malformed_requests(void);
void t_drop_cannot_be_undone(void);
void t_mint_needs_the_right(void);
void t_mint_needs_a_single_thread(void);
void t_mint_makes_distinct_agents_that_cannot_mint(void);
void t_setuid_program_keeps_the_principal(void);

/* t_enforce.c */
void t_refusals_are_reported_routine_looks_are_not(void);
void t_agent_cannot_load_modules(void);
void t_agent_cannot_request_modules(void);
void t_agent_cannot_use_bpf(void);
void t_agent_cannot_trace_other_principals(void);
void t_agent_cannot_signal_other_principals(void);
void t_agent_cannot_signal_through_a_file(void);

/* t_routes.c: set for `run.sh routes`, where every route must be built */
extern int routes_strict;
void t_agent_cannot_join_the_process_connector(void);
void t_agent_cannot_unload_a_kexec_image(void);
void t_agent_fanotify_group_names_nobody(void);

/* t_handed.c: a fanotify group another task made, in an agent's hands */
void t_agent_reads_a_handed_fanotify_group_as_its_own(void);
void t_agent_decides_nothing_through_a_handed_permission_group(void);
void t_event_read_before_minting_is_not_answered_after(void);
void t_agent_gains_nothing_through_a_ring_personality(void);
void t_agent_cannot_use_foreign_ring_personality(void);

/* t_credentials.c */
void t_mint_refuses_a_deferred_ring_request(void);
void t_mint_refuses_a_task_context_only_ring(void);
void t_mint_requires_releasing_all_ring_holders(void);
int ring_exec_holder(int fd);
void t_mint_refuses_an_inherited_sqpoll_ring(void);
void t_agent_cannot_use_a_kept_or_handed_perf_event(void);

/* t_peer.c */
void t_peer_query_returns_the_peers_principal(void);
void t_peer_query_works_for_a_socket_peer(void);
void t_peer_query_fails_cleanly(void);

#endif /* TESTS_H */
