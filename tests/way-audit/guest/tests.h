/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Every test of the guest program. main.c says which run in which mode. */
#ifndef TESTS_H
#define TESTS_H

/* t_records.c */
void t_chain_starts_with_a_start_record(void);
void t_mint_is_recorded(void);
void t_refused_mint_is_recorded(void);
void t_drop_is_recorded(void);
void t_each_refusal_is_recorded(void);
void t_delegated_refusal_names_the_agent(void);

/* t_user.c */
void t_user_record_carries_the_kernels_view_of_its_writer(void);
void t_user_record_of_an_agent_names_the_agent(void);
void t_unprivileged_agent_emits_with_its_way_right(void);
void t_writing_needs_the_right(void);
void t_reading_needs_the_right(void);
void t_malformed_requests_are_refused(void);

/* t_verify.c */
void t_chain_verifies(void);
void t_register_matches_the_records(void);
void t_without_a_tpm_the_chain_says_unanchored(void);
void t_old_records_leave_the_ring_and_the_chain_goes_on(void);
void t_a_foreign_extension_is_noticed(void);

/* t_flood.c */
void t_flood_is_bounded_and_counted(void);
void t_a_writer_over_its_limit_is_told(void);
void t_one_users_agents_leave_other_users_alone(void);

/* t_tamper.c */
void t_the_normal_image_has_no_way_to_tamper(void);
void t_any_changed_byte_is_found(void);
void t_a_consistent_rewrite_is_caught_by_the_register(void);

#endif /* TESTS_H */
