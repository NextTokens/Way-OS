#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the payload, pack it into an initramfs of its own and boot the guest.
#
# Usage: sh tests/way-audit/run.sh [normal|tamper|notpm]
#   normal  the normal image with a TPM: everything but tampering
#   tamper  the test image, which can damage its own records, with a TPM
#   notpm   the normal image without a TPM: the chain works, unanchored
# Takes the variables of build.sh, and WL_KERNEL_OUT for the kernel's build
# directory (default: the audit variant of kernel/variants.conf, or audit-test
# for tamper, built by tools/kernel-variant.sh). Passes when tools/run-vm.sh prints PASS and the
# console holds the guest's own lines for the mode: an ok line for every test of the mode and the
# summary with that many tests and none failed (tools/instance/guest-lines.sh,
# tests/way-audit/guest/main.c). The initramfs has a
# name of its own, so nobody else's is replaced.
#
# The TPM is an emulator that runs inside the guest (see build.sh and
# test.sh), so the guest is started without one.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-audit;       VARIANT=audit ;;
tamper) NAME=way-audit-test;  VARIANT=audit-test ;;
notpm)  NAME=way-audit-notpm; VARIANT=audit ;;
*) echo "run: mode must be normal, tamper or notpm" >&2; exit 2 ;;
esac
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-audit/build.sh" "$MODE")
# The tests need no module; the guest's init would load any it is given.
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-audit INSTANCE_FAILED='WAY-AUDITTEST FAILED'
# The tests of tests/way-audit/guest/main.c, in its order, each with the modes it runs in.
want=$(while read -r test modes; do
    case " $modes " in *" $MODE "*) printf 'WAY-AUDITTEST ok %s\n' "$test" ;; esac
done <<'TESTS'
the_normal_image_has_no_way_to_tamper normal notpm
chain_starts_with_a_start_record normal tamper notpm
mint_is_recorded normal tamper notpm
refused_mint_is_recorded normal tamper notpm
drop_is_recorded normal tamper notpm
each_refusal_is_recorded normal tamper notpm
delegated_refusal_names_the_agent normal tamper notpm
user_record_carries_the_kernels_view_of_its_writer normal tamper notpm
user_record_of_an_agent_names_the_agent normal tamper notpm
unprivileged_agent_emits_with_its_way_right normal tamper notpm
writing_needs_the_right normal tamper notpm
reading_needs_the_right normal tamper notpm
malformed_requests_are_refused normal tamper notpm
chain_verifies normal tamper notpm
register_matches_the_records normal tamper
without_a_tpm_the_chain_says_unanchored notpm
flood_is_bounded_and_counted normal tamper notpm
a_writer_over_its_limit_is_told normal tamper notpm
one_users_agents_leave_other_users_alone normal tamper notpm
any_changed_byte_is_found tamper
a_consistent_rewrite_is_caught_by_the_register tamper
old_records_leave_the_ring_and_the_chain_goes_on normal tamper notpm
a_foreign_extension_is_noticed normal tamper
TESTS
)
vm_boot "$NAME" "$NAME" "$want
WAY-AUDITTEST $(printf '%s\n' "$want" | grep -c .) tests, 0 failed"
printf 'way-audit: PASS %s (%s)\n' "$MODE" "$vm_console"
