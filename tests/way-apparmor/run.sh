#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boots the apparmor-test kernel (kernel/variants.conf: the dev variant with AppArmor and the
# kernel's page-allocation fault injection, tests/way-apparmor/kernel.config) in the small guest
# of tools/run-vm.sh and runs test.sh there. Passes when tools/run-vm.sh prints PASS (the kernel
# log holds no splat and no record of priority 0 to 4; this suite has no entry in
# tools/kernel-log.allow) and its console holds test.sh's own lines: its first and last checks
# and "checks failed=0", with no FAILED line (tools/instance/guest-lines.sh).
#
# Usage: sh tests/way-apparmor/run.sh
# Takes WL_KERNEL_SRC, or WL_KERNEL_OUT for a build that exists (see tools/kernel-out.sh);
# without them it builds the apparmor-test variant of linux/.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
. "$WL/tools/kernel-out.sh"
kernel_out apparmor-test
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-apparmor/build.sh")
WL_GUEST_PAYLOAD="$payload" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" way-apparmor
# The slab allocator's checks on the cache the suite's small policy blobs come from: a freed
# blob is poisoned and a free of a pointer that is not an allocation is reported (test.sh, the
# strings the loader keeps). Pointers stay hashed (hash_pointers=always): slub_debug alone turns
# their hashing off and says so at priority 4.
# Of the KUnit suites this variant builds, only AppArmor's runs (kunit.filter_glob): KUnit also
# builds the kernel's Rust tests, one of whose work items is reported for hogging a CPU.
WL_VM_APPEND="slub_debug=FP,kmalloc-2k hash_pointers=always kunit.filter_glob=apparmor_policy_unpack ${WL_VM_APPEND:-}"
export WL_VM_APPEND
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-apparmor INSTANCE_FAILED='WAY-APPARMOR FAILED'
vm_boot way-apparmor way-apparmor 'WAY-APPARMOR ok apparmor_is_on
WAY-APPARMOR ok kunit_suite_passed
WAY-APPARMOR ok rename_cut_is_not_listed
WAY-APPARMOR checks failed=0'
printf 'way-apparmor: PASS (%s)\n' "$vm_console"
