#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The agentic image's console drain, executed once as the program its recipe builds for the image
# (services/agentic/build.sh kernel LINK=dynamic: a dynamic position-independent executable, as
# its policy row states), in a Debian test instance (tests/way-linkpolicy/drain/run.sh says what
# it checks). It boots one instance: run it under
# the heavy lane, outermost (this script takes no lock itself):
#     flock local/locks/lane-heavy.lock sh tests/way-linkpolicy/drain.sh
#   WL_LINKPOLICY_DRAIN_SCRATCH  scratch (default local/tmp/way-linkpolicy-drain)
#   WL_KERNEL_SRC                kernel tree (default linux/)
#   WL_KERNEL_OUT                the kernel build to boot (default: the instance variant, built
#                                when absent; a given one must exist)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
S=${WL_LINKPOLICY_DRAIN_SCRATCH:-$WL/local/tmp/way-linkpolicy-drain}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
# The instance's kernel, asked through tools/kernel-out.sh as every suite asks for its own: the
# instance variant, built when absent; a given WL_KERNEL_OUT is used as it is.
. "$WL/tools/kernel-out.sh"
kernel_out instance
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$S/tmp
mkdir -p "$S/payload" "$TMPDIR"
cd "$WL"
WL_AGENTIC_OUT=$S/build WL_AGENTIC_SCRATCH=$S/build-scratch sh services/agentic/build.sh kernel LINK=dynamic > "$S/build.log" 2>&1
# The file that runs is the one the policy judges: its row (a dynamic PIE, the C library's symbols
# no newer than the Debian guest's).
python3 -I tools/linkpolicy.py --forbid "$WL" console-drain "$S/build/bin/console-drain" > "$S/verdict"
tail -n 1 "$S/verdict"
cp "$S/build/bin/console-drain" "$WL/tests/way-linkpolicy/drain/run.sh" "$S/payload/"
printf 'debian\n' > "$S/payload/bases"
status=0
WL_INSTANCE_DIST=debian WL_VM_SECONDS=180 sh tools/instance/run-instance.sh "$S/payload" > "$S/run.out" 2>&1 || status=$?
grep -E '^(WAY-DRAIN|run-instance:)' "$S/run.out" || true
[ "$status" -eq 0 ] && grep -q '^WAY-DRAIN PASS' "$S/run.out" ||
    { echo "way-linkpolicy: drain: FAIL (see $S/run.out)"; exit 1; }
echo 'way-linkpolicy: drain: PASS'
