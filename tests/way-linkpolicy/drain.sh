#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The agentic image's console drain, executed once as the static position-independent program
# its recipe builds (services/agentic/build.sh kernel), in a test instance on the default base
# (tests/way-linkpolicy/drain/run.sh says what it checks). It boots one instance: run it under
# the heavy lane, outermost (this script takes no lock itself):
#     flock local/locks/lane-heavy.lock sh tests/way-linkpolicy/drain.sh
#   WL_LINKPOLICY_DRAIN_SCRATCH  scratch (default local/tmp/way-linkpolicy-drain)
#   WL_KERNEL_SRC                kernel tree (default linux/)
#   WL_KERNEL_OUT                the instance kernel build to boot (it must exist)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
S=${WL_LINKPOLICY_DRAIN_SCRATCH:-$WL/local/tmp/way-linkpolicy-drain}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
: "${WL_KERNEL_OUT:?name the instance kernel build to boot}"
export WL_KERNEL_OUT
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$S/tmp
mkdir -p "$S/payload" "$TMPDIR"
cd "$WL"
WL_AGENTIC_OUT=$S/build WL_AGENTIC_SCRATCH=$S/build-scratch sh services/agentic/build.sh kernel > "$S/build.log" 2>&1
# The file that runs is a static PIE (this test guest is of the earlier base and carries a build of
# this machine); its verdict against the row, whose target is the image's dynamic one, is shown.
python3 -I tools/linkpolicy.py --expect host --forbid "$WL" console-drain "$S/build/bin/console-drain" > "$S/verdict"
tail -n 1 "$S/verdict"
cp "$S/build/bin/console-drain" "$WL/tests/way-linkpolicy/drain/run.sh" "$S/payload/"
printf 'ubuntu\n' > "$S/payload/bases"
status=0
WL_VM_SECONDS=180 sh tools/instance/run-instance.sh "$S/payload" > "$S/run.out" 2>&1 || status=$?
grep -E '^(WAY-DRAIN|run-instance:)' "$S/run.out" || true
[ "$status" -eq 0 ] && grep -q '^WAY-DRAIN PASS' "$S/run.out" ||
    { echo "way-linkpolicy: drain: FAIL (see $S/run.out)"; exit 1; }
echo 'way-linkpolicy: drain: PASS'
