#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Debian's compilers, once, in a Debian instance: every row of image/programs.policy compiled
# through its recipe there (tests/way-linkpolicy/guest/run.sh), and each built file judged on
# this machine against its row (tools/linkpolicy.py). A measurement and a first proof; nothing
# built there is installed anywhere. It boots one instance: run it under the heavy lane,
# outermost (this script takes no lock itself):
#     flock local/locks/lane-heavy.lock sh tests/way-linkpolicy/debian.sh
#
# The sources staged are the tracked files the recipes read (git ls-files) and the kernel's
# interface headers they copy; no compiled file is staged. The packages come from the pinned
# snapshot only (the payload runs the base's package-source step; run-instance.sh checks the
# run's indexes against tools/instance/debian/archive-pins). The results disk is read back by
# tools/readback.py inside run-instance.sh, never mounted.
#
# Writes <scratch>/verdicts/<program>.target and .host, <scratch>/describe/<probe> and
# <scratch>/summary.txt. The files are judged by tests/way-linkpolicy/measured.sh, whose last
# line and status are the measurement's: 0 only when every target row held; 1 when a row fails
# its target (the line says how many of those only where their temporary host expectation
# differs); 4 when no row fails and some were not judged on this compiler; 2 when the
# measurement did not complete.
#   WL_LINKPOLICY_SCRATCH  scratch (default local/tmp/way-linkpolicy-debian); its folder name
#                          is the run's suite word
#   WL_KERNEL_SRC          kernel tree (default linux/)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
S=${WL_LINKPOLICY_SCRATCH:-$WL/local/tmp/way-linkpolicy-debian}
KSRC=${WL_KERNEL_SRC:-$WL/linux}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$S/tmp
rm -rf "${S:?}/payload" "${S:?}/verdicts" "${S:?}/describe"
mkdir -p "$S/payload/src/linux/include/uapi/linux" "$S/verdicts" "$S/describe" "$TMPDIR"
cp "$WL/tests/way-linkpolicy/guest/run.sh" "$S/payload/run.sh"
printf 'debian\n' > "$S/payload/bases"
cd "$WL"
git ls-files -z services desktop/build.sh desktop/helper desktop/prompt \
    image/programs.sh image/firstboot.rs image/ai_setup.rs image/ai_setup_peer.c \
    image/ai_setup_client.c tests/way-audit/verify |
    xargs -0 cp --parents -t "$S/payload/src"
for h in way way_consent lsm landlock; do
    cp "$KSRC/include/uapi/linux/$h.h" "$S/payload/src/linux/include/uapi/linux/"
done
# No compiled file travels: the guest builds from sources alone.
if find "$S/payload" -type f -exec sh -c 'head -c 4 "$1" | grep -q "ELF"' _ {} \; -print | grep -q .; then
    echo 'way-linkpolicy: a compiled file is in the staged payload' >&2
    exit 1
fi
status=0
WL_INSTANCE_DIST=debian WL_INSTANCE_NET=1 WL_INSTANCE_RESULTS_SIZE=512M WL_VM_MEMORY=4096 \
    WL_VM_SECONDS=1500 sh tools/instance/run-instance.sh "$S/payload" > "$S/run.out" 2>&1 || status=$?
grep -E '^(WAY-|run-instance:|archive-pins:)' "$S/run.out" || true
run=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\)\/serial\.log, results in .*)$/\1/p' "$S/run.out" | tail -n 1)
[ "$status" -eq 0 ] && [ -n "$run" ] || { echo "way-linkpolicy: debian: FAIL the instance run failed (see $S/run.out)"; exit 2; }
printf '%s\n' "$run" > "$S/run"
results=$run/results
[ -d "$results" ] && [ ! -L "$results" ] || { echo 'way-linkpolicy: debian: FAIL no results folder of its own'; exit 2; }
status=0
sh tests/way-linkpolicy/measured.sh "$results" "$S/verdicts" > "$S/measured" 2>&1 || status=$?
cat "$S/measured"
for probe in rust-dynamic c-dynamic c-static-pie c-plain; do
    if [ -f "$results/probe/$probe" ] && [ ! -L "$results/probe/$probe" ]; then
        prlimit --core=1:1 -- python3 -I tools/linkpolicy.py --describe "$results/probe/$probe" > "$S/describe/$probe" 2>&1 || true
    fi
done
{
    printf 'run %s\n' "$run"
    cat "$results/recipes.txt"
    tail -n 1 "$S/measured"
} > "$S/summary.txt"
# The measurement's status is the judgement's (tests/way-linkpolicy/measured.sh): 0 only when
# every target row held, 1 when a row fails, 4 when none fails and some were not judged.
exit "$status"
