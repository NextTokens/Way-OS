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
# Writes <scratch>/verdicts/<program>.target (and .host where the row has a host expectation),
# <scratch>/describe/<probe>, and <scratch>/summary.txt; the last line says how many rows
# failed their target and why, for the report.
#   WL_LINKPOLICY_SCRATCH  scratch (default local/tmp/way-linkpolicy-debian); its folder name
#                          is the run's suite word
#   WL_KERNEL_SRC          kernel tree (default linux/)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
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
[ "$status" -eq 0 ] && [ -n "$run" ] || { echo "way-linkpolicy: debian: FAIL the instance run failed (see $S/run.out)"; exit 1; }
printf '%s\n' "$run" > "$S/run"
results=$run/results
[ -d "$results" ] && [ ! -L "$results" ] || { echo 'way-linkpolicy: debian: FAIL no results folder of its own'; exit 1; }
failed=0
target_failures=
unjudged=
python3 -I tools/linkpolicy.py --rows > "$S/rows"
while IFS="$(printf '\t')" read -r name recipe built; do
    file=$results/out/$recipe/$built
    if [ ! -f "$file" ] || [ -L "$file" ]; then
        echo "way-linkpolicy: debian: $name: not built"
        failed=$((failed + 1))
        target_failures="$target_failures $name(not-built)"
        continue
    fi
    rc=0
    prlimit --core=1:1 -- python3 -I tools/linkpolicy.py --expect target --forbid /var/tmp/way-build \
        "$name" "$file" > "$S/verdicts/$name.target" 2>&1 || rc=$?
    tail -n 1 "$S/verdicts/$name.target"
    # Status 4: every rule it could judge holds, one could not be judged on this compiler.
    if [ "$rc" -eq 4 ]; then
        unjudged="$unjudged $name"
    elif [ "$rc" -ne 0 ]; then
        failed=$((failed + 1))
        target_failures="$target_failures $name($(sed -n 's/^linkpolicy: FAIL [^:]*: //p; s/^linkpolicy: REFUSED [^:]*: /refused: /p' "$S/verdicts/$name.target" | tr ' ' ','))"
    fi
    prlimit --core=1:1 -- python3 -I tools/linkpolicy.py --expect host --forbid /var/tmp/way-build \
        "$name" "$file" > "$S/verdicts/$name.host" 2>&1 || true
    grep -q 'against the host expectation' "$S/verdicts/$name.host" && tail -n 1 "$S/verdicts/$name.host" || true
done < "$S/rows"
for probe in rust-dynamic c-dynamic c-static-pie c-plain; do
    if [ -f "$results/probe/$probe" ] && [ ! -L "$results/probe/$probe" ]; then
        prlimit --core=1:1 -- python3 -I tools/linkpolicy.py --describe "$results/probe/$probe" > "$S/describe/$probe" 2>&1 || true
    fi
done
{
    printf 'run %s\n' "$run"
    cat "$results/recipes.txt"
    printf 'target failures %s:%s\n' "$failed" "$target_failures"
    printf 'not judged on this compiler (fortify):%s\n' "$unjudged"
} > "$S/summary.txt"
echo "way-linkpolicy: debian: measured, $failed row(s) not holding their target:$target_failures; fortify not judged on this compiler:$unjudged"
