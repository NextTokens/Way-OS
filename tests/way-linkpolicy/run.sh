#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host suite of the linkage policy (docs/interfaces/way-linkpolicy.md). No guest, no network.
#
#  1. Every row of image/programs.policy built through its recipe into a fresh folder, with the
#     build machine's compilers and the tool root's libraries, and each file judged against its
#     row (tools/linkpolicy.py --expect host: the target row, or the host expectation where the
#     row names one), with this tree, the home folder and the scratch folder as paths that must
#     not be in it.
#  2. The policy file is well formed, every recipe of it is built, and no file is left unjudged.
#  3. The failing cases (cases.py): a file built here that fails each rule, crafted files that
#     must be refused, malformed policies, and the flag set's own refusals.
#
# Usage: sh tests/way-linkpolicy/run.sh
#   WL_LINKPOLICY_TEST_SCRATCH  scratch (default local/tmp/way-linkpolicy-test)
#   WL_KERNEL_SRC               kernel tree for the interface headers (default linux/)
# The last line says how many checks did not hold; exit status 0 only when none.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
S=${WL_LINKPOLICY_TEST_SCRATCH:-$WL/local/tmp/way-linkpolicy-test}
KSRC=${WL_KERNEL_SRC:-$WL/linux}
# Compilers, crafted files and checks run with a core limit of exactly 1 byte.
prlimit --pid $$ --core=1:1
[ "$(prlimit --pid $$ --core --noheadings --output SOFT,HARD | tr -s ' ')" = "1 1" ] ||
    { echo 'way-linkpolicy: the core limit of 1 byte could not be set' >&2; exit 2; }
rm -rf "${S:?}"
B=$S/build
mkdir -p "$B" "$S/verdicts" "$S/tmp"
export TMPDIR=$S/tmp
cd "$WL"
failed=0
check() {
    if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; failed=$((failed + 1)); fi
}
python3 -I tools/linkpolicy.py --check > /dev/null 2>&1; check $? 'the policy file is well formed'
status=0
{
    make -s -C services BACKEND=kernel OUT="$B/w1" KERNEL_SRC="$KSRC" &&
    make -s -C services/auditlog OUT="$B/auditlog" KERNEL_SRC="$KSRC" &&
    make -s -C services -f broker/Makefile way-ask OUT_ROOT="$B/ask" TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror &&
    WL_AGENTIC_OUT="$B/agentic" WL_AGENTIC_SCRATCH="$S/agentic-scratch" WL_KERNEL_SRC="$KSRC" \
        sh services/agentic/build.sh kernel &&
    sh desktop/build.sh OUT="$B/desktop" KERNEL_SRC="$KSRC" &&
    sh desktop/prompt/build.sh OUT="$B/prompt" KERNEL_SRC="$KSRC" &&
    sh image/programs.sh OUT="$B/image" KERNEL_SRC="$KSRC"
} > "$S/build.log" 2>&1 || status=$?
check "$status" "every recipe builds (log: $S/build.log)"
python3 -I tools/linkpolicy.py --rows > "$S/rows"
rows=0
while IFS="$(printf '\t')" read -r name recipe built; do
    rows=$((rows + 1))
    rc=0
    python3 -I tools/linkpolicy.py --expect host --forbid "$WL" --forbid "$S" \
        ${HOME:+--forbid "$HOME"} "$name" "$B/$recipe/$built" > "$S/verdicts/$name" 2>&1 || rc=$?
    check "$rc" "$(tail -n 1 "$S/verdicts/$name")"
done < "$S/rows"
# Every recipe's output that the policy does not name would be a file no row judges.
unjudged=$(cd "$B" && find . -type f -perm -u+x ! -name '*.o' ! -name '*.a' ! -name '*.d' \
    ! -name '*.h' ! -name 'auditlog-tests' | sed 's@^\./@@' | LC_ALL=C sort |
    while read -r path; do
        cut -f2,3 "$S/rows" | tr '\t' '/' | grep -qx "$path" || printf '%s ' "$path"
    done)
[ -z "$unjudged" ]; check $? "every program the recipes build has a row${unjudged:+ (not: $unjudged)}"
[ "$rows" -eq 24 ]; check $? "the policy names the 24 compiled files of the inventory ($rows rows)"
rc=0
python3 -I tests/way-linkpolicy/cases.py "$S/cases" > "$S/cases.log" 2>&1 || rc=$?
grep -E '^(FAIL|note)' "$S/cases.log" || true
check "$rc" "$(tail -n 1 "$S/cases.log")"
echo "way-linkpolicy: $failed failed"
[ "$failed" -eq 0 ]
