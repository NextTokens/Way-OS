#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host suite of the linkage policy (docs/interfaces/way-linkpolicy.md). No guest, no network.
#
#  1. Every row of image/programs.policy built through its recipe into a fresh folder, with the
#     selected tool root's compilers (tools/toolroot-bin, first on PATH by env.sh) and its
#     libraries, linked as the image builder links
#     them (LINK=dynamic, image/guest-build.sh), and each file judged against its
#     row (tools/linkpolicy.py --expect host: the target row, or the host expectation where the
#     row names one), with this tree, the home folder and the scratch folder as paths that must
#     not be in it.
#  2. The policy file is well formed, every recipe of it is built, and no file is left unjudged.
#  3. The failing cases (cases.py): a file built here that fails each rule, crafted files that
#     must be refused, malformed policies, and the flag set's own refusals.
#  4. The Debian measurement's payload (guest/run.sh) calls each recipe with the link words of
#     the image's own build (recipe_words.py); controls: a copy without LINK=dynamic, and the
#     payload of 514897f7 (which measured static builds of ten dynamic rows), are refused.
#
# Usage: sh tests/way-linkpolicy/run.sh
#   WL_LINKPOLICY_TEST_SCRATCH  scratch (default local/tmp/way-linkpolicy-test)
#   WL_KERNEL_SRC               kernel tree for the interface headers (default linux/)
# The last line says how many checks did not hold; exit status 0 only when none.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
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
    make -s -C services/auditlog OUT="$B/auditlog" KERNEL_SRC="$KSRC" LINK=dynamic &&
    make -s -C services -f broker/Makefile way-ask OUT_ROOT="$B/ask" TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror &&
    WL_AGENTIC_OUT="$B/agentic" WL_AGENTIC_SCRATCH="$S/agentic-scratch" WL_KERNEL_SRC="$KSRC" \
        sh services/agentic/build.sh kernel LINK=dynamic &&
    sh desktop/prompt/build.sh OUT="$B/prompt" KERNEL_SRC="$KSRC" LINK=dynamic &&
    sh image/programs.sh OUT="$B/image" KERNEL_SRC="$KSRC" LINK=dynamic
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
# Every ELF file the recipes build that the policy does not name would be a file no row judges.
unjudged=$(sh tests/way-linkpolicy/unjudged.sh "$B" "$S/rows" | tr '\n' ' ')
[ -z "$unjudged" ]; check $? "every program the recipes build has a row${unjudged:+ (not: $unjudged)}"
[ "$rows" -eq 23 ]; check $? "the policy names the 23 compiled files of the inventory ($rows rows)"
rc=0
toolroot_python tests/way-linkpolicy/cases.py "$S/cases" > "$S/cases.log" 2>&1 || rc=$?
grep -E '^(FAIL|note)' "$S/cases.log" || true
check "$rc" "$(tail -n 1 "$S/cases.log")"
rc=0
python3 -I tests/way-linkpolicy/recipe_words.py > "$S/recipe-words.log" 2>&1 || rc=$?
grep '^recipe-words: FAIL' "$S/recipe-words.log" || true
check "$rc" "the Debian measurement links each recipe as the image build does ($(tail -n 1 "$S/recipe-words.log"))"
sed 's/ LINK=dynamic//' tests/way-linkpolicy/guest/run.sh > "$S/guest-run-static.sh"
rc=0
python3 -I tests/way-linkpolicy/recipe_words.py "$S/guest-run-static.sh" > "$S/recipe-words-control.log" 2>&1 || rc=$?
[ "$rc" = 1 ] && grep -q '^recipe-words: FAIL prompt: ' "$S/recipe-words-control.log"
check $? "the control: a measurement without LINK=dynamic is refused"
if git cat-file -e 514897f7:tests/way-linkpolicy/guest/run.sh 2> /dev/null; then
    git show 514897f7:tests/way-linkpolicy/guest/run.sh > "$S/guest-run-earlier.sh"
    rc=0
    python3 -I tests/way-linkpolicy/recipe_words.py "$S/guest-run-earlier.sh" > "$S/recipe-words-earlier.log" 2>&1 || rc=$?
    [ "$rc" = 1 ] && grep -q '^recipe-words: 4 of 6 recipes differ$' "$S/recipe-words-earlier.log"
    check $? "the control: the measurement of 514897f7 is refused (auditlog, agentic, image, prompt)"
else
    echo "note: no commit 514897f7 in this repository; its control is not run"
fi
echo "way-linkpolicy: $failed failed"
[ "$failed" -eq 0 ]
