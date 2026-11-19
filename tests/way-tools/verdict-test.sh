#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host cases of the host suite's own verdict (tests/way-tools/verdict.sh): small suites, each
# under set -eu as tests/way-tools/run.sh is, with the exit status and the last line they must give.
#
# Usage: sh tests/way-tools/verdict-test.sh
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/verdict-test
rm -rf "${SCRATCH:?}"
mkdir -p "$SCRATCH"
total=0
bad=0
# suite <name> <status wanted> <last line wanted (a grep pattern)> <body>
suite() {
    total=$((total + 1))
    printf '%s\n' 'set -eu' ". \"$WL/tests/way-tools/verdict.sh\"" "verdict_start \"$SCRATCH/$1.ledger\"" "$4" 'verdict_end' > "$SCRATCH/$1.sh"
    status=0
    sh "$SCRATCH/$1.sh" > "$SCRATCH/$1.out" 2>&1 || status=$?
    last=$(tail -n 1 "$SCRATCH/$1.out")
    if [ "$status" -eq "$2" ] && printf '%s\n' "$last" | grep -q -- "$3"; then
        echo "verdict-test: ok $1 (status $status: $last)"
    else
        bad=$((bad + 1))
        echo "verdict-test: WRONG $1: status $status, last line: $last; wanted status $2 and $3" >&2
    fi
}
suite all-ok 0 '^way-tools: PASS (3 cases)$' 'expect a a one; expect b b two; expect c c three'
suite parent-wrong 1 '^way-tools: FAIL (1 of 3 cases' 'expect a a one; expect b x two; expect c c three'
suite subshell-wrong 1 'self-check' 'expect a a one; ( expect b x "in a subshell" ); expect c c three'
suite subshell-ok 1 'self-check' 'expect a a one; ( expect b b "in a subshell" ); expect c c three'
suite pipeline-ok 1 'self-check' 'printf "x\n" | while read -r x; do expect a a "in a pipeline"; done; expect c c three'
suite substitution-ok 1 'self-check' 'got=$(expect a a "in a substitution"); expect c c three'
suite substitution-wrong 1 'self-check' 'got=$(expect a x "in a substitution" 2>&1); expect c c three'
suite file-fed-loop-ok 0 '^way-tools: PASS (2 cases)$' 'printf "x\ny\n" > "$VERDICT_LEDGER.in"; while read -r x; do expect a a "loop $x"; done < "$VERDICT_LEDGER.in"'
suite multi-line-got 0 '^way-tools: PASS (2 cases)$' 'expect "$(printf "a\nb")" "$(printf "a\nb")" "two lines"; expect c c three'
suite multi-line-wrong 1 '^way-tools: FAIL (1 of 1 cases' 'expect a "$(printf "x\ny")" "two lines, wrong"'
suite lost-line 1 'self-check' 'expect a a one; expect b b two; : > "$VERDICT_LEDGER"; expect c c three'
suite child-ok-lines 0 '^way-tools: PASS (1 cases)$' 'echo "way-tools: ok a line some program printed"; expect a a one'
suite no-case 0 '^way-tools: PASS (0 cases)$' ':'
# Each case printed exactly one line into the ledger: the multi-line got is one line.
lines=$(grep -c '^way-tools: ' "$SCRATCH/multi-line-got.ledger" || true)
total=$((total + 1))
if [ "$lines" -eq 2 ]; then
    echo "verdict-test: ok one ledger line per case for a got of two lines (2 lines)"
else
    bad=$((bad + 1))
    echo "verdict-test: WRONG one ledger line per case for a got of two lines: $lines lines" >&2
fi
if [ "$bad" -ne 0 ]; then
    echo "verdict-test: FAIL ($bad of $total)" >&2
    exit 1
fi
echo "verdict-test: PASS ($total cases)"
