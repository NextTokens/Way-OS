# SPDX-License-Identifier: GPL-3.0-or-later
# The host suite's verdict (tests/way-tools/run.sh), sourced: every case is one call of expect,
# and the suite's verdict depends on every call, wherever it ran.
#
#   verdict_start <ledger file>   before the first case: the ledger, emptied
#   expect <want> <got> <name>    one case: prints one verdict line, "way-tools: ok <name> (<got>)"
#                                 or "way-tools: WRONG <name>: <got>, expected <want>" (on standard
#                                 error), and appends the same line to the ledger
#   verdict_end                   after the last case: the verdict, from the ledger
#
# The ledger is a file, so a case that runs in a subshell, a pipeline or a command substitution
# is in it even though the counters of the suite's own shell ($cases, $wrong) never see it. The
# verdict is read from the ledger: any WRONG line in it fails the suite. And the suite checks
# itself: the verdict lines printed (the ledger) must be exactly the cases its own shell counted,
# and its WRONG lines exactly the ones counted; a case run outside that shell, or a verdict line
# lost, fails the suite and says so. A got or a name over several lines is printed on one line
# (its line breaks as " | "), so that one case is one line.

verdict_start() {
    VERDICT_LEDGER=$1
    : > "${VERDICT_LEDGER:?}"
    cases=0
    wrong=0
}

verdict_line() { printf '%s' "$1" | awk 'BEGIN { ORS = "" } NR > 1 { print " | " } { print }'; }

expect() {
    cases=$((cases + 1))
    if [ "$1" = "$2" ]; then
        printf 'way-tools: ok %s (%s)\n' "$(verdict_line "$3")" "$(verdict_line "$2")" | tee -a "${VERDICT_LEDGER:?}"
    else
        wrong=$((wrong + 1))
        printf 'way-tools: WRONG %s: %s, expected %s\n' "$(verdict_line "$3")" "$(verdict_line "$2")" "$(verdict_line "$1")" |
            tee -a "${VERDICT_LEDGER:?}" >&2
    fi
}

verdict_end() {
    printed=$(grep -c '^way-tools: \(ok\|WRONG\) ' "${VERDICT_LEDGER:?}" || true)
    failed=$(grep -c '^way-tools: WRONG ' "$VERDICT_LEDGER" || true)
    total=$(wc -l < "$VERDICT_LEDGER")
    echo "way-tools: self-check: $printed verdict lines printed ($failed WRONG), $cases cases counted ($wrong WRONG) by the suite's own shell"
    if [ "$printed" -ne "$cases" ] || [ "$failed" -ne "$wrong" ] || [ "$total" -ne "$printed" ]; then
        echo "way-tools: FAIL (self-check: the suite printed $printed verdict lines, $failed of them WRONG, and its own shell counted $cases cases, $wrong of them WRONG: a case ran outside the suite's shell, in a subshell, a pipeline or a command substitution, or a verdict line was lost)" >&2
        return 1
    fi
    if [ "$failed" -ne 0 ]; then
        echo "way-tools: FAIL ($failed of $printed cases gave another verdict than expected)" >&2
        return 1
    fi
    echo "way-tools: PASS ($printed cases)"
}
