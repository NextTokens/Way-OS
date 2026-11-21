# SPDX-License-Identifier: GPL-3.0-or-later
# The host suite's verdict (tests/way-tools/run.sh), sourced: every case is one call of expect,
# and the suite's verdict depends on every call, wherever it ran.
#
#   verdict_start <ledger file>   before the first case: the ledger, emptied, opened by its first
#                                 line, "way-tools-ledger: open"
#   expect <want> <got> <name>    one case: appends its verdict line to the ledger, THEN prints the
#                                 same line, "way-tools: ok <name> (<got>)" or, on standard error,
#                                 "way-tools: WRONG <name>: <got>, expected <want>"
#   verdict_skip <what>           records a named skipped part in the same ledger
#   verdict_end                   after the last case: waits for the shell's background jobs,
#                                 closes the ledger, and gives the verdict from it
#
# What it holds: the ledger is a file, written before anything is printed, so a case that runs
# in a subshell, a pipeline (even one whose reader has gone: the print fails, the ledger line is
# already there), a command substitution or a background job of the suite's shell is in it,
# though the counters of the suite's own shell ($cases, $wrong) never see it. Any WRONG line in
# the ledger fails the suite. The suite checks itself: the ledger must be its opening line and
# then exactly the cases its own shell counted, as many WRONG as it counted, plus named skips
# recorded through verdict_skip, and nothing else; a case run outside that shell, a lost,
# emptied or extra ledger line fails the suite and says
# so. Once the verdict is given the ledger is closed: a later expect in the suite's shell (after
# verdict_end, in an EXIT trap) prints that it came too late and exits with status 1. A got or a
# name over several lines is printed on one line (its line breaks as " | "): one case, one line.
#
# What it canNOT catch: code in the suite's own shell that changes the counters and the ledger
# together (it can make any verdict it likes: the check is against mistakes, not against the
# suite's own code), and a process that is not a job of the suite's shell (started detached from
# a subshell, say) and writes after the suite has exited. A program the suite runs counts by its
# exit status only, as one case.

verdict_start() {
    VERDICT_LEDGER=$1
    printf '%s\n' 'way-tools-ledger: open' > "${VERDICT_LEDGER:?}"
    VERDICT_CLOSED=0
    cases=0
    wrong=0
}

verdict_line() { printf '%s' "$1" | awk 'BEGIN { ORS = "" } NR > 1 { print " | " } { print }'; }

expect() {
    if [ "${VERDICT_CLOSED:-0}" != 0 ]; then
        printf 'way-tools: WRONG %s: a case after the verdict was given\n' "$(verdict_line "$3")" >> "${VERDICT_LEDGER:?}"
        echo "way-tools: FAIL (a case after the verdict was given: $(verdict_line "$3"))" >&2
        exit 1
    fi
    cases=$((cases + 1))
    if [ "$1" = "$2" ]; then
        verdict_said=$(printf 'way-tools: ok %s (%s)' "$(verdict_line "$3")" "$(verdict_line "$2")")
        printf '%s\n' "$verdict_said" >> "${VERDICT_LEDGER:?}"
        printf '%s\n' "$verdict_said"
    else
        wrong=$((wrong + 1))
        verdict_said=$(printf 'way-tools: WRONG %s: %s, expected %s' "$(verdict_line "$3")" "$(verdict_line "$2")" "$(verdict_line "$1")")
        printf '%s\n' "$verdict_said" >> "${VERDICT_LEDGER:?}"
        printf '%s\n' "$verdict_said" >&2
    fi
}

verdict_skip() {
    if [ "${VERDICT_CLOSED:-0}" != 0 ]; then
        printf 'way-tools: WRONG a skip after the verdict was given\n' >> "${VERDICT_LEDGER:?}"
        echo 'way-tools: FAIL (a skip after the verdict was given)' >&2
        exit 1
    fi
    [ -n "${1:-}" ] || { echo 'way-tools: FAIL (a skip needs a name)' >&2; exit 1; }
    printf 'way-tools-ledger: skipped %s\n' "$(verdict_line "$1")" >> "${VERDICT_LEDGER:?}"
}

verdict_end() {
    # The suite's background jobs write their cases before the ledger is read.
    wait
    VERDICT_CLOSED=1
    opened=$(head -n 1 "${VERDICT_LEDGER:?}")
    printed=$(grep -E -c '^way-tools: (ok|WRONG) ' "$VERDICT_LEDGER" || true)
    failed=$(grep -E -c '^way-tools: WRONG ' "$VERDICT_LEDGER" || true)
    skipped=$(grep -E -c '^way-tools-ledger: skipped .+' "$VERDICT_LEDGER" || true)
    skip_names=$(sed -n 's/^way-tools-ledger: skipped //p' "$VERDICT_LEDGER" |
        awk 'NF { if (seen) printf ", "; printf "%s", $0; seen = 1 }')
    skip_note=''
    [ "$skipped" -eq 0 ] || skip_note="; $skipped skipped: $skip_names"
    total=$(wc -l < "$VERDICT_LEDGER")
    others=$((total - printed - skipped))
    [ "$opened" != 'way-tools-ledger: open' ] || others=$((others - 1))
    echo "way-tools: self-check: $printed verdict lines printed ($failed WRONG) in a ledger of $total lines, $cases cases counted ($wrong WRONG) by the suite's own shell"
    if [ "$opened" != 'way-tools-ledger: open' ] || [ "$printed" -ne "$cases" ] || [ "$failed" -ne "$wrong" ] ||
       [ "$total" -ne $((printed + skipped + 1)) ]; then
        echo "way-tools: FAIL (self-check: the ledger holds $printed verdict lines, $failed of them WRONG, in $total lines (its opening line $([ "$opened" = 'way-tools-ledger: open' ] && echo there || echo missing), $others other lines), and the suite's own shell counted $cases cases, $wrong of them WRONG: a case ran outside the suite's shell, in a subshell, a pipeline, a command substitution or a background job, or a ledger line was lost, emptied or added${skip_note})" >&2
        return 1
    fi
    if [ "$failed" -ne 0 ]; then
        echo "way-tools: FAIL ($failed of $printed cases gave another verdict than expected${skip_note})" >&2
        return 1
    fi
    echo "way-tools: PASS ($printed cases${skip_note})"
}
