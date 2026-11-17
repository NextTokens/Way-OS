#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What a guest's log must not contain: the one place both runners take it from.
#
# tools/run-vm.sh and tools/instance/run-instance.sh pass a run only when this
# script finds nothing in the run's logs. It looks for two things:
#   - a failure marker of a suite, at the start of a line;
#   - a kernel splat: a report the kernel prints about itself (BUG, Oops, a
#     warning with its call trace, a sanitizer or lock-proof report, a stall, a
#     lockup, a hung task).
# It prints each such line once, the first ten of each kind, and says how many
# there were.
#
# Usage: sh tools/judge-log.sh [--journal <file>]... <log>...
#   <log>             a serial console log or the output of dmesg
#   --journal <file>  the output of journalctl: only its kernel lines are read
#                     (what user programs say there is not the kernel's word)
# Exit status: 0 when there is nothing, 1 when there is a marker or a splat,
# 2 when it was called wrongly or a file cannot be read.
set -eu

# --- failure markers --------------------------------------------------------
# WAY-<SUITE> FAILED, whatever follows (a colon, a quote, more text: every form
# the suites print), or WAY-<SUITE>-FAILED as a whole word (the red-team
# batteries' form, printed also by child processes whose exit status nobody
# collects), or a test script that did not exit 0. <SUITE> is capitals and
# digits: RT2 and RT3 are suites.
MARKER='^WAY-[A-Z0-9]+ FAILED|^WAY-[A-Z0-9]+-FAILED([^[:alnum:]_]|$)|^WAY-TEST exit=[1-9]'

# --- kernel splats ----------------------------------------------------------
# One expression per kind, joined below. Each is the head line of a report, so
# a report counts once and can be told from the others; "cut here" and "Call
# Trace:" are not matched, because every kind prints them and so does an
# out-of-memory kill, which a suite may provoke on purpose.
#
# Wording that only the kernel uses is matched wherever it stands in a line: a
# console line can begin with something else (the instance's start-up messages
# share the console) and a test can quote the kernel log.
SPLAT='Kernel panic'
# BUG: NULL dereference and bad page fault, KASAN, KFENCE, KCSAN and KMSAN
# reports, "sleeping function called from invalid context", "scheduling while
# atomic", bad page state, soft lockup, workqueue lockup, lockdep's own limits.
SPLAT="$SPLAT|(^|[^[:alnum:]_])BUG: "
# BUG_ON(): "kernel BUG at file:line!"
SPLAT="$SPLAT|kernel BUG at "
# Any fatal exception: "Oops: 0002 [#1] SMP", "Oops: general protection fault".
SPLAT="$SPLAT|(^|[^[:alnum:]_])Oops(: |#)"
# The same by its counter, should the word be missing: "invalid opcode: 0000 [#1]".
SPLAT="$SPLAT|: [0-9a-f]{4} \\[#[0-9]+\\]"
# Sanitizers that do not say BUG.
SPLAT="$SPLAT|UBSAN: |KASAN: |KFENCE: |KCSAN: |KMSAN: "
SPLAT="$SPLAT|kmemleak: [0-9]+ new suspected memory leaks"
# The two debug checks by their own words, whatever introduces them.
SPLAT="$SPLAT|sleeping function called from invalid context|scheduling while atomic"
# RCU stalls: "rcu: INFO: rcu_preempt self-detected stall on CPU", "... detected
# stalls on CPUs/tasks", "... detected expedited stalls".
SPLAT="$SPLAT|INFO: rcu[a-z_]* (self-)?detected( expedited)? stall"
# Lockups: soft ("BUG: soft lockup", above), hard, and the hung task detector.
SPLAT="$SPLAT|hard LOCKUP|soft lockup"
SPLAT="$SPLAT|INFO: task .* blocked.* for more than [0-9]+ seconds"
# Lockdep's report that does not say WARNING or BUG.
SPLAT="$SPLAT|INFO: trying to register non-static key"
# An interrupt nobody handles: "irq 11: nobody cared".
SPLAT="$SPLAT|irq [0-9]+: nobody cared"
# WARNING is a word user programs print too, so it counts only as the first
# word of a kernel message: after the kernel's time stamp on a console or in
# dmesg, after "kernel: " in a journal. That is WARN() and WARN_ON() ("WARNING:
# file:line at function, CPU#n: task/pid", or the older "WARNING: CPU: n PID:
# n at ...") and every lockdep report ("WARNING: possible circular locking
# dependency detected", "WARNING: suspicious RCU usage", and so on). A
# message that only mentions the word further on ("Spectre V2 : WARNING: ...")
# is a notice without a trace, not a splat.
SPLAT="$SPLAT|(\\[ *[0-9]+\\.[0-9]{6}\\] |kernel: )WARNING: "

# --- the allow-list ---------------------------------------------------------
# Lines the expressions above match that are known and harmless. Keep it
# short; every entry says why. A line here is not a failure and is not
# printed.
#
# 1. UBSAN's alignment check in code that is not this project's. The debug
#    variant (kernel/configs/way-debug.config) sets CONFIG_UBSAN_ALIGNMENT, and
#    x86 reads and writes unaligned words by design: lib/Kconfig.ubsan says the
#    option "may produce a lot of false positives" on such an architecture, and
#    every boot of that variant prints over a hundred of them from the ACPI
#    interpreter, the allocator, the BPF JIT and the like, before any test
#    runs. In the project's own directories (OWN) the same report stays a
#    failure: there the variant is meant to look.
HARMLESS='UBSAN: misaligned-access in '
OWN='/(security|drivers)/way/'

fail() { echo "judge-log: $*" >&2; exit 2; }
[ $# -ge 1 ] || fail "usage: judge-log.sh [--journal <file>]... <log>..."
work=$(mktemp -d "${TMPDIR:-/tmp}/judge-log.XXXXXX")
trap 'rm -rf "$work"' EXIT
: > "$work/lines"
while [ $# -gt 0 ]; do
    case "$1" in
    --journal)
        [ $# -ge 2 ] || fail "--journal needs a file"
        [ -r "$2" ] || fail "cannot read $2"
        # journalctl's short form: "Nov 17 08:53:57 host kernel: message".
        tr -d '\r' < "$2" | { grep -a -E '^[^:]*:[0-9]{2}:[0-9]{2}[^ ]* [^ ]+ kernel: ' || true; } >> "$work/lines"
        shift 2 ;;
    *)
        [ -r "$1" ] || fail "cannot read $1"
        tr -d '\r' < "$1" >> "$work/lines"
        shift ;;
    esac
done

# report <kind> <file of lines>: each line once, in the order it was met.
report() {
    count=$(wc -l < "$2")
    [ "$count" -gt 0 ] || return 0
    awk '!seen[$0]++' "$2" > "$work/once"
    head -n 10 "$work/once" | sed "s/^/$1: /"
    echo "judge-log: $count $1 lines ($(wc -l < "$work/once") different)"
}

{ grep -a -E "$MARKER" "$work/lines" || true; } > "$work/markers"
{ grep -a -E "$SPLAT" "$work/lines" || true; } > "$work/hits"
{
    grep -a -v -E "$HARMLESS" "$work/hits" || true
    grep -a -E "$HARMLESS" "$work/hits" | grep -a -E "$OWN" || true
} > "$work/splats"
report marker "$work/markers"
report splat "$work/splats"
[ -s "$work/markers" ] || [ -s "$work/splats" ] || exit 0
exit 1
