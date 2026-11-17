#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What a guest's logs must not contain: the one place every judge takes it from.
#
# Two lists, for two kinds of text that must not be confused:
#   - failure markers of a suite, looked for at the start of a line of what the
#     guest's programs printed (a console);
#   - kernel splats: reports the kernel prints about itself (BUG, Oops, a
#     warning with its call trace, a sanitizer or lock-proof report, a stall, a
#     lockup, a hung task), looked for only in records that are known to be the
#     kernel's own. A program may print "BUG: " as ordinary data, and a console
#     that programs write to cannot say who wrote a line; so the caller
#     (tools/judge-boot.sh) hands over kernel records it has taken from a source
#     that says so: the kernel log's own record form, where the kernel's
#     records carry facility 0, or a journal asked for by that field.
# It prints each such line once, the first ten of each kind, and says how many
# there were.
#
# Usage: sh tools/judge-log.sh [--console <file>]... [--kernel <file>]...
#   --console <file>  what programs printed: judged for failure markers
#   --kernel <file>   kernel records, one message a line, with or without the
#                     kernel's time stamp in front: judged for splats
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
# Each stands at the start of a kernel message (S: after the time stamp, when
# there is one), most of them after the name of the part of the kernel that
# speaks (P: "watchdog: ", "rcu: "). The text further on in a message can be a
# program's (a task's name, a file's): it is not looked at.
S='^(\[ *[0-9]+\.[0-9]{6}\] )?'
P='([A-Za-z][A-Za-z0-9_ /#-]*: )?'
SPLAT="${S}Kernel panic"
# BUG: NULL dereference and bad page fault, KASAN, KFENCE, KCSAN and KMSAN
# reports, "sleeping function called from invalid context", "scheduling while
# atomic", bad page state, soft lockup, workqueue lockup, lockdep's own limits.
SPLAT="$SPLAT|$S${P}BUG: "
# BUG_ON(): "kernel BUG at file:line!"
SPLAT="$SPLAT|${S}kernel BUG at "
# Any fatal exception: "Oops: 0002 [#1] SMP", "Oops: general protection fault".
SPLAT="$SPLAT|${S}Oops(: |#)"
# The same by its counter, should the word be missing: "invalid opcode: 0000 [#1]".
SPLAT="$SPLAT|${S}[A-Za-z][A-Za-z ]*: [0-9a-f]{4} \\[#[0-9]+\\]"
# Sanitizers that do not say BUG.
SPLAT="$SPLAT|$S${P}(UBSAN|KASAN|KFENCE|KCSAN|KMSAN): "
SPLAT="$SPLAT|${S}kmemleak: [0-9]+ new suspected memory leaks"
# RCU stalls: "rcu: INFO: rcu_preempt self-detected stall on CPU", "... detected
# stalls on CPUs/tasks", "... detected expedited stalls".
SPLAT="$SPLAT|$S${P}INFO: rcu[a-z_]* (self-)?detected( expedited)? stall"
# Lockups: soft ("BUG: soft lockup", above), hard, and the hung task detector.
SPLAT="$SPLAT|$S${P}Watchdog detected hard LOCKUP"
SPLAT="$SPLAT|${S}INFO: task .* blocked.* for more than [0-9]+ seconds"
# Lockdep's reports that do not begin with WARNING or BUG: the unregistered
# key, and the bracketed head ("[ BUG: Invalid wait context ]" is the one this
# kernel has; older ones print "[ INFO: possible ... ]" the same way).
SPLAT="$SPLAT|${S}INFO: trying to register non-static key"
SPLAT="$SPLAT|${S}\\[ (BUG|INFO|WARNING): [^]]*\\]"
# The allocator's own check: "BUG kmalloc-64 (Not tainted): Object already free".
SPLAT="$SPLAT|${S}BUG [^ :]+ \\([^)]*\\): "
# The message lines of the debug checks that a warning's head follows, by their
# own words, should the head be lost: list and plist corruption, a reference
# count gone wrong, lockdep's and the debug objects' own assertions.
SPLAT="$SPLAT|${S}(list_add|list_del|plist) corruption"
SPLAT="$SPLAT|${S}refcount_t: "
SPLAT="$SPLAT|${S}DEBUG_LOCKS_WARN_ON\\("
SPLAT="$SPLAT|${S}ODEBUG: "
# An interrupt nobody handles: "irq 11: nobody cared".
SPLAT="$SPLAT|${S}irq [0-9]+: nobody cared"
# WARNING as the first word of a message: WARN() and WARN_ON() ("WARNING:
# file:line at function, CPU#n: task/pid", or the older "WARNING: CPU: n PID:
# n at ...") and every lockdep report ("WARNING: possible circular locking
# dependency detected", "WARNING: suspicious RCU usage", and so on). A
# message that only mentions the word further on ("Spectre V2 : WARNING: ...")
# is a notice without a trace, not a splat.
SPLAT="$SPLAT|${S}WARNING: "

# --- the allow-list ---------------------------------------------------------
# Kernel records the expressions above match that are known and harmless. Keep
# it short; every entry says why. A line here is not a failure and is not
# printed.
#
# The list is empty. Its one entry was UBSAN's alignment report outside the
# project's own code, which the debug variant printed over a hundred times a
# boot; that variant no longer sets CONFIG_UBSAN_ALIGNMENT (the reason is in
# kernel/configs/way-debug.config), so the report cannot be healthy any more
# and fails like any other. HARMLESS is an expression for such lines and OWN
# one for the lines among them that stay failures (the project's own code).
HARMLESS=''
OWN='/(security|drivers)/way/'

fail() { echo "judge-log: $*" >&2; exit 2; }
[ $# -ge 2 ] || fail "usage: judge-log.sh [--console <file>]... [--kernel <file>]..."
work=$(mktemp -d "${TMPDIR:-/tmp}/judge-log.XXXXXX")
trap 'rm -rf "$work"' EXIT
: > "$work/console"
: > "$work/kernel"
while [ $# -gt 0 ]; do
    case "$1" in
    --console|--kernel)
        [ $# -ge 2 ] || fail "$1 needs a file"
        [ -r "$2" ] || fail "cannot read $2"
        tr -d '\r' < "$2" >> "$work/${1#--}"
        shift 2 ;;
    *) fail "usage: judge-log.sh [--console <file>]... [--kernel <file>]..." ;;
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

{ grep -a -E "$MARKER" "$work/console" || true; } > "$work/markers"
{ grep -a -E "$SPLAT" "$work/kernel" || true; } > "$work/hits"
if [ -z "$HARMLESS" ]; then
    cp "$work/hits" "$work/splats"
else
    {
        grep -a -v -E "$HARMLESS" "$work/hits" || true
        grep -a -E "$HARMLESS" "$work/hits" | grep -a -E "$OWN" || true
    } > "$work/splats"
fi
report marker "$work/markers"
report splat "$work/splats"
[ -s "$work/markers" ] || [ -s "$work/splats" ] || exit 0
exit 1
