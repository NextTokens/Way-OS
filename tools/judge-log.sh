#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What a guest's logs must not contain: the one place every judge takes it from.
#
# Three rules, for two kinds of text that must not be confused:
#   - failure markers of a suite, looked for at the start of a line of what the
#     guest's programs printed (a console). A NUL byte is not there for this
#     (a terminal shows none), and a carriage return ends a line as a newline
#     does (what follows it stands at the start of a line on a terminal);
#   - kernel splats: reports the kernel prints about itself (BUG, Oops, a
#     warning with its call trace, a sanitizer or lock-proof report, a stall, a
#     lockup, a hung task), looked for only in records that are known to be the
#     kernel's own, of whatever priority. A program may print "BUG: " as
#     ordinary data, and a console that programs write to cannot say who wrote
#     a line; so the caller (tools/judge-boot.sh) hands over kernel records it
#     has taken from a source that says so: the kernel log's own record form,
#     where the kernel's records carry facility 0, or a journal asked for by
#     that field;
#   - the kernel's warnings: every such record of priority 0 to 4 (emergency
#     to warning) fails the run, splat or not, unless an entry of the
#     allow-list (tools/kernel-log.allow: its head says how it is written)
#     names it for this boot's scope. An entry without a reason is refused,
#     and so is the whole list with it. Entries that apply to this boot and
#     that no record met are named, so that a stale one is seen.
# It prints each such line once, the first ten of each kind, and says how many
# there were.
#
# Usage: sh tools/judge-log.sh [--console <file>]... [--kernel <file>]...
#            [--scope <word>]... [--allow <file>]
#   --console <file>  what programs printed: judged for failure markers
#   --kernel <file>   kernel records, one message a line: "<P>" and then the
#                     message, with or without the kernel's time stamp in
#                     front. P is the record's priority, 0 to 7, or "w" for a
#                     record known only to be of priority 0 to 4 (a line of a
#                     console that was open for those alone). A line without
#                     "<P>" has no known priority: it is judged for splats only
#                     and counted, and the count is printed.
#   --scope <word>    a word for what this boot is (guest:small, vm:way-hook,
#                     kernel:lsm-test, ...): entries of the allow-list apply by it
#   --allow <file>    another allow-list than tools/kernel-log.allow (WL_KERNEL_LOG_ALLOW
#                     names one too, for the controls of tests/way-tools, which judge a
#                     guest under lists of their own making through the runners)
# --reasons <file>: the same for a program, written anew: one line for each kind found
# (marker, splat, warning), its count and its first line; "refused" and why, when it
# refuses its input (exit status 2).
# Exit status: 0 when there is nothing, 1 when there is a marker, a splat or a
# warning, 2 when it was called wrongly, a file cannot be read or the
# allow-list is not well formed.
set -eu
HERE=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); HERE=${HERE%?}; HERE=${HERE%?}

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

# --- the splats' own exceptions ---------------------------------------------
# Kernel records the expressions above match that are known and harmless. The
# list is empty and is meant to stay so: a splat fails at every priority, and
# the allow-list below does not excuse one. (Its one entry was UBSAN's
# alignment report outside the project's own code, which the debug variant
# printed over a hundred times a boot; that variant no longer sets
# CONFIG_UBSAN_ALIGNMENT, see kernel/configs/way-debug.config.) HARMLESS is an
# expression for such lines and OWN one for the lines among them that stay
# failures (the project's own code).
HARMLESS=''
OWN='/(security|drivers)/way/'

reasons=""
fail() {
    echo "judge-log: $*" >&2
    [ -z "$reasons" ] || printf 'refused %s\n' "$(printf '%s' "$*" | tr -d '\r\n' | cut -c1-300)" > "$reasons" || :
    exit 2
}
USAGE="usage: judge-log.sh [--console <file>]... [--kernel <file>]... [--scope <word>]... [--allow <file>] [--reasons <file>]"
[ $# -ge 2 ] || fail "$USAGE"
work=$(mktemp -d "${TMPDIR:-/tmp}/judge-log.XXXXXX")
trap 'rm -rf "$work"' EXIT
: > "$work/console"
: > "$work/kernel"
scopes=" " allow=${WL_KERNEL_LOG_ALLOW:-$HERE/kernel-log.allow}
while [ $# -gt 0 ]; do
    case "$1" in
    --console)
        [ $# -ge 2 ] || fail "$1 needs a file"
        [ -r "$2" ] || fail "cannot read $2"
        tr -d '\000' < "$2" | tr '\r' '\n' >> "$work/console"
        shift 2 ;;
    --kernel)
        [ $# -ge 2 ] || fail "$1 needs a file"
        [ -r "$2" ] || fail "cannot read $2"
        tr -d '\r' < "$2" >> "$work/kernel"
        shift 2 ;;
    --scope)
        [ $# -ge 2 ] || fail "$1 needs a word"
        case "$2" in *[!A-Za-z0-9:._+-]*|"") fail "a scope is one word of letters, digits and : . _ + -" ;; esac
        scopes="$scopes$2 "
        shift 2 ;;
    --allow)
        [ $# -ge 2 ] || fail "$1 needs a file"
        allow=$2
        shift 2 ;;
    --reasons)
        [ $# -ge 2 ] || fail "$1 needs a file"
        reasons=$2
        : > "$reasons" || fail "cannot write $2"
        shift 2 ;;
    *) fail "$USAGE" ;;
    esac
done
[ -r "$allow" ] || fail "no allow-list at $allow"

# --- the allow-list ---------------------------------------------------------
# Read and checked whole before a record is looked at; the form is in the
# file's own head. Out comes one line a pattern: kind, entry, scopes, priority,
# expression (tabs between).
awk '
    function bad(text) { printf "judge-log: allow-list %s: %s\n", FILENAME, text > "/dev/stderr"; wrong = 1 }
    function close_entry(   forms) {
        if (id == "") return
        if (seen[id]++) bad("entry " id " is there twice")
        if (scope == "") bad("entry " id " has no scope")
        if (priority !~ /^[0-4]$/) bad("entry " id " has no priority from 0 to 4")
        forms = (pattern != "") + (from != "" || to != "" || ending != "" || withins > 0)
        if (forms != 1) bad("entry " id " needs either a pattern or a report (from, to and what stands within)")
        if (pattern == "" && (from == "" || (to == "") == (ending == ""))) bad("entry " id ": a report needs from, and either to or end")
        if (ending != "" && ending != "at-other-line") bad("entry " id ": end is at-other-line or nothing")
        if (pattern == "" && lines !~ /^[1-9][0-9]*$/) bad("entry " id ": a report needs lines, the most it may span")
        if (pattern != "" && (lines != "" || keys > 0)) bad("entry " id ": lines and key belong to a report")
        if (pattern == "" && (count != "" || after != "")) bad("entry " id ": most and after belong to a pattern")
        if (count != "" && count !~ /^[1-9][0-9]*$/) bad("entry " id ": most is a number of records")
        if (after != "" && after !~ /^[a-z0-9-]+ [1-9][0-9]*$/) bad("entry " id ": after is an entry and a number of its reports")
        gsub(/^ +| +$/, "", reason)
        if (reason == "") bad("entry " id " has no reason: refused")
        else if (length(reason) < 30 || reason !~ / / || reason !~ /\.$/) bad("entry " id ": its reason is no sentence: refused")
        if (pattern != "") {
            printf "one\t%s\t%s\t%s\t%s\n", id, scope, priority, pattern
            if (count != "" || after != "") printf "limit\t%s\t%s\t-\t%s\n", id, (count == "" ? "-" : count), (after == "" ? "-" : after)
        }
        else {
            printf "from\t%s\t%s\t%s\t%s\n", id, scope, priority, from
            printf "to\t%s\t%s\t%s\t%s\n", id, (ending == "" ? "-" : "open"), lines, (to == "" ? "-" : to)
            for (i = 1; i <= withins; i++) printf "within\t%s\t-\t-\t%s\n", id, within[i]
            for (i = 1; i <= keys; i++) printf "key\t%s\t-\t-\t%s\n", id, key[i]
        }
        id = scope = priority = pattern = from = to = reason = lines = ending = count = after = ""; withins = keys = 0; reasoning = 0
    }
    function value(   text) { text = $0; sub(/^[a-z]+: /, "", text); return text }
    function expression(   text) {
        text = value()
        if (text == "") bad("line " NR ": an empty expression")
        if (text ~ /\t/) bad("line " NR ": a tab in an expression")
        if (text ~ /\{/) bad("line " NR ": no braces in an expression (write the repetition out, or [0-9]+)")
        return text
    }
    /^#/ { next }
    /^[ \t]*$/ { close_entry(); next }
    /^entry: / { close_entry(); id = value(); if (id !~ /^[a-z0-9-]+$/) bad("line " NR ": an entry is named in small letters, digits and -"); next }
    id == "" { bad("line " NR " stands outside an entry: " $0); next }
    /^scope: / { scope = value(); reasoning = 0; next }
    /^priority: / { priority = value(); reasoning = 0; next }
    /^pattern: / { pattern = expression(); reasoning = 0; next }
    /^from: / { from = expression(); reasoning = 0; next }
    /^to: / { to = expression(); reasoning = 0; next }
    /^within: / { within[++withins] = expression(); reasoning = 0; next }
    /^key: / { key[++keys] = expression(); reasoning = 0; next }
    /^lines: / { lines = value(); reasoning = 0; next }
    /^end: / { ending = value(); reasoning = 0; next }
    /^most: / { count = value(); reasoning = 0; next }
    /^after: / { after = value(); reasoning = 0; next }
    /^reason: / { reason = value(); reasoning = 1; next }
    /^  / && reasoning { reason = reason " " $0; gsub(/  +/, " ", reason); next }
    { bad("line " NR " is not understood: " $0) }
    END { close_entry(); exit wrong ? 2 : 0 }
' "$allow" > "$work/entries" || fail "the allow-list $allow is not well formed: nothing is judged with it"

# report <kind> <file of lines>: each line once, in the order it was met.
report() {
    count=$(wc -l < "$2")
    [ "$count" -gt 0 ] || return 0
    awk '!seen[$0]++' "$2" > "$work/once"
    head -n 10 "$work/once" | sed "s/^/$1: /"
    echo "judge-log: $count $1 lines ($(wc -l < "$work/once") different)"
}

{ grep -a -E "$MARKER" "$work/console" || true; } > "$work/markers"
sed 's/^<[0-7w]>//' "$work/kernel" > "$work/text"
{ grep -a -E "$SPLAT" "$work/text" || true; } > "$work/hits"
if [ -z "$HARMLESS" ]; then
    cp "$work/hits" "$work/splats"
else
    {
        grep -a -v -E "$HARMLESS" "$work/hits" || true
        grep -a -E "$HARMLESS" "$work/hits" | grep -a -E "$OWN" || true
    } > "$work/splats"
fi

# The warnings. A record of priority 0 to 4 passes only by an entry that
# applies to this boot: by its own pattern, or as a line of a report an entry
# describes. A report runs from a line of its "from" form (of the entry's
# priority) to the first of its "to" form (or, for an entry with "end:
# at-other-line", up to the first line of any priority that has none of its
# forms, or the end of the log), at most "lines" kernel lines of any priority,
# and holds together: every line of priority 0 to 4 between is one of
# its "within" forms, and every line that fits one of its "key" forms names the
# same number (the reporting task's pid, the killed task's pid). A report that
# is broken (a line of priority 0 to 4 of no form of its own, another number, too
# long) or that never reaches its last line excuses nothing: its lines are
# judged as they are. One report is open at a time. A pattern must fit the
# whole message, and the priority must be the entry's own, unless the record's
# is known only as "0 to 4".
awk -F '\t' -v scopes="$scopes" -v entries="$work/entries" -v account="$work/account" '
    function scoped(word) {
        if (word ~ /\*$/) return index(scopes, " " substr(word, 1, length(word) - 1)) > 0
        return index(scopes, " " word " ") > 0
    }
    # Any word of the list will do; a word of parts joined by & needs every part.
    function applies(list,   i, j, k, m, word, part, all) {
        k = split(list, word, " ")
        for (i = 1; i <= k; i++) {
            if (word[i] == "all") return 1
            m = split(word[i], part, "&")
            all = 1
            for (j = 1; j <= m; j++) if (part[j] == "" || !scoped(part[j])) all = 0
            if (all) return 1
        }
        return 0
    }
    # The open report is broken: every line it held is judged as it is.
    function broken(why,   k) {
        for (k = 1; k <= held; k++) print kept[k] "    (a report by entry " current " " why ")"
        current = ""; held = 0
    }
    # The open report ends well: every key form it declares stood in it at least once (a
    # report without its keyed line ties nothing, and is not excused).
    function ended(   k) {
        for (k = 1; k <= keys[current]; k++)
            if (!keyhit[k]) { broken("lacks a line of its key form " keyed[current, k]); return 0 }
        met[current] += held; reports[current]++; held = 0; current = ""
        return 1
    }
    BEGIN {
        while ((getline row < entries) > 0) {
            split(row, f, "\t")
            id = f[2]
            if (f[1] == "one" || f[1] == "from") {
                order[++n] = id; kind[id] = f[1]; inscope[id] = applies(f[3]); priority[id] = f[4]; fits[id] = "^(" f[5] ")$"
            } else if (f[1] == "to") {
                ends[id] = "^(" f[5] ")$"; most[id] = f[4] + 0; open_end[id] = (f[3] == "open")
            } else if (f[1] == "within") {
                within[id, ++withins[id]] = "^(" f[5] ")$"
            } else if (f[1] == "key") {
                keyed[id, ++keys[id]] = f[5]
            } else {
                if (f[3] != "-") cap[id] = f[3] + 0
                if (f[5] != "-") { split(f[5], a, " "); after_of[id] = a[1]; after_n[id] = a[2] + 0 }
            }
        }
        FS = "\n"; current = ""
    }
    {
        if ($0 !~ /^<[0-7w]>/) { unknown++; next }
        p = substr($0, 2, 1); line = substr($0, 4); text = line
        sub(/^\[ *[0-9]+\.[0-9]+\] /, "", text)
        low = (p == "w" || p + 0 <= 4)
        if (current != "") {
            id = current
            if (++span > most[id]) broken("ran over its " most[id] " lines")
        }
        if (current != "") {
            # A key form: the first number in what it fits must be the report'"'"'s.
            for (k = 1; k <= keys[id] && current != ""; k++) {
                if (!match(text, keyed[id, k])) continue
                keyhit[k] = 1
                part = substr(text, RSTART, RLENGTH)
                if (!match(part, /[0-9]+/)) continue
                number = substr(part, RSTART, RLENGTH)
                if (tied == "") tied = number
                else if (number != tied) broken("names " number " where it named " tied)
            }
        }
        if (current != "") {
            if (!open_end[id] && text ~ ends[id]) {
                if (low) kept[++held] = "<" p "> " line
                ended()
                next
            }
            form = 0
            for (w = 1; w <= withins[id] && !form; w++) if (text ~ within[id, w]) form = 1
            if (form) {
                if (low) kept[++held] = "<" p "> " line
                next
            }
            if (open_end[id]) {
                # A report that ends at its first line of no form of its own: this line
                # ends it, and is judged by itself.
                ended()
            } else {
                if (!low) next
                broken("was broken by a line of no form of its own")
            }
        }
        if (!low) next
        for (i = 1; i <= n; i++) {
            id = order[i]
            if (inscope[id] && kind[id] == "from" && (p == "w" || p == priority[id]) && text ~ fits[id]) {
                current = id; span = 1; tied = ""; held = 1; kept[1] = "<" p "> " line
                split("", keyhit)
                next
            }
        }
        for (i = 1; i <= n; i++) {
            id = order[i]
            if (!inscope[id] || kind[id] != "one" || !(p == "w" || p == priority[id]) || text !~ fits[id]) continue
            # An entry with "after" applies only once that entry has excused so many whole
            # reports in this boot; one with "most" excuses no more records than that.
            if (id in after_of && reports[after_of[id]] < after_n[id]) continue
            if (id in cap && met[id] >= cap[id]) continue
            met[id]++; next
        }
        print "<" p "> " line
    }
    END {
        if (current != "" && open_end[current]) ended()
        else if (current != "") broken("that never ended")
        for (i = 1; i <= n; i++) {
            id = order[i]
            if (!inscope[id]) continue
            if (met[id] > 0) allowed = allowed (allowed == "" ? "" : ", ") id " (" met[id] ")"
            else unmet = unmet (unmet == "" ? "" : ", ") id
        }
        if (allowed != "") print "judge-log: records of priority 0 to 4 passed by the allow-list: " allowed > account
        if (unmet != "") print "judge-log: allow-list entries for this boot that no record met: " unmet > account
        if (unknown > 0) print "judge-log: " unknown " kernel lines came without a priority and were judged for splats only" > account
    }
' "$work/kernel" > "$work/warnings"

report marker "$work/markers"
report splat "$work/splats"
report warning "$work/warnings"
# For a program (--reasons): each kind found, its count and its first line.
if [ -n "$reasons" ]; then
    for kind in marker splat warning; do
        file=$work/${kind}s
        [ ! -s "$file" ] ||
            printf '%s %s %s\n' "$kind" "$(wc -l < "$file")" "$(head -n 1 "$file" | tr -d '\r' | cut -c1-300)" >> "$reasons"
    done
fi
[ ! -s "$work/account" ] || cat "$work/account"
[ -s "$work/markers" ] || [ -s "$work/splats" ] || [ -s "$work/warnings" ] || exit 0
exit 1
