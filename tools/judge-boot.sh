#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judge one boot of a guest: its console for the failure markers, and its
# kernel log for the kernel splats and warnings, that tools/judge-log.sh names.
#
# Every runner and every walk that boots a guest calls this once per boot, so
# that "no kernel warning" means the same thing everywhere. A guest keeps
# kernel messages off its console while a test runs, so the console never
# shows what a test provoked, and a console that programs write to cannot say
# which lines are the kernel's. So the kernel log is fetched from the guest in
# a form that proves four things, and a boot passes only when all hold:
#   whole    nothing is missing from the boot's first record on;
#   ended    the capture reached the log's end, and was not cut short;
#   kernel's the records judged are the kernel's own, not a program's words;
#   graded   each record comes with its priority: one of priority 0 to 4
#            (emergency to warning) fails the boot unless the allow-list
#            (tools/kernel-log.allow) names it for this boot's scope.
#
# Usage: sh tools/judge-boot.sh [--name <boot>] [--scope <word>]... --console <log> <kernel log>
#   --console <log>   the boot's serial console; judged for failure markers
# and one kernel log:
#   --handover <console|shutdown>   (--printed is --handover console)
#       The guest handed it over on that console (tools/guest/handover.c: the
#       first process of the small guest and of every signed image made of its
#       initramfs, and the payload disk's run.sh in the instance). A process
#       whose image is fixed before the test prints the SHA-256 of a secret
#       before the test runs. After it, with everything else killed or
#       stopped, it prints the log as /dev/kmsg gives it after WAY-KMSG-BEGIN
#       until no record is left, each "[" of a record written as "\x5b", opens
#       the console for kernel messages of priority 0 to 4, writes one record
#       of priority 4 of its own to show that ("WAY-HANDOVER console open" and
#       the first 16 digits of the commitment), reads once more, and ends with
#         WAY-KMSG-END <secret> last=<n> status=<s> tail=<console|shutdown>
#       Ended: the first such line whose secret fits the first commitment on
#       the console is that process's, and nothing else could have printed it.
#       Whole: the sequence numbers run from 0 to n without a gap.
#       Kernel's: records of facility 0. Graded: a record's first field.
#       The test's own exit status is s, as that process saw it: it must be 0,
#       whatever the test printed.
#       The tail: from the hand-over's beginning to the power-off, every line
#       of the console that begins with the kernel's time stamp is a kernel
#       message, also where it cut a line the hand-over was printing (the two
#       are put apart again: no record holds a "[", so a time stamp there is
#       a console line's). One that is also among the records is the same
#       message shown again and is judged there. Any other came after the
#       last read, when the console took priority 0 to 4 alone: it is judged
#       as a record of those priorities, whose exact one is not known. The
#       hand-over's own record must be among those lines, to show that a
#       warning did reach the console, and "reboot: Power down". What the
#       caller expects decides whose word those lines are:
#         console   nothing else could write: in the small guest every other
#                   process was killed, in the instance every other process
#                   was frozen or stopped, and the hand-over powered the
#                   machine off right after its end line.
#         shutdown  the hand-over returned and the instance shut down in the
#                   normal way; the programs of that shutdown are trusted not
#                   to print such lines (not for hostile payloads).
#       A second hand-over after the end line is another boot on the same
#       console, which is not judged: it fails this one.
#   --journal <file> [--powered-off] [--tail <file>] [--before-test <bytes>]
#       A walk of an installed image fetched it (an installed image has no
#       test code in it, and its user cannot read /dev/kmsg) from ONE query,
#         journalctl -b -q --no-pager -o json _TRANSPORT=kernel SYSLOG_FACILITY=0
#       (with --output-fields=PRIORITY,MESSAGE,_SOURCE_MONOTONIC_TIMESTAMP),
#       turned by tools/journal-export.py into
#         WAY-JOURNAL-RECORDS
#         <P>[    T.UUUUUU] message       (each record, in the journal's order)
#         WAY-JOURNAL-END status=<s> missed=<n> total=<t>
#       s being the query's exit status, n how often the journal of that boot
#       says it missed kernel messages, t how many records stand above the
#       end line. Priority and text come from the same query, so no record can
#       arrive between a count and the lists it is checked against (as it could
#       when eight queries, one a priority, followed a count). Whole: the
#       boot's first record ("Linux version", at time 0) is there, missed=0,
#       and exactly t records came, each with its priority; any other line in
#       the export fails it. Ended: the end line, with status=0. Kernel's: the
#       journal was asked for the kernel's transport and facility, not for a
#       name a program can give itself. A record that the journal took after
#       the query read its end is not in the export: the export is the boot
#       up to that moment.
#       --powered-off: the journal was read from the boot's disk after the
#       power-off (tools/boot-journal.sh), so it holds the shutdown as far as
#       the journal ran: the end line must also say "stopped=<at least 1>".
#       What the kernel said after the journal stopped is not in it.
#       --tail <file>: the console from the moment the power-off was asked
#       for, of a boot whose console was open for kernel messages of every
#       level and shows each with its priority in front, "<n>" (an installed
#       image's does neither, unless the boot was started that way:
#       tests/way-tools/image-shutdown.py does, with ignore_loglevel and
#       console_msg_format=syslog). The kernel's notice of the power-off must
#       be there to show it, and "reboot: Power down"; the kernel's lines
#       (facility 0 by that number) are judged with their priority, and a
#       kernel line without a number fails the boot.
#       --before-test <bytes>: how long the console was when the walk gave the
#       guest its first input. Nothing of a test can stand above that point:
#       an installed image holds no test code, so test text reaches its
#       console only through what the walk types or clicks. See --measured.
#   --measured        the boot has a TPM and is meant to be measured: the
#                     kernel's "efi:" record, when the log has one, must name
#                     the TPM event log (TPMEventLog=). With the hand-over, a
#                     kernel line of time 0.000000 must stand above the
#                     commitment, to show that the console holds the boot
#                     from the kernel's start, and so the firmware's part
#                     before it. With a journal, --before-test is required.
#   --unmeasured      the caller expects a boot the firmware did not measure
#                     (a control): the EFI stub's warning does not fail it.
#   Without --unmeasured, and for every boot, a line of the EFI stub that says
#   it failed to measure fails the boot: the firmware stopped measuring, and
#   what a test pins from that boot is short. It is looked for only where no
#   test can have written it, above a trusted boundary:
#     with the hand-over   the line of the commitment, the one the end line
#                          opens: the hand-over prints it before it starts the
#                          test, in the small guest as the first process and
#                          in the instance before the payload. All of the
#                          console above it is read, so a boot that was reset
#                          before its first process and came up again is read
#                          twice over, each firmware part of it.
#     with a journal       --before-test, measured by the walk itself. Without
#                          it the stub's words are not looked for.
#   The same words below the boundary are a program's, which may print what it
#   likes. A console holds one boot: both boot scripts start QEMU with
#   -no-reboot, so a guest that resets ends the run. The judge cannot see a
#   second boot on a quiet console below the boundary; it relies on that.
#   --scope <word>    passed on to tools/judge-log.sh: what this boot is
#   --allow <file>    passed on: another allow-list
#   --name <boot>     a word for the messages
#   --reasons <file>  the failing rules for a program: one line each, the rule's identifier
#                     (the word before the text of each fault below; a kernel-log fault as
#                     log.marker, log.splat, log.warning or log.refused, from judge-log.sh's
#                     own --reasons), a space, and its text on one line. Written anew, and
#                     empty for a clean boot.
#
# Exit status: 0 when the boot is clean, 1 when it is not (the reasons and the
# lines are on standard error), 2 when called wrongly.
set -eu
HERE=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); HERE=${HERE%?}; HERE=${HERE%?}

usage() { echo "judge-boot: $*" >&2; exit 2; }
name=boot reasons="" console="" handover="" journal="" tail="" powered_off=0 measured=0 unmeasured=0 before="" allow="" scopes=""
while [ $# -gt 0 ]; do
    case "$1" in
    --name) [ $# -ge 2 ] || usage "--name needs a word"; name=$2; shift 2 ;;
    --reasons) [ $# -ge 2 ] || usage "--reasons needs a file"; reasons=$2; shift 2 ;;
    --console) [ $# -ge 2 ] || usage "--console needs a file"; console=$2; shift 2 ;;
    --journal) [ $# -ge 2 ] || usage "--journal needs a file"; journal=$2; shift 2 ;;
    --tail) [ $# -ge 2 ] || usage "--tail needs a file"; tail=$2; shift 2 ;;
    --allow) [ $# -ge 2 ] || usage "--allow needs a file"; allow=$2; shift 2 ;;
    --scope)
        [ $# -ge 2 ] || usage "--scope needs a word"
        case "$2" in *[!A-Za-z0-9:._+-]*|"") usage "a scope is one word of letters, digits and : . _ + -" ;; esac
        scopes="$scopes --scope $2"
        shift 2 ;;
    --before-test)
        [ $# -ge 2 ] || usage "--before-test needs a number of bytes"
        case "$2" in *[!0-9]*|"") usage "--before-test needs a number of bytes" ;; esac
        before=$2
        shift 2 ;;
    --powered-off) powered_off=1; shift ;;
    --measured) measured=1; shift ;;
    --unmeasured) unmeasured=1; shift ;;
    --printed) handover=console; shift ;;
    --handover)
        [ $# -ge 2 ] || usage "--handover needs console or shutdown"
        case "$2" in console|shutdown) handover=$2 ;; *) usage "--handover needs console or shutdown" ;; esac
        shift 2 ;;
    *) usage "unknown argument $1" ;;
    esac
done
[ -n "$console" ] || usage "usage: judge-boot.sh [--name <boot>] [--scope <word>]... --console <log> (--handover <console|shutdown> | --journal <file> [--powered-off] [--tail <file>] [--before-test <bytes>])"
[ "$measured" = 0 ] || [ "$unmeasured" = 0 ] || usage "--measured and --unmeasured contradict each other"
if [ -n "$handover" ]; then
    [ -z "$journal" ] && [ -z "$tail" ] && [ "$powered_off" = 0 ] && [ -z "$before" ] || usage "name one kernel log: --handover or --journal <file>"
else
    [ -n "$journal" ] || usage "name the kernel log: --handover <console|shutdown> or --journal <file> [--powered-off] [--tail <file>] [--before-test <bytes>]"
    [ "$measured" = 0 ] || [ -n "$before" ] ||
        usage "--measured with a journal needs --before-test <bytes>: where the console stood before the walk's first input"
fi

faults=0
# fault <rule> <text>: the human line on standard error; with --reasons, the rule's identifier and
# the text on the channel for programs (a kernel-log fault is given as the kinds judge-log found:
# log.marker, log.splat, log.warning, or log.refused when it refused its input).
fault() {
    rule=$1
    shift
    echo "judge-boot: $name: $*" >&2
    faults=$((faults + 1))
    [ -n "$reasons" ] || return 0
    if [ "$rule" = log ] && [ -s "$work/log.reasons" ]; then
        while read -r kind detail; do
            printf 'log.%s %s\n' "$kind" "$detail" >> "$reasons"
        done < "$work/log.reasons"
    else
        printf '%s %s\n' "$rule" "$(printf '%s' "$*" | tr -d '\r\n' | cut -c1-300)" >> "$reasons"
    fi
}
finish() {
    if [ "$faults" -ne 0 ]; then
        echo "judge-boot: $name: FAIL ($faults faults)" >&2
        exit 1
    fi
    echo "judge-boot: $name: no failure marker; kernel log whole, ended and without a splat; no kernel record of priority 0 to 4 outside the allow-list"
    exit 0
}
work=$(mktemp -d "${TMPDIR:-/tmp}/judge-boot.XXXXXX")
trap 'rm -rf "$work"' EXIT
# The reasons channel is written whole by this run: empty when the boot is clean.
[ -z "$reasons" ] || : > "$reasons"
: > "$work/kernel"
: > "$work/firmware"
# A kernel line of a console: its time stamp, after "<n>" where the console shows priorities.
STAMP='(<[0-9]+>)?\[ *[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]\] '

if [ ! -s "$console" ]; then
    fault no-console "no console log at $console"
    finish
fi
tr -d '\r' < "$console" > "$work/console"

# apart <file>: put the kernel's console lines and the rest apart. A kernel
# line runs from its time stamp to the end of the line; when it begins in the
# middle of a line it cut that line in two, and the two parts are put together
# again. $work/joined gets the rest, $work/live each kernel line with the
# number of lines of the rest that came before it.
apart() {
    awk -v live="$work/live" -v stamp="$STAMP" '
        {
            if (match($0, stamp)) {
                if (RSTART > 1)
                    carry = carry substr($0, 1, RSTART - 1)
                print (lines + 0) "\t" substr($0, RSTART) > live
                next
            }
            print carry $0
            carry = ""
            lines++
        }
        END { if (carry != "") print carry }
    ' "$1" > "$work/joined"
}

zero_above=""
if [ -n "$handover" ]; then
    : > "$work/live"
    apart "$work/console"
    commit=$(sed -n 's/^WAY-INIT commit=\([0-9a-f]\{64\}\)$/\1/p' "$work/joined" | head -n 1)
    # The end line is the first whose secret opens the commitment. A program can print end
    # lines of its own, before it and, once it has read the secret there, after it; it
    # cannot print that one before the hand-over does. (The secrets tried are bounded: a
    # console flooded with different ones fails.)
    END='^WAY-KMSG-END \([0-9a-f]\{64\}\) last=\(-\{0,1\}[0-9]\{1,\}\) status=\([0-9]\{1,\}\) tail=\(console\|shutdown\)$'
    end_at=""
    if [ -n "$commit" ]; then
        # The firmware's part: all that stands above the commitment. No test ran before it.
        commit_at=$(grep -n -a -x "WAY-INIT commit=$commit" "$work/joined" | head -n 1 | cut -d: -f1)
        head -n "$((commit_at - 1))" "$work/joined" > "$work/firmware"
        zero_above=$(awk -F '\t' -v upto="$commit_at" '$1 < upto && $2 ~ /^(<[0-9]+>)?\[    0\.000000\] / { print "yes"; exit }' "$work/live")
        for candidate in $(sed -n "s/$END/\\1/p" "$work/joined" | awk '!seen[$0]++' | head -n 500); do
            if [ "$(printf %s "$candidate" | sha256sum | cut -c1-64)" = "$commit" ]; then
                end_at=$(grep -n -a "^WAY-KMSG-END $candidate last=" "$work/joined" | head -n 1 | cut -d: -f1)
                break
            fi
        done
    fi
    if [ -z "$commit" ]; then
        fault no-commitment "no commitment on the console (WAY-INIT commit=): the hand-over did not start before the test"
    elif [ -z "$end_at" ]; then
        fault no-handover "the guest did not hand over its kernel log: no WAY-KMSG-END opens the first commitment"
    else
        last=$(sed -n "${end_at}s/$END/\\2/p" "$work/joined")
        status=$(sed -n "${end_at}s/$END/\\3/p" "$work/joined")
        said=$(sed -n "${end_at}s/$END/\\4/p" "$work/joined")
        [ "$status" = 0 ] || fault test-status "the test's own exit status, as the hand-over saw it, was ${status:-not given}, not 0"
        [ "$said" = "$handover" ] ||
            fault tail-mismatch "the hand-over says tail=${said:-nothing} and this boot was to end with tail=$handover"
        begin_at=$(head -n "$end_at" "$work/joined" | grep -n -a '^WAY-KMSG-BEGIN$' | tail -n 1 | cut -d: -f1)
        if [ -z "$begin_at" ]; then
            fault no-kmsg-begin "no WAY-KMSG-BEGIN before the hand-over's WAY-KMSG-END"
        else
            # The records: "priority,sequence,microseconds,flags;text"; lines that begin with a
            # space belong to the record before. A line that is no record is a program's on a
            # console they share: a record it displaced or cut shows as a gap or in the count.
            # The first field is eight times the facility plus the priority.
            sed -n "$((begin_at + 1)),$((end_at - 1))p" "$work/joined" > "$work/print"
            : > "$work/all"
            facts=$(awk -v kernel="$work/kernel" -v all="$work/all" '
                /^ / || /^$/ { next }
                {
                    at = index($0, ";")
                    fields = at ? split(substr($0, 1, at - 1), field, ",") : 0
                    if (fields < 4 || field[1] !~ /^[0-9]+$/ || field[2] !~ /^[0-9]+$/ || field[3] !~ /^[0-9]+$/)
                        next
                    if (count == 0)
                        first = field[2] + 0
                    else if (field[2] + 0 != previous + 1) {
                        gap = previous
                        exit
                    }
                    previous = field[2] + 0
                    count++
                    text = substr($0, at + 1)
                    gsub(/\\x5b/, "[", text)
                    line = sprintf("[%5d.%06d] %s", int(field[3] / 1000000), field[3] % 1000000, text)
                    print line > all
                    if (int(field[1] / 8) == 0)
                        print "<" (field[1] % 8) ">" line > kernel
                }
                END { printf "%d %s %s %s\n", count, (count ? first : "-"), (count ? previous : "-"), (gap == "" ? "-" : gap) }
            ' "$work/print")
            set -- $facts
            if [ "$1" = 0 ]; then
                fault log-empty "the kernel log holds no record"
            else
                [ "$2" = 0 ] || fault log-not-from-boot "the kernel log begins at record $2, not at the boot's first: $2 records were overwritten unseen"
                if [ "$4" != - ]; then
                    fault log-gap "the kernel log has a gap after record $4"
                elif [ "$3" != "$last" ]; then
                    fault log-end-mismatch "the kernel log ends at record $3, and the hand-over says its last was $last: records are missing or were added"
                fi
            fi
            # The ending flushes printk's rate limiter (tools/guest/handover.c): a kernel with
            # Linux audit (its start record is in the log) must hold the hand-over's own audit
            # record, made after a window had passed and bound to this end line's secret, so
            # that a suppression at the end of the test has been said in this log.
            if grep -q -a -E '^<[0-7]>\[ *[0-9]+\.[0-9]+\] audit: type=2000 ' "$work/kernel" &&
                ! grep -q -a -E "audit: type=(1107|1400) .*way-handover-flush-$(printf %s "$candidate" | cut -c1-16)([^0-9a-f]|\$)" "$work/kernel"; then
                fault no-ratelimit-flush "the kernel log holds no flush of its rate limiter at the end (the hand-over's audit record): copies dropped at the end of the test would go unsaid"
            fi
            # The tail: the kernel's lines on the console from the hand-over on. One that is
            # also among the records is the same message shown again, and is judged there
            # with its priority. The hand-over's own record shows the console open for
            # priority 0 to 4. Every other line came after the last read, at one of those
            # priorities ("<w>"), unless the console itself says which and whose it is.
            awk -F '\t' -v from="$begin_at" '$1 >= from { sub(/^[0-9]+\t/, ""); print }' "$work/live" > "$work/tail"
            : > "$work/proof"
            awk -v all="$work/all" -v proof="WAY-HANDOVER console open $(printf %s "$commit" | cut -c1-16)" -v shown="$work/proof" '
                BEGIN { while ((getline line < all) > 0) printed[line] = 1 }
                {
                    line = $0; number = ""
                    if (match(line, /^<[0-9]+>/)) { number = substr(line, 2, RLENGTH - 2); line = substr(line, RLENGTH + 1) }
                    text = line
                    sub(/^\[ *[0-9]+\.[0-9]+\] /, "", text)
                    if (text == proof) { print "shown" > shown; next }
                    if (line in printed) next
                    if (number == "") print "<w>" line
                    else if (int(number / 8) == 0) print "<" (number % 8) ">" line
                }
            ' "$work/tail" >> "$work/kernel"
            [ -s "$work/proof" ] ||
                fault console-not-open "the console was not shown open for the kernel's warnings at the hand-over (the hand-over's own record of priority 4 is not among the console's kernel lines)"
            awk -F '\t' -v from="$end_at" '$1 >= from { sub(/^[0-9]+\t/, ""); print }' "$work/live" > "$work/after"
            sed -n "$begin_at,\$p" "$work/joined" | grep -q -a -x 'WAY-DONE' || fault no-done "no WAY-DONE with the kernel log"
            grep -q -a 'reboot: Power down$' "$work/after" ||
                fault no-power-off "the guest did not power itself off after the hand-over (no \"reboot: Power down\")"
            ! sed -n "$((end_at + 1)),\$p" "$work/joined" | grep -q -a '^WAY-INIT commit=' ||
                fault second-handover "a second hand-over follows the judged one on this console: it holds another boot, which is not judged"
        fi
    fi
else
    if [ ! -s "$journal" ]; then
        fault no-journal "the journal did not come back ($journal)"
    else
        tr -d '\r' < "$journal" > "$work/journal"
        end=$(grep -a '^WAY-JOURNAL-END ' "$work/journal" | tail -n 1)
        total=""
        case "$end" in
        "") fault journal-cut "the journal does not reach its end (no WAY-JOURNAL-END): it was cut short" ;;
        *)
            fields=$(printf '%s\n' "$end" | sed -n 's/^WAY-JOURNAL-END status=\([0-9]\{1,\}\) missed=\([0-9]\{1,\}\) total=\([0-9]\{1,\}\)\( stopped=\([0-9]\{1,\}\)\)\{0,1\}$/\1 \2 \3 \5/p')
            if [ -z "$fields" ]; then
                fault journal-end-unknown "the journal's end line is not understood (status, missed, total and, after a power-off, stopped): $end"
            else
                set -- $fields
                total=$3
                [ "$1" = 0 ] && [ "$2" = 0 ] || fault journal-not-whole "the journal is not whole or was not read to its end: $end"
                if [ "$powered_off" = 1 ]; then
                    case "${4:-}" in
                    "") fault journal-stop-unsaid "the journal of a boot that was powered off does not say that it stopped" ;;
                    0) fault journal-no-stop "the journal does not hold its own stop: it does not reach the shutdown" ;;
                    esac
                fi
            fi ;;
        esac
        # The export of ONE journal query (tools/journal-export.py): "WAY-JOURNAL-RECORDS",
        # then each record as "<P>[    T.UUUUUU] message" in the journal's order, then the end
        # line, whose total counts the records above it. Every line between must be a record:
        # anything else (a line the export did not understand, a record without its priority)
        # fails the export.
        facts=$(awk -v kernel="$work/kernel" '
            !begun { if ($0 == "WAY-JOURNAL-RECORDS") begun = 1; else if ($0 != "") before++; next }
            /^WAY-JOURNAL-END / { ended = 1; exit }
            /^<[0-7]>\[ *[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]\] / { print > kernel; count++; next }
            { wrong++ }
            END { printf "%d %d %d %d\n", count, begun, wrong, before }
        ' "$work/journal")
        set -- $facts
        if [ "$2" != 1 ] || [ "$4" != 0 ]; then
            fault journal-no-records-head "the journal's export is not one query's records with their priorities (no WAY-JOURNAL-RECORDS at its head)"
        elif [ "$3" != 0 ]; then
            fault journal-bad-lines "the journal's export holds $3 lines that are no record with its priority"
        elif [ "$1" = 0 ]; then
            fault journal-no-kernel "the journal holds no kernel record"
        else
            grep -q -a -E '^<[0-7]>\[ *0\.000000\] Linux version ' "$work/kernel" ||
                fault journal-not-from-boot "the journal does not hold the boot's first kernel record"
            [ -z "$total" ] || [ "$1" = "$total" ] ||
                fault journal-count-mismatch "the journal's export says it holds $total kernel records and $1 came with their priority"
        fi
    fi
    if [ -n "$tail" ]; then
        if [ ! -s "$tail" ]; then
            fault no-poweroff-console "no console of the power-off ($tail)"
        else
            tr -d '\r' < "$tail" > "$work/power-off"
            : > "$work/live"
            apart "$work/power-off"
            bare=$(awk -v kernel="$work/kernel" '
                {
                    sub(/^[0-9]+\t/, "")
                    if (!match($0, /^<[0-9]+>/)) { bare++; next }
                    number = substr($0, 2, RLENGTH - 2)
                    if (int(number / 8) == 0) print "<" (number % 8) ">" substr($0, RLENGTH + 1) >> kernel
                }
                END { print bare + 0 }
            ' "$work/live")
            [ "$bare" = 0 ] ||
                fault poweroff-no-priority "$bare kernel lines of the power-off's console carry no priority: the boot was not started with console_msg_format=syslog, and its shutdown cannot be judged this way"
            grep -q -a 'reboot: Power down$' "$work/live" ||
                fault poweroff-no-power-down "the guest did not power itself off (no \"reboot: Power down\" on the console)"
            grep -q -a 'ACPI: PM: Preparing to enter system sleep state S5$' "$work/live" ||
                fault poweroff-console-not-open "the console of the power-off was not open for kernel messages of every level (the kernel's notice of the power-off is not there): its shutdown cannot be judged this way"
        fi
    fi
    # The firmware's part: what stood on the console before the walk's first input.
    [ -z "$before" ] || head -c "$before" "$console" | tr -d '\r' > "$work/firmware"
fi

# The firmware's own word on measuring the boot: the EFI stub speaks before the kernel
# and before any program of the guest. Only above the boundary: see the head of this file.
if grep -a 'EFI stub: WARNING: Failed to measure' "$work/firmware" > "$work/unmeasured" && [ "$unmeasured" = 0 ]; then
    head -n 3 "$work/unmeasured" | while IFS= read -r line; do echo "judge-boot: $name:   $line" >&2; done
    fault firmware-measure "the firmware failed to measure this boot into the TPM (the EFI stub says so): its measurements are short"
fi
if [ "$measured" = 1 ]; then
    if grep -a -E '^<[0-7w]>(\[ *[0-9]+\.[0-9]{6}\] )?efi: ' "$work/kernel" > "$work/efi" &&
        ! grep -q -a 'TPMEventLog=' "$work/efi"; then
        fault no-event-log "this boot was to be measured, and the kernel's efi record names no TPM event log (TPMEventLog=)"
    fi
    if [ -n "$handover" ] && [ -n "${commit:-}" ] && [ -z "$zero_above" ]; then
        fault not-measured-from-start "this boot was to be measured, and its console does not hold it from the kernel's start (no kernel line of time 0.000000 above the commitment): the firmware's part cannot be read there"
    fi
fi

judged=0
# shellcheck disable=SC2086  # the scopes are single words, checked above
found=$(TMPDIR="$work" sh "$HERE/judge-log.sh" --console "$console" --kernel "$work/kernel" $scopes ${allow:+--allow "$allow"} \
    --reasons "$work/log.reasons") || judged=$?
if [ "$judged" -eq 1 ]; then
    printf '%s\n' "$found" | while IFS= read -r line; do echo "judge-boot: $name:   $line" >&2; done
    fault log "a failure marker on the console, a splat in the kernel log, or a kernel record of priority 0 to 4 that the allow-list does not name"
elif [ "$judged" -ne 0 ] && [ -s "$work/log.reasons" ]; then
    fault log "tools/judge-log.sh refused to judge the logs (status $judged)"
elif [ "$judged" -ne 0 ]; then
    fault log-unjudged "tools/judge-log.sh could not judge the logs (status $judged)"
else
    # What the allow-list passed, and which of its entries for this boot nothing met.
    printf '%s\n' "$found" | grep '^judge-log: ' | while IFS= read -r line; do echo "judge-boot: $name:   $line" >&2; done
fi
finish
