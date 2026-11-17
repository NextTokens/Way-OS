#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judge one boot of a guest: its console for the failure markers, and its
# kernel log for the kernel splats, that tools/judge-log.sh names.
#
# Every runner and every walk that boots a guest calls this once per boot, so
# that "no kernel warning" means the same thing everywhere. A guest keeps
# kernel messages off its console while a test runs, so the console never
# shows what a test provoked, and a console that programs write to cannot say
# which lines are the kernel's. So the kernel log is fetched from the guest in
# a form that proves three things, and a boot passes only when all hold:
#   whole    nothing is missing from the boot's first record on;
#   ended    the capture reached the log's end, and was not cut short;
#   kernel's the records judged are the kernel's own, not a program's words.
#
# Usage: sh tools/judge-boot.sh [--name <boot>] --console <log> <kernel log>
#   --console <log>   the boot's serial console; judged for failure markers
# and one kernel log:
#   --printed
#       The guest handed it over on that console (tools/guest/handover.c: the
#       first process of the small guest and of every signed image made of its
#       initramfs, and the payload disk's run.sh in the instance). A process
#       whose image is fixed before the test prints the SHA-256 of a secret
#       before the test runs. After it, with what the test started killed, it
#       prints the log as /dev/kmsg gives it after WAY-KMSG-BEGIN, opens the
#       console for kernel messages of every level, and ends with
#       "WAY-KMSG-END <secret> last=<n>", written into the kernel log with the
#       lowest priority, so that the console itself shows it (and any record
#       made while the console was opened, as "way-init: late <record>").
#       Whole: the sequence numbers run from 0 to n without a gap, the late
#       records included, whatever other lines programs put among them. Ended: the end line's secret fits the first commitment on the
#       console, which nothing but that process could have printed, and the
#       line came through the kernel's console. Kernel's: records of facility 0.
#       The tail: from the opening of the console to the power-off the
#       kernel's messages are on the console as they are made and are judged;
#       the kernel's own notice of the power-off ("ACPI: PM: Preparing to enter
#       system sleep state S5", of level info) must be there, to show the
#       console still open, and then "reboot: Power down"; WAY-DONE before it.
#   --journal <file> [--tail <file>]
#       A walk of an installed image fetched it (an installed image has no
#       test code in it, and its user cannot read /dev/kmsg): the output of
#         journalctl -b --no-pager -o short-monotonic _TRANSPORT=kernel SYSLOG_FACILITY=0
#       and then a line "WAY-JOURNAL-END status=<journalctl's> missed=<n>",
#       n being how often the journal of that boot says it missed kernel
#       messages. Whole: the first record is the boot's first ("Linux
#       version") and missed=0. Ended: the end line, with status=0. Kernel's:
#       the journal was asked for the kernel's transport and facility, not for
#       a name a program can give itself.
#       With --tail the boot was powered off and the journal read from its disk
#       afterwards (tools/boot-journal.sh), so it holds the shutdown as far as
#       the journal ran: the end line must also say "stopped=<at least 1>" (the
#       journal's own record of its stop). <file> is the console from the
#       moment the power-off was asked for: the kernel's messages there, which
#       the journal no longer took, are judged, and "reboot: Power down" must
#       be among them.
#   --name <boot>     a word for the messages
#
# Exit status: 0 when the boot is clean, 1 when it is not (the reasons and the
# lines are on standard error), 2 when called wrongly.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)

usage() { echo "judge-boot: $*" >&2; exit 2; }
name=boot console="" printed=0 journal="" tail=""
while [ $# -gt 0 ]; do
    case "$1" in
    --name) [ $# -ge 2 ] || usage "--name needs a word"; name=$2; shift 2 ;;
    --console) [ $# -ge 2 ] || usage "--console needs a file"; console=$2; shift 2 ;;
    --journal) [ $# -ge 2 ] || usage "--journal needs a file"; journal=$2; shift 2 ;;
    --tail) [ $# -ge 2 ] || usage "--tail needs a file"; tail=$2; shift 2 ;;
    --printed) printed=1; shift ;;
    *) usage "unknown argument $1" ;;
    esac
done
[ -n "$console" ] || usage "usage: judge-boot.sh [--name <boot>] --console <log> (--printed | --journal <file> [--tail <file>])"
if [ "$printed" = 1 ]; then
    [ -z "$journal" ] && [ -z "$tail" ] || usage "name one kernel log: --printed or --journal <file>"
else
    [ -n "$journal" ] || usage "name the kernel log: --printed or --journal <file> [--tail <file>]"
fi

faults=0
fault() { echo "judge-boot: $name: $*" >&2; faults=$((faults + 1)); }
finish() {
    if [ "$faults" -ne 0 ]; then
        echo "judge-boot: $name: FAIL ($faults faults)" >&2
        exit 1
    fi
    echo "judge-boot: $name: no failure marker; kernel log whole, ended and without a splat"
    exit 0
}
work=$(mktemp -d "${TMPDIR:-/tmp}/judge-boot.XXXXXX")
trap 'rm -rf "$work"' EXIT
: > "$work/kernel"

if [ ! -s "$console" ]; then
    fault "no console log at $console"
    finish
fi
# A kernel line can begin in the middle of a line that a program was printing (they share
# the console, and the kernel writes in its own time): every kernel time stamp begins a line
# of its own here, so that neither line hides the other.
tr -d '\r' < "$console" |
    awk '{ gsub(/\[ *[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]\] /, "\n&"); sub(/^\n/, ""); print }' > "$work/console"

# stamped <file>: the kernel's console lines in it, from their time stamp on
# (on a console that programs share, a kernel line can begin in the middle of
# one), appended to $work/kernel.
# A message that is also in the hand-over's print is left out: when the console
# is opened for every level the kernel shows its last pending records again,
# and there, without a priority, a program's record would pass for the kernel's.
stamped() {
    awk '{ gsub(/\[ *[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]\] /, "\n&"); print }' "$1" |
        { grep -a -E '^\[ *[0-9]+\.[0-9]{6}\] ' || true; } > "$work/stamped"
    if [ -s "$work/all" ]; then
        { grep -a -v -x -F -f "$work/all" "$work/stamped" || true; } >> "$work/kernel"
    else
        cat "$work/stamped" >> "$work/kernel"
    fi
}

# records <file>: read the hand-over. /dev/kmsg records are "priority,sequence,
# microseconds,flags;text" (lines that begin with a space belong to the record
# before); a record made while the console was opened comes as a console line
# "[time] way-init: late <record>". The kernel's own are written to
# $work/kernel as "[time] text", and what makes the log not whole is faulted.
# Any other line with the kernel's time stamp in front is a message the console
# showed after it was opened: it is kept as a kernel record. A line that is
# none of these is a program's on a console they share: it is no record, and a
# record it displaced or cut shows as a gap, or in the count against <last>.
records() {
    facts=$(awk -v kernel="$work/kernel" -v all="$work/all" -v live="$work/live" '
        /^ / || /^$/ { next }
        /^\[ *[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]\] / {
            text = $0
            sub(/^\[ *[0-9]+\.[0-9]+\] /, "", text)
            if (text !~ /^way-init: late /) {
                print > live
                next
            }
            $0 = substr(text, 16)
        }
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
            line = sprintf("[%5d.%06d] %s", int(field[3] / 1000000), field[3] % 1000000, substr($0, at + 1))
            print line > all
            if (int(field[1] / 8) == 0)
                print line > kernel
        }
        END { printf "%d %s %s %s\n", count, (count ? first : "-"), (count ? previous : "-"), (gap == "" ? "-" : gap) }
    ' "$1")
    set -- $facts
    if [ "$1" = 0 ]; then
        fault "the kernel log holds no record"
    else
        [ "$2" = 0 ] || fault "the kernel log begins at record $2, not at the boot's first: $2 records were overwritten unseen"
        if [ "$4" != - ]; then
            fault "the kernel log has a gap after record $4"
        elif [ "$3" != "$last" ]; then
            fault "the kernel log ends at record $3, and the hand-over says its last was $last: records are missing or were added"
        fi
    fi
}

if [ "$printed" = 1 ]; then
    commit=$(sed -n 's/^WAY-INIT commit=\([0-9a-f]\{64\}\)$/\1/p' "$work/console" | head -n 1)
    # The end line is the first whose secret opens the commitment. A program can print end
    # lines of its own, before it and, once it has read the secret there, after it; it
    # cannot print that one before the hand-over does. (The secrets tried are bounded: a
    # console flooded with different ones fails.)
    end_at="" stamp="" last=""
    if [ -n "$commit" ]; then
        for candidate in $(sed -n 's/^\(\[ *[0-9]*\.[0-9]\{6\}\] \)\{0,1\}WAY-KMSG-END \([0-9a-f]\{64\}\) last=[0-9]*$/\2/p' "$work/console" | awk '!seen[$0]++' | head -n 500); do
            if [ "$(printf %s "$candidate" | sha256sum | cut -c1-64)" = "$commit" ]; then
                end_at=$(grep -n -a -E "^(\[ *[0-9]+\.[0-9]{6}\] )?WAY-KMSG-END $candidate last=[0-9]+\$" "$work/console" | head -n 1 | cut -d: -f1)
                stamp=$(sed -n "${end_at}s/^\\(\\[ *[0-9]*\\.[0-9]\\{6\\}\\] \\).*/\\1/p" "$work/console")
                last=$(sed -n "${end_at}s/.* last=\\([0-9]*\\)\$/\\1/p" "$work/console")
                break
            fi
        done
    fi
    if [ -z "$commit" ]; then
        fault "no commitment on the console (WAY-INIT commit=): the hand-over did not start before the test"
    elif [ -z "$end_at" ]; then
        fault "the guest did not hand over its kernel log: no WAY-KMSG-END opens the first commitment"
    else
        [ -n "$stamp" ] ||
            fault "the end line did not come through the kernel's console: the console was not open for kernel messages of every level"
        begin_at=$(head -n "$end_at" "$work/console" | grep -n -a '^WAY-KMSG-BEGIN$' | tail -n 1 | cut -d: -f1)
        : > "$work/live"
        if [ -z "$begin_at" ]; then
            fault "no WAY-KMSG-BEGIN before the hand-over's WAY-KMSG-END"
        else
            sed -n "$((begin_at + 1)),$((end_at - 1))p" "$work/console" > "$work/print"
            records "$work/print"
        fi
        # The tail: what the console showed of the kernel from its opening on.
        sed -n "$((end_at + 1)),\$p" "$work/console" > "$work/tail"
        cat "$work/live" >> "$work/tail"
        stamped "$work/tail"
        sed -n "${begin_at:-$end_at},\$p" "$work/console" > "$work/after"
        done_at=$(grep -n -a '^WAY-DONE$' "$work/after" | head -n 1 | cut -d: -f1)
        if [ -z "$done_at" ]; then
            fault "no WAY-DONE with or after the kernel log"
        else
            sed -n "$done_at,\$p" "$work/after" | grep -q -a 'reboot: Power down' ||
                fault "the guest did not power itself off after WAY-DONE (no \"reboot: Power down\")"
            sed -n "$done_at,\$p" "$work/after" | grep -q -a 'ACPI: PM: Preparing to enter system sleep state S5' ||
                fault "the console was not open for kernel messages at the power-off (the kernel's notice of it is not there)"
        fi
    fi
else
    if [ ! -s "$journal" ]; then
        fault "the journal did not come back ($journal)"
    else
        tr -d '\r' < "$journal" > "$work/journal"
        end=$(grep -a '^WAY-JOURNAL-END ' "$work/journal" | tail -n 1)
        case "$end" in
        "WAY-JOURNAL-END status=0 missed=0") [ -z "$tail" ] || fault "the journal of a boot that was powered off does not say that it stopped" ;;
        "WAY-JOURNAL-END status=0 missed=0 stopped=0") fault "the journal does not hold its own stop: it does not reach the shutdown" ;;
        "WAY-JOURNAL-END status=0 missed=0 stopped="[1-9]*) ;;
        "") fault "the journal does not reach its end (no WAY-JOURNAL-END): it was cut short" ;;
        *) fault "the journal is not whole or was not read to its end: $end" ;;
        esac
        # "[    0.000000] host kernel: message" becomes "[    0.000000] message".
        sed -n 's/^\(\[ *[0-9]*\.[0-9]\{6\}\]\) [^ ]* kernel: /\1 /p' "$work/journal" > "$work/kernel"
        if [ ! -s "$work/kernel" ]; then
            fault "the journal holds no kernel record"
        else
            head -n 1 "$work/kernel" | grep -q -a -E '^\[ *[0-9]+\.[0-9]{6}\] Linux version ' ||
                fault "the journal does not begin with the boot's first kernel record"
        fi
    fi
    if [ -n "$tail" ]; then
        if [ ! -s "$tail" ]; then
            fault "no console of the power-off ($tail)"
        else
            tr -d '\r' < "$tail" > "$work/tail"
            stamped "$work/tail"
            grep -q -a 'reboot: Power down' "$work/tail" ||
                fault "the guest did not power itself off (no \"reboot: Power down\" on the console)"
        fi
    fi
fi

judged=0
found=$(TMPDIR="$work" sh "$HERE/judge-log.sh" --console "$work/console" --kernel "$work/kernel") || judged=$?
if [ "$judged" -eq 1 ]; then
    printf '%s\n' "$found" | while IFS= read -r line; do echo "judge-boot: $name:   $line" >&2; done
    fault "a failure marker on the console or a splat in the kernel log"
elif [ "$judged" -ne 0 ]; then
    fault "tools/judge-log.sh could not judge the logs (status $judged)"
fi
finish
