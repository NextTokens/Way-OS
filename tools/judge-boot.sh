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
#   --handover <console|shutdown>   (--printed is --handover console)
#       The guest handed it over on that console (tools/guest/handover.c: the
#       first process of the small guest and of every signed image made of its
#       initramfs, and the payload disk's run.sh in the instance). A process
#       whose image is fixed before the test prints the SHA-256 of a secret
#       before the test runs. After it, with everything else killed or
#       stopped, it prints the log as /dev/kmsg gives it after WAY-KMSG-BEGIN
#       until no record is left, each "[" of a record written as "\x5b", opens
#       the console for kernel messages of every level, reads once more, and
#       ends with
#         WAY-KMSG-END <secret> last=<n> status=<s> tail=<console|shutdown>
#       Ended: the first such line whose secret fits the first commitment on
#       the console is that process's, and nothing else could have printed it.
#       Whole: the sequence numbers run from 0 to n without a gap.
#       Kernel's: records of facility 0. The test's own exit status is s, as
#       that process saw it: it must be 0, whatever the test printed.
#       The tail: from the hand-over's beginning to the power-off, every line
#       of the console that begins with the kernel's time stamp is a kernel
#       message and is judged, also where it cut a line the hand-over was
#       printing (the two are put apart again: no record holds a "[", so a
#       time stamp there is a console line's). The kernel's notice of the
#       power-off (of level info) must be there, to show the console still
#       open, then "reboot: Power down". What the caller expects decides whose
#       word those lines are:
#         console   nothing else could write: in the small guest every other
#                   process was killed, in the instance every other process
#                   was frozen or stopped, and the hand-over powered the
#                   machine off right after its end line.
#         shutdown  the hand-over returned and the instance shut down in the
#                   normal way; the programs of that shutdown are trusted not
#                   to print such lines (not for hostile payloads).
#   --journal <file> [--powered-off] [--tail <file>]
#       A walk of an installed image fetched it (an installed image has no
#       test code in it, and its user cannot read /dev/kmsg): the output of
#         journalctl -b --no-pager -o short-monotonic _TRANSPORT=kernel SYSLOG_FACILITY=0
#       and then a line "WAY-JOURNAL-END status=<journalctl's> missed=<n>",
#       n being how often the journal of that boot says it missed kernel
#       messages. Whole: the first record is the boot's first ("Linux
#       version") and missed=0. Ended: the end line, with status=0. Kernel's:
#       the journal was asked for the kernel's transport and facility, not for
#       a name a program can give itself.
#       --powered-off: the journal was read from the boot's disk after the
#       power-off (tools/boot-journal.sh), so it holds the shutdown as far as
#       the journal ran: the end line must also say "stopped=<at least 1>".
#       What the kernel said after the journal stopped is not in it.
#       --tail <file>: the console from the moment the power-off was asked
#       for, of a boot whose console was open for kernel messages of every
#       level (an installed image's is not, unless the boot was started that
#       way: tests/way-tools/image-shutdown.sh does). The kernel's notice of
#       the power-off must be there to show it, and "reboot: Power down"; the
#       lines that begin with the kernel's time stamp are judged.
#   --measured        the boot has a TPM and is meant to be measured: the
#                     kernel's "efi:" record, when the log has one, must name
#                     the TPM event log (TPMEventLog=). Without the flag, and
#                     for every boot, a line of the EFI stub that says it
#                     failed to measure fails the boot: the firmware stopped
#                     measuring, and what a test pins from that boot is short.
#                     Only where the stub can have written it: above the
#                     kernel's first console line and the guest's first WAY-
#                     line. (An installed image boots quietly, so its console
#                     may have no such line to bound it: its walks rely on the
#                     flag and the kernel's record.)
#   --name <boot>     a word for the messages
#
# Exit status: 0 when the boot is clean, 1 when it is not (the reasons and the
# lines are on standard error), 2 when called wrongly.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)

usage() { echo "judge-boot: $*" >&2; exit 2; }
name=boot console="" handover="" journal="" tail="" powered_off=0 measured=0
while [ $# -gt 0 ]; do
    case "$1" in
    --name) [ $# -ge 2 ] || usage "--name needs a word"; name=$2; shift 2 ;;
    --console) [ $# -ge 2 ] || usage "--console needs a file"; console=$2; shift 2 ;;
    --journal) [ $# -ge 2 ] || usage "--journal needs a file"; journal=$2; shift 2 ;;
    --tail) [ $# -ge 2 ] || usage "--tail needs a file"; tail=$2; shift 2 ;;
    --powered-off) powered_off=1; shift ;;
    --measured) measured=1; shift ;;
    --printed) handover=console; shift ;;
    --handover)
        [ $# -ge 2 ] || usage "--handover needs console or shutdown"
        case "$2" in console|shutdown) handover=$2 ;; *) usage "--handover needs console or shutdown" ;; esac
        shift 2 ;;
    *) usage "unknown argument $1" ;;
    esac
done
[ -n "$console" ] || usage "usage: judge-boot.sh [--name <boot>] --console <log> (--handover <console|shutdown> | --journal <file> [--powered-off] [--tail <file>])"
if [ -n "$handover" ]; then
    [ -z "$journal" ] && [ -z "$tail" ] && [ "$powered_off" = 0 ] || usage "name one kernel log: --handover or --journal <file>"
else
    [ -n "$journal" ] || usage "name the kernel log: --handover <console|shutdown> or --journal <file> [--powered-off] [--tail <file>]"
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
STAMP='\[ *[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]\] '

if [ ! -s "$console" ]; then
    fault "no console log at $console"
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
        for candidate in $(sed -n "s/$END/\\1/p" "$work/joined" | awk '!seen[$0]++' | head -n 500); do
            if [ "$(printf %s "$candidate" | sha256sum | cut -c1-64)" = "$commit" ]; then
                end_at=$(grep -n -a "^WAY-KMSG-END $candidate last=" "$work/joined" | head -n 1 | cut -d: -f1)
                break
            fi
        done
    fi
    if [ -z "$commit" ]; then
        fault "no commitment on the console (WAY-INIT commit=): the hand-over did not start before the test"
    elif [ -z "$end_at" ]; then
        fault "the guest did not hand over its kernel log: no WAY-KMSG-END opens the first commitment"
    else
        last=$(sed -n "${end_at}s/$END/\\2/p" "$work/joined")
        status=$(sed -n "${end_at}s/$END/\\3/p" "$work/joined")
        said=$(sed -n "${end_at}s/$END/\\4/p" "$work/joined")
        [ "$status" = 0 ] || fault "the test's own exit status, as the hand-over saw it, was ${status:-not given}, not 0"
        [ "$said" = "$handover" ] ||
            fault "the hand-over says tail=${said:-nothing} and this boot was to end with tail=$handover"
        begin_at=$(head -n "$end_at" "$work/joined" | grep -n -a '^WAY-KMSG-BEGIN$' | tail -n 1 | cut -d: -f1)
        if [ -z "$begin_at" ]; then
            fault "no WAY-KMSG-BEGIN before the hand-over's WAY-KMSG-END"
        else
            # The records: "priority,sequence,microseconds,flags;text"; lines that begin with a
            # space belong to the record before. A line that is no record is a program's on a
            # console they share: a record it displaced or cut shows as a gap or in the count.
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
                        print line > kernel
                }
                END { printf "%d %s %s %s\n", count, (count ? first : "-"), (count ? previous : "-"), (gap == "" ? "-" : gap) }
            ' "$work/print")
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
            if :; then
                # The tail: the kernel's lines on the console from the hand-over on. One that is
                # also among the records is the same message shown again, and is judged there
                # with its priority.
                awk -F '\t' -v from="$begin_at" '$1 >= from { sub(/^[0-9]+\t/, ""); print }' "$work/live" > "$work/tail"
                if [ -s "$work/all" ]; then
                    { grep -a -v -x -F -f "$work/all" "$work/tail" || true; } >> "$work/kernel"
                else
                    cat "$work/tail" >> "$work/kernel"
                fi
                awk -F '\t' -v from="$end_at" '$1 >= from { sub(/^[0-9]+\t/, ""); print }' "$work/live" > "$work/after"
                sed -n "$begin_at,\$p" "$work/joined" | grep -q -a -x 'WAY-DONE' || fault "no WAY-DONE with the kernel log"
                grep -q -a 'reboot: Power down$' "$work/after" ||
                    fault "the guest did not power itself off after the hand-over (no \"reboot: Power down\")"
                grep -q -a 'ACPI: PM: Preparing to enter system sleep state S5$' "$work/after" ||
                    fault "the console was not open for kernel messages at the power-off (the kernel's notice of it is not there)"
            fi
        fi
    fi
else
    if [ ! -s "$journal" ]; then
        fault "the journal did not come back ($journal)"
    else
        tr -d '\r' < "$journal" > "$work/journal"
        end=$(grep -a '^WAY-JOURNAL-END ' "$work/journal" | tail -n 1)
        case "$end" in
        "WAY-JOURNAL-END status=0 missed=0") [ "$powered_off" = 0 ] || fault "the journal of a boot that was powered off does not say that it stopped" ;;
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
            tr -d '\r' < "$tail" > "$work/power-off"
            : > "$work/live"
            apart "$work/power-off"
            awk '{ sub(/^[0-9]+\t/, ""); print }' "$work/live" >> "$work/kernel"
            grep -q -a 'reboot: Power down$' "$work/live" ||
                fault "the guest did not power itself off (no \"reboot: Power down\" on the console)"
            grep -q -a 'ACPI: PM: Preparing to enter system sleep state S5$' "$work/live" ||
                fault "the console of the power-off was not open for kernel messages of every level (the kernel's notice of the power-off is not there): its shutdown cannot be judged this way"
        fi
    fi
fi

# The firmware's own word on measuring the boot: the EFI stub speaks before the kernel's
# first line and before any program of the guest. The same words further down the console
# are a program's, which may print what it likes.
sed -e '/^\[ *[0-9]\{1,\}\.[0-9]\{6\}\] /q' -e '/^WAY-/q' "$work/console" > "$work/firmware"
if grep -a 'EFI stub: WARNING: Failed to measure' "$work/firmware" > "$work/unmeasured"; then
    head -n 3 "$work/unmeasured" | while IFS= read -r line; do echo "judge-boot: $name:   $line" >&2; done
    fault "the firmware failed to measure this boot into the TPM (the EFI stub says so): its measurements are short"
fi
if [ "$measured" = 1 ] && grep -a -E '^(\[ *[0-9]+\.[0-9]{6}\] )?efi: ' "$work/kernel" > "$work/efi" &&
    ! grep -q -a 'TPMEventLog=' "$work/efi"; then
    fault "this boot was to be measured, and the kernel's efi record names no TPM event log (TPMEventLog=)"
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
