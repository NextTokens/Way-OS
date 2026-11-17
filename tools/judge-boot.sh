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
#       The guest's init printed it on that console (tools/guest/init: the
#       small guest and every signed image made of its initramfs). The init
#       prints the SHA-256 of a secret before any test runs, and after the
#       test, with every other process killed, the log as /dev/kmsg gives it
#       between WAY-KMSG-BEGIN and "WAY-KMSG-END <secret>", then WAY-DONE, and
#       powers off. Whole: the sequence numbers run from 0 without a gap.
#       Ended: the record "WAY-KMSG-LAST <secret>", written last, is in the
#       print, and the end line's secret fits the first line's hash, which
#       nothing but the init could have printed; WAY-DONE and the kernel's
#       "reboot: Power down" follow. Kernel's: records of facility 0.
#   --kmsg <file> --end <token>
#       The guest saved the output of /dev/kmsg to a file after writing the
#       record "WAY-KMSG-LAST <token>" (the instance: tools/instance/
#       run-instance.sh has the payload disk do it). Whole and kernel's as
#       above; ended: that record is in the file.
#   --journal <file>
#       A walk fetched it through a login of the guest (an installed image has
#       no test code in it, and its user cannot read /dev/kmsg): the output of
#         journalctl -b --no-pager -o short-monotonic _TRANSPORT=kernel SYSLOG_FACILITY=0
#       and then a line "WAY-JOURNAL-END status=<journalctl's> missed=<n>",
#       n being how often the journal of that boot says it missed kernel
#       messages. Whole: the first record is the boot's first ("Linux
#       version") and missed=0. Ended: the end line, with status=0. Kernel's:
#       the journal was asked for the kernel's transport and facility, not for
#       a name a program can give itself.
#   --name <boot>     a word for the messages
#
# Exit status: 0 when the boot is clean, 1 when it is not (the reasons and the
# lines are on standard error), 2 when called wrongly.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)

usage() { echo "judge-boot: $*" >&2; exit 2; }
name=boot console="" printed=0 kmsg="" token="" journal=""
while [ $# -gt 0 ]; do
    case "$1" in
    --name) [ $# -ge 2 ] || usage "--name needs a word"; name=$2; shift 2 ;;
    --console) [ $# -ge 2 ] || usage "--console needs a file"; console=$2; shift 2 ;;
    --kmsg) [ $# -ge 2 ] || usage "--kmsg needs a file"; kmsg=$2; shift 2 ;;
    --end) [ $# -ge 2 ] || usage "--end needs a token"; token=$2; shift 2 ;;
    --journal) [ $# -ge 2 ] || usage "--journal needs a file"; journal=$2; shift 2 ;;
    --printed) printed=1; shift ;;
    *) usage "unknown argument $1" ;;
    esac
done
[ -n "$console" ] || usage "usage: judge-boot.sh [--name <boot>] --console <log> (--printed | --kmsg <file> --end <token> | --journal <file>)"
sources=$printed
[ -z "$kmsg" ] || sources=$((sources + 1))
[ -z "$journal" ] || sources=$((sources + 1))
[ "$sources" -eq 1 ] || usage "name one kernel log: --printed, --kmsg <file> --end <token> or --journal <file>"
[ -z "$kmsg" ] || [ -n "$token" ] || usage "--kmsg needs --end <token>"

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
tr -d '\r' < "$console" > "$work/console"

# records <file> <last record's text>: read /dev/kmsg records ("priority,
# sequence,microseconds,flags;text", lines that begin with a space belong to
# the record before), write the kernel's own to $work/kernel as "[time] text",
# and fault what makes the log not whole or not ended.
records() {
    facts=$(awk -v last="$2" -v kernel="$work/kernel" '
        /^ / { next }
        {
            at = index($0, ";")
            fields = at ? split(substr($0, 1, at - 1), field, ",") : 0
            if (fields < 4 || field[1] !~ /^[0-9]+$/ || field[2] !~ /^[0-9]+$/ || field[3] !~ /^[0-9]+$/) {
                damaged = NR
                exit
            }
            if (count == 0)
                first = field[2] + 0
            else if (field[2] + 0 != previous + 1) {
                gap = previous
                exit
            }
            previous = field[2] + 0
            count++
            text = substr($0, at + 1)
            if (text == last)
                found = 1
            if (int(field[1] / 8) == 0)
                printf "[%5d.%06d] %s\n", int(field[3] / 1000000), field[3] % 1000000, text > kernel
        }
        END { printf "%d %s %d %s %d\n", count, (count ? first : "-"), damaged, (gap == "" ? "-" : gap), found }
    ' "$1")
    set -- $facts
    if [ "$3" != 0 ]; then
        fault "the kernel log is damaged at its line $3: not a record of /dev/kmsg"
    elif [ "$1" = 0 ]; then
        fault "the kernel log holds no record"
    else
        [ "$2" = 0 ] || fault "the kernel log begins at record $2, not at the boot's first: $2 records were overwritten unseen"
        [ "$4" = - ] || fault "the kernel log has a gap after record $4"
        [ "$5" = 1 ] || fault "the kernel log does not reach its end: the last record written before the capture is not in it"
    fi
}

if [ "$printed" = 1 ]; then
    commit=$(sed -n 's/^WAY-INIT commit=\([0-9a-f]\{64\}\)$/\1/p' "$work/console" | head -n 1)
    before=$(grep -n -a -m 1 '^WAY-' "$work/console" | cut -d: -f2-)
    end_at=$(grep -n -a '^WAY-KMSG-END ' "$work/console" | tail -n 1 | cut -d: -f1)
    if [ -z "$commit" ]; then
        fault "the init printed no commitment (WAY-INIT commit=)"
    elif [ "$before" != "WAY-INIT commit=$commit" ]; then
        fault "the commitment is not the first WAY- line of the console"
    elif [ -z "$end_at" ]; then
        fault "the guest did not print its kernel log (no WAY-KMSG-END)"
    else
        secret=$(sed -n "${end_at}s/^WAY-KMSG-END \\([0-9a-f]\\{64\\}\\)\$/\\1/p" "$work/console")
        if [ -z "$secret" ] || [ "$(printf %s "$secret" | sha256sum | cut -c1-64)" != "$commit" ]; then
            fault "the last WAY-KMSG-END does not open the init's commitment: the init did not print it"
        else
            begin_at=$(head -n "$end_at" "$work/console" | grep -n -a '^WAY-KMSG-BEGIN$' | tail -n 1 | cut -d: -f1)
            if [ -z "$begin_at" ]; then
                fault "no WAY-KMSG-BEGIN before the init's WAY-KMSG-END"
            else
                sed -n "$((begin_at + 1)),$((end_at - 1))p" "$work/console" > "$work/print"
                records "$work/print" "WAY-KMSG-LAST $secret"
            fi
            # After its end line the init alone writes: WAY-DONE, then the power-off.
            [ "$(sed -n "$((end_at + 1))p" "$work/console")" = WAY-DONE ] ||
                fault "WAY-DONE does not follow the kernel log"
            sed -n "$((end_at + 2)),\$p" "$work/console" | grep -q -a 'reboot: Power down' ||
                fault "the guest did not power itself off after WAY-DONE (no \"reboot: Power down\")"
        fi
    fi
elif [ -n "$kmsg" ]; then
    if [ ! -s "$kmsg" ]; then
        fault "the kernel log did not come back ($kmsg)"
    else
        tr -d '\r' < "$kmsg" > "$work/print"
        records "$work/print" "WAY-KMSG-LAST $token"
    fi
else
    if [ ! -s "$journal" ]; then
        fault "the journal did not come back ($journal)"
    else
        tr -d '\r' < "$journal" > "$work/journal"
        end=$(grep -a '^WAY-JOURNAL-END ' "$work/journal" | tail -n 1)
        case "$end" in
        "WAY-JOURNAL-END status=0 missed=0") ;;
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
