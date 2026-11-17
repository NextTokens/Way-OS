#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judge one boot of a guest: its console and its kernel log, for the failure
# markers and kernel splats that tools/judge-log.sh names.
#
# Every runner and every walk that boots a guest calls this once per boot, so
# that "no kernel warning" means the same thing everywhere. A guest keeps
# kernel messages off its console while a test runs (the small guest and the
# instance say so themselves; an installed image's console takes errors only),
# so the console alone never shows what a test provoked: the caller fetches the
# kernel log from the guest and names it here. A boot passes only when that log
# is there, nothing of it went unseen, and neither it nor the console holds a
# marker or a splat.
#
# Usage: sh tools/judge-boot.sh [--name <boot>] --console <log>
#            [--printed] [--dmesg <file>] [--journal <file>]
#   --console <log>   the boot's serial console, from the first line
#   --printed         the guest printed its kernel log on that console at the
#                     end, between WAY-DMESG-BEGIN and WAY-DMESG-END (the init
#                     of tools/guest does, when way.dmesg is on the command line)
#   --dmesg <file>    the output of dmesg, saved by the guest
#   --journal <file>  the output of journalctl of that boot (whole, or -k); only
#                     the kernel's lines in it are judged
#   --name <boot>     a word for the messages
# At least one of --printed, --dmesg and --journal must be given, and what is
# given must be there: a kernel log that could not be fetched fails the boot.
#
# Nothing went unseen when the kernel log begins where the console can vouch
# for it. The console shows the log from the boot's first record until the
# guest takes it over; the kernel's ring holds 256 KiB and loses its oldest
# records beyond that. So: the first record of a printed or saved log must
# also stand on the console (above the print), or the journal must begin with
# the boot's first line, as it does when journald read the ring from its start.
#
# Exit status: 0 when the boot is clean, 1 when it is not (the reasons and the
# lines are on standard error), 2 when called wrongly.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)

usage() { echo "judge-boot: $*" >&2; exit 2; }
name=boot console="" printed=0 dmesg="" journal=""
while [ $# -gt 0 ]; do
    case "$1" in
    --name) [ $# -ge 2 ] || usage "--name needs a word"; name=$2; shift 2 ;;
    --console) [ $# -ge 2 ] || usage "--console needs a file"; console=$2; shift 2 ;;
    --dmesg) [ $# -ge 2 ] || usage "--dmesg needs a file"; dmesg=$2; shift 2 ;;
    --journal) [ $# -ge 2 ] || usage "--journal needs a file"; journal=$2; shift 2 ;;
    --printed) printed=1; shift ;;
    *) usage "unknown argument $1" ;;
    esac
done
[ -n "$console" ] || usage "usage: judge-boot.sh [--name <boot>] --console <log> [--printed] [--dmesg <file>] [--journal <file>]"
[ "$printed" = 1 ] || [ -n "$dmesg" ] || [ -n "$journal" ] ||
    usage "name the kernel log: --printed, --dmesg <file> or --journal <file>"

faults=0
fault() { echo "judge-boot: $name: $*" >&2; faults=$((faults + 1)); }
work=$(mktemp -d "${TMPDIR:-/tmp}/judge-boot.XXXXXX")
trap 'rm -rf "$work"' EXIT

if [ ! -s "$console" ]; then
    fault "no console log at $console"
    echo "judge-boot: $name: FAIL ($faults faults)" >&2
    exit 1
fi
tr -d '\r' < "$console" > "$work/console"
set -- "$work/console"

# Does the journal begin with the boot's first line? journalctl's short form:
# "Nov 17 08:53:57 host kernel: Linux version ...".
journal_whole=0
if [ -n "$journal" ]; then
    if [ ! -s "$journal" ]; then
        fault "the journal did not come back ($journal)"
    else
        set -- --journal "$journal" "$@"
        ! tr -d '\r' < "$journal" | grep -q -a -E '^[^:]*:[0-9]{2}:[0-9]{2}[^ ]* [^ ]+ kernel: Linux version ' ||
            journal_whole=1
    fi
fi

whole=$journal_whole
if [ "$printed" = 1 ]; then
    first=$(sed -n '/^WAY-DMESG-BEGIN$/{n;p;q;}' "$work/console")
    if ! grep -q -a '^WAY-DMESG-END$' "$work/console"; then
        fault "the guest did not print its kernel log (no WAY-DMESG-END)"
    elif [ -n "$first" ] && sed '/^WAY-DMESG-BEGIN$/,$d' "$work/console" | grep -q -a -F -x -e "$first"; then
        whole=1
    fi
fi
if [ -n "$dmesg" ]; then
    if [ ! -s "$dmesg" ]; then
        fault "the kernel log did not come back ($dmesg)"
    else
        set -- "$@" "$dmesg"
        first=$(tr -d '\r' < "$dmesg" | head -n 1)
        [ -z "$first" ] || ! grep -q -a -F -e "$first" "$work/console" || whole=1
    fi
fi
if [ -n "$journal" ] && [ "$printed" = 0 ] && [ -z "$dmesg" ] && [ -s "$journal" ] && [ "$journal_whole" = 0 ]; then
    fault "the journal does not begin with the boot's first kernel line: the kernel log is not whole"
elif [ "$whole" = 0 ] && [ "$faults" -eq 0 ]; then
    fault "the kernel log begins after the console's last kernel line: records between them were overwritten unseen"
fi

judged=0
found=$(TMPDIR="$work" sh "$HERE/judge-log.sh" "$@") || judged=$?
if [ "$judged" -eq 1 ]; then
    printf '%s\n' "$found" | while IFS= read -r line; do echo "judge-boot: $name:   $line" >&2; done
    fault "a failure marker or a kernel splat in the logs"
elif [ "$judged" -ne 0 ]; then
    fault "tools/judge-log.sh could not judge the logs (status $judged)"
fi
if [ "$faults" -ne 0 ]; then
    echo "judge-boot: $name: FAIL ($faults faults)" >&2
    exit 1
fi
echo "judge-boot: $name: no failure marker, no kernel splat, kernel log whole"
