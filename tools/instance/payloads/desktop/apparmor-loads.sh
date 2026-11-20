#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. The guard of a layer's package install: a profile the kernel refused to load
# during the install fails the payload, whatever the installer's exit status says.
#
# A package's maintainer script loads its AppArmor profile with "apparmor_parser -r ... || true",
# so a load the kernel refuses (out of memory, a malformed table) leaves the program unconfined
# while dpkg, apt and the payload go on with status 0. The kernel records every load it accepts
# and every one it refuses (an AppArmor STATUS audit record; a refusal carries error=), and the
# journal holds the kernel's records of the boot. The guard reads those, from a mark taken
# before the install:
#
#   sh apparmor-loads.sh mark <file>             before the install: the journal's position,
#                                                into <file> (a scratch file of the payload's)
#   sh apparmor-loads.sh check <file> <PREFIX>   after it: one "<PREFIX> FAILED apparmor
#                                                refused <name>: <record>" line per refused
#                                                load and exit 1, or one line with the counts
#                                                and exit 0
#
# Only refusals of a load or a replacement count (a removal of a profile that is not loaded is
# not a refusal: the runner itself makes one after the payload). The guard fails closed: when
# the journal cannot be read, or the kernel says it dropped audit records in that window (the
# printk rate limit on kauditd, a full hold queue), a refusal could be missing, and the payload
# fails with a line saying which.
set -u
mode=${1:-}
file=${2:-}
[ -n "$file" ] || { echo "usage: apparmor-loads.sh mark|check <file> [PREFIX]" >&2; exit 2; }

case "$mode" in
mark)
    # The cursor of the boot's last kernel record so far; check reads what came after it.
    rm -f "$file"
    journalctl -k -b -q -n 1 -o cat --cursor-file="$file" > /dev/null 2>&1 && [ -s "$file" ]
    exit $?
    ;;
check) prefix=${3:?prefix} ;;
*) echo "usage: apparmor-loads.sh mark|check <file> [PREFIX]" >&2; exit 2 ;;
esac

[ -s "$file" ] || { echo "$prefix FAILED apparmor guard: no mark from before the install"; exit 1; }
# kauditd prints a record a moment after the load; the journal reads the kernel's log on its own.
sleep 2
journalctl --sync > /dev/null 2>&1
if ! log=$(journalctl -k -b -q -o cat --cursor-file="$file" 2>&1); then
    echo "$prefix FAILED apparmor guard: the journal's kernel records cannot be read: $log"
    exit 1
fi
status=$(printf '%s\n' "$log" | grep 'apparmor="STATUS"')
refused=$(printf '%s\n' "$status" | grep ' error=' | grep -v 'operation="profile_remove"')
accepted=$(printf '%s\n' "$status" | grep -v ' error=' |
    grep -c -E 'operation="profile_(load|replace)"')
lost=$(printf '%s\n' "$log" |
    grep -E 'kauditd_printk_skb: [0-9]+ callbacks suppressed|audit: kauditd hold queue overflow|audit_lost=')
bad=0
if [ -n "$refused" ]; then
    printf '%s\n' "$refused" | while IFS= read -r rec; do
        name=$(printf '%s\n' "$rec" | sed -n 's/.* name=\("[^"]*"\|[0-9A-F]*\).*/\1/p')
        echo "$prefix FAILED apparmor refused ${name:-a profile}: ${rec#*apparmor=}"
    done
    bad=1
fi
if [ -n "$lost" ]; then
    echo "$prefix FAILED apparmor guard: the kernel dropped audit records during the install, a refusal may be missing: $(printf '%s\n' "$lost" | head -n 1)"
    bad=1
fi
echo "$prefix apparmor profile loads during the install: accepted=$accepted refused=$(printf '%s' "$refused" | grep -c .)"
exit "$bad"
