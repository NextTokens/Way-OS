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
#   sh apparmor-loads.sh check <file> <PREFIX> [<install log>]
#       after it: one "<PREFIX> FAILED apparmor refused <name>: <record>" line per refused load,
#       one "<PREFIX> FAILED apparmor parser: <line>" line per failure line of the loader in the
#       install log, and exit 1; or one line with the counts and exit 0
#
# The loader's own lines ("apparmor_parser: Unable to replace ..." as the refused evince load
# printed it, and "AppArmor parser error ..." for a profile it rejects itself) are read too: they
# also show a profile the kernel never saw, and a refusal whose record went to an audit daemon
# instead of the kernel's log.
#
# Only refusals of a load or a replacement count (a removal of a profile that is not loaded is
# not a refusal: the runner itself makes one after the payload). The guard fails closed: when
# the journal or the install log it was given cannot be read, or the kernel says it dropped
# records in that window (a printk rate-limit suppression line, which names whichever function
# reset the shared limit, not necessarily kauditd's; a full audit hold queue), a refusal could be
# missing, and the payload fails with a line saying which. Such a line from an unrelated
# rate-limited message fails the layer too, on purpose: the limit is shared.
#
# Two more failures make "nothing refused" a statement and not a silence:
# - Records must be seen to flow. Before it reads, check asks the kernel to remove a profile that
#   does not exist (a random name, written to AppArmor's .remove), which the kernel refuses with a
#   STATUS record of its own; that record must be in the window. With audit off, or records lost
#   on the way, it is not, and the guard fails. (The record also passes the shared rate limit, so
#   a pending suppression line is printed before the guard reads.)
# - The journal must have every kernel record: journald logs its own "Missed N kernel messages"
#   (message id e9bf28e6e834481bb6f48f548ad13606, not on the kernel transport) when the kernel's
#   log ran past it; one after the mark fails the guard. That query's status does not decide (a
#   query that matches nothing may end non-zero), but anything it writes to its error stream does:
#   an honest query that matches nothing writes nothing there on both bases (the instance control
#   shows it), so a query that breaks fails the guard instead of reading as "nothing missed".
set -u
# AppArmor's interface; a host test points it at a file of its own.
AA_REMOVE=${WAY_AA_REMOVE:-/sys/kernel/security/apparmor/.remove}
JOURNAL_MISSED=e9bf28e6e834481bb6f48f548ad13606
mode=${1:-}
file=${2:-}
usage="usage: apparmor-loads.sh mark <file> | check <file> <PREFIX> [<install log>]"
[ -n "$file" ] || { echo "$usage" >&2; exit 2; }

case "$mode" in
mark)
    # The cursor of the boot's last kernel record so far; check reads what came after it.
    rm -f "$file"
    journalctl -k -b -q -n 1 -o cat --cursor-file="$file" > /dev/null 2>&1 && [ -s "$file" ]
    exit $?
    ;;
check) prefix=${3:?prefix}; install_log=${4:-} ;;
*) echo "$usage" >&2; exit 2 ;;
esac

[ -s "$file" ] || { echo "$prefix FAILED apparmor guard: no mark from before the install"; exit 1; }
cursor=$(cat "$file")
probe=way-apparmor-guard-probe-$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')
printf '%s' "$probe" 2> /dev/null > "$AA_REMOVE" || true
# kauditd prints a record a moment after the load; the journal reads the kernel's log on its own.
sleep 2
journalctl --sync > /dev/null 2>&1
if ! log=$(journalctl -k -b -q -o cat --after-cursor="$cursor" 2>&1); then
    echo "$prefix FAILED apparmor guard: the journal's kernel records cannot be read: $log"
    exit 1
fi
# journald's own record of kernel messages it missed. A query that matches nothing may end with a
# failing status on some versions, so its output decides; the query above showed the journal reads.
missed=$(journalctl -b -q -o cat --after-cursor="$cursor" MESSAGE_ID=$JOURNAL_MISSED 2> /dev/null |
    grep -i 'missed')
missed_err=$(journalctl -b -q -o cat --after-cursor="$cursor" MESSAGE_ID=$JOURNAL_MISSED 2>&1 > /dev/null)
if [ -n "$missed_err" ]; then
    echo "$prefix FAILED apparmor guard: the journal's own records cannot be read: $(printf '%s\n' "$missed_err" | head -n 1)"
    exit 1
fi
status=$(printf '%s\n' "$log" | grep 'apparmor="STATUS"')
refused=$(printf '%s\n' "$status" | grep ' error=' | grep -v 'operation="profile_remove"')
accepted=$(printf '%s\n' "$status" | grep -v ' error=' |
    grep -c -E 'operation="profile_(load|replace)"')
lost=$(printf '%s\n' "$log" |
    grep -E '[A-Za-z0-9_.]+: [0-9]+ callbacks suppressed|audit: kauditd hold queue overflow|audit_lost=')
parser=
if [ -n "$install_log" ]; then
    if [ ! -r "$install_log" ]; then
        echo "$prefix FAILED apparmor guard: the install log $install_log cannot be read"
        exit 1
    fi
    parser=$(grep -E 'apparmor_parser: Unable to (replace|add|load)|AppArmor parser error' "$install_log")
fi
bad=0
if ! printf '%s\n' "$status" | grep 'operation="profile_remove"' | grep -q -F "name=\"$probe\""; then
    echo "$prefix FAILED apparmor guard: no record flowed: the kernel's record of the probe $probe is not in the journal (audit off, or records lost)"
    bad=1
fi
if [ -n "$missed" ]; then
    echo "$prefix FAILED apparmor guard: the journal missed kernel records during the install, a refusal may be missing: $(printf '%s\n' "$missed" | head -n 1)"
    bad=1
fi
if [ -n "$refused" ]; then
    printf '%s\n' "$refused" | while IFS= read -r rec; do
        name=$(printf '%s\n' "$rec" | sed -n 's/.* name=\("[^"]*"\|[0-9A-F]*\).*/\1/p')
        echo "$prefix FAILED apparmor refused ${name:-a profile}: ${rec#*apparmor=}"
    done
    bad=1
fi
if [ -n "$parser" ]; then
    printf '%s\n' "$parser" | while IFS= read -r line; do
        echo "$prefix FAILED apparmor parser: $line"
    done
    bad=1
fi
if [ -n "$lost" ]; then
    echo "$prefix FAILED apparmor guard: the kernel dropped audit records during the install, a refusal may be missing: $(printf '%s\n' "$lost" | head -n 1)"
    bad=1
fi
echo "$prefix apparmor profile loads during the install: accepted=$accepted refused=$(printf '%s' "$refused" | grep -c .) parser-failures=$(printf '%s' "$parser" | grep -c .)"
exit "$bad"
