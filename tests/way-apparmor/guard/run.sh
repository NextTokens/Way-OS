#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-apparmor/guard.sh): the control of the layer guard
# (tools/instance/payloads/desktop/apparmor-loads.sh) on the instance kernel. Around a load the
# kernel accepts, the guard passes and counts it; around a profile the kernel refuses (it ends
# in the middle of its permission table: -EPROTO), the guard fails and names the profile; a
# source profile the loader itself rejects fails it through the loader's line in the install log
# it is given. The guard's own lines are shown with a prefix of this control, so that a refusal
# the guard reports here, as it must, is not taken by the runner for this payload's failure.
P=/way/payload
failed=0
ok() { echo "WAY-AAGUARD ok $*"; }
bad() { echo "WAY-AAGUARD FAILED $*"; failed=$((failed + 1)); }
mark=$(mktemp)

guard() { # [install log]
    sh "$P/apparmor-loads.sh" check "$mark" WAY-CONTROL "$@" > "$mark.out" 2>&1
    rc=$?
    sed 's/^/WAY-AAGUARD guard said: /' "$mark.out"
    return $rc
}

sh "$P/apparmor-loads.sh" mark "$mark" || bad "mark: the journal gave no position"
if out=$("$P/aa_perms" load 64 way-aaguard-good); then ok "a good profile loads: $out"; else bad "a good profile loads: $out"; fi
if guard; then ok "the guard passes an accepted load"; else bad "the guard passes an accepted load"; fi
grep -q 'accepted=1 refused=0 parser-failures=0$' "$mark.out" && ok "the guard counted the load" || bad "the guard counted the load"

sh "$P/apparmor-loads.sh" mark "$mark" || bad "mark: the journal gave no position"
if out=$("$P/aa_perms" broken 64 way-aaguard-broken); then bad "the kernel refuses the broken profile: $out"; else ok "the kernel refuses the broken profile: $out"; fi
if guard; then bad "the guard fails a refused load"; else ok "the guard fails a refused load"; fi
grep -q '^WAY-CONTROL FAILED apparmor refused "way-aaguard-broken": ' "$mark.out" &&
    ok "the guard names the refused profile" || bad "the guard names the refused profile"
grep -q 'refused=1 parser-failures=0$' "$mark.out" && ok "the guard counted the refusal" || bad "the guard counted the refusal"

# A profile the loader itself rejects never reaches the kernel: the guard finds the loader's
# own line in the install log it is given (as apt's log holds a maintainer script's output).
sh "$P/apparmor-loads.sh" mark "$mark" || bad "mark: the journal gave no position"
printf 'profile way-aaguard-syntax {\n  /tmp/** rw,\n  this is not a rule\n}\n' > "$mark.profile"
if apparmor_parser -r -K "$mark.profile" > "$mark.log" 2>&1; then
    bad "the loader rejects the broken source: it was accepted"
else
    ok "the loader rejects the broken source: $(head -n 1 "$mark.log")"
fi
if guard "$mark.log"; then bad "the guard fails on the loader's line"; else ok "the guard fails on the loader's line"; fi
grep -q '^WAY-CONTROL FAILED apparmor parser: AppArmor parser error' "$mark.out" &&
    ok "the guard shows the loader's line" || bad "the guard shows the loader's line"
grep -q 'refused=0 parser-failures=1$' "$mark.out" && ok "the kernel refused nothing, the loader failed once" ||
    bad "the kernel refused nothing, the loader failed once"
: > "$mark.log"
if guard "$mark.log"; then ok "the guard passes a clean install log"; else bad "the guard passes a clean install log"; fi

# Each check above asked the kernel to remove a profile that does not exist and required the
# kernel's record of it: the records are in the kernel's log as such.
dmesg | grep 'apparmor="STATUS"' | grep 'operation="profile_remove"' | grep -q 'name="way-apparmor-guard-probe-' &&
    ok "the guard's probe records are in the kernel log" || bad "the guard's probe records are in the kernel log"
# journald's own record of kernel messages it missed (the guard's other window check): this
# base's journald has it, under the message id the guard asks for.
v=$(systemctl --version | head -n 1)
grep -rqs 'e9bf28e6e834481bb6f48f548ad13606' /usr/lib/systemd/catalog/ &&
    ok "journald's missed-messages record is catalogued here ($v)" || bad "journald's missed-messages record is catalogued here ($v)"
fmt=$(grep -a -o -h 'Missed %[a-z]* kernel messages' /usr/lib/systemd/systemd-journald \
    /usr/lib/systemd/libsystemd-shared-*.so /usr/lib/*/systemd/libsystemd-shared-*.so 2> /dev/null | head -n 1)
[ -n "$fmt" ] && ok "journald's binary writes the missed-messages record: \"$fmt\"" ||
    bad "journald's binary writes the missed-messages record: no \"Missed %... kernel messages\" format string"
# What the guard's missed-messages query writes when nothing matches (it must be nothing on the
# error stream: the guard fails on anything there).
sh "$P/apparmor-loads.sh" mark "$mark" || bad "mark: the journal gave no position"
qerr=$(journalctl -b -q -o cat --after-cursor="$(cat "$mark")" MESSAGE_ID=e9bf28e6e834481bb6f48f548ad13606 2>&1 > /dev/null)
qstatus=$?
[ -z "$qerr" ] && ok "an honest missed-messages query that matches nothing writes nothing to its error stream (status $qstatus)" ||
    bad "an honest missed-messages query that matches nothing writes to its error stream (status $qstatus): $qerr"

"$P/aa_perms" remove way-aaguard-good > /dev/null || bad "remove the good profile"
rm -f "$mark" "$mark.out" "$mark.log" "$mark.profile"
echo "WAY-AAGUARD checks failed=$failed"
[ "$failed" -eq 0 ]
