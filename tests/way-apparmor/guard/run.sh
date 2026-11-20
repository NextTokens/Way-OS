#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-apparmor/guard.sh): the control of the layer guard
# (tools/instance/payloads/desktop/apparmor-loads.sh) on the instance kernel. Around a load the
# kernel accepts, the guard passes and counts it; around a profile the kernel refuses (it ends
# in the middle of its permission table: -EPROTO), the guard fails and names the profile. The
# guard's own lines are shown with a prefix of this control, so that a refusal the guard reports
# here, as it must, is not taken by the runner for this payload's failure.
P=/way/payload
failed=0
ok() { echo "WAY-AAGUARD ok $*"; }
bad() { echo "WAY-AAGUARD FAILED $*"; failed=$((failed + 1)); }
mark=$(mktemp)

guard() {
    sh "$P/apparmor-loads.sh" check "$mark" WAY-CONTROL > "$mark.out" 2>&1
    rc=$?
    sed 's/^/WAY-AAGUARD guard said: /' "$mark.out"
    return $rc
}

sh "$P/apparmor-loads.sh" mark "$mark" || bad "mark: the journal gave no position"
if out=$("$P/aa_perms" load 64 way-aaguard-good); then ok "a good profile loads: $out"; else bad "a good profile loads: $out"; fi
if guard; then ok "the guard passes an accepted load"; else bad "the guard passes an accepted load"; fi
grep -q 'accepted=1 refused=0' "$mark.out" && ok "the guard counted the load" || bad "the guard counted the load"

sh "$P/apparmor-loads.sh" mark "$mark" || bad "mark: the journal gave no position"
if out=$("$P/aa_perms" broken way-aaguard-broken); then bad "the kernel refuses the broken profile: $out"; else ok "the kernel refuses the broken profile: $out"; fi
if guard; then bad "the guard fails a refused load"; else ok "the guard fails a refused load"; fi
grep -q '^WAY-CONTROL FAILED apparmor refused "way-aaguard-broken": ' "$mark.out" &&
    ok "the guard names the refused profile" || bad "the guard names the refused profile"
grep -q 'refused=1$' "$mark.out" && ok "the guard counted the refusal" || bad "the guard counted the refusal"

"$P/aa_perms" remove way-aaguard-good > /dev/null || bad "remove the good profile"
rm -f "$mark" "$mark.out"
echo "WAY-AAGUARD checks failed=$failed"
[ "$failed" -eq 0 ]
