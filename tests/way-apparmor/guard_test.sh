#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host cases of the layer guard (tools/instance/payloads/desktop/apparmor-loads.sh). No guest:
# a stand-in journalctl, first on PATH for the guard only, gives it a made-up boot's kernel
# records after its mark (and a stand-in sleep skips its wait). Each case says what the guard
# must do: pass with its count line, or fail with the line that names what it found.
#
# Usage: sh tests/way-apparmor/guard_test.sh [guard]
#   guard                  the script to test (default the tracked one); an older copy shows
#                          which cases it did not hold
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -u
WL=$(cd "$(dirname "$0")/../.." && pwd)
GUARD=${1:-$WL/tools/instance/payloads/desktop/apparmor-loads.sh}
S=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/apparmor-guard
rm -rf "${S:?}"
mkdir -p "$S/bin"
cat > "$S/bin/journalctl" <<'EOF'
#!/bin/sh
# Stand-in: --sync succeeds; a query with -n (the mark) writes a cursor; any other query prints
# the case's records, or fails when the case says the journal cannot be read.
cursor=
for a in "$@"; do
    case "$a" in
    --sync) exit 0 ;;
    --cursor-file=*) cursor=${a#--cursor-file=} ;;
    -n) mark=1 ;;
    esac
done
if [ -n "${mark:-}" ]; then echo "s=case;i=1" > "$cursor"; exit 0; fi
[ -z "${GT_JOURNAL_FAIL:-}" ] || { echo "No journal files were found." >&2; exit 1; }
cat "$GT_JOURNAL"
EOF
printf '#!/bin/sh\nexit 0\n' > "$S/bin/sleep"
chmod 755 "$S/bin/journalctl" "$S/bin/sleep"

loads='audit: type=1400 audit(1.000:7): apparmor="STATUS" operation="profile_load" profile="unconfined" name="/usr/bin/evince" pid=9 comm="apparmor_parser"
audit: type=1400 audit(1.000:8): apparmor="STATUS" operation="profile_replace" profile="unconfined" name="/usr/sbin/cupsd" pid=9 comm="apparmor_parser"'
refusal='audit: type=1400 audit(1.000:9): apparmor="STATUS" info="failed to unpack - perms" error=-12 profile="unconfined" name="/usr/bin/evince" pid=13900 comm="apparmor_parser" name="/usr/bin/evince" offset=6280'
remove='audit: type=1400 audit(1.000:10): apparmor="STATUS" operation="profile_remove" info="profile does not exist" error=-2 profile="unconfined" name="way-handover-flush-0" pid=1 comm="init"'

wrong=0
cases=0
# guard_case <expected status> <name> <journal text> <words the output must hold> [install log text|-]
guard_case() {
    cases=$((cases + 1))
    printf '%s\n' "$3" > "$S/journal"
    rm -f "$S/mark"
    log=
    if [ $# -ge 5 ]; then
        log=$S/install.log
        if [ "$5" = - ]; then rm -f "$log"; else printf '%s\n' "$5" > "$log"; fi
    fi
    status=0
    if [ -z "${GT_NO_MARK:-}" ]; then
        PATH="$S/bin:$PATH" sh "$GUARD" mark "$S/mark" > "$S/out" 2>&1 || status=$?
    fi
    [ "$status" -eq 0 ] &&
        { PATH="$S/bin:$PATH" GT_JOURNAL=$S/journal sh "$GUARD" check "$S/mark" WAY-CASE $log > "$S/out" 2>&1 || status=$?; }
    if [ "$status" -eq "$1" ] && grep -q -F -- "$4" "$S/out"; then
        echo "guard-test: ok $2"
    else
        echo "guard-test: FAIL $2 (exit $status, wanted $1 and \"$4\")"
        sed 's/^/guard-test:     /' "$S/out"
        wrong=$((wrong + 1))
    fi
}

guard_case 0 "accepted loads pass and are counted" "$loads" "accepted=2 refused=0"
guard_case 0 "a removal of a profile that is not loaded is no refusal" "$loads
$remove" "accepted=2 refused=0"
guard_case 1 "a refused load fails and is named" "$loads
$refusal" 'WAY-CASE FAILED apparmor refused "/usr/bin/evince": "STATUS" info="failed to unpack - perms" error=-12'
guard_case 1 "kauditd's rate-limit suppression line fails" "$loads
kauditd_printk_skb: 12 callbacks suppressed" "dropped audit records"
guard_case 1 "the suppression line of another function fails (the limit is shared)" "$loads
__printk_ratelimit_dummy_caller: 3 callbacks suppressed" "dropped audit records"
guard_case 1 "printk's own suppression line fails" "$loads
printk: 5 callbacks suppressed" "dropped audit records"
guard_case 1 "a full audit hold queue fails" "$loads
audit: kauditd hold queue overflow" "dropped audit records"
GT_JOURNAL_FAIL=1
export GT_JOURNAL_FAIL
guard_case 1 "a journal that cannot be read fails" "$loads" "the journal's kernel records cannot be read"
unset GT_JOURNAL_FAIL
GT_NO_MARK=1 guard_case 1 "no mark from before the install fails" "$loads" "no mark from before the install"
guard_case 1 "the loader's line of the refused evince load fails" "$loads" \
    'WAY-CASE FAILED apparmor parser: apparmor_parser: Unable to replace "/usr/bin/evince".  Out of memory' \
    'Setting up evince (48.1-3+deb13u1) ...
apparmor_parser: Unable to replace "sanitized_helper".  Profile doesn'"'"'t exist
apparmor_parser: Unable to replace "/usr/bin/evince".  Out of memory'
guard_case 1 "a profile the loader rejects itself fails" "$loads" \
    'WAY-CASE FAILED apparmor parser: AppArmor parser error for /etc/apparmor.d/x in profile /etc/apparmor.d/x at line 3' \
    'AppArmor parser error for /etc/apparmor.d/x in profile /etc/apparmor.d/x at line 3: syntax error, unexpected TOK_ID'
guard_case 0 "a clean install log passes" "$loads" "accepted=2 refused=0 parser-failures=0" \
    'Setting up evince (48.1-3+deb13u1) ...
Processing triggers for man-db (2.13.1-1) ...'
guard_case 1 "an install log that cannot be read fails" "$loads" "cannot be read" -
rm -rf "${S:?}"
if [ "$wrong" -eq 0 ]; then
    echo "guard-test: PASS ($cases cases)"
else
    echo "guard-test: FAIL ($wrong of $cases cases wrong)"
    exit 1
fi
