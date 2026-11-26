#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host cases of the layer guard (tools/instance/payloads/desktop/apparmor-loads.sh). No guest:
# a stand-in journalctl, first on PATH for the guard only, gives it a made-up boot's kernel
# records after its mark (and a stand-in sleep skips its wait). Each case says what the guard
# must do: pass with its count line, or fail with the line that names what it found. Then the
# desktop payload itself: it must call the guard before and after its one install.
#
# Usage: sh tests/way-apparmor/guard_test.sh [guard]
#   guard                  the script to test (default the tracked one); an older copy shows
#                          which cases it did not hold
#   WL_DESKTOP_PAYLOAD     the desktop payload to check (default the tracked run.sh)
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -u
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
GUARD=${1:-$WL/tools/instance/payloads/desktop/apparmor-loads.sh}
S=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/apparmor-guard
rm -rf "${S:?}"
mkdir -p "$S/bin"
cat > "$S/bin/journalctl" <<'EOF'
#!/bin/sh
# Stand-in: --sync succeeds; a query with -n (the mark) writes a cursor; a query for journald's
# own missed-messages id prints the case's GT_MISSED text; any other query prints the case's
# kernel records and, unless the case says no record flows, the kernel's record of the probe the
# guard wrote (GT_OTHER_PROBE: of another name). GT_JOURNAL_FAIL: the journal cannot be read;
# GT_MISSED_ERR: the missed-messages query alone breaks, with that error.
cursor= mark= msgid=
for a in "$@"; do
    case "$a" in
    --sync) exit 0 ;;
    --cursor-file=*) cursor=${a#--cursor-file=} ;;
    -n) mark=1 ;;
    MESSAGE_ID=*) msgid=${a#MESSAGE_ID=} ;;
    esac
done
if [ -n "$mark" ]; then echo "s=case;i=1" > "$cursor"; exit 0; fi
[ -z "${GT_JOURNAL_FAIL:-}" ] || { echo "No journal files were found." >&2; exit 1; }
if [ -n "$msgid" ]; then
    [ -z "${GT_MISSED_ERR:-}" ] || { echo "$GT_MISSED_ERR" >&2; exit 1; }
    [ -z "${GT_MISSED:-}" ] && exit 1
    printf '%s\n' "$GT_MISSED"
    exit 0
fi
cat "$GT_JOURNAL"
if [ -z "${GT_NO_FLOW:-}" ] && [ -s "${WAY_AA_REMOVE:-}" ]; then
    name=$(cat "$WAY_AA_REMOVE")
    [ -z "${GT_OTHER_PROBE:-}" ] || name=way-apparmor-guard-probe-0000000000000000
    echo "audit: type=1400 audit(1.000:11): apparmor=\"STATUS\" operation=\"profile_remove\" info=\"profile does not exist\" error=-2 profile=\"unconfined\" name=\"$name\" pid=99 comm=\"sh\""
fi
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
    rm -f "$S/mark" "$S/remove"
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
        { PATH="$S/bin:$PATH" GT_JOURNAL=$S/journal WAY_AA_REMOVE=$S/remove sh "$GUARD" check "$S/mark" WAY-CASE $log > "$S/out" 2>&1 || status=$?; }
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
GT_NO_FLOW=1 guard_case 1 "no record of the guard's probe: no record flowed (audit off)" "$loads" "no record flowed"
GT_OTHER_PROBE=1 guard_case 1 "only another check's probe: no record flowed" "$loads" "no record flowed"
GT_MISSED="Missed 312 kernel messages" guard_case 1 "journald's own record of missed kernel messages fails" "$loads" \
    "the journal missed kernel records during the install, a refusal may be missing: Missed 312 kernel messages"
GT_MISSED_ERR="Failed to seek to cursor: Invalid argument" guard_case 1 "a broken missed-messages query fails, not read as nothing missed" "$loads" \
    "the journal's own records cannot be read: Failed to seek to cursor: Invalid argument"
guard_case 1 "the audit-lost line fails" "$loads
audit: audit_lost=3 audit_rate_limit=0 audit_backlog_limit=64" "dropped audit records"
guard_case 1 "the loader's line of a refused add fails" "$loads" \
    'WAY-CASE FAILED apparmor parser: apparmor_parser: Unable to add "/usr/bin/evince".' \
    'apparmor_parser: Unable to add "/usr/bin/evince".  Profile already exists'
guard_case 1 "the loader's line of a refused load fails" "$loads" \
    'WAY-CASE FAILED apparmor parser: apparmor_parser: Unable to load "/usr/bin/evince".' \
    'apparmor_parser: Unable to load "/usr/bin/evince".  Permission denied'
# The desktop payload calls the guard around its install, on every base's path: one install
# line, the mark before it, the check after it with apt's log, its failure kept in the status
# the payload then fails on. The tracked payload passes; each way of losing the guard is refused.
# Every spelling of a package step counts (apt-get, apt or aptitude, also by absolute path, with
# any options and option arguments before a verb that runs package scripts: install, reinstall,
# upgrade, full-upgrade, dist-upgrade, satisfy, build-dep; dpkg -i or --install); the mark, the
# install and the check stand at the top level, not inside an if, case, loop, brace group or
# subshell of one base, and not on a line that continues the one before (a line ending in \, &&,
# || or |); a closer followed by a redirect or a pipe (done < file, fi 2>/dev/null) still closes;
# nothing between the check and the status test exits or resets the status; and the status test
# exits 1.
PAYLOAD=${WL_DESKTOP_PAYLOAD:-$WL/tools/instance/payloads/desktop/run.sh}
calls_guard() { # <run.sh>: exit 0 when the payload calls the guard as above
    awk '
        /^[ \t]*#/ { next }
        { cont = prevcont; prevcont = ($0 ~ /(\\|&&|\|\||\|)[ \t]*$/) }
        /(^|[^A-Za-z0-9_.-])(apt-get|apt|aptitude)([ \t]+[^ \t]+)*[ \t]+(install|reinstall|upgrade|full-upgrade|dist-upgrade|satisfy|build-dep)([ \t]|$)/ ||
        /(^|[^A-Za-z0-9_.-])dpkg([ \t]+-[^ \t]+)*[ \t]+(-i|--install)([ \t]|$)/ {
            installs++; if (!i) { i = NR; idepth = depth + cont } }
        /^sh \/way\/payload\/apparmor-loads\.sh mark "\$mark" / && !m { m = NR; mdepth = depth + cont }
        /^sh \/way\/payload\/apparmor-loads\.sh check "\$mark" [A-Z-]+ "\$WAY_RESULTS\/apt-install\.log" \|\| status=1$/ && !c { c = NR; cdepth = depth + cont }
        c && !f && NR > c && (/(^|[;&|[:space:]])(exit|return)([[:space:]]|;|$)/ || /(^|[;&|[:space:]])status=/) { between = 1 }
        /^if \[ \$status -ne 0 \]; then$/ && c && !f { f = NR }
        f && NR > f && !closed && /^[ \t]+exit 1$/ { e = NR }
        f && NR > f && /^fi$/ { closed = 1 }
        { opens = 0; closes = 0 }
        /^[ \t]*(if|case|for|while|until)[ \t]/ { opens = 1 }
        /[{(][ \t]*$/ { opens = 1 }
        /(^|[;[:space:]])(fi|esac|done)[ \t]*([;)<>|&0-9]|$)/ { closes = 1 }
        /^[ \t]*[})]/ { closes = 1 }
        { depth += opens - closes }
        END { exit !(installs == 1 && m && m < i && i < c && c < f && e &&
                     mdepth == 0 && idepth == 0 && cdepth == 0 && !between) }
    ' "$1"
}
payload_case() { # <expected status> <name> <sed script applied to the payload, or "">
    cases=$((cases + 1))
    if [ -n "$3" ]; then sed "$3" "$PAYLOAD" > "$S/run.sh"; else cp "$PAYLOAD" "$S/run.sh"; fi
    status=0
    calls_guard "$S/run.sh" || status=1
    if [ "$status" -eq "$1" ]; then
        echo "guard-test: ok $2"
    else
        echo "guard-test: FAIL $2 (exit $status, wanted $1)"
        wrong=$((wrong + 1))
    fi
}
payload_case 0 "the desktop payload calls the guard before and after its one install" ""
payload_case 1 "a payload without the mark is refused" '/apparmor-loads.sh mark/d'
payload_case 1 "a payload without the check is refused" '/apparmor-loads.sh check/d'
payload_case 1 "a check whose failure is not kept is refused" 's/ || status=1$//'
payload_case 1 "a check without apt's log is refused" 's| "$WAY_RESULTS/apt-install.log" \|\| status=1$| \|\| status=1|'
payload_case 1 "a check before the install is refused" '/apparmor-loads.sh check/d; /^sh \/way\/payload\/apparmor-loads.sh mark/a\
sh /way/payload/apparmor-loads.sh check "$mark" WAY-DESKTOP "$WAY_RESULTS/apt-install.log" || status=1'
payload_case 1 "a second install path (another base) is refused" '/^apt-get install /i\
[ "$WAY_DIST" = debian ] && apt-get install -y $packages'
payload_case 1 "a second install spelled apt-get -y install is refused" '/^rm -f "$mark"$/a\
apt-get -y install extra-package'
payload_case 1 "a second install spelled apt install is refused" '/^rm -f "$mark"$/a\
apt install -y extra-package'
payload_case 1 "a second install spelled dpkg -i is refused" '/^apt-get clean$/a\
dpkg -i /tmp/extra.deb'
payload_case 1 "a check hidden inside one base's branch is refused" '/apparmor-loads.sh check/{
i\
if [ "$WAY_DIST" = debian ]; then
a\
fi
}'
payload_case 1 "an exit between the check and the status test is refused" '/^rm -f "$mark"$/a\
exit 0'
payload_case 1 "a status reset between the check and the status test is refused" '/^rm -f "$mark"$/a\
status=0'
payload_case 1 "a payload without the status test is refused" '/^if \[ \$status -ne 0 \]; then$/d'
payload_case 1 "a second install by absolute path (/usr/bin/apt-get) is refused" '/^apt-get clean$/a\
/usr/bin/apt-get install -y extra-package'
payload_case 1 "a second install by absolute path (/usr/bin/dpkg -i) is refused" '/^apt-get clean$/a\
/usr/bin/dpkg -i /tmp/extra.deb'
payload_case 1 "a second install with an option argument before the verb is refused" '/^apt-get clean$/a\
apt-get -o Dpkg::Options::=--force-confold install -y extra-package'
payload_case 1 "a second package step by full-upgrade is refused" '/^apt-get clean$/a\
apt-get -y full-upgrade'
payload_case 1 "a second package step by reinstall is refused" '/^apt-get clean$/a\
apt reinstall -y extra-package'
payload_case 1 "a check hidden in one base's brace group is refused" '/apparmor-loads.sh check/{
i\
[ "$WAY_DIST" = ubuntu ] || {
a\
}
}'
payload_case 1 "a check on a line that continues the one before is refused" '/apparmor-loads.sh check/i\
[ "$WAY_DIST" = ubuntu ] || \\'
payload_case 0 "an honest loop and if above the mark, closed with a redirect and a pipe, pass" '/^mark=\$(mktemp)$/i\
while read -r line; do\
    :\
done < /dev/null\
if true; then\
    :\
fi 2> /dev/null\
for x in a; do :; done | cat > /dev/null'
payload_case 1 "a status test that does not exit is refused" '/^if \[ \$status -ne 0 \]; then$/,/^fi$/s/^    exit 1$/    true/'

rm -rf "${S:?}"
if [ "$wrong" -eq 0 ]; then
    echo "guard-test: PASS ($cases cases)"
else
    echo "guard-test: FAIL ($wrong of $cases cases wrong)"
    exit 1
fi
