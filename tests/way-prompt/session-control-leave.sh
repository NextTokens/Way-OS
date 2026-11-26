#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of `session-control leave`: the card kiosk is stopped only
# after logind reports the returning desktop active.
#
#   sh tests/way-prompt/session-control-leave.sh [SESSION-CONTROL]
#
# The image's session loop takes a stopped kiosk as the end of a hand-back
# (image/guest/session). logind applies ActivateSession through a VT switch,
# so the desktop can still read Active=no for a while after the call returns.
# The helper runs as an ordinary user with its root guard removed, its state
# and configuration moved to a private directory under local/tmp/way-prompt/,
# and stand-in loginctl, busctl, systemctl and sleep on PATH.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
helper=${1:-$WL/desktop/prompt/session-control}
base=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}/leave-$$
mkdir -p "$base"
export TMPDIR=$base
failures=0
say() { printf 'session-control-leave: %s\n' "$*"; }
fail() { say "FAIL $*"; failures=$((failures + 1)); }

setup() { # setup NAME DELAY: the desktop reads active DELAY polls after activation
    dir=$base/$1
    mkdir -p "$dir/bin" "$dir/state" "$dir/etc"
    printf '%s\n' "$2" > "$dir/delay"
    echo 0 > "$dir/polls"
    sed -e 's|^\[ "$(id -u)" = 0 \] && \[ -c /dev/way-consent \] \|\| exit 2$|:|' \
        -e "s|^state=/run/way-prompt\$|state=$dir/state|" \
        -e "s|/etc/way-prompt/|$dir/etc/|g" "$helper" > "$dir/session-control"
    if grep -q -e /dev/way-consent -e '^state=/run/way-prompt$' -e /etc/way-prompt/ "$dir/session-control"; then
        say "FAIL the helper could not be relocated: $helper"; exit 1
    fi
    cat > "$dir/bin/desktop-active" <<'EOF'
#!/bin/sh
# yes once the desktop has been activated and DELAY polls have passed
S=${0%/bin/*}
[ -e "$S/activated" ] || { echo no; exit 0; }
delay=$(cat "$S/delay")
[ "$delay" != never ] || { echo no; exit 0; }
if [ "${1-}" = poll ]; then echo $(($(cat "$S/polls") + 1)) > "$S/polls"; fi
[ "$(cat "$S/polls")" -gt "$delay" ] && echo yes || echo no
EOF
    cat > "$dir/bin/loginctl" <<'EOF'
#!/bin/sh
S=${0%/bin/*}
[ "$1" = show-session ] || exit 1
case "$2:$4" in
2:Active) "$S/bin/desktop-active" poll ;;
c5:Active) [ "$("$S/bin/desktop-active")" = yes ] && echo no || echo yes ;;
2:User) echo 1000 ;;
c5:User) echo 61200 ;;
*:Seat) echo seat0 ;;
*) exit 1 ;;
esac
EOF
    cat > "$dir/bin/busctl" <<'EOF'
#!/bin/sh
S=${0%/bin/*}
echo "busctl $*" >> "$S/log"
case "$*" in *' ActivateSession s 2') touch "$S/activated" ;; *) exit 1 ;; esac
EOF
    cat > "$dir/bin/systemctl" <<'EOF'
#!/bin/sh
S=${0%/bin/*}
if [ "$1" = stop ]; then
    echo "stop $2 desktop-active=$("$S/bin/desktop-active")" >> "$S/log"
else
    [ "$1" != thaw ] || [ ! -e "$S/state/handback-notice" ] || exit 1
    echo "systemctl $* notice=$([ -e "$S/state/handback-notice" ] && echo visible || echo gone)" >> "$S/log"
fi
EOF
    cat > "$dir/bin/sleep" <<'EOF'
#!/bin/sh
S=${0%/bin/*}
if [ "$1" = 1.5 ]; then
    [ -e "$S/state/handback-notice" ] || exit 1
    echo 'notice visible for 1.5 seconds' >> "$S/log"
    [ "${WAY_TEST_FAIL_SLEEP:-0}" != 1 ] || exit 1
    [ "${WAY_TEST_HOLD_SLEEP:-0}" != 1 ] || /bin/sleep 30
    [ "${WAY_TEST_REAL_SLEEP:-0}" = 1 ] && /bin/sleep "$1"
fi
exit 0
EOF
    printf '#!/bin/sh\nexit 0\n' > "$dir/bin/chown"
    chmod 755 "$dir/bin/"*
    : > "$dir/log"
    printf '2 1000\n' > "$dir/etc/desktop"
}

leave() { # leave: run the helper's leave; sets rc
    rc=0
    PATH="${dir:?}/bin:$PATH" timeout -k 1 "${1:-30}" sh "${dir:?}/session-control" leave > "${dir:?}/out" 2>&1 || rc=$?
}

# 1. After an approval: the desktop reads active only after five polls.
setup handback-delayed 5
printf '2 1000 invocation-1\n' > "$dir/state/return"
printf 'c5\n' > "$dir/state/session"
leave
before=$failures
[ "$rc" = 0 ] || fail "handback-delayed: leave exited $rc: $(cat "$dir/out")"
grep -qx 'notice visible for 1.5 seconds' "$dir/log" || fail 'handback-delayed: notice absent or wrong duration'
grep -qx 'systemctl thaw user-1000.slice notice=gone' "$dir/log" || fail 'handback-delayed: the desktop was not thawed after notice'
grep -q 'ActivateSession s 2$' "$dir/log" || fail 'handback-delayed: the desktop was not activated'
stop=$(grep '^stop way-prompt-kiosk.service' "$dir/log" || :)
[ -n "$stop" ] || fail 'handback-delayed: the kiosk was not stopped'
[ "$stop" = 'stop way-prompt-kiosk.service desktop-active=yes' ] ||
    fail "handback-delayed: the kiosk was stopped while the desktop was not yet active ($stop)"
[ ! -e "$dir/state/return" ] && [ ! -e "$dir/state/session" ] ||
    fail 'handback-delayed: the return record was kept'
if [ "$failures" = "$before" ]; then say 'PASS handback-delayed'; fi

# 2. logind never switches back: leave is bounded and still stops the kiosk;
#    the session loop then sees no local user and ends the session.
setup handback-never never
printf '2 1000 invocation-1\n' > "$dir/state/return"
printf 'c5\n' > "$dir/state/session"
leave
before=$failures
[ "$rc" = 0 ] || fail "handback-never: leave exited $rc: $(cat "$dir/out")"
grep -qx 'stop way-prompt-kiosk.service desktop-active=no' "$dir/log" ||
    fail 'handback-never: the kiosk was not stopped after the bounded wait'
grep -qx 'notice visible for 1.5 seconds' "$dir/log" || fail 'handback-never: notice absent'
if [ "$failures" = "$before" ]; then say 'PASS handback-never'; fi

# 3. No return record (the supervisor's own cleanup): only the kiosk stops.
setup no-return 0
leave
before=$failures
[ "$rc" = 0 ] || fail "no-return: leave exited $rc: $(cat "$dir/out")"
grep -q ActivateSession "$dir/log" && fail 'no-return: a session was activated without a return record'
grep -q '^stop way-prompt-kiosk.service' "$dir/log" || fail 'no-return: the kiosk was not stopped'
[ ! -e "$dir/state/handback-notice" ] || fail 'no-return: notice was left behind'
if [ "$failures" = "$before" ]; then say 'PASS no-return'; fi

# 4. A real clock bounds the notice even if the return session never becomes
# active. The stub removes any logind delay, so this measures the notice itself.
setup notice-deadline never
printf '2 1000 invocation-1\n' > "$dir/state/return"
start=$(date +%s%N)
WAY_TEST_REAL_SLEEP=1 leave 3
elapsed_ms=$(( ($(date +%s%N) - start) / 1000000 ))
before=$failures
case "$rc" in
    0) ;;
    124|137) fail 'notice-deadline: its own 3-second timeout expired before hand-back' ;;
    *) fail "notice-deadline: leave exited $rc: $(cat "${dir:?}/out")" ;;
esac
[ "$elapsed_ms" -ge 1400 ] && [ "$elapsed_ms" -lt 3000 ] ||
    fail "notice-deadline: hand-back took ${elapsed_ms}ms"
grep -qx 'notice visible for 1.5 seconds' "$dir/log" || fail 'notice-deadline: notice absent'
grep -qx 'stop way-prompt-kiosk.service desktop-active=no' "$dir/log" || fail 'notice-deadline: kiosk did not stop'
if [ "$failures" = "$before" ]; then say "PASS notice-deadline ${elapsed_ms}ms"; fi

# Exercise the deadline's own timeout with a deliberately held notice.
setup notice-timeout never
printf '2 1000 invocation-1\n' > "${dir:?}/state/return"
start=$(date +%s%N)
WAY_TEST_HOLD_SLEEP=1 leave 3
elapsed_ms=$(( ($(date +%s%N) - start) / 1000000 ))
before=$failures
case "$rc" in
    124|137) ;;
    *) fail "notice-timeout: own 3-second timeout did not trip (rc=$rc)" ;;
esac
[ "$elapsed_ms" -ge 2500 ] && [ "$elapsed_ms" -lt 5000 ] ||
    fail "notice-timeout: expected a bounded stop, took ${elapsed_ms}ms"
if [ "$failures" = "$before" ]; then say 'PASS notice-timeout: own 3-second limit tripped'; fi

# 5. A failed notice timer never changes the already-final answer's hand-back.
setup notice-interrupted 0
printf '2 1000 invocation-1\n' > "$dir/state/return"
WAY_TEST_FAIL_SLEEP=1 leave
before=$failures
[ "$rc" = 0 ] || fail "notice-interrupted: leave exited $rc"
[ ! -e "$dir/state/handback-notice" ] || fail 'notice-interrupted: marker left behind'
grep -qx 'systemctl thaw user-1000.slice notice=gone' "$dir/log" ||
    fail 'notice-interrupted: desktop was not thawed'
grep -qx 'stop way-prompt-kiosk.service desktop-active=yes' "$dir/log" ||
    fail 'notice-interrupted: kiosk did not stop after hand-back'
if [ "$failures" = "$before" ]; then say 'PASS notice-interrupted'; fi

if [ "$failures" = 0 ]; then
    say "PASS ($helper)"
    rm -rf "${base:?}"
else
    say "FAILED: $failures check(s); evidence in $base"
    exit 1
fi
