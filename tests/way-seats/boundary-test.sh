#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Deterministic guest model of a seat change during nomination and kiosk start.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-SEATS FAILED $*"; exit 1; }
work=/run/way-seats-boundary
mkdir -p "$work/bin" /usr/lib/way-w1 /usr/lib/way-prompt /etc/way-prompt/indicators /run/way-prompt
useradd --uid 50001 --no-create-home --groups way-prompt-desktop wayseat-a
useradd --uid 50002 --no-create-home --groups way-prompt-desktop wayseat-b
printf '1\n' > "$work/active"
printf 'none\n' > "$work/kiosk"
printf 'supervisor\n' > "$work/mode"
cat >"$work/bin/loginctl" <<'MOCK'
#!/bin/sh
work=/run/way-seats-boundary
if [ "$1" = list-sessions ]; then
    printf '1 50001 wayseat-a seat0\n2 50002 wayseat-b seat0\n3 60580 gdm seat0\n4 50001 wayseat-a seat0\n9 61200 way-prompt seat0\n'
    exit 0
fi
[ "$1" = show-session ] || exit 2
case "$4" in
User) case "$2" in 1|4) echo 50001;; 2) echo 50002;; 3) echo 60580;; 9) echo 61200;; esac ;;
Seat) echo seat0 ;;
Active)
    if [ "$(cat "$work/mode")" = timeout ] && [ "$2" = 9 ]; then
        count=$(cat "$work/active-polls" 2>/dev/null || echo 0)
        count=$((count+1))
        printf '%s\n' "$count" > "$work/active-polls"
        if [ "$count" -le 60 ]; then echo no; exit 0; fi
    fi
    if [ "$(cat "$work/active")" = "$2" ]; then echo yes; else echo no; fi ;;
esac
MOCK
cat >"$work/bin/systemctl" <<'MOCK'
#!/bin/sh
work=/run/way-seats-boundary
case "$1" in
is-active)
    case "$3" in
      way-prompt-kiosk.service) [ "$(cat "$work/kiosk")" = prompt ] ;;
      way-sak-kiosk.service) [ "$(cat "$work/kiosk")" = sak ] ;;
      *) exit 1;;
    esac ;;
show)
    case "$4" in
      ActiveState)
          if [ "$2" = way-phrase.service ] && [ "$(cat "$work/mode")" = helper-transition ]; then
              count=$(cat "$work/phrase-polls" 2>/dev/null || echo 0)
              count=$((count+1))
              printf '%s\n' "$count" > "$work/phrase-polls"
              case "$count" in
                  1) echo activating;;
                  2) echo active;;
                  3) echo deactivating;;
                  *) echo inactive;;
              esac
          else
              echo inactive
          fi;;
      InvocationID) echo fixed-invocation;;
      FreezerState) echo frozen;;
    esac ;;
start)
    for unit in "$@"; do :; done
    printf '%s\n' "$unit" >> "$work/starts"
    if [ "$(cat "$work/mode")" = race ]; then printf '3\n' > "$work/active"; fi ;;
stop) for unit in "$@"; do :; done; printf '%s\n' "$unit" >> "$work/stops" ;;
freeze)
    printf 'freeze\n' >> "$work/controls"
    if [ "$(cat "$work/mode")" = late-race ]; then printf '3\n' > "$work/active"; fi ;;
thaw) printf 'thaw\n' >> "$work/controls" ;;
*) exit 2 ;;
esac
MOCK
cat >"$work/bin/busctl" <<'MOCK'
#!/bin/sh
for arg in "$@"; do session=$arg; done
printf '%s\n' "$session" >> /run/way-seats-boundary/activations
case "$(cat /run/way-seats-boundary/mode)" in
    attention|timeout|helper-transition) printf '%s\n' "$session" > /run/way-seats-boundary/active ;;
    post-activate-greeter) printf '3\n' > /run/way-seats-boundary/active ;;
esac
MOCK
cat >/usr/lib/way-w1/way-launch <<'MOCK'
#!/bin/sh
if [ "$1" = ordinary ]; then shift; exec "$@"; fi
printf '%s\n' "$*" >> /run/way-seats-boundary/launches
printf '%s\n' "$$" > /run/way-seats-boundary/presenter.pid
exec sleep 300
MOCK
cat >/usr/lib/way-prompt/session-control <<'MOCK'
#!/bin/sh
printf '%s\n' "$1" >> /run/way-seats-boundary/controls
MOCK
cat >/usr/lib/way-prompt/kiosk-session <<'MOCK'
#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
[ "$1" = check ] || exit 2
printf '%s\n' "$1" >> /run/way-seats-boundary/kiosk-checks
MOCK
chmod 755 "$work/bin/"* /usr/lib/way-w1/way-launch /usr/lib/way-prompt/session-control /usr/lib/way-prompt/kiosk-session
export PATH="$work/bin:$PATH"
sh /way/payload/session-supervisor >"$WAY_RESULTS/supervisor.log" 2>&1 &
supervisor=$!
finish() { kill "$supervisor" 2>/dev/null || :; wait "$supervisor" 2>/dev/null || :; }
trap finish EXIT
wait_for() {
    n=0
    until eval "$1"; do n=$((n+1)); [ "$n" -lt 50 ] || fail "$2"; sleep .1; done
}
wait_for "grep -q -- '--uid 50001' '$work/launches' 2>/dev/null" 'first nominee'
old_pid=$(cat "$work/presenter.pid")
printf '2\n' > "$work/active"
wait_for "grep -q -- '--uid 50002' '$work/launches' 2>/dev/null" 'switch nominee'
grep -q '^leave$' "$work/controls" || fail 'waiting card not withdrawn on switch'
if kill -0 "$old_pid" 2>/dev/null; then fail 'old nominee survived switch'; fi
printf 'sak\n' > "$work/kiosk"
before=$(wc -l < "$work/controls")
printf '1\n' > "$work/active"
sleep 1
[ "$(wc -l < "$work/controls")" = "$before" ] || fail 'SAK cancelled nominee'
printf 'none\n' > "$work/kiosk"
wait_for "test \"\$(wc -l < '$work/controls')\" -gt '$before'" 'SAK nominee release'
finish
trap - EXIT
printf 'race phrase\n' > /etc/way-prompt/indicators/50001
printf '1 50001\n' > /etc/way-prompt/desktop
printf '1\n' > "$work/active"
printf 'race\n' > "$work/mode"
if sh /way/payload/session-control start >"$WAY_RESULTS/race.log" 2>&1; then
    fail 'card activated after greeter won seat'
fi
grep -q '^check$' "$work/kiosk-checks" || fail 'kiosk readiness check skipped'
[ ! -e "$work/activations" ] && [ ! -e /run/way-prompt/return ] &&
    grep -q 'way-prompt-kiosk.service' "$work/stops" || fail 'race cleanup'
: > "$work/controls"
: > "$work/stops"
printf '1\n' > "$work/active"
printf 'late-race\n' > "$work/mode"
if sh /way/payload/session-control start >"$WAY_RESULTS/late-race.log" 2>&1; then
    fail 'card activated after switch during freeze'
fi
[ ! -e "$work/activations" ] && [ ! -e /run/way-prompt/return ] &&
    grep -q '^thaw$' "$work/controls" &&
    grep -q 'way-prompt-kiosk.service' "$work/stops" || fail 'late race cleanup'
: > "$work/activations"
: > "$work/controls"
: > "$work/stops"
printf '1\n' > "$work/active"
printf '0\n' > "$work/active-polls"
printf 'timeout\n' > "$work/mode"
if sh /way/payload/session-control start >"$WAY_RESULTS/timeout.log" 2>&1; then
    fail 'unconfirmed kiosk activation accepted'
fi
[ "$(cat "$work/active")" = 1 ] &&
    [ "$(tr '\n' ' ' < "$work/activations")" = '9 1 ' ] &&
    [ ! -e /run/way-prompt/return ] &&
    grep -q '^thaw$' "$work/controls" &&
    grep -q 'way-prompt-kiosk.service' "$work/stops" || fail 'timed-out kiosk did not restore desktop'
: > "$work/activations"
: > "$work/controls"
: > "$work/stops"
printf '1\n' > "$work/active"
printf 'post-activate-greeter\n' > "$work/mode"
if sh /way/payload/session-control start >"$WAY_RESULTS/post-activate-greeter.log" 2>&1; then
    fail 'greeter takeover after activation accepted'
fi
[ "$(cat "$work/active")" = 3 ] &&
    [ "$(cat "$work/activations")" = 9 ] &&
    [ ! -e /run/way-prompt/return ] &&
    grep -q '^thaw$' "$work/controls" &&
    grep -q 'way-prompt-kiosk.service' "$work/stops" || fail 'greeter takeover overwritten by desktop'
printf '1 50001 fixed-invocation\n' > /run/way-prompt/return
printf '9\n' > /run/way-prompt/session
printf '9\n' > "$work/active"
if sh /way/payload/session-control check >"$WAY_RESULTS/check-matched.log" 2>&1; then :
else fail 'matched desktop rejected'; fi
printf '4 50001 fixed-invocation\n' > /run/way-prompt/return
if sh /way/payload/session-control check >"$WAY_RESULTS/check-mismatch.log" 2>&1; then
    fail 'different desktop with matching uid accepted'
fi
rm -f /run/way-prompt/return /run/way-prompt/session
printf 'attention\n' > "$work/mode"
printf '3\n' > "$work/active"
sh /way/payload/session-control attention >"$WAY_RESULTS/greeter-attention.log" 2>&1 &
attention=$!
wait_for 'test -f /run/way-prompt/no-active-user' 'greeter marker'
[ ! -f /run/way-prompt/indicator ] || fail 'greeter exposed a phrase'
wait "$attention" || fail 'greeter attention'
rm -f /etc/way-prompt/indicators/50001
printf '1\n' > "$work/active"
sh /way/payload/session-control attention >"$WAY_RESULTS/missing-phrase.log" 2>&1 &
attention=$!
wait_for 'test -f /run/way-prompt/no-phrase' 'missing phrase marker'
[ ! -f /run/way-prompt/attention-error ] || fail 'missing phrase called kiosk failure'
[ ! -f /run/way-prompt/no-active-user ] || fail 'missing phrase called no user'
wait "$attention" || fail 'missing phrase attention'
mkdir /etc/way-prompt/indicators/50001
: > "$work/starts"
sh /way/payload/session-control attention >"$WAY_RESULTS/unavailable-phrase.log" 2>&1 &
attention=$!
wait_for "grep -q '^way-sak-kiosk.service$' '$work/starts' 2>/dev/null" 'unavailable phrase screen'
[ ! -f /run/way-prompt/no-phrase ] || fail 'unreadable phrase called unset'
wait "$attention" || fail 'unavailable phrase attention'
if sh /way/payload/session-control start >"$WAY_RESULTS/unavailable-card.log" 2>&1; then
    fail 'unavailable phrase allowed a card'
fi
if grep -q '^way-prompt-kiosk.service$' "$work/starts"; then fail 'unavailable card kiosk started'; fi
rmdir /etc/way-prompt/indicators/50001
rmdir /etc/way-prompt/indicators
ln -s indicators /etc/way-prompt/indicators
: > "$work/starts"
sh /way/payload/session-control attention >"$WAY_RESULTS/invalid-indicator-directory.log" 2>&1 &
attention=$!
wait_for "grep -q '^way-sak-kiosk.service$' '$work/starts' 2>/dev/null" 'invalid indicator directory screen'
[ ! -f /run/way-prompt/no-phrase ] || fail 'invalid indicator directory called unset'
wait "$attention" || fail 'invalid indicator directory attention'
if sh /way/payload/session-control start >"$WAY_RESULTS/invalid-indicator-card.log" 2>&1; then
    fail 'invalid indicator directory allowed a card'
fi
if grep -q '^way-prompt-kiosk.service$' "$work/starts"; then fail 'invalid directory card kiosk started'; fi
rm /etc/way-prompt/indicators
mkdir /etc/way-prompt/indicators
printf '#!/bin/sh\nexit 0\n' > /usr/lib/way-prompt/way-phrase
chmod 755 /usr/lib/way-prompt/way-phrase
: > "$work/starts"
sh /way/payload/session-control attention >"$WAY_RESULTS/slow-phrase-helper.log" 2>&1 &
attention=$!
wait_for "grep -q '^way-sak-kiosk.service$' '$work/starts' 2>/dev/null" 'slow phrase helper screen'
[ -f /run/way-prompt/phrase-helper-unavailable ] || fail 'slow phrase helper had no notice'
[ ! -e /run/way-prompt/phrase.sock ] || fail 'slow phrase helper exposed an editor'
wait "$attention" || fail 'slow phrase helper removed the trusted screen'
printf 'helper-transition\n' > "$work/mode"
printf '1\n' > "$work/active"
: > "$work/starts"
sh /way/payload/session-control attention >"$WAY_RESULTS/helper-transition.log" 2>&1 &
attention=$!
wait_for "grep -q '^way-sak-kiosk.service$' '$work/starts' 2>/dev/null" 'helper transition screen'
# Model a used editor while the unit passes through systemd's transitional states.
: > /run/way-prompt/phrase-used
wait "$attention" || fail 'helper transition removed the trusted screen'
[ "$(cat "$work/phrase-polls")" -eq 4 ] || fail 'helper wait skipped a transitional state'
rm /usr/lib/way-prompt/way-phrase
echo 'WAY-SEATS PASS nomination switch, SAK hold, kiosk races, timeout restore, greeter takeover, desktop binding, and distinct missing/unavailable/slow phrase states plus helper transitions'
