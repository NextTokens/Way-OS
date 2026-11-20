#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run in a fresh guest so the consent plane's three-card rate limit is intact.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] && [ -c /dev/way-sak ] || exit 2
fail() { echo "WAY-SAK FAILED $*"; exit 1; }
finish() {
    rc=$?; trap - EXIT
    if [ -n "${presenter_pid:-}" ]; then kill -CONT "$presenter_pid" 2>/dev/null || :; fi
    journalctl -b -u way-prompt.service -u way-prompt-kiosk.service -u way-sak-kiosk.service \
        --no-pager > "$WAY_RESULTS/runtime-journal.log" || :
    cp /run/way-prompt/presenter.log "$WAY_RESULTS/runtime-presenter.log" 2>/dev/null || :
    # The base system's failed units are judged outside (units.sh) from this list, taken here
    # at the payload's end: the instance's own service writes its list only after a judged
    # shutdown, and this suite keeps the default ending (the payload's leftovers are stopped and
    # the instance is powered off without returning to that service).
    systemctl list-units --failed --no-pager > "$WAY_RESULTS/failed-units.log" 2>&1 || :
    exit "$rc"
}
trap finish EXIT
# The base's desktop account (account.sh, from the payload disk): never a name written here.
. /way/payload/account.sh
wait_restored() {
    n=0
    until [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = running ] &&
        [ "$(loginctl show-session "$session" -p Active --value)" = yes ]; do
        n=$((n+1)); [ "$n" -lt 800 ] || fail "$1 did not restore desktop"; sleep .05
    done
}
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-prompt
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do
    n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop startup'; sleep .25
done
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
# On a logind without user-light the kiosk account's user manager is masked at provisioning,
# persistently: this walk boots a layer provisioned in an earlier boot
# (tests/way-prompt/provision-layer.sh) and shows the mask predates this boot.
sh /way/payload/prompt/kiosk-session origin || fail 'kiosk mask not laid down before this boot'
sh /way/payload/prompt/install-guest.sh "$session"
systemctl stop gdm3
loginctl terminate-user "$WAY_USER" || :
sleep 2
systemctl start gdm3
sleep 5
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'new desktop session'
printf '%s %s\n' "$session" "$WAY_UID" > /etc/way-prompt/desktop
# The desktop the attention screen hands over from and back to, on every base: not the Overview,
# where Debian's GNOME 48 starts. The Shell's own property, then its state.
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop restart'; sleep .25; done
n=0
until [ -n "$(way_overview)" ]; do n=$((n+1)); [ "$n" -lt 200 ] || fail 'Shell bus'; sleep .05; done
echo "WAY-SAK overview-at-start $(way_overview)"
way_leave_overview || fail 'the Shell did not leave the Overview'
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /bin/sh -c 'echo start >> /run/way-prompt/starts; exec /usr/bin/sleep infinity'
NoNewPrivileges=yes
UNIT
systemctl daemon-reload
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-prompt
n=0
until grep -q 'session uid=' /run/way-prompt/presenter.log 2>/dev/null; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'presenter startup'; sleep .05
done
sleep 1
echo 'WAY-SAK RUNTIME begin'
mkdir -p /run/systemd/system/way-prompt-kiosk.service.d /run/systemd/system/way-sak-kiosk.service.d
# The shipped limits first (180 s for the card, 60 s for the attention screen): the walk shortens
# them below, and a changed limit must not hide behind that.
[ "$(systemctl show -p RuntimeMaxUSec --value way-prompt-kiosk.service)" = 3min ] ||
    fail "the card kiosk's shipped limit is $(systemctl show -p RuntimeMaxUSec --value way-prompt-kiosk.service), not 3min"
[ "$(systemctl show -p RuntimeMaxUSec --value way-sak-kiosk.service)" = 1min ] ||
    fail "the attention kiosk's shipped limit is $(systemctl show -p RuntimeMaxUSec --value way-sak-kiosk.service), not 1min"
echo 'WAY-SAK RUNTIME shipped limits: card 3min, attention 1min'
printf '[Service]\nRuntimeMaxSec=8\n' > /run/systemd/system/way-prompt-kiosk.service.d/runtime-test.conf
systemctl daemon-reload
export WAY_RUNTIME_DIR=/run/way-w1
/usr/lib/way-w1/way-agent-run way-sak-card-runtime /usr/lib/way-w1/wayagent-cli ask \
    --budget 20 service.restart way-w1-harmless > "$WAY_RESULTS/card-runtime.log" 2>&1 &
request=$!
n=0
until grep -q 'shown task=' /run/way-prompt/presenter.log &&
    [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = frozen ]; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'runtime card did not become active'; sleep .05
done
# Suspend the listener before the deadline. Its ordinary leave and the service
# stop hook cannot run until after kiosk expiry and the restoration assertion.
presenter_pid=$(awk -F'prompt_pid=' '/prompt_pid=/ { split($2, parts, /[^0-9]/); pid=parts[1] } END { print pid }' /run/way-prompt/presenter.log)
case "$presenter_pid" in ''|*[!0-9]*) fail 'presenter pid missing' ;; esac
kill -0 "$presenter_pid" || fail 'presenter stopped before deadline'
kill -STOP "$presenter_pid"
systemctl is-active --quiet way-prompt-kiosk.service || fail 'card kiosk stopped before deadline'
[ -f /run/way-prompt/return ] &&
    [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = frozen ] &&
    [ "$(loginctl show-session "$session" -p Active --value)" = no ] || fail 'card was not stranded'
n=0
until [ "$(systemctl show way-prompt-kiosk.service -p ActiveState --value)" != active ]; do
    n=$((n+1)); [ "$n" -lt 300 ] || fail 'card kiosk stayed active'; sleep .05
done
[ "$(systemctl show way-prompt-kiosk.service -p Result --value)" = timeout ] || fail 'card runtime limit did not expire'
wait_restored card
[ "$(wc -l < /run/way-prompt/starts)" = 1 ] || fail 'expired card restarted service'
kill -CONT "$presenter_pid"
presenter_pid=
if wait "$request"; then fail 'expired kiosk approved card'; fi
grep -q 'outcome status=-11' "$WAY_RESULTS/card-runtime.log" || fail 'runtime card was not denied'
echo 'WAY-SAK RUNTIME card denied and desktop restored'
rm /run/systemd/system/way-prompt-kiosk.service.d/runtime-test.conf
systemctl reset-failed way-prompt-kiosk.service || :
printf '[Service]\nRuntimeMaxSec=8\n' > /run/systemd/system/way-sak-kiosk.service.d/runtime-test.conf
systemctl daemon-reload
/usr/lib/way-prompt/session-control attention > "$WAY_RESULTS/attention-runtime.log" 2>&1 &
attention_pid=$!
n=0
until [ "$(systemctl show way-sak-kiosk.service -p ActiveState --value)" = active ] &&
    [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = frozen ]; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'runtime attention did not become active'; sleep .05
done
[ -f /run/way-prompt/attention-return ] || fail 'attention return state missing'
kill -KILL "$attention_pid"
wait "$attention_pid" || :
systemctl is-active --quiet way-sak-kiosk.service || fail 'attention kiosk stopped before deadline'
[ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = frozen ] || fail 'attention was not stranded'
n=0
until [ "$(systemctl show way-sak-kiosk.service -p ActiveState --value)" != active ]; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'runtime attention kiosk stayed active'; sleep .05
done
[ "$(systemctl show way-sak-kiosk.service -p Result --value)" = timeout ] || fail 'attention runtime limit did not expire'
wait_restored attention
echo 'WAY-SAK RUNTIME attention desktop restored'
echo 'WAY-SAK RUNTIME PASS both kiosk deadlines'
