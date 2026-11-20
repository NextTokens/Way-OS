#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] && [ -c /dev/way-sak ] && [ -c /dev/uinput ] || exit 2
fail() { echo "WAY-SAK FAILED $*"; exit 1; }
pids_refusals() {
    awk '$1 == "max" { print $2 }' "/sys/fs/cgroup/system.slice/$1/pids.events"
}
finish() {
    rc=$?; trap - EXIT
    systemctl stop way-prompt way-sak way-sak-kiosk way-sak-grab >/dev/null 2>&1 || :
    journalctl -b -u way-sak.service --no-pager > "$WAY_RESULTS/sak-journal.log" || :
    cp /run/way-prompt/presenter.log "$WAY_RESULTS/" 2>/dev/null || :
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
wait_for() {
    n=0
    until grep -q "$1" "$2" 2>/dev/null; do
        n=$((n+1)); [ "$n" -lt 200 ] || fail "timeout $1"; sleep .05
    done
}
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-prompt
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop startup'; sleep .25; done
runuser -u "$WAY_USER" -- env XDG_RUNTIME_DIR="$WAY_RUNTIME" DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" \
    gsettings set org.gnome.desktop.session idle-delay 0
runuser -u "$WAY_USER" -- env XDG_RUNTIME_DIR="$WAY_RUNTIME" DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" \
    gsettings set org.gnome.desktop.notifications show-banners false
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
# On a logind without user-light the kiosk account's user manager is masked at provisioning,
# persistently: this walk boots a layer provisioned in an earlier boot
# (tests/way-prompt/provision-layer.sh) and shows the mask predates this boot.
sh /way/payload/prompt/kiosk-session origin || fail 'kiosk mask not laid down before this boot'
sh /way/payload/prompt/install-guest.sh "$session"
# The face the kiosk screens' GTK draws in: the base's interface font (org.gnome.desktop.interface
# font-name; the kiosk sets no family). The outside judge assumes DejaVu Sans, the default base's;
# another base's face goes to the results for it (tests/way-sak/phrase_image.py use_font).
family=$(gsettings get org.gnome.desktop.interface font-name | sed "s/^'\(.*\) [0-9.]*'\$/\1/")
font=$(fc-match -f '%{file}' "$family")
echo "WAY-SAK kiosk font family=$family file=$font"
case "$(basename "$font")" in
DejaVuSans.ttf) ;;
*) cp "$font" "$WAY_RESULTS/kiosk-font.${font##*.}" ;;
esac
# Each run uses a fresh, readable-by-root-only phrase. Both glyphs must be
# present so the same-width swapped-glyph negative always exists.
glyphs=MO$(od -An -tx1 -N9 /dev/urandom | tr -d ' \n' | tr '0123456789abcdef' 'MOMOMOMOMOMOMOMO')
printf 'SAK-%s\n' "$glyphs" > /etc/way-prompt/indicator
cp /etc/way-prompt/indicator "$WAY_RESULTS/expected-phrase"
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
# A readable, loadable library without the interposed symbol must fail both
# fixed units before Cage starts. Restore the real interposer for the walk.
cp /usr/lib/way-prompt/no-xwayland.so /run/way-prompt/no-xwayland.good
cp /usr/lib/x86_64-linux-gnu/libm.so.6 /usr/lib/way-prompt/no-xwayland.so
symbol_errors=0
for unit in way-prompt-kiosk way-sak-kiosk; do
    if systemctl start "$unit.service" > "$WAY_RESULTS/$unit-symbol-gate.log" 2>&1; then
        fail "$unit accepted a symbol-less preload"
    fi
    [ "$(systemctl show "$unit.service" -p MainPID --value)" = 0 ] ||
        fail "$unit started Cage without the symbol"
    journalctl --sync
    journalctl -b --no-pager > "$WAY_RESULTS/$unit-gate-journal.log"
    errors=$(grep -c 'undefined symbol: wlr_xwayland_create' "$WAY_RESULTS/$unit-gate-journal.log" || :)
    if [ "$errors" -le "$symbol_errors" ]; then
        cat "$WAY_RESULTS/$unit-gate-journal.log"
        fail "$unit did not fail at the missing symbol"
    fi
    symbol_errors=$errors
    systemctl reset-failed "$unit.service" || :
done
cp /run/way-prompt/no-xwayland.good /usr/lib/way-prompt/no-xwayland.so
rm -f /run/way-prompt/no-xwayland.good
echo 'WAY-SAK GATE both kiosks refused a loadable library without wlr_xwayland_create'
sh /way/payload/session-control-retry.sh || fail 'session-control retry or session order'
for lock in operation switch; do
    file=/run/way-prompt/$lock.lock
    [ "$(stat -c '%a:%u:%g' "$file")" = '600:0:0' ] || fail "$lock lock permissions"
    if runuser -u way-prompt -- sh -c 'exec 7<"$1"; flock -n -x 7' sh "$file" \
        > "$WAY_RESULTS/$lock-lock-attempt.log" 2>&1; then
        fail "prompt account held $lock lock"
    fi
done
echo 'WAY-SAK LOCK prompt account cannot hold either lock; helper and stop hook completed'
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/bin/sleep infinity
NoNewPrivileges=yes
UNIT
systemctl daemon-reload
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-prompt way-sak
wait_for 'session uid=' /run/way-prompt/presenter.log
sleep 1
echo "WAY-SAK RUN $(cat /way/payload/run-id)"
echo 'WAY-SAK STEP baseline'
sleep .3
sequence() {
    journalctl -b -u way-sak.service -o cat --no-pager |
        awk '/^WAY-SAK trusted input count=[0-9]+ sequence=[0-9]+$/ {
            sub(/^.* sequence=/, ""); last = $0
        } END { print last + 0 }'
}
wait_kiosk() {
    n=0
    until [ "$(systemctl show way-sak-kiosk.service -p ActiveState --value)" = active ]; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail 'hardware gesture did not show trusted screen'; sleep .03
    done
}
wait_close() {
    n=0
    until [ "$(systemctl show way-sak-kiosk.service -p ActiveState --value)" != active ]; do
        n=$((n+1)); [ "$n" -lt 500 ] || fail 'trusted screen did not close'; sleep .05
    done
}
before=$(sequence)
/usr/lib/way-w1/sak-inject uinput > "$WAY_RESULTS/synthetic.log" 2>&1 || fail 'root uinput injection did not execute'
/usr/lib/way-w1/sak-inject evdev >> "$WAY_RESULTS/synthetic.log" 2>&1 || fail 'root evdev injection did not execute'
[ "$(systemctl show way-sak-kiosk.service -p ActiveState --value)" != active ] || fail 'synthetic input opened trusted screen'
# Ordinary desktop shortcuts may change VT; restore the test desktop as root.
busctl --system call org.freedesktop.login1 /org/freedesktop/login1 \
    org.freedesktop.login1.Manager ActivateSession s "$session" >/dev/null
if runuser -u "$WAY_USER" -- /usr/lib/way-w1/sak-inject uinput > "$WAY_RESULTS/unconfined.log" 2>&1; then fail 'user opened uinput'; fi
if runuser -u "$WAY_USER" -- test -r /dev/way-sak; then fail 'user opened attention device'; fi
if /usr/lib/way-w1/way-agent-run way-sak-agent /usr/lib/way-w1/sak-inject uinput > "$WAY_RESULTS/confined.log" 2>&1; then fail 'agent opened uinput'; fi
if runuser -u "$WAY_USER" -- cat /etc/way-prompt/indicator > "$WAY_RESULTS/phrase-user.log" 2>&1; then fail 'user read private phrase'; fi
if /usr/lib/way-w1/way-agent-run way-sak-phrase /bin/cat /etc/way-prompt/indicator > "$WAY_RESULTS/phrase-agent.log" 2>&1; then fail 'agent read private phrase'; fi
systemd-run --quiet --unit=way-sak-grab -p NoNewPrivileges=yes \
    /usr/lib/way-w1/sak-inject grab
n=0
until journalctl -b -u way-sak-grab.service -o cat --no-pager | grep -q 'keyboard grabbed'; do
    n=$((n+1)); [ "$n" -lt 60 ] || fail 'test keyboard grab failed'; sleep .05
done
echo 'WAY-SAK STEP trigger-no-card'
wait_kiosk
n=0
until [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = frozen ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'desktop not frozen'; sleep .03
done
echo 'WAY-SAK STEP no-card-visible'
sleep 1.5
python3 /way/payload/kiosk_isolation.py way-sak-kiosk way-prompt-attention || fail 'attention kiosk isolation'
notice_start=$(date +%s)
while [ ! -f /run/way-prompt/handback-notice ]; do
    [ "$(date +%s)" -lt "$((notice_start + 8))" ] || fail 'attention notice missing'
    sleep .02
done
echo 'WAY-SAK STEP attention-notice'
wait_close
cgroup=/sys/fs/cgroup/system.slice/way-sak.service
[ -r "$cgroup/pids.peak" ] && [ -r "$cgroup/memory.peak" ] || fail 'SAK cgroup peak counters missing'
printf 'tasks=%s memory_bytes=%s\n' "$(cat "$cgroup/pids.peak")" "$(cat "$cgroup/memory.peak")" \
    > "$WAY_RESULTS/sak-resource-peak"
echo "WAY-SAK RESOURCE $(cat "$WAY_RESULTS/sak-resource-peak")"
journalctl --sync
# The later hardware gesture is a positive listener-side barrier for both
# completed synthetic injections. Only that gesture may advance the sequence.
[ "$(sequence)" -eq "$((before + 1))" ] || fail 'synthetic input raised SAK'
[ "$(loginctl show-session "$session" -p Active --value)" = yes ] || fail 'desktop not restored'
systemctl stop way-sak-grab
echo 'WAY-SAK STEP restored'
printf 'stale-prompt-session\n' > /run/way-prompt/session
echo 'WAY-SAK STEP trigger-stale'
wait_kiosk
[ -f /run/way-prompt/attention-error ] || fail 'stale state did not select trusted error'
n=0
until [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = frozen ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'stale screen did not freeze desktop'; sleep .03
done
# Force the listener cgroup below its live task count after the freeze. Its
# cleanup cannot fork thaw; the kiosk's independent stop hook must restore it.
listener_refusals=$(pids_refusals way-sak.service)
systemctl set-property --runtime way-sak.service TasksMax=2
echo 'WAY-SAK STEP stale-visible'
n=0
until [ "$(pids_refusals way-sak.service)" -gt "$listener_refusals" ]; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'listener task limit did not refuse a fork'; sleep .05
done
systemctl stop way-sak-kiosk.service
wait_close
n=0
until [ ! -e /run/way-prompt/session ] && [ ! -e /run/way-prompt/attention-error ]; do
    n=$((n+1)); [ "$n" -lt 60 ] || fail 'stale state was not cleared'; sleep .05
done
[ "$(loginctl show-session "$session" -p Active --value)" = yes ] || fail 'desktop not restored after stale state'
[ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = running ] || fail 'limit left desktop frozen'
systemctl set-property --runtime way-sak.service TasksMax=16
echo 'WAY-SAK LIMIT listener restored desktop after fork refusal'
echo 'WAY-SAK STEP stale-restored'
cp /etc/way-prompt/desktop /run/way-prompt/desktop.saved
printf 'inactive-desktop %s\n' "$WAY_UID" > /etc/way-prompt/desktop
echo 'WAY-SAK STEP trigger-inactive'
wait_kiosk
echo 'WAY-SAK STEP inactive-visible'
wait_close
[ "$(loginctl show-session "$session" -p Active --value)" = yes ] || fail 'desktop not restored after inactive nomination'
mv /run/way-prompt/desktop.saved /etc/way-prompt/desktop
echo 'WAY-SAK STEP inactive-restored'
# Keep the desktop visible while the outside screenshot judge records it.
sleep 4
export WAY_RUNTIME_DIR=/run/way-w1
/usr/lib/way-w1/way-agent-run way-sak-request /usr/lib/way-w1/wayagent-cli ask --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/outcome.log" 2>&1 &
request=$!
wait_for 'shown task=' /run/way-prompt/presenter.log
echo 'WAY-SAK STEP card-visible'
if wait "$request"; then fail 'Enter approved'; fi
grep -q 'outcome status=-11' "$WAY_RESULTS/outcome.log" || fail 'denial result'
journalctl --sync
[ "$(sequence)" -eq "$((before + 4))" ] || fail 'unexpected secure attention event count'
# A pending card must be denied when the presenter cannot fork its next
# session check. Disable its normal stop action so only the separate kiosk
# cgroup's independent stop hook can thaw and reactivate the desktop.
mkdir -p /run/systemd/system/way-prompt.service.d
printf '[Service]\nExecStopPost=\nExecStopPost=/bin/false\n' \
    > /run/systemd/system/way-prompt.service.d/limit-test.conf
systemctl daemon-reload
shown_before=$(grep -c 'shown task=' /run/way-prompt/presenter.log)
/usr/lib/way-w1/way-agent-run way-sak-task-limit /usr/lib/way-w1/wayagent-cli ask \
    --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/task-limit.log" 2>&1 &
request=$!
n=0
until [ "$(grep -c 'shown task=' /run/way-prompt/presenter.log)" -gt "$shown_before" ] &&
    [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = frozen ]; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'limit test card did not become active'; sleep .05
done
presenter_refusals=$(pids_refusals way-prompt.service)
systemctl set-property --runtime way-prompt.service TasksMax=1
n=0
until [ "$(pids_refusals way-prompt.service 2>/dev/null || echo 0)" -gt "$presenter_refusals" ] ||
    journalctl -b -u way-prompt.service -n 12 --no-pager 2>/dev/null |
        grep -q 'Failed to spawn executor: Resource temporarily unavailable'; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'presenter task limit did not refuse a fork'; sleep .01
done
if wait "$request"; then fail 'task-limited presenter approved card'; fi
grep -q 'outcome status=-11' "$WAY_RESULTS/task-limit.log" || fail 'task-limited card was not denied'
systemctl stop way-prompt-kiosk.service
n=0
until [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = running ] &&
    [ "$(loginctl show-session "$session" -p Active --value)" = yes ]; do
    n=$((n+1)); [ "$n" -lt 800 ] || fail 'kiosk stop hook did not restore desktop'; sleep .05
done
systemctl set-property --runtime way-prompt.service TasksMax=32
rm -f /run/systemd/system/way-prompt.service.d/limit-test.conf
systemctl daemon-reload
systemctl reset-failed way-prompt.service || :
systemctl start way-prompt.service
echo 'WAY-SAK LIMIT card denied and desktop restored'
cp /usr/lib/way-prompt/session-control /run/way-sak-control.real
mkdir -p /run/way-sak-fail-bin
cat > /run/way-sak-fail-bin/busctl <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> /run/way-sak-failed-activations
exit 1
STUB
chmod 755 /run/way-sak-fail-bin/busctl
cat > /usr/lib/way-prompt/session-control <<'WRAPPER'
#!/bin/sh
PATH=/run/way-sak-fail-bin:$PATH
export PATH
exec /run/way-sak-control.real "$@"
WRAPPER
chmod 755 /usr/lib/way-prompt/session-control
export WAY_RUNTIME_DIR=/run/way-w1
if /usr/lib/way-w1/way-agent-run way-sak-bus-failure /usr/lib/way-w1/wayagent-cli ask \
    --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/bus-failure.log" 2>&1; then
    fail 'failed logind activation approved card'
fi
grep -q 'outcome status=-11' "$WAY_RESULTS/bus-failure.log" || fail 'failed logind activation did not deny card'
[ "$(wc -l < /run/way-sak-failed-activations)" -ge 3 ] || fail 'failed logind activation was not retried'
grep -q 'prompt session failed to start' /run/way-prompt/presenter.log || fail 'presenter did not see activation failure'
printf 'tasks=%s memory_bytes=%s\n' "$(cat "$cgroup/pids.peak")" "$(cat "$cgroup/memory.peak")" \
    > "$WAY_RESULTS/sak-resource-peak-final"
echo "WAY-SAK RESOURCE final $(cat "$WAY_RESULTS/sak-resource-peak-final")"
echo 'WAY-SAK STEP done'
echo 'WAY-SAK PASS physical input, synthetic rejection, trusted screens and bus failure denial'
