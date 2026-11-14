#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-only tests of the trusted helper with logind and busctl stubbed on PATH.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
mock=/run/way-sak-control-test
mkdir -p "$mock/bin"
cat > "$mock/bin/loginctl" <<'EOF'
#!/bin/sh
if [ "$1" = list-sessions ]; then
    printf 'desktop 1000 owner seat0\n'
    printf 'c9 61200 way-prompt seat0\n'
    if [ -e /run/way-sak-control-test/reverse ]; then
        printf 'c11 61200 way-prompt seat0\n11 61200 way-prompt seat0\n'
    else
        printf '11 61200 way-prompt seat0\nc11 61200 way-prompt seat0\n'
    fi
    printf 'c10 61200 way-prompt seat0\n'
    exit 0
fi
[ "$1" = show-session ] || exit 1
case "$4" in
Active)
    if [ "$2" = desktop ] && [ ! -e /run/way-sak-control-test/activated ]; then echo yes
    elif [ "$2" = c11 ] && [ -e /run/way-sak-control-test/activated ]; then echo yes
    else echo no; fi ;;
User) [ "$2" = desktop ] && echo 1000 || echo 61200 ;;
Seat) echo seat0 ;;
*) exit 1 ;;
esac
EOF
cat > "$mock/bin/systemctl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> /run/way-sak-control-test/systemctl.log
if [ "$1" = show ] && [ "$3" = -p ] && [ "$4" = InvocationID ]; then
    echo test-invocation
elif [ "$1" = show ] && [ "$3" = -p ] && [ "$4" = ActiveState ]; then
    echo inactive
fi
EOF
cat > "$mock/bin/busctl" <<'EOF'
#!/bin/sh
mock=/run/way-sak-control-test
count=$(cat "$mock/attempts" 2>/dev/null || echo 0)
count=$((count + 1))
printf '%s\n' "$count" > "$mock/attempts"
printf '%s\n' "$*" >> "$mock/busctl.log"
[ "$*" = "--system --timeout=5 call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ActivateSession s c11" ] || exit 1
[ ! -e "$mock/always-fail" ] && [ "$count" -gt 1 ] || exit 1
touch "$mock/activated"
EOF
cat > "$mock/bin/sleep" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$mock/bin/"*
cp /etc/way-prompt/desktop "$mock/desktop.saved"
printf 'desktop 1000\n' > /etc/way-prompt/desktop
rm -f "$mock/always-fail" "$mock/reverse"
for order in forward reverse; do
    if [ "$order" = reverse ]; then touch "$mock/reverse"; fi
    rm -f "$mock/attempts" "$mock/activated" "$mock/busctl.log" "$mock/systemctl.log"
    PATH="$mock/bin:$PATH" /usr/lib/way-prompt/session-control start > "$WAY_RESULTS/retry-$order.log"
    [ "$(cat "$mock/attempts")" = 2 ] || exit 1
    [ "$(cat /run/way-prompt/session)" = c11 ] || exit 1
    grep -qx 'freeze user-1000.slice' "$mock/systemctl.log"
    rm -f /run/way-prompt/session /run/way-prompt/return
done
rm -f "$mock/attempts" "$mock/activated"
touch "$mock/always-fail"
if PATH="$mock/bin:$PATH" /usr/lib/way-prompt/session-control start > "$WAY_RESULTS/retry-always.log" 2>&1; then
    echo 'session-control accepted three failed activations' >&2; exit 1
fi
[ "$(cat "$mock/attempts")" = 3 ] || exit 1
mv "$mock/desktop.saved" /etc/way-prompt/desktop
rm -f /run/way-prompt/session /run/way-prompt/return
# A prior kiosk's stop hook must not consume a newer card's return state.
printf 'desktop 1000 newer-invocation\n' > /run/way-prompt/return
printf 'c11\n' > /run/way-prompt/session
exec 7>/run/way-prompt/switch.lock
flock -x 7
INVOCATION_ID=older-invocation /usr/lib/way-prompt/restore-session card &
hook=$!
sleep .1
kill -0 "$hook"
flock -u 7
wait "$hook"
[ "$(cat /run/way-prompt/return)" = 'desktop 1000 newer-invocation' ] || exit 1
[ "$(cat /run/way-prompt/session)" = c11 ] || exit 1
rm -f /run/way-prompt/session /run/way-prompt/return
cat > "$mock/bin/flock" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 755 "$mock/bin/flock"
printf 'desktop 1000 lock-timeout\n' > /run/way-prompt/return
: > "$mock/systemctl.log"
if INVOCATION_ID=lock-timeout PATH="$mock/bin:$PATH" /usr/lib/way-prompt/restore-session card; then
    echo 'stop hook accepted a lock timeout' >&2; exit 1
fi
grep -qx 'thaw user-1000.slice' "$mock/systemctl.log"
[ -f /run/way-prompt/return ] || exit 1
: > "$mock/systemctl.log"
if INVOCATION_ID=older-invocation PATH="$mock/bin:$PATH" /usr/lib/way-prompt/restore-session card; then
    echo 'stale stop hook accepted a lock timeout' >&2; exit 1
fi
[ ! -s "$mock/systemctl.log" ] || exit 1
rm -f /run/way-prompt/return
echo 'WAY-SAK session-control retry and newest-session choice: PASS'
