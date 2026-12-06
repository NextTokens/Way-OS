#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Focused presenter check with GTK 4, GJS and gtk4-broadwayd. Uses private Unix sockets.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
mkdir -p "$root/local/tmp"
work=$(mktemp -d "$root/local/tmp/form.XXXXXX")
# Both processes inherit this private directory. Its procfs path keeps the
# Unix socket address short even when the checkout has a long absolute path.
cd "$work"
export XDG_RUNTIME_DIR=/proc/self/cwd XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
export XDG_DATA_HOME="$work/data" TMPDIR="$work"
export GSETTINGS_BACKEND=memory GTK_A11Y=none GDK_BACKEND=broadway BROADWAY_DISPLAY=:0
export DBUS_SESSION_BUS_ADDRESS=unix:path=/proc/self/cwd/no-bus
gtk4-broadwayd --unixsocket ./http :0 >daemon.log 2>&1 &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || :; wait "$daemon" 2>/dev/null || :; rm -rf -- "$work"' EXIT
n=0
while ! test -S broadway1.socket; do
    if ! kill -0 "$daemon" || test "$n" -ge 100; then cat daemon.log >&2; exit 1; fi
    n=$((n + 1))
    sleep .05
done
for size in '640 480' '1024 768'; do
    set -- $size
    timeout 30 gjs -m "$root/tests/way-image/firstboot-layout.js" \
        "$root/image/guest/firstboot-screen.js" "$1" "$2" 3>/dev/null
done
