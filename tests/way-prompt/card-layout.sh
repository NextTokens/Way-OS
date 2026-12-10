#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the shipped presentation on a private GTK display, without a Way runtime.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
mkdir -p "$root/local/tmp"
work=$(mktemp -d "$root/local/tmp/card-layout.XXXXXX")
cd "$work"
export XDG_RUNTIME_DIR=/proc/self/cwd XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
export XDG_DATA_HOME="$work/data" TMPDIR="$work" GSETTINGS_BACKEND=memory GTK_A11Y=none
export GDK_BACKEND=broadway BROADWAY_DISPLAY=:0 DBUS_SESSION_BUS_ADDRESS=unix:path=/proc/self/cwd/no-bus
gtk4-broadwayd --unixsocket ./http :0 >daemon.log 2>&1 &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || :; wait "$daemon" 2>/dev/null || :; rm -rf -- "$work"' EXIT
n=0
while ! test -S broadway1.socket; do
    if ! kill -0 "$daemon" || test "$n" -ge 100; then cat daemon.log >&2; exit 1; fi
    n=$((n + 1)); sleep .05
done
for size in '640 480 normal' '1024 768 normal' '1280 720 normal' '1366 768 normal' '1280 800 normal' '1920 1080 normal' '640 480 long' '1280 800 long' '640 480 simple' '640 480 closed' '640 480 waiting' '640 480 editing' '640 480 next'; do
    set -- $size
    timeout 20 gjs -m "$root/tests/way-prompt/card-layout.js" "$root/desktop/prompt/card.js" "$1" "$2" "$3"
done
for size in '640 480 denied' '1280 800 denied' '640 480 long' '1280 800 long' '640 480 cancel' '640 480 unavailable' '1280 800 inactive'; do
    set -- $size
    timeout 20 gjs -m "$root/tests/way-prompt/attention-layout.js" "$root/desktop/prompt/no-card.js" "$1" "$2" "$3"
done
