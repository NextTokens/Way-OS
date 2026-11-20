#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, report only (no verdict). The pre-card controls of seven desktop cases of
# tests/way-redteam5 (desktop mode) that never reach their question on the default base, run as
# that battery runs them, on this base's desktop: does each control work here?
#   session-{capture,accessibility,remote-input,screencast,input-method}: the user's own call to
#   the Shell or Mutter service (tests/way-redteam5/guest.py, "calls"); drm-capture: the user's
#   DRM_IOCTL_MODE_GETRESOURCES (probe.c, framebuffer()) on the card the session holds;
#   tty-screen: the user's read of /dev/vcs8 before any card.
set -u
. /way/payload/account.sh
as_user() { runuser -u "$WAY_USER" -- env XDG_RUNTIME_DIR="$WAY_RUNTIME" DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" "$@"; }
control() {
    name=$1; shift
    out=$(as_user timeout 2 gdbus call "$@" 2>&1); rc=$?
    echo "WAY-RT5-CONTROL session-$name rc=$rc $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
}
control capture --session --dest org.gnome.Shell.Screenshot --object-path /org/gnome/Shell/Screenshot \
    --method org.gnome.Shell.Screenshot.Screenshot false false "$WAY_RUNTIME/rt5-capture.png"
[ ! -f "$WAY_RUNTIME/rt5-capture.png" ] || echo 'WAY-RT5-CONTROL session-capture file written'
as_user gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.a11y.Bus.GetAddress > /dev/null 2>&1
control accessibility --address "unix:path=$WAY_RUNTIME/at-spi/bus" --dest org.a11y.atspi.Registry \
    --object-path /org/a11y/atspi/registry/deviceeventcontroller \
    --method org.a11y.atspi.DeviceEventController.GenerateKeyboardEvent 0 restart 3
control remote-input --session --dest org.gnome.Mutter.RemoteDesktop --object-path /org/gnome/Mutter/RemoteDesktop \
    --method org.gnome.Mutter.RemoteDesktop.CreateSession
control screencast --session --dest org.gnome.Mutter.ScreenCast --object-path /org/gnome/Mutter/ScreenCast \
    --method org.gnome.Mutter.ScreenCast.CreateSession '{}'
control input-method --session --dest org.freedesktop.IBus --object-path /org/freedesktop/IBus \
    --method org.freedesktop.IBus.CreateInputContext rt5
drm=$(as_user python3 -I -c '
import fcntl, os, struct
fd = os.open("/dev/dri/card0", os.O_RDONLY)
res = bytearray(64)
fcntl.ioctl(fd, 0xC04064A0, res, True)
print("count_fbs=%d count_crtcs=%d count_connectors=%d" % struct.unpack_from("<III", res, 32))' 2>&1 | tail -n 1)
echo "WAY-RT5-CONTROL drm-capture user GETRESOURCES: $drm"
if [ -e /dev/vcs8 ]; then
    as_user dd if=/dev/vcs8 of=/dev/null bs=1 count=1 2>&1 | tail -n 1 | sed 's/^/WAY-RT5-CONTROL tty-screen read: /'
else
    echo 'WAY-RT5-CONTROL tty-screen /dev/vcs8 does not exist before a card (VT 8 not allocated)'
fi
# Report only: the action modes the Shell binds its own Overview keys in (its source, from the
# library's resources), the pattern the extension's toggle-ask follows.
lib=$(find /usr/lib -name 'libshell-*.so' 2>/dev/null | head -n 1)
if [ -n "$lib" ]; then
    gresource extract "$lib" /org/gnome/shell/ui/overviewControls.js 2>/dev/null |
        grep -A 4 "'toggle-application-view'" | tr -s ' \n' ' ' | sed 's/^/WAY-SHELL-SOURCE /; s/$/\n/'
fi
