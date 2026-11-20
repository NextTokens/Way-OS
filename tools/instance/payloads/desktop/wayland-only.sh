#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. The desktop layer is Wayland-only and cannot be otherwise: run by run.sh after the
# install, it fails the layer's build (no disk is kept) unless
#   - no X server is installed: no package of one (Xorg's, the virtual and nested ones, VNC's)
#     and no program of one on the system's paths;
#   - the login manager offers no session but Wayland ones: no session file where GDM looks for
#     X sessions, at least one where it looks for Wayland ones;
#   - the login manager's own file is readable, does not turn Wayland off, sets XorgEnable to
#     nothing but false, and, for the layer's build (argument "layer"), turns Xorg off. The suites
#     run it on the disk under test without the argument, so a layer made before the key was
#     written still runs them.
# A package counts in any state but not installed or configuration files only (held,
# half-installed, unpacked, half-configured and trigger states too).
# Xwayland is not an X server of this kind: it runs only inside the Wayland compositor, which
# starts it for X clients of the session it belongs to; the line names its version.
set -u
. /way/payload/account.sh
# Every reason is named, not only the first: each check is shown to fire on its own.
reasons=0
fail() { echo "WAY-DESKTOP wayland-only: NO $*"; reasons=$((reasons + 1)); }
installed=$(dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${Provides}\n' |
    awk 'substr($1, 2, 1) !~ /[nc]/ { $1 = ""; print }')
servers=$(printf '%s\n' "$installed" | awk '{ print $1 }' |
    grep -Ex 'xserver-xorg.*|xorg|xvfb|xnest|xserver-xephyr|tigervnc-standalone-server|tightvncserver|gnome-session-xsession' |
    tr '\n' ' ')
[ -z "$servers" ] || fail "X server or X session packages installed: $servers"
provides=$(printf '%s\n' "$installed" | awk '{ for (i = 2; i <= NF; i++) if ($i ~ /^xserver,?$/) print $1 }' | tr '\n' ' ')
[ -z "$provides" ] || fail "packages providing an X server: $provides"
for dir in /usr/bin /usr/sbin /usr/lib/xorg /usr/libexec /usr/local/bin; do
    for name in X Xorg Xorg.wrap Xvfb Xnest Xephyr Xvnc Xtigervnc; do
        [ ! -e "$dir/$name" ] || fail "X server program $dir/$name"
    done
done
for dir in /usr/share/xsessions /usr/local/share/xsessions /etc/X11/sessions /usr/share/gdm/BuiltInSessions; do
    found=$(find "$dir" -maxdepth 1 -name '*.desktop' 2>/dev/null | tr '\n' ' ')
    [ -z "$found" ] || fail "the login manager would offer X sessions: $found"
done
wayland=$(find /usr/share/wayland-sessions -maxdepth 1 -name '*.desktop' 2>/dev/null | sort | tr '\n' ' ')
[ -n "$wayland" ] || fail "no Wayland session for the login manager"
if [ ! -r "$WAY_GDM_CONF" ]; then
    fail "$WAY_GDM_CONF cannot be read"
else
    ! grep -Eiq '^[[:space:]]*WaylandEnable[[:space:]]*=[[:space:]]*(false|0)' "$WAY_GDM_CONF" ||
        fail "$WAY_GDM_CONF turns Wayland off"
    ! grep -Eiv '^[[:space:]]*XorgEnable[[:space:]]*=[[:space:]]*false[[:space:]]*$' "$WAY_GDM_CONF" |
        grep -Eiq '^[[:space:]]*XorgEnable[[:space:]]*=' ||
        fail "$WAY_GDM_CONF sets XorgEnable to something but false"
fi
[ "${1:-}" != layer ] || grep -Eq '^XorgEnable=false$' "$WAY_GDM_CONF" || fail "$WAY_GDM_CONF does not turn Xorg off"
xwayland=$(dpkg-query -W -f '${Version}' xwayland 2>/dev/null) || xwayland=none
[ "$reasons" = 0 ] || { echo "WAY-DESKTOP FAILED wayland-only: $reasons reasons above"; exit 1; }
echo "WAY-DESKTOP wayland-only: PASS base=$WAY_DIST X-server-packages=0 X-sessions=0 wayland-sessions=$wayland gdm=$WAY_GDM_CONF xwayland=$xwayland"
