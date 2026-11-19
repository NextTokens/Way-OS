#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, from image/builder.sh: the WayLinux brand in the image under construction
# (brand/README.md). The plain GNOME session replaces the distributor's; waylinux-brand and
# waylinux-base-files replace its artwork, desktop defaults and identity files.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline || {
    echo 'WAY-IMAGE FAILED brand: refusing outside the builder guest'; exit 2;
}
fail() { echo "WAY-IMAGE FAILED brand: $*"; exit 1; }
. ./brand/brand.conf
log=$WAY_RESULTS/brand-apt.log
# The packages are the image's package step's (image/packages/guest.py, before this): it
# installed gnome-session (preview.list) and waylinux-brand and waylinux-base-files
# (own.list, from this payload's brand/*.deb) in one solver run with the list, and purged
# the distributor's session, desktop extensions, shell theme, settings, artwork and the
# metapackage that holds them (refused.list). Here they are only required to be so.
left=$(dpkg-query -W -f='${Package} ${db:Status-Status}\n' |
    awk '$2 == "installed" || $2 == "config-files" { print $1 }' |
    grep -E '^(ubuntu-session|gnome-shell-ubuntu-extensions|yaru-.*|ubuntu-settings|ubuntu-wallpapers.*|plymouth-theme-ubuntu.*|ubuntu-desktop-minimal)$' || :)
[ -z "$left" ] || fail "the distributor's look is still installed: $left"
dpkg-query -W -f='${db:Status-Status}\n' gnome-session 2>/dev/null | grep -qx installed ||
    fail 'gnome-session is not installed'
rm -f /usr/share/pixmaps/ubuntu-logo* /usr/share/applications/gnome-ubuntu-panel.desktop \
    /usr/share/gnome-shell/modes/ubuntu.json
update-alternatives --set default.plymouth /usr/share/plymouth/themes/waylinux/waylinux.plymouth >> "$log" 2>&1 ||
    fail 'boot splash'
glib-compile-schemas /usr/share/glib-2.0/schemas
mkdir -p /etc/default/grub.d
printf 'GRUB_DISTRIBUTOR="%s"\n' "$NAME" > /etc/default/grub.d/90-waylinux-brand.cfg
printf '%s\n' "$DEFAULT_HOSTNAME" > /etc/hostname
sed -i "s/\bway-instance\b/$DEFAULT_HOSTNAME/g" /etc/hosts
if [ -d /etc/cloud/cloud.cfg.d ]; then
    printf 'preserve_hostname: true\n' > /etc/cloud/cloud.cfg.d/90-waylinux-hostname.cfg
fi
# What the image now says it is.
[ "$(. /etc/os-release && echo "$ID")" = "$ID" ] || fail 'os-release'
dpkg-divert --list /usr/lib/os-release | grep -q waylinux-base-files || fail 'identity diversion'
[ -f /usr/share/wayland-sessions/gnome.desktop ] || fail 'plain GNOME session missing'
[ ! -e /usr/share/wayland-sessions/ubuntu.desktop ] || fail 'distributor session left'
dpkg-query -W -f='${Version}\n' waylinux-brand waylinux-base-files > /dev/null || fail 'brand packages absent'
echo "WAY-IMAGE brand installed: $(. /etc/os-release && echo "$PRETTY_NAME")"
