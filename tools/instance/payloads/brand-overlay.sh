#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, test instances. The instance desktop is the distributor's desktop base of the builder
# guests (internal use). Suites whose screenshots are kept as evidence put the WayLinux look on it
# first: our wallpaper and accent, Adwaita, and the distributor's dock, desktop icons, indicators
# and tiling extensions disabled. The product image gets the real packages instead (image/debian/brand.sh).
# The payload carries brand/ from `python3 brand/brand.py overlay <payload>/brand`.
set -eu
[ "$PWD" = /way/payload ] && [ -f brand/90-waylinux-brand ] || exit 2
install -d /usr/share/backgrounds/waylinux /etc/dconf/db/local.d /etc/dconf/profile
install -m 644 brand/waylinux-dark.png /usr/share/backgrounds/waylinux/
[ -f /etc/dconf/profile/user ] || printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
grep -qx 'system-db:local' /etc/dconf/profile/user || printf 'system-db:local\n' >> /etc/dconf/profile/user
install -m 644 brand/90-waylinux-brand /etc/dconf/db/local.d/
dconf update
echo 'WAY-BRAND overlay on the instance desktop'
