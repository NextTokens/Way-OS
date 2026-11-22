#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Only the project's disposable instance may install these packages.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] && grep -q 'way.payload' /proc/cmdline || exit 2
export DEBIAN_FRONTEND=noninteractive
# The archive snapshot of the base's environment file is the only source (and fetched).
sh /way/payload/.way-apt-snapshot.sh
WAY_DIST=ubuntu
if [ -f /way/payload/.way-base ]; then
    . /way/payload/.way-base
    WAY_DIST=$WL_INSTANCE_DIST
fi
if [ "$WAY_DIST" = debian ]; then
    sh /way/payload/.way-apt-snapshot.sh --recheck prompt-prepare-install
fi
# fonts-dejavu-core: the face the trusted screens name (desktop/prompt/card.js, no-card.js).
apt-get install -y --no-install-recommends cage wayland-utils fonts-dejavu-core
cage -v
# The base's wlroots: 0.19 under Ubuntu's cage 0.2.1, 0.18 under Debian's cage 0.2.0.
dpkg-query -W cage 'libwlroots*' libseat1 wayland-utils fonts-dejavu-core
echo 'WAY-PROMPT PASS distribution kiosk packages installed in instance'
