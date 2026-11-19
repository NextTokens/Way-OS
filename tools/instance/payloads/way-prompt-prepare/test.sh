#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Only the project's disposable instance may install these packages.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] && grep -q 'way.payload' /proc/cmdline || exit 2
export DEBIAN_FRONTEND=noninteractive
# The archive snapshot of tools/instance/image.env is the only source (and fetched).
sh /way/payload/.way-apt-snapshot.sh
apt-get install -y --no-install-recommends cage wayland-utils
cage -v
dpkg-query -W cage libwlroots-0.19 libseat1 wayland-utils || dpkg-query -W cage wayland-utils
echo 'WAY-PROMPT PASS distribution kiosk packages installed in instance'
