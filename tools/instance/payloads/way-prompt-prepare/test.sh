#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Only the project's disposable instance may install these packages.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] && grep -q 'way.payload' /proc/cmdline || exit 2
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends cage wayland-utils
cage -v
dpkg-query -W cage libwlroots-0.19 libseat1 wayland-utils || dpkg-query -W cage wayland-utils
echo 'WAY-PROMPT PASS distribution kiosk packages installed in instance'
