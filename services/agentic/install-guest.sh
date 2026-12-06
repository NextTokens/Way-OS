#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Invoke only from a project instance payload. The two programs are staged beside this on the
# earlier base; on Debian the builder guest's build (image/guest-build.sh) has installed them at
# their paths already (/usr/lib/way-agentic/way-agentic and console-drain).
#
#   sh install-guest.sh [--image]
#
# --image (the Debian fresh root: image/debian/builder.sh runs it inside the target root): the
# image's own steps too, which the earlier base's builder appends to its test.sh instead: the
# failure hook on way-w1-harmless, the two units enabled, the image's agentic manifest.
set -eu
[ "$#" -eq 0 ] || { [ "$#" -eq 1 ] && [ "$1" = --image ]; } || exit 2
[ -c /dev/way-consent ] && [ -d /way/payload ] || exit 1
base=/way/payload/agentic
if [ "${1:-}" = --image ]; then
    # Only the offline Debian image target root may receive an unbooted ledger.
    [ "$(id -u)" = 0 ] && [ ! -e /run/systemd/system ] && [ ! -L /run/systemd/system ] &&
        [ -f /way/payload/agentic.manifest ] && [ ! -L /way/payload/agentic.manifest ] &&
        [ -z "${WAY_AGENTIC_STATE_DIR+x}" ] || exit 1
    if [ ! -e /var/lib/way-agentic ] && [ ! -L /var/lib/way-agentic ]; then
        install -d -m 700 /var/lib/way-agentic
    elif [ -L /var/lib/way-agentic ] || [ ! -d /var/lib/way-agentic ] ||
         [ "$(stat -c '%u %a' /var/lib/way-agentic)" != '0 700' ] ||
         [ -n "$(find /var/lib/way-agentic -mindepth 1 -maxdepth 1 -print -quit)" ]; then
        exit 1
    fi
else
    install -d -m 700 /var/lib/way-agentic
fi
install -d -m 755 /usr/lib/way-agentic /etc/way-agentic /etc/way-agentic/users /etc/polkit-1/rules.d
[ ! -f "$base/way-agentic" ] || install -m 755 "$base/way-agentic" /usr/lib/way-agentic/
[ -x /usr/lib/way-agentic/way-agentic ] || { echo 'WAY-AGENTIC FAILED way-agentic is neither staged nor built'; exit 1; }
install -m 755 "$base/way-action" /usr/lib/way-agentic/
install -m 755 "$base/user-start" "$base/user-runtime-clean" "$base/user-failed" /usr/lib/way-agentic/
install -d -m 755 /usr/lib/way-agentic/examples
install -m 644 "$base/examples"/* /usr/lib/way-agentic/examples/
for unit in "$base"/*.service; do
    [ "${unit##*/}" = way-user-failed@.service ] || install -m 644 "$unit" /etc/systemd/system/
done
install -d -m 755 /etc/systemd/user
install -m 644 "$base/way-user-failed@.service" /etc/systemd/user/
install -m 644 "$base/50-way-agentic.rules" /etc/polkit-1/rules.d/
install -m 644 "$base/examples"/* /etc/way-agentic/
if [ "${1:-}" = --image ]; then
    /usr/lib/way-agentic/way-agentic state-init /etc/way-agentic --image
elif [ ! -e /var/lib/way-agentic/rates.v1 ]; then
    /usr/lib/way-agentic/way-agentic state-init /etc/way-agentic
fi
[ ! -f "$base/console-drain" ] || install -m 755 "$base/console-drain" /usr/lib/way-agentic/
if [ -x /usr/lib/way-agentic/console-drain ]; then
    install -d -m 755 /etc/systemd/system/way-firstboot.service.d
    printf '[Service]\nExecStart=\nExecStart=/usr/lib/way-agentic/console-drain\n' > /etc/systemd/system/way-firstboot.service.d/agentic-console.conf
fi
systemctl daemon-reload
[ "${1:-}" = --image ] || exit 0
# Use the already reviewed target's OnFailure event; there is no event socket
# reachable from the confined requester and no way to skip the isolated card.
mkdir -p /etc/systemd/system/way-w1-harmless.service.d
printf '[Unit]\nOnFailure=way-agentic-failed@way-w1-harmless.service\n' > /etc/systemd/system/way-w1-harmless.service.d/agentic.conf
systemctl enable way-loop.service way-agentic-watch.service
install -m 644 /way/payload/agentic.manifest /etc/way/agentic-manifest
echo 'WAY-AGENTIC image package installed'
