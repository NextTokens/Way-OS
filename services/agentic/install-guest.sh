#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Invoke only from a project instance payload. The two programs are staged beside this on the
# earlier base; on Debian the builder guest's build (image/guest-build.sh) has installed them at
# their paths already (/usr/lib/way-agentic/way-agentic and console-drain).
set -eu
[ -c /dev/way-consent ] && [ -d /way/payload ] || exit 1
base=/way/payload/agentic
install -d -m 755 /usr/lib/way-agentic /etc/way-agentic /etc/way-agentic/users /etc/polkit-1/rules.d
install -d -m 700 /var/lib/way-agentic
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
if [ ! -e /var/lib/way-agentic/rates.v1 ]; then
    /usr/lib/way-agentic/way-agentic state-init /etc/way-agentic
fi
[ ! -f "$base/console-drain" ] || install -m 755 "$base/console-drain" /usr/lib/way-agentic/
if [ -x /usr/lib/way-agentic/console-drain ]; then
    install -d -m 755 /etc/systemd/system/way-firstboot.service.d
    printf '[Service]\nExecStart=\nExecStart=/usr/lib/way-agentic/console-drain\n' > /etc/systemd/system/way-firstboot.service.d/agentic-console.conf
fi
systemctl daemon-reload
