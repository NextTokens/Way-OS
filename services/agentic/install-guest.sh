#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Invoke only from a project instance payload; binaries are staged beside this.
set -eu
[ -c /dev/way-consent ] && [ -d /way/payload ] || exit 1
base=/way/payload/agentic
install -d -m 755 /usr/lib/way-agentic /etc/way-agentic /etc/way-agentic/users /etc/polkit-1/rules.d
install -d -m 700 /var/lib/way-agentic
install -m 755 "$base/way-agentic" "$base/way-action" /usr/lib/way-agentic/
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
if [ -f "$base/console-drain" ]; then
    install -m 755 "$base/console-drain" /usr/lib/way-agentic/
    install -d -m 755 /etc/systemd/system/way-firstboot.service.d
    printf '[Service]\nExecStart=\nExecStart=/usr/lib/way-agentic/console-drain\n' > /etc/systemd/system/way-firstboot.service.d/agentic-console.conf
fi
systemctl daemon-reload
