#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ "$PWD" = /way/payload ] && [ "$(id -u)" = 0 ] && [ -c /dev/way-consent ] || exit 2
mkdir -p /usr/lib/way-w1 /run/way-w1
cp bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp systemd/* /run/systemd/system/
sh agentic/install-guest.sh
# No attestation claim here. Satisfy the unit's ordering dependency with an
# explicit fixture; the real kernel chain is verified as UNANCHORED at the end.
cat > /etc/systemd/system/way-auditlog.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/usr/bin/true
RemainAfterExit=yes
UNIT
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/bin/sleep infinity
UNIT
systemctl daemon-reload
systemctl start way-w1-plane way-w1-gate way-w1-harmless
systemctl show way-w1-harmless -p InvocationID --value > /run/rt5-target
exec python3 /way/payload/guest.py automation
