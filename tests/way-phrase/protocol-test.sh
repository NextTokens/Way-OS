#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs as root only in the disposable instance guest.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/way-consent ] && [ -d /way/payload ] || exit 2
getent group way-prompt >/dev/null || groupadd --system way-prompt
if ! getent passwd way-prompt >/dev/null; then
    useradd --system --uid 61200 --gid way-prompt --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin way-prompt
fi
useradd --uid 50003 --no-create-home --shell /bin/sh wayphrasetest
useradd --system --gid way-prompt --no-create-home --shell /usr/sbin/nologin wayphrasepeer
mkdir -p /run/way-prompt /run/way-w1 /run/faillock /etc/way-prompt/indicators /usr/lib/way-w1 /usr/lib/way-prompt
python3 - <<'PY'
import socket
with socket.socket(socket.AF_UNIX) as endpoint:
    endpoint.bind('/run/way-w1/wayagent.sock')
PY
chown root:way-prompt /run/way-prompt
chmod 0710 /run/way-prompt
chmod 0700 /run/faillock /etc/way-prompt/indicators
cp /way/payload/way-phrase.pam /etc/pam.d/way-phrase
cp /way/payload/way-phrase /usr/lib/way-prompt/way-phrase
cp /way/payload/way-phrase.service /run/systemd/system/way-phrase.service
systemctl daemon-reload
[ "$(systemctl show way-phrase.service -p ProtectSystem --value)" = strict ]
[ "$(systemctl show way-phrase.service -p PrivateNetwork --value)" = yes ]
systemctl cat way-phrase.service | grep -qx 'RestrictAddressFamilies=AF_UNIX'
systemctl cat way-phrase.service | grep -qx 'CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE'
cp /way/payload/way-launch /way/payload/phrase-agent-probe /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/way-launch /usr/lib/way-w1/phrase-agent-probe
python3 /way/payload/protocol.py
