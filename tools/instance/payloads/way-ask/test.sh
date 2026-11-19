#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ "$PWD" = /way/payload ] && [ "$(id -u)" = 0 ] || exit 2
uname -r | grep -q '7.3.4-way'
grep -qw way /sys/kernel/security/lsm
n=0
while [ ! -S /run/way-ask/way-ask.sock ] || [ ! -S /run/way-ask/wayllm-broker.sock ]; do
    n=$((n+1)); [ "$n" -lt 100 ]; sleep .05
done
systemctl start way-ask-smoke.service
[ "$(systemctl show -p ExecMainStatus --value way-ask-smoke.service)" = 0 ]
if runuser -u nobody -- /bin/bash -c 'ai hello kernel' > "$WAY_RESULTS/answer.txt"; then
    echo 'WAY-ASK unexpected answer' >&2; exit 1
else
    [ "$?" = 3 ]
fi
grep -q '^\[AI ERROR\] AI not configured\.' "$WAY_RESULTS/answer.txt"
echo 'WAY-ASK no-provider mode through systemd and ordinary-user bash: PASS'
systemctl is-active --quiet wayllm-broker.service way-ask.service
journalctl -u wayllm-broker -u way-ask -u way-ask-smoke --no-pager > "$WAY_RESULTS/services.log"
grep -q 'requester uid=65534' "$WAY_RESULTS/services.log"
echo 'WAY-ASK requester identity from kernel and mode label: PASS'
python3 /way/payload/guest_modes.py
systemctl stop way-ask.service wayllm-broker.service
[ "$(systemctl show -p Result --value way-ask.service)" = success ]
[ "$(systemctl show -p Result --value wayllm-broker.service)" = success ]
echo 'WAY-ASK clean stop: PASS'
