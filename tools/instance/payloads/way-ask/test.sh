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
runuser -u nobody -- /bin/bash -c 'ai --provider mock hello kernel' > "$WAY_RESULTS/answer.txt"
grep -q '^ai: waiting for the answer' "$WAY_RESULTS/answer.txt"
grep -q '^\[AI MOCK\] \[mock\] reverse=lenrek olleh' "$WAY_RESULTS/answer.txt"
awk 'NR > 1 && !/^\[AI MOCK\] / { exit 1 }' "$WAY_RESULTS/answer.txt"
[ "$(wc -c < "$WAY_RESULTS/answer.txt")" -gt 900 ]
echo 'WAY-ASK mock answer through systemd and ordinary-user bash: PASS'
systemctl is-active --quiet wayllm-broker.service way-ask.service
journalctl -u wayllm-broker -u way-ask -u way-ask-smoke --no-pager > "$WAY_RESULTS/services.log"
grep -q 'requester uid=65534' "$WAY_RESULTS/services.log"
echo 'WAY-ASK requester identity from kernel and labels: PASS'
systemctl stop way-ask.service wayllm-broker.service
[ "$(systemctl show -p Result --value way-ask.service)" = success ]
[ "$(systemctl show -p Result --value wayllm-broker.service)" = success ]
echo 'WAY-ASK clean stop: PASS'
