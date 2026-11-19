#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest entry, invoked with sh by the initramfs.
cd /way || exit 1
mode=$(cat mode)
case "$mode" in
normal)
    if [ -e /sys/kernel/debug/way-consent ]; then
        echo 'WAY-CONSENT FAILED test switch in normal image'
        exit 1
    fi ;;
audit)
    if [ ! -e /sys/kernel/debug/way-consent/audit_fail ]; then
        echo 'WAY-CONSENT FAILED no audit test switch'
        exit 1
    fi ;;
off)
    if [ -e /dev/way-consent ]; then
        echo 'WAY-CONSENT FAILED device exists with LSM disabled'
        exit 1
    fi
    echo 'WAY-CONSENT ok absent_when_lsm_disabled'
    exit 0 ;;
*) exit 1 ;;
esac
./consent_guest "$mode"
