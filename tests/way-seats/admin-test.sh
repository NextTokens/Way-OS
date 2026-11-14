#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only in a disposable instance guest as root.
set -eu
[ "$(id -u)" = 0 ] && [ -d /way/payload ] || exit 2
mkdir -p /etc/way /etc/way-prompt
printf 'test-image\n' > /etc/way/image-version
printf 'recorded=1\nai=enabled\nagents=enabled\n' > /etc/way/setup
getent group way-prompt >/dev/null || groupadd --system way-prompt
getent group way-prompt-desktop >/dev/null || groupadd --system way-prompt-desktop
firstboot=/way/payload/way-firstboot
if "$firstboot" --add-user 'Invalid Name' >"$WAY_RESULTS/invalid.log" 2>&1; then
    echo 'WAY-SEATS FAILED invalid name accepted'; exit 1
fi
secret='testpasswordlong'
phrase='separate private phrase'
printf '%s\n%s\n%s\n%s\n' "$secret" "$secret" "$phrase" "$phrase" |
    script -q -e -c "$firstboot --add-user waysecond" /dev/null >"$WAY_RESULTS/admin.log"
uid=$(id -u waysecond)
[ -f "/etc/way-prompt/indicators/$uid" ] &&
    [ "$(cat "/etc/way-prompt/indicators/$uid")" = "$phrase" ] &&
    [ "$(stat -c '%a %U:%G' "/etc/way-prompt/indicators/$uid")" = '640 root:way-prompt' ] || {
        echo 'WAY-SEATS FAILED admin add-user state'; exit 1;
    }
userdel --remove waysecond
rm "/etc/way-prompt/indicators/$uid"
mv /usr/sbin/usermod /usr/sbin/usermod.way-seats-backup
restore() { mv /usr/sbin/usermod.way-seats-backup /usr/sbin/usermod; }
trap restore EXIT
if printf '%s\n%s\n%s\n%s\n' "$secret" "$secret" "$phrase" "$phrase" |
    script -q -e -c "$firstboot --add-user waypartial" /dev/null >"$WAY_RESULTS/rollback.log" 2>&1; then
    echo 'WAY-SEATS FAILED missing usermod accepted'; exit 1
fi
if id waypartial >/dev/null 2>&1; then
    echo 'WAY-SEATS FAILED partial account retained'; exit 1
fi
if [ -n "$(find /etc/way-prompt/indicators -type f -print -quit)" ]; then
    echo 'WAY-SEATS FAILED partial phrase retained'; exit 1
fi
restore
trap - EXIT
echo 'WAY-SEATS PASS admin add-user, invalid name, rollback'
sh /way/payload/boundary-test.sh
