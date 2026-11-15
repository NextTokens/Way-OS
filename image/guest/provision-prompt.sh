#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Adapted from desktop/prompt/install-guest.sh: static policy is installed before
# the owner's first login, and the trusted session binding is refreshed later.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
useradd --system --uid 61200 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin way-prompt
groupadd --system way-prompt-desktop
mkdir -p /etc/way-prompt/indicators /usr/lib/way-prompt /etc/dbus-1/system.d
chmod 0700 /etc/way-prompt/indicators
cp prompt/card.js prompt/no-card.js prompt/session-control prompt/restore-session bin/way-prompt bin/way-prompt-failure bin/way-sak-listener bin/way-phrase /usr/lib/way-prompt/
chmod 755 /usr/lib/way-prompt/session-control /usr/lib/way-prompt/restore-session /usr/lib/way-prompt/way-prompt*
cp prompt/way-prompt-kiosk.service /etc/systemd/system/
cp prompt/way-sak-kiosk.service prompt/way-sak.service prompt/way-phrase.service /etc/systemd/system/
mkdir -p /etc/systemd/system/way-prompt-kiosk.service.d
printf '[Service]\nSupplementaryGroups=way-requesters\n' > /etc/systemd/system/way-prompt-kiosk.service.d/devices.conf
printf 'd /run/way-prompt 0710 root way-prompt -\n' > /etc/tmpfiles.d/way-prompt.conf
cat > /etc/pam.d/way-prompt <<'PAM'
auth required pam_permit.so
account required pam_permit.so
session required pam_unix.so
session required pam_systemd.so
PAM
cat > /etc/pam.d/way-phrase <<'PAM'
auth required pam_unix.so
account required pam_unix.so
PAM
cat > /etc/udev/rules.d/99-way-prompt.rules <<'RULE'
KERNEL=="way", OWNER="root", GROUP="way-requesters", MODE="0660"
KERNEL=="way-consent", OWNER="root", GROUP="way-requesters", MODE="0660"
KERNEL=="uinput", OWNER="root", GROUP="root", MODE="0600", TAG-="uaccess"
RULE
# The collector needs /dev/way; it holds only its documented audit rights.
usermod -a -G way-requesters way-auditlog
{
    echo '<busconfig><policy context="default">'
    for method in ActivateSession ActivateSessionOnSeat Activate SwitchTo SwitchToNext SwitchToPrevious; do
        printf '<deny send_destination="org.freedesktop.login1" send_interface="*" send_member="%s"/>\n' "$method"
    done
    echo '</policy><policy user="root">'
    for method in ActivateSession ActivateSessionOnSeat Activate SwitchTo SwitchToNext SwitchToPrevious; do
        printf '<allow send_destination="org.freedesktop.login1" send_interface="*" send_member="%s"/>\n' "$method"
    done
    echo '</policy></busconfig>'
} > /etc/dbus-1/system.d/way-prompt.conf
