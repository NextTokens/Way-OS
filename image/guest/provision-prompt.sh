#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Adapted from desktop/prompt/install-guest.sh: static policy is installed before
# the owner's first login, and the trusted session binding is refreshed later.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
useradd --system --uid 61200 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin way-prompt
groupadd --system way-prompt-desktop
mkdir -p /etc/way-prompt/indicators /etc/dbus-1/system.d
install -d -o root -g root -m 0755 /usr/lib/way-prompt
chmod 0700 /etc/way-prompt/indicators
install -o root -g root -m 0644 prompt/card.js prompt/no-card.js /usr/lib/way-prompt/
cp prompt/session-control prompt/restore-session prompt/kiosk-session /usr/lib/way-prompt/
# The compiled programs: staged built on the earlier base, compiled in this guest on Debian
# (guest-build.sh installed them, and pam_way_rights.so below, at their paths).
if [ ! -f guest-build.sh ]; then
cp bin/way-prompt bin/way-prompt-failure bin/way-sak-listener bin/way-phrase /usr/lib/way-prompt/
cp bin/no-xwayland.so /usr/lib/way-prompt/
fi
chmod 644 /usr/lib/way-prompt/no-xwayland.so
chmod 755 /usr/lib/way-prompt/session-control /usr/lib/way-prompt/restore-session /usr/lib/way-prompt/way-prompt*
chmod 755 /usr/lib/way-prompt/kiosk-session
mkdir -p /usr/lib/security
[ -f guest-build.sh ] || install -m 755 prompt/pam_way_rights.so /usr/lib/security/pam_way_rights.so
for stack in common-session common-session-noninteractive; do
    if ! grep -qx 'session required pam_way_rights.so' "/etc/pam.d/$stack"; then
        printf '\nsession required pam_way_rights.so\n' >> "/etc/pam.d/$stack"
    fi
done
cp prompt/way-prompt-kiosk.service /etc/systemd/system/
cp prompt/way-sak-kiosk.service prompt/way-sak.service prompt/way-phrase.service /etc/systemd/system/
mkdir -p /etc/systemd/system/way-prompt-kiosk.service.d
printf '[Service]\nSupplementaryGroups=way-requesters\n' > /etc/systemd/system/way-prompt-kiosk.service.d/devices.conf
# The kiosk sessions' class as this base's logind supports it; without user-light the kiosk
# account's user service manager is masked. The image's build fails if the account could get one.
/usr/lib/way-prompt/kiosk-session install /etc/systemd/system
# In a root that is not running (the Debian base's fresh root, built in its builder guest) the
# check reads the unit files instead of the service manager (kiosk-session offline-check).
if [ -d /run/systemd/system ]; then
    /usr/lib/way-prompt/kiosk-session check
else
    /usr/lib/way-prompt/kiosk-session offline-check
fi
printf 'd /run/way-prompt 0710 root way-prompt -\n' > /etc/tmpfiles.d/way-prompt.conf
printf 'd /run/faillock 0700 root root -\n' > /etc/tmpfiles.d/way-phrase.conf
cat > /etc/pam.d/way-prompt <<'PAM'
auth required pam_permit.so
account required pam_permit.so
session required pam_unix.so
session required pam_systemd.so
PAM
cat > /etc/pam.d/way-phrase <<'PAM'
auth required pam_faillock.so preauth silent deny=5 unlock_time=600
auth [success=1 default=bad] pam_unix.so
auth [default=die] pam_faillock.so authfail deny=5 unlock_time=600
auth sufficient pam_faillock.so authsucc deny=5 unlock_time=600
auth required pam_deny.so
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
# The distribution's xdg-terminal-exec default selects GNOME Terminal's
# Preferences desktop action. The installed desktop shortcut must open a shell.
mkdir -p /etc/dconf/db/local.d
cat > /etc/dconf/db/local.d/01-way-terminal <<'DCONF'
[org/gnome/desktop/applications/terminal]
exec='gnome-terminal'
exec-arg=''
DCONF
dconf update
