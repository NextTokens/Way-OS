#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Provision only inside the project instance. Argument: desktop session ID.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] && grep -q 'way.payload' /proc/cmdline || exit 2
session=$1
uid=$(loginctl show-session "$session" -p User --value)
name=$(getent passwd "$uid" | cut -d: -f1)
[ -n "$name" ] && [ "$uid" -ge 1000 ]
getent passwd way-prompt >/dev/null || useradd --system --uid 61200 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin way-prompt
getent group way-requesters >/dev/null || groupadd --gid 61111 way-requesters
getent group way-prompt-desktop >/dev/null || groupadd --system way-prompt-desktop
usermod -a -G way-prompt-desktop "$name"
# The desktop account reaches the display and input devices only through logind's seat ACL,
# which follows the active session (the kiosk's while a card or the attention screen is up).
# A static group would keep them open under the kiosk: Debian's cloud-init puts its default user
# in video (the image's accounts and Ubuntu's default user are in none of these).
for group in video input render; do
    if id -nG "$name" | tr ' ' '\n' | grep -qx "$group"; then
        gpasswd -d "$name" "$group" > /dev/null
        echo "install-guest: $name removed from the static device group $group"
    fi
done
mkdir -p /etc/way-prompt /usr/lib/way-prompt /run/way-prompt /run/way-w1
chown root:way-prompt /run/way-prompt
chmod 0710 /run/way-prompt
printf '%s %s\n' "$session" "$uid" > /etc/way-prompt/desktop
chmod 600 /etc/way-prompt/desktop
cp /way/payload/prompt/card.js /way/payload/prompt/no-card.js /way/payload/prompt/session-control \
    /way/payload/prompt/restore-session /way/payload/prompt/kiosk-session /usr/lib/way-prompt/
cp /way/payload/bin/way-prompt /way/payload/bin/way-prompt-failure /way/payload/bin/way-sak-listener /usr/lib/way-prompt/
cp /way/payload/bin/no-xwayland.so /usr/lib/way-prompt/
chmod 644 /usr/lib/way-prompt/no-xwayland.so
chmod 755 /usr/lib/way-prompt/session-control /usr/lib/way-prompt/restore-session /usr/lib/way-prompt/way-prompt*
chmod 755 /usr/lib/way-prompt/kiosk-session
mkdir -p /usr/lib/security
install -m 755 /way/payload/prompt/pam_way_rights.so /usr/lib/security/pam_way_rights.so
for stack in common-session common-session-noninteractive; do
    if ! grep -qx 'session required pam_way_rights.so' "/etc/pam.d/$stack"; then
        printf '\nsession required pam_way_rights.so\n' >> "/etc/pam.d/$stack"
    fi
done
printf 'test-%s\n' "$(od -An -tx8 -N8 /dev/urandom | tr -d ' ')" > /etc/way-prompt/indicator
chown root:way-prompt /etc/way-prompt/indicator
chmod 640 /etc/way-prompt/indicator
cp /way/payload/prompt/way-prompt-kiosk.service /way/payload/prompt/way-sak-kiosk.service /way/payload/prompt/way-sak.service /run/systemd/system/
mkdir -p /run/systemd/system/way-prompt-kiosk.service.d
printf '[Service]\nSupplementaryGroups=way-requesters\n' > /run/systemd/system/way-prompt-kiosk.service.d/devices.conf
# The kiosk sessions' class as this base's logind supports it, and on a logind without
# user-light the kiosk account's user service manager masked (desktop/prompt/kiosk-session).
/usr/lib/way-prompt/kiosk-session install /run/systemd/system
cat > /etc/pam.d/way-prompt <<'PAM'
auth required pam_permit.so
account required pam_permit.so
session required pam_unix.so
session required pam_systemd.so
PAM
cat > /run/systemd/system/way-prompt.service <<'UNIT'
[Unit]
After=way-w1-plane.service
[Service]
Environment=WAY_RUNTIME_DIR=/run/way-w1
ExecStart=/usr/lib/way-w1/way-launch session /usr/lib/way-w1/way-session --uid 61111 -- /usr/lib/way-prompt/way-prompt
ExecStopPost=/usr/lib/way-w1/way-launch ordinary /usr/lib/way-prompt/session-control leave
StandardOutput=append:/run/way-prompt/presenter.log
StandardError=append:/run/way-prompt/presenter.log
NoNewPrivileges=yes
MemoryMax=64M
TasksMax=32
TimeoutStopSec=10
UNIT
cat > /run/systemd/system/way-prompt-failure.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/usr/lib/way-w1/way-launch monitor /usr/lib/way-prompt/way-prompt-failure
NoNewPrivileges=yes
UNIT
# Provision before the tested login so the PAM drop and device DAC both apply
# to a fresh session; changing DAC cannot revoke a descriptor already open.
cat > /etc/udev/rules.d/99-way-prompt.rules <<'RULE'
KERNEL=="way", OWNER="root", GROUP="way-requesters", MODE="0660"
KERNEL=="way-consent", OWNER="root", GROUP="way-requesters", MODE="0660"
KERNEL=="uinput", OWNER="root", GROUP="root", MODE="0600", TAG-="uaccess"
RULE
chown root:way-requesters /dev/way /dev/way-consent
chmod 660 /dev/way /dev/way-consent
# Only the trusted root helper can change seat activation over the system bus.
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
# Ensure no driver-backed injection node is accessible, if the kernel has one.
if [ -e /dev/uinput ]; then chown root:root /dev/uinput; chmod 600 /dev/uinput; fi
systemctl reload dbus
systemctl daemon-reload
# Provisioning fails here if the kiosk account could get a user service manager.
/usr/lib/way-prompt/kiosk-session check
[ ! -c /dev/way-sak ] || systemctl start way-sak.service
