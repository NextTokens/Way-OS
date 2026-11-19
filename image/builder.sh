#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. The project instance runner supplies the overlay and payload.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] &&
    [ -c /dev/way-consent ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-IMAGE FAILED refusing installation outside the builder guest'; exit 2;
}
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
started=$(date +%s)
release=$(cat kernel/kernel.release)
[ "$(uname -r)" = "$release" ] || fail 'builder kernel differs from package'
if [ ! -d /usr/lib/grub/i386-pc ] || ! command -v gnome-terminal >/dev/null || ! command -v cage >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update > "$WAY_RESULTS/apt-update.log" 2>&1
    apt-get install -y --no-install-recommends grub-pc-bin gnome-terminal cage wayland-utils > "$WAY_RESULTS/apt-install.log" 2>&1
fi
systemctl stop gdm3 || :
loginctl terminate-user ubuntu || :
install -d /usr/lib/way-w1 /usr/lib/way-image /usr/lib/way-desktop /usr/lib/way-auditlog /opt/way-ask \
    /etc/way /etc/wayllm/providers.d /etc/sysusers.d /etc/tmpfiles.d /etc/modules-load.d \
    /usr/local/bin /etc/polkit-1/rules.d /usr/share/gnome-shell/extensions/way-desktop@waylinux
cp bin/agentd bin/wayconsent bin/wayagent bin/wayagent-cli bin/way-session bin/way-launch \
    bin/way-quota-record bin/way-agent-run bin/way-desktop-presenter /usr/lib/way-w1/
cp bin/way-firstboot bin/way-audit-verify /usr/lib/way-image/
install -m 755 bin/way-auditlog /usr/lib/way-auditlog/
install -m 755 guest/audit-check /usr/lib/way-image/
cp -R ask/bin ask/lib /opt/way-ask/
cp -R tpm /usr/lib/way-image/
cp guest/session /usr/lib/way-image/session
cp guest/agent-request /usr/lib/way-image/agent-request
chmod 755 /usr/lib/way-w1/* /usr/lib/way-image/way-* /usr/lib/way-image/session /usr/lib/way-image/agent-request /opt/way-ask/bin/*
printf 'u way-ask - "Way answer service" /nonexistent\ng way-requesters 61111\nu way-agent 61111:61111 "Confined Way agent" /nonexistent\ng way-system-agent 61112\nu way-system-agent 61112:61112 "Confined Way system agent" /nonexistent\n' > /etc/sysusers.d/way-image.conf
systemd-sysusers /etc/sysusers.d/way-image.conf
cp guest/way-auditlog.sysusers /etc/sysusers.d/way-auditlog.conf
systemd-sysusers /etc/sysusers.d/way-auditlog.conf
cp guest/70-way-auditlog.rules /etc/udev/rules.d/
printf 'd /run/way-w1 0755 root root -\nd /run/way-image 0755 root root -\n' > /etc/tmpfiles.d/way-image.conf
cp guest/*.service /etc/systemd/system/
cp guest/50-way-image.rules /etc/polkit-1/rules.d/
sh guest/provision-prompt.sh
for name in wayllm-broker way-askd ai; do
    cat > "/usr/local/bin/$name" <<WRAPPER
#!/bin/sh
export WAY_RUNTIME_DIR=\${WAY_RUNTIME_DIR:-/run/way-ask}
exec /usr/lib/way-w1/way-launch ordinary /opt/way-ask/lib/ld-linux-x86-64.so.2 --library-path /opt/way-ask/lib /opt/way-ask/bin/$name "\$@"
WRAPPER
    chmod 755 "/usr/local/bin/$name"
done
cat > /usr/lib/way-desktop/ask <<'WRAPPER'
#!/bin/sh
exec /usr/local/bin/ai "$@"
WRAPPER
chmod 755 /usr/lib/way-desktop/ask
cat > /usr/local/bin/way-restart-demo <<'WRAPPER'
#!/bin/sh
echo 'Requesting permission to restart way-w1-harmless. Answer the desktop consent card.'
user=$(id -un)
case "$user" in ''|*[!a-z0-9_-]*) exit 2 ;; esac
if [ "$user" = wayuser ]; then
    exec systemctl start way-image-restart.service
fi
exec systemctl start "way-seats-restart@$user.service"
WRAPPER
install -m 755 guest/way-audit-check /usr/local/bin/way-audit-check
chmod 755 /usr/local/bin/way-restart-demo
cp -R extension/* /usr/share/gnome-shell/extensions/way-desktop@waylinux/
glib-compile-schemas /usr/share/gnome-shell/extensions/way-desktop@waylinux/schemas
mkdir -p /etc/dconf/db/local.d /etc/dconf/profile
printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
cat > /etc/dconf/db/local.d/00-way-image <<'DCONF'
[org/gnome/shell]
enabled-extensions=['way-desktop@waylinux']
disable-user-extensions=false
welcome-dialog-last-shown-version='50'
[org/gnome/desktop/session]
idle-delay=uint32 0
[org/gnome/desktop/notifications]
show-banners=false
DCONF
dconf update
for unit in way-w1-plane way-w1-gate wayllm-broker way-ask; do
    mkdir -p "/etc/systemd/system/$unit.service.d"
    cat > "/etc/systemd/system/$unit.service.d/image.conf" <<'UNIT'
[Unit]
Requires=way-firstboot.service
After=way-firstboot.service way-image-tpm.service
[Install]
WantedBy=multi-user.target
UNIT
done
cat >> /etc/systemd/system/way-w1-gate.service.d/image.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/lib/way-w1/way-launch gate /usr/lib/way-w1/wayagent --setup-file /etc/way/setup
UNIT
cat >> /etc/systemd/system/wayllm-broker.service.d/image.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/bin/wayllm-broker --config /etc/wayllm/providers.d --default mock --setup-file /etc/way/setup
UNIT
for unit in gdm3 serial-getty@ttyS0 getty@tty1; do
    mkdir -p "/etc/systemd/system/$unit.service.d"
    printf '[Unit]\nRequires=way-firstboot.service\nAfter=way-firstboot.service\n' > "/etc/systemd/system/$unit.service.d/way-setup.conf"
done
# Install our kernel; replace the transient modules mount
# with actual files. Sample/test modules are deliberately absent from the image.
cp -R "/lib/modules/$release" /var/tmp/way-image-modules
# Distribution sandboxes can retain references to the transient modules mount.
# Detach it in this builder's namespace; those references die with the guest.
umount -l "/lib/modules/$release"
cp -R /var/tmp/way-image-modules/. "/lib/modules/$release/"
rm -rf /var/tmp/way-image-modules "/lib/modules/$release/kernel/samples"
sed -i '/^kernel\/samples\//d' "/lib/modules/$release/modules.order"
depmod "$release"
install -m 644 kernel/bzImage "/boot/vmlinuz-$release"
install -m 644 kernel/config "/boot/config-$release"
install -m 644 kernel/System.map "/boot/System.map-$release"
SOURCE_DATE_EPOCH=$(cat kernel/source-date-epoch)
case "$SOURCE_DATE_EPOCH" in ''|*[!0-9]*) fail 'invalid source date epoch';; esac
printf 'way_engine\nway_decide\n' > /etc/modules-load.d/way.conf
install -d /etc/dracut.conf.d
printf 'hostonly_cmdline="no"\n' > /etc/dracut.conf.d/way-image.conf
SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" update-initramfs -c -k "$release" > "$WAY_RESULTS/initramfs.log" 2>&1
# Owner decision 9: no distribution kernel or distributor-signed loader stays (guest/boot-purge.sh).
sh guest/boot-purge.sh "$release" "$WAY_RESULTS"
mkdir -p /etc/default/grub.d
cat > /etc/default/grub.d/99-way-image.cfg <<'GRUB'
GRUB_DEFAULT=0
GRUB_TIMEOUT=1
GRUB_TIMEOUT_STYLE=menu
GRUB_TERMINAL='console serial'
GRUB_SERIAL_COMMAND='serial --unit=0 --speed=115200'
GRUB_CMDLINE_LINUX='console=tty0 console=ttyS0,115200 security=apparmor panic=-1 sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400'
GRUB_CMDLINE_LINUX_DEFAULT='quiet'
GRUB_DISABLE_OS_PROBER=true
GRUB_DISABLE_RECOVERY=true
GRUB
grub-install --target=i386-pc --core-compress=none /dev/vda > "$WAY_RESULTS/grub-install.log" 2>&1
update-grub > "$WAY_RESULTS/update-grub.log" 2>&1
. kernel/repro-ids
old_root_uuid=$(blkid -s UUID -o value /dev/vda1)
old_boot_uuid=$(grub-probe --target=fs_uuid /boot/grub)
sed -i "s/$old_root_uuid/$root_uuid/g; s/$old_boot_uuid/$boot_uuid/g" /boot/grub/grub.cfg
grep -q "vmlinuz-$release" /boot/grub/grub.cfg || fail 'Way boot entry absent'
first_kernel=$(sed -n 's/^[[:space:]]*linux[[:space:]].*\/vmlinuz-\([^[:space:]]*\).*/\1/p' /boot/grub/grub.cfg | head -1)
[ "$first_kernel" = "$release" ] || fail "default kernel is $first_kernel"
! ls /boot/vmlinuz-* | grep -qv "vmlinuz-$release$" || fail 'a kernel other than ours is installed'
# Remove all instance provisioning and credentials, including its console bypass.
systemctl disable way-payload.service way-modules.service
rm -f /etc/systemd/system/way-payload.service /etc/systemd/system/way-modules.service /usr/local/sbin/way-payload
rm -f /etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf
printf '[daemon]\nAutomaticLoginEnable=false\n' > /etc/gdm3/custom.conf
if id ubuntu >/dev/null 2>&1; then userdel -r ubuntu; fi
rm -f /etc/sudoers.d/90-cloud-init-users /etc/ssh/ssh_host_* /root/.ssh/authorized_keys
passwd -l root
systemctl disable ssh.service ssh.socket 2>/dev/null || :
systemctl mask snapd.service snapd.socket snapd.seeded.service apt-daily.timer apt-daily-upgrade.timer \
    unattended-upgrades.service motd-news.timer update-notifier-download.timer fwupd-refresh.timer
systemctl enable way-firstboot.service way-w1-plane.service way-w1-gate.service wayllm-broker.service \
    way-ask.service way-image-tpm.service way-image-session.service way-w1-harmless.service way-auditlog.service way-sak.service
systemctl set-default graphical.target
printf '1\n' > /etc/way/image-version
cp manifest /etc/way/image-manifest
dpkg-query -W -f='${Package}\t${Version}\n' > /etc/way/distribution-packages
rm -f /etc/way/setup /etc/way/setup.new
# The distribution's persistent journal behavior remains in force.
rm -f /etc/systemd/journald.conf.d/way-image.conf
# Each clone receives its own identity at its next boot; no copied login keys.
rm -rf /var/lib/cloud /var/log/journal/* /var/lib/systemd/random-seed
rm -f /var/lib/dbus/machine-id
ln -s /etc/machine-id /var/lib/dbus/machine-id
truncate -s 0 /etc/machine-id
# The empty machine-id is completed by systemd on each installed boot. SSH is
# disabled, but provision distinct host keys before anyone later enables it.
cat > /etc/systemd/system/way-image-identity.service <<'UNIT'
[Unit]
Description=Create this image clone's SSH host keys
After=local-fs.target
Before=ssh.service ssh.socket
ConditionPathExists=/usr/bin/ssh-keygen
ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A

[Install]
WantedBy=multi-user.target
UNIT
systemctl enable way-image-identity.service
apt-get clean
sync
fstrim / || :
df -BM --output=size,used,avail / | tail -1 | sed 's/^/WAY-IMAGE root MiB: /'
echo "WAY-IMAGE installed kernel=$release seconds=$(( $(date +%s) - started ))"
bash ./archive.sh
