#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base (image/build.sh with WL_INSTANCE_DIST=debian): image/builder.sh
# for the Debian desktop layer. What differs from the default base's builder, and why
# ("The Debian base" in docs/interfaces/way-image.md):
#   - packages: image/packages/debian/ (re-derived on Debian) through packages/debian.py, over
#     Debian's two pinned archives; boot purge and APT pin with Debian's names
#     (image/debian/boot-purge.sh, way-boot.pref);
#   - the disk has no boot partition: /boot is a folder of the root file system, which the fstab
#     names by its label (the cloud image names it by its partition's id, which the build
#     rewrites);
#   - the initrd is made by initramfs-tools, Debian's own tool, chosen explicitly;
#   - the login manager's file is Debian's GDM's (daemon.conf), Wayland only, checked;
#   - no brand: the WayLinux packages are re-aimed at Debian by unit B6 (way-debbrand); the image
#     takes only its host name from brand/brand.conf and shows Debian's own marks until then.
# The project instance runner supplies the overlay and payload.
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
# No timer, cron or anacron job writes into the root while it is built (guest/scheduler.sh).
sh guest/scheduler.sh stop "$WAY_RESULTS"
# The root's packages: exactly image/packages/preview.list, every one at the version of
# the archive snapshot (tools/instance/image.env), the only source the guest is given.
# The Ask programs are compiled and linked here against the image's own libraries with
# tools from the same snapshot, which enforce then purges with everything else unlisted.
export SOURCE_DATE_EPOCH=$(cat kernel/source-date-epoch)
case "$SOURCE_DATE_EPOCH" in ''|*[!0-9]*) fail 'invalid source date epoch';; esac
sh /way/payload/.way-apt-snapshot.sh || fail 'the archive snapshot could not be used'
# The indexes are proved once, above, and fetched never again. Immediately before each package
# transaction they are checked against the pins again (.way-apt-snapshot.sh --recheck): here for
# the boot purge (in guest/boot-purge.sh nothing before its purge touches them), and in the
# package step before each of its own (packages/debian.py). The seal records them as they were
# at the end, and the build machine compares that record with the pins (image/packages/check.py).
sh /way/payload/.way-apt-snapshot.sh --recheck boot-purge ||
    fail 'the package indexes in use are not the pinned ones (before the boot purge)'
# Owner decision 9: no distribution kernel or distributor-signed loader stays (guest/boot-purge.sh).
# First, with the pin it installs, so that the package step's solver never sees one: the list
# names none, and enforce would otherwise purge them without the plan check of purge-plan.sh.
sh guest/boot-purge.sh "$release" "$WAY_RESULTS"
# The EFI partition holds nothing now (the loaders are purged) and a BIOS image boots without it.
# Debian's cloud image made it FAT16; it is made again as FAT32, the layout of the default base's
# image, which the build's normaliser (image/reproducible.py) and the readers of the built disk
# (tools/preview-kernels.py, tests/way-reprobuild/check.py) read; it is no longer mounted.
esp_dev=$(lsblk -nrpo NAME,PARTTYPE /dev/vda | awk 'tolower($2)=="c12a7328-f81f-11d2-ba4b-00a0c93ec93b" {print $1}')
[ -b "$esp_dev" ] || fail 'no EFI partition'
[ -z "$(find /boot/efi -mindepth 1 ! -name EFI ! -path /boot/efi/EFI -print -quit 2>/dev/null)" ] &&
    [ -z "$(find /boot/efi/EFI -mindepth 1 -print -quit 2>/dev/null)" ] || fail 'the EFI partition is not empty after the purge'
umount /boot/efi
mkfs.vfat -F 32 "$esp_dev" > "$WAY_RESULTS/esp-mkfs.log" 2>&1 || fail 'EFI partition not made'
# The cloud image's EFI GRUB (its modules, core and image in the folder x86_64-efi of /boot/grub)
# is a copy of grub-efi-amd64-bin's files, which the purge took: it goes with them. The BIOS
# GRUB that boots the image is installed below.
rm -r /boot/grub/x86_64-efi
# One solver run: the list and the Ask build tools (no own packages on this base yet).
python3 -I packages/debian.py sync make gcc libc6-dev libcurl4-openssl-dev
sh ./ask-build.sh
python3 -I packages/debian.py enforce
# The owner configures AI through the setup service (way-ai-setup.socket), which asks polkit
# itself with pkcheck (polkitd's): pkexec, a setuid-root program, is neither needed nor shipped
# (refused.list), and the service cannot work without pkcheck.
! command -v pkexec >/dev/null || fail 'pkexec installed'
command -v pkcheck >/dev/null || fail 'pkcheck missing after package install'
# The root file system is this project's, not the cloud image's (its label and fstab;
# image/reproducible.py names the partitions).
# The cloud image names the root and EFI partitions by their partition ids, which the build
# replaces with this project's (image/reproducible.py): the root by its label; the EFI partition,
# made again above, is not mounted.
e2label /dev/vda1 waylinux-root
root_part=$(blkid -s PARTUUID -o value /dev/vda1)
sed -i -e "s/^PARTUUID=$root_part\([[:space:]]\)/LABEL=waylinux-root\1/" -e '/[[:space:]]\/boot\/efi[[:space:]]/d' /etc/fstab
grep -q '^LABEL=waylinux-root[[:space:]]\+/[[:space:]]' /etc/fstab && ! grep -qi 'PARTUUID' /etc/fstab &&
    ! grep -q '/boot/efi' /etc/fstab || fail 'root file system entry not renamed, or the EFI one left'
. /way/payload/.way-base
systemctl stop gdm3 || :
loginctl terminate-user "$WL_INSTANCE_USER" || :
install -d /usr/lib/way-w1 /usr/lib/way-image /usr/lib/way-desktop /usr/lib/way-auditlog /opt/way-ask \
    /etc/way /etc/wayllm/providers.d /etc/sysusers.d /etc/tmpfiles.d /etc/modules-load.d \
    /usr/local/bin /etc/polkit-1/rules.d /usr/share/polkit-1/actions \
    /usr/share/gnome-shell/extensions/way-desktop@waylinux
cp bin/agentd bin/wayconsent bin/wayagent bin/wayagent-cli bin/way-session bin/way-launch \
    bin/way-quota-record bin/way-agent-run bin/way-desktop-presenter /usr/lib/way-w1/
cp bin/way-firstboot bin/way-ai-setup bin/way-audit-verify /usr/lib/way-image/
install -m 755 bin/way-auditlog /usr/lib/way-auditlog/
install -m 755 guest/audit-check /usr/lib/way-image/
cp guest/session /usr/lib/way-image/session
cp guest/agent-request /usr/lib/way-image/agent-request
chmod 755 /usr/lib/way-w1/* /usr/lib/way-image/way-* /usr/lib/way-image/session /usr/lib/way-image/agent-request /opt/way-ask/bin/*
printf 'u way-ask - "Way provider broker" /nonexistent\nu way-ask-route - "Way answer route" /nonexistent\ng way-requesters 61111\nu way-agent 61111:61111 "Confined Way agent" /nonexistent\ng way-system-agent 61112\nu way-system-agent 61112:61112 "Confined Way system agent" /nonexistent\n' > /etc/sysusers.d/way-image.conf
systemd-sysusers /etc/sysusers.d/way-image.conf
install -d -m 0700 -o way-ask -g way-ask /etc/wayllm/keys
for binary in /opt/way-ask/bin/*; do
    if grep -Fqa '[mock] reverse=' "$binary" || grep -Fqa 'provider_mock' "$binary" ||
       grep -Fqa 'AI MOCK' "$binary"; then
        fail 'mock answer code in installed product binary'
    fi
done
[ -z "$(find /etc/wayllm/providers.d -mindepth 1 -maxdepth 1 -print -quit)" ] ||
    fail 'provider configuration preloaded in product image'
[ -z "$(find /etc/wayllm/keys -mindepth 1 -maxdepth 1 -print -quit)" ] ||
    fail 'provider credential preloaded in product image'
cp guest/way-auditlog.sysusers /etc/sysusers.d/way-auditlog.conf
systemd-sysusers /etc/sysusers.d/way-auditlog.conf
cp guest/70-way-auditlog.rules /etc/udev/rules.d/
printf 'd /run/way-w1 0755 root root -\nd /run/way-image 0755 root root -\nd /run/way-ai-setup 0700 root root -\n' > /etc/tmpfiles.d/way-image.conf
cp guest/*.service guest/way-ai-setup.socket /etc/systemd/system/
if [ "$(cat packages/kind)" = standard ]; then
    # The standard test image's in-guest TPM is the distribution's swtpm (preview.list);
    # its AppArmor profile admits the service's state folder and the proxy device's
    # creation (vtpmx_ioc_new_dev requires CAP_SYS_ADMIN, drivers/char/tpm/tpm_vtpm_proxy.c),
    # and the profile cache is compiled again with that rule. Debian's swtpm (0.7) ships no
    # AppArmor profile: the software TPM runs without one there, as Debian ships it, and the
    # image adds none.
    if [ -f /etc/apparmor.d/usr.bin.swtpm ]; then
        fail 'swtpm ships an AppArmor profile on this base: give it the local rule of the default base'
    fi
    echo 'WAY-IMAGE swtpm: no AppArmor profile on the Debian base (as Debian ships it)'
fi
cp guest/50-way-image.rules /etc/polkit-1/rules.d/
# Kernel exposure settings of our own, not a distribution package's (the drop-in says why).
install -m 644 guest/99-way-kernel-exposure.conf /etc/sysctl.d/99-way-kernel-exposure.conf
sh guest/provision-prompt.sh
for name in wayllm-broker way-askd ai; do
    cat > "/usr/local/bin/$name" <<WRAPPER
#!/bin/sh
export WAY_RUNTIME_DIR=\${WAY_RUNTIME_DIR:-/run/way-ask}
exec /usr/lib/way-w1/way-launch ordinary /opt/way-ask/bin/$name "\$@"
WRAPPER
    chmod 755 "/usr/local/bin/$name"
done
cat > /usr/lib/way-desktop/ask <<'WRAPPER'
#!/bin/sh
exec /usr/local/bin/ai "$@"
WRAPPER
chmod 755 /usr/lib/way-desktop/ask
# The owner's client of the setup service; the service itself is the helper in serve mode.
install -m 755 bin/way-ai-setup-client /usr/local/bin/way-ai-setup
install -m 644 guest/49-way-ai-setup.rules /etc/polkit-1/rules.d/49-way-ai-setup.rules
install -m 644 guest/org.waylinux.ai-setup.policy /usr/share/polkit-1/actions/org.waylinux.ai-setup.policy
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
# No wallpaper picture until the brand (unit B6): the background's own colour, not Debian's
# artwork (desktop-base, which gnome-control-center needs, is installed and not shown). The
# walk's desktop detector keys on that colour (tests/way-image/screens.py).
cat > /etc/dconf/db/local.d/02-way-background <<'DCONF'
[org/gnome/desktop/background]
picture-options='none'
color-shading-type='solid'
DCONF
# The desktop shortcut for the terminal (the walk's row D3): upstream GNOME 48 has none (the
# default base's distribution adds one), so the image binds Ctrl+Alt+T to GNOME Terminal as a
# custom shortcut of the settings daemon.
cat > /etc/dconf/db/local.d/03-way-terminal-key <<'DCONF'
[org/gnome/settings-daemon/plugins/media-keys]
custom-keybindings=['/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/way-terminal/']
[org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/way-terminal]
name='Terminal'
command='gnome-terminal'
binding='<Primary><Alt>t'
DCONF
dconf update
# The host name only, from the brand's configuration (the brand itself is unit B6's).
. ./brand/brand.conf
case "$DEFAULT_HOSTNAME" in ''|*[!a-z0-9-]*) fail 'invalid host name';; esac
printf '%s\n' "$DEFAULT_HOSTNAME" > /etc/hostname
sed -i "s/\bway-instance\b/$DEFAULT_HOSTNAME/g" /etc/hosts
echo 'WAY-IMAGE no brand on the Debian base (unit B6): Debian'"'"'s own marks stay'
grep -q '^ID=debian$' /etc/os-release || fail 'os-release is not Debian'"'"'s'
[ -f /usr/share/wayland-sessions/gnome.desktop ] || fail 'plain GNOME session missing' 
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
ExecStart=/usr/local/bin/wayllm-broker --config /etc/wayllm/providers.d --keys /etc/wayllm/keys --setup-file /etc/way/setup
UNIT
# Debian's GDM unit is gdm.service (gdm3.service is its alias, whose drop-ins systemd reads as
# well); the drop-in goes to the unit's own name.
gdm_unit=$(systemctl show -P Id gdm3.service)
[ "$gdm_unit" = gdm.service ] || fail "the login manager's unit is $gdm_unit"
for unit in gdm serial-getty@ttyS0 getty@tty1; do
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
rm -rf /var/tmp/way-image-modules "/lib/modules/${release:?}/kernel/samples"
sed -i '/^kernel\/samples\//d' "/lib/modules/$release/modules.order"
depmod "$release"
install -m 644 kernel/bzImage "/boot/vmlinuz-$release"
install -m 644 kernel/config "/boot/config-$release"
install -m 644 kernel/System.map "/boot/System.map-$release"
printf 'way_engine\nway_decide\n' > /etc/modules-load.d/way.conf
# The initrd: initramfs-tools, Debian's default and the cloud image's own (dracut is the default
# base's). Generic, not fitted to the builder: every module set, no resume device, the root
# device from the command line (GRUB's root=UUID=). Its archive is reproducible under
# SOURCE_DATE_EPOCH.
command -v mkinitramfs > /dev/null && ! command -v dracut > /dev/null || fail 'the initrd tool is not initramfs-tools'
mkdir -p /etc/initramfs-tools/conf.d
printf 'MODULES=most\nRESUME=none\n' > /etc/initramfs-tools/conf.d/way-image.conf
SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" update-initramfs -c -k "$release" > "$WAY_RESULTS/initramfs.log" 2>&1
# The distribution's kernels and loaders went before the package step (guest/boot-purge.sh above).
# The cloud image's GRUB settings (root=PARTUUID=, which the build replaces, and its timeout)
# are not a package's once grub-cloud-amd64 is purged: they go; this image's own follow.
rm -f /etc/default/grub.d/10_cloud.cfg /etc/default/grub.d/15_timeout.cfg
[ -z "$(find /etc/default/grub.d -mindepth 1 ! -name 99-way-image.cfg -print -quit 2>/dev/null)" ] ||
    fail "GRUB settings of no owner: $(ls /etc/default/grub.d)"
# The cloud image's release note and its empty GRUB fragment, which no package owns, go too (the
# check that nothing of the cloud image is left in /etc follows the clean-up of its account below).
rm -f /etc/cloud-release /etc/grub.d/enable_cloud
mkdir -p /etc/default/grub.d
cat > /etc/default/grub.d/99-way-image.cfg <<'GRUB'
GRUB_DEFAULT=0
GRUB_TIMEOUT=1
GRUB_TIMEOUT_STYLE=menu
GRUB_TERMINAL='console serial'
GRUB_SERIAL_COMMAND='serial --unit=0 --speed=115200'
GRUB_CMDLINE_LINUX='console=tty0 console=ttyS0,115200 security=apparmor panic=-1 sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400'
GRUB_CMDLINE_LINUX_DEFAULT='quiet splash plymouth.ignore-serial-consoles'
GRUB_DISABLE_OS_PROBER=true
GRUB_DISABLE_RECOVERY=true
GRUB
grub-install --target=i386-pc --core-compress=none /dev/vda > "$WAY_RESULTS/grub-install.log" 2>&1
update-grub > "$WAY_RESULTS/update-grub.log" 2>&1
. kernel/repro-ids
old_root_uuid=$(blkid -s UUID -o value /dev/vda1)
# /boot/grub is on the root file system: one identity to rewrite.
[ "$(grub-probe --target=fs_uuid /boot/grub)" = "$old_root_uuid" ] || fail '/boot is not on the root file system'
sed -i "s/$old_root_uuid/$root_uuid/g" /boot/grub/grub.cfg
grep -q "vmlinuz-$release" /boot/grub/grub.cfg || fail 'Way boot entry absent'
# The root by its file system's identity, which the build rewrites with the boot entries.
grep -q "vmlinuz-$release root=UUID=$root_uuid " /boot/grub/grub.cfg && ! grep -q 'PARTUUID' /boot/grub/grub.cfg ||
    fail 'Way boot entry does not name the root file system by its UUID'
first_kernel=$(sed -n 's/^[[:space:]]*linux[[:space:]].*\/vmlinuz-\([^[:space:]]*\).*/\1/p' /boot/grub/grub.cfg | head -1)
[ "$first_kernel" = "$release" ] || fail "default kernel is $first_kernel"
! ls /boot/vmlinuz-* | grep -qv "vmlinuz-$release$" || fail 'a kernel other than ours is installed'
# Remove all instance provisioning and credentials, including its console bypass.
systemctl disable way-payload.service way-modules.service
rm -f /etc/systemd/system/way-payload.service /etc/systemd/system/way-modules.service /usr/local/sbin/way-payload
rm -f /etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf
# Debian's GDM reads daemon.conf: no automatic login, the plain GNOME session, Wayland only
# (the desktop layer's check, payload wayland-only.sh, run on the image as built).
printf '[daemon]\nAutomaticLoginEnable=false\nDefaultSession=gnome.desktop\nWaylandEnable=true\nXorgEnable=false\n' > /etc/gdm3/daemon.conf
sh ./wayland-only.sh layer > "$WAY_RESULTS/wayland-only.log" 2>&1 || { cat "$WAY_RESULTS/wayland-only.log"; fail 'not Wayland only'; }
if id "$WL_INSTANCE_USER" >/dev/null 2>&1; then userdel -r "$WL_INSTANCE_USER"; fi
rm -f /etc/sudoers.d/90-cloud-init-users /etc/ssh/ssh_host_* /root/.ssh/authorized_keys
# No entry of /etc named after the cloud image may remain (image/packages/check.py --base debian
# requires the same of the built disk).
cloudy=$(find /etc -iname '*cloud*' 2>/dev/null | head -n 5 | tr '\n' ' ')
[ -z "$cloudy" ] || fail "entries of the cloud image remain in /etc: $cloudy"
passwd -l root
systemctl disable ssh.service ssh.socket 2>/dev/null || :
# The unattended upgrader is not installed (refused.list); apt's own timers are masked.
systemctl mask apt-daily.timer apt-daily-upgrade.timer
systemctl enable way-firstboot.service way-w1-plane.service way-w1-gate.service wayllm-broker.service \
    way-ask.service way-image-tpm.service way-image-session.service way-w1-harmless.service way-auditlog.service way-sak.service \
    way-ai-setup.socket
systemctl set-default graphical.target
# AppArmor's profile loads come after the kernel log limiter's first window (guest/ratelimit-window).
install -m 755 guest/ratelimit-window /usr/lib/way-image/ratelimit-window
[ "$(systemctl show -P Id apparmor.service)" = apparmor.service ] || fail 'no apparmor.service to order the wait before'
systemctl enable way-ratelimit-window.service
printf '1\n' > /etc/way/image-version
cp manifest /etc/way/image-manifest
dpkg-query -W -f='${Package}\t${Version}\n' > /etc/way/distribution-packages
rm -f /etc/way/setup /etc/way/setup.new
# The distribution's persistent journal behavior remains in force.
rm -f /etc/systemd/journald.conf.d/way-image.conf
# Each clone receives its own identity at its next boot; no copied login keys.
# No timer, cron or anacron job ran in this boot (guest/scheduler.sh): checked here, while the
# boot's journal, its record, is still there (the next line removes it).
sh guest/scheduler.sh check "$WAY_RESULTS"
rm -rf /var/lib/cloud /var/log/journal/* /var/lib/systemd/random-seed
rm -f /var/lib/dbus/machine-id
ln -s /etc/machine-id /var/lib/dbus/machine-id
truncate -s 0 /etc/machine-id
# The empty machine-id is completed by systemd on each installed boot. No SSH server
# is installed (refused.list); the client's ssh-keygen (openssh-client, kept) still
# provisions distinct host keys, so a server installed later starts with its own.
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
