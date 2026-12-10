#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, run by image/debian/builder.sh INSIDE the fresh target root (chroot, with the payload
# at /way/payload and the results at /way/results bound in): the image's own configuration, the
# target-root part of the fresh-root builder (unit B3b, slice F3). No service manager of the root
# runs: units are enabled by their files (systemctl offline), and nothing is stopped or started.
# The root was installed fresh from the list, so nothing of a cloud image is in it to remove.
#   sh root.sh configure   this project's files, accounts, units, desktop, host name
#   sh root.sh kernel      our kernel and its initrd (the modules are copied in by the builder)
#   sh root.sh finish      the shipped state: identity, accounts, enabled units, records
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] &&
    [ -f /way/payload/kernel/kernel.release ] && [ ! -d /run/systemd/system ] || {
    echo 'WAY-IMAGE FAILED root.sh runs only in the target root of the builder guest'; exit 2;
}
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
release=$(cat kernel/kernel.release)
. kernel/repro-ids

configure() {
    # The owner configures AI through the setup service (way-ai-setup.socket), which asks polkit
    # itself with pkcheck (polkitd's): pkexec, a setuid-root program, is neither needed nor shipped.
    ! command -v pkexec >/dev/null || fail 'pkexec installed'
    command -v pkcheck >/dev/null || fail 'pkcheck missing after package install'
    # The root and the boot partition by their labels; the EFI partition is not mounted.
    printf 'LABEL=waylinux-root / ext4 errors=remount-ro 0 1\nLABEL=waylinux-boot /boot ext4 defaults 0 2\n' > /etc/fstab
    install -d /usr/lib/way-w1 /usr/lib/way-image /usr/lib/way-desktop /usr/lib/way-auditlog /opt/way-ask \
        /etc/way /etc/wayllm/providers.d /etc/sysusers.d /etc/tmpfiles.d /etc/modules-load.d \
        /usr/local/bin /etc/polkit-1/rules.d /usr/share/polkit-1/actions \
        /usr/share/gnome-shell/extensions/way-desktop@waylinux
    # Every compiled program is installed by guest-build.sh (the builder's guest_build); the agent
    # launcher is a script.
    cp bin/way-agent-run /usr/lib/way-w1/
    install -d -m 755 /usr/share/doc/waylinux
    install -m 644 guest/THIRD-PARTY-NOTICES.tsv /usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv
    install -m 755 guest/audit-check /usr/lib/way-image/
    cp guest/session /usr/lib/way-image/session
    cp guest/agent-request /usr/lib/way-image/agent-request
    # The first-boot setup screen's presenter (guest/way-firstboot-screen.service), read by gjs.
    install -m 644 guest/firstboot-screen.js /usr/lib/way-image/firstboot-screen.js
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
        # Debian's swtpm (0.7) ships no AppArmor profile: the software TPM runs without one there,
        # as Debian ships it, and the image adds none.
        if [ -f /etc/apparmor.d/usr.bin.swtpm ]; then
            fail 'swtpm ships an AppArmor profile on this base: give it the local rule of the default base'
        fi
        echo 'WAY-IMAGE swtpm: no AppArmor profile on the Debian base (as Debian ships it)'
    fi
    # polkitd reads rules as its own account; the private builder umask makes cp
    # create a root-only 0600 file, so the restart authorization never loads.
    install -m 644 guest/50-way-image.rules /etc/polkit-1/rules.d/50-way-image.rules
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
    # ai's one exact request (services/ask/ai.c) goes to an action client, one per image, never
    # a fallback: the agentic image's own (/usr/lib/way-agentic/way-action, ai's built-in
    # default, installed by its package: the payload's agentic/ folder) or, on every other
    # image, the base client, which ai's wrapper names. The wrapper is written whole, as the
    # image check (rule R1, image/packages/action_route.py) requires it byte for byte.
    if [ ! -d agentic ]; then
        install -m 755 guest/way-action /usr/lib/way-image/way-action
        cat > /usr/local/bin/ai <<'WRAPPER'
#!/bin/sh
export WAY_RUNTIME_DIR=${WAY_RUNTIME_DIR:-/run/way-ask}
export WAY_ACTION_CLIENT=/usr/lib/way-image/way-action
exec /usr/lib/way-w1/way-launch ordinary /opt/way-ask/bin/ai "$@"
WRAPPER
    fi
    cat > /usr/lib/way-desktop/ask <<'WRAPPER'
#!/bin/sh
exec /usr/local/bin/ai "$@"
WRAPPER
    chmod 755 /usr/lib/way-desktop/ask
    install -D -m 755 guest/way-system-question /usr/local/lib/way/way-system-question
    install -m 755 guest/way-assist /usr/local/lib/way/way-assist
    install -m 644 guest/way_assist_run.py /usr/local/lib/way/way_assist_run.py
    install -m 644 guest/way_assist_facts.py /usr/local/lib/way/way_assist_facts.py
    install -m 755 guest/way_assist_state.py /usr/local/lib/way/way_assist_state.py
    # The owner's client of the setup service (/usr/local/bin/way-ai-setup) is installed by
    # guest-build.sh; the service itself is the helper in serve mode.
    install -m 644 guest/49-way-ai-setup.rules /etc/polkit-1/rules.d/49-way-ai-setup.rules
    install -m 644 guest/org.waylinux.ai-setup.policy /usr/share/polkit-1/actions/org.waylinux.ai-setup.policy
    cat > /usr/local/bin/way-restart-demo <<'WRAPPER'
#!/bin/sh
echo 'Requesting permission to restart way-w1-harmless. Answer the trusted screen consent card.'
user=$(id -un)
case "$user" in ''|*[!a-z0-9_-]*) exit 2 ;; esac
if [ "$user" = wayuser ]; then
    exec systemctl start way-image-restart.service
fi
exec systemctl start "way-seats-restart@$user.service"
WRAPPER
    install -m 755 guest/way-audit-check /usr/local/bin/way-audit-check
    install -m 755 guest/way-diagnose /usr/local/bin/way-diagnose
    install -m 755 guest/way-pressure /usr/local/bin/way-pressure
    chmod 755 /usr/local/bin/way-restart-demo
    cp -R extension/* /usr/share/gnome-shell/extensions/way-desktop@waylinux/
    glib-compile-schemas /usr/share/gnome-shell/extensions/way-desktop@waylinux/schemas
    # The builder's private umask otherwise leaves the copied files at 0600 and the
    # schema directory at 0700, so the owner's GNOME Shell cannot load the extension.
    chmod -R a+rX /usr/share/gnome-shell/extensions/way-desktop@waylinux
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
    # The brand's packages (own.list, unit way-debbrand1) own the background default and the
    # system's identity (os-release): only while none is declared does this step write the
    # background's own colour (the walk keys on it) and require Debian's os-release.
    own=$(grep -v '^[[:space:]]*#' packages/own.list | grep -c . || :)
    if [ "$own" = 0 ]; then
        cat > /etc/dconf/db/local.d/02-way-background <<'DCONF'
[org/gnome/desktop/background]
picture-options='none'
color-shading-type='solid'
DCONF
    fi
    # Ctrl+Alt+T for GNOME Terminal (the walk's row D3): upstream GNOME 48 has no such shortcut.
    cat > /etc/dconf/db/local.d/03-way-terminal-key <<'DCONF'
[org/gnome/settings-daemon/plugins/media-keys]
custom-keybindings=['/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/way-terminal/']
[org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/way-terminal]
name='Terminal'
command='gnome-terminal'
binding='<Primary><Alt>t'
DCONF
    dconf update
    # The host name and its hosts line, written new (the builder's are never copied in).
    . ./brand/brand.conf
    case "$DEFAULT_HOSTNAME" in ''|*[!a-z0-9-]*) fail 'invalid host name';; esac
    printf '%s\n' "$DEFAULT_HOSTNAME" > /etc/hostname
    printf '127.0.0.1\tlocalhost\n127.0.1.1\t%s\n::1\t\tlocalhost ip6-localhost ip6-loopback\nff02::1\t\tip6-allnodes\nff02::2\t\tip6-allrouters\n' \
        "$DEFAULT_HOSTNAME" > /etc/hosts
    [ "$own" != 0 ] || grep -q '^ID=debian$' /etc/os-release || fail 'os-release is not Debian'"'"'s'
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
    # Debian's GDM unit is gdm.service, gdm3.service its alias (read from the unit files: no
    # service manager runs here to ask).
    [ -f /usr/lib/systemd/system/gdm.service ] &&
        [ "$(readlink /usr/lib/systemd/system/gdm3.service)" = gdm.service ] || fail 'the login manager'"'"'s unit is not gdm.service'
    for unit in gdm serial-getty@ttyS0 getty@tty1; do
        mkdir -p "/etc/systemd/system/$unit.service.d"
        printf '[Unit]\nRequires=way-firstboot.service\nAfter=way-firstboot.service\n' > "/etc/systemd/system/$unit.service.d/way-setup.conf"
    done
    # Debian's GDM reads daemon.conf: no automatic login, the plain GNOME session, Wayland only.
    printf '[daemon]\nAutomaticLoginEnable=false\nDefaultSession=gnome.desktop\nWaylandEnable=true\nXorgEnable=false\n' > /etc/gdm3/daemon.conf
    # The desktop layer's check: it reads the base's desktop account (account.sh) only for the name
    # of the login manager's file, and a fresh root has no such account: the copy run here is
    # given Debian's file instead.
    # The check sources the desktop account (account.sh), which a root without an account has
    # not: of its values the check reads the base and the login manager's file, set here.
    sed 's@^\. /way/payload/account\.sh$@WAY_DIST=debian WAY_GDM_CONF=/etc/gdm3/daemon.conf@' ./wayland-only.sh > /run/way-wayland-only.sh
    grep -qx 'WAY_DIST=debian WAY_GDM_CONF=/etc/gdm3/daemon.conf' /run/way-wayland-only.sh || fail 'the Wayland-only check changed its account line'
    sh /run/way-wayland-only.sh layer > /way/results/wayland-only.log 2>&1 || { cat /way/results/wayland-only.log; fail 'not Wayland only'; }
    rm -f /run/way-wayland-only.sh
}

kernel() {
    [ -d "/usr/lib/modules/$release/kernel" ] || fail 'the builder did not copy the modules in'
    depmod "$release"
    install -m 644 kernel/bzImage "/boot/vmlinuz-$release"
    install -m 644 kernel/config "/boot/config-$release"
    install -m 644 kernel/System.map "/boot/System.map-$release"
    printf 'way_engine\nway_decide\n' > /etc/modules-load.d/way.conf
    # The initrd: initramfs-tools, generic (every module set, no resume device, the root from the
    # command line), reproducible under SOURCE_DATE_EPOCH.
    command -v mkinitramfs > /dev/null && ! command -v dracut > /dev/null || fail 'the initrd tool is not initramfs-tools'
    mkdir -p /etc/initramfs-tools/conf.d
    printf 'MODULES=most\nRESUME=none\n' > /etc/initramfs-tools/conf.d/way-image.conf
    update-initramfs -c -k "$release" > /way/results/initramfs.log 2>&1 || { tail -20 /way/results/initramfs.log; fail 'no initrd'; }
}

finish() {
    ! ls /boot/vmlinuz-* | grep -qv "vmlinuz-$release$" || fail 'a kernel other than ours is installed'
    # No entry of /etc named after a cloud image (image/packages/check.py --base debian too).
    cloudy=$(find /etc -iname '*cloud*' 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -z "$cloudy" ] || fail "entries of a cloud image in /etc: $cloudy"
    passwd -l root
    systemctl mask apt-daily.timer apt-daily-upgrade.timer
    systemctl enable way-firstboot.service way-w1-plane.service way-w1-gate.service wayllm-broker.service \
        way-ask.service way-image-tpm.service way-image-session.service way-w1-harmless.service way-auditlog.service way-sak.service \
        way-ai-setup.socket
    systemctl set-default graphical.target
    install -m 755 guest/ratelimit-window /usr/lib/way-image/ratelimit-window
    [ -f /usr/lib/systemd/system/apparmor.service ] || fail 'no apparmor.service to order the wait before'
    systemctl enable way-ratelimit-window.service
    printf '1\n' > /etc/way/image-version
    cp manifest /etc/way/image-manifest
    rm -f /etc/way/setup /etc/way/setup.new
    # The machine's identity: an empty machine-id (not a first boot under systemd 257: an id is
    # made at each boot of a clone and committed), the D-Bus id its link, no seed, no host key.
    rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed
    mkdir -p /var/lib/dbus
    ln -s /etc/machine-id /var/lib/dbus/machine-id
    truncate -s 0 /etc/machine-id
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
}

case "${1:-}" in
configure) configure ;;
kernel) kernel ;;
finish) finish ;;
*) fail 'usage: root.sh configure | kernel | finish' ;;
esac
