#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Installed and executed only by the project's instance payload runner.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && [ -d /way/results ] || {
    echo 'way-ask: this payload must run inside the instance' >&2; exit 2;
}
install -d /opt/way-ask/bin /opt/way-ask/lib /usr/lib/way-image /usr/lib/way-w1 /etc/wayllm/providers.d \
    /usr/local/bin /etc/sysusers.d /etc/polkit-1/rules.d /usr/share/polkit-1/actions /etc/way
cp /way/payload/bin/* /opt/way-ask/bin/
cp /way/payload/lib/* /opt/way-ask/lib/
chmod 755 /opt/way-ask/bin/* /opt/way-ask/lib/*
printf 'u way-ask - "Way provider broker" /nonexistent\nu way-ask-route - "Way answer route" /nonexistent\nu way-agent - "Way agent" /nonexistent\nu way-system-agent - "Way system agent" /nonexistent\nu way-second - "Second test user" /nonexistent\n' > /etc/sysusers.d/way-ask.conf
systemd-sysusers /etc/sysusers.d/way-ask.conf
# The image has no pkexec (refused.list; its builder purges it); the instance's base, the cloud
# image under the desktop layer, carries it, and its update notifier and manager depend on it
# (both refused in the image too). Purged here with what depends on it, offline (a removal
# fetches nothing), so the suite runs as on the image; the removed packages are in the results.
if dpkg-query -W -f='${Status}' pkexec 2>/dev/null | grep -q 'install ok installed'; then
    WAY_DIST=debian
    if [ -f /way/payload/.way-base ]; then
        . /way/payload/.way-base
        WAY_DIST=$WL_INSTANCE_DIST
    fi
    if [ "$WAY_DIST" = debian ]; then
        sh /way/payload/.way-apt-snapshot.sh --recheck ask-purge || exit 1
    fi
    DEBIAN_FRONTEND=noninteractive apt-get -y purge pkexec > /way/results/pkexec-purge.log 2>&1 ||
        { cat /way/results/pkexec-purge.log; exit 1; }
    echo "WAY-ASK pkexec of the instance base purged with: $(sed -n 's/^Purg \([^ ]*\).*/\1/p; s/^Removing \([^ ]*\) .*/\1/p' /way/results/pkexec-purge.log | sort -u | tr '\n' ' ')"
fi
# The setup service as image/debian/root.sh installs it: helper, client, launcher, units, polkit
# action and rule, the broker's key folder and the root-only lock folder. The owner account
# with its own group, as first boot makes it.
install -m 755 /way/payload/bin/way-ai-setup /usr/lib/way-image/way-ai-setup
install -m 755 /way/payload/bin/way-ai-setup-client /usr/local/bin/way-ai-setup
install -m 755 /way/payload/bin/way-launch /usr/lib/way-w1/way-launch
install -m 644 /way/payload/49-way-ai-setup.rules /etc/polkit-1/rules.d/
install -m 644 /way/payload/org.waylinux.ai-setup.policy /usr/share/polkit-1/actions/
install -d -m 0700 -o way-ask -g way-ask /etc/wayllm/keys
printf 'd /run/way-ai-setup 0700 root root -\n' > /etc/tmpfiles.d/way-ai-setup.conf
systemd-tmpfiles --create /etc/tmpfiles.d/way-ai-setup.conf
id wayuser >/dev/null 2>&1 || useradd --create-home --user-group --shell /bin/bash wayuser
printf 'ai=enabled\nagents=enabled\n' > /etc/way/setup
cp /way/payload/way-ai-setup.socket /way/payload/way-ai-setup@.service /etc/systemd/system/
# The socket is ordered after the image's first boot, which an instance does not have: a stand-in.
printf '[Unit]\nDescription=Instance stand-in for the image first boot\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n' \
    > /etc/systemd/system/way-firstboot.service
for name in wayllm-broker way-askd ai; do
    cat > "/usr/local/bin/$name" <<WRAPPER
#!/bin/sh
export WAY_RUNTIME_DIR=\${WAY_RUNTIME_DIR:-/run/way-ask}
exec /opt/way-ask/lib/ld-linux-x86-64.so.2 --library-path /opt/way-ask/lib /opt/way-ask/bin/$name "\$@"
WRAPPER
    chmod 755 "/usr/local/bin/$name"
done
cp /way/payload/*.service /etc/systemd/system/
mkdir -p /etc/systemd/system/wayllm-broker.service.d
cat > /etc/systemd/system/wayllm-broker.service.d/test-ca.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/bin/wayllm-broker --config /etc/wayllm/providers.d --keys /etc/wayllm/keys --ca-file /way/payload/ca.pem
UNIT
systemctl daemon-reload
systemctl start wayllm-broker.service way-ask.service way-ai-setup.socket
sh /way/payload/test.sh
