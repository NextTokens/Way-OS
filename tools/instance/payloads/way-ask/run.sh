#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Installed and executed only by the project's instance payload runner.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && [ -d /way/results ] || {
    echo 'way-ask: this payload must run inside the instance' >&2; exit 2;
}
if ! command -v pkexec >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update > /way/results/pkexec-apt-update.log 2>&1
    apt-get install -y --no-install-recommends pkexec > /way/results/pkexec-apt-install.log 2>&1
fi
command -v pkexec >/dev/null 2>&1
install -d /opt/way-ask/bin /opt/way-ask/lib /usr/lib/way-image /etc/wayllm/providers.d \
    /usr/local/bin /etc/sysusers.d /etc/polkit-1/rules.d
cp /way/payload/bin/* /opt/way-ask/bin/
cp /way/payload/lib/* /opt/way-ask/lib/
chmod 755 /opt/way-ask/bin/* /opt/way-ask/lib/*
printf 'u way-ask - "Way provider broker" /nonexistent\nu way-ask-route - "Way answer route" /nonexistent\nu way-agent - "Way agent" /nonexistent\nu way-system-agent - "Way system agent" /nonexistent\nu way-second - "Second test user" /nonexistent\n' > /etc/sysusers.d/way-ask.conf
systemd-sysusers /etc/sysusers.d/way-ask.conf
cp /way/payload/bin/way-ai-setup /usr/lib/way-image/way-ai-setup
cp /way/payload/way-ai-setup-wrapper.sh /usr/local/bin/way-ai-setup
chmod 755 /usr/local/bin/way-ai-setup /usr/lib/way-image/way-ai-setup
cp /way/payload/49-way-ai-setup.rules /etc/polkit-1/rules.d/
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
systemctl start wayllm-broker.service way-ask.service
sh /way/payload/test.sh
