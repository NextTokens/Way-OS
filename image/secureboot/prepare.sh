#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Files only. No firmware utility here ever targets the running machine.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot}
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR/tools/debs" "$TMPDIR/keys" "$TMPDIR/firmware"
chmod 700 "$TMPDIR/keys"
exec 8>"$TMPDIR/prepare.lock"
flock -n 8
TOOLS=$TMPDIR/tools
if [ ! -f "$TOOLS/usr/bin/virt-fw-vars" ]; then
    (cd "$TOOLS/debs" && apt-get download python3-virt-firmware python3-pefile python3-cryptography)
    for deb in "$TOOLS"/debs/*.deb; do dpkg-deb -x "$deb" "$TOOLS"; done
fi
export PYTHONPATH=$TOOLS/usr/lib/python3/dist-packages
# Keep keys for this test build together. Remove the scratch directory to rotate
# all of them, then rebuild the kernel, modules, image and variable template.
umask 077
for name in pk kek project rogue model; do
    [ ! -f "$TMPDIR/keys/$name.key" ] || continue
    openssl req -newkey rsa:3072 -nodes -x509 -sha256 -days 7 \
        -subj "/CN=Way ephemeral $name/" \
        -keyout "$TMPDIR/keys/$name.key" -out "$TMPDIR/keys/$name.crt" 2>/dev/null
done
cat "$TMPDIR/keys/project.key" "$TMPDIR/keys/project.crt" > "$TMPDIR/keys/module.pem"
printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$TMPDIR/signing.config"
cp /usr/share/OVMF/OVMF_CODE_4M.secboot.fd "$TMPDIR/firmware/code.fd"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$TMPDIR/firmware/blank.fd"
guid=9ee20b23-c64d-4cdb-a0b1-6db8c8510aad
python3 "$TOOLS/usr/bin/virt-fw-vars" -i "$TMPDIR/firmware/blank.fd" \
    --set-pk "$guid" "$TMPDIR/keys/pk.crt" \
    --add-kek "$guid" "$TMPDIR/keys/kek.crt" \
    --add-db "$guid" "$TMPDIR/keys/project.crt" --sb \
    -o "$TMPDIR/firmware/enrolled.fd" \
    --output-json "$TMPDIR/firmware/enrolled.json"
# A private emulator executable keeps all of its state and sockets in unit
# scratch; no host TPM device or privileged daemon is opened.
cp /usr/bin/swtpm "$TMPDIR/tools/swtpm"
echo 'way-secureboot: fresh guest variable template and test signing material ready'
