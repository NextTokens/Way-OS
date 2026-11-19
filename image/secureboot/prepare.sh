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
# Keys and templates are written holding the scratch's keys.lock exclusively, and every file
# lands by rename. secureboot_keys (keys.sh) holds the lock shared while they are used and
# takes it exclusively before it runs this script (WL_SECUREBOOT_KEYS_LOCKED=1).
scratch=$(cd "$TMPDIR" && pwd)
if [ "${WL_SECUREBOOT_KEYS_LOCKED:-0}" != 1 ]; then
    case ":${WL_SECUREBOOT_KEYS_HELD:-}:" in
    *":$scratch:"*) echo "prepare: $scratch is in use by this run; keys are not rewritten under it" >&2
                    exit 2 ;;
    esac
    exec 3>>"$TMPDIR/keys.lock"
    flock -x 3
fi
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
    [ -s "$TMPDIR/keys/$name.key" ] && [ -s "$TMPDIR/keys/$name.crt" ] && continue
    openssl req -newkey rsa:3072 -nodes -x509 -sha256 -days 7 \
        -subj "/CN=Way ephemeral $name/" \
        -keyout "$TMPDIR/keys/$name.key.new" -out "$TMPDIR/keys/$name.crt.new" 2>/dev/null
    mv "$TMPDIR/keys/$name.crt.new" "$TMPDIR/keys/$name.crt"
    mv "$TMPDIR/keys/$name.key.new" "$TMPDIR/keys/$name.key"
done
cat "$TMPDIR/keys/project.key" "$TMPDIR/keys/project.crt" > "$TMPDIR/keys/module.pem.new"
mv "$TMPDIR/keys/module.pem.new" "$TMPDIR/keys/module.pem"
printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$TMPDIR/signing.config.new"
mv "$TMPDIR/signing.config.new" "$TMPDIR/signing.config"
cp /usr/share/OVMF/OVMF_CODE_4M.secboot.fd "$TMPDIR/firmware/code.fd.new"
mv "$TMPDIR/firmware/code.fd.new" "$TMPDIR/firmware/code.fd"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$TMPDIR/firmware/blank.fd.new"
mv "$TMPDIR/firmware/blank.fd.new" "$TMPDIR/firmware/blank.fd"
guid=9ee20b23-c64d-4cdb-a0b1-6db8c8510aad
python3 "$TOOLS/usr/bin/virt-fw-vars" -i "$TMPDIR/firmware/blank.fd" \
    --set-pk "$guid" "$TMPDIR/keys/pk.crt" \
    --add-kek "$guid" "$TMPDIR/keys/kek.crt" \
    --add-db "$guid" "$TMPDIR/keys/project.crt" --sb \
    $(sh "$WL/image/secureboot/boot-entries.sh") \
    -o "$TMPDIR/firmware/enrolled.fd.new" \
    --output-json "$TMPDIR/firmware/enrolled.json.new"
mv "$TMPDIR/firmware/enrolled.json.new" "$TMPDIR/firmware/enrolled.json"
mv "$TMPDIR/firmware/enrolled.fd.new" "$TMPDIR/firmware/enrolled.fd"
# Which boot entries the template carries: a template made before them is made again.
sh "$WL/image/secureboot/boot-entries.sh" --stamp > "$TMPDIR/firmware/boot-entries.new"
mv "$TMPDIR/firmware/boot-entries.new" "$TMPDIR/firmware/boot-entries"
# A private emulator executable keeps all of its state and sockets in unit
# scratch; no host TPM device or privileged daemon is opened.
cp /usr/bin/swtpm "$TMPDIR/tools/swtpm.new"
mv "$TMPDIR/tools/swtpm.new" "$TMPDIR/tools/swtpm"
echo 'way-secureboot: fresh guest variable template and test signing material ready'
