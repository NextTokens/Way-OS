#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build only against private test keys and private virtual firmware files.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
XDG_RUNTIME_DIR=/run/user/"$(id -u)"
export XDG_RUNTIME_DIR
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
export WL_SECUREBOOT_SCRATCH="${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-releasekeys/build}"
export TMPDIR="$WL_SECUREBOOT_SCRATCH"
export WL_KERNEL_SRC="$WL/.worktrees/way-releasekeys"
export WL_KERNEL_OUT="$WL/local/build/kernel-way-releasekeys"
export WL_SECUREBOOT_OUT="$WL/local/build/way-releasekeys"
export WL_INSTANCE_RESULTS_SIZE=4096M
export WL_JOBS=8
df -h .
[ "$(df -P . | awk 'NR == 2 {gsub(/%/, "", $5); print $5}')" -le 85 ] || {
    echo 'drive above 85%; stopping' >&2; exit 1;
}
mkdir -p "$WL_SECUREBOOT_SCRATCH" "$WL_SECUREBOOT_OUT" "$WL_KERNEL_OUT"
retire_keys() {
    for key in "$WL_SECUREBOOT_SCRATCH/release/"*.key \
        "$WL_SECUREBOOT_SCRATCH/release/module.pem" \
        "$WL_SECUREBOOT_SCRATCH/keys/"*.key \
        "$WL_SECUREBOOT_SCRATCH/keys/module.pem"; do
        [ ! -f "$key" ] || rm -f "$key"
    done
}
cleanup() {
    rm -f "$WL_KERNEL_OUT/way-module-signing.pem"
    [ "${WL_RELEASE_KEEP_TEST_KEYS:-0}" = 1 ] || retire_keys
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
if [ -d "$WL_SECUREBOOT_SCRATCH/release" ] && [ ! -e "$WL_SECUREBOOT_SCRATCH/release/root.key" ]; then
    echo 'test keys were retired; choose a fresh WL_SECUREBOOT_SCRATCH under local/tmp/way-releasekeys' >&2
    exit 1
fi
sh image/secureboot/prepare.sh
[ -e "$WL_SECUREBOOT_SCRATCH/release/root.key" ] || \
    python3 tools/release/release.py init "$WL_SECUREBOOT_SCRATCH/release"
[ -e "$WL_SECUREBOOT_SCRATCH/release/kernel-next.key" ] || \
    python3 tools/release/release.py issue "$WL_SECUREBOOT_SCRATCH/release" kernel-next
# Kbuild needs a key path in its output tree. A symlink keeps the key bytes in
# unit scratch; remove even the symlink after a failed build.
ln -sfn "$WL_SECUREBOOT_SCRATCH/release/module.pem" "$WL_KERNEL_OUT/way-module-signing.pem"
printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$WL_SECUREBOOT_SCRATCH/signing.config"
export WL_KERNEL_FRAGMENTS="$WL/kernel/configs/instance.config $WL/image/secureboot/kernel.config $WL/kernel/configs/way-sak.config $WL_SECUREBOOT_SCRATCH/signing.config"
df -h .
[ "$(df -P . | awk 'NR == 2 {gsub(/%/, "", $5); print $5}')" -le 85 ] || exit 1
sh tools/build-kernel.sh dev
module_index=0
while read -r obj; do
    ko=$WL_KERNEL_OUT/${obj%.o}.ko
    python3 - "$ko" <<'PY'
from pathlib import Path
import struct, sys
p = Path(sys.argv[1])
data = p.read_bytes()
marker = b'~Module signature appended~\n'
while data.endswith(marker):
    length = struct.unpack('>I', data[-len(marker)-4:-len(marker)])[0]
    assert 0 < length < len(data)-len(marker)-12
    data = data[:-len(marker)-12-length]
p.write_bytes(data)
PY
    module_index=$((module_index + 1))
    manifest="$WL_SECUREBOOT_SCRATCH/module-$module_index.manifest"
    rm -f "$manifest" "$manifest.sig"
    python3 tools/release/release.py manifest-create "$WL_SECUREBOOT_SCRATCH/release" "$manifest" "$ko"
    python3 tools/release/release.py sign-module "$WL_SECUREBOOT_SCRATCH/release" \
        "$WL_KERNEL_OUT/scripts/sign-file" "$ko" --manifest "$manifest"
done < "$WL_KERNEL_OUT/modules.order"
rm -f "$WL/local/build/instance/modules-$(basename "$WL_KERNEL_OUT").img"
# The image builder signs only with its own disposable staging identity. Its
# signatures are replaced after the release signer checks each input manifest.
project_public=$(openssl pkey -in "$WL_SECUREBOOT_SCRATCH/keys/project.key" -pubout -outform DER | sha256sum | cut -d' ' -f1)
for release_key in "$WL_SECUREBOOT_SCRATCH/release/"*.key; do
    release_public=$(openssl pkey -in "$release_key" -pubout -outform DER | sha256sum | cut -d' ' -f1)
    [ "$project_public" != "$release_public" ] || {
        echo 'staging project key equals a release key' >&2; exit 1;
    }
done
df -h .
[ "$(df -P . | awk 'NR == 2 {gsub(/%/, "", $5); print $5}')" -le 85 ] || exit 1
sh image/secureboot/build.sh
PYTHONPATH=$WL_SECUREBOOT_SCRATCH/tools/usr/lib/python3/dist-packages \
    python3 "$WL_SECUREBOOT_SCRATCH/tools/usr/bin/virt-fw-vars" \
    -i "$WL_SECUREBOOT_SCRATCH/firmware/blank.fd" \
    --set-pk 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/keys/pk.crt" \
    --add-kek 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/keys/kek.crt" \
    --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/release/boot.crt" \
    --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/release/kernel.crt" \
    --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/release/kernel-next.crt" \
    --sb -o "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd"
python3 tools/release/resign-image.py "$WL_SECUREBOOT_OUT/way-test.qcow2" \
    "$WL_SECUREBOOT_SCRATCH/release" "$WL_SECUREBOOT_OUT/way-release.qcow2"
python3 tools/release/resign-image.py verify "$WL_SECUREBOOT_OUT/way-release.qcow2" \
    "$WL_SECUREBOOT_SCRATCH/release" "$WL_SECUREBOOT_SCRATCH/keys/project.crt"
echo 'way-releasekeys: test image signed with separate boot and kernel subkeys'
