#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-secureboot}
export WL_JOBS=8
# Keys can be retired from a scratch that still has its fragment: prepare again then.
[ -f "$TMPDIR/signing.config" ] && [ -f "$TMPDIR/keys/module.pem" ] || sh image/secureboot/prepare.sh
printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$TMPDIR/signing.config"
mkdir -p "$WL_KERNEL_OUT"
cp "$TMPDIR/keys/module.pem" "$WL_KERNEL_OUT/way-module-signing.pem"
chmod 600 "$WL_KERNEL_OUT/way-module-signing.pem"
# The variant's fragments are named in kernel/variants.conf; the signing key is this scratch's.
WL_KERNEL_FRAGMENTS="$(sh tools/kernel-variant.sh --fragments secureboot) $TMPDIR/signing.config"
export WL_KERNEL_FRAGMENTS
sh tools/build-kernel.sh dev
# The instance packer copies build outputs, rather than modules_install output.
# Sign every module in that source set, including those omitted from the image.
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
    "$WL_KERNEL_OUT/scripts/sign-file" sha256 "$TMPDIR/keys/project.key" "$TMPDIR/keys/project.crt" "$ko"
    [ "$(modinfo -F signer "$ko")" = 'Way ephemeral project' ]
done < "$WL_KERNEL_OUT/modules.order"
rm -f "$WL/local/build/instance/modules-$(basename "$WL_KERNEL_OUT").img"
echo 'way-secureboot: kernel and all module signatures ready'
