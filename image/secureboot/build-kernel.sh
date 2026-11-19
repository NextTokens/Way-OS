#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build script of the secureboot variant (kernel/variants.conf), run by tools/kernel-variant.sh
# holding the output's lock exclusively. Its modules are signed with the project key of the
# Secure Boot scratch WL_SECUREBOOT_SCRATCH, held (keys.sh) for the whole build.
#   --scope  the output name's suffix: empty for the default scratch, else a hash of its path,
#            so scratches with different keys never re-sign one output under each other
#   --stamp  the signing material the build carries, for the variant's stamp
# Run directly, it asks tools/kernel-variant.sh for the variant (into WL_KERNEL_OUT if set).
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
. "$WL/image/secureboot/keys.sh"
case "${1:-}" in
--scope)
    scratch=$(secureboot_scratch)
    default=$(CDPATH= cd -P -- "$WL/local/tmp/way-secureboot" 2>/dev/null && pwd -P) || default=
    [ "$scratch" = "$default" ] ||
        printf '%s' "$scratch" | sha256sum | cut -c1-8
    exit 0 ;;
--stamp)
    secureboot_keys
    scratch=$(secureboot_scratch)
    for file in keys/project.crt keys/module.pem signing.config; do
        echo "secureboot=$file $(sha256sum < "$scratch/$file" | cut -c1-64)"
    done
    exit 0 ;;
'') ;;
*) echo "build-kernel: usage: build-kernel.sh [--scope|--stamp]" >&2; exit 2 ;;
esac
if [ "${WL_KERNEL_VARIANT_BUILD:-0}" != 1 ]; then
    if [ -n "${WL_KERNEL_OUT:-}" ]; then
        exec sh tools/kernel-variant.sh --into "$WL_KERNEL_OUT" secureboot
    fi
    exec sh tools/kernel-variant.sh secureboot
fi
secureboot_keys
export TMPDIR=$(secureboot_scratch)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
: "${WL_KERNEL_OUT:?}"
export WL_JOBS=${WL_JOBS:-8}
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
