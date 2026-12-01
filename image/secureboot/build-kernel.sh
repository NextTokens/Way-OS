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
# The builder (tools/kernel-builder.sh): the Debian builder guest unless host-development is asked.
. "$WL/tools/kernel-builder.sh"
kernel_builder || exit 2
. "$WL/image/secureboot/keys.sh"
case "${1:-}" in
--scope)
    scratch=$(secureboot_scratch)
    # The default scratch of the selected base, as keys.sh's secureboot_scratch names it.
    default=$WL/local/tmp/way-secureboot-debian
    default=$(CDPATH= cd -P -- "$default" 2>/dev/null && pwd -P) || default=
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
# Owner decision 10: on Debian (the default) the variant is built in the builder guest and its
# modules signed there. Called directly, an unset WL_KERNEL_BUILDER means guest; tools/kernel-variant.sh
# names the output by it, so a variant build it started with another value is refused below.
case "${WL_INSTANCE_DIST:-debian}" in
debian)
    case "${WL_KERNEL_BUILDER:-}" in
    guest) ;;
    '') [ "${WL_KERNEL_VARIANT_BUILD:-0}" = 1 ] || export WL_KERNEL_BUILDER=guest ;;
    *) echo "way-secureboot: on Debian the secureboot kernel is built and its modules signed in the builder guest; WL_KERNEL_BUILDER=$WL_KERNEL_BUILDER is refused" >&2
       exit 2 ;;
    esac
    if [ "${WL_KERNEL_VARIANT_BUILD:-0}" = 1 ] && [ "${WL_KERNEL_BUILDER:-}" != guest ]; then
        echo 'way-secureboot: on Debian the secureboot kernel is built and its modules signed in the builder guest: run with WL_KERNEL_BUILDER=guest (and WL_KERNEL_GUEST_BOOT); a host build would sign them here' >&2
        exit 2
    fi ;;
ubuntu)
    echo 'way-secureboot: WL_INSTANCE_DIST=ubuntu is the retired earlier base' >&2
    exit 2 ;;
*)
    echo "way-secureboot: unsupported base $WL_INSTANCE_DIST; only debian" >&2
    exit 2 ;;
esac
if [ "${WL_KERNEL_VARIANT_BUILD:-0}" != 1 ]; then
    if [ -n "${WL_KERNEL_OUT:-}" ]; then
        exec sh tools/kernel-variant.sh --into "$WL_KERNEL_OUT" secureboot
    fi
    exec sh tools/kernel-variant.sh secureboot
fi
# The modules' signers are read with modinfo (module-signer.sh): a machine without it stops here,
# before the build, not after it with every module read as unsigned.
. "$WL/image/secureboot/module-signer.sh"
module_signer_ready
# A guest build boots the builder guest with WL_KERNEL_GUEST_BOOT, a kernel output the runner holds:
# kernel outputs are held before the keys (tools/kernel-out.sh), so it is held here first.
if [ "$WL_KERNEL_BUILDER" = guest ]; then
    . "$WL/tools/kernel-out.sh"
    # Unset: the pinned Debian image's own kernel, as tools/build-kernel-guest.sh takes it.
    if [ -z "${WL_KERNEL_GUEST_BOOT:-}" ]; then
        WL_KERNEL_GUEST_BOOT=$(sh "$WL/tools/instance/debian/image-kernel.sh")
        export WL_KERNEL_GUEST_BOOT
    fi
    kernel_hold "${WL_KERNEL_GUEST_BOOT:?WL_KERNEL_GUEST_BOOT names the kernel the builder guest boots}"
fi
secureboot_keys
export TMPDIR=$(secureboot_scratch)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
: "${WL_KERNEL_OUT:?}"
export WL_JOBS=${WL_JOBS:-8}
mkdir -p "$WL_KERNEL_OUT"
# The variant's fragments are named in kernel/variants.conf; the signing key is this scratch's.
WL_KERNEL_FRAGMENTS="$(sh tools/kernel-variant.sh --fragments secureboot) $TMPDIR/signing.config"
export WL_KERNEL_FRAGMENTS
if [ "$WL_KERNEL_BUILDER" = guest ]; then
    # The guest build signs every module itself (tools/build-kernel-guest.sh, sign/): the key goes
    # to it on the run's payload disk, never into this output; nothing is signed here afterwards.
    export WL_KERNEL_GUEST_MODULE_KEY=$TMPDIR/keys/project.key WL_KERNEL_GUEST_MODULE_CERT=$TMPDIR/keys/project.crt
    sh tools/build-kernel.sh dev
    WL_KERNEL_REQUIRE_GUEST_BOOT=1 sh tools/kernel-guest-verify.sh --guest "$WL_KERNEL_OUT"
    cert=$(sha256sum < "$TMPDIR/keys/project.crt" | cut -d ' ' -f 1)
    grep -q "^module-signing guest modules=[0-9]* cert=$cert sign-file=[0-9a-f]\{64\}$" "$WL_KERNEL_OUT/.way-guest-built" || {
        echo 'way-secureboot: the guest-built kernel does not record its modules signed in the guest with this certificate' >&2; exit 1; }
    while read -r obj; do
        module_signed "$WL_KERNEL_OUT/${obj%.o}.ko" 'Way ephemeral project'
    done < "$WL_KERNEL_OUT/modules.order"
    . "$WL/tools/toolroot-select.sh"
    toolroot_select && toolroot_python_prepare || exit 1
    toolroot_python_core --site tools/key-absent.py "$TMPDIR/keys/project.key" "$WL_KERNEL_OUT"
    rm -f "$WL/local/build/instance/modules-$(basename "$WL_KERNEL_OUT").img"
    echo "way-secureboot: kernel built and every module signed in the guest ($(grep '^module-signing ' "$WL_KERNEL_OUT/.way-guest-built"))"
    exit 0
fi
cp "$TMPDIR/keys/module.pem" "$WL_KERNEL_OUT/way-module-signing.pem"
chmod 600 "$WL_KERNEL_OUT/way-module-signing.pem"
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
    module_signed "$ko" 'Way ephemeral project'
done < "$WL_KERNEL_OUT/modules.order"
rm -f "$WL/local/build/instance/modules-$(basename "$WL_KERNEL_OUT").img"
echo 'way-secureboot: kernel and all module signatures ready'
