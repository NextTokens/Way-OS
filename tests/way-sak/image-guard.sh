#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the image guard against real bzImages with a misleading good .config.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-sak}
mkdir -p "$TMPDIR"
# Defaults: the image variant (secure attention built in), the instance variant
# (none) and the sak test variant (uinput), each held while the guard reads it.
. "$WL/tools/kernel-out.sh"
WL_KERNEL_OUT=${WL_IMAGE_KERNEL_OUT:-${WL_KERNEL_OUT:-}}
kernel_out image
good=$WL_KERNEL_OUT
WL_KERNEL_OUT=${WL_NO_SAK_KERNEL_OUT:-}
kernel_out instance
no_sak=$WL_KERNEL_OUT
WL_KERNEL_OUT=${WL_UINPUT_KERNEL_OUT:-}
kernel_out sak
uinput=$WL_KERNEL_OUT
WL_KERNEL_OUT=$good
export WL_KERNEL_OUT
scratch=$TMPDIR/image-guard-r3
mkdir -p "$scratch"
# The packed configuration as image/build.sh reads it (no temporary files in the host's /tmp).
python3 tools/product-kernel.py --extract "$good/arch/x86/boot/bzImage" 'image kernel' > "$scratch/good.config"
cmp "$good/.config" "$scratch/good.config"
grep -qx 'CONFIG_WAY_SAK=y' "$scratch/good.config"
if grep -Eq '^CONFIG_INPUT_UINPUT=[ym]$' "$scratch/good.config"; then
    echo 'image guard fixture has test-only uinput' >&2; exit 1
fi
check_refusal() {
    case_name=$1
    source=$2
    expected=$3
    fixture=$scratch/$case_name
    # The image builder takes only a guest build (tools/kernel-guest-verify.sh --boot refuses a
    # folder made on this machine in every mode, before the checks this guard asserts). The
    # fixture: the good .config, the source's real bzImage and the good System.map and release, as
    # copies in a fresh folder (a guest output holds no link), shaped as a guest build's output
    # (tests/way-tools/standin-kernel.sh); so it is the packed-kernel check that refuses it. The
    # builder is the default one, the guest.
    rm -rf "${fixture:?}/kernel"
    mkdir -p "$fixture/kernel/arch/x86/boot" "$fixture/kernel/include/config" "$fixture/scratch" "$fixture/out"
    cp "$good/.config" "$fixture/kernel/.config"
    cp "$source/arch/x86/boot/bzImage" "$fixture/kernel/arch/x86/boot/bzImage"
    cp "$good/System.map" "$fixture/kernel/System.map"
    cp "$good/include/config/kernel.release" "$fixture/kernel/include/config/kernel.release"
    WL="$WL" sh "$WL/tests/way-tools/standin-kernel.sh" "$fixture/kernel"
    if env -u WL_KERNEL_BUILDER WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux} WL_KERNEL_OUT="$fixture/kernel" \
       WL_IMAGE_SCRATCH="$fixture/scratch" WL_IMAGE_OUT="$fixture/out" \
       sh image/build.sh --stage-only > "$fixture/result.log" 2>&1; then
        echo "image guard accepted $case_name kernel" >&2; exit 1
    fi
    grep -Fq "$expected" "$fixture/result.log" || {
        cat "$fixture/result.log" >&2; exit 1;
    }
    printf 'way-image packed kernel %s: refused\n' "$case_name"
}
check_refusal no-sak "$no_sak" 'packed kernel lacks built-in secure attention'
check_refusal uinput "$uinput" 'CONFIG_INPUT_UINPUT: wanted not set, found y'
