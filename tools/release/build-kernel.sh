#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build script of the release variant (kernel/variants.conf). tools/kernel-variant.sh runs it
# for tools/release/build-test-image.sh, which owns the output exclusively for its whole run
# (kernel_own in tools/kernel-out.sh), so nothing else uses the kernel while it is built and
# its modules are signed. Kbuild is given the release module certificate and nothing else: it
# builds the public half into the kernel and could not sign a module if it were asked to. The
# modules are signed here by the release gate, against one reviewed manifest.
#   --scope  nothing: the release build always names its output (WL_KERNEL_OUT)
#   --stamp  always-build: the gate's signatures depend on the scratch's release keys and its
#            manifest, which no stamp describes, so each request builds (incrementally) and
#            signs again
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
# The builder (tools/kernel-builder.sh): the Debian builder guest unless host-development is asked.
. "$WL/tools/kernel-builder.sh"
kernel_builder || exit 2
case "${1:-}" in
--scope) exit 0 ;;
--stamp) echo always-build; exit 0 ;;
'') ;;
*) echo 'release build-kernel: usage: build-kernel.sh [--scope|--stamp]' >&2; exit 2 ;;
esac
[ "${WL_KERNEL_VARIANT_BUILD:-0}" = 1 ] || {
    echo 'release build-kernel: run by tools/kernel-variant.sh (tools/release/build-test-image.sh)' >&2
    exit 2
}
. tools/release/common.sh
: "${WL_KERNEL_OUT:?}"
# Owner decision 10: on Debian the release kernel is built in the builder guest and its modules
# signed there; a host build (the gate signing the modules here) is refused, also when this script
# is reached without tools/release/build-test-image.sh.
if [ "${WL_INSTANCE_DIST:-debian}" = debian ] && [ "${WL_KERNEL_BUILDER:-}" != guest ]; then
    echo "way-release: on Debian the release kernel is built and its modules signed in the builder guest: run with WL_KERNEL_BUILDER=guest (WL_KERNEL_BUILDER=${WL_KERNEL_BUILDER:-unset} is refused)" >&2
    exit 2
fi
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
release=$WL_SECUREBOOT_SCRATCH/release
gate=$WL_SECUREBOOT_SCRATCH/gate
tool="toolroot_python --site tools/release/release.py"
[ -f "$release/module.crt" ] || { echo 'release build-kernel: no release module certificate' >&2; exit 1; }
# Checked before Kbuild reads it, not only after: the file it is given holds a certificate alone.
if [ -L "$release/module.crt" ] || grep -q 'PRIVATE KEY' "$release/module.crt"; then
    echo 'way-release: module.crt is a link or holds a private key; the kernel build is given a certificate only' >&2
    exit 1
fi
echo 'way-release: before the kernel build: module.crt is a regular file holding no private key'
mkdir -p "$WL_KERNEL_OUT" "$gate"
if [ "$WL_KERNEL_BUILDER" = guest ]; then
    # The guest build signs every module itself with the release module key (tools/build-kernel-guest.sh,
    # sign/): the key travels on the run's payload disk only, the certificate is the build's input;
    # nothing is copied into this output before the build and nothing is signed here afterwards.
    printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$WL_SECUREBOOT_SCRATCH/signing.config.new"
    mv "$WL_SECUREBOOT_SCRATCH/signing.config.new" "$WL_SECUREBOOT_SCRATCH/signing.config"
    WL_KERNEL_FRAGMENTS="$(sh tools/kernel-variant.sh --fragments release) $WL_SECUREBOOT_SCRATCH/signing.config"
    export WL_KERNEL_FRAGMENTS WL_KERNEL_GUEST_MODULE_KEY=$release/module.key WL_KERNEL_GUEST_MODULE_CERT=$release/module.crt
    release_space
    sh tools/build-kernel.sh dev
    WL_KERNEL_REQUIRE_GUEST_BOOT=1 sh tools/kernel-guest-verify.sh --guest "$WL_KERNEL_OUT"
    cert=$(sha256sum < "$release/module.crt" | cut -d ' ' -f 1)
    grep -q "^module-signing guest modules=[0-9]* cert=$cert sign-file=[0-9a-f]\{64\}$" "$WL_KERNEL_OUT/.way-guest-built" || {
        echo 'way-release: the guest-built kernel does not record its modules signed in the guest with the release module certificate' >&2; exit 1; }
    toolroot_python_core --site tools/key-absent.py "$release/module.key" "$WL_KERNEL_OUT"
    # The gate's manifest and record of these modules are made in the release guest step
    # (tools/release/guest-release-run.sh, release.py record-guest-modules), not on this machine.
    rm -f "$gate"/*.manifest "$gate"/*.manifest.sig "$gate"/*.manifest.signed "$gate"/*.efi
    kout_base=$(basename -- "$WL_KERNEL_OUT" && echo .)
    kout_base=${kout_base%?}; kout_base=${kout_base%?}
    rm -f "$WL/local/build/instance/modules-$kout_base.img"
    echo "way-release: kernel built and every module signed in the guest ($(grep '^module-signing ' "$WL_KERNEL_OUT/.way-guest-built")); the gate's manifest and record are made in the release guest"
    exit 0
fi
# The file is replaced only when it differs, so an unchanged certificate does not
# relink the kernel.
rm -f "$WL_KERNEL_OUT/certs/signing_key.pem"
if [ -L "$WL_KERNEL_OUT/way-module-signing.pem" ] ||
   ! cmp -s "$release/module.crt" "$WL_KERNEL_OUT/way-module-signing.pem"; then
    rm -f "$WL_KERNEL_OUT/way-module-signing.pem"
    cp "$release/module.crt" "$WL_KERNEL_OUT/way-module-signing.pem"
fi
printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$WL_SECUREBOOT_SCRATCH/signing.config.new"
mv "$WL_SECUREBOOT_SCRATCH/signing.config.new" "$WL_SECUREBOOT_SCRATCH/signing.config"
WL_KERNEL_FRAGMENTS="$(sh tools/kernel-variant.sh --fragments release) $WL_SECUREBOOT_SCRATCH/signing.config"
export WL_KERNEL_FRAGMENTS
release_space
sh tools/build-kernel.sh dev
if grep -q 'PRIVATE KEY' "$WL_KERNEL_OUT/way-module-signing.pem" ||
   [ -e "$WL_KERNEL_OUT/certs/signing_key.pem" ]; then
    echo 'way-release: a private key reached the kernel build folder' >&2; exit 1
fi
# A reused build folder still has the modules an earlier run signed, and a
# resumed scratch the records of an earlier image.
rm -f "$gate"/*.manifest "$gate"/*.manifest.sig "$gate"/*.manifest.signed "$gate"/*.efi
modules=
while read -r obj; do
    ko=$WL_KERNEL_OUT/${obj%.o}.ko
    $tool module-unsign "$ko"
    modules="$modules $ko"
done < "$WL_KERNEL_OUT/modules.order"
# One reviewed manifest names every module; each is then signed against it.
# shellcheck disable=SC2086
$tool manifest-create "$release" "$gate/modules.manifest" $modules
for ko in $modules; do
    $tool sign-module "$release" "$WL_KERNEL_OUT/scripts/sign-file" "$ko" \
        --manifest "$gate/modules.manifest"
done
kout_base=$(basename -- "$WL_KERNEL_OUT" && echo .)
kout_base=${kout_base%?}; kout_base=${kout_base%?}
rm -f "$WL/local/build/instance/modules-$kout_base.img"
