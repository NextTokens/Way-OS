#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/env.sh"
cd "$WL"
export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot} PYTHONDONTWRITEBYTECODE=1
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
# The kernel, then the scratch's keys (made when incomplete): that order everywhere. Both stay
# as they are while this run uses them.
. "$WL/tools/kernel-out.sh"
kernel_out secureboot
. "$WL/image/secureboot/keys.sh"
secureboot_keys
export WL_KERNEL_OUT
mkdir -p "$TMPDIR/probes"
case "$TMPDIR" in "$WL"/local/tmp/*) ;; *) echo 'private scratch must be under local/tmp' >&2; exit 2 ;; esac
# Preserve the store suite's assertions, but relocate all generated material.
store_scratch=${TMPDIR#"$WL"/}/store
# Through tools/rewrite.py: a line of the store build that no longer matches fails here, where a
# stale rewrite would have built into the store suite's own scratch in silence.
python3 - "$WL" "$store_scratch" "$TMPDIR/probes/store-build.sh" <<'PY'
from pathlib import Path
import sys
wl, scratch, out = sys.argv[1:]
sys.path.insert(0, wl + '/tools')
from rewrite import Rewrites
rw = Rewrites('tests/way-secureboot/build-probes.sh')
text = (Path(wl) / 'tests/way-store/build.sh').read_text()
text = rw.line(text, 'WL=$(cd ', f'WL="{wl}"', key='tests/way-store/build.sh: root')
text = rw.sub(text, 'local/tmp/way-store', scratch, key='tests/way-store/build.sh: scratch')
rw.check()
Path(out).write_text(text)
PY
sh "$TMPDIR/probes/store-build.sh" > "$TMPDIR/probes/store-build.log" 2>&1
payload=$TMPDIR/store/payload
mv "$payload/test.sh" "$payload/store-test.sh"
cp tests/way-secureboot/test.sh "$payload/test.sh"
cc -static -O2 -Wall -Wextra -Werror -I tests/way-audit/verify \
    tests/way-secureboot/probe.c tests/way-audit/verify/wa_tpm.c -o "$payload/probe"
cc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -I "$TMPDIR/store/include" \
    tests/way-audit/verify/*.c -o "$payload/way-audit-verify"
# The known-good module: xt_mark, which the product kernel ships (it has no samples).
cp "$WL_KERNEL_OUT/net/netfilter/xt_mark.ko" "$payload/trusted.ko"
python3 - "$payload" <<'PY'
from pathlib import Path
import struct, sys
p = Path(sys.argv[1])
data = (p / 'trusted.ko').read_bytes()
marker = b'~Module signature appended~\n'
assert data.endswith(marker)
length = struct.unpack('>I', data[-len(marker)-4:-len(marker)])[0]
data = data[:-len(marker)-12-length]
assert data.startswith(b'\x7fELF')
for name in ('unsigned', 'rogue'):
    (p / (name + '.ko')).write_bytes(data)
PY
probe_name=${WL_SECUREBOOT_PROBES_NAME:-way-secureboot-probes}
if [ "${WL_INSTANCE_DIST:-debian}" = debian ]; then
    # Owner decision 10: on Debian the probes are signed and assembled in a builder guest
    # (tests/way-secureboot/guest-probes.sh), with Debian's ukify, stub and sbsigntool from the
    # pinned snapshot; this machine stages, checks what comes back and copies it. The rogue module
    # goes to the guest unsigned and comes back inside the probe's initramfs.
    stage=$(mktemp -d "$TMPDIR/probes/guest.XXXXXXXX")
    mv "$payload/rogue.ko" "$stage/rogue.ko"
    WL_GUEST_PAYLOAD=$payload WL_GUEST_MODULES=none sh tools/mk-initramfs.sh "$probe_name"
    trap 'rm -f -- "$stage"/keys/*.key' EXIT
    mkdir "$stage/keys"
    cp tests/way-secureboot/guest-probes.sh "$stage/run.sh"
    printf 'debian\n' > "$stage/bases"
    cp "$WL/local/build/initramfs-$probe_name.cpio.gz" "$stage/initramfs.cpio.gz"
    cp "$WL_KERNEL_OUT/arch/x86/boot/bzImage" "$stage/bzImage"
    cp "$WL_KERNEL_OUT/include/config/kernel.release" "$stage/kernel.release"
    cp "$WL_KERNEL_OUT/scripts/sign-file" "$stage/sign-file"
    for name in project rogue; do
        cp "$TMPDIR/keys/$name.crt" "$stage/keys/$name.crt"
        install -m 600 "$TMPDIR/keys/$name.key" "$stage/keys/$name.key"
    done
    # The product's UKI, read from the image (its unsigned and wrong-key cases are made from it).
    medium=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot-debian}/way-test.qcow2
    python3 image/reproducible.py convert-raw "$medium" "$stage/disk.raw"
    python3 - "$stage/disk.raw" "$stage/product.efi" <<'PY'
import sys
sys.path.insert(0, 'image/secureboot')
from disk import copy_out
copy_out(sys.argv[1], '/EFI/Linux/way.efi', sys.argv[2])
PY
    rm -f "$stage/disk.raw"
    log=$TMPDIR/probes/guest.log
    WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=base WL_INSTANCE_NET=1 WL_INSTANCE_RESULTS_SIZE=512M \
        WL_VM_MEMORY=3072 WL_VM_SECONDS=1200 sh tools/instance/run-instance.sh "$stage" > "$log" 2>&1 || {
        grep -E 'WAY-|run-instance:' "$log" | tail -n 20 >&2; echo 'way-secureboot: the probe guest failed' >&2; exit 1; }
    rm -f -- "$stage"/keys/*.key
    grep -E '^WAY-PROBES ' "$log"
    [ "$(grep -c '^WAY-PROBES built and signed in the guest' "$log")" = 1 ] || {
        echo 'way-secureboot: the probe guest did not end its work' >&2; exit 1; }
    results=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$log" | tail -n 1)
    case "$results" in "$WL"/local/tmp/*) ;; *) echo 'way-secureboot: invalid probe results folder' >&2; exit 1 ;; esac
    (cd "$results/probes" && prlimit --core=1:1 -- sha256sum --quiet --strict -c probes.sha256) || {
        echo 'way-secureboot: a probe file does not match the guest digest list' >&2; exit 1; }
    for name in project rogue; do
        prlimit --core=1:1 -- python3 tools/key-absent.py "$TMPDIR/keys/$name.key" "$results" > /dev/null || {
            echo "way-secureboot: the $name test key's private bytes are in what the guest returned" >&2; exit 1; }
    done
    # Reads: the signer of each, as the walk expects it.
    sbverify --cert "$TMPDIR/keys/project.crt" "$results/probes/signed.efi" > /dev/null 2>&1 || {
        echo 'way-secureboot: the probe UKI is not signed by the project key' >&2; exit 1; }
    sbverify --cert "$TMPDIR/keys/rogue.crt" "$results/probes/wrong-key.efi" > /dev/null 2>&1 || {
        echo 'way-secureboot: the wrong-key UKI is not signed by the rogue key' >&2; exit 1; }
    cp "$results/probes/signed.efi" "$TMPDIR/probes/signed.efi"
    cp "$results/probes/wrong-key.efi" "$TMPDIR/probes/wrong-key.efi"
    cp "$results/probes/uki.unsigned.efi" "$TMPDIR/uki.unsigned.efi"
    python3 tools/product-kernel.py --uki "$TMPDIR/probes/signed.efi" "$WL_KERNEL_OUT/arch/x86/boot/bzImage" \
        'Secure Boot probe UKI' >&2
    echo "way-secureboot: signed test-only UKI ready (signed in the builder guest: $(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$results/probes/tools.tsv"))"
    exit 0
fi
# <earlier-base> the earlier base only (unit B10 removes it): its probes assembled and signed here.
"$WL_KERNEL_OUT/scripts/sign-file" sha256 "$TMPDIR/keys/rogue.key" "$TMPDIR/keys/rogue.crt" "$payload/rogue.ko"
WL_GUEST_PAYLOAD=$payload WL_GUEST_MODULES=none sh tools/mk-initramfs.sh "$probe_name"
TOOLS=$TMPDIR/tools
if [ ! -f "$TOOLS/usr/lib/systemd/ukify" ]; then
    (cd "$TOOLS/debs" && apt-get download systemd-ukify systemd-boot-efi)
    for deb in "$TOOLS"/debs/*.deb; do dpkg-deb -x "$deb" "$TOOLS"; done
fi
export PYTHONPATH=$TOOLS/usr/lib/python3/dist-packages
python3 "$TOOLS/usr/lib/systemd/ukify" build \
    --stub="$TOOLS/usr/lib/systemd/boot/efi/linuxx64.efi.stub" \
    --linux="$WL_KERNEL_OUT/arch/x86/boot/bzImage" \
    --initrd="$WL/local/build/initramfs-$probe_name.cpio.gz" \
    --cmdline='console=ttyS0,115200 panic=-1' --uname="$(cat "$WL_KERNEL_OUT/include/config/kernel.release")" \
    --os-release='ID=way-probe' --output="$TMPDIR/probes/unsigned.efi"
sbsign --key "$TMPDIR/keys/project.key" --cert "$TMPDIR/keys/project.crt" \
    --output "$TMPDIR/probes/signed.efi" "$TMPDIR/probes/unsigned.efi"
python3 tools/product-kernel.py --uki "$TMPDIR/probes/signed.efi" "$WL_KERNEL_OUT/arch/x86/boot/bzImage" \
    'Secure Boot probe UKI' >&2
echo 'way-secureboot: signed test-only UKI ready'
# </earlier-base>
