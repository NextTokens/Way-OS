#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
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
"$WL_KERNEL_OUT/scripts/sign-file" sha256 "$TMPDIR/keys/rogue.key" "$TMPDIR/keys/rogue.crt" "$payload/rogue.ko"
probe_name=${WL_SECUREBOOT_PROBES_NAME:-way-secureboot-probes}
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
