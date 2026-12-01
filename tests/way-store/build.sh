#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
export TMPDIR="$WL/local/tmp/way-store"
SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out store
OUT=$WL_KERNEL_OUT
PAYLOAD="$TMPDIR/payload"
FIXTURES="$TMPDIR/fixtures"
mkdir -p "$PAYLOAD" "$FIXTURES" "$TMPDIR/include/linux"
for h in way.h way_store.h way_engine.h way_decide.h lsm.h fsverity.h; do
    cp "$SRC/include/uapi/linux/$h" "$TMPDIR/include/linux/"
done
cp "$WL"/models/small/*.waym "$WL"/models/small/*.wayv "$FIXTURES/"
python3 - "$FIXTURES" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
for name in ['shared', 'rogue', 'altered', 'corrupt']:
    (p / (name + '.bin')).write_bytes(bytes(range(256)) * (16384 if name == 'shared' else 64))
(p / 'unsigned').write_bytes(b'no signature')
PY
toolroot_python --site "$WL/tests/way-store/sign.py" "$TMPDIR"
# This formats a private regular file; no host block device or mount is used. mkfs.ext4 is
# tools/toolroot-bin's (env.sh), with the tree's pinned configuration. The block size is given
# here too: fs-verity needs the file system's blocks at least as large as the Merkle tree's
# (4096: guest/store.c), and a 96 MiB file system is 'small', which a configuration may give
# 1 KiB blocks (Debian's /etc/mke2fs.conf does).
truncate -s 96M "$PAYLOAD/models.ext4"
mkfs.ext4 -q -F -b 4096 -O verity -d "$FIXTURES" "$PAYLOAD/models.ext4"
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -pthread \
    -I "$TMPDIR/include" -I "$WL/tests/way-lsm/guest" \
    -I "$WL/tests/way-engine/guest" -I "$WL/tests/way-audit/verify" \
    -o "$PAYLOAD/store_guest" "$WL/tests/way-store/guest/store.c" \
    "$WL/tests/way-audit/verify/wa_chain.c" "$WL/tests/way-audit/verify/sha256.c"
cp "$OUT/drivers/way/engine/way_engine.ko" "$OUT/drivers/way/decide/way_decide.ko" "$PAYLOAD/"
cp "$WL/tests/way-store/test.sh" "$PAYLOAD/"
chmod 755 "$PAYLOAD/test.sh"
echo "$PAYLOAD"
