# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the guest's journal independently for the prompt load walk."""
import pathlib
import struct
import sys

raw = pathlib.Path(sys.argv[1]).read_bytes()
assert len(raw) >= 16, "empty journal"
assert len(raw) % 512 == 0, "partial journal frame"
last = gaps = records = 0
for offset in range(0, len(raw), 512):
    frame = raw[offset:offset + 512]
    assert frame[:8] == b"WAYLOG01", "bad frame magic"
    kind = struct.unpack_from("<I", frame, 8)[0]
    if kind == 1:
        last = struct.unpack_from("<Q", frame, 56 + 8)[0]
        records += 1
    elif kind == 2:
        gaps += 1
print(f"last={last} records={records} frames={len(raw) // 512} gaps={gaps}")
if len(sys.argv) > 2:
    assert gaps == 0, "collector GAP"
    assert last == int(sys.argv[2]), f"journal head {last} != kernel head {sys.argv[2]}"
