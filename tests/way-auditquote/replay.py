# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only rewrite followed by fresh TPM extends and quotes in a permissive boot."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

source, helper = map(Path, sys.argv[1:])
raw = source.read_bytes()
assert len(raw) and len(raw) % 512 == 0
frames = [bytearray(raw[i:i + 512]) for i in range(0, len(raw), 512)]
head = bytes(32)
pcr = bytes(32)
tip = bytes(32)
hashes = {}
key = None
changed = False
quoted = 0


def command(action, value):
    result = subprocess.run([str(helper), action, value.hex()], capture_output=True, check=True)
    return result.stdout


for index, frame in enumerate(frames):
    kind = struct.unpack_from('<I', frame, 8)[0]
    length = struct.unpack_from('<I', frame, 12)[0]
    data = bytearray(frame[56:56 + length])
    if kind == 1:
        seq = struct.unpack_from('<Q', data, 8)[0]
        record_kind = struct.unpack_from('<I', data, 4)[0]
        if record_kind == 256 and b'replay-source' in data and not changed:
            pos = data.index(b'replay-source')
            data[pos:pos + 13] = b'replay-forged'
            changed = True
        if record_kind == 2:
            target = struct.unpack_from('<Q', data, 80)[0]
            data[104:136] = pcr
            command('extend', hashes[target])
            pcr = hashlib.sha256(pcr + hashes[target]).digest()
            data[136:168] = pcr
        head = hashlib.sha256(head + data[:320]).digest()
        data[320:352] = head
        hashes[seq] = head
    elif kind == 3:
        seq = struct.unpack_from('<Q', data, 40)[0]
        data[96:128] = hashes[seq]
        data[160:192] = pcr
        if struct.unpack_from('<i', data, 224)[0] == 0:
            data[192:224] = pcr
    elif kind == 5:
        key = bytes(data)
    elif kind == 6:
        mask = struct.unpack_from('<I', data)[0]
        assert mask == 1 << 13, 'replay fixture needs audit-only quotes'
        data[4:36] = pcr
    elif kind == 7:
        assert key is not None
        nonce = hashlib.sha256(b'WAYQUOTE01' + tip).digest()
        signed = command('quote', nonce)
        assert signed[:256] == key, 'TPM attestation key changed'
        size = struct.unpack_from('<H', signed, 256)[0]
        assert len(signed) == 258 + size + 256
        data = bytearray(struct.pack('<IH', 1 << 13, size) + signed[258:])
        quoted += 1
    elif kind != 4:
        raise AssertionError(f'unexpected frame kind {kind}')
    assert len(data) <= 424
    struct.pack_into('<Q', frame, 16, index)
    struct.pack_into('<I', frame, 12, len(data))
    frame[24:56] = tip
    frame[56:480] = data + bytes(424 - len(data))
    tip = hashlib.sha256(frame[:480]).digest()
    frame[480:512] = tip

assert changed and quoted, 'source event or quote missing'
source.write_bytes(b''.join(frames))
print(f'WAY-AUDITQUOTE replayed forged event and signed {quoted} new TPM quotes')
