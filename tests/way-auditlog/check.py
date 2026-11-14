# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent wire reader and adversarial disk edits. Never accesses a TPM."""
import hashlib
import pathlib
import struct
import sys

def frames(path):
    raw = pathlib.Path(path).read_bytes()
    assert len(raw) % 512 == 0
    return [bytearray(raw[i:i+512]) for i in range(0, len(raw), 512)]

def records(fs):
    return [f[56:408] for f in fs if f[:8] == b'WAYLOG01' and struct.unpack_from('<I', f, 8)[0] == 1]

mode, src, *args = sys.argv[1:]
fs = frames(src)
rs = records(fs)
if mode == 'check':
    boots = {}
    for r in rs:
        boot = bytes(r[16:32]).hex()
        boots.setdefault(boot, []).append(r)
    assert len(boots) == int(args[0]), len(boots)
    for boot, rr in boots.items():
        seq = [struct.unpack_from('<Q', r, 8)[0] for r in rr]
        assert seq == sorted(set(seq)), 'duplicate or reordered kernel records'
        assert struct.unpack_from('<I', rr[0], 4)[0] == 1, 'missing CHAIN_START'
        user = next(r for r in rr if struct.unpack_from('<I', r, 4)[0] == 256)
        assert user[80:88] == b'WALINK01', 'first user is not link'
        print('WAY-AUDITLOG boot=%s kept=%d head=%d' % (boot, len(rr), seq[-1]))
    if len(boots) == 1:
        assert len(rs) > 4096, 'ring did not wrap'
        for label in (b'auditlog-test:before-restart:0', b'auditlog-test:during-restart:0', b'auditlog-test:after-restart:0'):
            assert sum(label in r for r in rs) == 1, label
elif mode in ('alter', 'rehash', 'forge'):
    for f in fs:
        if b'auditlog-test:before-restart:0' in f:
            f[56+80+15] ^= 1
            break
    else:
        raise AssertionError('test record absent')
    if mode == 'forge':
        previous = bytes(32)
        pcr = bytes(32)
        hashes = {}
        for f in fs:
            kind = struct.unpack_from('<I', f, 8)[0]
            if kind == 1:
                r = bytearray(f[56:408])
                seq = struct.unpack_from('<Q', r, 8)[0]
                if struct.unpack_from('<I', r, 4)[0] == 2:
                    target = struct.unpack_from('<Q', r, 80)[0]
                    r[104:136] = pcr
                    pcr = hashlib.sha256(pcr + hashes[target]).digest()
                    r[136:168] = pcr
                previous = hashlib.sha256(previous + r[:320]).digest()
                r[320:] = previous
                hashes[seq] = previous
                f[56:408] = r
            elif kind == 3:
                f[56+96:56+128] = previous
                f[56+160:56+192] = pcr
                if struct.unpack_from('<i', f, 56+224)[0] == 0:
                    f[56+192:56+224] = pcr
    if mode in ('rehash', 'forge'):
        prev = bytes(32)
        for i, f in enumerate(fs):
            f[24:56] = prev
            prev = hashlib.sha256(f[:480]).digest()
            f[480:] = prev
    pathlib.Path(args[0]).write_bytes(b''.join(fs))
elif mode == 'truncate':
    # Keep only an earlier prefix, including its valid envelope and PCR observation.
    checkpoints = [i for i,f in enumerate(fs) if struct.unpack_from('<I', f,8)[0] == 3]
    assert len(checkpoints) >= 2
    pathlib.Path(args[0]).write_bytes(b''.join(fs[:checkpoints[0]+1]))
elif mode == 'gaps':
    lost = sum(struct.unpack_from('<Q',f,56+8+48)[0] - struct.unpack_from('<Q',f,56)[0]
               for f in fs if struct.unpack_from('<I',f,8)[0] == 2)
    dropped = sum(struct.unpack_from('<Q',r,80)[0] for r in rs if struct.unpack_from('<I',r,4)[0] == 4)
    assert lost > 0 and dropped == int(args[0]), (lost,dropped,args)
    print('WAY-AUDITLOG PASS exact kernel drops=%d and explicit overwritten records=%d' % (dropped,lost))
else:
    raise AssertionError(mode)
