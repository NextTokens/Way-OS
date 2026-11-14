# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside-the-product journal fixtures for refusal and weak-verdict checks."""
import hashlib
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

mode, source, target = sys.argv[1:]
raw = pathlib.Path(source).read_bytes()
assert len(raw) % 512 == 0
frames = [bytearray(raw[i:i+512]) for i in range(0, len(raw), 512)]
kinds = [struct.unpack_from('<I', frame, 8)[0] for frame in frames]
quotes = [i for i, kind in enumerate(kinds) if kind == 7]
assert quotes, 'no quotes to attack'
if mode == 'truncate-after-pcrs':
    assert kinds[quotes[-1] - 1] == 6
    pathlib.Path(target).write_bytes(raw[:quotes[-1] * 512])
    sys.exit(0)
if mode == 'gap-swallows-anchor':
    records = {struct.unpack_from('<Q', f, 56+8)[0]: f for f, k in zip(frames, kinds) if k == 1}
    last = max(records)
    assert last > 5 and any(struct.unpack_from('<I', records[i], 56+4)[0] == 2
                            for i in range(4, last))
    checkpoints = [f for f, k in zip(frames, kinds) if k == 3 and
                   struct.unpack_from('<Q', f, 56+40)[0] == last]
    assert checkpoints
    status = bytearray(checkpoints[-1][56:56+192])
    struct.pack_into('<Q', status, 48, last)  # oldest visible record
    status[128:160] = records[last-1][56+320:56+352]
    frames = [records[i] for i in (1, 2, 3)]
    gap = bytearray(512)
    data = struct.pack('<Q', 4) + status
    struct.pack_into('<8sII', gap, 0, b'WAYLOG01', 2, len(data))
    gap[56:56+len(data)] = data
    frames += [gap, records[last], checkpoints[-1]]
    tip = bytes(32)
    for i, frame in enumerate(frames):
        struct.pack_into('<Q', frame, 16, i)
        frame[24:56] = tip
        tip = hashlib.sha256(frame[:480]).digest()
        frame[480:] = tip
    pathlib.Path(target).write_bytes(b''.join(frames))
    sys.exit(0)
if mode == 'strip-quotes':
    frames = [f for f, kind in zip(frames, kinds) if kind not in (5, 6, 7)]
elif mode in ('other-key', 'signed-boot-move'):
    with tempfile.TemporaryDirectory(prefix='way-auditquote-', dir=os.environ.get('TMPDIR', '/run')) as temp:
        key = pathlib.Path(temp) / 'foreign.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt',
                        'rsa_keygen_bits:2048', '-out', str(key)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        modulus = subprocess.check_output(['openssl', 'rsa', '-in', str(key),
                                           '-modulus', '-noout'], stderr=subprocess.DEVNULL)
        assert modulus.startswith(b'Modulus=')
        public = bytes.fromhex(modulus[8:].strip().decode())
        assert len(public) == 256
        tip = bytes(32)
        for i, kind in enumerate(kinds):
            f = frames[i]
            if kind == 5:
                f[56:56+256] = public
            elif kind == 6 and mode == 'signed-boot-move':
                mask = (1 << 13) | sum(1 << pcr for pcr in (0, 2, 4, 7, 8, 9, 11, 12))
                audit = bytes(f[60:92])
                values = b''.join((bytes([1]) + bytes(31)) if pcr == 11 and i == quotes[-1] - 1
                                  else bytes(32) for pcr in (0, 2, 4, 7, 8, 9, 11, 12))
                values += audit
                snapshot = struct.pack('<I', mask) + values
                struct.pack_into('<I', f, 12, len(snapshot))
                f[56:480] = snapshot + bytes(424 - len(snapshot))
            elif kind == 7:
                length = struct.unpack_from('<H', f, 56+4)[0]
                attest = bytearray(f[56+6:56+6+length])
                signer_len = struct.unpack_from('>H', attest, 6)[0]
                extra = 8 + signer_len
                assert struct.unpack_from('>H', attest, extra)[0] == 32
                attest[extra+2:extra+34] = hashlib.sha256(b'WAYQUOTE01' + tip).digest()
                if mode == 'signed-boot-move':
                    snapshot = frames[i-1]
                    mask = struct.unpack_from('<I', snapshot, 56)[0]
                    values = snapshot[60:56+struct.unpack_from('<I', snapshot, 12)[0]]
                    selection = extra + 2 + 32 + 17 + 8
                    attest[selection+7:selection+10] = mask.to_bytes(3, 'little')
                    attest[selection+12:selection+44] = hashlib.sha256(values).digest()
                    struct.pack_into('<I', f, 56, mask)
                f[56+6:56+6+length] = attest
                signed = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(key)],
                                        input=bytes(attest), capture_output=True, check=True).stdout
                assert len(signed) == 256
                f[56+6+length:56+6+length+256] = signed
            f[24:56] = tip
            tip = hashlib.sha256(f[:480]).digest()
            f[480:] = tip
    pathlib.Path(target).write_bytes(b''.join(frames))
    sys.exit(0)
elif mode == 'replay':
    assert len(quotes) >= 2, 'need two quotes'
    frames[quotes[-1]][56:480] = frames[quotes[0]][56:480]
elif mode == 'wrong-nonce':
    i = max(j for j in range(quotes[-1]) if kinds[j] == 3)
    # The attestation and signature remain genuine. A changed checkpoint gives
    # its PCRS frame a different digest, so that quote's nonce is now wrong.
    reason = struct.unpack_from('<I', frames[i], 56+228)[0]
    struct.pack_into('<I', frames[i], 56+228, 1 - reason)
elif mode == 'forge':
    # Rewrite a kernel USER payload and all kernel/PCR observations consistently.
    # The unchanged TPM signature must still bind the original journal head.
    previous = bytes(32)
    pcr = bytes(32)
    hashes = {}
    changed = False
    for f, kind in zip(frames, kinds):
        if kind == 1:
            r = bytearray(f[56:408])
            seq = struct.unpack_from('<Q', r, 8)[0]
            if struct.unpack_from('<I', r, 4)[0] == 256 and b'first-boot' in r and not changed:
                r[r.index(b'first-boot')] ^= 1
                changed = True
            if struct.unpack_from('<I', r, 4)[0] == 2:
                target_seq = struct.unpack_from('<Q', r, 80)[0]
                r[104:136] = pcr
                pcr = hashlib.sha256(pcr + hashes[target_seq]).digest()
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
        elif kind == 6:
            mask = struct.unpack_from('<I', f, 56)[0]
            off = 56 + 4 + (mask & ((1 << 13) - 1)).bit_count() * 32
            f[off:off+32] = pcr
    assert changed, 'USER record absent'
else:
    raise AssertionError(mode)
tip = bytes(32)
for i, f in enumerate(frames):
    if mode == 'strip-quotes':
        struct.pack_into('<Q', f, 16, i)
    f[24:56] = tip
    tip = hashlib.sha256(f[:480]).digest()
    f[480:] = tip
pathlib.Path(target).write_bytes(b''.join(frames))
