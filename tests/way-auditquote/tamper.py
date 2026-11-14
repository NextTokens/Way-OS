# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside-the-product journal edits; the verifier must refuse every result."""
import hashlib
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
if mode == 'strip-quotes':
    frames = [f for f, kind in zip(frames, kinds) if kind not in (5, 6, 7)]
elif mode == 'other-key':
    with tempfile.TemporaryDirectory(prefix='way-auditquote-', dir='/run') as temp:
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
            elif kind == 7:
                length = struct.unpack_from('<H', f, 56+4)[0]
                attest = bytearray(f[56+6:56+6+length])
                signer_len = struct.unpack_from('>H', attest, 6)[0]
                extra = 8 + signer_len
                assert struct.unpack_from('>H', attest, extra)[0] == 32
                attest[extra+2:extra+34] = hashlib.sha256(b'WAYQUOTE01' + tip).digest()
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
