#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The signed boot files of a Debian Secure Boot disk are the ones the builder guest signed.

    guest-signed.py RAW RECORD KEY KERNEL

RAW is the finished disk (a private raw file under local/), which image/reproducible.py
guest-disk has already found to be, byte for byte, the disk the guest left. RECORD is the guest's
secureboot/signed.sha256 (image/secureboot/debian-loader.sh), written right after it signed each
file with sbsign: `esp <path> <sha256>` for the EFI partition's signed files and `boot
vmlinuz-<release> <sha256>` for the kernel. KEY is the run's test key, KERNEL the guest's copy of
the signed kernel (which tools/preview-kernels.py then compares with the disk's /boot kernel, byte
for byte).

It fails when the record is not of the expected form, when a signed file on the EFI partition is
not the one the guest signed, when the kernel copy is not the one it signed, or when the key's
private bytes (its private exponent, or the base64 text of its PEM) are anywhere on the disk. With
guest-disk, a signed boot file that was last written on the build machine fails the build.
"""
import hashlib
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from disk import copy_out, private  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

EXPECTED = {'esp': {'EFI/BOOT/BOOTX64.EFI', 'EFI/Linux/way.efi', 'EFI/Linux/way-previous.efi'}}
CHUNK = 16 * 1024 * 1024


def record(path):
    rows = {}
    for line in Path(path).read_bytes()[:4096].decode('ascii', 'strict').splitlines():
        match = re.fullmatch(r'(esp|boot) ([A-Za-z0-9/._+~-]{1,128}) ([0-9a-f]{64})', line)
        if not match or (match[1], match[2]) in rows:
            raise ValueError(f'the guest\'s record of its signed files has a line it should not: {line[:80]!r}')
        rows[match[1], match[2]] = match[3]
    if {name for kind, name in rows if kind == 'esp'} != EXPECTED['esp'] or \
            len([name for kind, name in rows if kind == 'boot']) != 1:
        raise ValueError(f'the guest\'s record names other signed files: {sorted(rows)}')
    return rows


def needles(key_path):
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    exponent = key.private_numbers().d
    text = Path(key_path).read_text().splitlines()
    body = [line for line in text if line and not line.startswith('-----')]
    return [('the private exponent', exponent.to_bytes((exponent.bit_length() + 7) // 8, 'big')),
            ('the PEM text', body[len(body) // 2].encode())]


def scan(raw, found):
    longest = max(len(needle) for _, needle in found)
    hits = []
    with open(raw, 'rb') as stream:
        tail, offset = b'', 0
        while block := stream.read(CHUNK):
            window = tail + block
            for label, needle in found:
                place = window.find(needle)
                if place >= 0:
                    hits.append((label, offset - len(tail) + place))
            tail = window[-(longest - 1):]
            offset += len(block)
    return hits


def main():
    if len(sys.argv) != 5:
        raise SystemExit('usage: guest-signed.py RAW RECORD KEY KERNEL')
    raw, rows, kernel = private(sys.argv[1]), record(sys.argv[2]), Path(sys.argv[4])
    with tempfile.TemporaryDirectory(dir=raw.parent) as work:
        for (kind, name), digest in sorted(rows.items()):
            if kind == 'esp':
                copy = Path(work) / 'file'
                copy_out(raw, '/' + name, copy)
                got = hashlib.sha256(copy.read_bytes()).hexdigest()
                copy.unlink()
            else:
                got = hashlib.sha256(kernel.read_bytes()).hexdigest()
            if got != digest:
                raise SystemExit(f'guest-signed: FAIL {kind}:{name} is not the file the guest signed '
                                 f'(its sha256 {got[:16]}..., the guest\'s {digest[:16]}...): it was written after the guest')
            print(f'guest-signed: {kind}:{name} is the file the guest signed (sha256 {digest[:16]}...)')
    hits = scan(raw, needles(sys.argv[3]))
    if hits:
        raise SystemExit(f'guest-signed: FAIL the test key\'s private bytes are on the disk: {hits[:4]}')
    print('guest-signed: PASS every signed boot file is the guest\'s; no private byte of the test key is on the disk')


if __name__ == '__main__':
    main()
