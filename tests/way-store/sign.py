#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate fs-verity SHA-256 signatures with fresh, scratch-only test keys."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

root = Path(sys.argv[1])
fixtures = root / 'fixtures'
keys = root / 'keys'
keys.mkdir(parents=True, exist_ok=True)
for name in ('trusted', 'rogue'):
    key, cert = keys / (name + '.pem'), keys / (name + '.crt')
    subprocess.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-x509',
                    '-days', '2', '-subj', '/CN=way-store ephemeral ' + name,
                    '-keyout', str(key), '-out', str(cert)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    key.chmod(0o600)
    subprocess.run(['openssl', 'x509', '-in', str(cert), '-outform', 'DER',
                    '-out', str(fixtures / (name + '.der'))], check=True)


def digest(data):
    blocks = [data[i:i+4096].ljust(4096, b'\0') for i in range(0, len(data), 4096)]
    hashes = [hashlib.sha256(b).digest() for b in blocks]
    while len(hashes) > 1:
        packed = b''.join(hashes)
        hashes = [hashlib.sha256(packed[i:i+4096].ljust(4096, b'\0')).digest()
                  for i in range(0, len(packed), 4096)]
    desc = struct.pack('<BBBBIQ', 1, 1, 12, 0, 0, len(data))
    desc += hashes[0].ljust(64, b'\0') + bytes(176)
    assert len(desc) == 256
    return b'FSVerity' + struct.pack('<HH', 1, 32) + hashlib.sha256(desc).digest()


for path in sorted(fixtures.glob('*.waym')) + sorted(fixtures.glob('*.bin')):
    keyname = 'rogue' if path.name == 'rogue.bin' else 'trusted'
    formatted = keys / 'formatted'
    formatted.write_bytes(digest(path.read_bytes()))
    subprocess.run(['openssl', 'smime', '-sign', '-binary', '-noattr',
                    '-in', str(formatted), '-signer', str(keys / (keyname + '.crt')),
                    '-inkey', str(keys / (keyname + '.pem')), '-outform', 'DER',
                    '-md', 'sha256', '-out', str(path) + '.sig'], check=True)
# This signature deliberately authenticates the pre-mutation bytes.
altered = fixtures / 'altered.bin'
altered.write_bytes(bytes([altered.read_bytes()[0] ^ 1]) + altered.read_bytes()[1:])
