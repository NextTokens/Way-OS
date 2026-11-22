#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""No private byte of a signing key is in any file below a folder; a file that is certificates only.

    key-absent.py KEY FOLDER...
    key-absent.py --certificate-only FILE

KEY is a PEM private key (the module signing key a guest kernel build was given). Every regular
file below each FOLDER (links are not followed) is read and searched for the key's private
exponent, as big-endian bytes, and for the middle line of its PEM text. Exit 0 with one line when
neither is anywhere; 1 with the file and what was found otherwise. The files are a guest's: run
this under a core limit of one byte (prlimit --core=1:1). The search finds the key as it was
given and in DER; a key re-encoded otherwise (another PEM form, compressed) is not looked for.

--certificate-only: exit 0 when FILE is X.509 certificates and nothing else: PEM text of one or
more CERTIFICATE blocks and blank space, or one DER certificate; 1 otherwise: anything that
parses as a private key (PEM or DER; PKCS#1, PKCS#8, SEC1; encrypted or not), any other PEM
block, any other byte, anything unparseable. A file a kernel build reads from its output is
checked so before it is staged.
"""
import re
from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization

CHUNK = 16 * 1024 * 1024


def needles(key_path):
    text = Path(key_path).read_bytes()
    key = serialization.load_pem_private_key(text, password=None)
    numbers = key.private_numbers()
    exponent = getattr(numbers, 'd', None) or getattr(numbers, 'private_value')
    body = [line for line in text.decode('ascii').splitlines() if line and not line.startswith('-----')]
    return [('the private exponent', exponent.to_bytes((exponent.bit_length() + 7) // 8, 'big')),
            ('the PEM text', body[len(body) // 2].encode())]


def found_in(path, found):
    longest = max(len(needle) for _, needle in found)
    with open(path, 'rb') as stream:
        tail = b''
        while block := stream.read(CHUNK):
            window = tail + block
            for label, needle in found:
                if needle in window:
                    return label
            tail = window[-(longest - 1):]
    return None


CERT_BLOCK = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----')


def is_private_key(data):
    """True when the bytes parse as a private key in any form this library reads."""
    for load in (serialization.load_pem_private_key, serialization.load_der_private_key):
        try:
            load(data, password=None)
            return True
        except TypeError:
            return True  # encrypted: a key all the same
        except Exception:
            pass
    return b'PRIVATE KEY' in data


def certificate_only(path):
    from cryptography import x509
    data = Path(path).read_bytes()
    if is_private_key(data):
        raise SystemExit(f'key-absent: FAIL {path} holds a private key')
    blocks = CERT_BLOCK.findall(data)
    if not blocks:
        try:
            x509.load_der_x509_certificate(data)
        except ValueError:
            raise SystemExit(f'key-absent: FAIL {path} is not certificates only')
        print(f'key-absent: PASS {path} is 1 DER certificate only')
        return
    if CERT_BLOCK.sub(b'', data).strip():
        raise SystemExit(f'key-absent: FAIL {path} is not certificates only')
    for block in blocks:
        try:
            x509.load_pem_x509_certificate(block)
        except ValueError:
            raise SystemExit(f'key-absent: FAIL {path} holds a block that is not an X.509 certificate')
    print(f'key-absent: PASS {path} is {len(blocks)} certificate(s) only')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--certificate-only':
        certificate_only(sys.argv[2])
        return
    if len(sys.argv) < 3:
        raise SystemExit('usage: key-absent.py KEY FOLDER...')
    found, files = needles(sys.argv[1]), 0
    for folder in sys.argv[2:]:
        for path in sorted(Path(folder).rglob('*')):
            if path.is_symlink() or not path.is_file():
                continue
            files += 1
            label = found_in(path, found)
            if label:
                raise SystemExit(f'key-absent: FAIL {label} of the key is in {path}')
    print(f'key-absent: PASS no private byte of the key in {files} files below {" ".join(sys.argv[2:])}')


if __name__ == '__main__':
    main()
