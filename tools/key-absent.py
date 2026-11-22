#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""No private byte of a signing key is in any file below a folder.

    key-absent.py KEY FOLDER...

KEY is a PEM private key (the module signing key a guest kernel build was given). Every regular
file below each FOLDER (links are not followed) is read and searched for the key's private
exponent, as big-endian bytes, and for the middle line of its PEM text. Exit 0 with one line when
neither is anywhere; 1 with the file and what was found otherwise. The files are a guest's: run
this under a core limit of one byte (prlimit --core=1:1).
"""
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


def main():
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
