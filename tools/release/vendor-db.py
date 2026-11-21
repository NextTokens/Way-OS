#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Write the X.509 certificates of a firmware variable file's db as a PEM bundle.

For a later hardware profile, whose audit holds vendor-signed boot files to such
anchors (each must be pinned in vendor-anchors.sha256). The preview profile takes
no vendor anchor, and nothing of the preview's build calls this.
Only the named file is read: never the firmware of the machine this runs on.
"""
from pathlib import Path
import sys

from cryptography.hazmat.primitives.serialization import Encoding
from virt.firmware.varstore import edk2


def main():
    if len(sys.argv) != 3:
        raise SystemExit('usage: vendor-db.py VARIABLE_FILE OUTPUT_PEM')
    database = edk2.Edk2VarStore(sys.argv[1]).get_varlist().get('db')
    certificates = [entry.x509 for entry in database.sigdb
                    if entry.x509 is not None] if database else []
    if not certificates:
        raise SystemExit('vendor-db: the variable file has no certificate in db')
    Path(sys.argv[2]).write_bytes(b''.join(certificate.public_bytes(Encoding.PEM)
                                           for certificate in certificates))
    for certificate in certificates:
        print('vendor anchor:', certificate.subject.rfc4514_string())


if __name__ == '__main__':
    main()
