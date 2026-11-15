#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Replace EFI signatures on a private test image without mounting host disks."""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out  # noqa: E402

source, keys, target = map(Path, sys.argv[1:])
scratch = Path(os.environ['TMPDIR'])
raw = scratch / 'release-sign.raw'
subprocess.run(['qemu-img', 'convert', '-O', 'raw', source, raw], check=True)
try:
    for role, part in [('boot', '/EFI/BOOT/BOOTX64.EFI'),
                       ('kernel', '/EFI/Linux/way.efi')]:
        unsigned = scratch / (role + '.unsigned.efi')
        signed = scratch / (role + '.signed.efi')
        copy_out(raw, part, unsigned)
        # Shim starts with its vendor signature and the staging signature.
        # Remove every envelope signature before applying the release role:
        # leaving a revoked staging signature would make OVMF reject shim.
        for _ in range(8):
            listed = subprocess.check_output(['sbverify', '--list', unsigned],
                                             text=True, stderr=subprocess.STDOUT)
            if 'No signature table present' in listed:
                break
            subprocess.run(['sbattach', '--remove', unsigned], check=True)
        else:
            raise ValueError('too many pre-existing EFI signatures')
        if role == 'kernel':
            subprocess.run(['python3', 'tools/release/release.py', 'sbat-set',
                            unsigned, unsigned, '--generation', '1'], check=True)
        manifest = scratch / (role + '.manifest')
        manifest.unlink(missing_ok=True)
        Path(str(manifest) + '.sig').unlink(missing_ok=True)
        subprocess.run(['python3', 'tools/release/release.py', 'manifest-create',
                        str(keys), str(manifest), str(unsigned)], check=True)
        subprocess.run(['python3', 'tools/release/release.py', 'sign-efi', keys,
                        role, unsigned, signed, '--manifest', manifest], check=True)
        copy_in(raw, signed, part)
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', raw, target], check=True)
    subprocess.run(['qemu-img', 'check', target], check=True)
finally:
    raw.unlink(missing_ok=True)
