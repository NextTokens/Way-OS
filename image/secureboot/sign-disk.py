#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import subprocess
import sys
from disk import ROOT, copy_in, copy_out, private

raw = private(sys.argv[1])
scratch = Path(os.environ['TMPDIR'])
for name, target in [('shim', '/EFI/BOOT/BOOTX64.EFI'), ('uki', '/EFI/Linux/way.efi')]:
    original = scratch / (name + '.unsigned.efi')
    signed = scratch / (name + '.signed.efi')
    copy_out(raw, target, original)
    subprocess.run(['sh', str(ROOT / 'image/secureboot/sign.sh'),
                    '--key', str(scratch / 'keys/project.key'),
                    '--cert', str(scratch / 'keys/project.crt'),
                    '--output', str(signed), str(original)], check=True)
    subprocess.run(['sbverify', '--cert', str(scratch / 'keys/project.crt'), str(signed)], check=True)
    copy_in(raw, signed, target)
