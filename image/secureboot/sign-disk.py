#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import subprocess
import sys
from disk import ROOT, copy_in, copy_out, private

raw = private(sys.argv[1])
scratch = Path(os.environ['TMPDIR'])
# The kernel the host checked and signed for this image (image/secureboot/build.sh). The builder
# guest built the UKI from a file in its /boot: the finished UKI's .linux must be that kernel.
checked = scratch / 'builder/kernel/bzImage'
if not checked.is_file():
    raise SystemExit(f'sign-disk: the checked kernel {checked} is missing')
# The removable-path loader (systemd-boot, image/secureboot/builder.sh) and the UKI. The previous
# UKI slot of a first preview holds the same signed UKI (docs/preview-recovery.md).
for name, target in [('loader', '/EFI/BOOT/BOOTX64.EFI'), ('uki', '/EFI/Linux/way.efi')]:
    original = scratch / (name + '.unsigned.efi')
    signed = scratch / (name + '.signed.efi')
    copy_out(raw, target, original)
    subprocess.run(['sh', str(ROOT / 'image/secureboot/sign.sh'),
                    '--key', str(scratch / 'keys/project.key'),
                    '--cert', str(scratch / 'keys/project.crt'),
                    '--output', str(signed), str(original)], check=True)
    subprocess.run(['sbverify', '--cert', str(scratch / 'keys/project.crt'), str(signed)], check=True)
    if name == 'uki':
        subprocess.run([sys.executable, str(ROOT / 'tools/product-kernel.py'), '--uki', str(signed),
                        str(checked), 'finished Secure Boot UKI'], check=True)
    copy_in(raw, signed, target)
    if name == 'uki':
        copy_in(raw, signed, '/EFI/Linux/way-previous.efi')
