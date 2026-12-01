#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside judge for the signed Secure Boot audit-quote test initramfs."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img


def sibling(name):
    """tests/way-auditquote/<name>.py loaded by its exact path, never another file of that name:
    python3 -I or -P leave this folder off sys.path, and a PYTHONPATH entry could shadow it."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('way_auditquote_' + name,
                                                  Path(__file__).resolve().parent / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ROOT = Path(__file__).resolve().parents[2]
ROOT_PYTHON = ('sh', '-c', 'WL=$1; shift; . "$WL/tools/toolroot-select.sh"; '
               'toolroot_select && toolroot_python "$@"', 'toolroot-python', str(ROOT))
# Refused first, before any folder is made, when the image is not there.
medium = sibling('sbimage').medium(ROOT, 'way-auditquote Secure Boot guest')
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out  # noqa: E402
refusal = sibling('measured').refusal

run = SCRATCH / ('run-' + secrets.token_hex(4))
run.mkdir()
raw = run / 'disk.raw'
disk = run / 'disk.qcow2'
subprocess.run([*ROOT_PYTHON, str(ROOT / 'image/reproducible.py'),
                'convert-raw', str(medium), str(raw)], check=True)
shim = run / 'shim.efi'
copy_out(raw, '/EFI/BOOT/BOOTX64.EFI', shim)
# The loader and the UKI were signed in the builder guest by secureboot.sh (owner decision 10);
# this image must carry the very loader that was signed there.
UKIS = SCRATCH / 'ukis'
if shim.read_bytes() != (UKIS / 'shim.efi').read_bytes():
    raw.unlink()
    raise SystemExit(f'way-auditquote Secure Boot guest: FAIL; the loader of {medium} is not the one '
                     f'signed in the builder guest ({UKIS}/shim.efi): run secureboot.sh again')
copy_in(raw, UKIS / 'shim.signed.efi', '/EFI/BOOT/BOOTX64.EFI')
copy_in(raw, UKIS / 'test.efi', '/EFI/Linux/way.efi')
subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(raw), str(disk)], check=True)
raw.unlink()
log = run / 'serial.log'
with (run / 'boot.log').open('wb') as output:
    result = subprocess.run(['sh', str(ROOT / 'image/secureboot/boot.sh'),
                             os.environ['WL_AUDITQUOTE_SECUREBOOT_NAME'], str(disk), str(log)],
                            stdout=output, stderr=subprocess.STDOUT, check=False)
text = log.read_text(errors='replace') if log.exists() else ''
disk.unlink()
mode = os.environ.get('WAY_SECUREBOOT_MODE', 'secure')
marker = ('WAY-AUDITQUOTE PASS Secure Boot pin' if mode == 'secure' else
          'WAY-AUDITQUOTE PASS Secure Boot-off enrolment refused without files')
# Not the product's verdict: a boot the firmware did not measure is named as such.
message = refusal('way-auditquote Secure Boot guest', 'single', text, f'{log}, {run}/tpm.log')
if mode == 'secure' and message:
    raise SystemExit(message)
if result.returncode or 'WAY-TEST exit=0' not in text or marker not in text:
    raise SystemExit(f'way-auditquote Secure Boot guest: FAIL; see {log}')
# The guest's init hands its kernel log over at the end: whole, and no splat in it.
subprocess.run(['sh', str(ROOT / 'tools/judge-boot.sh'), '--name', 'auditquote-' + mode,
                '--console', str(log), '--printed', '--measured',
                        '--scope', 'guest:signed', '--scope', 'probe:auditquote-secureboot'], check=True)
label = 'Secure Boot' if mode == 'secure' else 'UEFI Secure Boot-off'
print(f'way-auditquote {label} guest: PASS ({log})')
