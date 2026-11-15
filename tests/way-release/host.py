#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host checks for role separation, fs-verity signatures and enrolment format."""
import hashlib
import json
import os
import os
from pathlib import Path
import secrets
import subprocess

ROOT = Path(__file__).resolve().parents[2]
work = ROOT / 'local/tmp/way-releasekeys' / ('host-' + secrets.token_hex(4))
work.mkdir(mode=0o700)
keys = work / 'keys'
tool = ROOT / 'tools/release/release.py'


def command(*args, success=True):
    result = subprocess.run([str(arg) for arg in args], capture_output=True, text=True)
    assert (result.returncode == 0) == success, result.stdout + result.stderr
    return result


command('python3', tool, 'init', keys)
command('python3', tool, 'issue', keys, 'kernel-next')
command('python3', tool, 'issue', keys, 'kernel-next', success=False)
for role in ('kernel', 'module', 'model', 'boot'):
    command('openssl', 'verify', '-CAfile', keys / 'root.crt', keys / (role + '.crt'))

model = work / 'sample.waym'
model.write_bytes(b'WAYM test release model\n' * 400)
signature = work / 'sample.waym.sig'
command('python3', tool, 'sign-model', keys, model, signature, '--work', work)
assert signature.stat().st_size > 100

source_uki = Path(os.environ.get('WL_SECUREBOOT_SCRATCH',
                                ROOT / 'local/tmp/way-releasekeys/build')) / 'kernel.unsigned.efi'
if source_uki.exists():
    signed = work / 'kernel.efi'
    command('python3', tool, 'sign-efi', keys, 'kernel', source_uki, signed)
    command('sbverify', '--cert', keys / 'kernel.crt', signed)
    command('sbverify', '--cert', keys / 'boot.crt', signed, success=False)
    pcrs = work / 'synthetic-pcrs.bin'
    pcrs.write_bytes(bytes(range(256)))
    enrolment, report = work / 'boot.enrolment', work / 'report.json'
    command('python3', tool, 'enrol', keys, signed, pcrs, enrolment, report,
            '--work', work)
    assert enrolment.read_text() == 'WAYBOOT01\n' + hashlib.sha256(pcrs.read_bytes()).hexdigest() + '\n'
    data = json.loads(report.read_text())
    assert len(data['predicted_pcr11_enter_initrd']) == 64
    assert '.linux' in data['measured_uki_sections_sha256']
    pcrs.write_bytes(bytes(256))
    command('python3', tool, 'enrol', keys, signed, pcrs, enrolment, report,
            '--work', work, success=False)
else:
    raise AssertionError('signed test UKI is required; build the release image first')

print('way-release host: PASS (hierarchy, role checks, model signature, UKI signature, enrolment)')
