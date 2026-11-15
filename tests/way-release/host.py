#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host checks for role separation, fs-verity signatures and enrolment format."""
import hashlib
import atexit
import csv
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
work = ROOT / 'local/tmp/way-releasekeys' / ('host-' + secrets.token_hex(4))
work.mkdir(mode=0o700)
keys = work / 'keys'
tool = ROOT / 'tools/release/release.py'


def retire_keys():
    if keys.is_dir():
        for pattern in ('*.key', '*.pem'):
            for private_key in keys.glob(pattern):
                private_key.unlink()


atexit.register(retire_keys)


def command(*args, success=True, env=None):
    result = subprocess.run([str(arg) for arg in args], capture_output=True,
                            text=True, env=env)
    assert (result.returncode == 0) == success, result.stdout + result.stderr
    return result


def way_generation(data):
    if isinstance(data, bytes):
        data = data.decode('utf-8').rstrip('\0')
    rows = [row for row in csv.reader(io.StringIO(data)) if row and row[0] == 'way']
    assert len(rows) == 1 and len(rows[0]) >= 2
    return int(rows[0][1])


command('python3', tool, 'init', keys)
command('python3', tool, 'issue', keys, 'kernel-next')
command('python3', tool, 'issue', keys, 'kernel-next', success=False)
for role in ('kernel', 'module', 'model', 'boot', 'approval'):
    command('openssl', 'verify', '-CAfile', keys / 'root.crt', keys / (role + '.crt'))

model = work / 'sample.waym'
model.write_bytes(b'WAYM test release model\n' * 400)
signature = work / 'sample.waym.sig'
model_manifest = work / 'model.manifest'
command('python3', tool, 'manifest-create', keys, model_manifest, model)
command('python3', tool, 'sign-model', keys, model, signature, '--work', work,
        '--manifest', model_manifest)
assert signature.stat().st_size > 100
verified_digest = work / 'verified-digest.bin'
fsverity = ROOT / 'local/toolroot/usr/bin/fsverity'
if not fsverity.exists():
    command('sh', ROOT / 'tools/fetch-toolroot.sh')
assert fsverity.is_file()
env = dict(os.environ, LD_LIBRARY_PATH=str(fsverity.parents[1] / 'lib/x86_64-linux-gnu'))
external = subprocess.check_output([str(fsverity), 'digest', '--for-builtin-sig',
                                    str(model)], text=True, env=env).split()[0]
verified_digest.write_bytes(bytes.fromhex(external))
command('openssl', 'smime', '-verify', '-binary', '-inform', 'DER', '-in', signature,
        '-content', verified_digest, '-CAfile', keys / 'root.crt',
        '-out', work / 'verified-content')
original = model.read_bytes()
model.write_bytes(original + b'altered')
command('python3', tool, 'sign-model', keys, model, work / 'tampered.sig',
        '--work', work, '--manifest', model_manifest, success=False)
model.write_bytes(original)

source_uki = Path(os.environ.get('WL_SECUREBOOT_SCRATCH',
                                ROOT / 'local/tmp/way-releasekeys/build')) / 'kernel.unsigned.efi'
if source_uki.exists():
    unsigned = work / 'unsigned.efi'
    shutil.copyfile(source_uki, unsigned)
    command('python3', tool, 'sbat-set', unsigned, unsigned, '--generation', '1')
    sys.path.insert(0, str(ROOT / 'tools/release'))
    from release import sections
    assert way_generation(sections(unsigned)['.sbat']) == 1
    manifest = work / 'uki.manifest'
    command('python3', tool, 'manifest-create', keys, manifest, unsigned)
    signed = work / 'kernel.efi'
    command('python3', tool, 'sign-efi', keys, 'kernel', unsigned, signed,
            '--manifest', manifest)
    data = unsigned.read_bytes()
    unsigned.write_bytes(data + b'changed')
    command('python3', tool, 'sign-efi', keys, 'kernel', unsigned,
            work / 'changed.efi', '--manifest', manifest, success=False)
    unsigned.write_bytes(data)
    Path(str(manifest) + '.sig').write_bytes(b'corrupt')
    command('python3', tool, 'sign-efi', keys, 'kernel', unsigned,
            work / 'bad-manifest.efi', '--manifest', manifest, success=False)
    root_manifest = work / 'root.manifest'
    command('python3', tool, 'manifest-create', keys, root_manifest, unsigned)
    command('openssl', 'dgst', '-sha256', '-sign', keys / 'root.key',
            '-out', str(root_manifest) + '.sig', root_manifest)
    command('python3', tool, 'sign-efi', keys, 'kernel', unsigned,
            work / 'root-approved.efi', '--manifest', root_manifest, success=False)
    command('sbverify', '--cert', keys / 'kernel.crt', signed)
    command('sbverify', '--cert', keys / 'boot.crt', signed, success=False)
    pcrs = work / 'synthetic-pcrs.bin'
    pcrs.write_bytes(bytes(range(256)))
    enrolment, report = work / 'boot.enrolment', work / 'report.json'
    command('python3', tool, 'enrol', keys, signed, pcrs, enrolment, report,
            '--work', work, success=False)
    command('python3', tool, 'enrol', keys, signed, pcrs, enrolment, report,
            '--work', work, '--test-only-unverified')
    assert enrolment.read_text() == 'WAYBOOT01\n' + hashlib.sha256(pcrs.read_bytes()).hexdigest() + '\n'
    data = json.loads(report.read_text())
    assert len(data['predicted_pcr11_enter_initrd']) == 64
    assert '.linux' in data['measured_uki_sections_sha256']
    pcrs.write_bytes(bytes(256))
    command('python3', tool, 'enrol', keys, signed, pcrs, enrolment, report,
            '--work', work, '--test-only-unverified', success=False)
    scratch = Path(os.environ.get('WL_SECUREBOOT_SCRATCH',
                                  ROOT / 'local/tmp/way-releasekeys/build'))
    project_key = scratch / 'keys/project.key'
    assert project_key.is_file() and (scratch / 'release/kernel.key').is_file()
    command('python3', tool, 'check-project-key', scratch / 'release', project_key)
    copied_project_key = keys / 'project.key'
    shutil.copyfile(scratch / 'release/kernel.key', copied_project_key)
    refusal = command('python3', tool, 'check-project-key', scratch / 'release',
                      copied_project_key, success=False)
    assert 'staging project key equals a release key' in refusal.stderr
    vars_file = scratch / 'firmware/enrolled.fd'
    if vars_file.exists():
        sbat = work / 'next.sbat'
        command('python3', tool, 'revoke', keys, vars_file, work / 'revoked.fd',
                sbat, scratch / 'tools/usr/bin/virt-fw-vars', '--generation', '2',
                env={**os.environ, 'PYTHONPATH': str(scratch / 'tools/usr/lib/python3/dist-packages')})
        assert way_generation(sbat.read_text()) == 2
        rotated = work / 'rotated.efi'
        command('python3', tool, 'sbat-set', unsigned, rotated, '--generation', '2')
        assert way_generation(sections(rotated)['.sbat']) == 2
        command('python3', tool, 'sbat-set', rotated, work / 'downgrade.efi',
                '--generation', '1', success=False)
    image = ROOT / 'local/build/way-releasekeys/way-release.qcow2'
    assert image.is_file(), 'release image is required for host signature audit'
    command('python3', ROOT / 'tools/release/resign-image.py', 'verify',
            image, scratch / 'release', scratch / 'keys/project.crt',
            env={**os.environ, 'TMPDIR': str(scratch)})
    sys.path.insert(0, str(ROOT / 'image/secureboot'))
    from disk import copy_in, copy_out
    raw = work / 'staging-signature.raw'
    altered = work / 'staging-signature.qcow2'
    try:
        command('python3', ROOT / 'image/reproducible.py', 'convert-raw', image, raw)
        shipped_shim = work / 'shipped-shim.efi'
        staged_shim = work / 'staged-shim.efi'
        copy_out(raw, '/EFI/BOOT/BOOTX64.EFI', shipped_shim)
        command('sbsign', '--key', project_key, '--cert', scratch / 'keys/project.crt',
                '--output', staged_shim, shipped_shim)
        command('sbverify', '--cert', scratch / 'keys/project.crt', staged_shim)
        copy_in(raw, staged_shim, '/EFI/BOOT/BOOTX64.EFI')
        command('qemu-img', 'convert', '-O', 'qcow2', raw, altered)
        refusal = command('python3', ROOT / 'tools/release/resign-image.py', 'verify',
                          altered, scratch / 'release', scratch / 'keys/project.crt',
                          env={**os.environ, 'TMPDIR': str(scratch)}, success=False)
        assert 'staging project signature ships on boot' in refusal.stderr
    finally:
        raw.unlink(missing_ok=True)
        altered.unlink(missing_ok=True)
else:
    raise AssertionError('signed test UKI is required; build the release image first')

print('way-release host: PASS (hierarchy, manifest and staging signature refusals, fsverity digest, SBAT generation, enrolment)')
