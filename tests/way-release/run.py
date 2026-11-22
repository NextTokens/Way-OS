#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside judge for release key boot, dbx revocation and key rotation."""
import importlib.util
import json
import os
from pathlib import Path
import re
import time
import secrets
import shutil
import subprocess
import sys
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
KEYS = SCRATCH / 'release'
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out  # noqa: E402
sys.path.insert(0, str(ROOT / 'tools/release'))
from release import sections, way_generation  # noqa: E402
import guest_step  # noqa: E402

spec = importlib.util.spec_from_file_location('secure_walk', ROOT / 'tests/way-secureboot/walk.py')
assert spec is not None and spec.loader is not None
secure_walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(secure_walk)
spec = importlib.util.spec_from_file_location('firmware', ROOT / 'tests/way-secureboot/firmware.py')
firmware = importlib.util.module_from_spec(spec)
spec.loader.exec_module(firmware)  # the firmware's wording: expected, not yet seen in a guest


ROTATION = r'''set -eu
T="python3 tools/release/release.py"
mkdir -p "$WORK/gate" "$OUT/gate"
cp "$IN/old.efi" "$OUT/next.unsigned.efi"
sbattach --remove "$OUT/next.unsigned.efi"
$T sbat-set "$OUT/next.unsigned.efi" "$OUT/next.unsigned.efi" --generation 2
$T manifest-create "$KEYS" "$WORK/gate/next.manifest" "$OUT/next.unsigned.efi"
$T sign-efi "$KEYS" kernel "$OUT/next.unsigned.efi" "$OUT/next.signed.efi" --name kernel-next --manifest "$WORK/gate/next.manifest"
$T revoke "$KEYS" "$IN/enrolled.fd" "$OUT/revoked.fd" "$OUT/next.sbat" library --uki "$IN/old.efi" --generation 2
cp "$WORK"/gate/next.manifest* "$OUT/gate/"
'''


def command(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def release_modules(boot):
    """The kernel was given the module certificate only; the gate signed the modules.

    Signatures are enforced, so the two modules the image loads at boot are
    present only if the kernel accepts the release module subkey.
    """
    loaded = boot.command("grep -c -E '^(way_engine|way_decide) ' /proc/modules", expected=None)
    assert re.search(r'^2$', loaded, re.M), 'release-signed modules are not loaded: ' + loaded


def main():
    run = SCRATCH / ('release-run-' + secrets.token_hex(4))
    run.mkdir(mode=0o700)
    medium = Path(os.environ['WL_SECUREBOOT_OUT']) / 'way-release.qcow2'
    installed = run / 'installed.qcow2'
    raw = run / 'installed.raw'
    old_disk = run / 'old.qcow2'
    next_disk = run / 'next.qcow2'
    # swtpm's AF_UNIX path limit requires a short per-run firmware directory.
    runtime = SCRATCH / ('fw-' + secrets.token_hex(3))
    (runtime / 'firmware').mkdir(parents=True)
    (runtime / 'tools').mkdir()
    for name in ('code.fd', 'blank.fd', 'enrolled.fd'):
        shutil.copyfile(SCRATCH / 'firmware' / name, runtime / 'firmware' / name)
    shutil.copy2(SCRATCH / 'tools/swtpm', runtime / 'tools/swtpm')
    vars_file = runtime / 'firmware/enrolled.fd'
    os.environ['WL_SECUREBOOT_SCRATCH'] = str(runtime)
    try:
        secure_walk.walk.install(medium, installed)
        password = 'release' + secrets.token_hex(9)
        boot = secure_walk.Boot(installed, runtime / 'first')
        try:
            boot.setup(password, 'yes', 'yes')
            boot.login(password)
            assert '7.3.4-way' in boot.command('uname -r')
            # Secure Boot as the firmware states it: the UEFI SecureBoot variable, read through
            # efivarfs as the login user (efivarfs files are 0644 and lockdown does not restrict
            # reading them). Its four attribute bytes are skipped; the fifth is the state, 1 when
            # on. The kernel log is no source here: CONFIG_SECURITY_DMESG_RESTRICT refuses it to
            # the login user. The kernel's own "Secure boot enabled" is asserted at login, from
            # journalctl -k (tests/way-secureboot/walk.py, Boot.login).
            state = boot.command("printf 'WAY-SECUREBOOT-VAR'; od -An -tu1 -j4 -N1 "
                                 "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
            value = re.search(r'WAY-SECUREBOOT-VAR\s+(\d+)', state)
            assert value and value[1] == '1', f'the firmware does not report Secure Boot on: {state}'
            release_modules(boot)
            boot.poweroff()
        finally:
            boot.close()
        print('release kernel subkey: authenticated Secure Boot guest, gate-signed modules loaded PASS',
              flush=True)
        command('python3', ROOT / 'image/reproducible.py', 'convert-raw', installed, raw)
        old_uki = run / 'old.efi'
        copy_out(raw, '/EFI/Linux/way.efi', old_uki)
        # The kernel the checked release UKI carries: the rotated UKI must carry it too.
        old_kernel = run / 'old-linux.efi'
        old_kernel.write_bytes(sections(old_uki)['.linux'])
        command('qemu-img', 'convert', '-O', 'qcow2', raw, old_disk)
        next_unsigned = run / 'next.unsigned.efi'
        next_signed = run / 'next.signed.efi'
        next_manifest = run / 'next.manifest'
        revoked = run / 'revoked.fd'
        if os.environ.get('WL_INSTANCE_DIST', 'debian') == 'debian':
            # Owner decision 10: the next release UKI (its SBAT generation raised and signed with
            # the kernel-next subkey through the gate) and the revocation of the old one in the
            # variable store are made in a builder guest (tools/release/guest-step-run.sh).
            # Only what the step uses: the hierarchy's certificates, the approval and kernel-next keys.
            step_keys = run / 'rotation-keys'
            step_keys.mkdir(mode=0o700)
            for cert in KEYS.glob('*.crt'):
                shutil.copyfile(cert, step_keys / cert.name)
            for role in ('approval', 'kernel-next'):
                shutil.copyfile(KEYS / (role + '.key'), step_keys / (role + '.key'))
                (step_keys / (role + '.key')).chmod(0o600)
            try:
                out = guest_step.run('release-rotation', run / 'rotation', ROTATION,
                                     {'old.efi': old_uki, 'enrolled.fd': vars_file}, keys=step_keys)
            finally:
                shutil.rmtree(step_keys)
            for name, target in (('next.unsigned.efi', next_unsigned), ('next.signed.efi', next_signed),
                                 ('revoked.fd', revoked), ('next.sbat', run / 'next.sbat')):
                shutil.copyfile(out / name, target)
            for record in (out / 'gate').iterdir():
                shutil.copyfile(record, run / record.name)
            assert way_generation(sections(next_unsigned)['.sbat']) == 2, \
                'rotated UKI did not carry the new SBAT component generation'
            command('python3', ROOT / 'tools/product-kernel.py', '--uki', next_signed, old_kernel,
                    'rotated release UKI')
            copy_in(raw, next_signed, '/EFI/Linux/way.efi')
            command('qemu-img', 'convert', '-O', 'qcow2', raw, next_disk)
        else:
            # <earlier-base> the earlier base only (unit B10 removes it): made here.
            shutil.copyfile(old_uki, next_unsigned)
            command('sbattach', '--remove', next_unsigned)
            command('python3', ROOT / 'tools/release/release.py', 'sbat-set',
                    next_unsigned, next_unsigned, '--generation', '2')
            assert way_generation(sections(next_unsigned)['.sbat']) == 2, \
                'rotated UKI did not carry the new SBAT component generation'
            command('python3', ROOT / 'tools/release/release.py', 'manifest-create', KEYS,
                    next_manifest, next_unsigned)
            command('python3', ROOT / 'tools/release/release.py', 'sign-efi', KEYS,
                    'kernel', next_unsigned, next_signed, '--name', 'kernel-next',
                    '--manifest', next_manifest)
            command('python3', ROOT / 'tools/product-kernel.py', '--uki', next_signed, old_kernel,
                    'rotated release UKI')
            copy_in(raw, next_signed, '/EFI/Linux/way.efi')
            command('qemu-img', 'convert', '-O', 'qcow2', raw, next_disk)
            command('python3', ROOT / 'tools/release/release.py', 'revoke', KEYS,
                    vars_file, revoked, run / 'next.sbat',
                    SCRATCH / 'tools/usr/bin/virt-fw-vars', '--uki', old_uki, '--generation', '2')
            # </earlier-base>
        assert way_generation((run / 'next.sbat').read_text()) == 2, \
            'SBAT component_generation did not advance'
        shutil.copyfile(revoked, vars_file)
        boot = secure_walk.Boot(old_disk, runtime / 'revoked-old')
        try:
            # Both UKI slots hold the revoked UKI: the firmware refuses its boot entry for each,
            # then starts the signed removable-path loader, whose UKI load it refuses too.
            boot.wait(firmware.UKI_REFUSED, timeout=90)
            time.sleep(2)
            text = boot.text()
            for slot in ('way.efi', 'way-previous.efi'):
                assert firmware.refused(text, slot), f'the firmware did not refuse the {slot} boot entry'
            assert firmware.started(text), 'firmware did not start the signed loader'
            assert not re.search(r'Linux version|Choose a password|[\w-]+ login:', boot.text())
        finally:
            boot.close()
        print('revoked kernel subkey: old UKI explicitly refused PASS', flush=True)
        boot = secure_walk.Boot(next_disk, runtime / 'rotated')
        try:
            boot.login(password)
            assert '7.3.4-way' in boot.command('uname -r')
            release_modules(boot)
            boot.poweroff()
        finally:
            boot.close()
        print('new kernel subkey: re-signed UKI booted PASS', flush=True)
        (run / 'verdict.json').write_text(json.dumps({'verdict': 'PASS', 'old_key_boot': True,
            'revoked_key_refused': True, 'new_key_boot': True}, indent=2) + '\n')
    finally:
        for disk in (installed, raw, old_disk, next_disk):
            disk.unlink(missing_ok=True)
    print('way-release outside judge: PASS', run, flush=True)


if __name__ == '__main__':
    main()
