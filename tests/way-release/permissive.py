#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check release-produced enrolment against a forged permissive boot in QEMU."""
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

from quote import replay
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
OUT = Path(os.environ['WL_SECUREBOOT_OUT'])
KERNEL = Path(os.environ['WL_KERNEL_OUT'])
sys.path.insert(0, str(ROOT / 'image/secureboot'))
sys.path.append(str(ROOT / 'tests/way-auditquote'))  # measured.py: appended, shadows nothing
from disk import copy_in  # noqa: E402
from measured import refusal  # noqa: E402
sys.path.append(str(ROOT / 'tools/release'))  # guest_step.py: appended, shadows nothing
import guest_step  # noqa: E402


PERMISSIVE = r'''set -eu
T="python3 tools/release/release.py"
for mode in source middle; do
    cp "$IN/$mode.efi" "$WORK/$mode.unsigned.efi"
    $T sbat-set "$WORK/$mode.unsigned.efi" "$WORK/$mode.unsigned.efi" --generation 1
    $T manifest-create "$KEYS" "$WORK/$mode.manifest" "$WORK/$mode.unsigned.efi"
    $T sign-efi "$KEYS" kernel "$WORK/$mode.unsigned.efi" "$OUT/$mode.signed.efi" --manifest "$WORK/$mode.manifest"
    cp "$WORK/$mode.unsigned.efi" "$WORK"/$mode.manifest* "$OUT/"
done
'''

def command(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def unmeasured(mode, serial, text):
    """Not a verdict on the release: a boot the firmware did not measure is named as such."""
    message = refusal('way-release permissive', mode, text,
                      f'{serial}, {serial.parent}/{mode}-tpm.log')
    if message:
        raise RuntimeError(message)


def measured_log(serial, boot):
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        text = serial.read_text(errors='replace').replace('\r', '') if serial.exists() else ''
        if ('WAY-RELEASE-EVENTLOG-END' in text and
                re.search(r'WAY-RELEASE-PCRS [0-9a-f]{512}', text)):
            return text
        unmeasured('source', serial, text)
        if boot.poll() is not None:
            raise RuntimeError('source guest exited before measurement: ' + str(serial))
        time.sleep(.1)
    raise RuntimeError('timed out waiting for source boot measurements: ' + str(serial))


def main():
    run = SCRATCH / ('permissive-run-' + secrets.token_hex(4))
    run.mkdir(mode=0o700)
    state = run / 'state.img'
    raw = run / 'disk.raw'
    disks = {mode: run / (mode + '.qcow2') for mode in ('source', 'middle')}
    vars_file = run / 'vars.fd'
    code = run / 'code.fd'
    shutil.copyfile(SCRATCH / 'firmware/enrolled.fd', vars_file)
    shutil.copyfile(SCRATCH / 'firmware/code.fd', code)
    tpm_state = run / 'tpm-state'
    tpm_state.mkdir()
    command('mkfs.ext4', '-q', '-F', '-L', 'way-release-replay', state, '64M')
    medium = OUT / 'way-release.qcow2'
    uki = {}
    guest_signed = None
    if os.environ.get('WL_INSTANCE_DIST', 'debian') == 'debian':
        # Both modes' UKIs: SBAT level, the gate's approval and the kernel role's signature, in one
        # builder guest session (tools/release/guest-step-run.sh).
        keys = run / 'sign-keys'
        keys.mkdir(mode=0o700)
        for cert in (SCRATCH / 'release').glob('*.crt'):
            shutil.copyfile(cert, keys / cert.name)
        for role in ('approval', 'kernel'):
            shutil.copyfile(SCRATCH / 'release' / (role + '.key'), keys / (role + '.key'))
            (keys / (role + '.key')).chmod(0o600)
        try:
            guest_signed = guest_step.run('release-permissive-ukis', run / 'sign', PERMISSIVE,
                                          {mode + '.efi': SCRATCH / 'ukis' / ('permissive-' + mode + '.efi')
                                           for mode in disks}, keys=keys)
        finally:
            shutil.rmtree(keys)
    for mode in disks:
        unsigned = run / (mode + '.unsigned.efi')
        signed = run / (mode + '.signed.efi')
        manifest = run / (mode + '.manifest')
        # Assembled in the builder guest by quote.sh (owner decision 10), with the command line
        # 'console=ttyS0,115200 panic=-1 way.release-permissive=<mode>' and, for the middle boot,
        # the permissive LSM list; it is signed here by the gate below.
        if os.environ.get('WL_INSTANCE_DIST', 'debian') == 'debian':
            # Owner decision 10: made in a builder guest with the release keys (guest_signed below).
            for suffix, target in (('.unsigned.efi', unsigned), ('.signed.efi', signed)):
                shutil.copyfile(guest_signed / (mode + suffix), target)
            for record in guest_signed.glob(mode + '.manifest*'):
                shutil.copyfile(record, run / record.name)
        else:
            # <earlier-base> the earlier base only (unit B10 removes it): signed here.
            shutil.copyfile(SCRATCH / 'ukis' / ('permissive-' + mode + '.efi'), unsigned)
            command('python3', ROOT / 'tools/release/release.py', 'sbat-set',
                    unsigned, unsigned, '--generation', '1')
            command('python3', ROOT / 'tools/release/release.py', 'manifest-create',
                    SCRATCH / 'release', manifest, unsigned)
            command('python3', ROOT / 'tools/release/release.py', 'sign-efi',
                    SCRATCH / 'release', 'kernel', unsigned, signed, '--manifest', manifest)
            # </earlier-base>
        command('python3', ROOT / 'tools/product-kernel.py', '--uki', signed,
                KERNEL / 'arch/x86/boot/bzImage', 'release test UKI ' + mode)
        command('python3', ROOT / 'image/reproducible.py', 'convert-raw', medium, raw)
        copy_in(raw, signed, '/EFI/Linux/way.efi')
        command('qemu-img', 'convert', '-O', 'qcow2', raw, disks[mode])
        raw.unlink()
        uki[mode] = signed
    env = {**os.environ, 'WL_INSTANCE_DISK_BOOT': '1', 'WL_VM_SECONDS': '420'}
    try:
        for mode in disks:
            socket = run / 'tpm.sock'
            # The software TPM logs its commands: evidence when a boot was not measured.
            tpm_log = run / (mode + '-tpm.log')
            with tpm_log.open('ab') as tpm_output:
                tpm = subprocess.Popen([str(SCRATCH / 'tools/swtpm'), 'socket', '--tpm2',
                                        '--tpmstate', 'dir=' + str(tpm_state), '--ctrl',
                                        'type=unixio,path=' + str(socket), '--flags', 'not-need-init',
                                        '--seccomp', 'action=none',
                                        '--log', 'level=20,file=' + str(tpm_log)],
                                       stdout=tpm_output, stderr=subprocess.STDOUT)
                boot = None
                try:
                    for _ in range(100):
                        if socket.exists():
                            break
                        if tpm.poll() is not None:
                            raise RuntimeError('private swtpm stopped')
                        time.sleep(.05)
                    else:
                        raise RuntimeError('private swtpm socket timeout')
                    serial = run / (mode + '-serial.log')
                    args = ['sh', str(ROOT / 'tools/instance/boot.sh'),
                            'way-release-permissive-' + mode, str(disks[mode]), str(serial),
                            '-machine', 'smm=on', '-global',
                            'driver=cfi.pflash01,property=secure,value=on',
                            '-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' + str(code),
                            '-drive', 'if=pflash,format=raw,unit=1,file=' + str(vars_file),
                            '-chardev', 'socket,id=waytpm,path=' + str(socket),
                            '-tpmdev', 'emulator,id=waytpm,chardev=waytpm',
                            '-device', 'tpm-tis,tpmdev=waytpm',
                            '-drive', 'file=' + str(state) + ',if=virtio,format=raw,cache=writeback']
                    with (run / (mode + '-boot.log')).open('wb') as boot_output:
                        boot = subprocess.Popen(args, stdin=subprocess.PIPE,
                                                stdout=boot_output, stderr=subprocess.STDOUT,
                                                env={**env, 'WL_INSTANCE_CONSOLE': '1'})
                        if mode == 'source':
                            text = measured_log(serial, boot)
                            if boot.poll() is not None:
                                raise RuntimeError('source guest exited before offline enrolment')
                            match = re.search(r'WAY-RELEASE-PCRS ([0-9a-f]{512})', text)
                            assert match is not None
                            raw_pcr = bytes.fromhex(match[1])
                            replayed = replay(text, raw_pcr, uki[mode])
                            (run / 'trusted-pcrs.bin').write_bytes(raw_pcr)
                            assert replayed == raw_pcr
                            enrol = run / 'boot.enrolment'
                            command('python3', ROOT / 'tools/release/release.py', 'enrol',
                                    SCRATCH / 'release', uki[mode], run / 'trusted-pcrs.bin',
                                    enrol, run / 'enrolment.json', '--work', run,
                                    '--event-log', serial)
                            assert boot.stdin is not None
                            boot.stdin.write((enrol.read_text().splitlines()[1] + '\n').encode())
                            boot.stdin.flush()
                        if boot.wait(timeout=450):
                            raise RuntimeError(mode + ' QEMU boot failed: ' + str(serial))
                    text = serial.read_text(errors='replace')
                    unmeasured(mode, serial, text)
                    expected = ('WAY-RELEASE PASS release enrolment quotes clean source' if mode == 'source'
                                else 'WAY-RELEASE PASS release enrolment keeps permissive replay weak')
                    if 'WAY-TEST exit=0' not in text or expected not in text:
                        raise RuntimeError(mode + ' verdict failed: ' + str(serial))
                    # The guest's init hands its kernel log over at the end: whole, and no splat in it.
                    command('sh', ROOT / 'tools/judge-boot.sh', '--name', 'release-permissive-' + mode,
                            '--console', serial, '--printed', '--measured',
                        '--scope', 'guest:signed', '--scope', 'probe:release-permissive')
                    print('way-release permissive', mode, 'PASS', serial, flush=True)
                finally:
                    if boot is not None and boot.poll() is None:
                        boot.terminate()
                        boot.wait(timeout=10)
                    tpm.terminate()
                    tpm.wait(timeout=10)
                    socket.unlink(missing_ok=True)
    finally:
        for disk in (*disks.values(), state, raw):
            disk.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
