#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only Secure Boot replay walk with a persistent private TPM and state disk."""
import os
import atexit
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
TOOLS = Path(os.environ['WL_AUDITQUOTE_UKIFY_TOOLS'])
KERNEL = Path(os.environ['WL_KERNEL_OUT'])
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out  # noqa: E402


def command(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


run = SCRATCH / ('replay-run-' + secrets.token_hex(4))
run.mkdir(mode=0o700)
state = run / 'state.img'
raw = run / 'disk.raw'
source_disk = run / 'source.qcow2'
middle_disk = run / 'middle.qcow2'
def clear_virtual_disks():
    for disk in (state, raw, source_disk, middle_disk):
        disk.unlink(missing_ok=True)
atexit.register(clear_virtual_disks)
command('mkfs.ext4', '-q', '-F', '-L', 'way-audit-replay', state, '64M')
vars_file = run / 'vars.fd'
shutil.copyfile(SCRATCH / 'firmware/enrolled.fd', vars_file)
shim = run / 'shim.efi'
signed_shim = run / 'shim.signed.efi'
medium = Path(os.environ.get('WL_SECUREBOOT_OUT', ROOT / 'local/build/way-secureboot')) / 'way-test.qcow2'
command(sys.executable, ROOT / 'image/reproducible.py', 'convert-raw', medium, raw)
copy_out(raw, '/EFI/BOOT/BOOTX64.EFI', shim)
command('sbsign', '--key', SCRATCH / 'keys/project.key', '--cert', SCRATCH / 'keys/project.crt',
        '--output', signed_shim, shim)
disks = {'source': source_disk, 'middle': middle_disk, 'return': source_disk}
for mode, disk in [('source', source_disk), ('middle', middle_disk)]:
    cmdline = 'console=ttyS0,115200 panic=-1 way.dmesg way.audit-replay=' + mode
    if mode == 'middle':
        cmdline += ' lsm=capability,landlock,yama,ipe,bpf,apparmor,ima'
    unsigned = run / (mode + '.unsigned.efi')
    signed = run / (mode + '.signed.efi')
    command('python3', TOOLS / 'usr/lib/systemd/ukify', 'build',
            '--stub=' + str(TOOLS / 'usr/lib/systemd/boot/efi/linuxx64.efi.stub'),
            '--linux=' + str(KERNEL / 'arch/x86/boot/bzImage'),
            '--initrd=' + str(ROOT / 'local/build' /
                              ('initramfs-' + os.environ['WL_AUDITQUOTE_SECUREBOOT_NAME'] + '.cpio.gz')),
            '--cmdline=' + cmdline,
            '--uname=' + (KERNEL / 'include/config/kernel.release').read_text().strip(),
            '--os-release=ID=way-auditquote-test', '--output=' + str(unsigned))
    command('sbsign', '--key', SCRATCH / 'keys/project.key',
            '--cert', SCRATCH / 'keys/project.crt', '--output', signed, unsigned)
    copy_in(raw, signed_shim, '/EFI/BOOT/BOOTX64.EFI')
    copy_in(raw, signed, '/EFI/Linux/way.efi')
    command('qemu-img', 'convert', '-O', 'qcow2', raw, disk)
    raw.unlink()
    if mode == 'source':
        command(sys.executable, ROOT / 'image/reproducible.py', 'convert-raw', medium, raw)

source_ok = 'WAY-AUDITQUOTE PASS Secure Boot source quoted and boot PCRs pinned'
middle_ok = 'WAY-AUDITQUOTE PASS pinned Secure Boot measurements caught permissive replay'
return_ok = 'WAY-AUDITQUOTE PASS returning Way boot kept forged predecessor weak'
tpm_state = run / 'tpm-state'
tpm_state.mkdir()
try:
    for mode, expected in [('source', source_ok), ('middle', middle_ok), ('return', return_ok)]:
        socket = run / 'tpm.sock'
        tpm_log = run / (mode + '-tpm.log')
        with tpm_log.open('wb') as tpm_output:
            tpm = subprocess.Popen([str(SCRATCH / 'tools/swtpm'), 'socket', '--tpm2',
                                    '--tpmstate', 'dir=' + str(tpm_state), '--ctrl',
                                    'type=unixio,path=' + str(socket), '--flags', 'not-need-init',
                                    '--seccomp', 'action=none'], stdout=tpm_output,
                                   stderr=subprocess.STDOUT)
            try:
                for _ in range(100):
                    if socket.exists():
                        break
                    if tpm.poll() is not None:
                        raise RuntimeError('swtpm exited; see ' + str(tpm_log))
                    time.sleep(0.05)
                else:
                    raise RuntimeError('swtpm socket timeout')
                serial = run / (mode + '-serial.log')
                output = run / (mode + '-boot.log')
                with output.open('wb') as boot_output:
                    result = subprocess.run([
                        'sh', str(ROOT / 'tools/instance/boot.sh'), 'way-auditquote-secure-' + mode,
                        str(disks[mode]), str(serial),
                        '-machine', 'smm=on', '-global', 'driver=cfi.pflash01,property=secure,value=on',
                        '-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' + str(SCRATCH / 'firmware/code.fd'),
                        '-drive', 'if=pflash,format=raw,unit=1,file=' + str(vars_file),
                        '-chardev', 'socket,id=waytpm,path=' + str(socket),
                        '-tpmdev', 'emulator,id=waytpm,chardev=waytpm',
                        '-device', 'tpm-tis,tpmdev=waytpm',
                        '-drive', 'file=' + str(state) + ',if=virtio,format=raw,cache=writeback'],
                        env={**os.environ, 'WL_INSTANCE_DISK_BOOT': '1', 'WL_VM_SECONDS': '240'},
                        stdout=boot_output, stderr=subprocess.STDOUT)
                text = serial.read_text(errors='replace') if serial.exists() else ''
                if result.returncode or 'WAY-TEST exit=0' not in text or expected not in text or \
                        'WAY-AUDITQUOTE FAILED' in text:
                    raise RuntimeError('Secure Boot ' + mode + ' failed; see ' + str(serial))
                # The guest's init printed its kernel log at the end (way.dmesg): no splat in it.
                command('sh', ROOT / 'tools/judge-boot.sh', '--name', 'auditquote-replay-' + mode,
                        '--console', serial, '--printed')
                print(f'way-auditquote Secure Boot {mode}: PASS ({serial})', flush=True)
            finally:
                tpm.terminate()
                tpm.wait(timeout=10)
                if socket.exists():
                    socket.unlink()
finally:
    state.unlink(missing_ok=True)
    source_disk.unlink(missing_ok=True)
    middle_disk.unlink(missing_ok=True)
