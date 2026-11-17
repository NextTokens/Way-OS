#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only Secure Boot replay walk with a persistent private TPM and state disk."""
import os
import atexit
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
TOOLS = Path(os.environ['WL_AUDITQUOTE_UKIFY_TOOLS'])
KERNEL = Path(os.environ['WL_KERNEL_OUT'])
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out  # noqa: E402
from measured import GUEST_LINE, STUB_WARNING, refusal, unmeasured  # noqa: E402

# Negative control (secureboot-unmeasured.sh): only a source boot, with its TPM stopped
# while the firmware runs. It must be refused as not measured, and nothing pinned.
CONTROL = os.environ.get('WAY_AUDITQUOTE_CONTROL') == 'unmeasured'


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
for mode, disk in [('source', source_disk)] + ([] if CONTROL else [('middle', middle_disk)]):
    cmdline = 'console=ttyS0,115200 panic=-1 way.audit-replay=' + ('control' if CONTROL else mode)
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
    if mode == 'source' and not CONTROL:
        command(sys.executable, ROOT / 'image/reproducible.py', 'convert-raw', medium, raw)

source_ok = 'WAY-AUDITQUOTE PASS Secure Boot source quoted and boot PCRs pinned'
middle_ok = 'WAY-AUDITQUOTE PASS pinned Secure Boot measurements caught permissive replay'
return_ok = 'WAY-AUDITQUOTE PASS returning Way boot kept forged predecessor weak'
product_refused = 'WAY-AUDITQUOTE PASS enrol-boot refused the unmeasured boot without files'
control_ok = 'WAY-AUDITQUOTE PASS unmeasured boot refused before anything was pinned'
control_measured = 'WAY-AUDITQUOTE FAILED the control boot was measured'
tpm_state = run / 'tpm-state'
tpm_state.mkdir()


def stop_tpm(tpm):
    # A stopped process acts on nothing but SIGCONT and SIGKILL: continue it first.
    tpm.send_signal(signal.SIGCONT)
    tpm.terminate()
    try:
        tpm.wait(timeout=10)
    except subprocess.TimeoutExpired:
        tpm.kill()
        tpm.wait(timeout=10)


def timed_tpm_log(tpm_log, serial, origin, done):
    """A copy of the TPM's log saying when each part arrived: swtpm prints no times.

    Seconds since the TPM was started, read every 20 ms; a line marks QEMU's start. It only
    reads the log, so it cannot hold the TPM up.
    """
    with tpm_log.open('rb') as source, \
            (tpm_log.parent / (tpm_log.stem + '-timed.log')).open('w') as copy:
        pending, qemu = b'', False
        while True:
            ended = done.wait(0.02)
            stamp = f'{time.monotonic() - origin:9.3f} '
            if not qemu and serial.exists():
                qemu = True
                copy.write(stamp + '== QEMU started (its console log appeared)\n')
            lines = (pending + source.read()).split(b'\n')
            pending = lines.pop()
            for line in lines:
                copy.write(stamp + line.decode(errors='replace') + '\n')
            copy.flush()
            if ended:
                break
        if pending:
            copy.write(stamp + pending.decode(errors='replace') + '\n')


def stall_tpm(tpm, serial, origin, done):
    """Keep the firmware from its TPM until it gives up, as host load did on 2026-11-17.

    The firmware is single-threaded and prints nothing while it waits for the TPM's answer
    (it waited 100 s for one without giving up when that was tried). So the TPM is continued
    as soon as the console grows, which is the firmware moving on without the answer: the
    kernel then finds a working TPM, as it did that day. WAY_AUDITQUOTE_STALL_SECONDS is the
    longest stop.
    """
    after = float(os.environ.get('WAY_AUDITQUOTE_STALL_AFTER', '1'))
    seconds = float(os.environ.get('WAY_AUDITQUOTE_STALL_SECONDS', '300'))

    def note(what):
        line = f'{time.monotonic() - origin:9.3f} {what}'
        with (run / 'source-stall.log').open('a') as notes:
            notes.write(line + '\n')
        print('way-auditquote unmeasured-boot control:', line, flush=True)
    while not serial.exists():  # QEMU creates its console log when it starts
        if done.wait(0.05):
            return
    note('QEMU started')
    if done.wait(after):
        return
    tpm.send_signal(signal.SIGSTOP)
    silent = serial.stat().st_size
    note(f'software TPM stopped; the console holds {silent} bytes')
    deadline = time.monotonic() + seconds
    reason = f'after the longest stop of {seconds:g} s: the firmware never moved on'
    while time.monotonic() < deadline:
        if done.wait(0.05):
            reason = 'the boot had already ended'
            break
        if serial.stat().st_size > silent:
            reason = 'the console grew: the firmware moved on without the answer'
            break
    tpm.send_signal(signal.SIGCONT)
    note('software TPM continued, ' + reason)


def boot(mode, stall=False):
    """One boot of the walk on the persistent TPM: QEMU's exit status and the console text."""
    socket = run / 'tpm.sock'
    tpm_log = run / (mode + '-tpm.log')
    serial = run / (mode + '-serial.log')
    # The TPM's own log of every command, kept beside the console log: when the firmware
    # and the kernel disagree about what was measured, this is the third witness.
    level = os.environ.get('WL_SECUREBOOT_TPM_LOG_LEVEL', '20')
    with tpm_log.open('ab') as tpm_output:
        tpm = subprocess.Popen([str(SCRATCH / 'tools/swtpm'), 'socket', '--tpm2',
                                '--tpmstate', 'dir=' + str(tpm_state), '--ctrl',
                                'type=unixio,path=' + str(socket), '--flags', 'not-need-init',
                                '--seccomp', 'action=none',
                                '--log', 'level=' + level + ',file=' + str(tpm_log)],
                               stdout=tpm_output, stderr=subprocess.STDOUT)
        origin = time.monotonic()
        done, logged = threading.Event(), threading.Event()
        staller = None
        logger = threading.Thread(target=timed_tpm_log, args=(tpm_log, serial, origin, logged))
        logger.start()
        try:
            for _ in range(100):
                if socket.exists():
                    break
                if tpm.poll() is not None:
                    raise RuntimeError('swtpm exited; see ' + str(tpm_log))
                time.sleep(0.05)
            else:
                raise RuntimeError('swtpm socket timeout')
            if stall:
                staller = threading.Thread(target=stall_tpm, args=(tpm, serial, origin, done))
                staller.start()
            with (run / (mode + '-boot.log')).open('wb') as boot_output:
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
                    env={**os.environ, 'WL_INSTANCE_DISK_BOOT': '1',
                         'WL_VM_SECONDS': '600' if stall else '240'},
                    stdout=boot_output, stderr=subprocess.STDOUT)
            text = serial.read_text(errors='replace') if serial.exists() else ''
            return result.returncode, text, serial
        finally:
            done.set()
            if staller is not None:
                staller.join()
            stop_tpm(tpm)
            logged.set()
            logger.join()
            if socket.exists():
                socket.unlink()


def control():
    """The stalled source boot must say it was not measured; the product must refuse it."""
    code, text, serial = boot('source', stall=True)
    shown = unmeasured(text)
    problems = []
    if control_measured in text:
        problems.append('the firmware measured the boot although its TPM was stopped: the stall '
                        'came too late or was too short (WAY_AUDITQUOTE_STALL_AFTER, '
                        'WAY_AUDITQUOTE_STALL_SECONDS)')
    # The mechanism of 2026-11-17: the firmware offers its measurement service and refuses
    # the kernel stub's two measurements. Without the warning another failure was produced.
    if not any(line.startswith(STUB_WARNING) for line in shown):
        problems.append("the console lacks the kernel stub's warning (" + STUB_WARNING + ')')
    if not any(line.startswith(GUEST_LINE) for line in shown):
        problems.append('the guest did not print ' + GUEST_LINE)
    if product_refused not in text:
        problems.append('enrol-boot did not refuse the boot')
    if source_ok in text:
        problems.append('the boot was pinned')
    if code or 'WAY-TEST exit=0' not in text or control_ok not in text:
        problems.append('the guest did not end with the refusal as its passing outcome')
    evidence = f'{serial}, {run}/source-tpm-timed.log, {run}/source-stall.log'
    if problems:
        raise SystemExit('way-auditquote unmeasured-boot control: FAIL (' + '; '.join(problems) +
                         '); see ' + evidence)
    # The guest's init hands its kernel log over at the end: whole, and no splat in it.
    command('sh', ROOT / 'tools/judge-boot.sh', '--name', 'auditquote-unmeasured-control',
            '--console', serial, '--printed')
    print('way-auditquote unmeasured-boot control: PASS (refused: ' + ' | '.join(shown) +
          '); evidence ' + evidence, flush=True)


try:
    if CONTROL:
        control()
        sys.exit(0)
    for mode, expected in [('source', source_ok), ('middle', middle_ok), ('return', return_ok)]:
        code, text, serial = boot(mode)
        # Not the product's verdict: a boot the firmware did not measure is named as such.
        message = refusal('way-auditquote Secure Boot replay', mode, text,
                          f'{serial}, {run}/{mode}-tpm.log')
        if message:
            raise SystemExit(message)
        if code or 'WAY-TEST exit=0' not in text or expected not in text or \
                'WAY-AUDITQUOTE FAILED' in text:
            raise RuntimeError('Secure Boot ' + mode + ' failed; see ' + str(serial))
        # The guest's init hands its kernel log over at the end: whole, and no splat in it.
        command('sh', ROOT / 'tools/judge-boot.sh', '--name', 'auditquote-replay-' + mode,
                '--console', serial, '--printed')
        print(f'way-auditquote Secure Boot {mode}: PASS ({serial})', flush=True)
finally:
    state.unlink(missing_ok=True)
    source_disk.unlink(missing_ok=True)
    middle_disk.unlink(missing_ok=True)
