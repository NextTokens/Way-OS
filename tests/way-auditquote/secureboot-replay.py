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
import threading
import time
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
# Refused first, before any folder or disk is made, when the image is not there.
medium = sibling('sbimage').medium(ROOT, 'way-auditquote Secure Boot replay')
SCRATCH = Path(os.environ['WL_SECUREBOOT_SCRATCH'])
UKIS = SCRATCH / 'ukis'
KERNEL = Path(os.environ['WL_KERNEL_OUT'])
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out  # noqa: E402
_measured = sibling('measured')
GUEST_LINE, STUB_WARNING = _measured.GUEST_LINE, _measured.STUB_WARNING
refusal, unmeasured = _measured.refusal, _measured.unmeasured
Withhold = sibling('tpmproxy').Withhold

# Negative control (secureboot-unmeasured.sh): only a source boot, in which the TPM's answer
# to one of the firmware's commands does not come. It must be refused as not measured, and
# nothing pinned.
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
command(*ROOT_PYTHON, ROOT / 'image/reproducible.py', 'convert-raw', medium, raw)
copy_out(raw, '/EFI/BOOT/BOOTX64.EFI', shim)
# The loader and every UKI were signed in the builder guest by secureboot.sh (owner decision 10);
# this image must carry the very loader that was signed there.
if shim.read_bytes() != (UKIS / 'shim.efi').read_bytes():
    raise SystemExit(f'way-auditquote Secure Boot replay: FAIL; the loader of {medium} is not the one '
                     f'signed in the builder guest ({UKIS}/shim.efi): run secureboot.sh again')
signed_shim = UKIS / 'shim.signed.efi'
disks = {'source': source_disk, 'middle': middle_disk, 'return': source_disk}
for mode, disk in [('source', source_disk)] + ([] if CONTROL else [('middle', middle_disk)]):
    # The command line of each is in its UKI: way.audit-replay=<control|source|middle>, and the
    # middle boot's permissive LSM list (secureboot.sh, ukis.tsv).
    signed = UKIS / ('replay-' + ('control' if CONTROL else mode) + '.efi')
    command(*ROOT_PYTHON, ROOT / 'tools/product-kernel.py', '--uki', signed,
            KERNEL / 'arch/x86/boot/bzImage', 'Secure Boot audit replay UKI ' + mode)
    copy_in(raw, signed_shim, '/EFI/BOOT/BOOTX64.EFI')
    copy_in(raw, signed, '/EFI/Linux/way.efi')
    command('qemu-img', 'convert', '-O', 'qcow2', raw, disk)
    raw.unlink()
    if mode == 'source' and not CONTROL:
        command(*ROOT_PYTHON, ROOT / 'image/reproducible.py', 'convert-raw', medium, raw)

source_ok = 'WAY-AUDITQUOTE PASS Secure Boot source quoted and boot PCRs pinned'
middle_ok = 'WAY-AUDITQUOTE PASS pinned Secure Boot measurements caught permissive replay'
return_ok = 'WAY-AUDITQUOTE PASS returning Way boot kept forged predecessor weak'
product_refused = 'WAY-AUDITQUOTE PASS enrol-boot refused the unmeasured boot without files'
control_ok = 'WAY-AUDITQUOTE PASS unmeasured boot refused before anything was pinned'
control_measured = 'WAY-AUDITQUOTE FAILED the control boot was measured'
tpm_state = run / 'tpm-state'
tpm_state.mkdir()


def stop_tpm(tpm):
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


def withhold_answer(run, serial, origin):
    """The control's fault: the answer to one TPM command does not come (tpmproxy.py).

    It is handed over once the console has grown: the firmware prints nothing while it
    waits, so growth is the firmware moving on without the answer, and the kernel then
    finds a working TPM, as it did on 2026-11-17. The command is the first PCR_Extend sent
    WAY_AUDITQUOTE_STALL_AFTER seconds or more after QEMU's start: the firmware's measurement
    service turns itself off when an extension fails, while it shrugs off a failed query
    (a GetCapability withheld for 139 s on 2026-11-17 left the boot measured).
    WAY_AUDITQUOTE_STALL_SECONDS is the longest wait.
    """
    silent = []

    def note(what):
        line = f'{time.monotonic() - origin:9.3f} {what}'
        with (run / 'source-stall.log').open('a') as notes:
            notes.write(line + '\n')
        print('way-auditquote unmeasured-boot control:', line, flush=True)

    def moved_on():
        size = serial.stat().st_size if serial.exists() else 0
        if not silent:
            silent.append(size)
            note(f'the console holds {size} bytes while the firmware waits')
        if size > silent[0]:
            note('the console grew: the firmware moved on without the answer')
        return size > silent[0]
    return Withhold(run / 'tpm.sock', run / 'tpm-real.sock',
                    int(os.environ.get('WAY_AUDITQUOTE_STALL_COMMAND', '0x182'), 0),
                    float(os.environ.get('WAY_AUDITQUOTE_STALL_AFTER', '1')),
                    float(os.environ.get('WAY_AUDITQUOTE_STALL_SECONDS', '400')), moved_on, note)


def boot(mode, stall=False):
    """One boot of the walk on the persistent TPM: QEMU's exit status and the console text."""
    # QEMU connects to tpm.sock: the emulator itself, or in the control the relay before it.
    socket = run / 'tpm.sock'
    emulator = run / 'tpm-real.sock' if stall else socket
    tpm_log = run / (mode + '-tpm.log')
    serial = run / (mode + '-serial.log')
    # The TPM's own log of every command, kept beside the console log: when the firmware
    # and the kernel disagree about what was measured, this is the third witness.
    level = os.environ.get('WL_SECUREBOOT_TPM_LOG_LEVEL', '20')
    with tpm_log.open('ab') as tpm_output:
        tpm = subprocess.Popen([str(SCRATCH / 'tools/swtpm'), 'socket', '--tpm2',
                                '--tpmstate', 'dir=' + str(tpm_state), '--ctrl',
                                'type=unixio,path=' + str(emulator), '--flags', 'not-need-init',
                                '--seccomp', 'action=none',
                                '--log', 'level=' + level + ',file=' + str(tpm_log)],
                               stdout=tpm_output, stderr=subprocess.STDOUT)
        origin = time.monotonic()
        logged = threading.Event()
        relay = None
        logger = threading.Thread(target=timed_tpm_log, args=(tpm_log, serial, origin, logged))
        logger.start()
        try:
            for _ in range(100):
                if emulator.exists():
                    break
                if tpm.poll() is not None:
                    raise RuntimeError('swtpm exited; see ' + str(tpm_log))
                time.sleep(0.05)
            else:
                raise RuntimeError('swtpm socket timeout')
            if stall:
                relay = withhold_answer(run, serial, origin)
                relay.start()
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
            if relay is not None:
                relay.stop()
            stop_tpm(tpm)
            logged.set()
            logger.join()
            for path in (socket, emulator):
                path.unlink(missing_ok=True)


def control():
    """The stalled source boot must say it was not measured; the product must refuse it."""
    code, text, serial = boot('source', stall=True)
    shown = unmeasured(text)
    problems = []
    if control_measured in text:
        problems.append('the firmware measured the boot although one answer of its TPM was '
                        'withheld: see source-stall.log (WAY_AUDITQUOTE_STALL_AFTER, '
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
    # --unmeasured: this boot's firmware is made to fail measuring, and the stub says so.
    command('sh', ROOT / 'tools/judge-boot.sh', '--name', 'auditquote-unmeasured-control',
            '--console', serial, '--printed', '--unmeasured',
            '--scope', 'guest:signed', '--scope', 'probe:auditquote-replay')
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
                '--console', serial, '--printed', '--measured',
            '--scope', 'guest:signed', '--scope', 'probe:auditquote-replay')
        print(f'way-auditquote Secure Boot {mode}: PASS ({serial})', flush=True)
finally:
    state.unlink(missing_ok=True)
    source_disk.unlink(missing_ok=True)
    middle_disk.unlink(missing_ok=True)
