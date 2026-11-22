#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside judge of docs/preview-recovery.md: break an installed preview on purpose, then
bring it back by the documented procedure, with nothing from inside the broken VM.

  uki   the Secure Boot image in secure mode (its shipped variable store):
        1. a current UKI with an altered command line: the firmware refuses it and starts the
           previous UKI by itself (level 1); the account, the setup and the files are there;
        2. both UKI slots damaged: nothing boots, the firmware refuses each;
        3. tools/preview-recover.py boot-chain from the pristine image (level 2): the current
           UKI boots again, with everything on the root filesystem kept.
  grub  the standard image (BIOS GRUB):
        1. a boot menu whose entries name a kernel file that is not there: GRUB stops;
        2. level 2 restore, then a wrong kernel command line (init= of a missing program): the
           kernel cannot start user space and panics (on purpose; its lines are reported, not
           judged);
        3. level 2 restore again: the system boots, everything kept.
Both kinds end with tools/preview-recover.py save-home (level 3's copy) holding the walk's
file. Every boot that reaches the login ends in a judged power-off (tools/judge-boot.sh,
through the image walk's Boot); boots that never start a kernel or that panic on purpose are
not judged for splats and say so.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import sys
import time
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out  # noqa: E402
sys.path.insert(0, str(ROOT / 'tools'))
import readback  # noqa: E402

_raw_tr = os.environ.get('WL_TOOLROOT')
_tr_root = Path(_raw_tr) if _raw_tr and Path(_raw_tr).is_absolute() else ROOT / (_raw_tr or 'local/toolroot-debian')
DEBUGFS = _tr_root / 'usr/sbin/debugfs'
RECOVER = ROOT / 'tools/preview-recover.py'
MISSING_INIT = '/way-recovery-missing-init'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The firmware's wording, expected and not yet seen in a guest; never the entry number.
firmware = load('firmware', 'tests/way-secureboot/firmware.py')


class Disk:
    """Edits of an installed disk from outside, on a private raw copy: what a person with only
    the VM's disk file could do to it (or what a fault could)."""

    def __init__(self, disk, run, walk):
        self.disk, self.run, self.walk = disk, run, walk

    def __enter__(self):
        self.raw = self.run / 'edit.raw'
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(self.disk), str(self.raw)], check=True)
        self.layout = self.walk.partitions(self.raw)
        return self

    def __exit__(self, kind, *_):
        try:
            if kind is None:
                edited = self.run / 'edited.qcow2'
                subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', '-S', '4k', str(self.raw), str(edited)],
                               check=True)
                os.replace(edited, self.disk)
        finally:
            self.raw.unlink(missing_ok=True)

    def digest(self, name):
        return self.walk.partition_digest(self.raw, self.layout[name])

    def uki_with_cmdline_flipped(self, slot):
        """The UKI in `slot` with one byte of its signed .cmdline section changed."""
        uki = self.run / f'{slot.rsplit("/", 1)[1]}.altered'
        uki.unlink(missing_ok=True)
        copy_out(self.raw, slot, uki)
        data = bytearray(uki.read_bytes())
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
        for index in range(count):
            entry = pe + 24 + optional + 40 * index
            if data[entry:entry + 8].rstrip(b'\0') == b'.cmdline':
                length, start = struct.unpack_from('<II', data, entry + 16)
                data[start + length // 2] ^= 0x20
                break
        else:
            raise AssertionError(f'{slot} has no .cmdline section')
        uki.write_bytes(bytes(data))
        copy_in(self.raw, uki, slot)
        uki.unlink()

    def boot_file(self, guest, change):
        """Rewrite one file of the boot partition, keeping its owner and mode (debugfs)."""
        volume = f'{self.raw}?offset={self.layout["boot"][0]}'
        local = self.run / 'boot-file'
        local.unlink(missing_ok=True)
        subprocess.run([str(DEBUGFS), '-R', f'dump {guest} {local}', volume], check=True, capture_output=True)
        facts = subprocess.run([str(DEBUGFS), '-R', f'stat {guest}', volume], check=True,
                               capture_output=True, text=True).stdout
        mode = re.search(r'Mode:\s+([0-7]+)', facts)[1]
        text = local.read_text()
        changed = change(text)
        assert changed != text, f'{guest} was not changed'
        local.write_text(changed)
        for request in (f'rm {guest}', f'write {local} {guest}', f'sif {guest} uid 0', f'sif {guest} gid 0',
                        f'sif {guest} mode 0100{mode[-3:]}'):
            subprocess.run([str(DEBUGFS), '-w', '-R', request, volume], check=True, capture_output=True)
        local.unlink()


def recover(disk, medium, run, name):
    """Level 2 of docs/preview-recovery.md, exactly as documented."""
    output = run / f'{name}.qcow2'
    result = subprocess.run([sys.executable, str(RECOVER), 'boot-chain', str(disk), str(medium), str(output)],
                            capture_output=True, text=True)
    (run / f'{name}.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, f'boot-chain restore refused: {result.stderr}'
    assert 'root filesystem' in result.stdout and 'kept as it was' in result.stdout, result.stdout
    os.replace(output, disk)
    print(f'{name}: boot chain restored from the pristine image from outside the VM: PASS', flush=True)


def kept(boot, password, token, setup):
    """A boot after a fault or a recovery: no first-boot wizard, same account, same setup,
    same files; then a judged power-off."""
    boot.login(password)
    assert 'Choose a password' not in boot.text(), 'the first-boot wizard ran again'
    assert token in boot.command('cat ~/recovery-marker')
    assert setup in boot.command('cat /etc/way/setup')
    assert '7.3.4-way' in boot.command('uname -r')
    boot.poweroff()


def first_boot(boot, password, token):
    boot.setup(password, 'yes', 'yes')
    boot.login(password)
    boot.command(f'printf %s {token} > ~/recovery-marker && sync')
    boot.poweroff()


def refused_only(boot, run, pattern, wait, what):
    """A boot in which the firmware or the loader stops before any kernel runs."""
    try:
        boot.wait(pattern, timeout=wait)
        time.sleep(3)
        text = boot.text()
        assert not re.search(r'Linux version|Choose a password|login:', text), f'{what}: a system started'
        print(f'{what}: stopped before any kernel ran (not judged: no kernel started): PASS', flush=True)
        return text
    finally:
        boot.close()


def walk_uki(medium, run, password, token):
    assert os.environ.get('WAY_SECUREBOOT_MODE', 'secure') == 'secure', 'the fallback is the firmware\'s: secure mode'
    secure = load('secure_walk', 'tests/way-secureboot/walk.py')
    walk = secure.walk
    disk = run / 'installed.qcow2'
    walk.install(medium, disk)
    setup = 'recorded=1\nai=enabled\nagents=enabled'
    boot = secure.Boot(disk, run / 'first')
    try:
        first_boot(boot, password, token)
    finally:
        boot.close()
    # Fault 1: a wrong command line in the current UKI. Its signature no longer holds.
    with Disk(disk, run, walk) as edit:
        boot_before = edit.digest('boot')
        edit.uki_with_cmdline_flipped('/EFI/Linux/way.efi')
        assert edit.digest('boot') == boot_before
    boot = secure.Boot(disk, run / 'fallback')
    try:
        kept(boot, password, token, setup)
        text = boot.text()
        assert firmware.refused(text, 'way.efi'), 'the firmware did not refuse the altered current UKI'
        assert firmware.started(text, 'way-previous.efi'), 'the firmware did not start the previous UKI'
    finally:
        boot.close()
    print('level 1: altered current UKI refused, previous UKI started by the firmware, '
          'account and files kept: PASS', flush=True)
    # Fault 2: both slots damaged.
    with Disk(disk, run, walk) as edit:
        edit.uki_with_cmdline_flipped('/EFI/Linux/way-previous.efi')
    text = refused_only(secure.Boot(disk, run / 'broken'), run,
                        firmware.UKI_REFUSED, 90,
                        'both UKIs damaged')
    for slot in ('way.efi', 'way-previous.efi'):
        assert firmware.refused(text, slot), slot
    recover(disk, medium, run, 'restored')
    boot = secure.Boot(disk, run / 'recovered')
    try:
        kept(boot, password, token, setup)
        assert firmware.started(boot.text(), 'way.efi')
    finally:
        boot.close()
    print('level 2: both UKIs damaged, boot chain restored from outside, current UKI boots, '
          'account and files kept: PASS', flush=True)
    return disk


def walk_grub(medium, run, password, token):
    walk = load('image_walk', 'tests/way-image/walk.py')
    disk = run / 'installed.qcow2'
    walk.install(medium, disk)
    setup = 'recorded=1\nai=enabled\nagents=enabled'
    boot = walk.Boot(disk, run / 'first')
    try:
        first_boot(boot, password, token)
    finally:
        boot.close()
    # Fault 1: every menu entry names a kernel file that is not on the disk.
    with Disk(disk, run, walk) as edit:
        edit.boot_file('/grub/grub.cfg', lambda text: re.sub(r'(/vmlinuz-[^\s]+)', r'\1.missing', text))
    refused_only(walk.Boot(disk, run / 'nokernel'), run, r"error: file .{0,2}/vmlinuz-\S+\.missing.{0,2} not found",
                 90, 'menu entries without a kernel')
    recover(disk, medium, run, 'restored-1')
    boot = walk.Boot(disk, run / 'rec1')
    try:
        kept(boot, password, token, setup)
    finally:
        boot.close()
    # Fault 2: a wrong kernel command line.
    with Disk(disk, run, walk) as edit:
        edit.boot_file('/grub/grub.cfg', lambda text: re.sub(
            r'(?m)^(\s*linux\s+/vmlinuz-\S+ .*)$', r'\1 init=' + MISSING_INIT, text))
    boot = walk.Boot(disk, run / 'badcmd')
    try:
        # The image's initramfs (dracut) finds no such init in the root and stops in its emergency
        # mode, behind the locked root account; a kernel without an initramfs would panic instead
        # (the stack's Part 2 walk, tip 8d41f1c: badcmd/serial.log shows the emergency mode).
        # On the Debian base the initramfs is initramfs-tools': it says the root has no such init,
        # naming it, and then (panic= on the command line) reboots; that line is what is waited for,
        # never a reboot alone.
        boot.wait(r'Requested init ' + re.escape(MISSING_INIT) + r' failed|Kernel panic|'
                  r'Entering emergency mode\. Exit the shell to continue\.|'
                  r"Target filesystem doesn't have requested " + re.escape(MISSING_INIT), timeout=120)
        time.sleep(2)
        assert 'login:' not in boot.text()
        stopped = [line for line in boot.text().splitlines()
                   if 'panic' in line.lower() or MISSING_INIT in line or 'emergency mode' in line]
        for line in stopped[:6]:
            print(f'lines of the deliberate wrong command line (not judged): {line.strip()}', flush=True)
        print('wrong kernel command line: the system could not start, as caused on purpose: PASS',
              flush=True)
    finally:
        boot.close()
    recover(disk, medium, run, 'restored-2')
    boot = walk.Boot(disk, run / 'rec2')
    try:
        kept(boot, password, token, setup)
    finally:
        boot.close()
    print('level 2 (BIOS GRUB): two broken boot paths restored from outside, account and files kept: PASS',
          flush=True)
    return disk


def main():
    kind = sys.argv[1]
    medium = Path(sys.argv[2]).resolve()
    scratch = Path(os.environ['WL_RECOVERY_SCRATCH'])
    # Short: the per-boot sockets (QMP, the software TPM) must fit a UNIX socket address.
    run = scratch / ('v' + kind[0] + secrets.token_hex(3))
    run.mkdir(parents=True)
    print(f'way-recovery walk evidence: {run}', flush=True)
    password = 'walk' + secrets.token_hex(8)  # generated per test; never printed or tracked
    token = 'way-recovery-' + secrets.token_hex(6)
    start = time.monotonic()
    disk = (walk_uki if kind == 'uki' else walk_grub)(medium, run, password, token)
    saved = run / 'saved-home'
    result = subprocess.run([sys.executable, str(RECOVER), 'save-home', str(disk), str(saved)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    # What save-home copied is the guest's: read with a bound (readback.small), never whole.
    assert readback.small(saved / 'home/wayuser/recovery-marker', 4096).decode(errors='replace') == token
    assert b'recorded=1' in readback.small(saved / 'etc-way/setup', 65536)
    print('level 3: /home and the setup record copied out of the disk from outside: PASS', flush=True)
    # Refusals of the tool itself: another image's boot chain, an existing output.
    other = run / 'other.qcow2'
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(other), '1G'], check=True)
    refused = subprocess.run([sys.executable, str(RECOVER), 'boot-chain', str(disk), str(other),
                              str(run / 'never.qcow2')], capture_output=True, text=True)
    assert refused.returncode == 1 and 'refused' in refused.stderr, refused.stderr
    assert not (run / 'never.qcow2').exists()
    other.unlink()
    disk.unlink()
    elapsed = round(time.monotonic() - start, 1)
    (run / 'verdict.json').write_text(json.dumps({'verdict': 'PASS', 'kind': kind, 'seconds': elapsed}, indent=2) + '\n')
    print(f'way-recovery outside judge ({kind}): PASS ({elapsed}s; {run})', flush=True)


if __name__ == '__main__':
    main()
