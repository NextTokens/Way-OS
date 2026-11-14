#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reuse every image walk assertion, changing only virtual firmware and TPM."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)


class Boot(walk.Boot):
    def __init__(self, disk, run):
        # Same serial/display transport as tests/way-image/walk.py; only the
        # project boot wrapper and private evidence directory differ.
        self.run = run
        run.mkdir()
        self.log = run / 'serial.log'
        self.output = (run / 'boot.log').open('wb')
        env = dict(os.environ, WL_INSTANCE_DISK_BOOT='1', WL_INSTANCE_CONSOLE='1',
                   WL_INSTANCE_DISPLAY='1', WL_VM_SECONDS='300', WL_VM_MEMORY='3072')
        self.process = subprocess.Popen(['sh', str(ROOT / 'image/secureboot/boot.sh'),
            'way-secureboot', str(disk), str(self.log)], env=env, stdin=subprocess.PIPE,
            stdout=self.output, stderr=subprocess.STDOUT)
        self.cursor = 0
        self.number = 0
        self.qmp = None
        self.wait_path(run / 'qmp.sock')
        self.qmp = walk.desktop.QMP(run / 'qmp.sock')

    def login(self, password):
        super().login(password)
        mode = os.environ.get('WAY_SECUREBOOT_MODE', 'secure')
        if mode != 'bios':
            self.command('test -d /sys/firmware/efi')
        # securityfs is root-only on this distribution; kernel boot output is
        # independently visible on the outside serial console.
        assert 'Kernel is locked down from Kernel configuration' in self.text()
        if mode == 'secure':
            assert 'Secure boot enabled' in self.text() or 'UEFI Secure Boot is enabled' in self.text()
        print(f'{mode}: firmware path and enforced lockdown observed', flush=True)


def main():
    medium = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / 'local/build/way-secureboot/way-test.qcow2'
    run = ROOT / 'local/tmp/way-secureboot' / ('w-' + secrets.token_hex(4))
    run.mkdir()
    print(f'way-secureboot walk evidence: {run}', flush=True)
    password = 'walk' + secrets.token_hex(8)
    disk = run / 'installed.qcow2'
    walk.install(medium, disk)
    start = time.monotonic()
    boot = Boot(disk, run / 'on')
    try:
        walk.on_walk(boot, password)
    finally:
        boot.close()
    boot = Boot(disk, run / 'again')
    try:
        boot.login(password)
        assert 'Choose a password' not in boot.text() and 'Enable local AI' not in boot.text()
        assert '[AI MOCK]' in boot.command('ai hello again')
        assert 'ai=enabled\nagents=enabled' in boot.command('cat /etc/way/setup')
        assert 'boots=2' in boot.command('way-audit-check')
        boot.poweroff()
    finally:
        boot.close()
    off = run / 'disabled.qcow2'
    walk.install(medium, off)
    boot = Boot(off, run / 'off')
    try:
        walk.off_walk(boot, password)
    finally:
        boot.close()
    result = {'verdict': 'PASS', 'mode': os.environ.get('WAY_SECUREBOOT_MODE', 'secure'),
              'seconds': round(time.monotonic() - start, 1), 'payload_disks': 0,
              'returning_boot': True, 'disabled_choices': True}
    (run / 'verdict.json').write_text(json.dumps(result, indent=2) + '\n')
    print('way-secureboot outside walk: ' + json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
