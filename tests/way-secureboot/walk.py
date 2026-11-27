#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reuse every image walk assertion, changing only virtual firmware and TPM.

WL_WALK_SHUTDOWN_STATUS=1 (a diagnosis, off by default) adds the test-only systemd status drop-in
to the walk's private installed disks only (tests/way-image/walk.py, install_flush_at_stop;
docs/interfaces/way-secureboot.md, "Shutdown status"); the power-off limit and the verdict are the same.
WL_WALK_HANG_PROBE=1 (the same rules) adds a SysRq sysctl drop-in there and, on a power-off that did
not end, dumps the guest's tasks on the console before the same failure ("Hang probe").
"""
import importlib.util
import json
import os
from pathlib import Path
import re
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
        self.disk = disk
        # Private (tools/instance/boot.sh refuses another display folder).
        run.mkdir(mode=0o700)
        os.chmod(run, 0o700)
        if len(os.fsencode(run / 'qmp.sock')) >= 108:
            raise ValueError(f'QMP socket path exceeds UNIX limit: {run}')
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
        self.watch_input()

    def setup(self, password, ai, agents):
        self.wait('Choose a password for wayuser')
        self.send(password)
        self.wait('Repeat password:')
        self.send(password)
        self.wait(re.escape('Enable AI questions when a provider is configured? [yes/no]:'))
        self.send(ai)
        self.wait(re.escape('Enable agent automation? [yes/no]:'))
        self.send(agents)
        self.wait(re.escape('Add a second local user now? [yes/no]:'))
        self.send('no')
        # The getty TTY reset can truncate the wizard's final printed line.
        # Login is ordered after successful setup; verify its durable record
        # after authentication instead of depending on that last console write.
        self.wait('login:')
        self.cursor -= len('login:')
        self.choices = (ai, agents)
        print(f'first boot: account created, AI={ai}, agents={agents}', flush=True)

    def login(self, password):
        super().login(password)
        if hasattr(self, 'choices'):
            ai, agents = ('enabled' if value == 'yes' else 'disabled' for value in self.choices)
            setup = self.command('cat /etc/way/setup')
            assert f'recorded=1\nai={ai}\nagents={agents}' in setup
        mode = os.environ.get('WAY_SECUREBOOT_MODE', 'secure')
        if mode != 'bios':
            self.command('test -d /sys/firmware/efi')
        else:
            self.command('test ! -d /sys/firmware/efi')
        kernel = self.command('journalctl -b -k --no-pager')
        assert 'Kernel is locked down from Kernel configuration' in kernel
        if mode == 'secure':
            assert 'Secure boot enabled' in kernel or 'UEFI Secure Boot is enabled' in self.text()
        elif mode == 'uefi':
            assert 'Secure boot disabled' in kernel
        print(f'{mode}: firmware path and enforced lockdown observed', flush=True)

    def shot(self, name):
        # Under concurrent VM load the presenter can render late. Observe the
        # armed button before the unchanged walk clicks, rather than clicking
        # inside the product's deliberate 600 ms refusal interval.
        deadline = time.monotonic() + 8
        while True:
            path = super().shot(name)
            if name != '06-armed':
                return path
            r, g, b = walk.desktop.Image.open(path).convert('RGB').getpixel((670, 535))
            if g > r + 20 and g > b + 15:
                return path
            if time.monotonic() >= deadline:
                raise AssertionError('consent button never became visibly armed')
            time.sleep(.2)

    def command(self, command, expected=0, timeout=30):
        data = super().command(command, expected, timeout)
        # A failed check (exit 3 is collector lag) is judged by audit_check, not here.
        if command == 'way-audit-check' and re.search(rf'WAY-CMD-{self.number}:0\n', data) and \
                os.environ.get('WAY_SECUREBOOT_MODE', 'secure') == 'secure':
            assert 'anchored=live' in data, 'unprovisioned Secure Boot check was not live anchored'
            super().command('test ! -e /etc/way/boot.enrolment')
        if command == 'journalctl -b -u way-image-restart --no-pager':
            # systemctl's job reply can precede journald draining unit stdout.
            # Observe the required protocol result, without repeating an action.
            disabled = getattr(self, 'choices', ('yes', 'yes'))[1] == 'no'
            deadline = time.monotonic() + 5
            while True:
                complete = ('reply status=-14' in data if disabled else
                            'outcome status=0' in data and data.count('repoll status=0') == 2)
                if complete or time.monotonic() >= deadline:
                    break
                time.sleep(.1)
                data = super().command(command, expected, timeout)
        return data


def main():
    medium = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(os.environ.get('WL_SECUREBOOT_OUT', ROOT / 'local/build/way-secureboot-debian')) / 'way-test.qcow2'
    run = Path(os.environ.get('WL_SECUREBOOT_SCRATCH', ROOT / 'local/tmp/way-secureboot-debian')) / ('w-' + secrets.token_hex(4))
    run.mkdir()
    print(f'way-secureboot walk evidence: {run}', flush=True)
    password = 'walk' + secrets.token_hex(8)
    disk = run / 'installed.qcow2'
    probe = walk.install_with_kiosk_probe(medium, disk, run)
    start = time.monotonic()
    boot = Boot(disk, run / 'on')
    try:
        walk.on_walk(boot, password, probe)
    except Exception:
        boot.diagnose('on')
        raise
    finally:
        boot.close()
    boot = Boot(disk, run / 'again')
    try:
        walk.returning_walk(boot, password)
    except Exception:
        boot.diagnose('again')
        raise
    finally:
        boot.close()
    off = run / 'disabled.qcow2'
    walk.install(medium, off)
    boot = Boot(off, run / 'off')
    try:
        walk.off_walk(boot, password)
    except Exception:
        boot.diagnose('off')
        raise
    finally:
        boot.close()
    # The first boot's AI setup case records its failure and lets the walk go on
    # (tests/way-image/walk.py, on_walk): the verdict is never PASS with one.
    if walk.AI_SETUP_FAILURES:
        (run / 'verdict.json').write_text(json.dumps({'verdict': 'FAIL', 'ai_setup': walk.AI_SETUP_FAILURES,
            'mode': os.environ.get('WAY_SECUREBOOT_MODE', 'secure')}, indent=2) + '\n')
        raise AssertionError('way-secureboot outside judge: FAIL, ' + '; '.join(walk.AI_SETUP_FAILURES))
    result = {'verdict': 'PASS', 'mode': os.environ.get('WAY_SECUREBOOT_MODE', 'secure'),
              'seconds': round(time.monotonic() - start, 1), 'payload_disks': 0,
              'returning_boot': True, 'disabled_choices': True}
    (run / 'verdict.json').write_text(json.dumps(result, indent=2) + '\n')
    print('way-secureboot outside walk: ' + json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
