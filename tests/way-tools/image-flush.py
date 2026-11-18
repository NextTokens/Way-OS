#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Control of the walk's flush of printk's rate limiter (wave 13, rounds 11 and 12), in the installed image.

The first boot of the image walk (tests/way-image/walk.py, on_walk: first-boot setup, the
graphical login, the AI, the desktop terminal, one approved restart, the audit check), whose
FINAL UI action provokes a burst of Linux-audit records: the line the walk types into the
desktop's terminal to ask for the power-off is preceded by a script of the image's user that
runs the distribution's `who` 200 times, twenty at a time, each denied three files by its
AppArmor profile, about 600 records in well under the limiter's one-second window. Then the
power-off dialog, the click, the shutdown, and the journal read from the disk and judged.
  current code   the walk's flush runs in the same typed line AFTER the burst, then the power-off:
                 the kernel's notice of the dropped copies is in the journal, and the walk must
                 FAIL on it.
  --old <commit> that commit's walk (round 11 flushed before it opened the terminal): the burst
                 passes, its copies lost unsaid.
Each prints its verdict, the serial check of the boot's export (tests/way-tools/audit-serials.py),
and the run exits 0 when every verdict is the expected one.

Usage: python3 tests/way-tools/image-flush.py [--old <commit>]   (heavy lane: one or two walks' boots)
  The installed image must be built (image/build.sh); WL_TOOLS_TEST_SCRATCH names the scratch
  (default local/tmp/way-tools-test), which must lie under this tree's local/ and be short (the
  walk's QMP socket path).
"""
import argparse
import base64
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'image-flush'
MEDIUM = Path(os.environ.get('WL_IMAGE_OUT', ROOT / 'local/build/way-image')) / 'way-test.qcow2'
BURST = "seq 200 | xargs -P 20 -I@ sh -c 'who > /dev/null 2>&1'\n"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def old_root(commit):
    root = SCRATCH / f'old-{commit}'
    shutil.rmtree(root, ignore_errors=True)
    for path in ['tests/way-image/walk.py', 'tools/judge-boot.sh', 'tools/judge-log.sh', 'tools/kernel-log.allow',
                 'tools/journal-export.py', 'tools/boot-journal.sh']:
        data = subprocess.run(['git', '-C', str(ROOT), 'show', f'{commit}:{path}'], capture_output=True, check=True).stdout
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
    # Everything else comes from the current tree (the guest's start-up, the installer, the
    # kiosk probe, the tool root): the control is about how a walk ends.
    for top in ROOT.iterdir():
        if top.name not in ('tests', 'tools', '.git'):
            (root / top.name).symlink_to(top)
    for folder in ('tests', 'tools'):
        for entry in (ROOT / folder).iterdir():
            if not (root / folder / entry.name).exists():
                (root / folder / entry.name).symlink_to(entry)
    for name in os.listdir(ROOT / 'tests/way-image'):
        if not (root / 'tests/way-image' / name).exists():
            (root / 'tests/way-image' / name).symlink_to(ROOT / 'tests/way-image' / name)
    return root


def walk_once(label, source_root):
    module = load(f'walk_{label}', source_root / 'tests/way-image/walk.py')
    module.ROOT = source_root
    run = SCRATCH / label
    shutil.rmtree(run, ignore_errors=True)
    run.mkdir(parents=True)
    disk = run / 'installed.qcow2'
    module.install(MEDIUM, disk)
    if hasattr(module, 'install_kiosk_probe'):   # the walk's main does so before the first boot
        module.install_kiosk_probe(disk, run)
    password = 'walk' + secrets.token_hex(8)
    boot = module.Boot(disk, run / 'boot')
    login, typed = boot.login, boot.type

    def login_and_stage(value):
        login(value)
        encoded = base64.b64encode(BURST.encode()).decode()
        boot.command(f'printf %s {encoded} | base64 -d > /tmp/way-burst.sh')

    def type_with_burst(value, *rest, **named):
        # The final UI action: the burst, in the line that asks for the power-off.
        if 'gnome-session-quit --power-off' in value:
            value = 'sh /tmp/way-burst.sh; ' + value
        return typed(value, *rest, **named)
    boot.login, boot.type = login_and_stage, type_with_burst
    try:
        module.on_walk(boot, password)
        verdict, detail = 'PASS', ''
    except AssertionError as error:
        verdict, detail = 'FAIL', str(error)
    finally:
        boot.close()
        disk.unlink(missing_ok=True)
    export = run / 'boot' / 'kernel.log'
    serials = subprocess.run([sys.executable, str(ROOT / 'tests/way-tools/audit-serials.py'), str(export)],
                             capture_output=True, text=True).stdout.strip()
    return verdict, detail, serials


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--old')
    args = parser.parse_args()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    good = True
    if args.old:
        verdict, detail, serials = walk_once('old', old_root(args.old))
        print(f'image-flush: code of {args.old}: walk {verdict} (wanted PASS: the hole this control closes)')
        print(f'image-flush:   {serials}')
        good &= verdict == 'PASS'
    verdict, detail, serials = walk_once('new', ROOT)
    print(f'image-flush: current code: walk {verdict} (wanted FAIL on the notice of dropped copies)')
    print(f'image-flush:   {serials}')
    for line in detail.splitlines():
        if 'kauditd_printk_skb' in line or 'flush' in line:
            print('image-flush:   ' + line.strip()[:240])
    good &= verdict == 'FAIL' and 'kauditd_printk_skb' in detail
    print('image-flush: ' + ('PASS' if good else 'FAIL'))
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
