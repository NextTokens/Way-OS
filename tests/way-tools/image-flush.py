#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Control of the walk's flush of printk's rate limiter (wave 13, round 11), in the installed image.

One boot of the installed image, driven by the walk's own Boot class (tests/way-image/walk.py):
first-boot setup, the serial login as the image's user, and then, as the last thing the guest
is asked to do, a burst of Linux-audit records: 200 runs of the distribution's `who`, twenty at
a time, each denied three files by its AppArmor profile, about 600 records in well under the
limiter's one-second window. Then the boot ends as a walk that stops the machine from outside
does (kernel_log: the journal exported through the login and judged).
  current code  the walk waits out the window and makes its own record first (flush_limiter):
                the kernel's notice of the dropped copies is in the export, and the walk must
                FAIL on it.
  --old <commit> the walk code and judges of that commit, which did not flush: the same burst
                passes, its copies lost unsaid (the serials of the export show the gap).
Each prints its verdict, the serial check of its export (tests/way-tools/audit-serials.py), and
exits 0 when every verdict is the expected one.

Usage: python3 tests/way-tools/image-flush.py [--old <commit>]   (heavy lane: one or two boots)
  The installed image must be built (image/build.sh); WL_TOOLS_TEST_SCRATCH names the scratch
  (default local/tmp/way-tools-test), which must lie under this tree's local/.
"""
import argparse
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
BURST = "seq 200 | xargs -P 20 -I@ sh -c 'who > /dev/null 2>&1'; echo WAY-BURST-DONE"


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
    # The guest's start-up, the installer and what walk.py loads come from the current tree:
    # the control is about how a walk ends.
    for folder in ['tests/way-desktop', 'tests/way-sak', 'image', 'tools/instance']:
        (root / folder).symlink_to(ROOT / folder)
    return root


def walk_once(label, source_root):
    module = load(f'walk_{label}', source_root / 'tests/way-image/walk.py')
    module.ROOT = source_root
    run = SCRATCH / label
    shutil.rmtree(run, ignore_errors=True)
    run.mkdir(parents=True)
    disk = run / 'installed.qcow2'
    module.install(MEDIUM, disk)
    password = 'walk' + secrets.token_hex(8)
    boot = module.Boot(disk, run / 'boot')
    try:
        boot.setup(password, 'no', 'no')
        boot.login(password)
        boot.command('systemctl is-system-running --wait', expected=None)
        assert 'WAY-BURST-DONE' in boot.command(BURST, timeout=120)
        try:
            boot.kernel_log()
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
