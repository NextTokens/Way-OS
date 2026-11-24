#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A guest's modules image carries normalised modes, whatever umask built it
(tools/instance/mk-modules.sh, run by tools/instance/run-instance.sh under its umask 077).

The image is the guest's /lib/modules/<release>: its folders must be 0755 and its files 0644,
owned by root, or the guest's module tools cannot read it. Here it is BUILT (no image made
beforehand) from a made-up kernel output, under an inherited umask of 022, 077 and 000, and every
entry's mode is read back with debugfs. Nothing is booted.
Run: WL_TOOLS_TEST_SCRATCH=<folder> python3 -B tests/way-tools/guest_modes_test.py
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/t')) / 'guest-modes'
NAME = 'kernel-way-guest-modes-test'
IMAGE = ROOT / 'local/build/instance' / f'modules-{NAME}.img'
STAGE = ROOT / 'local/tmp/way-instance' / f'modules-{NAME}'


def fake_kernel(out):
    (out / 'include/config').mkdir(parents=True)
    (out / 'drivers/fake').mkdir(parents=True)
    (out / 'arch/x86/boot').mkdir(parents=True)
    (out / 'include/config/kernel.release').write_text('7.3.4-way-modes-test\n')
    (out / 'modules.order').write_text('drivers/fake/dummy.o\n')
    (out / 'drivers/fake/dummy.ko').write_bytes(b'not a module, a stand-in\n')
    (out / 'modules.builtin').write_text('')
    (out / 'modules.builtin.modinfo').write_text('')
    (out / 'arch/x86/boot/bzImage').write_bytes(b'')
    # Shaped as a guest build booted from the pinned image's own kernel (tests/way-tools/
    # standin-kernel.sh): the boot check takes it as any such build, and refuses one built here.
    subprocess.run(['sh', str(ROOT / 'tests/way-tools/standin-kernel.sh'), str(out)], env=dict(os.environ, WL=str(ROOT)), check=True)


def modes(image, folder):
    """{name: octal mode} of the entries of one folder of an ext4 image (debugfs ls -l)."""
    done = subprocess.run(['debugfs', '-R', f'ls -l {folder}', str(image)], capture_output=True, text=True, check=True)
    found = {}
    for line in done.stdout.splitlines():
        match = re.match(r'\s*\d+\s+(\d+)\s+\(\d+\)\s+(\d+)\s+(\d+)\s+.*\s(\S+)\s*$', line)
        if match:
            found[match[4]] = (match[1], match[2], match[3])
    return found


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    out = SCRATCH / NAME
    fake_kernel(out)
    failures = []
    for mask in (0o022, 0o077, 0o000):
        IMAGE.unlink(missing_ok=True)
        shutil.rmtree(STAGE, ignore_errors=True)
        # The guest-shaped stand-in kernel output (fake_kernel); the modes of the packing are what is tested.
        env = {k: v for k, v in os.environ.items() if k != 'WL_KERNEL_BUILDER'}
        env.update(WL_KERNEL_OUT=str(out), TMPDIR=str(SCRATCH / 'tmp'), PATH=f'{os.environ["PATH"]}:/usr/sbin:/sbin')
        done = subprocess.run(['sh', str(ROOT / 'tools/instance/mk-modules.sh')], env=env, capture_output=True,
                              text=True, preexec_fn=lambda mask=mask: os.umask(mask))
        if done.returncode or not IMAGE.is_file():
            failures.append(f'umask {mask:03o}: the modules image was not built: {done.stderr[-300:]!r}')
            continue
        top, kernel, fake = modes(IMAGE, '/'), modes(IMAGE, '/kernel'), modes(IMAGE, '/kernel/drivers/fake')
        expected = [('/', top.get('.')), ('/kernel', top.get('kernel')), ('/kernel/drivers', kernel.get('drivers')),
                    ('/kernel/drivers/fake', fake.get('.'))]
        for name, entry in expected:
            if not entry or entry != ('40755', '0', '0'):
                failures.append(f'umask {mask:03o}: {name} is {entry} in the modules image, not 40755 owned by root')
        files = [('modules.order', top.get('modules.order')), ('modules.builtin', top.get('modules.builtin')),
                 ('kernel/drivers/fake/dummy.ko', fake.get('dummy.ko'))]
        files += [(name, entry) for name, entry in top.items() if name.startswith('modules.dep')]
        for name, entry in files:
            if not entry or entry != ('100644', '0', '0'):
                failures.append(f'umask {mask:03o}: {name} is {entry} in the modules image, not 100644 owned by root')
    IMAGE.unlink(missing_ok=True)
    shutil.rmtree(STAGE, ignore_errors=True)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    for failure in failures:
        print(f'guest-modes-test: FAIL {failure}')
    if failures:
        sys.exit(1)
    print('guest-modes-test: PASS (the modules image built fresh under an inherited umask of 022, 077 and 000: its '
          'folders 0755, its files 0644, owned by root)')


if __name__ == '__main__':
    main()
