#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The development guest's initramfs carries fixed modes, whatever umask built it
(tools/mk-initramfs.sh).

Its folders the guest walks are 0755, its programs 0755, its modules 0644, owned by root; a test
payload keeps its own modes (a secret staged 0600 in a 0700 folder stays the guest root's alone)
and is never writable by others; the image on the host is this user's alone. Here it is built
from a made-up kernel output and payload under an inherited umask of 022, 077 and 000, and the
cpio is read back entry by entry. Nothing is booted.
Run: WL_TOOLS_TEST_SCRATCH=<folder> python3 -B tests/way-tools/initramfs_modes_test.py
"""
import gzip
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/t')) / 'initramfs-modes'
NAME = 'way-initramfs-modes-test'
IMAGE = ROOT / 'local/build' / f'initramfs-{NAME}.cpio.gz'
STAGE = ROOT / 'local/tmp' / f'initramfs-{NAME}'

EXPECTED = {
    '.': 0o40755, 'bin': 0o40755, 'etc': 0o40755, 'lib': 0o40755, 'lib/modules': 0o40755, 'way': 0o40755,
    'init': 0o100755, 'way-init.sh': 0o100755, 'bin/busybox': 0o100755,
    'lib/modules/rust_minimal.ko': 0o100644,
    'way/test.sh': 0o100755, 'way/data.txt': 0o100644, 'way/sub': 0o40755, 'way/sub/nested.txt': 0o100644,
    'way/keys': 0o40700, 'way/keys/signing.key': 0o100600,
}


def entries(image):
    """{name: (mode, uid, gid)} of a gzip'd newc cpio archive."""
    data = gzip.decompress(image.read_bytes())
    found, at = {}, 0
    while at + 110 <= len(data):
        header = data[at:at + 110]
        if header[:6] != b'070701':
            raise ValueError(f'not a newc header at {at}')
        field = [int(header[6 + 8 * index:14 + 8 * index], 16) for index in range(13)]
        mode, uid, gid, size, namesize = field[1], field[2], field[3], field[6], field[11]
        name = data[at + 110:at + 110 + namesize - 1].decode()
        at = (at + 110 + namesize + 3) & ~3
        at = (at + size + 3) & ~3
        if name == 'TRAILER!!!':
            break
        found[name.removeprefix('./') or '.'] = (mode, uid, gid)
    return found


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    out = SCRATCH / 'kernel'
    (out / 'samples/rust').mkdir(parents=True)
    (out / 'arch/x86/boot').mkdir(parents=True)
    (out / 'samples/rust/rust_minimal.ko').write_bytes(b'a stand-in module\n')
    (out / 'arch/x86/boot/bzImage').write_bytes(b'')
    # Shaped as a guest build booted from the pinned image's own kernel (tests/way-tools/
    # standin-kernel.sh): the boot check takes it as any such build, and refuses one built here.
    subprocess.run(['sh', str(ROOT / 'tests/way-tools/standin-kernel.sh'), str(out)], env=dict(os.environ, WL=str(ROOT)), check=True)
    payload = SCRATCH / 'payload'
    (payload / 'sub').mkdir(parents=True)
    (payload / 'keys').mkdir()
    (payload / 'test.sh').write_text('#!/bin/sh\n')
    (payload / 'data.txt').write_text('data\n')
    (payload / 'sub/nested.txt').write_text('nested\n')
    (payload / 'keys/signing.key').write_text('a stand-in key\n')
    for path, mode in (('test.sh', 0o755), ('data.txt', 0o644), ('sub', 0o755), ('sub/nested.txt', 0o644),
                       ('keys', 0o700), ('keys/signing.key', 0o600), ('.', 0o755)):
        os.chmod(payload / path, mode)
    failures = []
    for mask in (0o022, 0o077, 0o000):
        IMAGE.unlink(missing_ok=True)
        shutil.rmtree(STAGE, ignore_errors=True)
        # The guest-shaped stand-in kernel output (above); the modes of the packing are what is tested.
        env = {k: v for k, v in os.environ.items() if k != 'WL_KERNEL_BUILDER'}
        env.update(WL_KERNEL_OUT=str(out), WL_GUEST_PAYLOAD=str(payload), TMPDIR=str(SCRATCH / 'tmp'))
        done = subprocess.run(['sh', str(ROOT / 'tools/mk-initramfs.sh'), NAME], env=env, capture_output=True, text=True,
                              preexec_fn=lambda mask=mask: os.umask(mask))
        if done.returncode or not IMAGE.is_file():
            failures.append(f'umask {mask:03o}: no initramfs: {(done.stdout + done.stderr)[-300:]!r}')
            continue
        found = entries(IMAGE)
        for name, mode in EXPECTED.items():
            got = found.get(name)
            if got != (mode, 0, 0):
                failures.append(f'umask {mask:03o}: {name} is {oct(got[0]) if got else "missing"} '
                                f'{got[1:] if got else ""}, not {oct(mode)} owned by root')
        for name, (mode, _, _) in found.items():
            if mode & 0o002:
                failures.append(f'umask {mask:03o}: {name} is writable by others ({oct(mode)})')
        if stat.S_IMODE(IMAGE.stat().st_mode) & 0o077:
            failures.append(f'umask {mask:03o}: the image on the host is {oct(stat.S_IMODE(IMAGE.stat().st_mode))}')
    IMAGE.unlink(missing_ok=True)
    shutil.rmtree(STAGE, ignore_errors=True)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    for failure in failures:
        print(f'initramfs-modes-test: FAIL {failure}')
    if failures:
        sys.exit(1)
    print(f'initramfs-modes-test: PASS (under umasks 022, 077 and 000: {len(EXPECTED)} entries at their fixed modes, '
          'owned by root, the payload\'s 0600 key in its 0700 folder kept, nothing writable by others, the '
          'host image private)')


if __name__ == '__main__':
    main()
