#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host case, no guest: the audit-quote Secure Boot suite without its Secure Boot image.

    python3 -B tests/way-auditquote/missing_image_test.py

secureboot.sh, secureboot.py and secureboot-replay.py each start from the image
image/secureboot/build-debian.sh makes (WL_SECUREBOOT_OUT, default
local/build/way-secureboot-debian, way-test.qcow2). When it is not there each must fail (status 1)
with one line on the error stream that names the image and the command that makes it, before it
makes anything: no traceback, no bare '[Errno 2]', the scratch and the output folder left empty.
Also when the name is a folder, when the walks' other variables are unset (the check comes first),
and for the default folder (a staged copy of the shell script, and the helper with a made-up root).
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / 'tests/way-auditquote'
sys.path.insert(0, str(HERE))
import sbimage  # noqa: E402

BUILD = 'sh image/secureboot/build-debian.sh'
SCRIPTS = [
    (['sh', str(HERE / 'secureboot.sh')], 'way-auditquote Secure Boot'),
    ([sys.executable, '-B', str(HERE / 'secureboot.py')], 'way-auditquote Secure Boot guest'),
    ([sys.executable, '-B', str(HERE / 'secureboot-replay.py')], 'way-auditquote Secure Boot replay'),
]
CLEARED = ('WL_SECUREBOOT_OUT', 'WL_SECUREBOOT_SCRATCH', 'WL_KERNEL_OUT', 'WL_AUDITQUOTE_OUT',
           'WL_AUDITQUOTE_SECUREBOOT_NAME', 'WAY_AUDITQUOTE_CONTROL', 'WAY_SECUREBOOT_MODE', 'TMPDIR')
failures = 0


def check(name, ok, detail=''):
    global failures
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + ('' if ok else f': {detail}'))
    failures += not ok


def environment(folder, **values):
    env = {k: v for k, v in os.environ.items() if k not in CLEARED}
    env.update(PYTHONDONTWRITEBYTECODE='1', TMPDIR=str(folder / 'tmp'))
    env.update({k: str(v) for k, v in values.items()})
    return env


def empty(folder):
    return not any(folder.iterdir())


def refused(name, command, label, env, image, prefix, watched):
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL, cwd=ROOT)
    wanted = f'{label}: FAIL; the Secure Boot image {image} is missing: make it with {prefix}{BUILD}'
    lines = done.stderr.splitlines()
    check(name, done.returncode == 1 and lines == [wanted] and not done.stdout
          and 'Errno' not in done.stderr and 'Traceback' not in done.stderr
          and all(empty(folder) for folder in watched),
          f'status {done.returncode}, stdout {done.stdout[-200:]!r}, stderr {done.stderr[-400:]!r}, '
          f'left {[str(p) for f in watched for p in f.iterdir()]}')


def main():
    (ROOT / 'local/tmp').mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='aq-missing-', dir=ROOT / 'local/tmp') as name:
        folder = Path(name)
        out, scratch, kernel = folder / 'out', folder / 'scratch', folder / 'kernel'
        for made in (out, scratch, kernel, folder / 'tmp'):
            made.mkdir()
        image = out / 'way-test.qcow2'
        prefix = f'WL_SECUREBOOT_OUT={out} '
        full = environment(folder, WL_SECUREBOOT_OUT=out, WL_SECUREBOOT_SCRATCH=scratch,
                           WL_KERNEL_OUT=kernel, WL_AUDITQUOTE_SECUREBOOT_NAME='aq-missing')
        for command, label in SCRIPTS:
            script = Path(command[-1]).name
            refused(f'{script}: a missing image is refused with one line naming it and its command',
                    command, label, full, image, prefix, (out, scratch, kernel, folder / 'tmp'))
            refused(f'{script}: refused the same before its other variables are read',
                    command, label, environment(folder, WL_SECUREBOOT_OUT=out), image, prefix,
                    (out, folder / 'tmp'))
        image.mkdir()
        for command, label in SCRIPTS:
            refused(f'{Path(command[-1]).name}: a folder in the image\'s place is refused the same',
                    command, label, full, image, prefix, (image, scratch, kernel, folder / 'tmp'))
        image.rmdir()
        # The default folder: a staged copy of the shell script (its root is the copy's), and the
        # helper the walks call with a made-up root; no WL_SECUREBOOT_OUT, so no prefix.
        stage = folder / 'stage'
        (stage / 'tests/way-auditquote').mkdir(parents=True)
        (stage / 'env.sh').write_bytes((ROOT / 'env.sh').read_bytes())
        (stage / 'tests/way-auditquote/secureboot.sh').write_bytes((HERE / 'secureboot.sh').read_bytes())
        refused('secureboot.sh: the default image folder is named, with the bare command',
                ['sh', str(stage / 'tests/way-auditquote/secureboot.sh')], 'way-auditquote Secure Boot',
                environment(folder), stage / 'local/build/way-secureboot-debian/way-test.qcow2', '',
                (folder / 'tmp',))
        saved = os.environ.pop('WL_SECUREBOOT_OUT', None)
        try:
            sbimage.medium(stage, 'probe')
            said = None
        except SystemExit as stop:
            said = str(stop)
        finally:
            if saved is not None:
                os.environ['WL_SECUREBOOT_OUT'] = saved
        default = stage / 'local/build/way-secureboot-debian/way-test.qcow2'
        check('sbimage.medium: the default image folder is named, with the bare command',
              said == f'probe: FAIL; the Secure Boot image {default} is missing: make it with {BUILD}', repr(said))
        # Control: a file in the image's place is taken (the helper returns it, no refusal).
        image.write_bytes(b'')
        os.environ['WL_SECUREBOOT_OUT'] = str(out)
        try:
            check('sbimage.medium: an image that is there is returned', sbimage.medium(stage, 'probe') == image)
        finally:
            if saved is None:
                os.environ.pop('WL_SECUREBOOT_OUT')
            else:
                os.environ['WL_SECUREBOOT_OUT'] = saved
    if failures:
        print(f'way-auditquote missing image: FAIL ({failures})')
        return 1
    print('way-auditquote missing image: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
