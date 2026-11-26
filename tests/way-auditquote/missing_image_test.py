#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host case, no guest: the audit-quote Secure Boot suite without its Secure Boot image.

    python3 -B tests/way-auditquote/missing_image_test.py

secureboot.sh, secureboot.py and secureboot-replay.py each start from the image
image/secureboot/build-debian.sh makes (WL_SECUREBOOT_OUT, default
local/build/way-secureboot-debian, way-test.qcow2; empty is unset). When it is not there each
must fail (status 1) with one line on the error stream that names the image and the command that
makes it, before it makes anything: no traceback, no bare '[Errno 2]', the scratch and the output
folder left empty. Also when the name is a folder, when the walks' other variables are unset (the
check comes first), for the default folder and an empty WL_SECUREBOOT_OUT (a staged copy of the
shell script, and the helper with a made-up root).

The two walks run as `python3 -B` and as `python3 -I -B`, and load their sibling modules
(sbimage, measured, tpmproxy) by exact path: with PYTHONSAFEPATH=1 and a folder of planted
modules of those names first on PYTHONPATH, none of the planted ones is imported. With an image in
place (an empty file) each walk gets past the check: no refusal line, no missing module, and its
run folder is made in the scratch (it then fails on the file, which is not an image). The shell
script is not run with an image in place: past the check it would choose and build a kernel.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / 'tests/way-auditquote'
_spec = importlib.util.spec_from_file_location('way_auditquote_sbimage', HERE / 'sbimage.py')
sbimage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sbimage)

BUILD = 'sh image/secureboot/build-debian.sh'
SHELL = (['sh', str(HERE / 'secureboot.sh')], 'way-auditquote Secure Boot')
WALKS = [('secureboot.py', 'way-auditquote Secure Boot guest', 'run-'),
         ('secureboot-replay.py', 'way-auditquote Secure Boot replay', 'replay-run-')]
MODES = (['-B'], ['-I', '-B'])
SCRIPTS = [SHELL] + [([sys.executable, *mode, str(HERE / walk)], label)
                     for walk, label, _ in WALKS for mode in MODES]
CLEARED = ('WL_SECUREBOOT_OUT', 'WL_SECUREBOOT_SCRATCH', 'WL_KERNEL_OUT', 'WL_AUDITQUOTE_OUT',
           'WL_AUDITQUOTE_SECUREBOOT_NAME', 'WAY_AUDITQUOTE_CONTROL', 'WAY_SECUREBOOT_MODE', 'TMPDIR',
           'PYTHONPATH', 'PYTHONSAFEPATH')
PLANTED = 'PLANTED-MODULE-IMPORTED'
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


def named(command):
    return ' '.join([Path(command[-1]).name] + [word for word in command[1:-1] if word.startswith('-')])


def run(command, env):
    return subprocess.run(command, env=env, capture_output=True, text=True, timeout=120,
                          stdin=subprocess.DEVNULL, cwd=ROOT)


def refused(name, command, label, env, image, prefix, watched):
    done = run(command, env)
    wanted = f'{label}: FAIL; the Secure Boot image {image} is missing: make it with {prefix}{BUILD}'
    lines = done.stderr.splitlines()
    check(name, done.returncode == 1 and lines == [wanted] and not done.stdout
          and 'Errno' not in done.stderr and 'Traceback' not in done.stderr
          and PLANTED not in done.stdout + done.stderr
          and all(empty(folder) for folder in watched),
          f'status {done.returncode}, stdout {done.stdout[-200:]!r}, stderr {done.stderr[-400:]!r}, '
          f'left {[str(p) for f in watched for p in f.iterdir()]}')


def past_check(name, command, env, scratch, run_prefix):
    done = run(command, env)
    said = done.stdout + done.stderr
    made = [p.name for p in scratch.iterdir() if p.is_dir() and p.name.startswith(run_prefix)]
    # The walk's own modules: a child it starts (image/reproducible.py) inherits PYTHONSAFEPATH
    # and may stop on a module of its own; that is after the check and not the walk's loading.
    missing = [m for m in ('sbimage', 'measured', 'tpmproxy') if f"No module named '{m}'" in said]
    check(name, done.returncode != 0 and 'is missing: make it with' not in said
          and not missing and PLANTED not in said and len(made) == 1,
          f'status {done.returncode}, made {made}, output {said[-400:]!r}')
    for entry in scratch.iterdir():
        shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()


def helper_says(stage, out):
    """sbimage.medium(stage, 'probe') with WL_SECUREBOOT_OUT as given (None: unset)."""
    saved = os.environ.pop('WL_SECUREBOOT_OUT', None)
    if out is not None:
        os.environ['WL_SECUREBOOT_OUT'] = out
    try:
        return sbimage.medium(stage, 'probe')
    except SystemExit as stop:
        return str(stop)
    finally:
        os.environ.pop('WL_SECUREBOOT_OUT', None)
        if saved is not None:
            os.environ['WL_SECUREBOOT_OUT'] = saved


def main():
    (ROOT / 'local/tmp').mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='aq-missing-', dir=ROOT / 'local/tmp') as name:
        folder = Path(name)
        out, scratch, kernel, planted = folder / 'out', folder / 'scratch', folder / 'kernel', folder / 'planted'
        for made in (out, scratch, kernel, planted, folder / 'tmp'):
            made.mkdir()
        for module in ('sbimage', 'measured', 'tpmproxy'):
            (planted / f'{module}.py').write_text(f'import sys\nprint({PLANTED!r}, {module!r})\nsys.exit(99)\n')
        image = out / 'way-test.qcow2'
        prefix = f'WL_SECUREBOOT_OUT={out} '
        values = dict(WL_SECUREBOOT_OUT=out, WL_SECUREBOOT_SCRATCH=scratch, WL_KERNEL_OUT=kernel,
                      WL_AUDITQUOTE_SECUREBOOT_NAME='aq-missing')
        full = environment(folder, **values)
        shadowed = environment(folder, PYTHONSAFEPATH=1, PYTHONPATH=planted, **values)
        watched = (out, scratch, kernel, folder / 'tmp')
        for command, label in SCRIPTS:
            refused(f'{named(command)}: a missing image is refused with one line naming it and its command',
                    command, label, full, image, prefix, watched)
            refused(f'{named(command)}: refused the same before its other variables are read',
                    command, label, environment(folder, WL_SECUREBOOT_OUT=out), image, prefix,
                    (out, folder / 'tmp'))
        for walk, label, _ in WALKS:
            command = [sys.executable, '-B', str(HERE / walk)]
            refused(f'{walk} -B: PYTHONSAFEPATH=1 with planted modules first on PYTHONPATH: none imported',
                    command, label, shadowed, image, prefix, watched)
        image.mkdir()
        for command, label in SCRIPTS:
            refused(f'{named(command)}: a folder in the image\'s place is refused the same',
                    command, label, full, image, prefix, (image, scratch, kernel, folder / 'tmp'))
        image.rmdir()
        # An image in place: each walk gets past the check (its run folder is made), under -B,
        # -I -B, and with the planted modules first on PYTHONPATH under PYTHONSAFEPATH=1.
        image.write_bytes(b'')
        for walk, _, run_prefix in WALKS:
            for mode in MODES:
                command = [sys.executable, *mode, str(HERE / walk)]
                past_check(f'{named(command)}: an image in place gets past the check, its modules loaded',
                           command, full, scratch, run_prefix)
            command = [sys.executable, '-B', str(HERE / walk)]
            past_check(f'{walk} -B: an image in place with planted modules on PYTHONPATH: none imported',
                       command, shadowed, scratch, run_prefix)
        image.unlink()
        # The default folder, unset and empty: a staged copy of the shell script (its root is the
        # copy's), and the helper the walks load, with a made-up root; the bare command.
        stage = folder / 'stage'
        (stage / 'tests/way-auditquote').mkdir(parents=True)
        (stage / 'env.sh').write_bytes((ROOT / 'env.sh').read_bytes())
        (stage / 'tests/way-auditquote/secureboot.sh').write_bytes((HERE / 'secureboot.sh').read_bytes())
        default = stage / 'local/build/way-secureboot-debian/way-test.qcow2'
        for case, extra in (('unset', {}), ('empty', {'WL_SECUREBOOT_OUT': ''})):
            refused(f'secureboot.sh: WL_SECUREBOOT_OUT {case}: the default image folder is named, with the bare command',
                    ['sh', str(stage / 'tests/way-auditquote/secureboot.sh')], 'way-auditquote Secure Boot',
                    environment(folder, **extra), default, '', (folder / 'tmp',))
        wanted = f'probe: FAIL; the Secure Boot image {default} is missing: make it with {BUILD}'
        for case, value in (('unset', None), ('empty', '')):
            said = helper_says(stage, value)
            check(f'sbimage.medium: WL_SECUREBOOT_OUT {case}: the default image folder is named, with the bare command',
                  said == wanted, repr(said))
        # Control: a file in the image's place is taken (the helper returns it, no refusal).
        image.write_bytes(b'')
        said = helper_says(stage, str(out))
        check('sbimage.medium: an image that is there is returned', said == image, repr(said))
    if failures:
        print(f'way-auditquote missing image: FAIL ({failures})')
        return 1
    print('way-auditquote missing image: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
