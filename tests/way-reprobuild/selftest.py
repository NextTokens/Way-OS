#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise identifier detection and the non-Git kernel build fallback."""
import datetime
import getpass
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = ROOT / 'local/tmp/way-reprobuild'


def scanner_test(work):
    linked_root = work / 'linked-root'
    linked_root.symlink_to(ROOT, target_is_directory=True)
    linked_kernel = work / 'linked-kernel'
    linked_kernel.symlink_to(ROOT / '.worktrees/way-reprobuild',
                             target_is_directory=True)
    spec = importlib.util.spec_from_file_location(
        'way_repro_check', linked_root / 'tests/way-reprobuild/check.py')
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)

    old_source = os.environ.get('WL_KERNEL_SRC')
    os.environ['WL_KERNEL_SRC'] = str(linked_kernel)
    try:
        patterns = check.needles()
    finally:
        if old_source is None:
            os.environ.pop('WL_KERNEL_SRC', None)
        else:
            os.environ['WL_KERNEL_SRC'] = old_source

    expected = {
        'resolved project': ('project path', ROOT),
        'unresolved project': ('project path', linked_root),
        'resolved worktree': ('project path', linked_kernel.resolve()),
        'unresolved worktree': ('project path', linked_kernel),
        'home': ('home path', Path.home()),
        'user': ('user name', getpass.getuser()),
        'host': ('host name', socket.gethostname()),
    }
    planted = work / 'needles'
    planted.mkdir()
    for case, (label, value) in expected.items():
        for encoding in ('utf-8', 'utf-16le'):
            needle = str(value).encode(encoding)
            pattern = (label, needle, encoding)
            if pattern not in patterns:
                raise AssertionError(f'missing scanner pattern: {case} ({encoding})')
            path = planted / f'{case.replace(" ", "-")}-{encoding}.bin'
            path.write_bytes(('(' + str(value) + ')').encode(encoding))
            if label not in check.hits(check.file_chunks(path), patterns):
                raise AssertionError(f'scanner missed {case} ({encoding})')
    print('way-reprobuild: scanner self-test PASS (7 needle kinds, 2 encodings)')


def kernel_fallback_test(work):
    source = work / 'no-git-kernel'
    output = work / 'no-git-output'
    binary = work / 'bin'
    (source / 'scripts/kconfig').mkdir(parents=True)
    output.mkdir()
    binary.mkdir()
    (source / 'Makefile').write_text('all:\n\t@true\n')
    fake_make = binary / 'make'
    fake_make.write_text('''#!/bin/sh
set -eu
for arg do
    case $arg in O=*) out=${arg#O=};; esac
done
printf '%s\\n' "$*" >> "$out/calls"
printf 'epoch=%s\\ntimestamp=%s\\nKCFLAGS=%s\\nKRUSTFLAGS=%s\\n' \\
    "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP" "$KCFLAGS" "$KRUSTFLAGS" > "$out/build-env"
for arg do
    [ "$arg" != defconfig ] || : > "$out/.config"
done
''')
    fake_make.chmod(0o755)
    # The stub does no compilation, so it must not occupy a real kernel slot.
    fake_flock = binary / 'flock'
    fake_flock.write_text('#!/bin/sh\nexit 0\n')
    fake_flock.chmod(0o755)
    merge = source / 'scripts/kconfig/merge_config.sh'
    merge.write_text('''#!/bin/sh
set -eu
[ "$1" = -m ] && [ "$2" = -O ]
out=$3
shift 4
: > "$out/.config"
for fragment do cat "$fragment" >> "$out/.config"; done
''')
    merge.chmod(0o755)
    extra = work / 'extra.config'
    extra.write_text('CONFIG_WAY_REPRO_EXTRA=y\n')
    env = dict(os.environ, WL_KERNEL_SRC=str(source), WL_KERNEL_OUT=str(output),
               WL_KERNEL_FRAGMENTS=str(extra), SOURCE_DATE_EPOCH='123',
               HOME='/', LC_ALL='C',
               PATH=str(binary) + os.pathsep + os.environ['PATH'])

    def build():
        subprocess.run(['sh', 'tools/build-kernel.sh', 'dev', 'bzImage'],
                       cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
        fields = dict(line.split('=', 1) for line in
                      (output / 'build-env').read_text().splitlines())
        expected = datetime.datetime.fromtimestamp(
            int(env['SOURCE_DATE_EPOCH']), datetime.timezone.utc
        ).strftime('%a, %d %b %Y %H:%M:%S +0000')
        assert fields['epoch'] == env['SOURCE_DATE_EPOCH']
        assert fields['timestamp'] == expected
        for flags in (fields['KCFLAGS'], fields['KRUSTFLAGS']):
            assert '-prefix-map=/=' not in flags
            assert '-path-prefix=/=' not in flags

    build()
    assert 'CONFIG_WAY_REPRO_EXTRA=y' in (output / '.config').read_text()
    first = (output / 'calls').read_text().count(' defconfig ')
    env['WL_KERNEL_FRAGMENTS'] = ''
    env['SOURCE_DATE_EPOCH'] = '456'
    env['HOME'] = ''
    build()
    assert 'CONFIG_WAY_REPRO_EXTRA=y' not in (output / '.config').read_text()
    assert (output / 'calls').read_text().count(' defconfig ') == first + 1
    print('way-reprobuild: non-Git timestamp and fragment-set self-test PASS')


def main():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='selftest-', dir=SCRATCH) as name:
        work = Path(name)
        scanner_test(work)
        kernel_fallback_test(work)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
