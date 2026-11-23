#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the kernel builder's default (tools/kernel-builder.sh).

With NOTHING set, every caller's kernel step goes to the Debian builder guest: in a scratch copy of
the tracked checkout whose tools/build-kernel-guest.sh is a stand-in (it records its call, answers
the stamp's identity questions and starts no guest), each caller is run until its kernel step:
  - tools/kernel-variant.sh instance, and tools/kernel-out.sh's kernel_out instance;
  - image/build.sh and services/agentic/image.sh (kernel_out image);
  - image/secureboot/build-debian.sh (kernel_out secureboot, through the variant's build script);
  - a suite that calls tools/build-kernel.sh itself (tests/way-redteam4/build.sh).
Each must reach the stand-in with an output named for a guest build (ending in -guest, or the
suite's own output); an explicit WL_KERNEL_BUILDER=host is refused by each with one line naming the
development mode, before the stand-in is called; WL_KERNEL_BUILDER=host-development never reaches
the stand-in; --make is refused outside the development mode; the builder guest's own build
(WL_KERNEL_TOOLCHAIN=debian) is never sent to a guest again.
Run: python3 -I tests/way-reprobuild/kernel_builder_test.py (also run by selftest.py).
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]

# The Secure Boot test keys, as image/secureboot/keys.sh leaves them in its scratch: issuing them is a
# guest step of its own (tools/release/guest-step-run.sh), which a host case does not run. The
# stand-in leaves placeholder files where the kernel step reads them; nothing else of keys.sh is
# used before the kernel step.
KEYS_STAND_IN = r'''# Stand-in of image/secureboot/keys.sh for tests/way-reprobuild/kernel_builder_test.py.
secureboot_scratch() { printf '%s\n' "${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot-debian}"; }
secureboot_keys() {
    _d=$(secureboot_scratch)
    mkdir -p "$_d/keys"
    for _f in keys/project.crt keys/project.key keys/module.pem signing.config; do
        [ -f "$_d/$_f" ] || echo "stand-in $_f" > "$_d/$_f"
    done
}
'''

STAND_IN = r'''#!/bin/sh
# Stand-in of tools/build-kernel-guest.sh for tests/way-reprobuild/kernel_builder_test.py.
printf '%s\n' "$*" >> "$WAY_KB_CALLS"
case "${1:-}" in
--identity) echo 'builder-disk stand-in'; echo 'boot-kernel stand-in'; exit 0 ;;
--module-identity) echo 'tree=stand-in state=stand-in'; exit 0 ;;
--check-module|--boot-identity) exit 0 ;;
esac
echo 'build-kernel-guest stand-in: no guest started' >&2
exit 7
'''


def copy_checkout(root):
    files = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], capture_output=True, check=True).stdout
    for rel in files.decode().split('\0'):
        if not rel:
            continue
        source = ROOT / rel
        if source.is_symlink() or not source.is_file():
            continue
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, root / rel)
    (root / 'local/build').mkdir(parents=True)
    (root / 'local/tmp').mkdir(parents=True)
    for name in ('downloads', 'toolroot-debian', 'toolroot'):
        if (ROOT / 'local' / name).exists():
            (root / 'local' / name).symlink_to((ROOT / 'local' / name).resolve())
    (root / 'tools/build-kernel-guest.sh').write_text(STAND_IN)
    (root / 'image/secureboot/keys.sh').write_text(KEYS_STAND_IN)


def main(work=None):
    parent = Path(work) if work else ROOT / 'local/tmp/way-reprobuild'
    parent.mkdir(parents=True, exist_ok=True)
    failures = []
    with tempfile.TemporaryDirectory(prefix='kbuilder-', dir=parent) as scratch:
        scratch = Path(scratch)
        root = scratch / 'root'
        copy_checkout(root)
        src = scratch / 'src'
        src.mkdir()
        (src / 'Makefile').write_text('all:\n\tfalse\n')
        calls = scratch / 'calls'
        base = {k: v for k, v in os.environ.items() if not k.startswith(('WL_KERNEL_', 'WL_SECUREBOOT_', 'WL_IMAGE_'))}
        base.update(WAY_KB_CALLS=str(calls), WL_KERNEL_SRC=str(src), TMPDIR=str(root / 'local/tmp'),
                    WL_INSTANCE_DIST='debian', PYTHONDONTWRITEBYTECODE='1')

        def run(argv, **extra):
            calls.unlink(missing_ok=True)
            env = dict(base, **extra)
            for key in [k for k, v in env.items() if v is None]:
                env.pop(key)
            result = subprocess.run(['prlimit', '--core=1:1', 'timeout', '300'] + argv, cwd=root, env=env,
                                    capture_output=True, text=True)
            return result, (calls.read_text().splitlines() if calls.exists() else [])

        def build_calls(lines):
            return [l for l in lines if not l.startswith('--')]

        callers = {
            'tools/kernel-variant.sh instance': (['sh', 'tools/kernel-variant.sh', 'instance'], '/kernel-instance-src-guest'),
            "tools/kernel-out.sh's kernel_out instance": (
                ['sh', '-c', 'WL=$PWD; . tools/kernel-out.sh; kernel_out instance'], '/kernel-instance-src-guest'),
            'image/build.sh': (['sh', 'image/build.sh'], '/kernel-image-src-guest'),
            'services/agentic/image.sh': (['sh', 'services/agentic/image.sh'], '/kernel-image-src-guest'),
            'image/secureboot/build-debian.sh': (['sh', 'image/secureboot/build-debian.sh'], '/kernel-secureboot-'),
            'a suite calling tools/build-kernel.sh (tests/way-redteam4/build.sh)': (
                ['sh', 'tests/way-redteam4/build.sh'], '/local/build/kernel-way-coverage'),
        }
        for name, (argv, output) in callers.items():
            result, lines = run(argv)
            built = build_calls(lines)
            if not (len(built) == 1 and built[0].startswith('dev ') and output in built[0]
                    and (output.startswith('/kernel-') is False or built[0].split()[2].endswith('-guest'))
                    and 'build-kernel-guest stand-in: no guest started' in result.stderr):
                failures.append(f'{name}, nothing set: its kernel step did not go to the builder guest '
                                f'(calls {lines!r}; {result.stderr.strip()[-400:]!r})')
            result, lines = run(argv, WL_KERNEL_BUILDER='host')
            # Refused by the builder's rule (which names the development mode), or by an image
            # builder before any kernel step (an image takes neither).
            refusals = [l for l in result.stderr.splitlines() if 'WL_KERNEL_BUILDER=host: refused' in l and 'host-development' in l
                        or 'WL_KERNEL_BUILDER=host is refused' in l]
            if not (result.returncode != 0 and refusals and not build_calls(lines)):
                failures.append(f'{name}, WL_KERNEL_BUILDER=host: not refused before any build '
                                f'(exit {result.returncode}, calls {lines!r}; {result.stderr.strip()[-300:]!r})')
        # The development mode, by name: built here (it fails on the stand-in tree), never sent to a guest.
        result, lines = run(['sh', 'tools/kernel-variant.sh', 'instance'], WL_KERNEL_BUILDER='host-development')
        if build_calls(lines) or '-guest' in result.stdout:
            failures.append(f'WL_KERNEL_BUILDER=host-development went to the builder guest ({lines!r})')
        result, lines = run(['sh', 'tools/kernel-variant.sh', '--make', str(root / 'local/build'), 'modules'])
        if not (result.returncode != 0 and 'only in the development mode' in result.stderr):
            failures.append(f'--make outside the development mode: not refused ({result.stderr.strip()[-200:]!r})')
        # The builder guest's own build is built there, never sent on; a builder named there is refused.
        result, lines = run(['sh', 'tools/build-kernel.sh', 'dev'], WL_KERNEL_TOOLCHAIN='debian')
        if build_calls(lines):
            failures.append(f"the builder guest's own build (WL_KERNEL_TOOLCHAIN=debian) was sent to a guest ({lines!r})")
        result, lines = run(['sh', 'tools/build-kernel.sh', 'dev'], WL_KERNEL_TOOLCHAIN='debian', WL_KERNEL_BUILDER='guest')
        if not (result.returncode != 0 and 'set by the builder guest itself' in result.stderr and not build_calls(lines)):
            failures.append(f'WL_KERNEL_TOOLCHAIN=debian with a builder: not refused ({result.stderr.strip()[-200:]!r})')
    assert not failures, f'{len(failures)} kernel builder cases fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: kernel builder self-test PASS ({len(callers)} callers: with nothing set each kernel step '
          'goes to the builder guest, WL_KERNEL_BUILDER=host refused by each before any build; the development '
          "mode stays here; --make only in it; the builder guest's own build stays there)")


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
