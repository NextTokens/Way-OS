#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the kernel builder's default (tools/kernel-builder.sh).

With NOTHING set, every caller's kernel step goes to the Debian builder guest: in a scratch copy of
the tracked checkout whose tools/build-kernel-guest.sh is a stand-in (it records its call, answers
the stamp's identity questions and starts no guest), each caller is run until its kernel step:
  - tools/kernel-variant.sh instance, and tools/kernel-out.sh's kernel_out instance;
  - image/build.sh and services/agentic/image.sh (kernel_out image);
  - image/secureboot/build-debian.sh when the pinned image is present (kernel_out secureboot,
    through the variant's build script); otherwise that caller is skipped with its reason;
  - a suite that calls tools/build-kernel.sh itself (tests/way-redteam4/build.sh).
Each must reach the stand-in with an output named for a guest build (ending in -guest, or the
suite's own output); an explicit WL_KERNEL_BUILDER=host is refused by each with one line naming the
development mode, before the stand-in is called; WL_KERNEL_BUILDER=host-development never reaches
the stand-in (its Rust compiler, rustup's proxy, is a stub over a stub rustup home first on PATH,
so the machine's rustc is never run, and the build asks that stub for the sysroot); --make is
refused outside the development mode; the builder guest's own build (WL_KERNEL_TOOLCHAIN=debian)
is never sent to a guest again.

The builder choice is judged for a caller OUTSIDE the heavy lane: under it tools/kernel-variant.sh
builds nothing and refuses first (it finds the lane's flock among its process ancestors, or
WL_HEAVY_LANE=held), which is right and is what the release suite's paths.sh runs this test under.
So each case runs in a process tree of its own (DETACH: orphaned to the session's reaper, without
WL_HEAVY_LANE), whatever the test's own caller is; and two control cases run kernel-variant under a
lane: under a flock of a lock named lane-heavy.lock (in the scratch, not the real lane) and with
WL_HEAVY_LANE=held, each refused with the lane's line before any build. A reaper that is itself
under the lane would leave the lane among the ancestors: the cases then fail, never pass wrongly.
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
--check-module|--boot-identity|--prepare-layer) exit 0 ;;
esac
echo 'build-kernel-guest stand-in: no guest started' >&2
exit 7
'''


# Runs argv in a process tree of its own: a child in a new session forks the runner and ends, so the
# runner is orphaned to the session's reaper (or init) and no ancestor of the command is the test's
# caller. The runner waits until it is orphaned before it starts the command, and hands the
# command's exit status back on a pipe; its output goes to the inherited stdout and stderr. (The
# child's own pid is taken before the fork: the child may end before the runner first looks.)
DETACH = r'''import os, subprocess, sys, time
r, w = os.pipe()
child = os.fork()
if child == 0:
    os.close(r)
    os.setsid()
    first = os.getpid()
    if os.fork() == 0:
        while os.getppid() == first:
            time.sleep(0.01)
        status = subprocess.call(sys.argv[1:])
        os.write(w, str(status).encode())
        os._exit(0)
    os._exit(0)
os.close(w)
os.waitpid(child, 0)
data = b''
while True:
    chunk = os.read(r, 64)
    if not chunk:
        break
    data += chunk
sys.exit(int(data) if data else 125)
'''


def rustup_stub(root, calls):
    """A stub of rustup's proxy over a stub rustup home, for the development-mode case (as the
    variants self-test's fail-closed fixture has): tools/build-kernel.sh takes the first rustc
    outside the tool root on the caller's PATH as rustup's proxy and asks it for the sysroot, so
    without it the case would run the machine's rustc. The proxy and the toolchain's rustc record
    each call in <calls> (named in the stubs: the sysroot is asked under env -i) and answer only
    --print sysroot. Returns (proxy folder, rustup home)."""
    toolchain_name = next(line.split('=', 1)[1].strip().strip('"')
                          for line in (root / 'kernel/base.env').read_text().splitlines()
                          if line.startswith('WL_RUST_TOOLCHAIN='))
    home = root / 'local/tmp/rustup-stub'
    toolchain = home / 'toolchains' / f'{toolchain_name}-x86_64-unknown-linux-gnu'
    (toolchain / 'bin').mkdir(parents=True)
    (toolchain / 'lib/rustlib').mkdir(parents=True)
    # What rustup and its installer leave in an installed toolchain (tools/build-kernel.sh checks it).
    for record in ('rust-installer-version', 'multirust-channel-manifest.toml', 'multirust-config.toml',
                   'manifest-rustc-x86_64-unknown-linux-gnu'):
        (toolchain / 'lib/rustlib' / record).write_text('3\n')
    (toolchain / 'lib/rustlib/components').write_text('rustc-x86_64-unknown-linux-gnu\nrust-src\n')
    (home / 'settings.toml').write_text('version = "12"\n')
    (toolchain / 'bin/rustc').write_text(
        f'#!/bin/sh\nprintf \'toolchain %s\\n\' "$*" >> \'{calls}\'\n'
        '[ "$*" = "--print sysroot" ] || exit 1\ncd -P "$(dirname "$0")/.." && pwd -P\n')
    proxy = root / 'local/tmp/rustup-stub-bin'
    proxy.mkdir()
    (proxy / 'rustc').write_text(
        f'#!/bin/sh\nprintf \'proxy %s\\n\' "$*" >> \'{calls}\'\n[ -n "${{RUSTUP_HOME:-}}" ] || exit 1\n'
        'exec "$RUSTUP_HOME/toolchains/$RUSTUP_TOOLCHAIN-x86_64-unknown-linux-gnu/bin/rustc" "$@"\n')
    for stub in (toolchain / 'bin/rustc', proxy / 'rustc'):
        stub.chmod(0o755)
    return proxy, home


def fixture_environment():
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
    return env


def commit_fixture(root):
    env = fixture_environment()
    env.update(GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
               GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
    for args in (['init', '-q', '-b', 'main'], ['add', '-A'], ['commit', '-q', '-m', 'Fixture sources']):
        subprocess.run(['git', '-C', str(root), *args], env=env, check=True)


def copy_checkout(root):
    files = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], env=fixture_environment(),
                           capture_output=True, check=True).stdout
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
        source = ROOT / 'local' / name
        if source.exists():
            (root / 'local' / name).symlink_to(source.resolve())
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
        (root / 'tools/release/build-kernel.sh').write_text(
            '#!/bin/sh\nprintf "release %s\\n" "$*" >> "$WAY_KB_CALLS"\nexit 93\n')
        # The guarded builders stage the bytes in this copy, including its stand-ins.
        commit_fixture(root)
        src = scratch / 'src'
        src.mkdir()
        (src / 'Makefile').write_text('all:\n\tfalse\n')
        uapi = src / 'include/uapi/linux'
        uapi.mkdir(parents=True)
        for name in ('way.h', 'way_consent.h', 'lsm.h', 'landlock.h'):
            (uapi / name).write_text(f'/* fixture {name} */\n')
        commit_fixture(src)
        calls = scratch / 'calls'
        base = {k: v for k, v in fixture_environment().items()
                if not k.startswith(('WL_KERNEL_', 'WL_SECUREBOOT_', 'WL_IMAGE_')) and k != 'WL_HEAVY_LANE'}
        base.update(WAY_KB_CALLS=str(calls), WL_KERNEL_SRC=str(src), TMPDIR=str(root / 'local/tmp'),
                    WL_INSTANCE_DIST='debian', PYTHONDONTWRITEBYTECODE='1')

        def run(argv, lane=None, **extra):
            """A case outside the lane, detached from the test's caller (lane=None), or under a lane
            of the test's own (lane='flock': a flock of the scratch's lane-heavy.lock)."""
            calls.unlink(missing_ok=True)
            env = dict(base, **extra)
            for key in [k for k, v in env.items() if v is None]:
                env.pop(key)
            command = ['prlimit', '--core=1:1', 'timeout', '300'] + argv
            if lane == 'flock':
                command = ['flock', str(scratch / 'lane-heavy.lock')] + command
            else:
                command = [sys.executable, '-I', '-c', DETACH] + command
            result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
            return result, (calls.read_text().splitlines() if calls.exists() else [])

        def build_calls(lines):
            return [l for l in lines if not l.startswith('--')]

        # The selector is checked in kernel-variant before --into can make an output or lock.
        # The builder guest is a recording stub in this copy; no kernel or guest is started.
        for selector, message in (('ubuntu', 'the retired earlier base'),
                                  ('fedora', 'unsupported base fedora; only debian')):
            for variant in ('instance', 'release'):
                out = root / 'local/build' / f'fresh-{variant}-{selector}'
                result, lines = run(['sh', 'tools/kernel-variant.sh', '--into', str(out), variant],
                                    WL_INSTANCE_DIST=selector)
                if not (result.returncode == 2 and message in result.stderr and not out.exists()
                        and not Path(f'{out}.lock').exists() and 'kernel-variant: building' not in result.stderr
                        and not lines):
                    failures.append(f'{variant} --into {selector}: output, lock or build started '
                                    f'(exit {result.returncode}, calls {lines!r}; {result.stderr.strip()[-300:]!r})')
            result, lines = run(['sh', 'tools/kernel-variant.sh', 'release'],
                                WL_INSTANCE_DIST=selector)
            if not (result.returncode == 2 and message in result.stderr and
                    not list((root / 'local/build').glob('kernel-release*')) and
                    'kernel-variant: building' not in result.stderr and not lines):
                failures.append(f'release default output {selector}: builder, output or lock started '
                                f'(exit {result.returncode}, calls {lines!r}; {result.stderr.strip()[-300:]!r})')
            out = root / 'local/build' / f'fresh-kernel-out-{selector}'
            result, lines = run(['sh', '-c', 'WL=$PWD; . tools/kernel-out.sh; kernel_out secureboot'],
                                WL_INSTANCE_DIST=selector, WL_KERNEL_OUT=str(out), WL_KERNEL_BUILD='1')
            if not (result.returncode != 0 and message in result.stderr and not out.exists()
                    and not Path(f'{out}.lock').exists() and 'kernel-variant: building' not in result.stderr
                    and not lines):
                failures.append(f'kernel_out --into {selector}: output, lock or build started '
                                f'(exit {result.returncode}, calls {lines!r}; {result.stderr.strip()[-300:]!r})')
        empty, lines = run(['sh', 'tools/kernel-variant.sh', '--fragments', 'instance'],
                           WL_INSTANCE_DIST='')
        if not (empty.returncode == 0 and 'instance.config' in empty.stdout and not lines):
            failures.append(f'empty base selector did not use Debian: '
                            f'(exit {empty.returncode}, calls {lines!r}; {empty.stderr.strip()[-300:]!r})')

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
        pins = dict(line.split('=', 1) for line in
                    (root / 'tools/instance/debian/image.env').read_text().splitlines()
                    if line.startswith('WL_INSTANCE_'))
        folder, image = (pins[k].strip('"') for k in ('WL_INSTANCE_FOLDER', 'WL_INSTANCE_IMAGE'))
        pinned_image = root / 'local/downloads' / folder / image
        skipped_secureboot = not (pinned_image.is_file() and (root / 'local/toolroot-debian').is_dir())
        if skipped_secureboot:
            callers.pop('image/secureboot/build-debian.sh')
        for name, (argv, output) in callers.items():
            result, lines = run(argv)
            built = build_calls(lines)
            prepared = lines.count('--prepare-layer')
            if not (len(built) == 1 and built[0].startswith('dev ') and output in built[0]
                    and (prepared == 0 if 'tests/way-redteam4/build.sh' in name else prepared == 1)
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
        # Under a lane nothing builds: refused with the lane's line before the builder is reached.
        lane_line = 'this is the heavy lane, where nothing is built'
        for label, lane, extra in (('under a flock of a lane-heavy.lock', 'flock', {}),
                                   ('with WL_HEAVY_LANE=held', None, {'WL_HEAVY_LANE': 'held'})):
            result, lines = run(['sh', 'tools/kernel-variant.sh', 'instance'], lane=lane, **extra)
            if not (result.returncode != 0 and lane_line in result.stderr
                    and '--prepare-layer' not in lines and not build_calls(lines)):
                failures.append(f'tools/kernel-variant.sh instance {label}: not refused before any build '
                                f'(exit {result.returncode}, calls {lines!r}; {result.stderr.strip()[-300:]!r})')
        # The development mode, by name: built here (it fails on the stand-in tree), never sent to a guest.
        # Its Rust compiler is rustup's proxy, the first rustc outside the tool root on the caller's
        # PATH: a stub over a stub home comes first, so the machine's rustc is never run, and the
        # build asks that stub (and only it) for the sysroot.
        rustc_calls = scratch / 'rustc-calls'
        proxy, rustup_home = rustup_stub(root, rustc_calls)
        result, lines = run(['sh', 'tools/kernel-variant.sh', 'instance'], WL_KERNEL_BUILDER='host-development',
                            PATH=f'{proxy}:{base["PATH"]}', RUSTUP_HOME=str(rustup_home))
        if build_calls(lines) or '-guest' in result.stdout:
            failures.append(f'WL_KERNEL_BUILDER=host-development went to the builder guest ({lines!r})')
        asked = rustc_calls.read_text().splitlines() if rustc_calls.exists() else []
        if asked != ['proxy --print sysroot', 'toolchain --print sysroot']:
            failures.append(f'WL_KERNEL_BUILDER=host-development: the stub rustup proxy was not the rustc asked '
                            f'for the sysroot (its calls {asked!r}; {result.stderr.strip()[-300:]!r})')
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
    if skipped_secureboot:
        print('way-reprobuild: secureboot builder caller SKIP (pinned image or tool root absent in this checkout)')
    print(f'way-reprobuild: kernel builder self-test PASS ({len(callers)} callers: with nothing set each kernel step '
          'goes to the builder guest, WL_KERNEL_BUILDER=host refused by each before any build; the development '
          "mode stays here; --make only in it; the builder guest's own build stays there; under a lane "
          'nothing builds; unsupported bases make no variant output or lock)')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
