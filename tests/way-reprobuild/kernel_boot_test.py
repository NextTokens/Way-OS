#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the boot check (tools/kernel-guest-verify.sh --boot) at every place a kernel is
booted or packed, in a scratch copy of the tracked checkout whose QEMU (tools/toolroot-bin/
qemu-system-x86_64) and builder guest (tools/build-kernel-guest.sh) are stand-ins that record their
call: nothing is booted and nothing is built.

Fixtures: a kernel output built "on this machine" (no guest record), a guest build whose boot kernel
chain ends in the pinned image's own kernel, and a guest build whose chain began with a host-built
kernel. Each case is named in the report; with nothing set:
  kernel_out           refuses the host output named by WL_KERNEL_OUT (builder unset, guest, host)
                       and the guest build with a host-built link; takes the clean guest build;
  boot.sh, run-vm.sh,  refuse the host output and the tainted guest build before QEMU starts;
  run-instance.sh
  mk-modules.sh,       refuse to pack the host output;
  mk-initramfs.sh
  default paths        boot.sh, console.sh, mk-modules.sh, run-vm.sh and mk-initramfs.sh never take
                       a build at the old default (local/build/kernel-<name>): their default is the
                       guest build's name;
  direct runners       tests/way-tools/{real-warning,hostile,hostile-instance,poweroff-warning,
                       guest-controls,long-record}.sh and tests/way-redteam4/run.sh refuse a host
                       output at their default or given output before booting it; redteam4's
                       default is the coverage variant's own output (a host build there is refused
                       with no build), never its earlier private local/build/kernel-way-coverage;
  images               image/build.sh, services/agentic/image.sh and image/secureboot/build-debian.sh
                       refuse WL_KERNEL_BUILDER=host-development before any kernel is built or chosen;
and in the development mode (WL_KERNEL_BUILDER=host-development), which builds and checks a kernel
here and boots none:
  the boot check       refuses the host output in every mode (unset, guest, host-development);
  kernel_out, boot.sh, refuse the host output, given as WL_KERNEL_OUT or at the development mode's
  run-vm.sh,           default (local/build/kernel-<name>), before QEMU and before any run folder
  run-instance.sh,     or disk is made;
  console.sh
  mk-modules.sh,       refuse to pack it;
  mk-initramfs.sh
  the suites           the producers of the review's reproductions (tests/way-redteam3/run.sh,
                       run-decide.sh, run-audit-lag-cap.sh, tests/way-sak/run.sh,
                       tests/way-kshutdown/run.sh, tests/way-redteam/run-rt.sh,
                       tests/way-redteam2/run.sh) stop at the boot check: nothing booted, no
                       verdict, no console to judge.
Each case runs in a process tree of its own, as tests/way-reprobuild/kernel_builder_test.py runs its
cases (its DETACH: orphaned to the session's reaper, without WL_HEAVY_LANE), whatever the test's own
caller is: the redteam4 default case must reach the builder guest's stand-in, which
tools/kernel-variant.sh refuses under the heavy lane, where the release suite runs this test. Two
control cases run that call under a lane, under a flock of a lock named lane-heavy.lock (in the
scratch, not the real lane) and with WL_HEAVY_LANE=held: each is refused with the lane's line before
any build.
The kernel tree whose UAPI headers the suites' cases take is the project's: WL_KERNEL_SRC when set,
otherwise the checkout's linux/ (a worktree has none); neither, and the test stops with one line
naming both, before any case. Its own cases: a worktree without linux/ takes WL_KERNEL_SRC, a
checkout with linux/ and nothing set takes it, and neither is refused.
Run: python3 -I tests/way-reprobuild/kernel_boot_test.py (also run by selftest.py).
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

QEMU_STAND_IN = '''#!/bin/sh
# Stand-in of the tool root's QEMU for tests/way-reprobuild/kernel_boot_test.py: records, boots nothing.
printf '%s\\n' "$*" >> "$WAY_QEMU_CALLS"
exit 0
'''


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f'tests/way-reprobuild/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def host_output(path):
    """A kernel output as a build on this machine leaves it: no guest record."""
    (path / 'arch/x86/boot').mkdir(parents=True)
    (path / 'include/config').mkdir(parents=True)
    (path / 'arch/x86/boot/bzImage').write_bytes(b'kernel built here')
    (path / 'include/config/kernel.release').write_text('7.3.4-way+\n')
    (path / '.config').write_text('CONFIG_LKDTM=y\nCONFIG_WAY=y\n')
    for name in ('modules.order', 'modules.builtin', 'modules.builtin.modinfo'):
        (path / name).write_text('')
    return path


def kernel_tree(environ, root):
    """The kernel tree: WL_KERNEL_SRC when set, otherwise root's linux/; refused (SystemExit, one
    line) when that tree has no UAPI headers, the files the suites' cases copy."""
    raw = environ.get('WL_KERNEL_SRC')
    tree = Path(raw) if raw else Path(root) / 'linux'
    if not (tree / 'include/uapi/linux/lsm.h').is_file():
        raise SystemExit(f'kernel-boot test: no kernel tree at {tree} (WL_KERNEL_SRC '
                         + (f'is {raw}' if raw else f'is unset and {Path(root) / "linux"} has none')
                         + '): set WL_KERNEL_SRC to the kernel tree, or give the checkout its linux/')
    return tree


def main(work=None):
    kernel = kernel_tree(os.environ, ROOT)
    builder = load('kernel_builder_test')
    image_kernel = load('image_kernel')
    parent = Path(work) if work else ROOT / 'local/tmp/way-reprobuild'
    parent.mkdir(parents=True, exist_ok=True)
    made = subprocess.run(['sh', str(ROOT / 'tools/instance/debian/image-kernel.sh')], capture_output=True, text=True)
    assert made.returncode == 0, f'the image kernel output could not be made: {made.stderr}'
    root_link = subprocess.run(['sh', str(ROOT / 'tools/instance/debian/image-kernel.sh'), '--identity',
                                made.stdout.strip()], capture_output=True, text=True, check=True).stdout.strip()
    failures, passed = [], []
    with tempfile.TemporaryDirectory(prefix='kboot-', dir=parent) as scratch:
        scratch = Path(scratch)
        root = scratch / 'root'
        builder.copy_checkout(root)
        # QEMU, wherever a runner looks for it: first on PATH (the tool root's PATH keeps a folder that
        # stands before the machine's folders) and as the tool root's own wrapper.
        standin_bin = scratch / 'bin'
        standin_bin.mkdir()
        for place in (standin_bin / 'qemu-system-x86_64', root / 'tools/toolroot-bin/qemu-system-x86_64'):
            place.write_text(QEMU_STAND_IN)
            place.chmod(0o755)
        # The default base disk, an overlay of the pinned image (the image itself only read).
        env_text = (root / 'tools/instance/debian/image.env').read_text()
        pins = dict(line.split('=', 1) for line in env_text.splitlines() if line.startswith('WL_INSTANCE_'))
        folder, image, base_disk = (pins[k].strip('"') for k in ('WL_INSTANCE_FOLDER', 'WL_INSTANCE_IMAGE', 'WL_INSTANCE_BASE_DISK'))
        disks = root / 'local/build/instance-debian'
        disks.mkdir(parents=True)
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b',
                        f'../../downloads/{folder}/{image}', f'{base_disk}.qcow2', '12G'], cwd=disks, check=True)
        fixtures = scratch / 'fixtures'
        fixtures.mkdir()
        host = host_output(fixtures / 'host-out')
        good, _ = image_kernel.guest_fixture(fixtures, f'boot-kernel {root_link}', 'good-guest')
        tainted, _ = image_kernel.guest_fixture(
            fixtures, f'boot-kernel guest manifest={"9" * 64} via=(host-built-bootstrap bzImage={"4" * 64})', 'tainted-guest')
        src = scratch / 'src'
        src.mkdir()
        (src / 'Makefile').write_text('all:\n\tfalse\n')
        payload = scratch / 'payload'
        payload.mkdir()
        (payload / 'run.sh').write_text('#!/bin/sh\nexit 0\n')
        (payload / 'bases').write_text('debian\n')
        qemu_calls, build_calls = scratch / 'qemu.calls', scratch / 'build.calls'
        base = {k: v for k, v in os.environ.items()
                if not k.startswith(('WL_KERNEL_', 'WL_SECUREBOOT_', 'WL_IMAGE_', 'WL_TOOLS_')) and k != 'WL_HEAVY_LANE'}
        base.update(PATH=f'{standin_bin}:{os.environ["PATH"]}', WAY_QEMU_CALLS=str(qemu_calls), WAY_KB_CALLS=str(build_calls), WL_KERNEL_SRC=str(src),
                    TMPDIR=str(root / 'local/tmp'), WL_INSTANCE_DIST='debian', PYTHONDONTWRITEBYTECODE='1')

        def run(argv, lane=None, **extra):
            """A case detached from the test's caller (lane=None: tests/way-reprobuild/
            kernel_builder_test.py's DETACH, without WL_HEAVY_LANE), so that a caller under the heavy
            lane (the release suite) leaves no lane among the case's ancestors; or under a lane of
            the test's own (lane='flock': a flock of the scratch's lane-heavy.lock, never the real
            lane's lock)."""
            for calls in (qemu_calls, build_calls):
                calls.unlink(missing_ok=True)
            env = dict(base, **extra)
            command = ['prlimit', '--core=1:1', 'timeout', '300'] + argv
            if lane == 'flock':
                command = ['flock', str(scratch / 'lane-heavy.lock')] + command
            else:
                command = [sys.executable, '-I', '-c', builder.DETACH] + command
            result = subprocess.run(command, cwd=root, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True)
            booted = qemu_calls.read_text().splitlines() if qemu_calls.exists() else []
            built = [l for l in (build_calls.read_text().splitlines() if build_calls.exists() else []) if not l.startswith('--')]
            return result, booted, built

        def case(name, ok, detail):
            (passed if ok else failures).append(name if ok else f'{name}: {detail}')

        # Which kernel tree: a worktree without linux/ takes WL_KERNEL_SRC; a checkout with linux/
        # and nothing set takes its own; neither is refused with one line.
        trees = scratch / 'trees'
        for tree in (trees / 'set', trees / 'checkout/linux'):
            (tree / 'include/uapi/linux').mkdir(parents=True)
            (tree / 'include/uapi/linux/lsm.h').write_text('/* fixture */\n')
        (trees / 'worktree').mkdir()
        got = kernel_tree({'WL_KERNEL_SRC': str(trees / 'set')}, trees / 'worktree')
        case('a worktree without linux/ and WL_KERNEL_SRC set takes WL_KERNEL_SRC', got == trees / 'set', str(got))
        got = kernel_tree({}, trees / 'checkout')
        case("a checkout with linux/ and nothing set takes its linux/", got == trees / 'checkout/linux', str(got))
        for label, environ in (('nothing set', {}), ('WL_KERNEL_SRC naming no tree', {'WL_KERNEL_SRC': str(trees / 'none')})):
            try:
                kernel_tree(environ, trees / 'worktree')
                case(f'a worktree without linux/ and {label} is refused', False, 'taken')
            except SystemExit as refusal:
                case(f'a worktree without linux/ and {label} is refused', 'no kernel tree at' in str(refusal)
                     and 'WL_KERNEL_SRC' in str(refusal), str(refusal))

        def refused(name, argv, why='', **extra):
            result, booted, built = run(argv, **extra)
            case(name, result.returncode != 0 and not booted and not built and why in result.stderr,
                 f'exit {result.returncode}, qemu {booted!r}, build {built!r}; {result.stderr.strip()[-300:]!r}')

        kernel_out = ['sh', '-c', 'WL=$PWD; . tools/kernel-out.sh; kernel_out instance && echo "taken=$WL_KERNEL_OUT"']
        DEV = {'WL_KERNEL_BUILDER': 'host-development'}
        REFUSAL = 'booted and packed by no runner'

        def made():
            # Every folder and disk under the checkout's local/ (links not followed).
            found = set()
            for top, dirs, files in os.walk(root / 'local'):
                found.update(os.path.join(top, d) for d in dirs)
                found.update(os.path.join(top, f) for f in files if f.endswith(('.qcow2', '.img', '.raw', 'serial.log')))
            return found

        def refused_early(name, argv, **extra):
            before = made()
            result, booted, built = run(argv, **extra)
            new = sorted(made() - before)
            out = result.stdout + result.stderr
            case(name, result.returncode != 0 and not booted and not built and REFUSAL in out and not new,
                 f'exit {result.returncode}, qemu {booted!r}, build {built!r}, made {new[:4]!r}; {out.strip()[-300:]!r}')
        # kernel_out, a stale or named output.
        for builder_value in ('', 'guest', 'host'):
            label = builder_value or 'unset'
            refused(f'kernel_out refuses a host output (builder {label})', kernel_out, 'refused',
                    WL_KERNEL_OUT=str(host), **({'WL_KERNEL_BUILDER': builder_value} if builder_value else {}))
        refused('kernel_out refuses a guest build whose chain began host-built', kernel_out, 'host-built', WL_KERNEL_OUT=str(tainted))
        result, booted, built = run(kernel_out, WL_KERNEL_OUT=str(good))
        case('kernel_out takes a guest build whose chain ends in the image kernel',
             result.returncode == 0 and f'taken={good}' in result.stdout, result.stderr.strip()[-300:])
        for builder_value in ('', 'guest', 'host-development'):
            label = builder_value or 'unset'
            result, booted, built = run(['sh', 'tools/kernel-guest-verify.sh', '--boot', str(host)],
                                        **({'WL_KERNEL_BUILDER': builder_value} if builder_value else {}))
            case(f'the boot check refuses a host output (builder {label}): there is no development boot',
                 result.returncode != 0 and not result.stdout.strip() and REFUSAL in result.stderr,
                 f'exit {result.returncode}, {result.stdout.strip()!r}; {result.stderr.strip()[-200:]!r}')
        refused('kernel_out refuses a host output in the development mode', kernel_out, REFUSAL, WL_KERNEL_OUT=str(host), **DEV)
        # The runners.
        disk = scratch / 'disk.qcow2'
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(disk), '1G'], check=True)
        boot = ['sh', 'tools/instance/boot.sh', 'case', str(disk), str(scratch / 'serial.log')]
        refused('boot.sh refuses a host output', boot, 'is not booted', WL_KERNEL_OUT=str(host))
        refused('boot.sh refuses a guest build whose chain began host-built', boot, 'host-built', WL_KERNEL_OUT=str(tainted))
        refused('boot.sh refuses a host output in the development mode', boot, REFUSAL, WL_KERNEL_OUT=str(host), **DEV)
        (root / 'local/build/initramfs-case.cpio.gz').write_bytes(b'')
        runvm = ['sh', 'tools/run-vm.sh', 'case']
        refused('run-vm.sh refuses a host output', runvm, 'is not booted', WL_KERNEL_OUT=str(host))
        refused('run-vm.sh refuses a guest build whose chain began host-built', runvm, 'host-built', WL_KERNEL_OUT=str(tainted))
        refused_early('run-vm.sh refuses a host output in the development mode, before any folder or disk', runvm,
                      WL_KERNEL_OUT=str(host), **DEV)
        instance = ['sh', 'tools/instance/run-instance.sh', str(payload)]
        refused('run-instance.sh refuses a host output', instance, 'refused', WL_KERNEL_OUT=str(host))
        refused('run-instance.sh refuses a guest build whose chain began host-built', instance, 'host-built', WL_KERNEL_OUT=str(tainted))
        refused_early('run-instance.sh refuses a host output in the development mode, before any folder or disk', instance,
                      WL_KERNEL_OUT=str(host), **DEV)
        refused_early('console.sh refuses a host output in the development mode, before any folder or disk',
                      ['sh', 'tools/instance/console.sh'], WL_KERNEL_OUT=str(host), **DEV)
        refused('mk-modules.sh refuses to pack a host output', ['sh', 'tools/instance/mk-modules.sh'], 'not packed', WL_KERNEL_OUT=str(host))
        refused('mk-initramfs.sh refuses to pack a host output', ['sh', 'tools/mk-initramfs.sh', 'case'], 'not packed', WL_KERNEL_OUT=str(host))
        for name, argv in (('mk-modules.sh', ['sh', 'tools/instance/mk-modules.sh']), ('mk-initramfs.sh', ['sh', 'tools/mk-initramfs.sh', 'case'])):
            refused(f'{name} refuses to pack a host output in the development mode', argv, REFUSAL, WL_KERNEL_OUT=str(host), **DEV)
        # The fixed default paths: a build at the old default name is never taken.
        for name in ('instance', 'dev', 'case'):
            shutil.copytree(host, root / f'local/build/kernel-{name}')
        # The old default of mk-initramfs.sh holds a module: a pack from it would carry it.
        (root / 'local/build/kernel-case/drivers/x').mkdir(parents=True)
        (root / 'local/build/kernel-case/drivers/x/m.ko').write_bytes(b'module')
        (root / 'local/build/kernel-case/modules.order').write_text('drivers/x/m.o\n')
        refused('boot.sh by default does not boot local/build/kernel-instance', boot, 'kernel-instance-guest')
        result, booted, built = run(['sh', 'tools/instance/console.sh'])
        case('console.sh by default does not boot local/build/kernel-instance',
             not booted and 'kernel-instance-guest' in result.stderr and '/kernel-instance/' not in result.stderr,
             f'qemu {booted!r}; {result.stderr.strip()[-300:]!r}')
        refused('mk-modules.sh by default does not pack local/build/kernel-instance', ['sh', 'tools/instance/mk-modules.sh'],
                'kernel-instance-guest')
        refused('run-vm.sh by default does not boot local/build/kernel-case', runvm, 'kernel-case-guest')
        # The development mode's default output is the bare name, a build here: refused by each runner.
        refused_early('run-vm.sh refuses its development-mode default local/build/kernel-case, before any folder or disk',
                      runvm, **DEV)
        refused_early('console.sh refuses its development-mode default local/build/kernel-instance, before any folder or disk',
                      ['sh', 'tools/instance/console.sh'], **DEV)
        refused('boot.sh refuses its development-mode default local/build/kernel-instance', boot, REFUSAL, **DEV)
        result, booted, built = run(['sh', 'tools/mk-initramfs.sh', 'case'])
        case('mk-initramfs.sh by default does not pack local/build/kernel-case',
             '(1 modules)' not in result.stdout + result.stderr and '/kernel-case/' not in result.stdout + result.stderr,
             f'exit {result.returncode}; {(result.stdout + result.stderr).strip()[-300:]!r}')
        # The direct runners, at their default or given output.
        for name, out in (('tests/way-tools/real-warning.sh', 'kernel-way-tools-warn'),
                          ('tests/way-tools/hostile.sh', 'kernel-way-tools-warn'),
                          ('tests/way-tools/hostile-instance.sh', 'kernel-way-tools-warn-instance')):
            target = root / 'local/build' / out
            if not target.exists():
                shutil.copytree(host, target)
            refused(f'{name} refuses a host output at its default {out}', ['sh', name], 'refused')
        for name in ('tests/way-tools/poweroff-warning.sh', 'tests/way-tools/guest-controls.sh', 'tests/way-tools/long-record.sh',
                     'tests/way-redteam4/run.sh'):
            refused(f'{name} refuses a host output given as WL_KERNEL_OUT', ['sh', name], 'refused', WL_KERNEL_OUT=str(host))
        # tests/way-redteam4/run.sh asks for the coverage variant (kernel/variants.conf) through
        # tools/kernel-out.sh, as every suite asks for its own. A host build at its earlier private
        # default, local/build/kernel-way-coverage, is never taken; one at the variant's own output,
        # current by its stamp, is refused by the shared check, with no build and no boot.
        stale = root / 'local/build/kernel-way-coverage'
        if not stale.exists():
            shutil.copytree(host, stale)
        result, booted, built = run(['sh', 'tests/way-redteam4/run.sh'])
        case('tests/way-redteam4/run.sh by default does not take local/build/kernel-way-coverage',
             not booted and '/kernel-way-coverage' not in result.stdout + result.stderr
             and not any('/kernel-way-coverage' in line for line in built)
             and bool(built) and all('/kernel-coverage-' in line and '-guest' in line for line in built),
             f'exit {result.returncode}, qemu {booted!r}, build {built!r}; {result.stderr.strip()[-300:]!r}')
        # The case above runs detached; under a lane the same call builds nothing and is refused with
        # the lane's line (tools/kernel-variant.sh under_lane): what the detachment keeps out.
        lane_line = 'this is the heavy lane, where nothing is built'
        for label, lane, extra in (('under a flock of a lane-heavy.lock', 'flock', {}),
                                   ('with WL_HEAVY_LANE=held', None, {'WL_HEAVY_LANE': 'held'})):
            result, booted, built = run(['sh', 'tests/way-redteam4/run.sh'], lane=lane, **extra)
            case(f'tests/way-redteam4/run.sh {label} builds nothing: refused with the lane\'s line',
                 result.returncode != 0 and not booted and not built and lane_line in result.stderr,
                 f'exit {result.returncode}, qemu {booted!r}, build {built!r}; {result.stderr.strip()[-300:]!r}')
        default = Path(run(['sh', '-c', 'WL=$PWD; . tools/kernel-builder.sh; kernel_default_out coverage'])[0].stdout.strip())
        stamp = run(['sh', 'tools/kernel-variant.sh', '--stamp', 'coverage'])[0].stdout.strip()
        fragments = run(['sh', 'tools/kernel-variant.sh', '--fragments', 'coverage'])[0].stdout.split()
        target = default.parent / (default.name.removesuffix('-guest') + '-' + Path(base['WL_KERNEL_SRC']).name + '-guest')
        case('the coverage variant has a default output, a stamp and its fragments',
             default.name == 'kernel-coverage-guest' and len(stamp) >= 16 and fragments, f'{default} {stamp!r} {fragments!r}')
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(host, target)
        (target / '.way-stamp').write_text(stamp + '\n')
        (target / '.way-fragments').write_text(''.join(f + '\n' for f in fragments))
        os.utime(target / '.config')
        refused('tests/way-redteam4/run.sh by default refuses a host output at the coverage variant\'s own output',
                ['sh', 'tests/way-redteam4/run.sh'], 'does not pass the shared check')
        # The images: the development mode refused before any kernel is built or chosen.
        for name in ('image/build.sh', 'services/agentic/image.sh', 'image/secureboot/build-debian.sh'):
            result, booted, built = run(['sh', name], WL_KERNEL_BUILDER='host-development')
            case(f'{name} refuses the development mode before any kernel step',
                 result.returncode != 0 and not built and 'WL_KERNEL_BUILDER=host-development is refused' in result.stderr
                 and 'kernel-variant: building' not in result.stderr, f'build {built!r}; {result.stderr.strip()[-300:]!r}')
        # The earlier base, nothing else set: no image builder defaults to a build on this machine
        # (image/build.sh is the Debian base's only; the agentic image's earlier-base arm takes the
        # default builder, the guest); any kernel step goes to the builder guest's stand-in.
        for name in ('image/build.sh', 'services/agentic/image.sh'):
            result, booted, built = run(['sh', name, '--stage-only'], WL_INSTANCE_DIST='ubuntu')
            out = result.stdout + result.stderr
            here = [l for l in out.splitlines() if 'kernel-variant: building' in l and '-guest' not in l]
            case(f'{name} with the earlier base and nothing else set starts no build on this machine',
                 result.returncode != 0 and not booted and not here and 'host-development' not in out
                 and not (root / 'local/build/kernel-image').exists(),
                 f'exit {result.returncode}, build {built!r}, here {here[:2]!r}; {out.strip()[-300:]!r}')
        # The producers of the review's six reproductions (a development run's console fed to
        # tests/way-redteam3/judge.sh, judge-decide.sh, lag-verdict.sh, tests/way-sak/units.sh,
        # tests/way-kshutdown/judge.py), and of the two other copying judges (tests/way-redteam/
        # judge.sh, way-redteam2/judge.sh): in the development mode each stops at the boot check, so
        # no such console is made. The output holds the modules they copy.
        kos = ('drivers/way/engine/way_engine.ko', 'drivers/way/decide/way_decide.ko')
        for ko in kos:
            (host / ko).parent.mkdir(parents=True, exist_ok=True)
            (host / ko).write_bytes(b'a stand-in module')
        headers = scratch / 'headers'
        (headers / 'include/uapi/linux').mkdir(parents=True)
        uapi = kernel / 'include/uapi/linux'
        for header in [uapi / 'lsm.h', uapi / 'landlock.h'] + sorted(uapi.glob('way*.h')):
            shutil.copyfile(header, headers / 'include/uapi/linux' / header.name)
        for name, argv in (('tests/way-redteam3/run.sh (judge.sh connector)', ['sh', 'tests/way-redteam3/run.sh']),
                           ('tests/way-redteam3/run-decide.sh (judge-decide.sh)', ['sh', 'tests/way-redteam3/run-decide.sh']),
                           ('tests/way-redteam3/run-audit-lag-cap.sh (lag-verdict.sh)', ['sh', 'tests/way-redteam3/run-audit-lag-cap.sh']),
                           ('tests/way-sak/run.sh (units.sh)', ['sh', 'tests/way-sak/run.sh']),
                           ('tests/way-kshutdown/run.sh (judge.py)', ['sh', 'tests/way-kshutdown/run.sh', 'net', '1', 'poweroff']),
                           ('tests/way-redteam/run-rt.sh (judge.sh)', ['sh', 'tests/way-redteam/run-rt.sh', 'normal']),
                           ('tests/way-redteam2/run.sh (judge.sh)', ['sh', 'tests/way-redteam2/run.sh'])):
            result, booted, built = run(argv, WL_KERNEL_OUT=str(host), WL_KERNEL_SRC=str(headers), **DEV)
            out = result.stdout + result.stderr
            verdicts = [l for l in out.splitlines() if ' PASS' in l or l.startswith(('WAY-VERDICT', 'WAY-RT3-JUDGE'))]
            case(f'{name} in the development mode stops at the boot check: nothing booted, no verdict',
                 result.returncode != 0 and not booted and not built and REFUSAL in out and not verdicts,
                 f'exit {result.returncode}, qemu {booted!r}, verdicts {verdicts[:2]!r}; {out.strip()[-300:]!r}')
    for line in passed:
        print(f'kernel-boot test: ok {line}')
    for line in failures:
        print(f'kernel-boot test: FAIL {line}')
    assert not failures, f'{len(failures)} of {len(passed) + len(failures)} kernel boot cases fail'
    print(f'way-reprobuild: kernel boot self-test PASS ({len(passed)} cases)')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
