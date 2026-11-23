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
                       output at their default or given output before booting it;
  images               image/build.sh, services/agentic/image.sh and image/secureboot/build-debian.sh
                       refuse WL_KERNEL_BUILDER=host-development before any kernel is built or chosen;
and in the development mode (WL_KERNEL_BUILDER=host-development) boot.sh, run-vm.sh and
run-instance.sh boot the host output with a NOT EVIDENCE line, and the two runners leave the file
not-evidence in their run folder.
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


def main(work=None):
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
        base = {k: v for k, v in os.environ.items() if not k.startswith(('WL_KERNEL_', 'WL_SECUREBOOT_', 'WL_IMAGE_', 'WL_TOOLS_'))}
        base.update(PATH=f'{standin_bin}:{os.environ["PATH"]}', WAY_QEMU_CALLS=str(qemu_calls), WAY_KB_CALLS=str(build_calls), WL_KERNEL_SRC=str(src),
                    TMPDIR=str(root / 'local/tmp'), WL_INSTANCE_DIST='debian', PYTHONDONTWRITEBYTECODE='1')

        def run(argv, **extra):
            for calls in (qemu_calls, build_calls):
                calls.unlink(missing_ok=True)
            env = dict(base, **extra)
            result = subprocess.run(['prlimit', '--core=1:1', 'timeout', '300'] + argv, cwd=root, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True)
            booted = qemu_calls.read_text().splitlines() if qemu_calls.exists() else []
            built = [l for l in (build_calls.read_text().splitlines() if build_calls.exists() else []) if not l.startswith('--')]
            return result, booted, built

        def case(name, ok, detail):
            (passed if ok else failures).append(name if ok else f'{name}: {detail}')

        def refused(name, argv, why='', **extra):
            result, booted, built = run(argv, **extra)
            case(name, result.returncode != 0 and not booted and not built and why in result.stderr,
                 f'exit {result.returncode}, qemu {booted!r}, build {built!r}; {result.stderr.strip()[-300:]!r}')

        kernel_out = ['sh', '-c', 'WL=$PWD; . tools/kernel-out.sh; kernel_out instance && echo "kind=$WL_KERNEL_KIND"']
        # kernel_out, a stale or named output.
        for builder_value in ('', 'guest', 'host'):
            label = builder_value or 'unset'
            refused(f'kernel_out refuses a host output (builder {label})', kernel_out, 'refused',
                    WL_KERNEL_OUT=str(host), **({'WL_KERNEL_BUILDER': builder_value} if builder_value else {}))
        refused('kernel_out refuses a guest build whose chain began host-built', kernel_out, 'host-built', WL_KERNEL_OUT=str(tainted))
        result, booted, built = run(kernel_out, WL_KERNEL_OUT=str(good))
        case('kernel_out takes a guest build whose chain ends in the image kernel',
             result.returncode == 0 and 'kind=guest' in result.stdout, result.stderr.strip()[-300:])
        result, booted, built = run(kernel_out, WL_KERNEL_OUT=str(host), WL_KERNEL_BUILDER='host-development')
        case('kernel_out takes a host output only in the development mode, marked not evidence',
             result.returncode == 0 and 'kind=development' in result.stdout and 'NOT EVIDENCE' in result.stderr,
             result.stderr.strip()[-300:])
        # The runners.
        disk = scratch / 'disk.qcow2'
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', str(disk), '1G'], check=True)
        boot = ['sh', 'tools/instance/boot.sh', 'case', str(disk), str(scratch / 'serial.log')]
        refused('boot.sh refuses a host output', boot, 'is not booted', WL_KERNEL_OUT=str(host))
        refused('boot.sh refuses a guest build whose chain began host-built', boot, 'host-built', WL_KERNEL_OUT=str(tainted))
        result, booted, built = run(boot, WL_KERNEL_OUT=str(host), WL_KERNEL_BUILDER='host-development')
        case('boot.sh boots a host output in the development mode, marked not evidence',
             bool(booted) and f'{host}/arch/x86/boot/bzImage' in booted[0] and 'NOT EVIDENCE' in result.stderr,
             f'qemu {booted!r}; {result.stderr.strip()[-300:]!r}')
        (root / 'local/build/initramfs-case.cpio.gz').write_bytes(b'')
        runvm = ['sh', 'tools/run-vm.sh', 'case']
        refused('run-vm.sh refuses a host output', runvm, 'is not booted', WL_KERNEL_OUT=str(host))
        refused('run-vm.sh refuses a guest build whose chain began host-built', runvm, 'host-built', WL_KERNEL_OUT=str(tainted))
        result, booted, built = run(runvm, WL_KERNEL_OUT=str(host), WL_KERNEL_BUILDER='host-development')
        marks = list((root / 'local/tmp').glob('vm-case-*/not-evidence'))
        case('run-vm.sh boots a host output in the development mode, its run marked not evidence',
             bool(booted) and 'NOT EVIDENCE' in result.stderr and len(marks) == 1,
             f'qemu {booted!r}, marks {marks!r}; {result.stderr.strip()[-300:]!r}')
        instance = ['sh', 'tools/instance/run-instance.sh', str(payload)]
        refused('run-instance.sh refuses a host output', instance, 'refused', WL_KERNEL_OUT=str(host))
        refused('run-instance.sh refuses a guest build whose chain began host-built', instance, 'host-built', WL_KERNEL_OUT=str(tainted))
        result, booted, built = run(instance, WL_KERNEL_OUT=str(host), WL_KERNEL_BUILDER='host-development')
        marks = list((root / 'local/tmp/way-instance-debian').glob('run-*/not-evidence'))
        case('run-instance.sh boots a host output in the development mode, its run marked not evidence',
             bool(booted) and 'run-instance: NOT EVIDENCE' in result.stderr + result.stdout and len(marks) == 1,
             f'qemu {booted!r}, marks {marks!r}; {(result.stdout + result.stderr).strip()[-400:]!r}')
        refused('mk-modules.sh refuses to pack a host output', ['sh', 'tools/instance/mk-modules.sh'], 'not packed', WL_KERNEL_OUT=str(host))
        refused('mk-initramfs.sh refuses to pack a host output', ['sh', 'tools/mk-initramfs.sh', 'case'], 'not packed', WL_KERNEL_OUT=str(host))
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
        result, booted, built = run(['sh', 'tools/mk-initramfs.sh', 'case'])
        case('mk-initramfs.sh by default does not pack local/build/kernel-case',
             '(1 modules)' not in result.stdout + result.stderr and '/kernel-case/' not in result.stdout + result.stderr,
             f'exit {result.returncode}; {(result.stdout + result.stderr).strip()[-300:]!r}')
        # The direct runners, at their default or given output.
        for name, out in (('tests/way-tools/real-warning.sh', 'kernel-way-tools-warn'),
                          ('tests/way-tools/hostile.sh', 'kernel-way-tools-warn'),
                          ('tests/way-tools/hostile-instance.sh', 'kernel-way-tools-warn-instance'),
                          ('tests/way-redteam4/run.sh', 'kernel-way-coverage')):
            target = root / 'local/build' / out
            if not target.exists():
                shutil.copytree(host, target)
            refused(f'{name} refuses a host output at its default {out}', ['sh', name], 'refused')
        for name in ('tests/way-tools/poweroff-warning.sh', 'tests/way-tools/guest-controls.sh', 'tests/way-tools/long-record.sh'):
            refused(f'{name} refuses a host output given as WL_KERNEL_OUT', ['sh', name], 'refused', WL_KERNEL_OUT=str(host))
        # The images: the development mode refused before any kernel is built or chosen.
        for name in ('image/build.sh', 'services/agentic/image.sh', 'image/secureboot/build-debian.sh'):
            result, booted, built = run(['sh', name], WL_KERNEL_BUILDER='host-development')
            case(f'{name} refuses the development mode before any kernel step',
                 result.returncode != 0 and not built and 'WL_KERNEL_BUILDER=host-development is refused' in result.stderr
                 and 'kernel-variant: building' not in result.stderr, f'build {built!r}; {result.stderr.strip()[-300:]!r}')
    for line in passed:
        print(f'kernel-boot test: ok {line}')
    for line in failures:
        print(f'kernel-boot test: FAIL {line}')
    assert not failures, f'{len(failures)} of {len(passed) + len(failures)} kernel boot cases fail'
    print(f'way-reprobuild: kernel boot self-test PASS ({len(passed)} cases)')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
