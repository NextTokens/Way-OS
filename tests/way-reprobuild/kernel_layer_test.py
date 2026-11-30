#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases for read-only kernel identities and slotted builder-layer preparation.

Run with --revision c894e30a to demonstrate the missing-layer boot on the parent revision.
Every possible guest entry is a recording stub; no VM is started.
"""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import select
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
PIN = 'a' * 64


def digest(data):
    return hashlib.sha256(data).hexdigest()


def script_bytes(rel, revision):
    if revision:
        return subprocess.run(['git', '-C', str(ROOT), 'show', f'{revision}:{rel}'],
                              check=True, capture_output=True).stdout
    return (ROOT / rel).read_bytes()


def fixture(root, revision):
    for rel in ('tools/build-kernel-guest.sh', 'tools/kernel-variant.sh', 'tools/kernel-builder.sh',
                'tools/build-kernel.sh', 'env.sh', 'kernel/base.env', 'kernel/variants.conf',
                'kernel/configs/way-dev.config', 'kernel/configs/way-hardening.config',
                'kernel/configs/way-product.config', 'kernel/configs/instance.config',
                'kernel/configs/way-w1.config', 'kernel/configs/way-sak.config',
                'tests/way-sak/kernel.config'):
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(script_bytes(rel, revision))
    for rel, data in {
        'tools/guest/kernel-tools.list': b'fixture tools\n',
        'tools/guest/kernel-tools.sh': b'fixture install\n',
        'tools/instance/debian/archive-pins': b'fixture snapshot\n',
        'tools/instance/base.sh': (
            'INSTANCE_OUT="$WL/local/build/instance-debian"\n'
            f'WL_INSTANCE_SHA256={PIN}\n'
            'instance_prepared() { printf "base.qcow2\\n"; }\n').encode(),
        'tools/instance/run-instance.sh': (
            '#!/bin/sh\n'
            'printf "run-instance %s\\n" "$*" >> "$WAY_BOOT_CALLS"\n'
            'printf "prepared layer\\n" > "$WAY_FIXTURE_ROOT/local/build/instance-debian/$WL_INSTANCE_COMMIT.qcow2"\n').encode(),
        'tools/kernel-guest-verify.sh': b'#!/bin/sh\nexit 0\n',
        'local/build/kernel-boot/arch/x86/boot/bzImage': b'fixture boot kernel\n',
        'local/src/Makefile': b'all:\n\tfalse\n',
        'local/build/instance-debian/base.qcow2': b'fixture base disk\n',
    }.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    (root / 'local/build/instance-debian/base.qcow2.record').write_text(
        f'base {digest(b"fixture base disk\n")}\nimage {PIN}\nmade prepare\n')
    source = root / 'local/src'
    subprocess.run(['git', '-C', str(source), 'init', '-q'], check=True)
    subprocess.run(['git', '-C', str(source), 'add', 'Makefile'], check=True)
    subprocess.run(['git', '-C', str(source), '-c', 'user.name=Fixture',
                    '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'Fixture'], check=True)
    stub_bin = root / 'local/tmp/bin'
    stub_bin.mkdir(parents=True)
    for name in ('qemu-system-x86_64', 'qemu-img'):
        path = stub_bin / name
        path.write_text('#!/bin/sh\nprintf "qemu %s %s\\n" "${0##*/}" "$*" >> "$WAY_BOOT_CALLS"\nexit 99\n')
        path.chmod(0o755)
    layer = 'kbuild-' + digest(
        b'fixture tools\nfixture install\nfixture snapshot\nbase-disk base.qcow2\n')[:12]
    env = dict(os.environ, WL_KERNEL_GUEST_BOOT=str(root / 'local/build/kernel-boot'),
               WL_KERNEL_REQUIRE_GUEST_BOOT='0', WL_KERNEL_SRC=str(root / 'local/src'),
               WAY_FIXTURE_ROOT=str(root), WAY_BOOT_CALLS=str(root / 'local/tmp/boot-calls'),
               PATH=str(stub_bin) + ':' + os.environ['PATH'])
    return layer, env


def run(root, env, script, *args, timeout=30):
    return subprocess.run(['sh', str(root / script), *args], cwd=root, env=env,
                          capture_output=True, text=True, timeout=timeout)


def check(result, condition, message):
    if not condition:
        raise AssertionError(f'{message}: exit={result.returncode}, stdout={result.stdout!r}, '
                             f'stderr={result.stderr!r}')


def main(revision=None, case='all'):
    parent = ROOT / 'local/tmp/way-reprobuild'
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='kernel-layer-', dir=parent) as temp:
        root = Path(temp)
        layer, env = fixture(root, revision)
        calls = root / 'local/tmp/boot-calls'
        queries = (('stamp', 'tools/kernel-variant.sh', ('--stamp', 'sak')),
                   ('identity', 'tools/build-kernel-guest.sh', ('--identity',)))
        for name, script, argv in queries:
            if case not in ('all', name):
                continue
            result = run(root, env, script, *argv)
            check(result, result.returncode != 0 and 'absent' in result.stderr and not calls.exists(),
                  f'{script} {" ".join(argv)} booted or did not report the absent layer')
        if case in ('stamp', 'identity'):
            print(f'kernel layer {case} host case: PASS')
            return

        # Both build slots are held by other builds. Preparation must wait without touching the
        # disk lock or entering the guest runner. Once a slot is free it may make the layer.
        locks = []
        for number in (0, 1):
            path = root / f'local/locks/build.{number}'
            path.parent.mkdir(parents=True, exist_ok=True)
            lock = path.open('w')
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locks.append(lock)
        proc = subprocess.Popen(['sh', str(root / 'tools/build-kernel-guest.sh'), '--prepare-layer'],
                                cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True)
        try:
            ready, _, _ = select.select([proc.stderr], [], [], 5)
            waiting = proc.stderr.readline() if ready else ''
            if 'waiting for a slot' not in waiting or proc.poll() is not None or calls.exists():
                raise AssertionError('preparation did not wait for a build slot')
            fcntl.flock(locks[1], fcntl.LOCK_UN)
            stdout, stderr = proc.communicate(timeout=30)
            if proc.returncode != 0:
                raise AssertionError(f'preparation failed: {stdout!r} {stderr!r}')
            if calls.read_text().count('run-instance ') != 1 or 'qemu ' in calls.read_text():
                raise AssertionError(f'preparation did not use only the runner stub: {calls.read_text()!r}')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
            for lock in locks:
                lock.close()

        identity = run(root, env, 'tools/build-kernel-guest.sh', '--identity')
        check(identity, identity.returncode == 0 and identity.stdout.startswith('builder-disk layer='),
              'existing-layer identity failed')
        recorded = calls.read_text()
        repeat = run(root, env, 'tools/build-kernel-guest.sh', '--identity')
        check(repeat, repeat.stdout == identity.stdout and calls.read_text() == recorded,
              'existing-layer identity changed or started a guest')
        stamp = run(root, env, 'tools/kernel-variant.sh', '--stamp', 'sak')
        repeat_stamp = run(root, env, 'tools/kernel-variant.sh', '--stamp', 'sak')
        check(repeat_stamp, stamp.returncode == 0 and repeat_stamp.stdout == stamp.stdout
              and calls.read_text() == recorded, 'existing-layer stamp changed or started a guest')
        layer_record = root / f'local/build/instance-debian/{layer}.qcow2.record'
        saved_record = layer_record.read_bytes()
        layer_record.unlink()
        incomplete = run(root, env, 'tools/build-kernel-guest.sh', '--identity')
        check(incomplete, incomplete.returncode != 0 and 'incomplete or being prepared' in incomplete.stderr
              and calls.read_text() == recorded, 'incomplete layer gave misleading advice or booted')
        layer_record.write_bytes(saved_record)

        # A no-op preparation and an ensure of a current variant must never wait for slots
        # occupied by other builds. The guest verifier is a host stub in this fixture.
        prepared = run(root, env, 'tools/build-kernel-guest.sh', '--prepare-layer')
        check(prepared, prepared.returncode == 0 and calls.read_text() == recorded,
              'existing layer preparation changed the layer or started a guest')
        out = root / 'local/build/kernel-sak-src-guest'
        (out / 'arch/x86/boot').mkdir(parents=True)
        (out / 'arch/x86/boot/bzImage').write_bytes(b'current kernel\n')
        (out / '.config').write_text('CONFIG_WAY=y\n')
        (out / '.way-fragments').write_text('')
        (out / '.way-stamp').write_text(stamp.stdout)
        held = []
        try:
            for number in (0, 1):
                lock = (root / f'local/locks/build.{number}').open('w')
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(lock)
            fast = run(root, env, 'tools/build-kernel-guest.sh', '--prepare-layer', timeout=2)
            check(fast, fast.returncode == 0 and calls.read_text() == recorded,
                  'existing layer preparation waited for a build slot')
            current = run(root, env, 'tools/kernel-variant.sh', 'sak', timeout=2)
            check(current, current.returncode == 0 and current.stdout.strip() == str(out)
                  and calls.read_text() == recorded, 'current variant waited for a build slot')
        finally:
            for lock in held:
                lock.close()
        if not (root / f'local/build/instance-debian/{layer}.qcow2.record').is_file():
            raise AssertionError('preparation did not record the builder layer')
    print('kernel layer host cases: PASS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--revision', help='load product scripts from this git revision')
    parser.add_argument('--case', choices=('all', 'stamp', 'identity', 'slot'), default='all')
    args = parser.parse_args()
    main(args.revision, args.case)
