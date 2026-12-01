#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of tools/release/guest-step-run.sh's key handling, with a stand-in for the instance
runner (no guest boots).

The runner is copied into a throwaway checkout with tools/instance/run-instance.sh replaced by a
stand-in that does what the real one does with the payload (an image made from it in
local/build/instance-debian/run-*-<pid>, the results read back into local/tmp/way-instance-debian/
run-*-<pid>/results, with the staged keys copied there as a guest could return them) and then
passes, fails after the readback, or hangs. Cases: the payload image is 0600 also when the caller's
umask is 022; a step that passes leaves no private key but its result; a step that fails after the
readback leaves none; a step killed while the guest runs (TERM) leaves none; a step that returns
keys (the issuance) keeps them in its result only.
"""
import os
import re
from pathlib import Path
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
PEM_KEY = re.compile(rb'-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40}')
STAND_IN = r'''#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
payload=$1
id=run-20260101-000000-$$
disks=$WL/local/build/instance-debian/$id
run=$WL/local/tmp/way-instance-debian/$id
mkdir -p "$disks" "$run/results/out"
tar -cf - -C "$payload" . > "$disks/payload.img"
stat -c %a "$disks/payload.img" > "$WL/payload-mode"
echo "$$" > "$WL/runner-pid"
(cd "$payload" && for m in keys keys-back out-on-disk; do [ ! -e "$m" ] || printf '%s ' "$m"; done) > "$WL/payload-markers"
name=$(cat "$payload/name")
if [ -d "$payload/keys" ]; then cp "$payload"/keys/*.key "$run/results/out/"; fi
case "$STAND_IN_MODE" in
pass|back)
    echo result > "$run/results/out/result.txt"
    [ "$STAND_IN_MODE" = back ] || rm -f "$run"/results/out/*.key
    (cd "$run/results/out" && find . -type f | sed 's@^\./@@' | LC_ALL=C sort | xargs sha256sum) > "$run/results/out.sha256"
    printf 'tool\t1\n' > "$run/results/tools.tsv"
    rm -rf "$disks"
    echo "WAY-STEP done in the guest: $name"
    echo "run-instance: PASS in 1s ($run/serial.log, results in $run/results)" ;;
fail)
    rm -rf "$disks"
    echo "run-instance: FAIL (QEMU status 1), see $run/serial.log"
    exit 1 ;;
hang)
    sleep 60 ;;
esac
'''


def checkout(work):
    for name in ('tools/release/guest-step-run.sh', 'tools/release/guest-step.sh', 'tools/key-absent.py',
                 'tools/guest-qemu-utils.sh', 'tools/toolroot-select.sh', 'tools/release/guest-issue.sh',
                 'image/secureboot/prepare.sh'):
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, work / name)
    (work / 'tools/instance').mkdir(parents=True)
    (work / 'tools/instance/run-instance.sh').write_text(STAND_IN)
    (work / 'tools/kernel-guest-verify.sh').write_text('exit 0\n')
    # prepare.sh's TPM emulator check, stood in: its issuing block is what is tested.
    (work / 'image/secureboot/keys.sh').write_text('secureboot_swtpm_root() { _sb_root=/usr; }\n')
    (work / 'local/tmp').mkdir(parents=True)
    (work / 'local/toolroot-debian/host-run').mkdir(parents=True)
    (work / 'local/toolroot-debian/host-run/MANIFEST').write_text(
        'qemu-utils 1:10.0.13+ds-0+deb13u1 amd64 ' + '0' * 64 + '\n')
    (work / 'kernel/arch/x86/boot').mkdir(parents=True)
    (work / 'kernel/arch/x86/boot/bzImage').write_bytes(b'kernel')
    git = ['git', '-C', str(work), '-c', 'user.name=test', '-c', 'user.email=test@invalid']
    subprocess.run(git[:3] + ['init', '-q'], check=True)
    subprocess.run(git + ['add', '-A'], check=True)
    subprocess.run(git + ['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'stand-in'], check=True)


def step(work, label, keys=True):
    folder = work / 'local/tmp' / label
    folder.mkdir(mode=0o700)
    (folder / 'steps.sh').write_text('true\n')
    if keys:
        (folder / 'keys').mkdir(mode=0o700)
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        (folder / 'keys/role.key').write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (folder / 'keys/role.key').chmod(0o600)
    return folder


def private_keys(work):
    found = []
    for path in work.rglob('*'):
        if path.is_file() and not path.is_symlink() and 'keys' not in path.relative_to(work).parts[3:4]:
            if path.name.endswith('.key') or PEM_KEY.search(path.read_bytes()):
                found.append(str(path.relative_to(work)))
    return sorted(found)


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"guest-step test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    base = ROOT / 'local/tmp' / ('guest-step-test-' + secrets.token_hex(4))
    base.mkdir(parents=True)
    try:
        for mode, back, label in (('pass', False, 'a step that passes'), ('fail', False, 'a step that fails after the readback'),
                                  ('back', True, 'a step that returns keys (the issuance)'),
                                  ('hang', False, 'a step killed while the guest runs')):
            work = base / mode
            work.mkdir()
            checkout(work)
            folder = step(work, 'step')
            env = dict(os.environ, STAND_IN_MODE=mode, WL_GUEST_STEP_KERNEL=str(work / 'kernel'))
            env.setdefault('WL_TOOLROOT', str(ROOT / 'local/toolroot-debian'))
            env.pop('WL_KERNEL_HELD', None)
            if back:
                env['WL_GUEST_STEP_KEYS_BACK'] = '1'
            process = subprocess.Popen(['sh', '-c', 'umask 022; exec sh tools/release/guest-step-run.sh "$1" "$2"', 'x', 'step', str(folder)],
                                       cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if mode == 'hang':
                deadline = time.time() + 30
                while not (work / 'runner-pid').exists() and time.time() < deadline:
                    time.sleep(0.1)
                time.sleep(0.5)
                process.send_signal(signal.SIGTERM)
            output, _ = process.communicate(timeout=120)
            # The staged keys under <folder>/keys are the caller's own (it removes them); only copies count.
            left = [path for path in private_keys(work) if not path.startswith('local/tmp/step/keys/')]
            mode_file = work / 'payload-mode'
            check(f'{label}: the payload image is 0600 under the caller\'s umask 022',
                  mode_file.exists() and mode_file.read_text().strip() == '600', mode_file.read_text() if mode_file.exists() else 'no image')
            expected = {'pass': 0, 'fail': 1, 'back': 0, 'hang': 143}[mode]
            check(f'{label}: exits {expected}', process.returncode == expected, f'{process.returncode}: {output[-400:]}')
            if back:
                check(f'{label}: its keys are kept in its result only', left == ['local/tmp/step/out/role.key'], str(left))
            else:
                check(f'{label}: no private key is left (payload, runner image, results, result)', left == [], str(left))
        # Where the guest's OUT is: on its tmpfs unless the host asked for the disk, which a step
        # with keys or one that returns keys never may.
        guest = (ROOT / 'tools/release/guest-step.sh').read_text()
        check('the guest puts OUT on its disk only when out-on-disk is staged and the step neither has nor returns keys',
              'if [ -f "$here/out-on-disk" ] && [ ! -d "$here/keys" ] && [ ! -e "$here/keys-back" ]; then\n'
              '    out=/var/tmp/way-step/out;' in guest and guest.count('out=/var/tmp/way-step/out') == 1)
        for label, keys, extra, refused, want in (
                ('a step with keys asking for OUT on the disk', True, {'WL_GUEST_STEP_OUT_DISK': '1'}, True, None),
                ('a step returning keys asking for OUT on the disk', False,
                 {'WL_GUEST_STEP_OUT_DISK': '1', 'WL_GUEST_STEP_KEYS_BACK': '1'}, True, None),
                ('a step without keys asking for OUT on the disk', False, {'WL_GUEST_STEP_OUT_DISK': '1'}, False, 'out-on-disk'),
                ('a step without keys, by default', False, {}, False, ''),
                ('a step returning keys, by default', False, {'WL_GUEST_STEP_KEYS_BACK': '1'}, False, 'keys-back')):
            work = base / ('m-' + secrets.token_hex(3))
            work.mkdir()
            checkout(work)
            folder = step(work, 'step', keys=keys)
            env = dict(os.environ, STAND_IN_MODE='fail', WL_GUEST_STEP_KERNEL=str(work / 'kernel'), **extra)
            env.setdefault('WL_TOOLROOT', str(ROOT / 'local/toolroot-debian'))
            env.pop('WL_KERNEL_HELD', None)
            done = subprocess.run(['sh', 'tools/release/guest-step-run.sh', 'step', str(folder)], cwd=work, env=env,
                                  capture_output=True, text=True)
            markers = (work / 'payload-markers').read_text().split() if (work / 'payload-markers').exists() else None
            if refused:
                check(f'{label}: refused before any guest runs', done.returncode == 1 and markers is None and
                      'stays on the guest' in done.stderr, done.stderr[-200:])
            else:
                got = ' '.join(m for m in (markers or []) if m != 'keys')
                check(f'{label}: the payload says {want or "nothing"} (OUT on the guest\'s ' +
                      ('disk)' if want == 'out-on-disk' else 'tmpfs)'), got == want, str(markers))
        # The two callers that issue keys in the guest: their steps return keys, OUT on the tmpfs.
        for label, command, extra in (
                ('tools/release/guest-issue.sh init (the release hierarchy)', ['sh', 'tools/release/guest-issue.sh', 'init',
                                                                                'local/tmp/issued'], {}),
                ('image/secureboot/prepare.sh (the test keys)', ['sh', 'image/secureboot/prepare.sh'],
                 {'WL_SECUREBOOT_SCRATCH': 'SCRATCH', 'WL_SWTPM': '/bin/sh', 'WL_SECUREBOOT_KEYS_LOCKED': '1'})):
            work = base / ('c-' + secrets.token_hex(3))
            work.mkdir()
            checkout(work)
            extra = {k: (str(work / 'local/tmp/sb') if v == 'SCRATCH' else v) for k, v in extra.items()}
            env = dict(os.environ, STAND_IN_MODE='fail', WL_GUEST_STEP_KERNEL=str(work / 'kernel'), **extra)
            env.setdefault('WL_TOOLROOT', str(ROOT / 'local/toolroot-debian'))
            env.pop('WL_KERNEL_HELD', None)
            env.pop('WL_INSTANCE_DIST', None)
            done = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
            markers = (work / 'payload-markers').read_text().split() if (work / 'payload-markers').exists() else None
            check(f'{label}: its step returns keys and its OUT stays on the guest\'s tmpfs',
                  markers == ['keys-back'], f'{markers} {done.stderr[-300:]}')
            check(f'{label}: no private key is left after its failed guest step', private_keys(work) == [],
                  str(private_keys(work)))
    finally:
        shutil.rmtree(base)
    print('guest-step test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
