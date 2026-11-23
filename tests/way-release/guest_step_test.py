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
                 'tools/guest-qemu-utils.sh', 'tools/toolroot-select.sh'):
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, work / name)
    (work / 'tools/instance').mkdir(parents=True)
    (work / 'tools/instance/run-instance.sh').write_text(STAND_IN)
    (work / 'tools/kernel-guest-verify.sh').write_text('exit 0\n')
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
    finally:
        shutil.rmtree(base)
    print('guest-step test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
