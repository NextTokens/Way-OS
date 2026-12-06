#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host regression for the Debian image's staged and installed GJS presenters.

Bubblewrap gives the provisioning commands their real absolute destination and a
root UID without changing the host's /usr/lib. No image or guest is needed.
"""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / 'image/build.sh'
PROVISION = ROOT / 'image/guest/provision-prompt.sh'
DEST = Path('/usr/lib/way-prompt')
NAMES = ('card.js', 'no-card.js')


def check_installation():
    errors = []
    directory = DEST.lstat()
    if not stat.S_ISDIR(directory.st_mode) or (directory.st_uid, directory.st_gid) != (0, 0):
        errors.append('presenter directory owner/type')
    if stat.S_IMODE(directory.st_mode) != 0o755:
        errors.append('presenter directory mode')
    for parent in (Path('/usr'), Path('/usr/lib'), DEST):
        if not parent.stat().st_mode & stat.S_IXOTH:
            errors.append(f'{parent}: way-prompt cannot traverse')
    for name in NAMES:
        target = DEST / name
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode):
            errors.append(f'{name}: not a regular file')
        if (info.st_uid, info.st_gid) != (0, 0):
            errors.append(f'{name}: owner is not root:root')
        if stat.S_IMODE(info.st_mode) != 0o644:
            errors.append(f'{name}: mode is not 0644')
        if not info.st_mode & stat.S_IROTH:
            errors.append(f'{name}: way-prompt cannot read')
        if target.read_bytes() != (Path('/tmp/payload/prompt') / name).read_bytes():
            errors.append(f'{name}: staged bytes changed')
    return errors


def staged_command():
    lines = BUILDER.read_text().splitlines()
    starts = [i for i, line in enumerate(lines) if line.startswith('cp desktop/prompt/card.js ')]
    assert len(starts) == 1, 'image/build.sh must stage the two presenters once'
    block = []
    for line in lines[starts[0]:]:
        block.append(line)
        if not line.rstrip().endswith('\\'):
            break
    command = '\n'.join(block)
    assert 'desktop/prompt/no-card.js' in command and '"$PAYLOAD/prompt/"' in command, command
    return command


def provisioning_commands():
    text = PROVISION.read_text()
    directory = re.findall(r'^install -d -o root -g root -m 0755 /usr/lib/way-prompt$', text, re.M)
    scripts = re.findall(r'^install -o root -g root -m 0644 prompt/card.js prompt/no-card.js /usr/lib/way-prompt/$', text, re.M)
    assert len(directory) == len(scripts) == 1, 'provisioning must install both scripts and their directory explicitly'
    assert text.index(directory[0]) < text.index(scripts[0]) < text.index('# The compiled programs:'), \
        'presenters must be installed before the compiled programs'
    assert not re.search(r'\b(?:card|no-card)\.js\b', text[text.index(scripts[0]) + len(scripts[0]):]), \
        'no later provisioning step may replace or change the presenters'
    return '\n'.join((directory[0], scripts[0]))


def sandbox(payload, installed, command, *, owner_plant=None):
    argv = ['bwrap', '--unshare-user', '--uid', '0', '--gid', '0', '--ro-bind', '/', '/',
            '--overlay-src', '/usr/lib', '--tmp-overlay', '/usr/lib', '--tmpfs', '/tmp',
            '--bind', str(installed), str(DEST), '--bind', str(payload), '/tmp/payload']
    if owner_plant:
        # A host root-owned file maps to the untrusted 65534 UID in this user namespace.
        argv += ['--ro-bind', '/etc/hosts', str(DEST / owner_plant)]
    argv += ['--chdir', '/tmp/payload', '/bin/sh', '-eu', '-c', command]
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


def verify(payload, installed, *, owner_plant=None):
    command = f'python3 -I -B {PROVISION.parents[2] / "tests/way-prompt/presenter_modes_test.py"} --check'
    result = sandbox(payload, installed, command, owner_plant=owner_plant)
    return result.returncode, result.stdout + result.stderr


def main():
    with tempfile.TemporaryDirectory(prefix='prompt-modes-') as temp:
        base = Path(temp)
        payload, installed = base / 'payload', base / 'installed'
        (payload / 'prompt').mkdir(parents=True)
        installed.mkdir(mode=0o700)
        sentinel = installed / 'unrelated'
        sentinel.write_text('private\n')
        sentinel.chmod(0o600)
        env = dict(os.environ, PAYLOAD=str(payload))
        stage = subprocess.run(['sh', '-eu', '-c', 'umask 077\n' + staged_command()], cwd=ROOT,
                               env=env, capture_output=True, text=True, timeout=30)
        assert stage.returncode == 0, stage.stderr
        assert all(stat.S_IMODE((payload / 'prompt' / name).stat().st_mode) == 0o600 for name in NAMES), \
            'restrictive staging umask did not exercise the defect'
        install = sandbox(payload, installed, 'umask 077\n' + provisioning_commands())
        assert install.returncode == 0, install.stdout + install.stderr
        status, output = verify(payload, installed)
        assert status == 0, output
        assert stat.S_IMODE(sentinel.stat().st_mode) == 0o600 and sentinel.read_text() == 'private\n', \
            'install changed an unrelated file'
        for name in NAMES:
            target = installed / name
            target.chmod(0o600)
            status, output = verify(payload, installed)
            assert status != 0 and f'{name}: way-prompt cannot read' in output, output
            target.chmod(0o644)
            status, output = verify(payload, installed, owner_plant=name)
            assert status != 0 and f'{name}: owner is not root:root' in output, output
        installed.chmod(0o700)
        status, output = verify(payload, installed)
        assert status != 0 and '/usr/lib/way-prompt: way-prompt cannot traverse' in output, output
    print('presenter modes: PASS (staging, install, both unreadable and untrusted-owner plants, parent traversal)')


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        findings = check_installation()
        print('\n'.join(findings))
        sys.exit(bool(findings))
    assert not sys.argv[1:], 'usage: presenter_modes_test.py [--check]'
    main()
