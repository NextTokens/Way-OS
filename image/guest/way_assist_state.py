#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-3.0-or-later
"""Crash receipts for ordinary-user terminal sessions; store no commands or output."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time


def private_directory():
    base = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local' / 'state')
    if not base.is_absolute():
        raise OSError('The state directory must be absolute.')
    directory = base / 'way-assist'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        os.close(fd)
        raise OSError('The assistant state directory must be accessible only by its owner.')
    return fd


def _load_choice(filename, missing, fallback, choices):
    directory = private_directory()
    try:
        try:
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return missing
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                return fallback
            data = stream.read(16)
            return next((choice for choice in choices if data == (choice + '\n').encode('ascii')), fallback)
    finally:
        os.close(directory)


def _save_choice(filename, value, choices):
    if value not in choices:
        raise ValueError('Unknown assistant preference.')
    directory = private_directory()
    tmp = '.review-' + secrets.token_hex(8)
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, 'w', encoding='ascii') as stream:
                stream.write(value + '\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, filename, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            try:
                os.unlink(tmp, dir_fd=directory)
            except FileNotFoundError:
                pass
    finally:
        os.close(directory)


def load_review():
    return _load_choice('review-mode', 'together', 'each', ('together', 'each'))


def save_review(value):
    _save_choice('review-mode', value, ('together', 'each'))


def load_sharing():
    return _load_choice('sharing', 'ask', 'ask', ('ask', 'requests'))


def save_sharing(value):
    _save_choice('sharing', value, ('ask', 'requests'))


class Journal:
    def __init__(self, fd, identifier):
        self.fd = fd
        self.id = identifier
        self.steps = []

    @classmethod
    def open(cls):
        fd = private_directory()
        name = secrets.token_hex(8)
        try:
            os.mkdir(name, 0o700, dir_fd=fd)
            os.fsync(fd)
            session_fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        finally:
            os.close(fd)
        return cls(session_fd, name)

    def _save(self):
        name = '.new-' + secrets.token_hex(8)
        data = json.dumps({'version': 2, 'steps': self.steps}, separators=(',', ':')).encode()
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, 'receipt', src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            try:
                os.unlink(name, dir_fd=self.fd)
            except FileNotFoundError:
                pass

    def begin(self, command, scope):
        if scope not in ('ordinary', 'delegated'):
            raise ValueError('Unknown execution scope.')
        if len(self.steps) >= 256:
            raise OSError('Session step limit reached. Start a new session.')
        self.steps.append({'sha256': hashlib.sha256(command.encode()).hexdigest(),
                           'scope': scope, 'time': int(time.time()), 'status': None})
        self._save()
        return len(self.steps) - 1

    def end(self, index, status):
        self.steps[index]['status'] = status
        self._save()


def read_steps(directory, identifier):
    if not re.fullmatch('[0-9a-f]{16}', identifier):
        raise ValueError('Invalid session ID.')
    fd = os.open(identifier, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    try:
        f = os.open('receipt', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > 40000:
                raise ValueError('Invalid receipt.')
            obj = json.loads(stream.read(40001))
        steps = obj['steps']
        if type(obj['version']) is not int or obj['version'] not in (1, 2) or not isinstance(steps, list) or len(steps) > 256:
            raise ValueError('Invalid receipt.')
        for step in steps:
            if not isinstance(step, dict) or not re.fullmatch('[a-f0-9]{64}', step['sha256']):
                raise ValueError('Invalid receipt.')
            if obj['version'] == 2 and step.get('scope') not in ('ordinary', 'delegated'):
                raise ValueError('Invalid execution scope.')
            if step['status'] is not None and type(step['status']) is not int:
                raise ValueError('Invalid exit status.')
        return steps
    finally:
        os.close(fd)


def main(args):
    if not (args == ['--receipts'] or len(args) == 2 and args[0] == '--resume'):
        return 2
    directory = private_directory()
    try:
        if args == ['--receipts']:
            ids = sorted(n for n in os.listdir(directory) if re.fullmatch('[a-f0-9]{16}', n))
            print('\n'.join(ids) or 'No terminal sessions recorded.')
            return 0
        steps = read_steps(directory, args[1])
    finally:
        os.close(directory)
    for i, step in enumerate(steps, 1):
        result = ('interrupted or unrecorded; effects unknown' if step['status'] is None
                  else f"exit {step['status']}; verify effects before retrying")
        scope = step.get('scope', 'scope unrecorded')
        print(f"Step {i}  {step['sha256'][:12]}  {scope}  {result}")
    if sys.stdin.isatty() and sys.stdout.isatty():
        goal = input('What outcome should we check now? Enter to leave: ').strip()
        if goal:
            os.execv('/usr/local/bin/ai', ['ai', '--assist', goal])
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, KeyError, ValueError, TypeError, RecursionError):
        sys.exit('Assistant receipt unavailable or invalid.')
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
