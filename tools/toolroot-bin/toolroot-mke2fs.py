#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The second half of tools/toolroot-bin/mke2fs: run the tool root's mke2fs with a private copy of
the checkout's pinned image/mke2fs.conf, without touching a descriptor of the caller.

Usage (by the wrapper, on the tool root's own Python): toolroot-mke2fs.py <name> <checkout> <program> [args...]

- The pinned file is reached by an openat walk from the checkout's physical root: image/ and
  mke2fs.conf, each opened with O_NOFOLLOW (no link on the way), the file also O_NONBLOCK (a FIFO
  swapped in is opened without waiting, and refused), and judged by fstat on that descriptor: a
  regular file, at most LIMIT bytes. It is read once.
- What was read is written into a folder made for this call alone (mkdtemp: mode 0700, a unique
  name) under the caller's TMPDIR (an absolute folder) or the checkout's local/tmp; mke2fs gets
  MKE2FS_CONFIG=<that copy>, so nothing done to the checkout's path later changes what it reads.
- mke2fs runs as a child with the caller's descriptors as they are (close_fds=False; this
  process's own descriptors are close-on-exec): `-d /proc/self/fd/N` still names the caller's N.
- The folder is removed when mke2fs ends, also when it fails and when this process gets SIGTERM,
  SIGHUP, SIGINT or SIGQUIT (passed on to mke2fs first; a signal the caller ignores stays ignored).
  A child that a signal ended ends this process with the same signal; otherwise its exit status is
  this one's. (SIGKILL cannot be caught: its folder stays, private, under TMPDIR or local/tmp.)
"""
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

LIMIT = 1024 * 1024
FORWARDED = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT)


def refuse(name, conf, why):
    print(f'toolroot-bin/{name}: the pinned configuration {conf} is not a readable regular file of this '
          f'checkout, reached without a link: refused ({why})', file=sys.stderr)
    sys.exit(1)


def read_pinned(name, checkout):
    conf = os.path.join(checkout, 'image', 'mke2fs.conf')
    fds = []
    try:
        fds.append(os.open(checkout, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
        fds.append(os.open('image', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                           dir_fd=fds[-1]))
        fds.append(os.open('mke2fs.conf', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                           dir_fd=fds[-1]))
        info = os.fstat(fds[-1])
        if not stat.S_ISREG(info.st_mode):
            refuse(name, conf, 'not a regular file')
        if info.st_size > LIMIT:
            refuse(name, conf, f'larger than {LIMIT} bytes')
        data = b''
        while len(data) <= LIMIT:
            piece = os.read(fds[-1], LIMIT + 1 - len(data))
            if not piece:
                break
            data += piece
        if len(data) > LIMIT:
            refuse(name, conf, f'larger than {LIMIT} bytes')
        return data
    except OSError as error:
        refuse(name, conf, error.strerror or str(error))
    finally:
        for fd in fds:
            os.close(fd)


def private_folder(checkout):
    base = os.environ.get('TMPDIR', '')
    if not (base.startswith('/') and os.path.isdir(base)):
        base = os.path.join(checkout, 'local', 'tmp')
        os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(prefix='toolroot-mke2fs-', dir=base)


def main():
    name, checkout, program, args = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
    data = read_pinned(name, checkout)
    child = None
    caught = []

    def forward(number, _frame):
        caught.append(number)
        if child is not None and child.poll() is None:
            child.send_signal(number)

    for number in FORWARDED:
        if signal.getsignal(number) is not signal.SIG_IGN:
            signal.signal(number, forward)
    folder = None
    try:
        try:
            folder = private_folder(checkout)
            copy = os.path.join(folder, 'mke2fs.conf')
            fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
        except OSError as error:
            print(f'toolroot-bin/{name}: no private folder for the configuration\'s copy: {error}', file=sys.stderr)
            return 1
        if caught:
            return 128 + caught[0]
        env = dict(os.environ, MKE2FS_CONFIG=copy)
        child = subprocess.Popen([program, *args], env=env, close_fds=False)
        if caught:
            child.send_signal(caught[0])
        status = child.wait()
    finally:
        if folder is not None:
            shutil.rmtree(folder, ignore_errors=True)
    if status < 0:
        signal.signal(-status, signal.SIG_DFL)
        os.kill(os.getpid(), -status)
        return 128 - status
    return status


if __name__ == '__main__':
    sys.exit(main())
