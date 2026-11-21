#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run a program of the build machine on bytes a guest wrote, within stated bounds.

    run(argv, seconds=..., file_size=..., output=..., memory=..., feed=None, env=None)

image/reproducible.py and image/compare_ext4.py hand a builder guest's file systems, archives
and disks to e2fsprogs, fsck.fat and qemu-img on the build machine. Each such program runs here
and only here, in a session of its own, with
  - a core limit of exactly 1 byte, soft and hard, set and read back in the child before the
    program starts (no core of it reaches the build machine's crash handler); when the limit
    cannot be set the program does not run;
  - an address-space limit (memory), a limit on the size of any file it writes (file_size: the
    partition or disk it works on, never more), and a deadline (seconds), after which its whole
    session is killed;
  - its standard output and error captured apart, up to a stated number of bytes together; more
    than that kills it;
  - standard input, when given (feed), written from an iterable of byte strings by a thread of
    this process, never by another program;
and a run that hits a bound, or cannot start, is refused with the program's name and the bound:
Refused (a RuntimeError). The bounds do not change what a program writes: they only end a run.

When usage is collected (track()), each run's time, peak resident memory and output size are
added up per program name, so the bounds stated by the callers are set against measurements.
Standard library only.
"""
import os
from pathlib import Path
import resource
import signal
import subprocess
import threading
import time

CORE_LIMIT = (1, 1)
MEMORY = 4 * 1024 ** 3
OUTPUT = 16 * 1024 * 1024
_USAGE = None


class Refused(RuntimeError):
    """A program on guest bytes that hit a bound, or could not be started within them."""


class Result:
    def __init__(self, returncode, out, err):
        self.returncode = returncode
        self.stdout = out
        self.stderr = err

    def text(self):
        return self.stdout.decode('utf-8', 'surrogateescape')


def track():
    """Start collecting usage per program (returned by usage())."""
    global _USAGE  # pylint: disable=global-statement
    _USAGE = {}


def usage():
    return dict(_USAGE or {})


def _limits(memory, file_size):
    def apply():
        resource.setrlimit(resource.RLIMIT_CORE, CORE_LIMIT)
        if resource.getrlimit(resource.RLIMIT_CORE) != CORE_LIMIT:
            raise OSError('the core limit did not hold')
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_size, file_size))
    return apply


def run(argv, *, seconds, file_size, output=OUTPUT, memory=MEMORY, feed=None, env=None, check=True):
    """Run argv within the bounds; Result(returncode, captured output). check: a non-zero status
    is refused too, with the start of the output."""
    name = Path(str(argv[0])).name
    if not (0 < seconds <= 7200 and 0 <= file_size and 0 < output and 0 < memory):
        raise ValueError(f'{name}: invalid bounds')
    started = time.monotonic()
    try:
        child = subprocess.Popen([str(part) for part in argv], stdin=subprocess.PIPE if feed is not None else
                                 subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env=env, start_new_session=True, preexec_fn=_limits(memory, file_size))
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused(f'{name}: not started within its bounds (core limit of 1 byte, memory, file '
                      f'size): {error}') from error
    out, err, state, lock = bytearray(), bytearray(), {'over': False, 'feed': None}, threading.Lock()

    def reader(stream, captured):
        while chunk := stream.read(65536):
            with lock:
                if len(out) + len(err) + len(chunk) > output:
                    state['over'] = True
                    kill()
                    return
                captured.extend(chunk)

    def writer():
        try:
            for chunk in feed:
                child.stdin.write(chunk)
        except (BrokenPipeError, OSError):
            pass
        except Exception as error:  # pylint: disable=broad-except
            state['feed'] = error
            kill()
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass

    def kill():
        # Only while the program is not reaped: its session id is its own process id until then.
        if child.returncode is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    threads = [threading.Thread(target=reader, args=(child.stdout, out), daemon=True),
               threading.Thread(target=reader, args=(child.stderr, err), daemon=True)]
    if feed is not None:
        threads.append(threading.Thread(target=writer, daemon=True))
    for thread in threads:
        thread.start()
    deadline, rusage, late = started + seconds, None, False
    while True:
        pid, status, rusage = os.wait4(child.pid, os.WNOHANG)
        if pid:
            child.returncode = os.waitstatus_to_exitcode(status)
            break
        if time.monotonic() > deadline:
            late = True
            kill()
        time.sleep(0.02)
    for thread in threads:
        thread.join(10)
    elapsed = time.monotonic() - started
    if _USAGE is not None:
        entry = _USAGE.setdefault(name, {'runs': 0, 'seconds': 0.0, 'longest': 0.0, 'rss_kib': 0, 'output': 0})
        entry['runs'] += 1
        entry['seconds'] += elapsed
        entry['longest'] = max(entry['longest'], elapsed)
        entry['rss_kib'] = max(entry['rss_kib'], rusage.ru_maxrss if rusage else 0)
        entry['output'] = max(entry['output'], len(out) + len(err))
    if late:
        raise Refused(f'{name}: ended at its deadline of {seconds} s')
    if state['over']:
        raise Refused(f'{name}: printed more than its bound of {output} bytes')
    if state['feed'] is not None:
        raise Refused(f'{name}: its input ended with an error: {state["feed"]}')
    if child.returncode == -signal.SIGXFSZ:
        raise Refused(f'{name}: wrote a file beyond its bound of {file_size} bytes')
    if check and child.returncode:
        text = bytes((err or out)[:400]).decode('utf-8', 'replace')
        raise Refused(f'{name}: exited with status {child.returncode}: {text}')
    return Result(child.returncode, bytes(out), bytes(err))
