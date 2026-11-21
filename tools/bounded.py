#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Start a program of the build machine on bytes a guest made, within stated bounds.

    run(argv, seconds=..., file_size=..., output=..., memory=..., feed=None, env=None)
        the program to its end, its output captured (standard output and error apart);
    start(argv, seconds=..., file_size=..., memory=..., stdin=..., stdout=..., ...)
        a program whose output is read as a stream (Process.stdout, a pipe) or that serves a
        socket while its caller reads; Process.finish() ends it and judges it.

This is the ONE place where a program is started on bytes a guest made: image/reproducible.py,
image/compare_ext4.py and what they run (the path scanner tests/way-reprobuild/check.py) start
every such program here, and tests/way-reprobuild/selftest.py (process_rule_test) fails on any
process start in them outside this file. It lives under tools/ so that both the image modules
and the scanner use one copy; the runner's own readers (tools/readback.py, tools/boot-journal.sh)
are to join it.

Each program runs in a session of its own, with
  - a core limit of exactly 1 byte, soft and hard, set and read back in the child before the
    program starts (no core of it reaches the build machine's crash handler); when the limit
    cannot be set, or reads back as anything else, the program does not run;
  - an address-space limit (memory), a limit on the size of any file it writes (file_size: the
    partition or disk it works on, or its log, never more), and a deadline (seconds), after
    which its whole session is killed;
  - with run(): its standard output and error captured apart, up to a stated number of bytes
    together, more than that kills it; with start(): its standard error captured the same way,
    and its standard output read by the caller as a stream within the caller's own stated bound
    (the scanner's expansion budget);
  - standard input, when given (feed), written from an iterable of byte strings by a thread of
    this process, never by another program.
A run that hits a bound, cannot start, or (check) ends with another status is refused:
Refused, whose text is ONE line: the program's name and a short reason, any text of the
program's own folded to one line, cleaned of control bytes and cut to a stated length (fold()).
The bounds do not change what a program writes: they only end a run.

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
import unicodedata

CORE_LIMIT = (1, 1)
MEMORY = 4 * 1024 ** 3
OUTPUT = 16 * 1024 * 1024
# The most of a program's own text a refusal carries, after folding.
TEXT = 200
PIPE = subprocess.PIPE
DEVNULL = subprocess.DEVNULL
_USAGE = None


def fold(text, limit=TEXT):
    """Any text (bytes or str) as one clean line of at most limit characters: every control,
    format or separator character a space, runs of spaces one, the rest cut with '...'."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text[:limit * 8]).decode('utf-8', 'replace')
    else:
        text = str(text)[:limit * 8]
    text = ''.join(' ' if unicodedata.category(char)[0] in 'CZ' else char for char in text)
    text = ' '.join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + '...'


class Refused(RuntimeError):
    """A program on guest bytes that hit a bound, failed, or could not be started within them;
    str() is one line: '<program>: <reason>'."""

    def __init__(self, program, reason):
        self.program = fold(program, 64)
        self.reason = fold(reason)
        super().__init__(f'{self.program}: {self.reason}')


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


def _record(name, elapsed, rusage, output):
    if _USAGE is None:
        return
    entry = _USAGE.setdefault(name, {'runs': 0, 'seconds': 0.0, 'longest': 0.0, 'rss_kib': 0, 'output': 0})
    entry['runs'] += 1
    entry['seconds'] += elapsed
    entry['longest'] = max(entry['longest'], elapsed)
    entry['rss_kib'] = max(entry['rss_kib'], rusage.ru_maxrss if rusage else 0)
    entry['output'] = max(entry['output'], output)


def _limits(memory, file_size):
    def apply():
        resource.setrlimit(resource.RLIMIT_CORE, CORE_LIMIT)
        if resource.getrlimit(resource.RLIMIT_CORE) != CORE_LIMIT:
            raise OSError('the core limit did not hold')
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_size, file_size))
    return apply


class Process:
    """A program started within the bounds (start()). Its standard output, when asked for, is
    the pipe .stdout, read by the caller; its standard error is captured within the output bound.
    The deadline holds whatever the caller does: at it, the program's session is killed."""

    def __init__(self, argv, *, seconds, file_size, memory=MEMORY, output=OUTPUT, stdin=None,
                 stdout=DEVNULL, env=None, pass_fds=(), feed=None, capture=False):
        self.name = Path(str(argv[0])).name
        if not (0 < seconds <= 7200 and 0 <= file_size and 0 < output and 0 < memory):
            raise ValueError(f'{self.name}: invalid bounds')
        self.seconds, self.file_size, self.output = seconds, file_size, output
        self.started = time.monotonic()
        if feed is not None:
            stdin = PIPE
        try:
            self.child = subprocess.Popen([str(part) for part in argv], stdin=DEVNULL if stdin is None else stdin,
                                          stdout=stdout, stderr=PIPE, env=env, pass_fds=pass_fds,
                                          start_new_session=True, preexec_fn=_limits(memory, file_size))
        except (OSError, subprocess.SubprocessError) as error:
            raise Refused(self.name, 'not started within its bounds (core limit of 1 byte, memory, file '
                          f'size): {error}') from error
        self.stdout = self.child.stdout
        self.out, self.err = bytearray(), bytearray()
        self.state = {'over': False, 'feed': None, 'late': False}
        self.lock = threading.Lock()
        self.rusage = None
        self.threads = [threading.Thread(target=self._reader, args=(self.child.stderr, self.err), daemon=True)]
        if capture:
            self.threads.append(threading.Thread(target=self._reader, args=(self.child.stdout, self.out), daemon=True))
        if feed is not None:
            self.threads.append(threading.Thread(target=self._writer, args=(feed,), daemon=True))
        self.timer = threading.Timer(seconds, self._late)
        self.timer.daemon = True
        self.timer.start()
        for thread in self.threads:
            thread.start()

    def _reader(self, stream, captured):
        while chunk := stream.read(65536):
            with self.lock:
                if len(self.out) + len(self.err) + len(chunk) > self.output:
                    self.state['over'] = True
                    self.kill()
                    return
                captured.extend(chunk)

    def _writer(self, feed):
        try:
            for chunk in feed:
                self.child.stdin.write(chunk)
        except (BrokenPipeError, OSError):
            pass
        except Exception as error:  # pylint: disable=broad-except
            self.state['feed'] = error
            self.kill()
        finally:
            try:
                self.child.stdin.close()
            except OSError:
                pass

    def _late(self):
        self.state['late'] = True
        self.kill()

    def kill(self):
        # Only while the program is not reaped: its session id is its own process id until then.
        if self.child.returncode is None:
            try:
                os.killpg(self.child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def finish(self, check=True, ok=(0,), stop=False):
        """Wait for the program (or, stop, end it first: a server), then judge the run."""
        if stop:
            self.kill()
        while self.child.returncode is None:
            pid, status, rusage = os.wait4(self.child.pid, 0)
            if pid:
                self.child.returncode = os.waitstatus_to_exitcode(status)
                self.rusage = rusage
        self.timer.cancel()
        for thread in self.threads:
            thread.join(10)
        _record(self.name, time.monotonic() - self.started, self.rusage, len(self.out) + len(self.err))
        if self.state['late'] and not stop:
            raise Refused(self.name, f'ended at its deadline of {self.seconds} s')
        if self.state['over']:
            raise Refused(self.name, f'printed more than its bound of {self.output} bytes')
        if self.state['feed'] is not None:
            raise Refused(self.name, f'its input ended with an error: {self.state["feed"]}')
        if self.child.returncode == -signal.SIGXFSZ:
            raise Refused(self.name, f'wrote a file beyond its bound of {self.file_size} bytes')
        if check and not stop and self.child.returncode not in ok:
            raise Refused(self.name, f'exited with status {self.child.returncode}: {fold(self.err or self.out)}')
        return Result(self.child.returncode, bytes(self.out), bytes(self.err))

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        if self.child.returncode is None:
            self.kill()
            try:
                self.finish(check=False, stop=True)
            except Refused:
                pass
        return False


def start(argv, **bounds):
    """A program within the bounds whose output the caller reads (stdout=PIPE) or that serves
    the caller (a socket); see Process. Use it as a context manager, and call finish()."""
    return Process(argv, **bounds)


def run(argv, *, seconds, file_size, output=OUTPUT, memory=MEMORY, feed=None, env=None, check=True):
    """Run argv to its end within the bounds; Result(returncode, stdout, stderr). check: a status
    other than 0 is refused too, with the start of its text folded to one line."""
    with Process(argv, seconds=seconds, file_size=file_size, output=output, memory=memory, feed=feed,
                 env=env, stdout=PIPE, capture=True) as process:
        return process.finish(check=check)
