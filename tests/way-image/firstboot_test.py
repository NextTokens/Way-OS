#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of first-boot setup: the root service (image/firstboot.rs) with its two frontends,
the serial console and the setup screen's socket, item by item against docs/interfaces/way-image.md
("First boot"), and the static rules of the screen's presenter, unit and trusted-screen wiring.

    python3 tests/way-image/firstboot_test.py [WORK]
        WORK: a fresh folder (default: a new one under WL_TOOLS_TEST_SCRATCH or local/tmp, removed
        after a passing run); the tools suite (way-tools) runs it.

Runs for real: the program as compiled from the tracked source with the tool root's rustc (the
product build and a test build, --cfg way_firstboot_test, whose only differences are its paths
and programs taken relative to its working directory, a fixture root, the expected connector
uid, a kill point at each provisioning step, a 2 s query bound and no two-second hold), the poll
loop over a pipe standing for the serial console and a real UNIX socket, the connector checks
(SO_PEERCRED, the pidfd SO_PEERPIDFD pins, the unit's main process), the reply file, the request
bounds, the marker, the record's atomic write, the folders' modes and removal. Eight-plus
mutation controls: copies of the source with one rule broken each must fail the cases.
Each service runs in a session of its own; the test is a child subreaper, and its cleanup ends
each service's leader (through a pidfd, while its Popen, the only thing that waits for it, has not),
then every descendant (found by parent chain, signalled through a pidfd: SIGTERM, then SIGKILL),
whatever its case did (a mutant's cases stop at their first failed check).
A mutant's cases have a hard bound (MUTANT_SECONDS). SIGTERM and SIGINT end the test through the
cleanup, which they cannot interrupt; the handlers, alarm and mask are restored. The test fails if
any process whose program or working folder is under its folder is left (such a process is not a
descendant, so it is reported, never signalled).

    python3 tests/way-image/firstboot_test.py --cleanup-probe FOLDER term|stranger|restore
        the cleanup in a process of its own, for the test's controls.

Stood in (recording scripts under the fixture's bin/): id, useradd, userdel, chpasswd, chage,
usermod, stty, systemctl and plymouth; this test process connects as the screen. What they
cannot prove, and the guest walk must: that the accounts, passwords and groups really exist,
that systemd connects the presenter's standard output to the socket as root (StandardOutput=
file: on a socket) and reports the main process as here, that it starts and stops the screen,
that Cage and gjs draw it on VT 1 under the kiosk account, that the folders' owners are root and
way-prompt (chown runs only in the product build, as root), and that the presenter (gjs, absent
on the host) behaves as its static rules here say.
"""
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'image/firstboot.rs'
PRESENTER = ROOT / 'image/guest/firstboot-screen.js'
UNIT = ROOT / 'image/guest/way-firstboot-screen.service'
SAK_KIOSK = ROOT / 'desktop/prompt/way-sak-kiosk.service'


class Ledger:
    """The verdicts of one run of the cases: the tracked source's, or a mutant's (quiet, and
    ended at its first failed check: one is enough to show the mutant is caught)."""
    def __init__(self, quiet=False):
        self.passed, self.failed, self.quiet = [], [], quiet


class Caught(BaseException):
    """A mutant's first failed check (not an Exception: a case's own handler lets it through)."""


class MutantTimeout(BaseException):
    """A mutant's run of the cases outlasted MUTANT_SECONDS (raised by its alarm)."""


# Every service process this test starts (Run), each in a session and process group of its own. A
# case that stops at a failed check (a mutant's first one ends its run of the cases) never reaches
# its run's end(): without the cleanup below, a mutant service left waiting on its listening socket
# outlived the test. The test is also a child subreaper (main): whatever a service starts that
# leaves its group (setsid) and its folder is reparented to this test, never to the user manager,
# so the cleanup finds every descendant by its parent chain and ends it through a pidfd. A process
# that is not a descendant is never signalled; one in the run's folder is reported, and the test
# fails.
RUNS = []
# Every child this test keeps a Popen of, by pid: only that Popen waits for it (collect hands such a
# zombie to its poll()), so a Popen whose returncode is None is a child not yet waited for, whose
# pid no other process can have.
TRACKED = {}
# The grace a descendant has after SIGTERM before SIGKILL, and after SIGKILL before it is called
# left over; the bound on one mutant's run of the cases (all 24 together take 2 to 4 minutes).
GRACE = 2
MUTANT_SECONDS = 300
STOPS = (signal.SIGTERM, signal.SIGINT)


LEDGER = Ledger()

RULE = 'Use 12–128 printable characters, without spaces or colons, and repeat them exactly.'
NAME_RULE = 'Use an unused name of 1–32 lowercase letters, digits, _ or -, beginning with a letter.'
CHOOSE = 'Choose a password for {} (12+ characters): '
AI_Q = 'Enable AI questions when a provider is configured? [yes/no]: '
AGENTS_Q = 'Enable agent automation? [yes/no]: '
SECOND_Q = 'Add a second local user now? [yes/no]: '
NO_DEFAULT = 'Please type yes or no; there is no default.\n'
BANNER = ('=== Example Preview first-boot setup ===\n'
          'Create the local login wayuser. No password is supplied with this image.\n'
          'AI is not configured. Questions are unavailable until you set up a provider with way-ai-setup set.\n')
SCREEN_ON = "The same questions are on the VM's screen. Answer them there or here; the first complete answers are kept.\n"
SCREEN_OFF = 'The setup screen is unavailable. Answer here.\n'
DONE_LINE = 'Setup complete. Your choices are stored. Log in as wayuser.\n'
P1, P2 = 'first-Secret-1', 'second-Secret2'

# The stand-ins keep the accounts (users/<name> holds its uid), the desktop group's members
# (etc/group), the setup screen's main process (unit-mainpid) and the state the service manager
# reports for it (screen-state), and log every call; fail/<name> makes one fail, hang-state makes
# the state query hang.
PRELUDE = r'''r=$WAY_FIRSTBOOT_TEST_ROOT
member() { sed -i "/^way-prompt-desktop:/ { s/:\$/:$1/; t; s/\$/,$1/ }" "$r/etc/group"; }
unmember() { sed -i "/^way-prompt-desktop:/ { s/\([:,]\)$1,/\1/; s/:$1\$/:/; s/,$1\$// }" "$r/etc/group"; }
day() { sed -i "s/^$1:\([^:]*\):[^:]*:/$1:\1:$2:/" "$r/etc/shadow"; }
'''
STANDINS = {
    'id': ('case "$1" in\n-u) if [ $# = 1 ]; then cat "$r/uid"; else [ -e "$r/users/$2" ] && cat "$r/users/$2"; fi ;;\n'
           '*) [ -e "$r/users/$1" ] ;;\nesac'),
    # fail/useradd-race: another account manager makes the name (uid 1500) first; useradd fails.
    'useradd': ('uid=1999 prev=; for a; do [ "$prev" != --uid ] || uid=$a; prev=$a; n=$a; done\n'
                'if [ -e "$r/fail/useradd-race" ]; then printf "1500\\n" > "$r/users/$n"; mkdir -p "$r/home/$n"; exit 9; fi\n'
                '[ ! -e "$r/fail/useradd" ] || exit 1; printf "%s\\n" "$uid" > "$r/users/$n"; mkdir -p "$r/home/$n"\n'
                'printf "%s:!:20000:0:99999:7:::\\n" "$n" >> "$r/etc/shadow"\n'
                'case " $* " in *way-prompt-desktop*) member "$n" ;; esac'),
    'userdel': ('for a; do n=$a; done; [ ! -e "$r/fail/userdel" ] || exit 1; rm -f "$r/users/$n"; rm -rf "$r/home/$n"\n'
                'unmember "$n"; sed -i "/^$n:/d" "$r/etc/shadow"'),
    'getent': ('[ "$1" = passwd ] || exit 2\n'
               'case "$2" in\n'
               '[0-9]*) for f in "$r"/users/*; do [ -e "$f" ] && [ "$(cat "$f")" = "$2" ] && exit 0; done; exit 2 ;;\n'
               '*) [ -e "$r/users/$2" ] || exit 2; u=$(cat "$r/users/$2"); echo "$2:x:$u:$u::/home/$2:/bin/bash" ;;\nesac'),
    'chpasswd': ('IFS= read -r line; printf "%s\\n" "$line" >> "$r/passwords"; [ ! -e "$r/fail/chpasswd" ] || exit 1\n'
                 'day "${line%%:*}" 20001'),
    'chage': '[ ! -e "$r/fail/chage" ] || exit 1; day "$3" "$2"',
    'usermod': '[ ! -e "$r/fail/usermod" ] || exit 1; member "$4"',
    'stty': ':',
    'systemctl': ('case "$1 $3" in\n'
                  '"show MainPID") cat "$r/unit-mainpid" ;;\n'
                  '"show ActiveState") [ ! -e "$r/hang-state" ] || sleep 5; [ ! -e "$r/fail/show-state" ] || exit 1; cat "$r/screen-state" ;;\n'
                  'stop*) [ ! -e "$r/etc/way/setup" ] || echo "stop saw the record" >> "$r/log"; [ ! -e "$r/slow-stop" ] || sleep 1\n'
                  '  [ ! -e "$r/fail/stop" ] ;;\n'
                  '*) [ ! -e "$r/fail/$1" ] ;;\nesac'),
    'plymouth': ':',
}
HEAD = 'way-setup-pending 2\n'
PLAN = HEAD + 'planned wayuser 1000\nplanned second 1002\n'
STEPS = ('marker', 'owner-useradd', 'owner-account', 'owner-password', 'second-useradd', 'second-account',
         'second-password', 'second-expiry', 'second-group', 'record-staged', 'screen-stopped', 'record')
# Killed between a useradd and its "created" note: the account exists with nothing to show it is
# this attempt's, so the next start refuses and keeps it.
UNPROVEN = ('owner-useradd', 'second-useradd')
REFUSAL = 'refusing startup and keeping every account'


def check(condition, what):
    (LEDGER.passed if condition else LEDGER.failed).append(what)
    if not LEDGER.quiet:
        print(('PASS ' if condition else 'FAIL ') + what, flush=True)
    elif not condition:
        raise Caught(what)


def compile_one(source, cfg, out):
    """One build, by the selected tool root's rustc (its wrapper in tools/toolroot-bin, never the
    machine's), with the edition and warnings image/programs.sh gives. True when it built."""
    # On the tool root's own sh (toolroot_sh, decision 23): the wrapper refuses the machine's.
    return subprocess.run(['/bin/sh', '-c', 'WL=$0; . "$WL/tools/toolroot-select.sh" && toolroot_sh "$@"', str(ROOT),
                           str(ROOT / 'tools/toolroot-bin/rustc'), '--edition=2024', '-D', 'warnings', *cfg,
                           str(source), '-o', str(out)]).returncode == 0


def build(work):
    """The product and test builds of the tracked source."""
    out = {}
    for name, cfg in (('product', []), ('test', ['--cfg', 'way_firstboot_test'])):
        out[name] = work / f'way-firstboot-{name}'
        if not compile_one(SOURCE, cfg, out[name]):
            raise SystemExit(f'firstboot_test: {SOURCE} does not compile ({name})')
    return out


class Fixture:
    def __init__(self, work, name):
        self.root = work / name
        for sub in ('bin', 'users', 'fail', 'etc/way', 'etc/way-prompt', 'run'):
            (self.root / sub).mkdir(parents=True)
        (self.root / 'etc/way/image-version').write_text('1\n')
        (self.root / 'etc/issue.net').write_text('Example Preview\n')
        (self.root / 'uid').write_text('0\n')
        (self.root / 'etc/passwd').write_text('root:x:0:0:root:/root:/bin/sh\n'
                                              'way-prompt:x:61200:61200::/nonexistent:/usr/sbin/nologin\n')
        (self.root / 'etc/group').write_text('root:x:0:\nadm:x:4:\nway-prompt-desktop:x:1001:\n')
        (self.root / 'etc/shadow').write_text('root:*:19000:0:99999:7:::\n')
        # This test process is the screen: the main process of the screen's unit.
        (self.root / 'unit-mainpid').write_text(f'{os.getpid()}\n')
        (self.root / 'screen-state').write_text('inactive\n')
        for tool, body in STANDINS.items():
            path = self.root / 'bin' / tool
            path.write_text('#!/bin/sh\n' + PRELUDE + f'printf "%s\\n" "{tool} $*" >> "$r/log"\n{body}\n')
            path.chmod(0o755)
        self.socket = self.root / 'run/way-firstboot/screen.sock'
        self.reply = self.root / 'run/way-firstboot-reply/reply'

    def fail(self, what):
        (self.root / 'fail' / what).write_text('')

    def plant(self, name, uid, member=True):
        """An account as an earlier, completed setup made it."""
        (self.root / 'users' / name).write_text(f'{uid}\n')
        (self.root / 'home' / name).mkdir(parents=True, exist_ok=True)
        with (self.root / 'etc/shadow').open('a') as shadow:
            shadow.write(f'{name}:!:19500:0:99999:7:::\n')
        if member:
            lines = (self.root / 'etc/group').read_text().splitlines()
            lines = [l + (',' if not l.endswith(':') else '') + name if l.startswith('way-prompt-desktop:') else l
                     for l in lines]
            (self.root / 'etc/group').write_text('\n'.join(lines) + '\n')

    def log(self):
        path = self.root / 'log'
        return path.read_text().splitlines() if path.exists() else []

    def record(self):
        path = self.root / 'etc/way/setup'
        return path.read_text() if path.is_file() else None

    def passwords(self):
        path = self.root / 'passwords'
        return path.read_text().splitlines() if path.exists() else []

    def users(self):
        return sorted(p.name for p in (self.root / 'users').iterdir())

    def members(self):
        line = next(l for l in (self.root / 'etc/group').read_text().splitlines() if l.startswith('way-prompt-desktop:'))
        return [m for m in line.split(':')[3].split(',') if m]

    def inode(self, name):
        return (self.root / 'home' / name).stat().st_ino

    def edit_created(self, name, **fields):
        """Change fields of an account's "created" line: dev, ino, birth, day."""
        index = {'dev': 3, 'ino': 4, 'birth': 5, 'day': 6}
        lines = self.pending().splitlines()
        for at, line in enumerate(lines):
            parts = line.split(' ')
            if parts[:2] == ['created', name]:
                for key, value in fields.items():
                    parts[index[key]] = str(value)
                lines[at] = ' '.join(parts)
        (self.root / 'etc/way/setup.pending').write_text('\n'.join(lines) + '\n')

    def created(self, name):
        return next(l.split(' ') for l in self.pending().splitlines() if l.startswith(f'created {name} '))

    def pending(self):
        path = self.root / 'etc/way/setup.pending'
        return path.read_text() if path.exists() else None

    def started(self):
        return any(line.startswith('systemctl') for line in self.log())

    def removed(self):
        return [line.split()[-1] for line in self.log() if line.startswith('userdel')]


class Run:
    """The service, its standard input a pipe standing for the serial console."""
    def __init__(self, binary, fixture, peer=None, args=(), kill=None, extra=None, umask=-1):
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'WAY_FIRSTBOOT_TEST_ROOT': str(fixture.root),
               'WAY_FIRSTBOOT_TEST_PEER_UID': str(os.getuid() if peer is None else peer)}
        if kill:
            env['WAY_FIRSTBOOT_TEST_KILL'] = kill
        env.update(extra or {})
        self.process = track(subprocess.Popen([str(binary), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, env=env, cwd=fixture.root, start_new_session=True, umask=umask))
        RUNS.append(self.process)
        self.out, self.err, self.cursor = bytearray(), bytearray(), 0
        # Only the main thread takes the stop signals and a mutant's alarm, so holding them off
        # there (shielded) holds them off for the whole process: the pumps start with them blocked
        # (a new thread takes its starter's mask), and the main thread's mask is put back.
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, {*STOPS, signal.SIGALRM})
        self.process.pumps = []
        try:
            for stream, sink in ((self.process.stdout, self.out), (self.process.stderr, self.err)):
                pump = threading.Thread(target=self.pump, args=(stream, sink), daemon=True)
                pump.start()
                self.process.pumps.append(pump)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    @staticmethod
    def pump(stream, sink):
        while chunk := stream.read1(4096):
            sink.extend(chunk)

    def text(self):
        return self.out.decode(errors='replace')

    def wait(self, text, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            at = self.text().find(text, self.cursor)
            if at >= 0:
                self.cursor = at + len(text)
                return True
            if self.process.poll() is not None and self.text().find(text, self.cursor) < 0:
                break
            time.sleep(.01)
        return False

    def send(self, line):
        self.process.stdin.write(line.encode() + b'\n')
        self.process.stdin.flush()

    def close(self):
        self.process.stdin.close()

    def end(self, timeout=10):
        try:
            return self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            reap(self.process)
            return None


def track(process):
    """Keep `process` (a Popen): from now on only it waits for its child."""
    TRACKED[process.pid] = process
    return process


def release(only=None):
    """Every tracked child its Popen has waited for (or only `only`'s), let go: its output pumps
    joined (they end at end of file, once the child and its descendants are gone), its pipes
    closed, its entry dropped. A Popen whose pumps have not ended stays tracked, its pipes open
    under them."""
    for pid, process in list(TRACKED.items()):
        if only is not None and process is not only:
            continue
        if process.returncode is None:
            continue
        pumps = getattr(process, 'pumps', [])
        for pump in pumps:
            pump.join(GRACE)
        if any(pump.is_alive() for pump in pumps):
            continue
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass
        del TRACKED[pid]


def subreaper():
    """This process becomes its descendants' reaper: an orphan among them is reparented here."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), 'PR_SET_CHILD_SUBREAPER')


def descendants():
    """{pid: state} of every process whose parent chain reaches this one (zombies included)."""
    parent, state = {}, {}
    for entry in os.listdir('/proc'):
        if not entry.isdigit():
            continue
        try:
            with open(f'/proc/{entry}/stat') as stat_file:
                text = stat_file.read()
        except OSError:
            continue
        fields = text[text.rindex(')') + 2:].split()
        parent[int(entry)], state[int(entry)] = int(fields[1]), fields[0]
    found, frontier = {}, [os.getpid()]
    while frontier:
        here = frontier.pop()
        for pid, ppid in parent.items():
            if ppid == here and pid not in found:
                found[pid] = state[pid]
                frontier.append(pid)
    return found


def collect(tree):
    """Wait for this process's own children among the zombies: a tracked one through its Popen
    (its returncode is set as it is waited for), an adopted orphan (which has none) directly."""
    for pid, state in tree.items():
        if state not in 'ZX':
            continue
        process = TRACKED.get(pid)
        if process is not None and process.returncode is None:
            process.poll()
            continue
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass


def end_descendants():
    """End every descendant: SIGTERM, then SIGKILL after GRACE, each sent through a pidfd opened
    first and used only if its pid is a descendant still after the opening (a pid reused by another
    process is never signalled). Repeated until none is left, since reparenting is not at once.
    True when none is left."""
    for sig, seconds in ((signal.SIGTERM, GRACE), (signal.SIGKILL, 2 * GRACE)):
        sent = set()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            tree = descendants()
            collect(tree)
            if not tree:
                return True
            fds = {}
            for pid, state in tree.items():
                if state not in 'ZX' and pid not in sent:
                    try:
                        fds[pid] = os.pidfd_open(pid)
                    except OSError:
                        pass
            mine = descendants()
            for pid, fd in fds.items():
                try:
                    if pid in mine and mine[pid] not in 'ZX':
                        signal.pidfd_send_signal(fd, sig)
                        sent.add(pid)
                except ProcessLookupError:
                    pass
                finally:
                    os.close(fd)
            time.sleep(.02)
    collect(descendants())
    return not descendants()


def group_term(process):
    """SIGTERM to a service's leader, through a pidfd and only while its Popen has not waited for it
    (so its pid is still its own: only that Popen waits for it); the rest of its group are this
    test's descendants, which end_descendants ends. Never a signal to a bare pid or group id."""
    if process.returncode is not None:
        return
    try:
        fd = os.pidfd_open(process.pid)
    except ProcessLookupError:
        return
    try:
        if process.returncode is None:
            signal.pidfd_send_signal(fd, signal.SIGTERM)
    except ProcessLookupError:
        pass
    finally:
        os.close(fd)


def reap(process):
    """A service: its leader first, then every descendant of this process. True when none is left."""
    group_term(process)
    ended = end_descendants()
    process.poll()
    release(process)
    return ended


def reap_runs(since=0):
    """Every service started since RUNS[since], its leader first, then every descendant."""
    for process in RUNS[since:]:
        group_term(process)
    ended = end_descendants()
    for process in RUNS[since:]:
        process.poll()
    del RUNS[since:]
    release()
    return ended


@contextmanager
def shielded():
    """SIGTERM and SIGINT held off (pending) while cleanup runs; delivered once it is done."""
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, set(STOPS))
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def stop(signum, _frame):
    sys.exit(128 + signum)


@contextmanager
def stop_signals():
    """SIGTERM and SIGINT end the test through its finally paths (exit 128 + the signal); the
    handlers they had are restored afterwards."""
    previous = {sig: signal.signal(sig, stop) for sig in STOPS}
    try:
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def mutant_alarm(_signum, _frame):
    raise MutantTimeout()


@contextmanager
def mutant_bound(seconds):
    """A hard bound on one mutant's run of the cases (MutantTimeout); the SIGALRM handler and the
    timer that was running (its remaining time less the time spent here, and its interval) are
    restored afterwards."""
    previous = signal.signal(signal.SIGALRM, mutant_alarm)
    earlier = signal.setitimer(signal.ITIMER_REAL, seconds)
    began = time.monotonic()
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        resume(earlier, began)


def resume(earlier, began):
    """The real-time timer `earlier` (setitimer's (delay, interval)) as it would stand now: its
    delay less the time since `began` (at once, if that has passed), its interval kept."""
    delay, interval = earlier
    if delay:
        signal.setitimer(signal.ITIMER_REAL, max(delay - (time.monotonic() - began), 1e-6), interval)


def cleanup(work, hook=None):
    """The test's end, shielded from SIGTERM and SIGINT: every service and descendant ended, then
    the run's folder checked (never killed: what is left there is not this test's). Returns (every
    descendant ended, the processes left in the folder)."""
    with shielded():
        if hook:
            hook('started')
        ended = reap_runs()
        left = leftovers(work)
        if hook:
            hook('ended')
    return ended, left


def leftovers(work):
    """Processes (other than this one) whose program or working folder is under this run's folder."""
    found = []
    here = str(work.resolve())
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        for link in ('exe', 'cwd'):
            try:
                target = os.readlink(entry / link)
            except OSError:
                continue
            if target == here or target.startswith(here + '/'):
                found.append(f'{entry.name} {link} {target}')
                break
    return found


def connect(path):
    """A stream socket connected by the name relative to its folder: a fixture's whole path can
    exceed what a socket address holds."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    here = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.chdir(path.parent)
        sock.connect(path.name)
    finally:
        os.fchdir(here)
        os.close(here)
    return sock


class Client:
    """The presenter: it writes requests on the channel (its standard output, connected by the
    service manager; here this process connects, standing for it) and reads the numbered replies
    from the reply file."""
    def __init__(self, fixture, timeout=10):
        deadline = time.monotonic() + timeout
        while not fixture.socket.exists():
            if time.monotonic() > deadline:
                raise AssertionError('the setup socket did not appear')
            time.sleep(.01)
        self.sock = connect(fixture.socket)
        self.reply, self.seen = fixture.reply, 0

    def line(self, timeout=5):
        """The next reply (as a line), or b'' when none comes."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                number, reply = self.reply.read_text().split(' ', 1)
                if int(number) > self.seen:
                    self.seen = int(number)
                    return reply.encode()
            except (OSError, ValueError):
                pass
            time.sleep(.01)
        return b''

    def ask(self, request, timeout=5):
        try:
            self.sock.sendall(request if isinstance(request, bytes) else request.encode())
        except OSError:
            return b''
        return self.line(timeout)

    def close(self):
        self.sock.close()


STEP = r"""
import os, socket, sys, time
os.chdir(sys.argv[1])
s = socket.socket(socket.AF_UNIX)
s.connect('screen.sock')
s.sendall(sys.argv[2].encode())
time.sleep(.3)
"""


def start_step(fixture, output):
    """A start step of the screen's unit (kiosk-session check): another process, whose standard
    output the service manager also connects; it writes its output, here a valid request too."""
    while not fixture.socket.exists():
        time.sleep(.01)
    subprocess.run([sys.executable, '-I', '-c', STEP, str(fixture.socket.parent), output], timeout=20, check=True)


def setup(owner=P1, repeat=None, ai='yes', agents='no', second='no', name='', pw2='', rep2=None):
    rep2 = pw2 if rep2 is None else rep2
    return '\t'.join(['SETUP', owner, owner if repeat is None else repeat, ai, agents, second,
                      name, pw2, rep2]) + '\n'


def serial_owner(run, password=P1):
    run.send(password)
    run.send(password)


def case_serial_only(binary, work):
    f = Fixture(work, 'serial-only')
    f.fail('start')
    run = Run(binary, f)
    for line in ('short', 'short', P1, P1, 'maybe', 'yes', 'no', 'no'):
        run.send(line)
    rc = run.end()
    expected = (BANNER + SCREEN_OFF + CHOOSE.format('wayuser') + '\nRepeat password: \n' + RULE + '\n' +
                CHOOSE.format('wayuser') + '\nRepeat password: \n' + AI_Q + NO_DEFAULT + AI_Q + AGENTS_Q +
                SECOND_Q + DONE_LINE)
    check(rc == 0, 'serial only: setup completes when the screen cannot start')
    check(run.text() == expected, 'serial only: the transcript is the serial wizard\'s, word for word, '
          'with the one line about the screen')
    check(f.record() == 'recorded=1\nai=enabled\nagents=disabled\n', 'serial only: the record holds the answers')
    check(f.passwords() == [f'wayuser:{P1}'], 'serial only: one password, the owner\'s, given to chpasswd on stdin')
    log = f.log()
    check('useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash --uid 1000 wayuser' in log,
          'serial only: the owner account as before')
    check(log.index('stty -echo') < log.index('stty echo') < log.index(
        'useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash --uid 1000 wayuser'),
          'serial only: no echo while passwords are typed, echo back before provisioning')
    check('systemctl stop way-firstboot-screen.service' not in log, 'serial only: no screen to stop')
    check(not (f.root / 'run/way-firstboot').exists(), 'serial only: no socket folder is left')


def case_serial_second_user(binary, work):
    f = Fixture(work, 'serial-second')
    f.plant('taken', 1500, member=False)
    run = Run(binary, f)
    check(run.wait(SCREEN_ON), 'serial second user: the screen is offered')
    serial_owner(run)
    for line in ('no', 'yes', 'yes', 'Invalid Name', 'wayuser', 'taken', 'second', P2, 'other-Secret-3',
                 P2, P2):
        run.send(line)
    rc = run.end()
    text = run.text()
    check(rc == 0, 'serial second user: setup completes')
    check(text.count(NAME_RULE + '\nSecond local user name: ') == 3,
          'serial second user: an invalid, the owner\'s and an existing name are each refused')
    check(CHOOSE.format('second') + '\nRepeat password: \n' + RULE + '\n' + CHOOSE.format('second') in text,
          'serial second user: a mismatched second password is asked again')
    check('Local user second must change the password at first login' in text, 'serial second user: the notice')
    check(f.record() == 'recorded=1\nai=disabled\nagents=enabled\n', 'serial second user: the record')
    check(f.passwords() == [f'wayuser:{P1}', f'second:{P2}'], 'serial second user: both passwords, in order')
    log = f.log()
    owner = log.index('useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash --uid 1000 wayuser')
    check(owner < log.index('useradd --create-home --shell /bin/bash --uid 1002 second') < log.index('chage -d 0 second') <
          log.index('usermod -a -G way-prompt-desktop second'),
          'serial second user: owner, then the second account with an expired password and the group')
    check(log.index('systemctl start --no-block way-firstboot-screen.service') <
          log.index('systemctl stop way-firstboot-screen.service'), 'serial second user: the screen is started and stopped')


def case_screen(binary, work):
    f = Fixture(work, 'screen')
    f.plant('taken', 1500, member=False)
    run = Run(binary, f, umask=0o077)
    client = Client(f)
    check(client.line() == b'WAYSETUP1 ready\n', 'screen: the service greets the screen in the reply file')
    replies, reply = os.stat(f.reply.parent), os.stat(f.reply)
    check(stat.S_IMODE(replies.st_mode) == 0o750 and stat.S_IMODE(reply.st_mode) == 0o640,
          'screen: the reply folder 0750 and file 0640 (root and the kiosk group in the guest: readable, not writable)')
    refusals = [
        ('HELLO\n', 'protocol'), ('\t'.join(['SETUP', P1, P1, 'yes', 'no', 'no', '', '']) + '\n', 'protocol'),
        ('\t'.join(['SETUP', P1, P1, 'yes', 'no', 'no', '', '', '', '']) + '\n', 'protocol'),
        (setup().replace('SETUP', 'setup'), 'protocol'),
        (setup(owner='a\tb' + P1), 'protocol'), (b'SETUP\t\xff' + setup().encode()[5:], 'protocol'),
        (setup(name='second'), 'protocol'), (setup(pw2=P2), 'protocol'),
        (setup(ai=''), 'choices'), (setup(ai='Yes'), 'choices'), (setup(agents='maybe'), 'choices'),
        (setup(second=''), 'choices'), (setup(ai='yes '), 'choices'),
        (setup(owner='short-1'), 'password'), (setup(owner='with space 123'), 'password'),
        (setup(owner='with:colon:1234'), 'password'), (setup(owner='x' * 129), 'password'),
        (setup(owner='pässwörd-123456'), 'password'),
        (setup(repeat=P1 + 'x'), 'mismatch'),
        (setup(second='yes', name='Bad Name', pw2=P2), 'name'), (setup(second='yes', name='wayuser', pw2=P2), 'name'),
        (setup(second='yes', name='taken', pw2=P2), 'name'), (setup(second='yes', name='', pw2=P2), 'name'),
        (setup(second='yes', name='second', pw2='short'), 'second-password'),
        (setup(second='yes', name='second', pw2=P2, rep2=P2 + 'x'), 'second-mismatch'),
    ]
    chunks = [refusals[i:i + 9] for i in range(0, len(refusals), 9)]
    replies = [(client.ask(request), code) for request, code in chunks[-1]]
    for index, chunk in enumerate(chunks[:-1]):
        g = Fixture(work, f'screen-refusals-{index}')
        g.plant('taken', 1500, member=False)
        other = Run(binary, g)
        more = Client(g)
        more.line()
        replies += [(more.ask(request), code) for request, code in chunk]
        check(g.record() is None and not any(line.startswith('useradd') for line in g.log()),
              f'screen: nothing is provisioned on a refusal (channel {index + 2})')
        more.ask(setup())
        other.end()
    check(all(reply == f'REFUSED {code}\n'.encode() for reply, code in replies),
          f'screen: {len(refusals)} malformed or rule-breaking requests (at most nine on a channel) are each refused '
          'by rule: ' + ', '.join(sorted({code for _, code in refusals})))
    bad = [(r, c) for r, c in replies if r != f'REFUSED {c}\n'.encode()]
    if bad:
        print(f'  unexpected replies: {bad}')
    check(f.record() is None and not any(line.startswith('useradd') for line in f.log()) and not f.passwords(),
          'screen: nothing is provisioned or recorded on a refusal')
    reply = client.ask(setup(ai='no', agents='yes', second='yes', name='second', pw2=P2))
    rc = run.end()
    check(reply == b'DONE\n' and rc == 0, 'screen: a valid request is provisioned and answered DONE')
    check(f.record() == 'recorded=1\nai=disabled\nagents=enabled\n', 'screen: the record holds the screen\'s answers')
    check(f.passwords() == [f'wayuser:{P1}', f'second:{P2}'], 'screen: both passwords reach chpasswd')
    check('\nThe answers were given on the setup screen.\n' in run.text() and run.text().endswith(DONE_LINE),
          'screen: the serial console says where the answers came from and that setup is complete')
    log = f.log()
    stop = log.index('systemctl stop way-firstboot-screen.service')
    check(log[stop + 1] == 'systemctl show -p ActiveState --value way-firstboot-screen.service' and
          'stop saw the record' not in log, 'screen: the screen is stopped and seen stopped before the record')
    check(f.pending() is None and f.users() == ['second', 'taken', 'wayuser'] and f.members() == ['wayuser', 'second'],
          'screen: the marker is gone; the two accounts are in the desktop group')
    check(not (f.root / 'run/way-firstboot').exists() and not f.reply.parent.exists(),
          'screen: the socket, the reply file and their folders are removed')
    client.close()


def case_screen_wins_mid_serial(binary, work):
    f = Fixture(work, 'screen-wins')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    run.send(P2)  # the serial console is at its repeat prompt, echo off
    check(run.wait('Repeat password: '), 'mid serial: the console has begun')
    reply = client.ask(setup(ai='yes', agents='yes'))
    rc = run.end()
    log = f.log()
    check(reply == b'DONE\n' and rc == 0, 'mid serial: the screen\'s complete answers win')
    check(f.passwords() == [f'wayuser:{P1}'] and f.record() == 'recorded=1\nai=enabled\nagents=enabled\n',
          'mid serial: the serial console\'s partial answer is discarded')
    check(log.index('stty -echo') < log.index('stty echo') < log.index(
        'useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash --uid 1000 wayuser'),
          'mid serial: the console\'s echo is restored before provisioning')


def case_serial_wins(binary, work):
    f = Fixture(work, 'serial-wins')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    reply = client.line()
    rc = run.end()
    check(reply == b'ELSEWHERE\n' and rc == 0, 'serial wins: the connected screen is told setup was done elsewhere')
    check(f.record() == 'recorded=1\nai=disabled\nagents=disabled\n', 'serial wins: the serial answers are recorded')
    check('systemctl stop way-firstboot-screen.service' in f.log(), 'serial wins: the screen is stopped')


def case_peer_refused(binary, work):
    f = Fixture(work, 'peer')
    run = Run(binary, f, peer=os.getuid() + 1)
    client = Client(f)
    check(client.line(timeout=1.5) == b'', 'peer: a connection whose connector is not root (here: another uid) gets no greeting')
    check(b'refused a screen connection (uid' in run.err, 'peer: the refusal is logged')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0 and f.record() == 'recorded=1\nai=disabled\nagents=disabled\n',
          'peer: the serial console still completes setup')


def case_channel(binary, work):
    f = Fixture(work, 'channel')
    run = Run(binary, f)
    while not f.socket.exists():
        time.sleep(.01)
    folder, sock = os.stat(f.socket.parent), os.stat(f.socket)
    check(stat.S_IMODE(folder.st_mode) == 0o700 and stat.S_IMODE(sock.st_mode) == 0o600 and stat.S_ISSOCK(sock.st_mode),
          'channel: the socket folder 0700 and the socket 0600 (root\'s in the guest: no other account reaches it)')
    start_step(f, 'kiosk-session: PASS class=user\n' + setup(ai='yes', agents='yes'))
    time.sleep(.3)
    check(f.record() is None and not f.users() and not f.reply.exists(),
          'channel: a start step\'s output (here a valid request too) is read away: no greeting, no answer taken')
    client = Client(f)
    check(client.line() == b'WAYSETUP1 ready\n', 'channel: the unit\'s main process is the screen and is greeted')
    deadline = time.monotonic() + 2
    while f.socket.exists() and time.monotonic() < deadline:
        time.sleep(.01)
    try:
        connect(f.socket).close()
        later = False
    except OSError:
        later = True
    check(later, 'channel: once the screen is connected the socket is gone; nothing else can connect')
    check(client.ask(setup(ai='no', agents='no')) == b'DONE\n' and run.end() == 0 and
          f.record() == 'recorded=1\nai=disabled\nagents=disabled\n', 'channel: the screen\'s own answers are recorded')
    g = Fixture(work, 'channel-nomain')
    (g.root / 'unit-mainpid').write_text('0\n')
    run = Run(binary, g)
    client = Client(g)
    check(client.line(timeout=1.5) == b'', 'channel: with no main process of the unit, no connection is the screen')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0, 'channel: the serial console still completes setup')


def case_oversized(binary, work):
    f = Fixture(work, 'oversized')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    check(client.ask('x' * 5000) == b'REFUSED oversize\n', 'oversized: a request past 4096 bytes is refused')
    check(client.ask(setup(), timeout=1.5) == b'', 'oversized: and the screen is dropped')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0 and f.record() == 'recorded=1\nai=disabled\nagents=disabled\n',
          'oversized: the serial console completes setup')


def case_split(binary, work):
    """A request counts its bytes however many writes bring them: an oversized one split into
    pieces, its line end last, still ends the channel; one in bound split into pieces is taken."""
    f = Fixture(work, 'split-oversize')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    for piece in ('x' * 3000, 'y' * 2000 + '\n'):
        client.sock.sendall(piece.encode())
        time.sleep(.2)
    check(client.line() == b'REFUSED oversize\n', 'split oversize: 5001 bytes in two writes are refused as oversized')
    client.sock.settimeout(1)
    try:
        closed = client.sock.recv(1) == b''
    except OSError:
        closed = False
    check(closed and client.ask(setup(), timeout=1.5) == b'' and f.record() is None,
          'split oversize: the channel is closed; a valid request after it is not taken')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0 and f.record() == 'recorded=1\nai=disabled\nagents=disabled\n',
          'split oversize: the serial console completes setup')
    g = Fixture(work, 'split-in-bound')
    run = Run(binary, g)
    client = Client(g)
    client.line()
    request = setup(ai='no', agents='yes').encode()
    for start in range(0, len(request), 7):
        client.sock.sendall(request[start:start + 7])
        time.sleep(.02)
    check(client.line() == b'DONE\n' and run.end() == 0 and g.record() == 'recorded=1\nai=disabled\nagents=enabled\n',
          'split in bound: a request in seven-byte pieces is taken')


def case_failures(binary, work):
    f = Fixture(work, 'fail-screen')
    f.fail('chpasswd')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    reply = client.ask(setup())
    rc = run.end()
    check(reply == b'FAILED\n' and rc == 1, 'failure on the screen: answered FAILED, the service fails')
    check(f.record() is None and not (f.root / 'etc/way/setup.new').exists(), 'failure on the screen: no record')
    check(b'Setup incomplete: password was not stored' in run.err, 'failure on the screen: the reason on the console')
    check('systemctl stop way-firstboot-screen.service' not in f.log(),
          'failure on the screen: the screen is left showing the failure')
    check(f.users() == [] and f.members() == [] and f.pending() is None and f.removed() == ['wayuser'],
          'failure on the screen: the account this attempt made is removed at once, and its marker')
    g = Fixture(work, 'fail-serial')
    g.fail('useradd')
    run = Run(binary, g)
    serial_owner(run)
    for line in ('yes', 'yes', 'no'):
        run.send(line)
    rc = run.end()
    check(rc == 1 and g.record() is None and g.pending() is None, 'failure on the console: the service fails without a record')
    check('systemctl stop way-firstboot-screen.service' in g.log(),
          'failure on the console: a screen that never connected is stopped')


def case_interrupted(binary, work):
    f = Fixture(work, 'interrupted')
    run = Run(binary, f)
    serial_owner(run)
    run.send('yes')
    check(run.wait(AGENTS_Q), 'interrupted: setup is under way')
    run.process.send_signal(signal.SIGTERM)
    run.end()
    check(f.record() is None and f.pending() is None and not f.passwords() and not f.users(),
          'interrupted: no record, marker, password or account before the answers are complete')
    again = Run(binary, f)
    check(again.wait(BANNER + SCREEN_ON + CHOOSE.format('wayuser')), 'interrupted: the next boot asks from the start')
    client = Client(f)
    client.line()
    check(client.ask(setup(second='yes', name='wayuser', pw2=P2)) == b'REFUSED name\n',
          'interrupted: the owner\'s name is never a second account')
    check(client.ask(setup()) == b'DONE\n' and again.end() == 0 and f.users() == ['wayuser'],
          'interrupted: setup completes on the rerun')


def case_interruptions(binary, work):
    """Killed at each step of provisioning (SIGKILL: nothing runs after it), the next start removes
    the accounts the attempt's marker proves it made and asks again; after the record, it is done."""
    for step in STEPS:
        f = Fixture(work, f'kill-{step}')
        run = Run(binary, f, kill=step)
        client = Client(f)
        client.line()
        client.ask(setup(second='yes', name='second', pw2=P2), timeout=1)
        rc = run.end()
        done = step == 'record'
        check(rc == -9 and (f.record() is not None) == done and (f.pending() or '').startswith(PLAN),
              f'interrupted at {step}: killed with the marker (each account planned with its uid) in place, '
              f'{"the record committed" if done else "no record"}')
        made = f.users()
        (f.root / 'log').unlink(missing_ok=True)
        if step in UNPROVEN:
            refused_start(f, f'interrupted at {step} (an account made, not yet noted)',
                          'does not show that the account')
            continue
        again = Run(binary, f)
        if done:
            check(again.end() == 0 and again.text() == 'Setup already complete.\n' and f.pending() is None and
                  f.users() == ['second', 'wayuser'] and not f.removed(),
                  f'interrupted at {step}: the next start is complete, the marker removed, nothing deleted')
            continue
        asked = again.wait(CHOOSE.format('wayuser'))
        check(asked and f.users() == [] and f.members() == [] and f.pending() is None and
              not (f.root / 'etc/way/setup.new').exists() and sorted(f.removed()) == made,
              f'interrupted at {step}: before any question the accounts it made ({", ".join(made) or "none"}) are removed, '
              'and the marker and any staged record')
        client = Client(f)
        client.line()
        check(client.ask(setup(ai='no', agents='no')) == b'DONE\n' and again.end() == 0 and
              f.record() == 'recorded=1\nai=disabled\nagents=disabled\n' and f.users() == ['wayuser'],
              f'interrupted at {step}: setup then completes with the new answers alone')


def refused_start(f, what, why):
    """A start that must refuse before any question, delete nothing and start nothing."""
    users = f.users()
    homes = sorted(p.name for p in (f.root / 'home').iterdir()) if (f.root / 'home').exists() else []
    run = Run(binary_under_test(), f)
    rc = run.end()
    check(rc == 1 and why.encode() in run.err and CHOOSE.format('wayuser') not in run.text() and
          not f.removed() and not f.started() and f.users() == users and
          (sorted(p.name for p in (f.root / 'home').iterdir()) if (f.root / 'home').exists() else []) == homes,
          f'{what}: startup refused ({why}), every account and home kept, no question, nothing started')
    return run


def case_leftovers(binary, work):
    f = Fixture(work, 'leftovers')
    f.plant('wayuser', 1000)
    f.plant('olduser', 1003)
    run = refused_start(f, 'accounts without a record or marker', 'accounts of a setup exist without a setup record (wayuser, olduser)')
    check(REFUSAL.encode() in run.err and b'docs/preview-recovery.md' in run.err,
          'accounts without a record or marker: the refusal names the recovery')
    other = HEAD + 'planned wayuser 1005\ncreated wayuser 1005 8:1 5 1.000000000 20000\n'
    g = Fixture(work, 'marker-other-uid')
    g.plant('wayuser', 1000)
    (g.root / 'etc/way/setup.pending').write_text(other)
    refused_start(g, 'a marker from another attempt (the account has another uid)', 'does not show that the account wayuser')
    check(g.pending() == other, 'a marker from another attempt: the marker is kept too')
    g = noted(binary, work, 'marker-reused', 'owner-account')
    g.edit_created('wayuser', ino=int(g.created('wayuser')[4]) + 7)
    refused_start(g, 'a marker reusing an existing account (same name and uid, another home)', 'does not show that the account wayuser')
    g = Fixture(work, 'marker-planned-taken')
    g.plant('wayuser', 1000)
    (g.root / 'etc/way/setup.pending').write_text(HEAD + 'planned wayuser 1000\n')
    refused_start(g, 'a crash after the marker, then the planned name made by someone else', 'does not show that the account wayuser')
    g = Fixture(work, 'marker-planned-uid')
    g.plant('other', 1000, member=False)
    (g.root / 'etc/way/setup.pending').write_text(HEAD + 'planned wayuser 1000\n')
    refused_start(g, 'a planned uid taken by another account', 'does not show that the account wayuser')
    for index, text in enumerate(('planned wayuser 1000\n', 'way-setup-pending 1\nwayuser 1000\n',
                                  HEAD + 'planned Bad Name 1000\n', HEAD + 'planned wayuser 70000\n', HEAD,
                                  HEAD + 'planned wayuser 1000', HEAD + 'created wayuser 1000 5\n',
                                  HEAD + 'planned wayuser 1000\nplanned wayuser 1002\n',
                                  HEAD + 'planned wayuser 1000\nplanned second 1000\n',
                                  HEAD + 'planned wayuser 1000\nremoved wayuser\n',
                                  HEAD + 'planned wayuser 1000\ncreated wayuser 1002 5\n',
                                  HEAD + 'planned wayuser 1000\ncreated wayuser 1000 5\nplanned second 1002\n',
                                  HEAD + 'planned wayuser 1000\ncreated wayuser 1000 x\n',
                                  HEAD + 'planned wayuser 1000\ncreated wayuser 1000 8:1 5 1.5 20000\n',
                                  HEAD + 'planned wayuser 1000\ncreated wayuser 1000 81 5 1.000000000 20000\n',
                                  HEAD + 'planned wayuser 1000\ncreated wayuser 1000 8:1 5 1.000000000 -1\n')):
        h = Fixture(work, f'marker-bad-{index}')
        h.plant('wayuser', 1000)
        (h.root / 'etc/way/setup.pending').write_text(text)
        refused_start(h, f'an unreadable marker {text!r}', 'an unreadable setup marker')
    k = noted(binary, work, 'userdel-fails', 'owner-account')
    k.fail('userdel')
    run = Run(binary, k)
    check(run.end() == 1 and CHOOSE.format('wayuser') not in run.text() and k.users() == ['wayuser'] and
          k.pending() is not None and b'could not be removed' in run.err and b'docs/preview-recovery.md' in run.err,
          'a removal that fails: startup refused before any question, the marker kept, the recovery named')
    m = Fixture(work, 'marker-absent')
    (m.root / 'etc/way/setup.pending').write_text(PLAN)
    run = Run(binary, m)
    check(run.wait(CHOOSE.format('wayuser')) and m.pending() is None and not m.removed(),
          'a marker whose accounts were never made: it is removed and the questions are asked')
    run.close()
    run.end()
    n = noted(binary, work, 'marker-half-removed', 'second-account')
    (n.root / 'users/wayuser').unlink()  # as the interrupted recovery's userdel left it, before its note
    shutil.rmtree(n.root / 'home/wayuser')
    (n.root / 'etc/way/setup.pending').write_text(n.pending() + 'removed wayuser\n')
    run = Run(binary, n)
    check(run.wait(CHOOSE.format('wayuser')) and n.users() == [] and n.removed() == ['second'] and n.pending() is None,
          'a recovery interrupted after one removal: the next start removes the rest it can prove')
    run.close()
    run.end()


def noted(binary, work, name, step):
    """A fixture where setup made and noted its accounts up to `step`, then was killed: the marker
    holds the real evidence of each account it made."""
    f = Fixture(work, name)
    run = Run(binary, f, kill=step)
    client = Client(f)
    client.line()
    client.ask(setup(second='yes', name='second', pw2=P2), timeout=1)
    assert run.end() == -9 and 'created wayuser' in (f.pending() or ''), f'{name}: no noted account'
    (f.root / 'log').unlink(missing_ok=True)
    return f


def case_evidence(binary, work):
    """The evidence a recovery must see before it deletes: home folder device, inode and birth
    time, uid, shadow day. A replacement that matches all but one of them is not deleted."""
    f = noted(binary, work, 'evidence-ok', 'owner-account')
    run = Run(binary, f)
    check(run.wait(CHOOSE.format('wayuser')) and f.users() == [] and f.removed() == ['wayuser'],
          'evidence: an account whose evidence matches is the attempt\'s own and is removed')
    run.close()
    run.end()
    g = noted(binary, work, 'evidence-inode-reused', 'owner-account')
    old = g.created('wayuser')
    shutil.rmtree(g.root / 'home/wayuser')
    time.sleep(.02)
    (g.root / 'home/wayuser').mkdir()  # the replacement's home, made later
    # Its inode number may or may not be used again on this file system: the marker is given the
    # replacement's device and inode, as if it had been, with the old birth time.
    fresh = os.stat(g.root / 'home/wayuser')
    g.edit_created('wayuser', dev=f'{os.major(fresh.st_dev)}:{os.minor(fresh.st_dev)}', ino=fresh.st_ino, birth=old[5])
    refused_start(g, 'a replacement home with the same device and inode, born later', 'does not show that the account wayuser')
    h = noted(binary, work, 'evidence-shadow-day', 'owner-account')
    (h.root / 'etc/shadow').write_text((h.root / 'etc/shadow').read_text().replace('wayuser:!:20000:', 'wayuser:!:20002:'))
    refused_start(h, 'an account whose shadow day is not the noted one', 'does not show that the account wayuser')
    k = noted(binary, work, 'evidence-no-birth', 'owner-account')
    run = Run(binary, k, extra={'WAY_FIRSTBOOT_TEST_NO_BTIME': '1'})
    check(run.end() == 1 and b'does not show that the account wayuser' in run.err and k.users() == ['wayuser'] and
          not k.removed(), 'evidence: without a birth time to compare, startup is refused and nothing deleted')
    m = Fixture(work, 'evidence-no-birth-at-creation')
    run = Run(binary, m, extra={'WAY_FIRSTBOOT_TEST_NO_BTIME': '1'})
    client = Client(m)
    client.line()
    check(client.ask(setup()) == b'FAILED\n' and run.end() == 1 and m.users() == ['wayuser'] and not m.removed() and
          b'cannot be shown to be this setup\'s' in run.err,
          'evidence: a home without a birth time cannot be noted: setup fails and keeps the account')
    (m.root / 'log').unlink(missing_ok=True)
    refused_start(m, 'a home without a birth time, next start', 'does not show that the account wayuser')
    n = noted(binary, work, 'evidence-noted-again', 'second-expiry')
    check(n.created('second')[6] == '0' and n.created('wayuser')[6] == '20001',
          'evidence: the shadow day is noted again after the password and the expiry')


def case_request_bound(binary, work):
    """Refused requests can be corrected and sent again on the same channel, up to ten requests;
    the tenth refusal ends the channel."""
    f = Fixture(work, 'bound-ok')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    refused = [client.ask(setup(ai='maybe')) for _ in range(9)]
    check(refused == [b'REFUSED choices\n'] * 9 and client.ask(setup()) == b'DONE\n' and run.end() == 0,
          'request bound: nine refusals, then the tenth request is taken')
    g = Fixture(work, 'bound-reached')
    run = Run(binary, g)
    client = Client(g)
    client.line()
    replies = [client.ask(setup(ai='maybe')) for _ in range(10)]
    client.sock.settimeout(1)
    try:
        closed = client.sock.recv(1) == b''
    except OSError:
        closed = False
    check(replies[:9] == [b'REFUSED choices\n'] * 9 and replies[9] == b'REFUSED limit\n' and closed,
          'request bound: the tenth refusal is answered REFUSED limit and the channel is closed')
    check(client.ask(setup(), timeout=1) == b'', 'request bound: a request after the bound is not taken')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0 and g.record() == 'recorded=1\nai=disabled\nagents=disabled\n',
          'request bound: the serial console still completes setup')


def case_later_mismatch(binary, work):
    """Two accounts made and noted, then the second's home replaced: the whole marker is judged
    first, so the first account is not deleted before the doubt about the second is found."""
    f = Fixture(work, 'later-mismatch')
    run = Run(binary, f, kill='second-account')
    client = Client(f)
    client.line()
    client.ask(setup(second='yes', name='second', pw2=P2), timeout=1)
    check(run.end() == -9 and f.users() == ['second', 'wayuser'], 'later mismatch: two accounts made and noted')
    shutil.rmtree(f.root / 'home/second')
    (f.root / 'home/keep').mkdir()  # holds the old inode number, so the new folder gets another
    (f.root / 'home/second').mkdir()
    (f.root / 'home/keep').rmdir()
    (f.root / 'log').unlink(missing_ok=True)
    refused_start(f, 'later mismatch (the second account\'s home is not the one made)', 'does not show that the account second')
    check('wayuser' in f.users(), 'later mismatch: the first account is still there')


def case_creation_races(binary, work):
    """A useradd that fails because another account manager made the name meanwhile deletes
    nothing, on the setup path and on the later --add-user path; a planned uid in use stops setup
    before anything is made."""
    f = Fixture(work, 'race-setup')
    f.fail('useradd-race')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    reply = client.ask(setup())
    check(reply == b'FAILED\n' and run.end() == 1 and f.users() == ['wayuser'] and not f.removed() and
          b'does not show that the account wayuser' in run.err,
          'race at setup: useradd failed, the account another made is kept, nothing deleted')
    (f.root / 'fail/useradd-race').unlink()
    (f.root / 'log').unlink(missing_ok=True)
    refused_start(f, 'race at setup, next start', 'does not show that the account wayuser')
    g = Fixture(work, 'race-add-user')
    (g.root / 'etc/way/setup').write_text('recorded=1\nai=enabled\nagents=enabled\n')
    g.fail('useradd-race')
    run = Run(binary, g, args=('--add-user', 'second'))
    run.send(P2)
    run.send(P2)
    check(run.end() == 1 and g.users() == ['second'] and not g.removed(),
          'race at --add-user: useradd failed, the account another made is kept, nothing deleted')
    h = Fixture(work, 'uid-taken')
    h.plant('ghost', 1000, member=False)
    run = Run(binary, h)
    client = Client(h)
    client.line()
    check(client.ask(setup()) == b'FAILED\n' and run.end() == 1 and h.users() == ['ghost'] and
          not any(line.startswith('useradd') for line in h.log()) and h.pending() is None and
          b'exists before setup; nothing was made' in run.err,
          'a planned uid already in use: nothing is made, nothing deleted, no marker left')


PRESENTER_MODEL = r"""
import os, socket, subprocess, sys, time
root, own, theirs, discipline = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == 'yes'
with open(os.path.join(root, 'unit-mainpid'), 'w') as out:
    out.write(f'{os.getpid()}\n')
os.chdir(os.path.join(root, 'run/way-firstboot'))
s = socket.socket(socket.AF_UNIX)
s.connect('screen.sock')
os.chdir(root)
os.dup2(s.fileno(), 1)  # the service manager's connection, on standard output
s.close()
reply = os.path.join(root, 'run/way-firstboot-reply/reply')
def wait(word):
    for _ in range(500):
        try:
            if open(reply).read().split(' ', 1)[1] == word + '\n':
                return True
        except (OSError, IndexError):
            pass
        time.sleep(.01)
    return False
ready = wait('WAYSETUP1 ready')
channel = 1
if discipline:
    os.dup2(1, 3, inheritable=True)          # the unit's start: exec 3>&1 1>/dev/null
    null = os.open('/dev/null', os.O_WRONLY)
    os.dup2(null, 1)
    os.close(null)
    channel = os.dup(3)                      # the presenter's first step: a close-on-exec copy
    os.close(3)
child = "import os, sys\nfor fd in range(1, 64):\n    try:\n        os.write(fd, sys.argv[1].encode())\n    except OSError:\n        pass\n"
subprocess.run([sys.executable, '-I', '-c', child, theirs], close_fds=False)
time.sleep(.5)
os.write(channel, own.encode())
result = ('ready' if ready else 'no-ready') + ' ' + ('done' if wait('DONE') else 'no-done')
with open(os.path.join(root, 'presenter-result'), 'w') as out:  # standard output is /dev/null now
    out.write(result)
"""


def case_presenter_child(binary, work):
    """A child the presenter starts writes a valid request to every descriptor it has: with the
    unit's and presenter's descriptor discipline (the channel moved off standard output onto a
    close-on-exec copy) nothing of it reaches root, and the presenter's own request is taken.
    Without it the child's request would be taken: root cannot tell the writers of one stream
    apart, which is why the channel is moved (the static checks hold the unit and presenter to it)."""
    for discipline, name in (('yes', 'child-kept-out'), ('no', 'child-without-discipline')):
        f = Fixture(work, name)
        run = Run(binary, f)
        while not f.socket.exists():
            time.sleep(.01)
        out = subprocess.run([sys.executable, '-I', '-c', PRESENTER_MODEL, str(f.root), setup(ai='no', agents='no'),
                              setup(ai='yes', agents='yes'), discipline], capture_output=True, text=True, timeout=60)
        run.end()
        record = f.record()
        if discipline == 'yes':
            result = (f.root / 'presenter-result').read_text().split() if (f.root / 'presenter-result').exists() else out.stderr
            check(result == ['ready', 'done'] and record == 'recorded=1\nai=disabled\nagents=disabled\n',
                  'presenter child: a child\'s request on every descriptor it inherited reaches nothing; '
                  'the presenter\'s own answers are recorded')
        else:
            check(record == 'recorded=1\nai=enabled\nagents=enabled\n',
                  'presenter child (model without the discipline): the child\'s request is taken, so the discipline is needed')


def case_channel_closed(binary, work):
    """One complete request per channel: once root has taken the answers it shuts the channel, so
    the presenter reads its end while setup still finishes (a slow stop here)."""
    f = Fixture(work, 'channel-closed')
    (f.root / 'slow-stop').write_text('')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    check(client.ask(setup()) == b'DONE\n', 'channel closed: the answers are taken')
    client.sock.settimeout(.8)
    try:
        closed = client.sock.recv(1) == b'' and run.process.poll() is None
    except OSError:
        closed = False
    check(closed, 'channel closed: root shut the channel after the one request, before setup ends')
    check(run.end() == 0, 'channel closed: setup completes')


def case_record_lost(binary, work):
    f = Fixture(work, 'record-deleted')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    client.ask(setup(second='yes', name='second', pw2=P2))
    check(run.end() == 0 and f.record() is not None, 'record deleted: a completed setup')
    (f.root / 'etc/way/setup').unlink()
    (f.root / 'log').unlink()
    refused_start(f, 'record deleted on a set-up system',
                  'accounts of a setup exist without a setup record (wayuser, second)')
    for name, spoil in (('record-folder', lambda path: path.mkdir()),
                        ('record-unreadable', lambda path: (path.write_text('recorded=1\nai=enabled\nagents=enabled\n'),
                                                            path.chmod(0)))):
        if name == 'record-unreadable' and os.getuid() == 0:
            continue  # root reads a file of mode 0 anyway
        g = Fixture(work, name)
        g.plant('wayuser', 1000)
        spoil(g.root / 'etc/way/setup')
        refused_start(g, f'{name}: a record that cannot be read', 'the setup record cannot be read')
        (g.root / 'etc/way/setup').chmod(0o755)
    h = Fixture(work, 'record-bytes')
    h.plant('wayuser', 1000)
    (h.root / 'etc/way/setup').write_bytes(b'recorded=1\nai=enabled\nagents=\xffenabled\n')
    refused_start(h, 'a record that is not text', 'invalid setup record')


def case_stop(binary, work):
    for name, fault in (('stop-fails', 'fail/stop'), ('state-active', 'active\n'), ('state-deactivating', 'deactivating\n'),
                        ('state-empty', ''), ('state-other', 'inactive extra\n'), ('state-no-line-end', 'inactive'),
                        ('state-query-fails', 'fail/show-state'), ('state-query-hangs', 'hang-state')):
        f = Fixture(work, name)
        if fault.startswith('fail/'):
            f.fail(fault[5:])
        elif fault == 'hang-state':
            (f.root / 'hang-state').write_text('')
        else:
            (f.root / 'screen-state').write_text(fault)
        run = Run(binary, f)
        client = Client(f)
        client.line()
        first = client.ask(setup())
        last = client.line()
        rc = run.end()
        check(first == b'DONE\n' and last == b'FAILED\n' and rc == 1 and f.record() is None and f.users() == [] and
              f.pending() is None and DONE_LINE not in run.text(),
              f'{name}: not a confirmed stop: the screen told it failed, no record, the account removed, the service fails')
    g = Fixture(work, 'state-failed')
    (g.root / 'screen-state').write_text('failed\n')
    run = Run(binary, g)
    client = Client(g)
    client.line()
    check(client.ask(setup()) == b'DONE\n' and run.end() == 0 and g.record() is not None,
          'state-failed: a unit seen failed after its stop counts as stopped')


def case_record(binary, work):
    f = Fixture(work, 'record')
    (f.root / 'etc/way/setup').write_text('recorded=1\nai=enabled\nagents=disabled\n')
    run = Run(binary, f)
    check(run.end() == 0 and run.text() == 'Setup already complete.\n' and not f.started(),
          'record: a valid record skips setup and never starts the screen')
    f.plant('wayuser', 1000)
    (f.root / 'etc/way/setup.pending').write_text(HEAD + 'planned wayuser 1000\ncreated wayuser 1000 8:1 5 1.000000000 19500\n')
    run = Run(binary, f)
    check(run.end() == 0 and f.pending() is None and f.users() == ['wayuser'] and not f.removed(),
          'record: a marker left beside a committed record is removed; the accounts stay')
    (f.root / 'etc/way/setup').write_text('recorded=1\nai=maybe\nagents=disabled\n')
    run = Run(binary, f)
    check(run.end() == 1 and b'invalid setup record; refusing startup' in run.err and not f.started(),
          'record: an invalid record refuses startup')
    (f.root / 'etc/way/setup').unlink()
    run = Run(binary, f, args=('--add-user', 'second'))
    check(run.end() == 1 and b'setup is incomplete' in run.err and not f.started(),
          'record: no account is added before setup is complete')


def case_not_root(binary, work):
    f = Fixture(work, 'not-root')
    (f.root / 'uid').write_text('1000\n')
    run = Run(binary, f)
    check(run.end() == 1 and b'first boot runs only in the installed guest as root' in run.err,
          'not root: refused')
    g = Fixture(work, 'no-image')
    (g.root / 'etc/way/image-version').unlink()
    run = Run(binary, g)
    check(run.end() == 1 and not g.started(), 'not the image: refused before anything starts')


def case_console_end(binary, work):
    f = Fixture(work, 'console-end')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    run.close()
    time.sleep(.2)
    check(run.process.poll() is None, 'console end: the service keeps serving the screen')
    check(client.ask(setup()) == b'DONE\n' and run.end() == 0, 'console end: the screen completes setup')
    g = Fixture(work, 'console-end-alone')
    g.fail('start')
    run = Run(binary, g)
    run.close()
    check(run.end() == 1 and b'input ended' in run.err and g.record() is None,
          'console end: without a screen the service fails, as before')
    h = Fixture(work, 'line-bound')
    run = Run(binary, h)
    run.send('y' * 1100)
    check(run.end() == 1 and b'exceeded its bound' in run.err and h.record() is None,
          'console line bound: a line of 1024 bytes or more is fatal, as before')


def case_screen_unavailable(binary, work):
    for name, folder in (('symlink', 'run/way-firstboot'), ('reply-symlink', 'run/way-firstboot-reply')):
        g = Fixture(work, name)
        (g.root / 'elsewhere').mkdir()
        (g.root / folder).symlink_to(g.root / 'elsewhere')
        run = Run(binary, g)
        check(run.wait(SCREEN_OFF) and not g.started(), f'screen unavailable: {folder} as a link is refused, nothing started')
        serial_owner(run)
        for line in ('no', 'no', 'no'):
            run.send(line)
        check(run.end() == 0 and not list((g.root / 'elsewhere').iterdir()),
              f'screen unavailable ({folder}): the serial console completes setup; nothing written through the link')


MUTATIONS = (
    ('no connector uid check', 'case_peer_refused', 'if uid != self.peer { return Ok(Peer::Refused(format!("uid {uid}"))); }',
     'if uid != self.peer && uid == u32::MAX { return Ok(Peer::Refused(format!("uid {uid}"))); }'),
    ('a start step taken for the screen', 'case_channel', 'Ok(if main != 0 && pid == main { Peer::Screen } else { Peer::Step })',
     'Ok(if main != 0 || pid == main { Peer::Screen } else { Peer::Step })'),
    ('the socket left open after the screen connects', 'case_channel', '            self.listener = None;\n            unlisten();\n',
     '            self.listener.as_ref().map(|_| ());\n'),
    ('a default answer', 'case_serial_only', '"yes" => Some(true), "no" => Some(false), _ => None', '"yes" => Some(true), _ => Some(false)'),
    ('the owner\'s name as a second account', 'case_serial_second_user', 'if !valid_user(user) || user == OWNER { return Ok(false); }',
     'if !valid_user(user) { return Ok(false); }'),
    ('no recovery before the questions', 'case_interruptions', '    recover()?;\n    setup()',
     '    if std::env::args().len() > 9 { recover()?; }\n    setup()'),
    ('accounts without a record not refused', 'case_leftovers', '    if !kept.is_empty() {\n',
     '    if !kept.is_empty() && kept.is_empty() {\n'),
    ('the evidence of creation ignored', 'case_leftovers',
     'if found == *uid && evidence(name)? == Some(noted) => doomed.push(name.clone()),',
     'if found == *uid && (noted == noted || evidence(name)? == Some(noted)) => doomed.push(name.clone()),'),
    ('the birth time not compared', 'case_evidence', 'if found == *uid && evidence(name)? == Some(noted) =>',
     'if found == *uid && evidence(name)?.map(|e| (e.major, e.minor, e.ino, e.day)) == Some((noted.major, noted.minor, noted.ino, noted.day)) =>'),
    ('the shadow day not compared', 'case_evidence', 'if found == *uid && evidence(name)? == Some(noted) =>',
     'if found == *uid && evidence(name)?.map(|e| (e.major, e.minor, e.ino, e.birth)) == Some((noted.major, noted.minor, noted.ino, noted.birth)) =>'),
    ('a missing birth time accepted', 'case_evidence', '|| buf.mask & STATX_BTIME == 0 || birth_hidden()',
     '|| (buf.mask & STATX_BTIME == 0 && !birth_hidden())'),
    ('a split oversized request not refused', 'case_split', '|end| end + 1 > REQUEST_BOUND)',
     '|end| end + 1 > REQUEST_BOUND * 1000)'),
    ('no request bound', 'case_request_bound', 'Err(_) if screen.requests >= MAX_REQUESTS => {',
     'Err(_) if screen.requests >= MAX_REQUESTS * 1000 => {'),
    ('an account deleted while the marker is still judged', 'case_later_mismatch', '=> doomed.push(name.clone()),',
     '=> { let _ = command("/usr/sbin/userdel", &["--remove", name]); doomed.push(name.clone()) }'),
    ('a planned account present under another identity accepted', 'case_leftovers', '(None, false, None) if !uid_in_use(*uid)? => (),',
     '(None, false, _) => (),'),
    ('no check that the plan is free', 'case_creation_races', 'if exists_user(name)? || uid_in_use(*uid)? {',
     'if exists_user(name)? && uid_in_use(*uid)? {'),
    ('a failed useradd deletes the name at --add-user', 'case_creation_races',
     '    command("/usr/sbin/useradd", &["--create-home", "--shell", "/bin/bash", user])?;\n',
     '    if command("/usr/sbin/useradd", &["--create-home", "--shell", "/bin/bash", user]).is_err() {\n'
     '        let _ = command("/usr/sbin/userdel", &["--remove", user]);\n'
     '        return Err(io::Error::other("useradd failed"));\n    }\n'),
    ('the channel kept open after the request', 'case_channel_closed', 'if let Some(screen) = session.screen.as_mut() { screen.close_channel(); }',
     'if let Some(screen) = session.screen.as_mut() { if screen.number == u64::MAX { screen.close_channel(); } }'),
    ('an unreadable record taken for a missing one', 'case_record_lost', 'Err(e) if e.kind() == io::ErrorKind::NotFound => None,',
     'Err(e) if e.kind() == io::ErrorKind::NotFound || e.kind() != io::ErrorKind::NotFound => None,'),
    ('any state taken for a stop', 'case_stop', 'Ok((true, state)) if state == "inactive\\n" || state == "failed\\n" => Ok(()),',
     'Ok((true, state)) if !state.is_empty() || state.is_empty() => Ok(()),'),
    ('a failed state query taken for a stop', 'case_stop',
     '        Ok((_, state)) => Err(io::Error::other(format!("the setup screen\'s stop is not confirmed (state {:?})", state.trim_end()))),',
     '        Ok((false, _)) => Ok(()),\n        Ok((_, state)) => Err(io::Error::other(format!("the setup screen\'s stop is not confirmed (state {:?})", state.trim_end()))),'),
    ('an unanswered state query taken for a stop', 'case_stop',
     '        Err(error) => Err(io::Error::other(format!("the setup screen\'s stop is not confirmed: {error}"))),\n    }\n}',
     '        Err(_) => Ok(()),\n    }\n}'),
    ('a failed stop ignored', 'case_stop', 'Ok((false, _)) => return Err(io::Error::other("the setup screen did not stop")),',
     'Ok((false, _)) => (),'),
    ('the record before the screen stops', 'case_screen', '    finish()?;\n    checkpoint("screen-stopped");\n    commit(&staged, "/etc/way/setup")?;',
     '    commit(&staged, "/etc/way/setup")?;\n    finish()?;\n    checkpoint("screen-stopped");'),
)

BINARY = []


def binary_under_test():
    return BINARY[-1]


def run_cases(binary, work, first=None):
    """Every case; `first` (a mutant's) runs before the others, to find its fault sooner."""
    BINARY.append(binary)
    order = [c for c in CASES if c.__name__ == first] + [c for c in CASES if c.__name__ != first]
    since = len(RUNS)
    try:
        for case in order:
            try:
                case(binary, work)
            except Exception as error:  # a case that breaks is a failure of that case, not of the run
                check(False, f'{case.__name__}: {type(error).__name__}: {error}')
    finally:
        BINARY.pop()
        with shielded():
            reap_runs(since)


def mutation_controls(work):
    """Each rule broken on purpose in a copy of the source: the copy must compile and the cases
    must fail on it."""
    global LEDGER
    text = SOURCE.read_text()
    for index, (name, first, old, new) in enumerate(MUTATIONS):
        place = work / f'mutant-{index}'
        place.mkdir()
        applies = text.count(old) == 1
        source = place / 'firstboot.rs'
        source.write_text(text.replace(old, new))
        built = applies and compile_one(source, ['--cfg', 'way_firstboot_test'], place / 'way-firstboot-test')
        kept, LEDGER = LEDGER, Ledger(quiet=True)
        timed_out = False
        since = len(RUNS)
        try:
            with mutant_bound(MUTANT_SECONDS):
                if built:
                    run_cases(place / 'way-firstboot-test', place, first)
        except Caught:
            pass
        except MutantTimeout:
            timed_out = True
        finally:
            with shielded():
                reap_runs(since)
            mutant, LEDGER = LEDGER, kept
        left = leftovers(place)
        check(not left, f'control: {name}: no process of the mutant is left after its cases'
              + (f' (left: {left})' if left else ''))
        check(built and mutant.failed and not timed_out, f'control: {name} (a mutant of the source) fails the cases '
              f'({f"timed out after {MUTANT_SECONDS} s" if timed_out else "caught by: " + mutant.failed[0] if mutant.failed else "NOT caught" if built else "did NOT apply or build"})')


def reaping_controls(work):
    """The cleanup's own controls: a group whose leader left a child running is ended whole; a
    process left in this run's folder is what the self-check finds; a child that calls setsid(),
    leaves the folder and runs a program outside it is still ended; a SIGTERM during the cleanup
    waits for it; the handlers and a pending alarm are restored; and a process in the folder that
    is not a descendant is not signalled but reported."""
    place = work / 'reaping'
    place.mkdir()
    group = track(subprocess.Popen(['/bin/sh', '-c', 'sleep 300 & exec sleep 300'], cwd=place,
                                   start_new_session=True, **QUIET))
    time.sleep(.3)
    ended = reap(group)
    check(ended and not leftovers(place), 'control: a service group whose leader started a child is ended whole')
    stray = track(subprocess.Popen(['sleep', '300'], cwd=place, **QUIET))
    try:
        found = leftovers(place)
        check(any(line.split()[0] == str(stray.pid) for line in found),
              'control: a process left in this run\'s folder is found by the self-check')
    finally:
        stray.kill()
        stray.wait()
    escapee = start_escapee(place)
    fd = os.pidfd_open(escapee)
    try:
        unseen = not any(line.split()[0] == str(escapee) for line in leftovers(place))
        alive = not exited(fd)
        with shielded():
            ended = end_descendants()
        check(unseen and alive and ended and exited(fd),
              'control: a child that calls setsid(), leaves the folder and runs a program outside it is '
              f'ended (the folder scan alone does not see it: {unseen}; it ran: {alive})')
    finally:
        os.close(fd)
    timer_kept_control()
    pump_mask_control(work)
    stale_leader_control(work)
    timed_out_end_control(work)
    term_control(work)
    restore_term_control(work)
    stranger_control(work)


QUIET = {'stdin': subprocess.DEVNULL, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
ESCAPE = """import os, sys
pid = os.fork()
if pid == 0:
    os.setsid()
    os.chdir('/')
    os.execv(sys.argv[2], [sys.argv[2], '300'])
with open(sys.argv[1] + '.new', 'w') as out:
    out.write(str(pid))
os.rename(sys.argv[1] + '.new', sys.argv[1])
"""


def start_escapee(place):
    """A child that forks: the grandchild calls setsid(), goes to / and runs sleep (outside the
    folder); the child ends at once, so the grandchild is an orphan. Its pid."""
    record = place / 'escapee'
    record.unlink(missing_ok=True)
    subprocess.run([sys.executable, '-I', '-c', ESCAPE, str(record), shutil.which('sleep')], cwd=place,
                   check=True, timeout=20, **QUIET)
    return int(record.read_text())


def exited(fd):
    return bool(select.select([fd], [], [], 0)[0])


def wait_file(path, seconds=30):
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            return False
        time.sleep(.01)
    return True


def restore_control(hook=None):
    """The bound and the shields put back what they found: handlers, a running timer (less the time
    spent), the signal mask; also when the bound fires. This control too: the timer that ran before
    it runs on afterwards, and SIGTERM and SIGINT are held off (pending) while its own handlers
    stand in, then delivered to the handlers it restores. `hook` runs inside that window."""
    outer = signal.pthread_sigmask(signal.SIG_BLOCK, set(STOPS))
    earlier = signal.setitimer(signal.ITIMER_REAL, 0)
    began = time.monotonic()
    sentinel = lambda _signum, _frame: None  # noqa: E731
    saved = {sig: signal.signal(sig, sentinel) for sig in (*STOPS, signal.SIGALRM)}
    entry = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    fired = False
    try:
        if hook:
            hook()
        signal.setitimer(signal.ITIMER_REAL, 1000)
        set_at = time.monotonic()
        with stop_signals():
            with shielded():
                pass
        with mutant_bound(5):
            pass
        try:
            with mutant_bound(1):
                time.sleep(3)
        except MutantTimeout:
            fired = True
        pending = signal.getitimer(signal.ITIMER_REAL)[0]
        expected = 1000 - (time.monotonic() - set_at)
        blocked = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        restored = all(signal.getsignal(sig) is sentinel for sig in saved)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig, handler in saved.items():
            signal.signal(sig, handler)
        resume(earlier, began)
        signal.pthread_sigmask(signal.SIG_SETMASK, outer)
    check(restored and fired and abs(pending - expected) < .1 and blocked == entry,
          'control: the stop handlers, the alarm handler, a running timer (to within 0.1 s of its '
          'remaining time) and the signal mask are restored, also after the bound fired '
          f'(bound fired: {fired}; timer {pending:.2f} s, expected {expected:.2f} s)')


def outer_timer_control():
    """A timer running before the restore control still runs after it, less the time it took; and
    the timer running before this control runs on after it in the same way."""
    sentinel = lambda _signum, _frame: None  # noqa: E731
    earlier = signal.setitimer(signal.ITIMER_REAL, 0)
    began = time.monotonic()
    previous = signal.signal(signal.SIGALRM, sentinel)
    try:
        signal.setitimer(signal.ITIMER_REAL, 40)
        set_at = time.monotonic()
        restore_control()
        pending = signal.getitimer(signal.ITIMER_REAL)[0]
        expected = 40 - (time.monotonic() - set_at)
        handler = signal.getsignal(signal.SIGALRM)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        resume(earlier, began)
    check(abs(pending - expected) < .1 and handler is sentinel,
          f'control: a 40 s timer running before the restore control runs on after it ({pending:.2f} s left, '
          f'expected {expected:.2f} s) with its handler')


def timer_kept_control():
    """The outer-timer control itself keeps a timer that ran before it (the restore control's
    guarantee, one level out): a 60 s timer runs on after it, less the time it took."""
    sentinel = lambda _signum, _frame: None  # noqa: E731
    earlier = signal.setitimer(signal.ITIMER_REAL, 0)
    began = time.monotonic()
    previous = signal.signal(signal.SIGALRM, sentinel)
    try:
        signal.setitimer(signal.ITIMER_REAL, 60)
        set_at = time.monotonic()
        outer_timer_control()
        pending = signal.getitimer(signal.ITIMER_REAL)[0]
        expected = 60 - (time.monotonic() - set_at)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        resume(earlier, began)
    check(abs(pending - expected) < .1,
          f'control: a 60 s timer running before the outer-timer control runs on after it ({pending:.2f} s left, '
          f'expected {expected:.2f} s)')


def pump_mask_control(work):
    """A Run's output pumps start with the stop signals and the alarm blocked (no window), and the
    main thread's mask is as it was."""
    seen = []
    real = Run.pump

    def pump(stream, sink):
        seen.append(signal.pthread_sigmask(signal.SIG_BLOCK, set()))
        real(stream, sink)
    Run.pump = staticmethod(pump)
    before = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    try:
        run = Run('/bin/true', Fixture(work, 'pump-mask'))
        run.end()
        deadline = time.monotonic() + 5
        while len(seen) < 2 and time.monotonic() < deadline:
            time.sleep(.01)
    finally:
        Run.pump = staticmethod(real)
    after = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    wanted = {*STOPS, signal.SIGALRM}
    check(len(seen) == 2 and all(wanted <= mask for mask in seen) and after == before,
          'control: a run\'s output pumps hold the stop signals and the alarm blocked from their first step, '
          'and the main thread\'s mask is unchanged')


def timed_out_end_control(work):
    """A run whose end() timed out is ended by reap() and let go at once: no longer tracked, its
    pipes closed."""
    run = Run(shutil.which('sleep'), Fixture(work, 'timed-out-end'), args=('300',))
    code = run.end(timeout=.5)
    streams = (run.process.stdin, run.process.stdout, run.process.stderr)
    check(code is None and run.process.returncode is not None and run.process.pid not in TRACKED
          and all(stream.closed for stream in streams),
          'control: a run whose end() timed out is ended and let go at once (not tracked, pipes closed) '
          f'(tracked: {run.process.pid in TRACKED}; closed: {[stream.closed for stream in streams]})')


def stale_leader_control(work):
    """A tracked service leader that the cleanup's zombie collection waits for is marked waited for at
    once (its returncode set), and nothing is sent to its pid or group id afterwards, which by then
    may be another process's."""
    place = work / 'stale-leader'
    place.mkdir()
    leader = track(subprocess.Popen(['/bin/true'], cwd=place, start_new_session=True, **QUIET))
    deadline = time.monotonic() + 10
    while descendants().get(leader.pid) != 'Z' and time.monotonic() < deadline:
        time.sleep(.01)
    zombie = descendants().get(leader.pid) == 'Z'
    sent = []
    real_send, real_killpg, real_kill = signal.pidfd_send_signal, os.killpg, os.kill
    signal.pidfd_send_signal = lambda *args: sent.append(('pidfd_send_signal', *args))
    os.killpg = lambda *args: sent.append(('killpg', *args))
    os.kill = lambda *args: sent.append(('kill', *args))
    try:
        collect(descendants())
        marked = leader.returncode is not None
        group_term(leader)
        reap(leader)
    finally:
        signal.pidfd_send_signal, os.killpg, os.kill = real_send, real_killpg, real_kill
    check(zombie and marked and not sent,
          'control: a tracked leader the zombie collection waits for is marked waited for at once, and '
          f'no signal then goes to its pid or group id (a zombie first: {zombie}; marked: {marked}; sent: {sent})')


def probe_command(place, mode):
    return [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--cleanup-probe', str(place), mode]


def term_control(work):
    """A SIGTERM that arrives during the cleanup waits for it: every descendant (a service group
    and a setsid escapee) is ended, then the test exits 143."""
    place = work / 'cleanup-term'
    place.mkdir()
    with open(place / 'probe.log', 'w') as log:
        probe = track(subprocess.Popen(probe_command(place, 'term'), stdin=subprocess.DEVNULL, stdout=log, stderr=log))
    fds = []
    try:
        pids = [int(pid) for pid in (place / 'pids').read_text().split()] if wait_file(place / 'pids') else []
        fds = [os.pidfd_open(pid) for pid in pids]
        began = wait_file(place / 'cleaning')
        probe.send_signal(signal.SIGTERM)
        probe.wait(60)
        out = (place / 'probe.log').read_text()
        check(began and len(pids) >= 3 and probe.returncode == 143 and (place / 'cleaned').exists()
              and all(exited(fd) for fd in fds),
              'control: a SIGTERM during the cleanup waits for it: every descendant ended, then exit 143 '
              f'(exit {probe.returncode}, {len(pids)} descendants, {sum(exited(fd) for fd in fds)} ended)'
              + ('' if probe.returncode == 143 else f': {out[-500:]}'))
    finally:
        for fd in fds:
            os.close(fd)
        if probe.poll() is None:
            probe.kill()
            probe.wait()


def restore_term_control(work):
    """A SIGTERM that arrives while the restore control's own handlers stand in is not lost: it is
    delivered to the handler restored afterwards, and the test exits 143 without going on."""
    place = work / 'restore-term'
    place.mkdir()
    with open(place / 'probe.log', 'w') as log:
        probe = track(subprocess.Popen(probe_command(place, 'restore'), stdin=subprocess.DEVNULL, stdout=log, stderr=log))
    try:
        inside = wait_file(place / 'restoring')
        probe.send_signal(signal.SIGTERM)
        probe.wait(60)
        went_on = (place / 'went-on').exists()
        check(inside and probe.returncode == 143 and not went_on,
              'control: a SIGTERM while the restore control\'s own handlers stand in is delivered afterwards: '
              f'exit {probe.returncode} (143 wanted), went on: {went_on}'
              + ('' if probe.returncode == 143 else f': {(place / "probe.log").read_text()[-500:]}'))
    finally:
        if probe.poll() is None:
            probe.kill()
            probe.wait()


def stranger_control(work):
    """A process in the run's folder that is not a descendant (here: this test's child, in the
    folder of a probe that runs the cleanup) is not signalled, and is reported: the probe fails
    and names it."""
    place = work / 'cleanup-stranger'
    place.mkdir()
    stranger = track(subprocess.Popen([shutil.which('sleep'), '300'], cwd=place, **QUIET))
    try:
        with open(place / 'probe.log', 'w') as log:
            subprocess.run(probe_command(place, 'stranger'), stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=60)
        out = (place / 'probe.log').read_text()
        named = re.search(rf'^probe: ended=True left=.*\b{stranger.pid} cwd ', out, re.M) is not None
        check(named and stranger.poll() is None,
              'control: a process in the run\'s folder that is not a descendant is not signalled, and is reported '
              f'(named: {named}; still running: {stranger.poll() is None})')
    finally:
        stranger.kill()
        stranger.wait()


def cleanup_probe(folder, mode):
    """--cleanup-probe FOLDER term|stranger|restore: the cleanup in a process of its own, with a
    service group and a setsid escapee as its descendants. term: the cleanup's start waits 1.5 s
    (shielded) for a SIGTERM. Prints what the cleanup found; exits 0 when all ended and nothing was
    left. restore: the restore control under the stop handlers, saying when its own handlers
    stand in ('restoring'); 'went-on' if it was not stopped."""
    if mode == 'restore':
        with stop_signals():
            restore_control(hook=lambda: (folder / 'restoring').write_text(''))
            (folder / 'went-on').write_text('')
        return 0
    subreaper()

    def hook(stage):
        (folder / ('cleaning' if stage == 'started' else 'cleaned')).write_text('')
        if stage == 'started' and mode == 'term':
            time.sleep(1.5)

    with stop_signals():
        try:
            RUNS.append(track(subprocess.Popen(['/bin/sh', '-c', 'sleep 300 & exec sleep 300'], cwd=folder,
                                               start_new_session=True, **QUIET)))
            start_escapee(folder)
            deadline = time.monotonic() + 10
            while len([1 for state in descendants().values() if state not in 'ZX']) < 3 and time.monotonic() < deadline:
                time.sleep(.01)
            live = [str(pid) for pid, state in descendants().items() if state not in 'ZX']
            (folder / 'pids.new').write_text(' '.join(live))
            os.rename(folder / 'pids.new', folder / 'pids')
        finally:
            ended, left = cleanup(folder, hook)
    print(f'probe: ended={ended} left={left}', flush=True)
    return 0 if ended and not left else 1


STATIC_MUTATIONS = (
    ('the unit leaves the channel on standard output', 'unit', "/bin/sh -c 'exec 3>&1 1>/dev/null; exec ", "/bin/sh -c 'exec "),
    ('the presenter keeps descriptor 3 open', 'js', "try { GLib.close(3); } catch", "try { GLib.get_tmp_dir(); } catch"),
    ('the presenter writes to standard output', 'js', 'new OutputStream({fd: channelFd, close_fd: true})',
     'new OutputStream({fd: 1, close_fd: false})'),
    ('the presenter takes the channel after the toolkit loads', 'js',
     "try { GLib.close(3); } catch (_error) { /* nothing was there to close */ }\nconst Gtk = (await import('gi://Gtk?version=4.0')).default;",
     "const Gtk = (await import('gi://Gtk?version=4.0')).default;\ntry { GLib.close(3); } catch (_error) { /* nothing was there to close */ }"),
)


def static_controls(builds):
    """Each descriptor rule of the unit and the presenter broken in a copy of its text: the static
    checks must fail on it."""
    global LEDGER
    texts = {'unit': UNIT.read_text(), 'js': PRESENTER.read_text()}
    for name, which, old, new in STATIC_MUTATIONS:
        applies = texts[which].count(old) == 1
        changed = dict(texts, **{which: texts[which].replace(old, new)})
        kept, LEDGER = LEDGER, Ledger(quiet=True)
        try:
            if applies:
                static_checks(builds, js=changed['js'], unit=changed['unit'])
        except Caught:
            pass
        finally:
            mutant, LEDGER = LEDGER, kept
        check(applies and mutant.failed, f'control: {name} (a mutant of the {which}) fails the static checks '
              f'({"caught by: " + mutant.failed[0] if mutant.failed else "NOT caught" if applies else "did NOT apply"})')


def static_checks(builds, js=None, unit=None):
    product, test = (Path(builds[k]).read_bytes() for k in ('product', 'test'))
    check(b'WAY_FIRSTBOOT_TEST' not in product and b'WAY_FIRSTBOOT_TEST' in test,
          'static: the fixture paths exist in the test build only')
    source = SOURCE.read_text()
    js = PRESENTER.read_text() if js is None else js
    unit = UNIT.read_text() if unit is None else unit
    parse = source[source.index('fn parse_screen'):source.index('// ---- Provisioning')]
    codes = set(re.findall(r'Err\("([a-z-]+)"\)', parse))
    table = js[js.index('const REFUSED = {'):js.index('};', js.index('const REFUSED = {'))]
    named = set(re.findall(r"^\s*'?([a-z-]+)'?:", table, re.M))
    check(codes | {'limit', 'oversize'} == named and len(codes) == 7 and 'Err(_) if screen.requests >= MAX_REQUESTS' in source and
          'const MAX_REQUESTS: u32 = 10;' in source and "reply === 'REFUSED limit'" in js,
          f'static: the screen has a message for every refusal ({sorted(codes)}) and for the request bound (10)')
    check(all(f"reply === '{word}'" in js for word in ('DONE', 'ELSEWHERE', 'FAILED')),
          'static: the screen handles DONE, ELSEWHERE and FAILED')
    check("const READY = 'WAYSETUP1 ready';" in js and 'const READY: &str = "WAYSETUP1 ready\\n";' in source,
          'static: one greeting on both sides')
    check("const REPLY = '/run/way-firstboot-reply/reply';" in js and 'const REPLIES: &str = "/run/way-firstboot-reply";' in source,
          'static: one reply file on both sides')
    first = js[:js.index("await import('gi://Gtk")]
    check('list.append(3);' in first and 'channelFd = list.get(0);' in first and 'GLib.close(3)' in first and
          'new OutputStream({fd: channelFd, close_fd: true})' in js and 'fd: 1' not in js and
          'SocketClient' not in js and 'UnixSocketAddress' not in js,
          'static: the presenter\'s first step takes descriptor 3 onto its own close-on-exec copy and closes 3; '
          'it writes only there and opens no socket')
    check('StandardOutput=file:/run/way-firstboot/screen.sock' in unit and 'at("/run/way-firstboot")' in source and
          'from_mode(0o700)' in source and 'from_mode(0o600)' in source,
          'static: the service manager connects the screen\'s standard output to the root-only socket')
    toggles = re.findall(r'new Gtk\.ToggleButton\(\{[^}]*\}\)', js)
    check(len(toggles) == 2 and all('active: false' in t for t in toggles) and 'active: true' not in js and
          'set_active(' not in js, 'static: no choice on the screen starts chosen or is chosen for the person')
    check("['SETUP', field(password.get_text()), field(repeat.get_text()), ai.value(), agents.value()," in js,
          'static: the screen sends the words, in the service\'s field order')
    check(js.count('entry.set_text(\'\')') == 2, 'static: the screen clears the password fields after sending and at the end')
    keys = lambda text: {line for line in text.splitlines() if re.match(
        r'(NoNewPrivileges|UMask|PrivateNetwork|PrivateTmp|PrivateIPC|ProtectHome|ProtectSystem|'
        r'RestrictAddressFamilies|ProtectKernelTunables|ProtectKernelModules|ProtectControlGroups|'
        r'CapabilityBoundingSet|User|PAMName|RuntimeDirectoryMode|StandardInput|TTYReset|TTYVHangup)=', line)}
    check(keys(unit) == keys(SAK_KIOSK.read_text()), 'static: the setup screen has the trusted kiosk\'s account and sandbox')
    starts = [line for line in unit.splitlines() if line.startswith('ExecStart')]
    sak_starts = [line for line in SAK_KIOSK.read_text().splitlines() if line.startswith('ExecStart')]
    check(starts[0] == sak_starts[0] and not any('=+' in line or '=!' in line for line in starts),
          'static: the same no-Xwayland gate, no privileged start step')
    check(re.search(r"^ExecStart=/usr/lib/way-w1/way-launch ordinary /bin/sh -c 'exec 3>&1 1>/dev/null; exec "
                    r"/usr/bin/env LD_PRELOAD=\S+ .* /usr/bin/cage -- /usr/bin/gjs -m /usr/lib/way-image/firstboot-screen\.js'$",
                    unit, re.M) is not None,
          'static: the start moves the channel off standard output; Cage (no -s: no VT switching) runs only the '
          'presenter, under way-launch ordinary')
    check('ConditionPathExists=!/etc/way/setup' in unit and 'TTYPath=/dev/tty1' in unit,
          'static: the unit cannot start once the record exists; it owns VT 1')
    check(not re.search(r'^(Conflicts|Wants|Requires|BindsTo|Requisite)=', unit, re.M) and '[Install]' not in unit,
          'static: no job of the queued login manager or getty is replaced, and nothing enables the unit')
    root = (ROOT / 'image/debian/root.sh').read_text()
    check('install -m 644 guest/firstboot-screen.js /usr/lib/way-image/firstboot-screen.js' in root,
          'static: the image installs the presenter where the unit runs it')
    enable = root[root.index('systemctl enable way-firstboot.service'):]
    enable = enable[:enable.index('\n', enable.index('way-ai-setup.socket'))]
    check('way-firstboot-screen' not in enable, 'static: the image does not enable the setup screen')
    kiosk = (ROOT / 'desktop/prompt/kiosk-session').read_text()
    check('SETUP_UNIT=way-firstboot-screen' in kiosk and kiosk.count('for unit in $(units_in ') == 4 and
          'for unit in $UNITS; do' in kiosk, 'static: kiosk-session judges the setup screen like the two kiosks where it is installed')
    control = (ROOT / 'desktop/prompt/session-control').read_text()
    attention = control[control.index('attention)\n'):control.index('    stale=0')]
    check('systemctl is-active --quiet way-firstboot-screen.service' in attention and
          'activate "$setup"' in attention and '[ ! -e /etc/way/setup ]' in attention,
          'static: the attention key during first boot brings back the setup screen')
    # The service manager's PAM session process, (sd-pam), keeps the unit's original standard output
    # (the channel) for the session's life (a guest walk of the image found it beside Cage and the
    # presenter, and nothing else). Its copy is out of the kiosk account's reach only while the unit
    # has no capabilities and the image keeps Yama's ptrace scope at 2; both documents say so.
    exposure = (ROOT / 'image/guest/99-way-kernel-exposure.conf').read_text()
    documents = [(ROOT / path).read_text() for path in ('docs/interfaces/way-image.md', 'docs/SECURITY-MODEL.md')]
    check('PAMName=way-prompt' in unit.splitlines() and 'CapabilityBoundingSet=' in unit.splitlines() and
          re.search(r'^kernel\.yama\.ptrace_scope = 2$', exposure, re.M) is not None and
          all('`(sd-pam)`' in text and 'trusted base' in text for text in documents),
          'static: the PAM session process\'s copy of the channel stays out of the kiosk account\'s reach '
          '(no capabilities, ptrace scope 2), and both documents name it in the trusted base')


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--cleanup-probe':
        return cleanup_probe(Path(sys.argv[2]), sys.argv[3])
    if len(sys.argv) > 2:
        print(__doc__)
        return 2
    scratch = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH') or ROOT / 'local/tmp')
    scratch.mkdir(parents=True, exist_ok=True)
    work = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(tempfile.mkdtemp(prefix='fbt-', dir=scratch))
    work.mkdir(parents=True, exist_ok=True)
    # Every descendant is this test's to end, also one that leaves its group and folder; a SIGTERM or
    # SIGINT (a suite's timeout) ends the test through the cleanup, which it cannot interrupt.
    subreaper()
    with stop_signals():
        try:
            builds = build(work)
            run_cases(builds['test'], work)
            static_checks(builds)
            static_controls(builds)
            mutation_controls(work)
            reaping_controls(work)
        finally:
            ended, left = cleanup(work)
    check(ended, 'self-check: every descendant of the test is ended')
    check(not TRACKED, 'self-check: every child the test kept was waited for and let go (pipes closed)'
          + (f' (still kept: {sorted(TRACKED)})' if TRACKED else ''))
    check(not left, 'self-check: no process whose program or working folder is under this run\'s folder '
          'is left after the test' + (f' (left, not this test\'s, so not signalled: {left})' if left else ''))
    print(f'firstboot_test: {len(LEDGER.passed)} checks passed, {len(LEDGER.failed)} failed (work: {work})')
    if not LEDGER.failed and len(sys.argv) == 1:
        shutil.rmtree(work)
    return 1 if LEDGER.failed else 0


CASES = (case_serial_only, case_serial_second_user, case_screen, case_screen_wins_mid_serial, case_serial_wins,
         case_peer_refused, case_channel, case_presenter_child, case_channel_closed, case_oversized, case_split, case_failures,
         case_interrupted, case_interruptions, case_leftovers, case_evidence, case_request_bound, case_later_mismatch,
         case_creation_races,
         case_record_lost, case_stop, case_record, case_not_root, case_console_end, case_screen_unavailable)


if __name__ == '__main__':
    sys.exit(main())
