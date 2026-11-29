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

Stood in (recording scripts under the fixture's bin/): id, useradd, userdel, chpasswd, chage,
usermod, stty, systemctl and plymouth; this test process connects as the screen. What they
cannot prove, and the guest walk must: that the accounts, passwords and groups really exist,
that systemd connects the presenter's standard output to the socket as root (StandardOutput=
file: on a socket) and reports the main process as here, that it starts and stops the screen,
that Cage and gjs draw it on VT 1 under the kiosk account, that the folders' owners are root and
way-prompt (chown runs only in the product build, as root), and that the presenter (gjs, absent
on the host) behaves as its static rules here say.
"""
import os
from pathlib import Path
import re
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


LEDGER = Ledger()

RULE = 'Use 12–128 printable characters, without spaces or colons, and repeat them exactly.'
NAME_RULE = 'Use an unused name of 1–32 lowercase letters, digits, _ or -, beginning with a letter.'
CHOOSE = 'Choose a password for {} (12+ characters): '
AI_Q = 'Enable AI questions when a provider is configured? [yes/no]: '
AGENTS_Q = 'Enable agent automation? [yes/no]: '
SECOND_Q = 'Add a second local user now? [yes/no]: '
NO_DEFAULT = 'Please type yes or no; there is no default.\n'
BANNER = ('=== Way test image first-boot setup ===\n'
          'Create the local login wayuser. No password is supplied with this image.\n'
          'AI is not configured. Questions are unavailable until you set up a provider with way-ai-setup set.\n')
SCREEN_ON = "The same questions are on the VM's screen. Answer them there or here; the first complete answers are kept.\n"
SCREEN_OFF = 'The setup screen is unavailable. Answer here.\n'
DONE_LINE = 'Way setup complete. Your choices are stored. Log in as wayuser.\n'
P1, P2 = 'first-Secret-1', 'second-Secret2'

# The stand-ins keep the accounts (users/<name> holds its uid), the desktop group's members
# (etc/group), the setup screen's main process (unit-mainpid) and the state the service manager
# reports for it (screen-state), and log every call; fail/<name> makes one fail, hang-state makes
# the state query hang.
PRELUDE = r'''r=$WAY_FIRSTBOOT_TEST_ROOT
member() { sed -i "/^way-prompt-desktop:/ { s/:\$/:$1/; t; s/\$/,$1/ }" "$r/etc/group"; }
unmember() { sed -i "/^way-prompt-desktop:/ { s/\([:,]\)$1,/\1/; s/:$1\$/:/; s/,$1\$// }" "$r/etc/group"; }
'''
STANDINS = {
    'id': ('case "$1" in\n-u) if [ $# = 1 ]; then cat "$r/uid"; else [ -e "$r/users/$2" ] && cat "$r/users/$2"; fi ;;\n'
           '*) [ -e "$r/users/$1" ] ;;\nesac'),
    'useradd': ('uid=1999 prev=; for a; do [ "$prev" != --uid ] || uid=$a; prev=$a; n=$a; done\n'
                '[ ! -e "$r/fail/useradd" ] || exit 1; printf "%s\\n" "$uid" > "$r/users/$n"\n'
                'case " $* " in *way-prompt-desktop*) member "$n" ;; esac'),
    'userdel': 'for a; do n=$a; done; [ ! -e "$r/fail/userdel" ] || exit 1; rm -f "$r/users/$n"; unmember "$n"',
    'chpasswd': 'IFS= read -r line; printf "%s\\n" "$line" >> "$r/passwords"; [ ! -e "$r/fail/chpasswd" ]',
    'chage': '[ ! -e "$r/fail/chage" ]',
    'usermod': '[ ! -e "$r/fail/usermod" ] || exit 1; member "$4"',
    'stty': ':',
    'systemctl': ('case "$1 $3" in\n'
                  '"show MainPID") cat "$r/unit-mainpid" ;;\n'
                  '"show ActiveState") [ ! -e "$r/hang-state" ] || sleep 5; [ ! -e "$r/fail/show-state" ] || exit 1; cat "$r/screen-state" ;;\n'
                  'stop*) [ ! -e "$r/etc/way/setup" ] || echo "stop saw the record" >> "$r/log"; [ ! -e "$r/fail/stop" ] ;;\n'
                  '*) [ ! -e "$r/fail/$1" ] ;;\nesac'),
    'plymouth': ':',
}
HEAD = 'way-setup-pending 1\n'
STEPS = ('marker', 'owner-account', 'owner-password', 'second-account', 'second-password', 'second-expiry',
         'second-group', 'record-staged', 'screen-stopped', 'record')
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
    return subprocess.run([str(ROOT / 'tools/toolroot-bin/rustc'), '--edition=2024', '-D', 'warnings', *cfg,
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
        (self.root / 'uid').write_text('0\n')
        (self.root / 'etc/passwd').write_text('root:x:0:0:root:/root:/bin/sh\n'
                                              'way-prompt:x:61200:61200::/nonexistent:/usr/sbin/nologin\n')
        (self.root / 'etc/group').write_text('root:x:0:\nadm:x:4:\nway-prompt-desktop:x:1001:\n')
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

    def pending(self):
        path = self.root / 'etc/way/setup.pending'
        return path.read_text() if path.exists() else None

    def started(self):
        return any(line.startswith('systemctl') for line in self.log())

    def removed(self):
        return [line.split()[-1] for line in self.log() if line.startswith('userdel')]


class Run:
    """The service, its standard input a pipe standing for the serial console."""
    def __init__(self, binary, fixture, peer=None, args=(), kill=None):
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'WAY_FIRSTBOOT_TEST_ROOT': str(fixture.root),
               'WAY_FIRSTBOOT_TEST_PEER_UID': str(os.getuid() if peer is None else peer)}
        if kill:
            env['WAY_FIRSTBOOT_TEST_KILL'] = kill
        self.process = subprocess.Popen([str(binary), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, env=env, cwd=fixture.root)
        self.out, self.err, self.cursor = bytearray(), bytearray(), 0
        for stream, sink in ((self.process.stdout, self.out), (self.process.stderr, self.err)):
            threading.Thread(target=self.pump, args=(stream, sink), daemon=True).start()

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
            self.process.kill()
            self.process.wait()
            return None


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
    run = Run(binary, f)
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
    replies = [(client.ask(request), code) for request, code in refusals]
    check(all(reply == f'REFUSED {code}\n'.encode() for reply, code in replies),
          f'screen: {len(refusals)} malformed or rule-breaking requests are each refused by rule: '
          + ', '.join(sorted({code for _, code in refusals})))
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
    check(client.ask('x' * 5000) == b'REFUSED protocol\n', 'oversized: a request past 4096 bytes is refused')
    check(client.ask(setup(), timeout=1.5) == b'', 'oversized: and the screen is dropped')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0 and f.record() == 'recorded=1\nai=disabled\nagents=disabled\n',
          'oversized: the serial console completes setup')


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
    check(b'Way setup incomplete: password was not stored' in run.err, 'failure on the screen: the reason on the console')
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
        check(rc == -9 and (f.record() is not None) == done and f.pending() == HEAD + 'wayuser 1000\nsecond 1002\n',
              f'interrupted at {step}: killed with the marker (each account and its uid) in place, '
              f'{"the record committed" if done else "no record"}')
        made = f.users()
        (f.root / 'log').unlink(missing_ok=True)
        again = Run(binary, f)
        if done:
            check(again.end() == 0 and again.text() == 'Way setup already complete.\n' and f.pending() is None and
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
    run = Run(binary_under_test(), f)
    rc = run.end()
    check(rc == 1 and why.encode() in run.err and CHOOSE.format('wayuser') not in run.text() and
          not f.removed() and not f.started() and f.users() == users,
          f'{what}: startup refused ({why}), every account kept, no question, nothing started')
    return run


def case_leftovers(binary, work):
    f = Fixture(work, 'leftovers')
    f.plant('wayuser', 1000)
    f.plant('olduser', 1003)
    run = refused_start(f, 'accounts without a record or marker', 'accounts of a setup exist without a setup record (wayuser, olduser)')
    check(REFUSAL.encode() in run.err and b'docs/preview-recovery.md' in run.err,
          'accounts without a record or marker: the refusal names the recovery')
    g = Fixture(work, 'marker-other')
    g.plant('wayuser', 1000)
    (g.root / 'etc/way/setup.pending').write_text(HEAD + 'wayuser 1005\n')
    refused_start(g, 'a marker from another attempt (the account has another uid)', 'was not made by the interrupted setup')
    check(g.pending() == HEAD + 'wayuser 1005\n', 'a marker from another attempt: the marker is kept too')
    for index, text in enumerate(('wayuser 1000\n', HEAD + 'Bad Name 1000\n', HEAD + 'wayuser 70000\n', HEAD,
                                  HEAD + 'wayuser 1000', HEAD + 'wayuser\n')):
        h = Fixture(work, f'marker-bad-{index}')
        h.plant('wayuser', 1000)
        (h.root / 'etc/way/setup.pending').write_text(text)
        refused_start(h, f'an unreadable marker {text!r}', 'an unreadable setup marker')
    k = Fixture(work, 'userdel-fails')
    k.plant('wayuser', 1000)
    (k.root / 'etc/way/setup.pending').write_text(HEAD + 'wayuser 1000\n')
    k.fail('userdel')
    run = Run(binary, k)
    check(run.end() == 1 and CHOOSE.format('wayuser') not in run.text() and k.users() == ['wayuser'] and
          k.pending() is not None, 'a removal that fails: startup refused before any question, the marker kept')
    m = Fixture(work, 'marker-absent')
    (m.root / 'etc/way/setup.pending').write_text(HEAD + 'wayuser 1000\nsecond 1002\n')
    run = Run(binary, m)
    check(run.wait(CHOOSE.format('wayuser')) and m.pending() is None and not m.removed(),
          'a marker whose accounts were never made: it is removed and the questions are asked')
    run.close()
    run.end()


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
    check(run.end() == 0 and run.text() == 'Way setup already complete.\n' and not f.started(),
          'record: a valid record skips setup and never starts the screen')
    (f.root / 'etc/way/setup.pending').write_text(HEAD + 'wayuser 1000\n')
    f.plant('wayuser', 1000)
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
    ('no connector uid check', 'if uid != self.peer { return Ok(Peer::Refused(format!("uid {uid}"))); }',
     'if uid != self.peer && uid == u32::MAX { return Ok(Peer::Refused(format!("uid {uid}"))); }'),
    ('a start step taken for the screen', 'Ok(if main != 0 && pid == main { Peer::Screen } else { Peer::Step })',
     'Ok(if main != 0 || pid == main { Peer::Screen } else { Peer::Step })'),
    ('the socket left open after the screen connects', '            self.listener = None;\n            unlisten();\n',
     '            self.listener.as_ref().map(|_| ());\n'),
    ('a default answer', '"yes" => Some(true), "no" => Some(false), _ => None', '"yes" => Some(true), _ => Some(false)'),
    ('the owner\'s name as a second account', 'if !valid_user(user) || user == OWNER { return Ok(false); }',
     'if !valid_user(user) { return Ok(false); }'),
    ('no recovery before the questions', '    recover()?;\n    setup()',
     '    if std::env::args().len() > 9 { recover()?; }\n    setup()'),
    ('accounts without a record not refused', '    if !kept.is_empty() {\n',
     '    if !kept.is_empty() && kept.is_empty() {\n'),
    ('a marker account removed whatever its uid', 'Some(found) if found == *uid => {',
     'Some(found) if found == *uid || found != *uid => {'),
    ('an unreadable record taken for a missing one', 'Err(e) if e.kind() == io::ErrorKind::NotFound => None,',
     'Err(e) if e.kind() == io::ErrorKind::NotFound || e.kind() != io::ErrorKind::NotFound => None,'),
    ('any state taken for a stop', 'Ok((true, state)) if state == "inactive\\n" || state == "failed\\n" => Ok(()),',
     'Ok((true, state)) if !state.is_empty() || state.is_empty() => Ok(()),'),
    ('a failed state query taken for a stop',
     '        Ok((_, state)) => Err(io::Error::other(format!("the setup screen\'s stop is not confirmed (state {:?})", state.trim_end()))),',
     '        Ok((false, _)) => Ok(()),\n        Ok((_, state)) => Err(io::Error::other(format!("the setup screen\'s stop is not confirmed (state {:?})", state.trim_end()))),'),
    ('an unanswered state query taken for a stop',
     '        Err(error) => Err(io::Error::other(format!("the setup screen\'s stop is not confirmed: {error}"))),\n    }\n}',
     '        Err(_) => Ok(()),\n    }\n}'),
    ('a failed stop ignored', 'Ok((false, _)) => return Err(io::Error::other("the setup screen did not stop")),',
     'Ok((false, _)) => (),'),
    ('the record before the screen stops', '    finish()?;\n    checkpoint("screen-stopped");\n    commit(&staged, "/etc/way/setup")?;',
     '    commit(&staged, "/etc/way/setup")?;\n    finish()?;\n    checkpoint("screen-stopped");'),
)

BINARY = []


def binary_under_test():
    return BINARY[-1]


def run_cases(binary, work):
    BINARY.append(binary)
    try:
        for case in CASES:
            try:
                case(binary, work)
            except Exception as error:  # a case that breaks is a failure of that case, not of the run
                check(False, f'{case.__name__}: {type(error).__name__}: {error}')
    finally:
        BINARY.pop()


def mutation_controls(work):
    """Each rule broken on purpose in a copy of the source: the copy must compile and the cases
    must fail on it."""
    global LEDGER
    text = SOURCE.read_text()
    for index, (name, old, new) in enumerate(MUTATIONS):
        place = work / f'mutant-{index}'
        place.mkdir()
        applies = text.count(old) == 1
        source = place / 'firstboot.rs'
        source.write_text(text.replace(old, new))
        built = applies and compile_one(source, ['--cfg', 'way_firstboot_test'], place / 'way-firstboot-test')
        kept, LEDGER = LEDGER, Ledger(quiet=True)
        try:
            if built:
                run_cases(place / 'way-firstboot-test', place)
        except Caught:
            pass
        finally:
            mutant, LEDGER = LEDGER, kept
        check(built and mutant.failed, f'control: {name} (a mutant of the source) fails the cases '
              f'({"caught by: " + mutant.failed[0] if mutant.failed else "NOT caught" if built else "did NOT apply or build"})')


def static_checks(builds):
    product, test = (Path(builds[k]).read_bytes() for k in ('product', 'test'))
    check(b'WAY_FIRSTBOOT_TEST' not in product and b'WAY_FIRSTBOOT_TEST' in test,
          'static: the fixture paths exist in the test build only')
    source = SOURCE.read_text()
    js = PRESENTER.read_text()
    unit = UNIT.read_text()
    parse = source[source.index('fn parse_screen'):source.index('// ---- Provisioning')]
    codes = set(re.findall(r'Err\("([a-z-]+)"\)', parse))
    table = js[js.index('const REFUSED = {'):js.index('};', js.index('const REFUSED = {'))]
    named = set(re.findall(r"^\s*'?([a-z-]+)'?:", table, re.M))
    check(codes == named and len(codes) == 7, f'static: the screen has a message for every refusal ({sorted(codes)})')
    check(all(f"reply === '{word}'" in js for word in ('DONE', 'ELSEWHERE', 'FAILED')),
          'static: the screen handles DONE, ELSEWHERE and FAILED')
    check("const READY = 'WAYSETUP1 ready';" in js and 'const READY: &str = "WAYSETUP1 ready\\n";' in source,
          'static: one greeting on both sides')
    check("const REPLY = '/run/way-firstboot-reply/reply';" in js and 'const REPLIES: &str = "/run/way-firstboot-reply";' in source,
          'static: one reply file on both sides')
    check("new Gio.UnixOutputStream({fd: 1, close_fd: false})" in js and 'SocketClient' not in js and
          'UnixSocketAddress' not in js, 'static: the screen writes only to the standard output it was given; it opens no socket')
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
    check(re.search(r'^ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/bin/env LD_PRELOAD=\S+ .* /usr/bin/cage -- '
                    r'/usr/bin/gjs -m /usr/lib/way-image/firstboot-screen\.js$', unit, re.M) is not None,
          'static: Cage (no -s: no VT switching) runs only the presenter, under way-launch ordinary')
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


def main():
    if len(sys.argv) > 2:
        print(__doc__)
        return 2
    scratch = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH') or ROOT / 'local/tmp')
    scratch.mkdir(parents=True, exist_ok=True)
    work = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(tempfile.mkdtemp(prefix='fbt-', dir=scratch))
    work.mkdir(parents=True, exist_ok=True)
    builds = build(work)
    run_cases(builds['test'], work)
    static_checks(builds)
    mutation_controls(work)
    print(f'firstboot_test: {len(LEDGER.passed)} checks passed, {len(LEDGER.failed)} failed (work: {work})')
    if not LEDGER.failed and len(sys.argv) == 1:
        shutil.rmtree(work)
    return 1 if LEDGER.failed else 0


CASES = (case_serial_only, case_serial_second_user, case_screen, case_screen_wins_mid_serial, case_serial_wins,
         case_peer_refused, case_channel, case_oversized, case_failures, case_interrupted, case_interruptions,
         case_leftovers, case_record_lost, case_stop, case_record, case_not_root, case_console_end,
         case_screen_unavailable)


if __name__ == '__main__':
    sys.exit(main())
