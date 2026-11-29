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
and programs taken relative to its working directory, a fixture root, the expected peer uid, and
no two-second hold), the poll loop
over a pipe standing for the serial console and a real UNIX socket, the peer-uid check
(SO_PEERCRED of the connecting process), the request bounds, the record's atomic write, the
socket folder's modes and removal.

Stood in (recording scripts under the fixture's bin/): id, useradd, userdel, chpasswd, chage,
usermod, stty, systemctl and plymouth. What they cannot prove, and the guest walk must: that the
accounts, password and groups really exist, that systemd starts and stops the screen, that Cage
and gjs draw it on VT 1 under the kiosk account, that the file owner and group are root and
way-prompt (chown runs only in the product build, as root), that the kiosk account's peer uid is
61200, and that the presenter (gjs, absent on the host) behaves as its static rules here say.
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
FAILURES = []
PASSED = []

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

STANDINS = {
    'id': 'case "$1" in -u) cat "$r/uid" ;; *) [ -e "$r/users/$1" ] ;; esac',
    'useradd': 'for a; do n=$a; done; [ ! -e "$r/fail/useradd" ] || exit 1; : > "$r/users/$n"',
    'userdel': 'for a; do n=$a; done; rm -f "$r/users/$n"',
    'chpasswd': 'IFS= read -r line; printf "%s\\n" "$line" >> "$r/passwords"; [ ! -e "$r/fail/chpasswd" ]',
    'chage': '[ ! -e "$r/fail/chage" ]',
    'usermod': '[ ! -e "$r/fail/usermod" ]',
    'stty': ':',
    'systemctl': '[ ! -e "$r/fail/$1" ]',
    'plymouth': ':',
}


def check(condition, what):
    (PASSED if condition else FAILURES).append(what)
    print(('PASS ' if condition else 'FAIL ') + what, flush=True)


def build(work):
    """The product and test builds, by the selected tool root's rustc (its wrapper in
    tools/toolroot-bin, never the machine's), with the edition and warnings image/programs.sh gives."""
    out = {}
    for name, cfg in (('product', []), ('test', ['--cfg', 'way_firstboot_test'])):
        out[name] = work / f'way-firstboot-{name}'
        subprocess.run([str(ROOT / 'tools/toolroot-bin/rustc'), '--edition=2024', '-D', 'warnings', *cfg,
                        str(SOURCE), '-o', str(out[name])], check=True)
    return out


class Fixture:
    def __init__(self, work, name, accounts=None):
        self.root = work / name
        for sub in ('bin', 'users', 'fail', 'etc/way', 'etc/way-prompt', 'run'):
            (self.root / sub).mkdir(parents=True)
        (self.root / 'etc/way/image-version').write_text('1\n')
        (self.root / 'uid').write_text('0\n')
        (self.root / 'etc/passwd').write_text(accounts if accounts is not None else
            'root:x:0:0:root:/root:/bin/sh\nway-prompt:x:61200:61200::/nonexistent:/usr/sbin/nologin\n')
        for tool, body in STANDINS.items():
            path = self.root / 'bin' / tool
            path.write_text('#!/bin/sh\nr=$WAY_FIRSTBOOT_TEST_ROOT\n'
                            f'printf "%s\\n" "{tool} $*" >> "$r/log"\n{body}\n')
            path.chmod(0o755)
        self.socket = self.root / 'run/way-firstboot/screen.sock'

    def fail(self, what):
        (self.root / 'fail' / what).write_text('')

    def log(self):
        path = self.root / 'log'
        return path.read_text().splitlines() if path.exists() else []

    def record(self):
        path = self.root / 'etc/way/setup'
        return path.read_text() if path.exists() else None

    def passwords(self):
        path = self.root / 'passwords'
        return path.read_text().splitlines() if path.exists() else []


class Run:
    """The service, its standard input a pipe standing for the serial console."""
    def __init__(self, binary, fixture, peer=None, args=()):
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'WAY_FIRSTBOOT_TEST_ROOT': str(fixture.root),
               'WAY_FIRSTBOOT_TEST_PEER_UID': str(os.getuid() if peer is None else peer)}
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


class Client:
    def __init__(self, fixture, timeout=10):
        deadline = time.monotonic() + timeout
        while not fixture.socket.exists():
            if time.monotonic() > deadline:
                raise AssertionError('the setup socket did not appear')
            time.sleep(.01)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        # By its name relative to its folder: a fixture's whole path can exceed an address.
        here = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.chdir(fixture.socket.parent)
            self.sock.connect(fixture.socket.name)
        finally:
            os.fchdir(here)
            os.close(here)
        self.file = self.sock.makefile('rb')

    def line(self):
        try:
            return self.file.readline()
        except (TimeoutError, ConnectionResetError):
            return b''

    def ask(self, request):
        self.sock.sendall(request if isinstance(request, bytes) else request.encode())
        return self.line()

    def close(self):
        self.file.close()
        self.sock.close()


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
    check('useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash wayuser' in log,
          'serial only: the owner account as before')
    check(log.index('stty -echo') < log.index('stty echo') < log.index(
        'useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash wayuser'),
          'serial only: no echo while passwords are typed, echo back before provisioning')
    check('systemctl stop way-firstboot-screen.service' not in log, 'serial only: no screen to stop')
    check(not (f.root / 'run/way-firstboot').exists(), 'serial only: no socket folder is left')


def case_serial_second_user(binary, work):
    f = Fixture(work, 'serial-second')
    (f.root / 'users/taken').write_text('')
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
    owner = log.index('useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash wayuser')
    check(owner < log.index('useradd --create-home --shell /bin/bash second') < log.index('chage -d 0 second') <
          log.index('usermod -a -G way-prompt-desktop second'),
          'serial second user: owner, then the second account with an expired password and the group')
    check(log.index('systemctl start --no-block way-firstboot-screen.service') <
          log.index('systemctl stop way-firstboot-screen.service'), 'serial second user: the screen is started and stopped')


def case_screen(binary, work):
    f = Fixture(work, 'screen')
    (f.root / 'users/taken').write_text('')
    run = Run(binary, f)
    client = Client(f)
    check(client.line() == b'WAYSETUP1 ready\n', 'screen: the service greets the kiosk account')
    folder, sock = os.stat(f.root / 'run/way-firstboot'), os.stat(f.socket)
    check(stat.S_IMODE(folder.st_mode) == 0o710 and stat.S_IMODE(sock.st_mode) == 0o660 and
          stat.S_ISSOCK(sock.st_mode), 'screen: folder 0710 and socket 0660 (owner and group: guest)')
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
    check(f.log()[-1] == 'systemctl stop way-firstboot-screen.service', 'screen: the screen is stopped last')
    check(not (f.root / 'run/way-firstboot').exists(), 'screen: the socket and its folder are removed')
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
        'useradd --create-home --user-group --groups adm,way-prompt-desktop --shell /bin/bash wayuser'),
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
    check(client.line() == b'', 'peer: a connection from another uid is closed without a greeting')
    deadline = time.monotonic() + 5
    while b'refused a screen connection (uid' not in run.err and time.monotonic() < deadline:
        time.sleep(.01)
    check(b'refused a screen connection (uid' in run.err, 'peer: the refusal is logged')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0 and f.record() == 'recorded=1\nai=disabled\nagents=disabled\n',
          'peer: the serial console still completes setup')


def case_one_screen(binary, work):
    f = Fixture(work, 'one-screen')
    run = Run(binary, f)
    first = Client(f)
    check(first.line() == b'WAYSETUP1 ready\n', 'one screen: the first connection is greeted')
    second = Client(f)
    check(second.line() == b'', 'one screen: a second connection is closed while one is open')
    check(first.ask(setup()) == b'DONE\n' and run.end() == 0, 'one screen: the first still completes setup')


def case_oversized(binary, work):
    f = Fixture(work, 'oversized')
    run = Run(binary, f)
    client = Client(f)
    client.line()
    check(client.ask('x' * 5000) == b'REFUSED protocol\n' and client.line() == b'',
          'oversized: a request past 4096 bytes is refused and its connection closed')
    again = Client(f)
    check(again.line() == b'WAYSETUP1 ready\n', 'oversized: the screen may connect again')
    check(again.ask(setup()) == b'DONE\n' and run.end() == 0, 'oversized: and complete setup')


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
    check(DONE_LINE not in run.text(), 'failure on the screen: no completion line')
    g = Fixture(work, 'fail-serial')
    g.fail('useradd')
    run = Run(binary, g)
    serial_owner(run)
    for line in ('yes', 'yes', 'no'):
        run.send(line)
    rc = run.end()
    check(rc == 1 and g.record() is None, 'failure on the console: the service fails without a record')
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
    check(f.record() is None and not (f.root / 'etc/way/setup.new').exists() and not f.passwords(),
          'interrupted: no record, no password, no account before the answers are complete')
    (f.root / 'users/wayuser').write_text('')  # as an interrupted earlier version could leave it
    (f.root / 'log').unlink()
    again = Run(binary, f)
    check(again.wait(BANNER + SCREEN_ON + CHOOSE.format('wayuser')), 'interrupted: the next boot asks from the start')
    client = Client(f)
    client.line()
    check(client.ask(setup(second='yes', name='wayuser', pw2=P2)) == b'REFUSED name\n',
          'interrupted: the owner\'s name is never a second account')
    check(client.ask(setup()) == b'DONE\n' and again.end() == 0, 'interrupted: setup completes on the rerun')
    log = f.log()
    check(not any(line.endswith(' wayuser') and line.startswith('useradd') for line in log) and
          f.passwords() == [f'wayuser:{P1}'], 'interrupted: an existing owner account gets the new password')


def case_record(binary, work):
    f = Fixture(work, 'record')
    (f.root / 'etc/way/setup').write_text('recorded=1\nai=enabled\nagents=disabled\n')
    run = Run(binary, f)
    check(run.end() == 0 and run.text() == 'Way setup already complete.\n' and
          not any(line.startswith('systemctl') for line in f.log()),
          'record: a valid record skips setup and never starts the screen')
    (f.root / 'etc/way/setup').write_text('recorded=1\nai=maybe\nagents=disabled\n')
    run = Run(binary, f)
    check(run.end() == 1 and b'invalid setup record; refusing startup' in run.err and
          not any(line.startswith('systemctl') for line in f.log()), 'record: an invalid record refuses startup')
    (f.root / 'etc/way/setup').unlink()
    run = Run(binary, f, args=('--add-user', 'second'))
    check(run.end() == 1 and b'setup is incomplete' in run.err and
          not any(line.startswith('systemctl') for line in f.log()),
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
    check(run.end() == 1 and not any(line.startswith('systemctl') for line in g.log()),
          'not the image: refused before anything starts')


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
    f = Fixture(work, 'ambiguous', accounts='way-prompt:x:61200:61200::/:/bin/false\nway-prompt:x:1:1::/:/bin/false\n')
    run = Run(binary, f)
    check(run.wait(SCREEN_OFF), 'screen unavailable: two kiosk account entries give no screen')
    check(not any(line.startswith('systemctl') for line in f.log()), 'screen unavailable: nothing is started')
    serial_owner(run)
    for line in ('no', 'no', 'no'):
        run.send(line)
    check(run.end() == 0, 'screen unavailable: the serial console completes setup')
    g = Fixture(work, 'symlink')
    (g.root / 'elsewhere').mkdir()
    (g.root / 'run/way-firstboot').symlink_to(g.root / 'elsewhere')
    run = Run(binary, g)
    check(run.wait(SCREEN_OFF), 'screen unavailable: a socket folder that is a link is refused')
    run.close()
    run.end()
    check(not list((g.root / 'elsewhere').iterdir()), 'screen unavailable: nothing is written through the link')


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
    check("const SOCKET = '/run/way-firstboot/screen.sock';" in js and 'at("/run/way-firstboot")' in source,
          'static: one socket path on both sides')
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
    for case in (case_serial_only, case_serial_second_user, case_screen, case_screen_wins_mid_serial,
                 case_serial_wins, case_peer_refused, case_one_screen, case_oversized, case_failures,
                 case_interrupted, case_record, case_not_root, case_console_end, case_screen_unavailable):
        try:
            case(builds['test'], work)
        except Exception as error:  # a case that breaks is a failure of that case, not of the run
            check(False, f'{case.__name__}: {type(error).__name__}: {error}')
    static_checks(builds)
    print(f'firstboot_test: {len(PASSED)} checks passed, {len(FAILURES)} failed (work: {work})')
    if not FAILURES and len(sys.argv) == 1:
        shutil.rmtree(work)
    return 1 if FAILURES else 0


if __name__ == '__main__':
    sys.exit(main())
