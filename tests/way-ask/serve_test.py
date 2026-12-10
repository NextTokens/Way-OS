#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the AI setup service (`way-ai-setup serve`) and its client, item by item against
the setup service's contract (docs/interfaces/way-ai-modes.md, "The setup service").

    serve_test.py BROKER_BIN SETUP_TEST CLIENT_TEST WORK      (tests/way-ask/run.sh)

Ordinary user, private folder, private socket. Stand-ins, and what they cannot prove:
- this script accepts each connection and starts the service with it as fd 0, as systemd's
  Accept=yes and StandardInput=socket do. The socket's owner-only mode, the unit's sandbox,
  capabilities, limits and the systemd trigger and poll limits are NOT exercised here (guest);
- a recording stand-in answers for pkcheck. Whether polkit asks the right person, refuses a wrong
  password, a session without a dialog, the serial console, or keeps no grant is NOT proved
  here (guest). What is proved: the service asks about exactly the connecting process, treats
  only exit 0 as authorised and checks the process again afterwards;
- the requester's Way principal comes from a fixture file (no Way kernel on the host): the
  host proves the decisions on that principal, a guest that the kernel's is the one read;
- the audit chain is the test build's file: order, values and actor are proved, the kernel's
  subject stamp and the absence of a refused emit are NOT (guest).
Everything else runs for real: the peer binding (SO_PEERPIDFD, SCM_CREDENTIALS, SCM_PIDFD,
/proc), the passed pseudo-terminal, hidden input, signals, kills, the lock and the files.

    serve_test.py --raw MODE SOCKET RESULT     a hand-made client (malformed and handed-off
                                               requests); internal

The socket is bound and reached by its name RELATIVE to WORK, from inside WORK: a WORK deep in a
checkout or a nested scratch is longer than the 107 bytes a socket address holds. The listener
binds it through the held, verified WORK (in_work), and every client (the real one and the hand-
made one) starts in that same folder, entered by its descriptor.
"""
import array
import errno
import json
import os
from pathlib import Path
import pty
import resource
import secrets
import shlex
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import termios
import time

REQUEST = {'set': b'WAYAI1 set', 'replace': b'WAYAI1 replace', 'remove': b'WAYAI1 remove'}
HELLO = b'WAYAI1 ready'


def raw_client(mode, path, result):
    """A client that does what the real one never does; it writes the service's reply to RESULT."""
    tty = os.dup(0) if mode != 'noctty' else -1  # its terminal, as the real client passes it
    if mode == 'noctty':
        leader = os.fork()  # a session leader cannot start a session; its child can
        if leader:
            os._exit(os.waitstatus_to_exitcode(os.waitpid(leader, 0)[1]))
        os.setsid()  # no controlling terminal; then pass a terminal anyway
        master, slave = os.openpty()
        tty = slave
    if mode == 'background':
        leader = os.fork()  # the session leader stays in the foreground; its child leaves it
        if leader:
            os._exit(os.waitstatus_to_exitcode(os.waitpid(leader, 0)[1]))
        os.setpgid(0, 0)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.connect(path)
    s.settimeout(30)
    first = s.recv(256)
    if first != HELLO:
        Path(result).write_bytes(first)
        return
    data = REQUEST['set']
    fds = [tty]
    ancillary = None
    if mode == 'nofd':
        fds = []
    elif mode == 'twofds':
        fds = [tty, tty]
    elif mode == 'two-messages':
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [tty])),
                     (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [tty]))]
    elif mode == 'badop':
        data = b'WAYAI1 erase'
    elif mode == 'trailing':
        data = REQUEST['set'] + b' actor_uid=0'
    elif mode == 'oversize':
        data = REQUEST['set'] + b'x' * 200
    elif mode == 'pipe':
        fds = [os.pipe()[0]]
    elif mode == 'file':
        fds = [os.open(result + '.plain', os.O_RDWR | os.O_CREAT, 0o600)]
    elif mode == 'ptmx':
        fds = [os.open('/dev/ptmx', os.O_RDWR | os.O_NOCTTY)]
    elif mode == 'wronly':
        fds = [os.open(f'/proc/self/fd/{tty}', os.O_WRONLY | os.O_NOCTTY)]  # its own terminal, write-only
    elif mode == 'foreign':
        _master, other = os.openpty()  # a terminal of this user that is not its own
        fds = [other]
    if ancillary is None:
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))] if fds else []
    if mode == 'silent':
        time.sleep(20)
        return
    if mode == 'handoff':
        # The connecting process stays alive; another process sends on its connection.
        child = os.fork()
        if child == 0:
            s.sendmsg([data], ancillary)
            os._exit(0)
        os.waitpid(child, 0)
    else:
        s.sendmsg([data], ancillary)
    if mode in ('extra', 'extra-late'):
        s.send(b'more')
        # Only now may the service read its principal (a FIFO, see gated()): the extra message
        # is queued before the service's check for one, whatever the scheduling.
        with open(result + '.principal', 'w') as gate:
            gate.write(f'0 0 {os.getuid()}\n')
    if mode == 'extra-late':
        # Read the reply only once the service has closed its end: a service that ends with the
        # extra message unread makes the kernel reset the connection, and this read sees that
        # reset instead of the reply (the window the plain 'extra' read usually beats).
        hangup = select.poll()
        hangup.register(s, select.POLLRDHUP)
        hangup.poll(30000)
    if mode == 'leave-foreground':
        # Alive and connected, but its terminal's foreground moves to another process group (as
        # when a shell takes the terminal back), when told.
        signal_file = Path(result + '.close')
        while not signal_file.exists():
            time.sleep(.01)
        child = os.fork()
        if child == 0:
            os.setpgid(0, 0)
            time.sleep(20)
            os._exit(0)
        os.setpgid(child, child)
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        os.tcsetpgrp(tty, child)
        time.sleep(20)
        return
    if mode == 'close-later':
        # Alive, but closing its connection when told (at a prompt).
        signal_file = Path(result + '.close')
        while not signal_file.exists():
            time.sleep(.01)
        s.close()
        time.sleep(20)
        return
    if mode == 'exit':
        os._exit(0)
    try:
        reply = s.recv(256)
    except OSError as error:
        reply = f'error {error}'.encode()
    Path(result).write_bytes(reply)


# The client system call witness: the selected tool root's strace, from its [host-run] section
# through tools/toolroot-run.sh (tools/toolroot_select.py's host_run: contained, failing closed),
# never the machine's: a clean Debian machine has no strace. Without it the witness fails.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_select  # noqa: E402
try:
    STRACE, NO_STRACE = toolroot_select.host_run('strace', 'usr/bin/strace', 'strace'), None
except toolroot_select.Missing as error:
    STRACE, NO_STRACE = None, str(error)

if len(sys.argv) > 1 and sys.argv[1] == '--raw':
    raw_client(sys.argv[2], sys.argv[3], sys.argv[4])
    sys.exit(0)

BIN, SETUP, CLIENT, WORK = (Path(value).resolve() for value in sys.argv[1:5])
WORK.mkdir(mode=0o700, parents=True)
os.chmod(WORK, 0o700)
os.chdir(WORK)
UID = os.getuid()
# WORK held as a descriptor that follows no link, and checked: the folder made above, this user's,
# mode 0700. Sockets are bound and clients started from inside it, by fchdir to this descriptor.
_made = os.lstat(WORK)
WORK_FD = os.open(WORK, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
_held = os.fstat(WORK_FD)
if (_held.st_dev, _held.st_ino) != (_made.st_dev, _made.st_ino) or not stat.S_ISDIR(_held.st_mode) \
        or _held.st_uid != UID or _held.st_mode & 0o077:
    sys.exit(f'serve-test: {WORK} is not the private folder that was made')
SOCKET_NAME = 'sock'          # the address every bind and connect uses, relative to WORK
SOCKET = WORK / SOCKET_NAME   # the same file by its whole path, for its mode and its removal
PKCHECK = WORK / 'pkcheck'
PKCHECK_LOG = WORK / 'pkcheck.log'
PKCHECK_MODE = WORK / 'pkcheck.mode'
VALIDATOR = WORK / 'validator'
VALIDATOR_LOG = WORK / 'validator.log'
PRINCIPAL = WORK / 'principal'
ENDPOINT = 'https://localhost:8443/answer'
keys = [secrets.token_hex(n) for n in (82, 512, 24, 24)]  # synthetic, including 164 and 1024 bytes
checks = 0
processes = []   # (pid or Popen) started here; stopped by exact pid at the end
masters = []


def check(ok, name, detail=''):
    global checks
    if not ok:
        raise AssertionError(f'{name}: {detail}')
    checks += 1
    print('  PASS', name, flush=True)


def proves(item, where):
    print(f'  ITEM {item}: {where}', flush=True)


PKCHECK.write_text(f'''#!{sys.executable}
# Stand-in for polkit's pkcheck: records its arguments and its own credentials, then answers as
# {PKCHECK_MODE.name} says (an exit code, or "block" until released with one).
import json, os, sys, time
from pathlib import Path
status = {{line.split(':')[0]: line.split(':', 1)[1].strip()
          for line in Path('/proc/self/status').read_text().splitlines() if ':' in line}}
with open({str(PKCHECK_LOG)!r}, 'a') as log:
    log.write(json.dumps({{'argv': sys.argv[1:], 'pid': os.getpid(), 'environ': dict(os.environ),
                          'NoNewPrivs': status['NoNewPrivs'], 'CapEff': status['CapEff'],
                          'CapPrm': status['CapPrm'], 'CapAmb': status['CapAmb']}}) + '\\n')
mode = Path({str(PKCHECK_MODE)!r}).read_text().strip()
if mode == 'block':
    Path({str(PKCHECK_MODE)!r} + '.entered').write_text(str(os.getpid()))
    release = Path({str(PKCHECK_MODE)!r} + '.release')
    while not release.exists():
        time.sleep(.01)
    mode = release.read_text().strip()
    release.unlink()
sys.exit(int(mode))
''')
PKCHECK.chmod(0o700)
# The sanitizer variant's broker loads the tool root's sanitizer runtimes from the folder run.sh
# names (WAY_ASK_SAN_RUNTIMES: links to those two alone), set for its exec only, after the
# environment is recorded; the plain variant's gets nothing.
SAN_RUNTIMES = os.environ.get('WAY_ASK_SAN_RUNTIMES', '')
SAN_EXEC = f'LD_LIBRARY_PATH={shlex.quote(SAN_RUNTIMES)} ' if SAN_RUNTIMES else ''
VALIDATOR.write_text(f'''#!/bin/sh
grep -E '^(NoNewPrivs|CapEff|CapPrm|CapAmb):' /proc/self/status | tr '\\n\\t' '  ' >> {VALIDATOR_LOG}
echo >> {VALIDATOR_LOG}
# Its arguments and environment, after the key was typed: for the leak check.
{{ printf 'ARGV'; printf ' %s' "$@"; echo; env; echo END; }} >> {VALIDATOR_LOG}.environ
{SAN_EXEC}exec {BIN / 'wayllm-broker'} "$@"
''')
VALIDATOR.chmod(0o700)


def principal(value):
    PRINCIPAL.write_text(value + '\n')


def pkcheck(mode):
    PKCHECK_MODE.write_text(str(mode) + '\n')
    for suffix in ('.entered', '.release'):
        Path(str(PKCHECK_MODE) + suffix).unlink(missing_ok=True)


def pkcheck_calls():
    if not PKCHECK_LOG.exists():
        return []
    return [json.loads(line) for line in PKCHECK_LOG.read_text().splitlines()]


def fresh_root(name):
    root = WORK / name
    root.mkdir(mode=0o700)
    (root / 'etc/wayllm/providers.d').mkdir(parents=True)
    return root


def records(root):
    path = root / 'audit.log'
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        name, actor, host, result = line.split(' ')
        out.append((name.removeprefix('provider.key.'), actor.removeprefix('actor_uid='),
                    host.removeprefix('host='), result.removeprefix('result=')))
    return out


def sequence(root):
    """The records as 'name host result', the actor checked to be the requester's uid."""
    rows = records(root)
    assert all(actor == str(UID) for _, actor, _, _ in rows), rows
    return [f'{name} {host} {result}' for name, _, host, result in rows]


def exact_record(line, name, host, result):
    """The walk's and the guest's reading, here on test-build lines: whole fields only."""
    parts = line.split(' ')
    return len(parts) == 4 and parts[0] == f'provider.key.{name}' and parts[2] == f'host={host}' \
        and parts[3] == f'result={result}'


def in_work(call, *args):
    """call(*args) from inside WORK, entered by its held descriptor; the working folder is
    restored right after, whatever the call did."""
    back = os.open('.', os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fchdir(WORK_FD)
        try:
            return call(*args)
        finally:
            os.fchdir(back)
    finally:
        os.close(back)


listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
in_work(listener.bind, SOCKET_NAME)
os.chmod(SOCKET, 0o600)
listener.listen(16)


def environment(root, **extra):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'TMPDIR': str(WORK),
           'WAY_AI_SETUP_TEST_ROOT': str(root), 'WAY_AI_SETUP_TEST_BROKER': str(VALIDATOR),
           'WAY_AI_SETUP_TEST_PKCHECK': str(PKCHECK), 'WAY_AI_SETUP_TEST_PRINCIPAL': str(PRINCIPAL),
           'WAY_AI_SETUP_TEST_OWNER_UID': str(UID)}
    env.update({key: str(value) for key, value in extra.items()})
    return env


def start_service(root, log_name, **extra):
    """systemd's part: accept one connection, start the service with it on fd 0."""
    listener.settimeout(10)
    connection, _ = listener.accept()
    log = open(WORK / f'{log_name}.service.log', 'wb')
    service = subprocess.Popen([str(SETUP), 'serve'], stdin=connection.fileno(), stdout=log,
                               stderr=log, env=environment(root, **extra), cwd=WORK)
    processes.append(service)
    connection.close()
    log.close()
    return service


class Terminal:
    """A program on its own pseudo-terminal, as in a terminal window: its session leader, in
    the foreground."""

    def __init__(self, argv, env):
        self.pid, self.master = pty.fork()
        if self.pid == 0:
            try:
                os.fchdir(WORK_FD)  # the clients reach the socket by its name in WORK
                os.execve(argv[0], argv, env)
            finally:
                os._exit(127)
        processes.append(self.pid)
        masters.append(self.master)
        self.transcript = b''
        self.status = None

    def hangup(self):
        os.close(self.master)  # the terminal window closes
        masters.remove(self.master)
        self.master = -1

    def pump(self, timeout=.05):
        if self.master < 0:
            time.sleep(timeout)
            return False
        if select.select([self.master], [], [], timeout)[0]:
            try:
                self.transcript += os.read(self.master, 4096)
            except OSError:
                return False
        return True

    def wait_for(self, marker, timeout=10):
        deadline = time.monotonic() + timeout
        while marker not in self.transcript:
            if time.monotonic() > deadline:
                raise AssertionError(f'{marker!r} did not appear: {self.transcript!r}')
            self.pump()

    def type(self, text):
        os.write(self.master, text)

    def echo_on(self):
        return bool(termios.tcgetattr(self.master)[3] & termios.ECHO)

    def finish(self, timeout=15):
        deadline = time.monotonic() + timeout
        while self.status is None:
            done, status = os.waitpid(self.pid, os.WNOHANG)
            if done:
                self.status = status
                break
            if time.monotonic() > deadline:
                raise AssertionError(f'the client did not end: {self.transcript!r}')
            self.pump()
        while self.pump(.05) and select.select([self.master], [], [], 0)[0]:
            pass
        return self.status


def client(operation, **env):
    base = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'WAY_AI_SETUP_TEST_SOCKET': SOCKET_NAME,
            'TERM': 'dumb'}
    base.update(env)
    return Terminal([str(CLIENT), operation], base)


def raw(mode, name):
    result = WORK / f'raw-{name}.reply'
    result.unlink(missing_ok=True)
    term = Terminal([sys.executable, '-I', str(Path(__file__).resolve()), '--raw', mode, SOCKET_NAME,
                     str(result)], {'PATH': os.environ.get('PATH', '/usr/bin:/bin')})
    return term, result


def wait_service(service, timeout=15):
    try:
        return service.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise AssertionError('the service did not end') from None


def configure(root, operation, key, name, endpoint=ENDPOINT, **extra):
    """The owner's whole interaction: client, dialog (stand-in), endpoint, model, key."""
    term = client(operation)
    service = start_service(root, name, **extra)
    try:
        if operation != 'remove':
            term.wait_for(b'HTTPS provider endpoint: ')
            term.type(endpoint.encode() + b'\n')
            term.wait_for(b'Provider model name: ')
            term.type(b'test-model\n')
            term.wait_for(b'Provider key (input hidden): ')
            echo_hidden = not term.echo_on()
            term.type(key.encode() + b'\n')
        else:
            echo_hidden = True
        status = term.finish()
        rc = wait_service(service)
    except AssertionError as error:
        raise AssertionError(f"{name}: the owner's interaction did not complete: {error}") from None
    return term, status, rc, echo_hidden


def active_key(root):
    config = (root / 'etc/wayllm/providers.d/primary.conf').read_text()
    name = next(line.removeprefix('key_name = ') for line in config.splitlines()
                if line.startswith('key_name = '))
    return root / 'etc/wayllm/keys' / name


def key_files(root):
    folder = root / 'etc/wayllm/keys'
    return sorted(path.name for path in folder.iterdir()) if folder.exists() else []


def untouched(root):
    """Nothing of the provider state was even prepared: no record, no key folder, no lock."""
    return not (root / 'audit.log').exists() and not (root / 'etc/wayllm/keys').exists() and \
        not (root / 'run').exists()


def gated(name):
    """A principal fixture that is a FIFO: the service's read of it (before its check for anything
    sent after the request) waits until the raw client has written it, after both its messages."""
    fifo = WORK / f'raw-{name}.reply.principal'
    os.mkfifo(fifo, 0o600)
    return fifo


def refused_before_anything(mode, expected, name, before_calls=None, **extra):
    """A hand-made request refused with a fixed text, before polkit, lock, prompt or record."""
    root = fresh_root(f'refused-{name}')
    calls = len(pkcheck_calls())
    term, result = raw(mode, name)
    service = start_service(root, f'raw-{name}', **extra)
    try:
        term.finish(timeout=20)
        wait_service(service, timeout=20)
    except AssertionError as error:  # not refused at once: it went on to a prompt
        check(False, f'{name}: refused before polkit, lock, prompt or record ({expected})', error)
    reply = result.read_bytes() if result.exists() else b''
    # Before polkit: no question logged, and the dialog notice (written just before pkcheck is
    # started) never reached the requester's terminal: a pkcheck killed before it could log counts.
    check(reply.startswith(b'R1') and expected.encode() in reply and untouched(root) and
          len(pkcheck_calls()) == calls and b'confirm with your password' not in term.transcript,
          f'{name}: refused before polkit, lock, prompt or record ({expected})', reply)
    return reply


try:
    principal(f'0 0 {UID}')
    pkcheck(0)
    print('== item 1: entry and identity', flush=True)
    root = fresh_root('owner-set')
    term, status, rc, hidden = configure(root, 'set', keys[0], 'owner-set')
    check(os.waitstatus_to_exitcode(status) == 0 and rc == 0 and
          b'AI provider configured.' in term.transcript and active_key(root).read_text() == keys[0],
          'the owner, bound to the connecting process, configures a generated key end to end')
    if sys.argv[5:] == ['--credential-lengths']:
        check(hidden and keys[0].encode() not in term.transcript, '164-byte key is hidden at the owner terminal')
        term, status, rc, hidden = configure(root, 'replace', keys[1], 'max-length')
        check(os.waitstatus_to_exitcode(status) == 0 and rc == 0 and hidden and
              keys[1].encode() not in term.transcript and active_key(root).read_text() == keys[1],
              'owner terminal accepts all 1024 key bytes without echo')
        term, status, _, hidden = configure(root, 'replace', keys[1] + 'x', 'over-length')
        check(os.waitstatus_to_exitcode(status) == 1 and hidden and keys[1].encode() not in term.transcript and
              active_key(root).read_text() == keys[1], 'owner terminal refuses an oversized replacement without changing the key')
        print(f'PASS owner terminal provider key lengths: {checks} checks')
        sys.exit(0)
    call = pkcheck_calls()[-1]
    check(call['argv'][:3] == ['--action-id', 'org.waylinux.ai-setup', '--process'] and
          call['argv'][4:] == ['--allow-user-interaction'] and len(call['argv']) == 5,
          'polkit is asked with exactly the setup action and user interaction', call['argv'])
    refused_before_anything('silent', 'only the machine owner can configure AI', 'second-user',
                            WAY_AI_SETUP_TEST_OWNER_UID=UID + 1)
    principal(f'7 1 {UID}')
    refused_before_anything('ok', 'an agent cannot configure AI', 'owner-uid-agent')
    principal('8 1 61111')
    refused_before_anything('ok', 'an agent cannot configure AI', 'separate-uid-agent')
    principal('0 0 61111')
    refused_before_anything('ok', "the requester's principal is not available", 'principal-for-another-uid')
    principal(f'0 0 {UID}')
    PRINCIPAL.unlink()
    refused_before_anything('ok', "the requester's principal is not available", 'principal-unreadable')
    principal(f'0 0 {UID}')
    # Positive control for the hand-made client: well formed, it reaches polkit (refused there).
    pkcheck(1)
    calls = len(pkcheck_calls())
    root = fresh_root('raw-control')
    term, result = raw('ok', 'control')
    service = start_service(root, 'raw-control')
    try:
        term.finish(timeout=20)
        wait_service(service)
    except AssertionError as error:  # not refused by polkit's answer: it went on to the prompts
        check(False, 'control: the hand-made client, well formed, reaches polkit and is refused there only', error)
    check(result.read_bytes() == b'R1way-ai-setup: not authorized' and len(pkcheck_calls()) == calls + 1
          and untouched(root),
          'control: the hand-made client, well formed, reaches polkit and is refused there only')
    pkcheck(0)
    refused_before_anything('handoff', 'the request was not sent by the connecting process', 'handoff')
    refused_before_anything('nofd', 'a request carries exactly one terminal', 'no-descriptor')
    refused_before_anything('twofds', 'a request carries exactly one terminal', 'two-descriptors')
    refused_before_anything('two-messages', 'a request carries exactly one terminal', 'two-rights-messages')
    refused_before_anything('extra', 'malformed request', 'extra-message',
                            WAY_AI_SETUP_TEST_PRINCIPAL=gated('extra-message'))
    for attempt in range(10):
        late = f'extra-message-read-late-{attempt}'
        refused_before_anything('extra-late', 'malformed request', late, WAY_AI_SETUP_TEST_PRINCIPAL=gated(late))
    refused_before_anything('badop', 'malformed request', 'unknown-operation')
    refused_before_anything('trailing', 'malformed request', 'forged-trailing-field')
    refused_before_anything('oversize', 'malformed request', 'oversize-request')
    root = fresh_root('refused-exit')
    calls = len(pkcheck_calls())
    term, result = raw('exit', 'exit')
    service = start_service(root, 'raw-exit')
    term.finish()
    wait_service(service)
    check(untouched(root) and len(pkcheck_calls()) <= calls + 1 and
          'the requester' in (WORK / 'raw-exit.service.log').read_text(),
          'a requester that exits after its request is refused without a record')
    # Exits, or turns into an agent, while polkit is asking: refused afterwards.
    for change in ('exit', 'mint'):
        pkcheck('block')
        root = fresh_root(f'during-dialog-{change}')
        term = client('set')
        service = start_service(root, f'during-dialog-{change}')
        entered = Path(str(PKCHECK_MODE) + '.entered')
        deadline = time.monotonic() + 10
        while not entered.exists():
            assert time.monotonic() < deadline, term.transcript
            term.pump()
        dialog_pid = int(entered.read_text())
        if change == 'exit':
            os.kill(term.pid, signal.SIGKILL)
        else:
            principal(f'9 1 {UID}')
            Path(str(PKCHECK_MODE) + '.release').write_text('0')
        deadline = time.monotonic() + 15
        while os.waitpid(term.pid, os.WNOHANG)[0] == 0 and b'HTTPS provider endpoint' not in term.transcript:
            assert time.monotonic() < deadline, term.transcript
            term.pump()
        prompted = b'HTTPS provider endpoint' in term.transcript
        if prompted:
            os.kill(term.pid, signal.SIGKILL)
        term.status = 0
        wait_service(service)
        log = (WORK / f'during-dialog-{change}.service.log').read_text()
        gone = not Path(f'/proc/{dialog_pid}').exists() or \
            Path(f'/proc/{dialog_pid}/stat').read_text().split(') ')[1].startswith('Z')
        check(not prompted and untouched(root) and gone and
              ('the requester ended' in log or 'the requester disconnected' in log
               if change == 'exit' else 'an agent cannot configure AI' in log),
              f'a requester that {"exits" if change == "exit" else "becomes an agent"} during the '
              'dialog is refused afterwards; the dialog is ended; no record', log)
        principal(f'0 0 {UID}')
    pkcheck(0)
    proves(1, 'HOST for the binding and every refusal above (real socket credentials, pidfds, '
              '/proc, descriptors); GUEST for the socket mode against a real second user, the '
              'kernel principal of minted agents and root descended from the session')

    print('== item 2: authorization', flush=True)
    root = fresh_root('authorization')
    term = client('remove')
    service = start_service(root, 'authorization')
    term.finish()
    wait_service(service)
    call = pkcheck_calls()[-1]
    start = None
    subject = call['argv'][3].split(',')
    check(len(subject) == 3 and subject[0] == str(term.pid) and subject[2] == str(UID),
          'the polkit subject is the connecting process and its uid', call['argv'])
    # The start time polkit is given is that of this very process (field 22 of its stat).
    term2 = client('remove')
    service = start_service(root, 'authorization-start')
    term2.wait_for(b'AI is already not configured.')
    term2.finish()
    wait_service(service)
    call2 = pkcheck_calls()[-1]
    check(call2['argv'][3].split(',')[0] == str(term2.pid) and call2['argv'][3] != call['argv'][3],
          'each request asks polkit afresh about its own process (no grant carried over)',
          (call['argv'], call2['argv']))
    for code, text in ((1, 'not authorized'), (2, 'no authentication dialog in this session'),
                       (3, 'the authentication was dismissed'), (127, 'not authorized')):
        pkcheck(code)
        root = fresh_root(f'polkit-{code}')
        term = client('set')
        service = start_service(root, f'polkit-{code}')
        try:
            term.finish()
            wait_service(service)
        except AssertionError as error:  # not refused: it went on to the prompts
            check(False, f'polkit answer {code}: refused ({text})', error)
        check(os.waitstatus_to_exitcode(term.status) == 1 and text.encode() in term.transcript and
              untouched(root), f'polkit answer {code}: refused ({text}), no key, no record',
              term.transcript)
    pkcheck(0)
    proves(2, 'HOST that the service asks about exactly the bound process and trusts exit 0 '
              'alone, then checks the process again; GUEST for polkit itself (owner password, '
              'wrong password, no dialog, serial console, no kept grant, user-manager processes)')

    print('== item 3: terminal and secret path', flush=True)
    for mode, expected in (('pipe', "the descriptor is not the requester's own controlling terminal"),
                           ('file', "the descriptor is not the requester's own controlling terminal"),
                           ('ptmx', "the descriptor is not the requester's own controlling terminal"),
                           ('foreign', "the descriptor is not the requester's own controlling terminal"),
                           ('wronly', "the descriptor is not the requester's own controlling terminal"),
                           ('noctty', "the descriptor is not the requester's own controlling terminal"),
                           ('background', 'the requester is not in the foreground of its terminal')):
        refused_before_anything(mode, expected, f'terminal-{mode}')
    root = fresh_root('secret-path')
    strace = STRACE
    witness = WORK / 'client.strace'
    argv = [*strace, '-f', '-qq', '-e', 'trace=openat,fcntl,read,readv,pread64,preadv,preadv2',
            '-o', str(witness), str(CLIENT), 'set'] if strace else [str(CLIENT), 'set']
    term = Terminal(argv, {'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                           'WAY_AI_SETUP_TEST_SOCKET': SOCKET_NAME, 'TERM': 'dumb',
                           'WAY_AI_KEY': keys[1]})  # a key in the client's environment reaches nothing
    service = start_service(root, 'secret-path')
    term.wait_for(b'HTTPS provider endpoint: ')
    term.type(ENDPOINT.encode() + b'\n')
    term.wait_for(b'Provider model name: ')
    term.type(b'test-model\n')
    term.wait_for(b'Provider key (input hidden): ')
    check(not term.echo_on(), 'the key prompt hides the input on the passed terminal')
    check(resource.prlimit(service.pid, resource.RLIMIT_CORE) == (0, 0), 'the service writes no core file')
    control = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'],
                               env={'WAY_AI_PROC_CONTROL': 'readable'})
    processes.append(control)
    time.sleep(.2)
    readable = b'WAY_AI_PROC_CONTROL=readable' in Path(f'/proc/{control.pid}/environ').read_bytes()
    control.kill()
    control.wait()
    check(readable, 'control: a dumpable process of this user shows its environment')
    try:
        Path(f'/proc/{service.pid}/environ').read_bytes()
        denied = False
    except OSError as error:
        denied = error.errno in (errno.EACCES, errno.EPERM)
    check(denied, 'the service at the key prompt is not dumpable: its environment is refused to this user')
    cmdline = Path(f'/proc/{service.pid}/cmdline').read_bytes()
    check(cmdline == str(SETUP).encode() + b'\0serve\0', 'the service argv is the fixed serve call', cmdline)
    term.type(keys[0].encode() + b'\n')
    term.finish()
    wait_service(service)
    check(os.waitstatus_to_exitcode(term.status) == 0 and term.echo_on() and
          keys[0].encode() not in term.transcript and active_key(root).read_text() == keys[0],
          'the key typed on the terminal reaches the service, is never echoed, and echo is back')
    if strace:
        trace = witness.read_text()
        # The terminal: fds 0-2 throughout, and the duplicate the client hands over from the
        # moment it is made (fcntl F_DUPFD_CLOEXEC).
        watched = {'0', '1', '2'}
        reads = []
        dup_seen = False
        for line in trace.splitlines():
            if 'F_DUPFD_CLOEXEC' in line and '= ' in line:
                watched.add(line.split('= ')[-1].strip())
                dup_seen = True
            elif any(f'{call}({fd},' in line for call in ('read', 'readv', 'pread64', 'preadv', 'preadv2')
                     for fd in watched):
                reads.append(line)
        check(dup_seen and not reads, 'the client never reads its terminal (system call witness)', reads)
        # Control: the same witness sees a program that does read the terminal.
        probe = WORK / 'reader.strace'
        reader = Terminal([*strace, '-f', '-qq', '-e', 'trace=openat,read', '-o', str(probe),
                           '/usr/bin/head', '-c', '1', '/dev/tty'], {'PATH': os.environ.get('PATH', '')})
        time.sleep(.5)
        reader.type(b'x\n')
        reader.finish()
        probe_trace = probe.read_text()
        fds = {line.split('= ')[-1].strip() for line in probe_trace.splitlines()
               if '"/dev/tty"' in line and '= ' in line}
        check(any(f'read({fd},' in line for line in probe_trace.splitlines() for fd in fds),
              'control: the witness sees a reader of the terminal')
    else:
        check(False, f"the client system call witness needs the tool root's strace: {NO_STRACE}")
    children = Path(str(VALIDATOR_LOG) + '.environ').read_text() + json.dumps(pkcheck_calls())
    check('ARGV --check-config-file' in children and not any(key in children for key in keys),
          'no key in the arguments or environment of the service\'s children, after the key was typed')
    logs = b''.join(path.read_bytes() for path in WORK.glob('*.log'))
    check(keys[0].encode() not in logs and keys[1].encode() not in logs and
          keys[0].encode() not in (root / 'audit.log').read_bytes(),
          'no key in the service logs or the records')
    proves(3, 'HOST for descriptor and terminal checks, hidden input, restored echo, non-dumpable '
              'service, the client never reading the terminal; GUEST for another user\'s terminal '
              'and the exec witness of the service\'s children in the image. Not claimed: a '
              'terminal whose master an owner process holds is observable by that process')

    print('== item 4: mutation boundary', flush=True)
    root = fresh_root('boundary')
    term, status, rc, _ = configure(root, 'set', keys[0], 'boundary-set')
    first_key = active_key(root)
    term, status, rc, _ = configure(root, 'replace', keys[1], 'boundary-replace')
    second_key = active_key(root)
    check(rc == 0 and second_key != first_key and not first_key.exists() and
          second_key.read_text() == keys[1] and stat.S_IMODE(second_key.stat().st_mode) == 0o600 and
          stat.S_IMODE(second_key.parent.stat().st_mode) == 0o700 and
          stat.S_IMODE((root / 'etc/wayllm/providers.d/primary.conf').stat().st_mode) == 0o644,
          'replace switches to a fresh private key; the provider file stays readable (0644)')
    before = (root / 'etc/wayllm/providers.d/primary.conf').read_bytes()
    for endpoint, model, key, text, name in (
            ('http://localhost/answer', 'test-model', keys[2], b'endpoint must use HTTPS', 'http'),
            (ENDPOINT + '\tx', 'test-model', keys[2], b'invalid endpoint', 'tab'),
            (ENDPOINT, 'bad model!', keys[2], b'invalid model name', 'model'),
            (ENDPOINT, 'test-model', 'two words', b'invalid credential', 'key')):
        term = client('replace')
        service = start_service(root, f'boundary-invalid-{name}')
        term.wait_for(b'HTTPS provider endpoint: ')
        term.type(endpoint.encode() + b'\n')
        if b'endpoint' not in text:
            term.wait_for(b'Provider model name: ')
            term.type(model.encode() + b'\n')
            if text == b'invalid credential':
                term.wait_for(b'Provider key (input hidden): ')
                term.type(key.encode() + b'\n')
        term.finish()
        wait_service(service)
        check(os.waitstatus_to_exitcode(term.status) == 1 and text in term.transcript and
              (root / 'etc/wayllm/providers.d/primary.conf').read_bytes() == before and
              key_files(root) == [second_key.name],
              f'an invalid {name} entry is refused and the active pair stays', term.transcript)
    rows = sequence(root)
    check('replace.outcome invalid invalid-endpoint' in rows and rows.count('replace.outcome none unchanged') == 2,
          'the refusals have their exact outcomes', rows)
    stale = root / 'etc/wayllm/providers.d/primary.conf.new'
    outside = WORK / 'outside-target'
    outside.write_text('link target survives\n')
    stale.symlink_to(outside)
    term, status, rc, _ = configure(root, 'replace', keys[2], 'boundary-symlink')
    check(rc == 0 and outside.read_text() == 'link target survives\n' and not stale.is_symlink() and
          'recover.outcome none config-only' in sequence(root),
          'a symlinked staging entry is unlinked under the lock, never followed')
    # Two owner requests at once: the second waits for the lock, on its own terminal.
    first = client('replace')
    first_service = start_service(root, 'concurrent-first')
    first.wait_for(b'HTTPS provider endpoint: ')
    second = client('remove')
    second_service = start_service(root, 'concurrent-second')
    second.wait_for(b'another setup is in progress; waiting')
    first.type(ENDPOINT.encode() + b'\n')
    first.wait_for(b'Provider model name: ')
    first.type(b'test-model\n')
    first.wait_for(b'Provider key (input hidden): ')
    first.type(keys[3].encode() + b'\n')
    first.finish()
    wait_service(first_service)
    second.finish()
    wait_service(second_service)
    rows = sequence(root)
    check(os.waitstatus_to_exitcode(first.status) == 0 and os.waitstatus_to_exitcode(second.status) == 0 and
          rows[-4:] == ['prepare.intent none pending', 'prepare.outcome none ready',
                        'remove.intent localhost pending', 'remove.outcome localhost removed'] and
          rows.index('replace.outcome localhost activated', len(rows) - 8) < len(rows) - 4 and
          key_files(root) == [],
          'a second request waits for the first under the lock, then runs', rows[-8:])
    # A second request waits for the lock; its requester becomes an agent meanwhile: refused
    # once it has the lock, before any record of its own.
    before_rows = len(records(root))
    first = client('set')  # the root is unconfigured again after the removal above
    first_service = start_service(root, 'lock-wait-first')
    first.wait_for(b'HTTPS provider endpoint: ')
    second = client('remove')
    second_service = start_service(root, 'lock-wait-second')
    second.wait_for(b'another setup is in progress; waiting')
    PRINCIPAL.write_text(f'0 0 {UID}\npid={second.pid} 11 1 {UID}\n')
    first.type(ENDPOINT.encode() + b'\n')
    first.wait_for(b'Provider model name: ')
    first.type(b'test-model\n')
    first.wait_for(b'Provider key (input hidden): ')
    first.type(keys[3].encode() + b'\n')
    first.finish()
    wait_service(first_service)
    second.finish()
    wait_service(second_service)
    principal(f'0 0 {UID}')
    rows = sequence(root)[before_rows:]
    check(os.waitstatus_to_exitcode(second.status) == 1 and b'an agent cannot configure AI' in second.transcript and
          rows == ['prepare.intent none pending', 'prepare.outcome none ready',
                   'set.intent localhost pending', 'set.outcome localhost activated'],
          'a requester that turns agent while waiting for the lock is refused before any record of its own', rows)
    root = fresh_root('actor')
    term, status, rc, _ = configure(root, 'set', keys[0], 'actor', PKEXEC_UID=4242)
    check(rc == 0 and all(actor == str(UID) for _, actor, _, _ in records(root)),
          'the actor uid is the bound requester\'s, never an environment value', records(root))
    proves(4, 'HOST (files, modes, lock, parser, recovery are the real code on a private tree); '
              'GUEST for the broker account\'s ownership and the real restart')

    print('== item 5: the audit sequence', flush=True)
    root = fresh_root('sequence')
    configure(root, 'set', keys[0], 'sequence-set')
    configure(root, 'replace', keys[1], 'sequence-replace')
    configure(root, 'remove', '', 'sequence-remove')
    configure(root, 'remove', '', 'sequence-noop')
    check(sequence(root) == [
        'prepare.intent none pending', 'prepare.outcome none ready',
        'set.intent localhost pending', 'set.outcome localhost activated',
        'prepare.intent none pending', 'prepare.outcome none ready',
        'replace.intent localhost pending', 'replace.outcome localhost activated',
        'prepare.intent none pending', 'prepare.outcome none ready',
        'remove.intent localhost pending', 'remove.outcome localhost removed',
        'prepare.intent none pending', 'prepare.outcome none ready',
        'remove.intent none pending', 'remove.outcome none noop'],
          'set, replace, remove and remove-again write exactly these records in this order')
    root = fresh_root('sequence-cancel')
    term = client('set')
    service = start_service(root, 'sequence-cancel')
    term.wait_for(b'HTTPS provider endpoint: ')
    term.type(ENDPOINT.encode() + b'\n')
    term.wait_for(b'Provider model name: ')
    term.type(b'test-model\n')
    term.wait_for(b'Provider key (input hidden): ')
    term.type(keys[0][:10].encode())
    term.type(b'\x03')  # Ctrl+C: SIGINT to the terminal's foreground, the client
    term.finish()
    wait_service(service)
    check(os.WIFSIGNALED(term.status) and os.WTERMSIG(term.status) == signal.SIGINT and term.echo_on() and
          sequence(root) == ['prepare.intent none pending', 'prepare.outcome none ready',
                             'set.outcome none unchanged'] and key_files(root) == [] and
          keys[0][:10].encode() not in term.transcript,
          'Ctrl+C at the key prompt: only the unchanged outcome after the prepare pair; echo is back')
    for failing, rows_expected, files in (
            ('provider.key.prepare.intent', [], False),
            ('provider.key.set.intent', ['prepare.intent none pending', 'prepare.outcome none ready',
                                         'set.outcome none unchanged'], True)):
        root = fresh_root(f'emit-{failing.split(".")[2]}')
        if failing.endswith('prepare.intent'):  # the first record: no prompt follows it
            term = client('set')
            service = start_service(root, 'emit-prepare', WAY_AI_SETUP_TEST_AUDIT_FAIL=failing)
            term.finish()
            rc = wait_service(service)
        else:
            term, status, rc, _ = configure(root, 'set', keys[0], f'emit-{failing.split(".")[2]}',
                                            WAY_AI_SETUP_TEST_AUDIT_FAIL=failing)
        check(rc == 1 and b'audit refused provider change' in term.transcript and
              sequence(root) == rows_expected and key_files(root) == [] and
              not (root / 'etc/wayllm/providers.d/primary.conf').exists() and
              (root / 'etc/wayllm/keys').exists() == files,
              f'a refused {failing} record stops the change before it is made', sequence(root))
    check(exact_record('provider.key.set.outcome actor_uid=1 host=localhost result=activated',
                       'set.outcome', 'localhost', 'activated') and
          not exact_record('provider.key.set.outcome actor_uid=1 host=localhost result=activated-restart-failed',
                           'set.outcome', 'localhost', 'activated') and
          not exact_record('provider.key.set.outcome.x actor_uid=1 host=localhost result=activated',
                           'set.outcome', 'localhost', 'activated'),
          'the record reader takes whole fields: a longer result or key is not the record')
    proves(5, 'HOST for order, values and the requester as actor; GUEST for the kernel stamp '
              '(the service as subject, uid 0) and that no refused emit appears')

    print('== item 6: disconnection and crash', flush=True)
    def interrupted(name, action, prompt=b'Provider key (input hidden): ', **extra):
        root = fresh_root(f'interrupt-{name}')
        term = client('set')
        service = start_service(root, f'interrupt-{name}', **extra)
        term.wait_for(b'HTTPS provider endpoint: ')
        if prompt != b'HTTPS provider endpoint: ':
            term.type(ENDPOINT.encode() + b'\n')
            term.wait_for(b'Provider model name: ')
            term.type(b'test-model\n')
            term.wait_for(prompt)
            term.type(keys[0][:8].encode())
        action(term, service)
        if term.status is None:
            try:
                term.finish()
            except AssertionError:
                pass
        wait_service(service)
        return root, term, service
    root, term, service = interrupted('client-killed', lambda term, service: os.kill(term.pid, signal.SIGKILL))
    check(term.echo_on() and sequence(root)[-1] == 'set.outcome none unchanged' and key_files(root) == [],
          'the client killed during the key read: the service restores echo, records unchanged')
    root, term, service = interrupted('hangup', lambda term, service: term.hangup())
    check(sequence(root)[-1] == 'set.outcome none unchanged' and key_files(root) == [],
          'the terminal hung up during the key read: unchanged, no key')
    root, term, service = interrupted('timeout', lambda term, service: time.sleep(2),
                                      prompt=b'HTTPS provider endpoint: ', WAY_AI_SETUP_TEST_PROMPT_MS=1500)
    check(b'input timed out' in term.transcript and sequence(root)[-1] == 'set.outcome none unchanged',
          'an unanswered prompt times out: unchanged', term.transcript)
    root, term, service = interrupted('service-killed', lambda term, service: os.kill(service.pid, signal.SIGKILL))
    check(os.waitstatus_to_exitcode(term.status) == 1 and term.echo_on() and
          b'the setup service ended without an answer' in term.transcript and key_files(root) == [],
          'the service killed with echo off: the client puts the terminal back and says so', term.transcript)
    term, status, rc, _ = configure(root, 'set', keys[1], 'after-service-kill')
    check(rc == 0, 'the lock of a killed service is free: the next request runs')
    for stage, state in (('key-created', 'orphan key, no staged file'), ('staged', 'staged file and key'),
                         ('renamed', 'the new pair active')):
        root = fresh_root(f'crash-{stage}')
        marker = WORK / f'pause-{stage}'
        term = client('set')
        service = start_service(root, f'crash-{stage}', WAY_AI_SETUP_TEST_PAUSE=f'{stage}:{marker}')
        term.wait_for(b'HTTPS provider endpoint: ')
        term.type(ENDPOINT.encode() + b'\n')
        term.wait_for(b'Provider model name: ')
        term.type(b'test-model\n')
        term.wait_for(b'Provider key (input hidden): ')
        term.type(keys[0].encode() + b'\n')
        deadline = time.monotonic() + 10
        while not marker.exists():
            assert time.monotonic() < deadline, term.transcript
            term.pump()
        os.kill(service.pid, signal.SIGKILL)
        wait_service(service)
        term.finish()
        rows = sequence(root)
        active = (root / 'etc/wayllm/providers.d/primary.conf').exists()
        intent = 'set.intent localhost pending' in rows
        check(active == (stage == 'renamed') and intent == (stage == 'renamed') and term.echo_on() and
              not any('outcome' in row and row.startswith('set.') for row in rows),
              f'killed after {stage} ({state}): no activation without its intent; no outcome', rows)
        term, status, rc, _ = configure(root, 'set' if stage != 'renamed' else 'replace', keys[1],
                                        f'crash-{stage}-next')
        rows = sequence(root)
        recovered = 'recover.outcome none config-and-key' in rows
        check(rc == 0 and recovered == (stage == 'staged') and key_files(root) == [active_key(root).name] and
              active_key(root).read_text() == keys[1],
              f'after a kill at {stage}, the next request recovers under the lock and leaves one key', rows)
    # A requester that stays alive but closes its connection at a prompt: the service stops.
    root = fresh_root('closed-at-prompt')
    term, result = raw('close-later', 'close-later')
    service = start_service(root, 'closed-at-prompt')
    term.wait_for(b'HTTPS provider endpoint: ')
    Path(str(result) + '.close').write_text('now')
    try:
        wait_service(service, timeout=10)
        ended = True
    except AssertionError:
        ended = False
    check(ended and sequence(root) == ['prepare.intent none pending', 'prepare.outcome none ready',
                                       'set.outcome none unchanged'],
          'a live requester that closes its connection at a prompt: the service stops, unchanged',
          sequence(root))
    os.kill(term.pid, signal.SIGKILL)
    term.finish()
    # The requester's terminal foreground moves away during a prompt: the service stops.
    root = fresh_root('left-foreground')
    term, result = raw('leave-foreground', 'leave-foreground')
    service = start_service(root, 'left-foreground')
    term.wait_for(b'HTTPS provider endpoint: ')
    Path(str(result) + '.close').write_text('now')
    try:
        wait_service(service, timeout=10)
        ended = True
    except AssertionError:
        ended = False
    check(ended and sequence(root) == ['prepare.intent none pending', 'prepare.outcome none ready',
                                       'set.outcome none unchanged'] and
          'the requester is not in the foreground of its terminal' in
          (WORK / 'left-foreground.service.log').read_text(),
          'a requester that leaves its terminal\'s foreground at a prompt: the service stops, unchanged',
          sequence(root))
    os.kill(term.pid, signal.SIGKILL)
    term.finish()
    # The requester leaves after the key, while the change is staged: the check just before the
    # intent and the rename refuses it; nothing is activated.
    root = fresh_root('gone-before-rename')
    marker = WORK / 'pause-gone'
    term = client('set')
    service = start_service(root, 'gone-before-rename', WAY_AI_SETUP_TEST_PAUSE=f'staged:{marker}')
    term.wait_for(b'HTTPS provider endpoint: ')
    term.type(ENDPOINT.encode() + b'\n')
    term.wait_for(b'Provider model name: ')
    term.type(b'test-model\n')
    term.wait_for(b'Provider key (input hidden): ')
    term.type(keys[0].encode() + b'\n')
    deadline = time.monotonic() + 10
    while not marker.exists():
        assert time.monotonic() < deadline, term.transcript
        term.pump()
    os.kill(term.pid, signal.SIGKILL)
    term.finish()
    Path(str(marker) + '.release').write_text('go')
    wait_service(service)
    check(sequence(root)[-1] == 'set.outcome none unchanged' and 'set.intent localhost pending' not in sequence(root)
          and not (root / 'etc/wayllm/providers.d/primary.conf').exists() and key_files(root) == [],
          'the requester gone while the change is staged: refused just before the rename, nothing active',
          sequence(root))
    proves(6, 'HOST for every window: client and service kills, hangup, timeout, Ctrl+C, the '
              'termios guardian, recovery; NOT claimed: both client and service killed at once '
              '(echo can stay off)')

    print('== item 7: confinement and availability', flush=True)
    calls = pkcheck_calls()
    check(calls and all(call['NoNewPrivs'] == '1' and call['CapAmb'] == '0000000000000000' for call in calls),
          'the polkit check runs with no new privileges and no ambient capability')
    lines = VALIDATOR_LOG.read_text().split()
    check('NoNewPrivs:' in lines and lines[lines.index('NoNewPrivs:') + 1] == '1',
          'the configuration validator runs with no new privileges')
    root = fresh_root('no-strip')
    VALIDATOR_LOG.unlink()
    configure(root, 'set', keys[0], 'no-strip', WAY_AI_SETUP_TEST_NO_STRIP=1)
    lines = VALIDATOR_LOG.read_text().split()
    check(pkcheck_calls()[-1]['NoNewPrivs'] == '0' and lines[lines.index('NoNewPrivs:') + 1] == '0',
          'control: without the strip the same children would run with new privileges possible')
    root = fresh_root('strip-fails')
    calls = len(pkcheck_calls())
    term = client('set')
    service = start_service(root, 'strip-fails', WAY_AI_SETUP_TEST_STRIP_FAIL=1)
    term.finish()
    wait_service(service)
    check(b'the authorization could not be asked' in term.transcript and len(pkcheck_calls()) == calls and
          untouched(root), 'a child whose strip fails never runs (fail closed)', term.transcript)
    # A held connection, then an authorised request: the held one reserves nothing.
    root = fresh_root('held')
    held, held_result = raw('silent', 'held')
    held_service = start_service(root, 'held')
    term, status, rc, _ = configure(root, 'set', keys[0], 'held-then-owner')
    check(rc == 0 and held_service.poll() is None,
          'a connection held open reserves nothing: an authorised request completes meanwhile')
    wait_service(held_service, timeout=15)
    check(b'the request did not arrive in time' in (WORK / 'held.service.log').read_bytes(),
          'the held connection ends on its own bound')
    os.kill(held.pid, signal.SIGKILL)
    held.finish()
    principal(f'7 1 {UID}')
    for n in range(20):
        term, result = raw('ok', f'flood-{n}')
        service = start_service(root, f'flood-{n}')
        term.finish(timeout=30)
        wait_service(service)
    principal(f'0 0 {UID}')
    term, status, rc, _ = configure(root, 'replace', keys[1], 'after-flood')
    check(rc == 0 and active_key(root).read_text() == keys[1],
          'twenty refused requests leave nothing behind: the next authorised one completes')
    # The units' text (tests/way-ask/units-test.sh) and that it fails on each weakening.
    tree = Path(__file__).resolve().parents[2]
    units = subprocess.run(['sh', str(tree / 'tests/way-ask/units-test.sh')], capture_output=True, text=True)
    check(units.returncode == 0, 'the setup units carry the confinement the contract names', units.stdout[-300:])
    for name, path, old, new in (
            ('CAP_FOWNER dropped', 'image/guest/way-ai-setup@.service', ' CAP_FOWNER', ''),
            ('network allowed', 'image/guest/way-ai-setup@.service', 'PrivateNetwork=yes', 'PrivateNetwork=no'),
            ('an extra writable path', 'image/guest/way-ai-setup@.service', 'ReadWritePaths=/etc/wayllm/providers.d',
             'ReadWritePaths=/etc /etc/wayllm/providers.d'),
            ('world-writable socket', 'image/guest/way-ai-setup.socket', 'SocketMode=0660', 'SocketMode=0666'),
            ('one connection only', 'image/guest/way-ai-setup.socket', 'MaxConnections=8', 'MaxConnections=1'),
            ('trigger limit back', 'image/guest/way-ai-setup.socket', 'TriggerLimitIntervalSec=0\n', ''),
            ('socket not enabled', 'image/debian/root.sh', '        way-ai-setup.socket\n', '\n'),
            ('the validator not the broker\'s launcher', 'image/ai_setup.rs',
             'const BROKER: &str = "/usr/local/bin/wayllm-broker";',
             'const BROKER: &str = "/opt/way-ask/lib/ld-linux-x86-64.so.2";')):
        copy = WORK / 'units-copy'
        shutil.rmtree(copy, ignore_errors=True)
        for part in ('image', 'desktop', 'services', 'tools/instance'):
            shutil.copytree(tree / part, copy / part, symlinks=True,
                            ignore=shutil.ignore_patterns('*.o', 'local'))
        text = (copy / path).read_text()
        assert old in text, (name, old)
        (copy / path).write_text(text.replace(old, new, 1))
        mutated = subprocess.run(['sh', str(tree / 'tests/way-ask/units-test.sh'), str(copy)],
                                 capture_output=True, text=True)
        check(mutated.returncode == 1, f'control: the unit check fails with {name}', mutated.stdout[-300:])
    shutil.rmtree(WORK / 'units-copy', ignore_errors=True)
    proves(7, 'HOST for the children\'s no-new-privileges strip (and its control), fail-closed '
              'spawning, held and flooding connections against the service, and the units\' text; '
              'GUEST for what the lines do: the capability set (each one removed must fail), the '
              'children\'s empty capabilities and Way rights, no network, the read-only file '
              'system, the socket mode, systemd\'s connection limits')
    print(f'PASS way-ai-setup service host contract: {checks} checks', flush=True)
finally:
    for item in processes:
        pid = item.pid if hasattr(item, 'pid') else item
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
    for fd in masters:
        try:
            os.close(fd)
        except OSError:
            pass
    listener.close()
    SOCKET.unlink(missing_ok=True)
    for path in WORK.rglob('primary-*'):
        if path.is_file():
            path.unlink()
