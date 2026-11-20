#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed instance proof with an ephemeral key and loopback TLS test double: the setup helper
directly as root, and the setup service through its socket as the image installs it."""
import http.server
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pty
import pwd
import re
import resource
import select
import secrets
import signal
import ssl
import subprocess
import termios
import time

RESULTS = Path('/way/results')
PAYLOAD = Path('/way/payload')
token = secrets.token_hex(24)
wrong = secrets.token_hex(24)
requests = []
CRASH_DIRS = (Path('/var/crash'), Path('/var/lib/apport'),
              Path('/var/lib/systemd/coredump'), Path('/var/spool/abrt'))


def crash_inventory():
    paths = [p for root in CRASH_DIRS if root.exists() for p in root.rglob('*') if p.is_file()]
    paths.extend(p for root in (Path.cwd(), Path('/way')) for p in root.glob('core*') if p.is_file())
    return {str(p): (p.stat().st_size, p.stat().st_mtime_ns) for p in paths}


def proc_metadata_safe(pid):
    proc = Path('/proc') / str(pid)
    listing = (proc / 'cmdline').read_bytes()
    # Guest root has CAP_SYS_PTRACE. Refusal is a test failure, not a fallback
    # to this test process's unrelated environment.
    environment = (proc / 'environ').read_bytes()
    return token.encode() not in listing + environment and wrong.encode() not in listing + environment


CORE_PATTERN = Path('/proc/sys/kernel/core_pattern')
CORE_RECORDER = Path('/usr/local/bin/way-ai-core-recorder')
CORE_RECORDS = RESULTS / 'core-pattern-records.log'


@contextmanager
def recording_core_pattern():
    previous = CORE_PATTERN.read_text()
    CORE_RECORDS.unlink(missing_ok=True)
    CORE_RECORDER.write_text('#!/bin/sh\nprintf "%s %s\\n" "$1" "$2" '
                             '>> /way/results/core-pattern-records.log\n')
    CORE_RECORDER.chmod(0o700)
    try:
        CORE_PATTERN.write_text('|/usr/local/bin/way-ai-core-recorder %P %e\n')
        assert CORE_PATTERN.read_text().strip() == '|/usr/local/bin/way-ai-core-recorder %P %e'
        yield CORE_RECORDS
    finally:
        try:
            CORE_PATTERN.write_text(previous)
            assert CORE_PATTERN.read_text() == previous, 'guest core_pattern was not restored'
        finally:
            CORE_RECORDER.unlink(missing_ok=True)


def core_record_for(records, pid):
    if not records.exists():
        return []
    return [line.split(' ', 1)[1] for line in records.read_text().splitlines()
            if line.startswith(f'{pid} ')]


def prove_dumpable_control(records):
    code = ('import ctypes,os,resource,signal; '
            'assert ctypes.CDLL(None).prctl(4,1,0,0,0)==0; '
            'resource.setrlimit(resource.RLIMIT_CORE,(0,0)); '
            'os.kill(os.getpid(),signal.SIGSEGV)')
    control = subprocess.Popen(['python3', '-c', code],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert control.wait(timeout=10) == -signal.SIGSEGV, 'dumpable control did not die from SIGSEGV'
    deadline = time.monotonic() + 5
    while not core_record_for(records, control.pid) and time.monotonic() < deadline:
        time.sleep(.02)
    names = core_record_for(records, control.pid)
    assert len(names) == 1 and 'python' in names[0], names
    print('WAY-ASK core pipe fired for dumpable same-account control: PASS', flush=True)


def active_key():
    config = Path('/etc/wayllm/providers.d/primary.conf').read_text()
    name = next(line.removeprefix('key_name = ') for line in config.splitlines()
                if line.startswith('key_name = '))
    return Path('/etc/wayllm/keys') / name


class StandIn(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        requests.append((self.headers.get('Authorization'), body))
        reply = b'{"choices":[{"message":{"content":"Local test double answer."}}]}'
        self.send_response(200 if self.headers.get('Authorization') == 'Bearer ' + token else 401)
        self.send_header('Content-Length', str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


def cmd(*args):
    return subprocess.run(args, capture_output=True, timeout=10)


def audit_has(output, name, host, result):
    # The verifier displays the fixed-size kernel payload as a quoted string;
    # its zero padding appears as dots after the complete result value.
    exact_key = name.encode() + b'.'
    fields = re.compile(rb'actor_uid=[0-9]+ host=([a-zA-Z0-9.-]+) '
                        rb'result=([a-z-]+)\.*"$')
    return any((match := fields.search(line)) is not None and
               exact_key in line and match.groups() == (host.encode(), result.encode())
               for line in output.splitlines())


def direct_setup(operation, answers):
    comparison, writer = os.pipe()
    pid, tty = pty.fork()
    if pid == 0:
        os.close(writer)
        os.set_inheritable(comparison, True)
        os.execv('/way/payload/bin/trace-execs',
                 ['trace-execs', str(comparison), '/usr/lib/way-image/way-ai-setup', operation])
    os.close(comparison)
    os.write(writer, f'{token}\n{wrong}\n'.encode())
    os.close(writer)
    transcript = b''
    reaped = False
    try:
        for marker, answer in answers:
            deadline = time.monotonic() + 5
            while marker not in transcript:
                if time.monotonic() > deadline:
                    raise AssertionError('setup prompt did not arrive')
                ready, _, _ = select.select([tty], [], [], .1)
                if ready:
                    transcript += os.read(tty, 4096)
            if marker == b'Provider key (input hidden):':
                traced = re.search(rb'WAY-ASK traced setup pid=(\d+)', transcript)
                assert traced, transcript
                setup_pid = int(traced.group(1))
                assert resource.prlimit(setup_pid, resource.RLIMIT_CORE) == (0, 0)
                assert proc_metadata_safe(setup_pid)
            os.write(tty, answer.encode() + b'\n')
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            ready, _, _ = select.select([tty], [], [], .1)
            if ready:
                try:
                    transcript += os.read(tty, 4096)
                except OSError:
                    pass
            ended, status = os.waitpid(pid, os.WNOHANG)
            if ended:
                reaped = True
                assert os.waitstatus_to_exitcode(status) == 0, transcript
                break
        else:
            raise AssertionError('setup did not finish')
        assert token.encode() not in transcript and wrong.encode() not in transcript, 'key echoed on terminal'
        assert b'WAY-ASK exec trace checked ' in transcript, 'descendant execs were not traced'
        (RESULTS / f'setup-{operation}.log').write_bytes(transcript)
    finally:
        os.close(tty)
        if not reaped:
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def interrupted_prompt(endpoint, sent_signal, core_records=None):
    pid, tty = pty.fork()
    if pid == 0:
        os.execv('/usr/lib/way-image/way-ai-setup', ['way-ai-setup', 'set'])
    transcript = b''
    try:
        for marker, answer in ((b'HTTPS provider endpoint:', endpoint),
                               (b'Provider model name:', 'test-model')):
            deadline = time.monotonic() + 5
            while marker not in transcript:
                assert time.monotonic() < deadline, transcript
                if select.select([tty], [], [], .1)[0]: transcript += os.read(tty, 4096)
            os.write(tty, answer.encode() + b'\n')
        deadline = time.monotonic() + 5
        while b'Provider key (input hidden):' not in transcript:
            assert time.monotonic() < deadline, transcript
            if select.select([tty], [], [], .1)[0]: transcript += os.read(tty, 4096)
        partial = token[:12].encode()
        os.write(tty, partial)
        before_crash = crash_inventory() if sent_signal == signal.SIGSEGV else None
        if sent_signal == signal.SIGINT:
            os.write(tty, b'\x03')
        elif sent_signal == signal.SIGQUIT:
            os.write(tty, b'\x1c')
        else:
            os.kill(pid, sent_signal)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            ended, status = os.waitpid(pid, os.WNOHANG)
            if ended:
                if sent_signal == signal.SIGSEGV:
                    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV
                else:
                    assert os.waitstatus_to_exitcode(status) != 0
                break
            if select.select([tty], [], [], .1)[0]:
                try: transcript += os.read(tty, 4096)
                except OSError: pass
        else:
            raise AssertionError('interrupted setup did not exit')
        assert termios.tcgetattr(tty)[3] & termios.ECHO, 'terminal echo stayed disabled'
        assert partial not in transcript, 'partial key echoed on interrupted terminal'
        assert not Path('/etc/wayllm/providers.d/primary.conf').exists()
        assert not Path('/etc/wayllm/providers.d/primary.conf.new').exists()
        assert not list(Path('/etc/wayllm/keys').glob('primary-*'))
        if sent_signal == signal.SIGSEGV:
            assert core_records is not None, 'fault case lacks the recording core pipe'
            time.sleep(2)  # Let a piped crash reporter finish if one was started.
            assert not core_record_for(core_records, pid), \
                'recording core pipe received the setup process'
            print('WAY-ASK core pipe did not fire for non-dumpable setup: PASS', flush=True)
            after_crash = crash_inventory()
            assert after_crash == before_crash, (before_crash, after_crash)
            journal = cmd('journalctl', '-b', '-o', 'export')
            assert journal.returncode == 0 and \
                b'COREDUMP_EXE=/usr/lib/way-image/way-ai-setup' not in journal.stdout, \
                'setup crash entered the journal'
            print('WAY-ASK SIGSEGV: no setup crash report or core in ' +
                  ', '.join(str(path) for path in CRASH_DIRS) +
                  f', {Path.cwd()}, /way, or journal', flush=True)
        print(f'WAY-ASK signal {sent_signal} restored terminal echo: PASS', flush=True)
    finally:
        os.close(tty)


# ---- The setup service, through its socket (docs/interfaces/way-ai-modes.md, "The setup
# service"). The payload (tools/instance/payloads/way-ask/run.sh) installed the socket and the
# service as the image does, the owner account `wayuser` with its own group, and a stand-in
# first-boot unit (the socket's ordering). The owner's requests come from processes started here
# as `wayuser` on a pseudo-terminal they own and control. They have no login session, so the
# image's rule (49-way-ai-setup.rules) refuses them; the test rule INSTANCE_RULE, installed for
# the owner's flows only and removed afterwards, answers yes in its place: this suite proves the
# service, the socket, the sandbox and the records; the owner's password dialog and polkit's
# session rules are the image walk's (tests/way-image/walk.py, ai_setup_*).
import ctypes
import grp
import stat
import fcntl
import socket
import struct

OWNER = 'wayuser'
CLIENT = '/usr/local/bin/way-ai-setup'
INSTANCE_RULE = Path('/etc/polkit-1/rules.d/48-way-ai-setup-instance.rules')
LIBC = ctypes.CDLL(None, use_errno=True)
WAY_IOC_PEER = 0xC020E801          # _IOWR(0xE8, 0x01, struct way_peer), 32 bytes
WAY_IOC_AUDIT_EMIT = 0xC100E842    # _IOWR(0xE8, 0x42, struct way_audit_emit), 256 bytes
RIGHT_AUDIT_WRITE = 1 << 8
SETUP_CAPS = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 29)  # CHOWN, DAC_OVERRIDE, FOWNER, AUDIT_WRITE
# A USER record as way-audit-verify --dump prints it: the subject, the actor fields, and the
# 236-byte payload as one quoted string (version, category, severity, key[64], value[160];
# zero bytes as dots).
SETUP_ROW = re.compile(
    r'^(?P<seq>\d+) \S+ user subject=(?P<id>\d+)/(?P<acts>\d+)(?P<agent>/agent)? pid=(?P<pid>\d+) '
    r'tid=\d+ uid=(?P<uid>\d+) euid=(?P<euid>\d+) result=-?\d+ "\.{12}provider\.key\.'
    r'(?P<name>[a-z]+\.[a-z]+)\.+actor_uid=(?P<actor>\d+) host=(?P<host>[a-zA-Z0-9.-]+) '
    r'result=(?P<result>[a-z-]+)\.*"$')


def setup_rows(dump):
    return [match.groupdict() for line in dump.decode(errors='replace').splitlines()
            if (match := SETUP_ROW.match(line))]


def dump_now():
    audit = cmd('/opt/way-ask/bin/way-audit-verify', '--dump')
    assert audit.returncode in (0, 2), audit
    return audit.stdout


def last_seq(dump):
    seqs = [int(line.split(b' ', 1)[0]) for line in dump.splitlines() if line[:1].isdigit()]
    return max(seqs) if seqs else 0


def transaction(before, expected, owner_uid):
    """The provider records written since `before` (a sequence number): exactly `expected`
    ('name host result'), in order, all by one service process that is no agent and has no
    principal (subject 0/0, uid and euid 0), each naming the owner as actor; and no refused
    device request anywhere in that span."""
    dump = dump_now()
    rows = [row for row in setup_rows(dump) if int(row['seq']) > before]
    got = [f"{row['name']} {row['host']} {row['result']}" for row in rows]
    assert got == expected, (got, expected)
    assert len({row['pid'] for row in rows}) == 1, rows
    assert all(row['id'] == '0' and row['acts'] == '0' and not row['agent'] and row['uid'] == '0'
               and row['euid'] == '0' and row['actor'] == str(owner_uid) for row in rows), rows
    span = [line for line in dump.decode(errors='replace').splitlines()
            if line[:1].isdigit() and int(rows[0]['seq']) <= int(line.split(' ', 1)[0]) <= int(rows[-1]['seq'])]
    assert not any(' refuse-device ' in line for line in span), span
    return dump


def no_provider_records_since(before):
    rows = [row for row in setup_rows(dump_now()) if int(row['seq']) > before]
    assert not rows, rows


def owner_ids():
    entry = pwd.getpwnam(OWNER)
    return entry.pw_uid, entry.pw_gid


def lsm_set(op, rights):
    """lsm_set_self_attr(LSM_ATTR_CURRENT, {LSM_ID_WAY, struct way_op}) on this thread."""
    value = struct.pack('<IIQ', op, 0, rights)
    ctx = struct.pack('<QQQQ', 200, 0, 32 + len(value), len(value)) + value  # struct lsm_ctx
    buf = ctypes.create_string_buffer(ctx, len(ctx))
    if LIBC.syscall(460, 100, buf, len(ctx), 0) != 0:
        raise OSError(ctypes.get_errno(), 'lsm_set_self_attr')


def peer_principal(pid):
    fd = os.pidfd_open(pid)
    try:
        with open('/dev/way', 'rb', buffering=0) as way:
            buf = bytearray(struct.pack('<iIQQII', fd, 0, 0, 0, 0, 0))
            fcntl.ioctl(way, WAY_IOC_PEER, buf)
        _, _, ident, rights, flags, acts_for = struct.unpack('<iIQQII', buf)
        return ident, rights, flags, acts_for
    finally:
        os.close(fd)


def proc_caps(pid):
    status = Path(f'/proc/{pid}/status').read_text()
    return {key: int(value, 16) for key, value in re.findall(r'^(Cap\w+):\s+([0-9a-f]+)$', status, re.M)}


def service_pids():
    found = cmd('pgrep', '-f', '^/usr/lib/way-image/way-ai-setup serve$')
    return [int(pid) for pid in found.stdout.split()]


def as_owner_on_terminal(argv, mint=False, user=OWNER):
    """argv as `user` on a new pseudo-terminal that user owns and controls (its session
    leader, in the foreground). mint: become an agent first, keeping the owner's groups."""
    entry = pwd.getpwnam(user)
    master, slave = os.openpty()
    os.fchown(slave, entry.pw_uid, entry.pw_gid)
    os.fchmod(slave, 0o620)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(master)
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            for fd in (0, 1, 2):
                os.dup2(slave, fd)
            os.initgroups(user, entry.pw_gid)
            os.setresgid(entry.pw_gid, entry.pw_gid, entry.pw_gid)
            os.setresuid(entry.pw_uid, entry.pw_uid, entry.pw_uid)
            if mint:
                lsm_set(2, 0)  # WAY_OP_MINT_AGENT: an agent of this user, no rights kept
            os.execve(argv[0], argv, {'PATH': '/usr/local/bin:/usr/bin:/bin', 'TERM': 'dumb',
                                      'HOME': entry.pw_dir})
        finally:
            os._exit(127)
    os.close(slave)
    return pid, master


def drive(pid, master, answers, timeout=20):
    transcript = b''
    for marker, answer in answers:
        deadline = time.monotonic() + timeout
        while marker not in transcript:
            assert time.monotonic() < deadline, ('prompt did not arrive', marker, transcript)
            if select.select([master], [], [], .1)[0]:
                transcript += os.read(master, 4096)
        if answer is not None:
            os.write(master, answer)
    return transcript


def finish(pid, master, transcript=b'', timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        ended, status = os.waitpid(pid, os.WNOHANG)
        if select.select([master], [], [], .1)[0]:
            try:
                transcript += os.read(master, 4096)
            except OSError:
                pass
        if ended:
            return os.waitstatus_to_exitcode(status), transcript
        assert time.monotonic() < deadline, ('client did not end', transcript)


def owner_request(operation, key=None, endpoint=None, cancel=False):
    earlier = set(service_pids())  # instances serving other connections (a held one)
    pid, master = as_owner_on_terminal([CLIENT, operation])
    try:
        answers = []
        if operation != 'remove':
            answers = [(b'HTTPS provider endpoint:', endpoint.encode() + b'\n'),
                       (b'Provider model name:', b'test-model\n'),
                       (b'Provider key (input hidden):', None)]
        transcript = drive(pid, master, answers)
        if operation != 'remove':
            assert not termios.tcgetattr(master)[3] & termios.ECHO, 'key prompt echoes'
            pids = sorted(set(service_pids()) - earlier)
            assert len(pids) == 1, (pids, earlier)  # exactly one instance serves this request
            service = pids[0]
            assert resource.prlimit(service, resource.RLIMIT_CORE) == (0, 0)
            assert proc_metadata_safe(service)
            caps = proc_caps(service)
            assert caps['CapEff'] == SETUP_CAPS and caps['CapBnd'] == SETUP_CAPS and caps['CapAmb'] == 0, caps
            ident, rights, flags, acts_for = peer_principal(service)
            assert (ident, rights, flags, acts_for) == (0, RIGHT_AUDIT_WRITE, 0, 0), (ident, rights, flags, acts_for)
            if cancel:
                os.write(master, token[:10].encode())
                os.write(master, b'\x03')
            else:
                os.write(master, key.encode() + b'\n')
        status, transcript = finish(pid, master, transcript)
        deadline = time.monotonic() + 10
        while set(service_pids()) - earlier and time.monotonic() < deadline:  # it restores the terminal as it ends
            time.sleep(.1)
        assert not set(service_pids()) - earlier, 'the setup service did not end'
        assert token.encode() not in transcript and wrong.encode() not in transcript, 'key on the terminal'
        assert termios.tcgetattr(master)[3] & termios.ECHO, 'echo stayed off'
        return status, transcript
    finally:
        os.close(master)


def refused_client(argv_user, expected, mint=False, before=None, asked=False):
    """Refused with `expected`; before polkit is asked (no dialog notice) unless `asked`."""
    pid, master = as_owner_on_terminal([CLIENT, 'remove'], mint=mint, user=argv_user)
    try:
        status, transcript = finish(pid, master)
    finally:
        os.close(master)
    assert status == 1 and expected.encode() in transcript and \
        (b'confirm with your password' in transcript) == asked and b'HTTPS provider endpoint' not in transcript, \
        (argv_user, mint, transcript)
    if before is not None:
        no_provider_records_since(before)
    return transcript


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), StandIn)
server.daemon_threads = True
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(str(PAYLOAD / 'server.pem'), str(PAYLOAD / 'server.key'))
server.socket = tls.wrap_socket(server.socket, server_side=True)
from threading import Thread
thread = Thread(target=server.serve_forever, daemon=True)
thread.start()
started = time.monotonic()
endpoint = f'https://localhost:{server.server_port}/answer'

try:
    print('WAY-ASK guest core_pattern: ' + Path('/proc/sys/kernel/core_pattern').read_text().strip(),
          flush=True)
    Path('/etc/way/image-version').parent.mkdir(exist_ok=True)
    Path('/etc/way/image-version').write_text('1\n')
    read_fd, write_fd = os.pipe()
    witness = subprocess.Popen(['/way/payload/bin/trace-execs', str(read_fd), '--leak-selftest'],
                               pass_fds=(read_fd,), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(read_fd)
    os.write(write_fd, f'{token}\n{wrong}\n'.encode())
    os.close(write_fd)
    trace_output = witness.communicate(timeout=5)
    assert witness.returncode == 99 and token.encode() not in b''.join(trace_output), \
        'exec tracer did not fail on a real argv leak'
    assert Path(CLIENT).is_file() and Path('/usr/lib/way-image/way-ai-setup').is_file(), 'setup client or helper missing'
    assert not Path('/usr/bin/pkexec').exists(), 'pkexec is installed'
    owner_uid, owner_gid = owner_ids()
    assert grp.getgrgid(owner_gid).gr_name == OWNER and grp.getgrgid(owner_gid).gr_mem in ([], [OWNER])
    sock = os.stat('/run/way-ai-setup.sock')
    assert stat.S_ISSOCK(sock.st_mode) and stat.S_IMODE(sock.st_mode) == 0o660 and \
        (sock.st_uid, sock.st_gid) == (0, owner_gid), sock
    assert cmd('systemctl', 'is-active', 'way-ai-setup.socket').stdout.strip() == b'active'
    print('WAY-ASK setup socket root:wayuser 0660, active, no pkexec: PASS', flush=True)

    # Direct invocation from a root context that holds the audit authority stays (contract 1).
    for principal in ('way-second', 'way-agent', 'way-system-agent'):
        pwd.getpwnam(principal)
        denied = cmd('runuser', '-u', principal, '--', '/usr/lib/way-image/way-ai-setup', 'remove')
        assert denied.returncode != 0 and b'run as administrator inside an installed Way guest' in denied.stderr, \
            (principal, denied)
    print('WAY-ASK second user and agent principals refused the direct helper: PASS', flush=True)
    for sent_signal in (signal.SIGINT, signal.SIGQUIT, signal.SIGUSR1):
        interrupted_prompt(endpoint, sent_signal)
    with recording_core_pattern() as records:
        prove_dumpable_control(records)
        interrupted_prompt(endpoint, signal.SIGSEGV, records)
    direct_setup('set', [(b'HTTPS provider endpoint:', endpoint), (b'Provider model name:', 'test-model'),
                         (b'Provider key (input hidden):', token)])
    direct_setup('remove', [])
    rows = setup_rows(dump_now())
    assert [f"{r['name']} {r['host']} {r['result']}" for r in rows[-4:]] == [
        'prepare.intent none pending', 'prepare.outcome none ready', 'remove.intent localhost pending',
        'remove.outcome localhost removed'] and rows[-1]['actor'] == '0', rows[-4:]
    print('WAY-ASK direct root setup and removal, exec-traced, actor uid 0: PASS', flush=True)
    # The defect itself, as a control: root whose Way rights a session left (MINT and
    # CONSENT_ISSUE, desktop/prompt/pam_way_rights.c) cannot write the first record, so changes nothing.
    before = last_seq(dump_now())
    stripped = subprocess.run(['/usr/lib/way-image/way-ai-setup', 'set'], capture_output=True, timeout=20,
                              stdin=subprocess.DEVNULL,
                              preexec_fn=lambda: lsm_set(1, (1 << 0) | (1 << 4)))
    assert stripped.returncode == 1 and b'audit refused provider change' in stripped.stderr, stripped
    no_provider_records_since(before)
    assert not Path('/etc/wayllm/providers.d/primary.conf').exists()
    print('WAY-ASK control: root holding only the session rights is refused its first record: PASS', flush=True)

    # Refused through the socket before any prompt or record (contract 1 and 2).
    before = last_seq(dump_now())
    for user in ('way-second', 'way-agent'):
        refused_client(user, 'only the machine owner can configure AI', before=before)
    print('WAY-ASK a second user and a separate-uid agent cannot connect (socket mode): PASS', flush=True)
    # An agent as the launcher makes one, with the owner's uid: its Landlock domain lets it execute
    # only /usr/lib/way-w1 and connect only the agent socket, and its group is not the owner's.
    pid, master = as_owner_on_terminal(['/usr/lib/way-w1/way-launch', 'agent', '--uid', str(owner_uid),
                                        CLIENT, 'remove'], user='root')
    try:
        status, transcript = finish(pid, master)
    finally:
        os.close(master)
    assert status != 0 and b'confirm with your password' not in transcript, transcript
    no_provider_records_since(before)
    refused_client(OWNER, 'an agent cannot configure AI', mint=True, before=before)
    print('WAY-ASK agents of the owner\'s uid refused (minted in place: by the service): PASS', flush=True)
    refused_client('root', 'only the machine owner can configure AI', before=before)
    print('WAY-ASK root through the socket refused (the owner only): PASS', flush=True)
    refused_client(OWNER, 'not authorized', before=before, asked=True)
    print('WAY-ASK the owner without a local active session: polkit says no, no prompt, no record: PASS', flush=True)
    journal = cmd('journalctl', '-b', '-o', 'cat', '--no-pager', '-u', 'way-ai-setup@*')
    for reason in (b'an agent cannot configure AI', b'only the machine owner can configure AI', b'not authorized'):
        assert reason in journal.stdout, reason
    print('WAY-ASK every refusal named in the service journal, no input in it: PASS', flush=True)

    INSTANCE_RULE.write_text('// Instance test only (tests/way-ask/guest_modes.py): the owner without a session.\n'
                             'polkit.addRule(function(action, subject) {\n'
                             '    if (action.id == "org.waylinux.ai-setup" && subject.user == "wayuser")\n'
                             '        return polkit.Result.YES;\n});\n')
    time.sleep(2)  # polkitd reloads its rules on the change
    try:
        before = last_seq(dump_now())
        status, transcript = owner_request('set', key=token, endpoint=endpoint)
        assert status == 0 and b'AI provider configured.' in transcript, transcript
        transaction(before, ['prepare.intent none pending', 'prepare.outcome none ready',
                             'set.intent localhost pending', 'set.outcome localhost activated'], owner_uid)
        key = active_key()
        broker_account = pwd.getpwnam('way-ask')
        assert key.read_text() == token and stat.S_IMODE(key.stat().st_mode) == 0o600 and \
            (key.stat().st_uid, key.stat().st_gid) == (broker_account.pw_uid, broker_account.pw_gid)
        assert stat.S_IMODE(key.parent.stat().st_mode) == 0o700 and key.parent.stat().st_uid == broker_account.pw_uid
        assert stat.S_IMODE(Path('/etc/wayllm/providers.d/primary.conf').stat().st_mode) == 0o644
        answer = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
        assert answer.returncode == 0 and b'[AI MODEL/UNVALIDATED] Local test double answer.' in answer.stdout, answer
        assert requests and requests[-1][0] == 'Bearer ' + token
        print('WAY-ASK the owner set a key through the service: records exact, service as subject, owner as actor, '
              'key private, broker answering: PASS', flush=True)
        before = last_seq(dump_now())
        status, transcript = owner_request('replace', key=wrong, endpoint=endpoint)
        assert status == 0, transcript
        transaction(before, ['prepare.intent none pending', 'prepare.outcome none ready',
                             'replace.intent localhost pending', 'replace.outcome localhost activated'], owner_uid)
        refused = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
        assert refused.returncode == 1 and b'provider authentication refused' in refused.stdout, refused
        before = last_seq(dump_now())
        status, transcript = owner_request('replace', endpoint=endpoint, cancel=True)
        assert status != 0, transcript
        transaction(before, ['prepare.intent none pending', 'prepare.outcome none ready',
                             'replace.outcome none unchanged'], owner_uid)
        assert active_key().read_text() == wrong
        print('WAY-ASK replace, then Ctrl+C at the key prompt: unchanged, echo back: PASS', flush=True)
        # The client killed during the key read; the service killed during it (the client puts
        # the terminal back); neither leaves the lock held.
        for victim in ('client', 'service'):
            before = last_seq(dump_now())
            pid, master = as_owner_on_terminal([CLIENT, 'replace'])
            try:
                drive(pid, master, [(b'HTTPS provider endpoint:', endpoint.encode() + b'\n'),
                                    (b'Provider model name:', b'test-model\n'),
                                    (b'Provider key (input hidden):', token[:6].encode())])
                os.kill(pid if victim == 'client' else service_pids()[0], signal.SIGKILL)
                status, transcript = finish(pid, master)
                deadline = time.monotonic() + 10
                while service_pids() and time.monotonic() < deadline:
                    time.sleep(.1)
                assert termios.tcgetattr(master)[3] & termios.ECHO, f'echo stayed off after the {victim} died'
            finally:
                os.close(master)
            rows = [f"{r['name']} {r['host']} {r['result']}" for r in setup_rows(dump_now()) if int(r['seq']) > before]
            assert rows == ['prepare.intent none pending', 'prepare.outcome none ready'] + \
                (['replace.outcome none unchanged'] if victim == 'client' else []), rows
            if victim == 'service':
                assert b'the setup service ended without an answer' in transcript, transcript
        status, transcript = owner_request('replace', key=token, endpoint=endpoint)
        assert status == 0 and active_key().read_text() == token, transcript
        print('WAY-ASK client or service killed at the key prompt: echo back, no change, lock free: PASS', flush=True)
        # A held connection reserves nothing; a burst of refused connections does not fail the socket.
        held = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        held.connect('/run/way-ai-setup.sock')
        assert held.recv(64).startswith(b'R1'), 'root must be refused at once'
        held.close()
        holder_pid = os.fork()
        if holder_pid == 0:
            os.setresgid(owner_gid, owner_gid, owner_gid)
            os.setgroups([owner_gid])
            os.setresuid(owner_uid, owner_uid, owner_uid)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            s.connect('/run/way-ai-setup.sock')
            time.sleep(15)
            os._exit(0)
        time.sleep(.5)
        status, transcript = owner_request('replace', key=token, endpoint=endpoint)
        assert status == 0, transcript
        os.waitpid(holder_pid, 0)
        accepted = 0
        for n in range(250):
            burst = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            burst.settimeout(2)
            try:
                burst.connect('/run/way-ai-setup.sock')
                accepted += 1
            except OSError:
                pass  # refused or not accepted in time while the instances are at their limit
            burst.close()
        # The socket's poll limit and backlog decide how many a burst gets in; the contract's
        # property is what follows: the socket stays active and an authorised request is served.
        print(f'WAY-ASK burst: {accepted} of 250 connections taken while the limits held', flush=True)
        time.sleep(1)
        assert cmd('systemctl', 'is-active', 'way-ai-setup.socket').stdout.strip() == b'active'
        status, transcript = owner_request('replace', key=token, endpoint=endpoint)
        assert status == 0, transcript
        print('WAY-ASK a held connection and 250 refused connections in a burst leave setup available: PASS', flush=True)
        # The service's children: no capability, no Way right, no new privileges; their emit,
        # network and unrelated write refused. A recording wrapper runs the real program after it.
        # Inside the service's sandbox only its three folders are writable: the lock folder holds the log.
        probe_log = Path('/run/way-ai-setup/child-probe.log')
        probe_log.unlink(missing_ok=True)
        # The validator is the broker's launcher (/usr/local/bin/wayllm-broker, image/ai_setup.rs BROKER).
        probed = ('/usr/bin/pkcheck', '/usr/bin/systemctl', '/usr/local/bin/wayllm-broker')
        for program in probed:
            os.rename(program, program + '.way-real')
            Path(program).write_text(f'''#!/usr/bin/python3 -I
import ctypes, errno, json, os, socket, struct, sys
from pathlib import Path
parent = Path(f'/proc/{{os.getppid()}}/comm').read_text().strip()
if parent == 'way-ai-setup':
    libc = ctypes.CDLL(None, use_errno=True)
    status = {{k: v.strip() for k, v in (l.split(':', 1) for l in Path('/proc/self/status').read_text().splitlines())}}
    buf = ctypes.create_string_buffer(64)
    size = ctypes.c_uint32(64)
    struct.pack_into('<Q', buf, 0, 200)
    n = libc.syscall(459, 100, buf, ctypes.byref(size), 1)
    rights = struct.unpack_from('<Q', buf.raw, 32 + 8)[0] if n == 1 else None
    try:
        with open('/dev/way', 'rb', buffering=0) as way:
            import fcntl
            fcntl.ioctl(way, {WAY_IOC_AUDIT_EMIT:#x}, bytearray(256))
        emit = 'written'
    except OSError as error:
        emit = errno.errorcode.get(error.errno, str(error.errno))
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close(); net = 'allowed'
    except OSError as error:
        net = errno.errorcode.get(error.errno, str(error.errno))
    try:
        Path('/etc/way-ai-child-probe').write_text('x'); write = 'allowed'
    except OSError as error:
        write = errno.errorcode.get(error.errno, str(error.errno))
    with open({str(probe_log)!r}, 'a') as log:
        log.write(json.dumps({{'program': sys.argv[0], 'argv': sys.argv, 'environ': dict(os.environ),
                              'CapEff': status['CapEff'], 'CapPrm': status['CapPrm'],
                              'CapAmb': status['CapAmb'], 'NoNewPrivs': status['NoNewPrivs'], 'rights': rights,
                              'emit': emit, 'net': net, 'write': write}}) + '\\n')
os.execv(sys.argv[0] + '.way-real', [sys.argv[0], *sys.argv[1:]])
''')
            os.chmod(program, 0o755)
        try:
            status, transcript = owner_request('replace', key=token, endpoint=endpoint)
            assert status == 0, transcript
        finally:
            for program in probed:
                os.replace(program + '.way-real', program)
        probes = [json.loads(line) for line in probe_log.read_text().splitlines()]
        (RESULTS / 'child-probe.log').write_text(probe_log.read_text())
        probe_log.unlink()
        assert {p['program'] for p in probes} == set(probed) and \
            all(p['CapEff'] == p['CapPrm'] == p['CapAmb'] == '0000000000000000' and p['NoNewPrivs'] == '1'
                and p['rights'] == 0 and p['emit'] == 'EPERM' and p['net'] in ('EAFNOSUPPORT', 'EACCES')
                and p['write'] == 'EROFS' for p in probes), probes
        assert not Path('/etc/way-ai-child-probe').exists()
        # The key was typed before the validator and systemctl ran: it is in no child's arguments
        # or environment.
        seen = json.dumps([[p['argv'], p['environ']] for p in probes])
        assert token not in seen and wrong not in seen and '--check-config-file' in seen, 'a key reached a child'
        print('WAY-ASK the service\'s children (pkcheck, the validator, systemctl): no capability, no Way right, '
              'emit, network and write refused, no key in their arguments or environment: PASS',
              flush=True)
        # Each capability of the bounding set is needed: without it the change fails, unchanged.
        dropin = Path('/etc/systemd/system/way-ai-setup@.service.d/way-cap-test.conf')
        dropin.parent.mkdir(parents=True, exist_ok=True)
        names = {'CAP_CHOWN': 'prepare.outcome none failed', 'CAP_DAC_OVERRIDE': 'prepare.outcome none failed',
                 'CAP_FOWNER': 'prepare.outcome none failed', 'CAP_AUDIT_WRITE': None}
        try:
            for missing, last in names.items():
                kept = ' '.join(name for name in names if name != missing)
                dropin.write_text(f'[Service]\nCapabilityBoundingSet=\nCapabilityBoundingSet={kept}\n')
                assert cmd('systemctl', 'daemon-reload').returncode == 0
                before = last_seq(dump_now())
                configured = Path('/etc/wayllm/providers.d/primary.conf').read_bytes()
                pid, master = as_owner_on_terminal([CLIENT, 'replace'])
                try:
                    status, transcript = finish(pid, master)
                finally:
                    os.close(master)
                rows = [f"{r['name']} {r['host']} {r['result']}" for r in setup_rows(dump_now())
                        if int(r['seq']) > before]
                assert status == 1 and Path('/etc/wayllm/providers.d/primary.conf').read_bytes() == configured, \
                    (missing, transcript)
                assert (rows == [] and b'audit refused provider change' in transcript) if last is None else \
                    (rows == ['prepare.intent none pending', last]), (missing, rows, transcript)
                print(f'WAY-ASK without {missing} the service changes nothing: PASS', flush=True)
        finally:
            dropin.unlink(missing_ok=True)
            cmd('systemctl', 'daemon-reload')
        before = last_seq(dump_now())
        status, transcript = owner_request('remove')
        assert status == 0 and b'AI not configured. Provider and credential removed.' in transcript, transcript
        transaction(before, ['prepare.intent none pending', 'prepare.outcome none ready',
                             'remove.intent localhost pending', 'remove.outcome localhost removed'], owner_uid)
        assert not list(Path('/etc/wayllm/keys').iterdir()) and not Path('/etc/wayllm/providers.d/primary.conf').exists()
        answer = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
        assert answer.returncode == 3 and b'AI not configured' in answer.stdout
        print('WAY-ASK the owner removed the provider through the service: records exact, not configured: PASS',
              flush=True)
    finally:
        INSTANCE_RULE.unlink(missing_ok=True)
    pid = int(cmd('systemctl', 'show', 'wayllm-broker.service', '-p', 'MainPID', '--value').stdout)
    assert proc_metadata_safe(pid), 'guest root could not inspect broker argv and environment'
    leak_fixture = Path('/tmp/way-ai-readable-leak-fixture')
    leak_fixture.write_text(token)
    leak_fixture.chmod(0o644)
    scan = subprocess.run(['runuser', '-u', 'way-second', '--', 'python3', '/way/payload/scan_readable.py', '/tmp'],
                          input=f'{token}\n{wrong}\n'.encode(), capture_output=True, timeout=30)
    assert scan.returncode == 99 and token.encode() not in scan.stdout + scan.stderr, \
        'readable-file scanner missed injected leak'
    leak_fixture.unlink()
    scan = subprocess.run(['runuser', '-u', 'way-second', '--', 'python3', '/way/payload/scan_readable.py'],
                          input=f'{token}\n{wrong}\n'.encode(), capture_output=True, timeout=120)
    assert scan.returncode == 0 and b'WAY-ASK second-user readable-file scan: PASS' in scan.stdout, scan
    print(scan.stdout.decode().strip(), flush=True)
    journal = cmd('journalctl', '-b', '-o', 'export')
    assert journal.returncode == 0 and token.encode() not in journal.stdout and wrong.encode() not in journal.stdout
    (RESULTS / 'journal-export').write_bytes(journal.stdout)
    audit = dump_now()
    assert token.encode() not in audit and wrong.encode() not in audit
    (RESULTS / 'audit.log').write_bytes(audit)
    print('WAY-ASK no key in the journal, the audit chain or a second user\'s readable files: PASS', flush=True)
    print(f'WAY-ASK guest setup service suite: PASS ({round(time.monotonic() - started)}s)', flush=True)
finally:
    server.shutdown(); server.server_close(); thread.join(timeout=2)
    Path('/etc/way/image-version').unlink(missing_ok=True)
