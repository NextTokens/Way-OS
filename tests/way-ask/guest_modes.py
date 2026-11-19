#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed instance proof with an ephemeral key and loopback TLS test double."""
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


def setup(operation, answers):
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


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), StandIn)
server.daemon_threads = True
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(str(PAYLOAD / 'server.pem'), str(PAYLOAD / 'server.key'))
server.socket = tls.wrap_socket(server.socket, server_side=True)
from threading import Thread
thread = Thread(target=server.serve_forever, daemon=True)
thread.start()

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
    assert Path('/usr/local/bin/way-ai-setup').is_file() and \
        Path('/usr/lib/way-image/way-ai-setup').is_file(), 'setup helper or wrapper missing'
    for principal in ('way-second', 'way-agent', 'way-system-agent'):
        pwd.getpwnam(principal)
        denied = cmd('runuser', '-u', principal, '--', '/usr/lib/way-image/way-ai-setup', 'remove')
        assert denied.returncode != 0 and b'run as administrator inside an installed Way guest' in denied.stderr, \
            (principal, denied)
    print('WAY-ASK second user and agent principals refused direct helper: PASS', flush=True)
    for sent_signal in (signal.SIGINT, signal.SIGQUIT, signal.SIGUSR1):
        interrupted_prompt(f'https://localhost:{server.server_port}/answer', sent_signal)
    with recording_core_pattern() as records:
        prove_dumpable_control(records)
        interrupted_prompt(f'https://localhost:{server.server_port}/answer',
                           signal.SIGSEGV, records)
    assert not audit_has(b'"provider.key.set.outcome..actor_uid=0 host=localhost '
                         b'result=activated-restart-failed........"',
                         'provider.key.set.outcome', 'localhost', 'activated') and \
        not audit_has(b'"provider.key.remove.outcome..actor_uid=0 host=localhost '
                      b'result=removed-restart-failed........"',
                      'provider.key.remove.outcome', 'localhost', 'removed'), \
        'audit parser accepted an outcome prefix'
    setup('set', [(b'HTTPS provider endpoint:', f'https://localhost:{server.server_port}/answer'),
                  (b'Provider model name:', 'test-model'),
                  (b'Provider key (input hidden):', token)])
    key = active_key()
    assert key.stat().st_mode & 0o777 == 0o600
    assert key.parent.stat().st_mode & 0o777 == 0o700
    broker_account = pwd.getpwnam('way-ask')
    assert (key.stat().st_uid, key.stat().st_gid) == \
        (broker_account.pw_uid, broker_account.pw_gid), 'key owner was not assigned on the open file'
    assert cmd('runuser', '-u', 'nobody', '--', 'cat', str(key)).returncode != 0
    assert cmd('runuser', '-u', 'way-ask-route', '-g', 'way-ask', '--', 'cat', str(key)).returncode != 0
    assert cmd('runuser', '-u', 'nobody', '--', 'sh', '-c',
               'printf denied > /etc/wayllm/providers.d/primary.conf').returncode != 0
    answer = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
    assert answer.returncode == 0 and b'[AI MODEL/UNVALIDATED] Local test double answer.' in answer.stdout, answer
    assert requests and requests[-1][0] == 'Bearer ' + token
    setup('replace', [(b'HTTPS provider endpoint:', f'https://localhost:{server.server_port}/answer'),
                      (b'Provider model name:', 'test-model'),
                      (b'Provider key (input hidden):', wrong)])
    wrong_key = active_key()
    assert wrong_key != key and not key.exists() and wrong_key.read_text() == wrong
    refused = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
    assert refused.returncode == 1 and b'provider authentication refused' in refused.stdout, refused
    setup('replace', [(b'HTTPS provider endpoint:', f'https://localhost:{server.server_port}/answer'),
                      (b'Provider model name:', 'test-model'),
                      (b'Provider key (input hidden):', token)])
    key = active_key()
    assert key != wrong_key and not wrong_key.exists() and key.read_text() == token, \
        'replacement did not atomically switch the credential name'
    restored = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
    assert restored.returncode == 0, restored
    pid = int(cmd('systemctl', 'show', 'wayllm-broker.service', '-p', 'MainPID', '--value').stdout)
    assert proc_metadata_safe(pid), 'guest root could not inspect broker argv and environment'
    assert os.readlink(f'/proc/{pid}/cwd') == '/', 'guest root saw an unexpected broker cwd'
    print('WAY-ASK guest root read broker environment and actual cwd: PASS', flush=True)
    denied_proc = cmd('runuser', '-u', 'way-ask', '--', 'cat', f'/proc/{pid}/environ')
    assert denied_proc.returncode != 0 and not denied_proc.stdout, \
        'broker account could inspect the non-dumpable broker environment'
    leak_fixture = Path('/tmp/way-ai-readable-leak-fixture')
    leak_fixture.write_text(token)
    leak_fixture.chmod(0o644)
    scan = subprocess.run(['runuser', '-u', 'way-second', '--', 'python3',
                           '/way/payload/scan_readable.py', '/tmp'],
                          input=f'{token}\n{wrong}\n'.encode(), capture_output=True, timeout=30)
    assert scan.returncode == 99 and token.encode() not in scan.stdout + scan.stderr, \
        'readable-file scanner missed injected leak'
    leak_fixture.unlink()
    scan = subprocess.run(['runuser', '-u', 'way-second', '--', 'python3',
                           '/way/payload/scan_readable.py'],
                          input=f'{token}\n{wrong}\n'.encode(), capture_output=True, timeout=120)
    assert scan.returncode == 0 and b'WAY-ASK second-user readable-file scan: PASS' in scan.stdout, scan
    print(scan.stdout.decode().strip(), flush=True)
    journal = cmd('journalctl', '-b', '-o', 'export')
    assert journal.returncode == 0 and token.encode() not in journal.stdout and wrong.encode() not in journal.stdout
    (RESULTS / 'journal-export').write_bytes(journal.stdout)
    audit = cmd('/opt/way-ask/bin/way-audit-verify', '--dump')
    assert audit.returncode in (0, 2) and \
        audit_has(audit.stdout, 'provider.key.set.intent', 'localhost', 'pending') and \
        audit_has(audit.stdout, 'provider.key.set.outcome', 'localhost', 'activated') and \
        audit_has(audit.stdout, 'provider.key.replace.intent', 'localhost', 'pending') and \
        audit_has(audit.stdout, 'provider.key.replace.outcome', 'localhost', 'activated') and \
        token.encode() not in audit.stdout and \
        wrong.encode() not in audit.stdout, audit
    (RESULTS / 'audit-set.log').write_bytes(audit.stdout)
    for path in Path('/etc/wayllm').rglob('*'):
        if path.is_file() and path.stat().st_mode & 0o004:
            assert token.encode() not in path.read_bytes() and wrong.encode() not in path.read_bytes(), path
    assert token.encode() not in answer.stdout + answer.stderr + refused.stdout + refused.stderr
    assert wrong.encode() not in answer.stdout + answer.stderr + refused.stdout + refused.stderr
    print('WAY-ASK guest local TLS test double, replacement, refusal, private key, journal and process leak checks: PASS', flush=True)
    setup('remove', [])
    assert not key.exists()
    audit = cmd('/opt/way-ask/bin/way-audit-verify', '--dump')
    assert audit.returncode in (0, 2) and \
        audit_has(audit.stdout, 'provider.key.remove.intent', 'localhost', 'pending') and \
        audit_has(audit.stdout, 'provider.key.remove.outcome', 'localhost', 'removed') and \
        token.encode() not in audit.stdout and wrong.encode() not in audit.stdout, audit
    (RESULTS / 'audit-remove.log').write_bytes(audit.stdout)
    answer = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
    assert answer.returncode == 3 and b'AI not configured' in answer.stdout
    print('WAY-ASK guest removal returns to not-configured mode: PASS', flush=True)
    if not (Path('/usr/bin/pkexec').is_file() and os.access('/usr/bin/pkexec', os.X_OK)):
        print('WAY-ASK wrapper refusal checks: NOT RUN (pkexec absent)', flush=True)
        raise AssertionError('pkexec missing; refusal by policy was not exercised')
    for principal in ('way-second', 'way-agent', 'way-system-agent'):
        denied = cmd('runuser', '-u', principal, '--', '/usr/local/bin/way-ai-setup', 'remove')
        denial_text = (denied.stdout + denied.stderr).lower()
        assert denied.returncode != 0 and \
            (b'not authorized' in denial_text or b'not authorised' in denial_text) and \
            b'authentication agent' not in denial_text, (principal, denied)
    print('WAY-ASK second user and agent principals refused by polkit rule: PASS', flush=True)
finally:
    server.shutdown(); server.server_close(); thread.join(timeout=2)
    Path('/etc/way/image-version').unlink(missing_ok=True)
