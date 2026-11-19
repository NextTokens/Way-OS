#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed instance proof with an ephemeral key and loopback TLS test double."""
import http.server
import json
import os
from pathlib import Path
import pty
import resource
import select
import secrets
import ssl
import subprocess
import time

RESULTS = Path('/way/results')
PAYLOAD = Path('/way/payload')
token = secrets.token_hex(24)
wrong = secrets.token_hex(24)
requests = []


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


def setup(operation, answers):
    pid, tty = pty.fork()
    if pid == 0:
        os.execv('/opt/way-ask/bin/way-ai-setup', ['way-ai-setup', operation])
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
                assert resource.prlimit(pid, resource.RLIMIT_CORE) == (0, 0)
                proc = Path('/proc') / str(pid)
                metadata = (proc / 'cmdline').read_bytes() + (proc / 'environ').read_bytes()
                assert token.encode() not in metadata and wrong.encode() not in metadata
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
        (RESULTS / f'setup-{operation}.log').write_bytes(transcript)
    finally:
        os.close(tty)
        if not reaped:
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), StandIn)
server.daemon_threads = True
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(str(PAYLOAD / 'server.pem'), str(PAYLOAD / 'server.key'))
server.socket = tls.wrap_socket(server.socket, server_side=True)
from threading import Thread
thread = Thread(target=server.serve_forever, daemon=True)
thread.start()

try:
    Path('/etc/way/image-version').parent.mkdir(exist_ok=True)
    Path('/etc/way/image-version').write_text('1\n')
    setup('set', [(b'HTTPS provider endpoint:', f'https://localhost:{server.server_port}/answer'),
                  (b'Provider model name:', 'test-model'),
                  (b'Provider key (input hidden):', token)])
    key = active_key()
    assert key.stat().st_mode & 0o777 == 0o600
    assert key.parent.stat().st_mode & 0o777 == 0o700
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
    proc = Path('/proc') / str(pid)
    metadata = (proc / 'cmdline').read_bytes() + (proc / 'environ').read_bytes()
    assert token.encode() not in metadata and wrong.encode() not in metadata
    journal = cmd('journalctl', '-b', '-o', 'export')
    assert journal.returncode == 0 and token.encode() not in journal.stdout and wrong.encode() not in journal.stdout
    (RESULTS / 'journal-export').write_bytes(journal.stdout)
    audit = cmd('/opt/way-ask/bin/way-audit-verify', '--dump')
    assert audit.returncode in (0, 2) and b'provider.key.set' in audit.stdout and \
        b'provider.key.replace' in audit.stdout and token.encode() not in audit.stdout and \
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
    assert audit.returncode in (0, 2) and b'provider.key.remove' in audit.stdout and \
        token.encode() not in audit.stdout and wrong.encode() not in audit.stdout, audit
    (RESULTS / 'audit-remove.log').write_bytes(audit.stdout)
    answer = cmd('runuser', '-u', 'nobody', '--', 'ai', 'hello')
    assert answer.returncode == 3 and b'AI not configured' in answer.stdout
    print('WAY-ASK guest removal returns to not-configured mode: PASS', flush=True)
finally:
    server.shutdown(); server.server_close(); thread.join(timeout=2)
    Path('/etc/way/image-version').unlink(missing_ok=True)
