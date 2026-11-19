#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Product broker and setup against a local TLS test double; no provider account."""
import http.server
import json
import os
from pathlib import Path
import resource
import select
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

BIN, SETUP, WORK = map(lambda value: Path(value).resolve(), sys.argv[1:4])
WORK.mkdir(mode=0o700, parents=True)
os.chmod(WORK, 0o700)
os.chdir(WORK)
os.environ['WAY_RUNTIME_DIR'] = '/proc/self/cwd'
os.environ['TMPDIR'] = str(WORK)
install = WORK / 'installed'
install.mkdir(mode=0o700)
(install / 'etc/wayllm/providers.d').mkdir(parents=True)
token = secrets.token_hex(24)
wrong = secrets.token_hex(24)
requests = []
processes = []
logs = []
checks = 0


def check(ok, name):
    global checks
    assert ok, name
    checks += 1
    print('  PASS', name, flush=True)


def openssl(*args):
    with open(WORK / 'certificate.log', 'ab') as log:
        subprocess.run(['openssl', *args], check=True, stdout=log, stderr=log)


openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=way-ai-test-ca', '-keyout', 'ca.key', '-out', 'ca.pem')
openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
        '-keyout', 'server.key', '-out', 'server.csr')
(WORK / 'extensions').write_text('subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n')
openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
        '-CAcreateserial', '-days', '1', '-extfile', 'extensions', '-out', 'server.pem')


class StandIn(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        requests.append((self.headers.get('Authorization'), json.loads(body)))
        answer = json.dumps({'choices': [{'message': {'content': 'Local stand-in answer.'}}]}).encode()
        self.send_response(200 if self.headers.get('Authorization') == 'Bearer ' + token else 401)
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), StandIn)
server.daemon_threads = True
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain('server.pem', 'server.key')
server.socket = tls.wrap_socket(server.socket, server_side=True)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()


def start(name, args):
    log = open(WORK / f'{name}-{len(logs)}.log', 'wb')
    logs.append(log)
    p = subprocess.Popen([str(BIN / name), *args], stdout=log, stderr=log, cwd=WORK)
    processes.append(p)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if b': ready' in Path(log.name).read_bytes():
            return p
        if p.poll() is not None:
            raise AssertionError(f'{name} failed: {Path(log.name).read_text()}')
        time.sleep(.01)
    raise AssertionError(f'{name} startup timed out')


def stop(p):
    p.terminate()
    p.wait(timeout=5)
    check(p.returncode == 0, 'clean service stop')


def ai(*args):
    return subprocess.run([str(BIN / 'ai'), *args], cwd=WORK, capture_output=True, timeout=5)


def setup_env(test_root, broker_path=None):
    return {**os.environ, 'WAY_AI_SETUP_TEST_ROOT': str(test_root),
            'WAY_AI_SETUP_TEST_BROKER': str(broker_path or BIN / 'wayllm-broker')}


def setup(operation, endpoint='', model='', key='', test_root=install,
          expected=0, broker_path=None):
    env = setup_env(test_root, broker_path)
    p = subprocess.Popen([str(SETUP), operation], cwd=WORK, env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(p)
    listing = (Path('/proc') / str(p.pid) / 'cmdline').read_bytes()
    environment = (Path('/proc') / str(p.pid) / 'environ').read_bytes()
    check(token.encode() not in listing + environment and wrong.encode() not in listing + environment,
          'setup initial argv and environment exclude the key')
    data = f'{endpoint}\n{model}\n{key}\n'.encode() if operation != 'remove' else b''
    output, error = p.communicate(data, timeout=5)
    check(p.returncode == expected and token.encode() not in output + error and wrong.encode() not in output + error,
          f'{operation} exits {expected} without printing the key')


def broker():
    return start('wayllm-broker', ['--config', str(install / 'etc/wayllm/providers.d'),
                                  '--keys', str(install / 'etc/wayllm/keys'),
                                  '--ca-file', str(WORK / 'ca.pem')])


def active_key():
    config = (install / 'etc/wayllm/providers.d/primary.conf').read_text()
    name = next(line.removeprefix('key_name = ') for line in config.splitlines()
                if line.startswith('key_name = '))
    return install / 'etc/wayllm/keys' / name


try:
    failure_root = WORK / 'failed-install'
    failure_root.mkdir()
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token,
          test_root=failure_root, expected=1, broker_path=Path('/bin/false'))
    check(not list((failure_root / 'etc/wayllm/keys').iterdir()) and
          not (failure_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          b'provider.key.set.failed' in (failure_root / 'audit.log').read_bytes(),
          'failed staged parse removes the new key and records failure')
    setup('set', f'https://localhost:{server.server_port}/answer\tbad', 'test-model', token,
          test_root=failure_root, expected=1)
    check(not list((failure_root / 'etc/wayllm/keys').iterdir()),
          'unprintable endpoint refused before activation')
    stale = failure_root / 'etc/wayllm/providers.d/primary.conf.new'
    stale.write_text('occupied staging name\n')
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token,
          test_root=failure_root, expected=1)
    check(stale.read_text() == 'occupied staging name\n' and
          not list((failure_root / 'etc/wayllm/keys').iterdir()),
          'failed config create cleans only this invocation’s key')
    stale.unlink()
    lock_root = WORK / 'locked-install'
    lock_root.mkdir()
    first = subprocess.Popen([str(SETUP), 'set'], env=setup_env(lock_root),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(first)
    check(bool(select.select([first.stdout], [], [], 5)[0]) and
          b'HTTPS provider endpoint:' in os.read(first.stdout.fileno(), 80),
          'first setup acquired lock before prompting')
    second = subprocess.Popen([str(SETUP), 'remove'], env=setup_env(lock_root),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(second)
    time.sleep(.1)
    check(second.poll() is None, 'remove waits for active setup lock')
    first.communicate(f'https://localhost:{server.server_port}/answer\ntest-model\n{token}\n'.encode(), timeout=5)
    check(first.returncode == 0, 'locked setup completed')
    second.communicate(timeout=5)
    check(second.returncode == 0 and
          not (lock_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          not list((lock_root / 'etc/wayllm/keys').iterdir()),
          'waiting removal completed after setup without resurrecting its key')
    b = broker()
    a = start('way-askd', [])
    result = ai('hello')
    check(result.returncode == 3 and b'[AI ERROR] AI not configured.' in result.stdout and
          not requests, 'no provider: CLI returns mode and sends no request')
    result = ai('--provider', 'mock', 'hello')
    check(result.returncode == 3 and b'[AI ERROR] AI not configured.' in result.stdout,
          'product refuses explicit mock name')
    packet = struct.pack('<HHIQIIII16s48s', 3, 17, 1, 0, 32, 0, 0, 5, b'', b'') + b'hello'
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.connect('/proc/self/cwd/wayllm-broker.sock')
        s.send(packet)
        response = s.recv(4096)
    check(struct.unpack_from('<i', response, 8)[0] == -21,
          'direct broker cannot bypass not-configured mode')
    stop(b)
    endpoint = f'https://localhost:{server.server_port}/answer'
    setup('set', endpoint, 'test-model', token)
    check(subprocess.run([str(BIN / 'wayllm-broker'), '--check-config-file',
                          str(install / 'etc/wayllm/providers.d/primary.conf')],
                         capture_output=True, timeout=5).returncode == 0,
          'broker parser accepts activated provider file')
    malformed = WORK / 'malformed-provider.conf'
    malformed.write_text('name = primary\nbase_url = https://localhost/answer\n')
    check(subprocess.run([str(BIN / 'wayllm-broker'), '--check-config-file', str(malformed)],
                         capture_output=True, timeout=5).returncode == 1,
          'broker parser refuses malformed staged file')
    key_file = active_key()
    check(key_file.stat().st_mode & 0o777 == 0o600 and
          key_file.parent.stat().st_mode & 0o777 == 0o700,
          'credential is in private 0600 file under 0700 directory')
    for path in (install / 'etc/wayllm').rglob('*'):
        if path.is_file() and path.stat().st_mode & 0o004:
            check(token.encode() not in path.read_bytes(),
                  'world-readable provider file contains no key')
    b = broker()
    result = ai('hello')
    check(result.returncode == 0 and b'[AI MODEL/UNVALIDATED] Local stand-in answer.' in result.stdout and
          requests[-1][0] == 'Bearer ' + token, 'configured state reaches local TLS stand-in')
    before = len(requests)
    key_file.chmod(0o644)
    result = ai('hello')
    check(result.returncode == 3 and b'credential is missing or unsafe' in result.stdout and
          len(requests) == before, 'unsafe key is not configured and makes no request')
    check(ai('--tokens', '999', 'hello').returncode == 3 and len(requests) == before,
          'missing key state takes precedence over token budget')
    key_file.chmod(0o600)
    before = len(requests)
    check(ai('--tokens', '999', 'hello').returncode == 1 and len(requests) == before,
          'configured over-budget request refused without dispatch')
    setup('replace', endpoint, 'test-model', wrong)
    check(active_key() != key_file and not key_file.exists(),
          'replacement switches to a fresh key name and retires the old file')
    before = len(requests)
    check(ai('hello').returncode == 3 and len(requests) == before,
          'old broker cannot send replacement key to old endpoint before reload')
    stop(b)
    b = broker()
    result = ai('hello')
    check(result.returncode == 1 and b'provider authentication refused' in result.stdout,
          'wrong key is configured but refused')
    setup('replace', endpoint, 'test-model', token)
    stop(b)
    b = broker()
    check(ai('hello').returncode == 0, 'replacement restores configured answer')
    setup('replace', 'https://localhost:1/answer', 'test-model', token)
    stop(b)
    b = broker()
    result = ai('hello')
    check(result.returncode == 1 and b'provider transport failed' in result.stdout,
          'unreachable endpoint is configured but unavailable')
    key_file = active_key()
    setup('remove')
    stop(b)
    b = broker()
    check(ai('hello').returncode == 3 and not key_file.exists(),
          'remove returns to not-configured mode')
    audit = (install / 'audit.log').read_bytes()
    check(b'provider.key.set.intent' in audit and b'provider.key.set.complete' in audit and
          audit.count(b'provider.key.replace.intent') == 3 and
          audit.count(b'provider.key.replace.complete') == 3 and
          b'provider.key.remove.intent' in audit and b'provider.key.remove.complete' in audit and
          b'host=localhost' in audit and token.encode() not in audit and wrong.encode() not in audit,
          'audit records intent, outcome, actor and host, never key bytes')
    for p in (a, b):
        proc = Path('/proc') / str(p.pid)
        check(token.encode() not in (proc / 'cmdline').read_bytes() + (proc / 'environ').read_bytes() and
              wrong.encode() not in (proc / 'cmdline').read_bytes() + (proc / 'environ').read_bytes(),
              'service argv and environment contain no key')
        check(resource.prlimit(p.pid, resource.RLIMIT_CORE) == (0, 0),
              'service core dumps disabled')
    stop(a); stop(b)
    for path in [*WORK.rglob('*.log'), *install.rglob('*.conf')]:
        data = path.read_bytes()
        check(token.encode() not in data and wrong.encode() not in data,
              'logs and public configuration contain no key')
    print(f'PASS product AI modes and local TLS test double: {checks} checks', flush=True)
finally:
    for p in processes:
        if p.poll() is None:
            p.terminate(); p.wait(timeout=5)
    server.shutdown(); server.server_close(); thread.join(timeout=2)
    for log in logs:
        log.close()
