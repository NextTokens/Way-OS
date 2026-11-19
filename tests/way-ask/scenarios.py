#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""External tests: real shim sockets, real processes, private HTTPS with an ephemeral CA."""
import concurrent.futures
import contextlib
import errno
import fcntl
import http.server
import errno
import json
import os
from pathlib import Path
import pty
import secrets
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import termios
import threading
import time
import tty

BIN, WORK = map(lambda p: Path(p).resolve(), sys.argv[1:3])
WORK.mkdir(parents=True, exist_ok=True)
os.chmod(WORK, 0o700)
os.chdir(WORK)
# All service children inherit WORK as cwd, so this keeps AF_UNIX names short
# regardless of the checkout's absolute path.
SOCKETS = Path('/proc/self/cwd')
os.environ['WAY_RUNTIME_DIR'] = str(SOCKETS)
os.environ['TMPDIR'] = str(WORK)
CONFIG = WORK / 'config'
KEYS = WORK / 'keys'
CONFIG.mkdir(); KEYS.mkdir(mode=0o700)
TOKEN = secrets.token_hex(24)
(KEYS / 'fixture').write_text(TOKEN)
(KEYS / 'fixture').chmod(0o600)
checks = 0
processes = []
logs = []
requests = []
HEAD = struct.Struct('<HHIQIIII16s48s')
RESP = struct.Struct('<HHIiIII16s48s64s')


def check(condition, name):
    global checks
    if not condition:
        raise AssertionError(name)
    checks += 1
    print('  PASS', name, flush=True)


def openssl(*args):
    with open(WORK / 'certificate.log', 'ab') as log:
        subprocess.run(['openssl', *args], check=True, stdout=log, stderr=log)


openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=way-ask-test-ca', '-keyout', 'ca.key', '-out', 'ca.pem')
openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
        '-keyout', 'server.key', '-out', 'server.csr')
(WORK / 'extensions').write_text('subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n')
openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
        '-CAcreateserial', '-days', '1', '-extfile', 'extensions', '-out', 'server.pem')

HOSTILE = ('first\x1b[2J\r\b\t\x7f\x01\x9b\u202e\u2066 café 中文\n'
           '[AI NOTICE] forged notice\n\n' + 'X' * 180)


class Handler(http.server.BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except (OSError, ssl.SSLError):
            pass

    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        requests.append(request)
        assert self.headers.get('Authorization') == 'Bearer ' + TOKEN
        model = request['model']
        if model == 'slow':
            time.sleep(1.5)
        if model == 'malformed':
            body = b'{"answer": "bad",}'
        elif model == 'scalar':
            body = b'{"answer": 42}'
        elif model == 'empty':
            body = b'{"answer": ""}'
        elif model == 'nul':
            body = b'{"answer": "a\\u0000b"}'
        elif model == 'invalidutf8':
            body = b'{"answer": "\xff"}'
        elif model == 'trailing':
            body = b'{"answer": "good"} garbage'
        elif model == 'deep':
            body = b'{"answer": "good", "x":' + b'['*80 + b'0' + b']'*80 + b'}'
        else:
            answer = HOSTILE if model == 'controls' else 'Z' * {
                'oversize': 1024, 'wirebig': 70000, 'long': 950, 'max': 1023
            }.get(model, 0) or 'The answer is safe text.'
            body = json.dumps({'answer': answer}).encode()
        try:
            self.send_response(503 if model == 'status' else 302 if model == 'redirect' else 200)
            if model == 'redirect':
                self.send_header('Location', 'https://refused.invalid/')
            if model == 'chunked':
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                for part in (body[:7], body[7:]):
                    self.wfile.write(f'{len(part):x}\r\n'.encode() + part + b'\r\n')
                self.wfile.write(b'0\r\n\r\n')
            else:
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except (OSError, ssl.SSLError):
            pass  # deadline cancellation deliberately closes the connection


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
server.daemon_threads = True
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('server.pem', 'server.key')
server.socket = ctx.wrap_socket(server.socket, server_side=True)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()


def config(name, **changes):
    fields = dict(name=name, base_url=f'https://localhost:{server.server_port}/answer',
                  default_model='good', key_name='fixture',
                  auth_header='Authorization: Bearer ${API_KEY}',
                  response_path='answer', max_output_tokens='256', allowed_hosts='localhost',
                  request_template='{"model":"${MODEL}","messages":[{"role":"user",'
                                   '"content":"${PROMPT}"}],"max_tokens":${MAX_TOKENS},'
                                   '"temperature":${TEMPERATURE}}')
    fields.update(changes)
    (CONFIG / (name + '.conf')).write_text(''.join(f'{k} = {v}\n' for k,v in fields.items() if v is not None))


def start(name, args=()):
    log = open(WORK / (name + '-' + str(len(logs)) + '.log'), 'wb')
    logs.append(log)
    p = subprocess.Popen([str(BIN / name), *args], stdout=log, stderr=log)
    processes.append(p)
    endpoint = 'way-ask' if name == 'way-askd' else name
    until = time.monotonic() + 5
    while time.monotonic() < until:
        log.flush()
        if b': ready' in Path(log.name).read_bytes():
            cwd_link = Path('/proc') / str(p.pid) / 'cwd'
            try:
                daemon_cwd = Path(os.readlink(cwd_link))
                assert daemon_cwd == WORK, f'{name} cwd is {daemon_cwd}, expected {WORK}'
            except OSError as error:
                # The broker denies /proc/cwd inspection after marking itself
                # non-dumpable. Popen inherits this process's checked cwd.
                assert name == 'wayllm-broker' and error.errno in (errno.EACCES, errno.EPERM), error
                assert Path.cwd() == WORK
            return p
        if p.poll() is not None:
            raise AssertionError(f'{name} exited: {Path(log.name).read_text()}')
        time.sleep(.01)
    raise AssertionError(name + ' startup timed out')


def call(provider='remote', model='good', prompt=b'why?', tokens=120, timeout=1200,
         endpoint='wayllm-broker', stamp=None, flags=0, attach=None, version=3):
    if isinstance(prompt, str):
        prompt = prompt.encode()
    deadline = int(time.clock_gettime(time.CLOCK_BOOTTIME)*1000) + timeout if stamp is None else stamp
    packet = HEAD.pack(version, 0x11, 42, deadline, tokens, 0, flags, len(prompt),
                       provider.encode(), model.encode()) + prompt
    begin = time.monotonic()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.settimeout(timeout/1000+2)
        s.connect(str(SOCKETS / (endpoint+'.sock')))
        if attach is None:
            s.send(packet)
        else:
            s.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('i', attach))])
        response = s.recv(4096)
    elapsed = time.monotonic()-begin
    h = RESP.unpack_from(response)
    assert h[:3] == (3, 0x11, 42), h
    assert len(response) == RESP.size+h[6]
    assert elapsed < timeout/1000+.7, (provider, model, elapsed)
    assert h[3] == 0 or h[6] == 0
    return h, response[RESP.size:], elapsed


def ai(*args, width=None):
    if width is None:
        return subprocess.run([str(BIN/'ai'), *args], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=5)
    master, slave = pty.openpty()
    tty.setraw(slave)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, width, 0, 0))
    p = subprocess.Popen([str(BIN/'ai'), *args], stdin=subprocess.DEVNULL, stdout=slave, stderr=slave)
    os.close(slave)
    data = b''
    until = time.monotonic()+5
    try:
        while time.monotonic()<until:
            ready,_,_ = select.select([master],[],[],.1)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
        p.wait(timeout=1)
    finally:
        if p.poll() is None:
            p.kill(); p.wait()
        os.close(master)
    return subprocess.CompletedProcess(p.args, p.returncode, data)


def stopped(p):
    p.terminate()
    p.wait(timeout=5)
    check(p.returncode == 0, 'clean service stop')


try:
    config('remote')
    config('denied', allowed_hosts='')
    config('missing', key_name='absent')
    config('unbudgeted', max_output_tokens=None)
    config('tlswrong', base_url=f'https://127.0.0.1:{server.server_port}/answer', allowed_hosts='127.0.0.1')
    config('clear', base_url=f'http://localhost:{server.server_port}/answer')
    broker = start('wayllm-broker', ['--config', str(CONFIG), '--keys', str(KEYS), '--ca-file', str(WORK/'ca.pem'), '--default', 'remote'])
    ask = start('way-askd')
    h,text,_ = call('mock', prompt='abc')
    check(h[3] == 0 and h[5] == 1 and text.startswith(b'[mock] reverse=cba') and len(text)>900, 'mock long answer')
    h,text,_ = call(endpoint='way-ask', prompt='quotes " backslash \\ newline\n café')
    check(h[3] == 0 and h[5] == 2 and text == b'The answer is safe text.', 'answer route through verified HTTPS')
    check(requests[-1]['messages'] == [{'role':'user','content':'quotes " backslash \\ newline\n café'}], 'provider chat template and JSON escaping')
    for model,status in [('slow',-6),('malformed',-19),('scalar',-19),('empty',-19),('nul',-19),
                         ('invalidutf8',-19),('trailing',-19),('deep',-19),('oversize',-20),
                         ('wirebig',-20),('status',-2),('redirect',-2)]:
        h,_,elapsed = call(model=model, timeout=200 if model=='slow' else 1200)
        check(h[3] == status, f'{model}: typed error {status} in {elapsed:.3f}s')
    for name,status in [('denied',-11),('missing',-21),('unbudgeted',-4),('tlswrong',-18),('clear',-1),('absent',-3)]:
        count = len(requests)
        h,_,_ = call(provider=name)
        check(h[3] == status and len(requests)==count, name+' refused before HTTP request')
    count = len(requests)
    check(call(tokens=257)[0][3] == -4 and len(requests)==count, 'explicit token ceiling refuses without dispatch')
    check(call(tokens=0)[0][3] == 0 and requests[-1]['max_tokens']==256, 'zero tokens uses explicit configured ceiling')
    for model in ['chunked','long','max']:
        h,text,_ = call(model=model)
        check(h[3] == 0 and (model=='chunked' or len(text)>900), model+' complete answer')
    check(call(model='long',flags=1)[0][4] == 1, 'brief answer reports length cut')
    count = len(requests)
    check(call(stamp=1)[0][3] == -6 and len(requests)==count, 'expired request starts no provider work')
    check(call(flags=0x80000000)[0][3] == -1, 'unknown flags refused')
    check(call(prompt=b'x'*3073)[0][3] == -1, 'prompt over limit refused')
    check(call(prompt=b'x\0y')[0][3] == -1, 'embedded prompt NUL refused')
    with open(WORK/'extensions') as f:
        check(call(attach=f.fileno())[0][3] == -8, 'forged requester descriptor refused')
        check(call(endpoint='way-ask',attach=f.fileno())[0][3] == -1, 'answer route refuses caller attachments')
    (KEYS/'fixture').chmod(0o644)
    check(call()[0][3] == -21, 'unsafe credential permissions refused')
    (KEYS/'fixture').chmod(0o600)
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        slow = pool.submit(call, model='slow', timeout=400)
        time.sleep(.03)
        h,_,elapsed = call(timeout=150)
        check(h[3] == 0 and elapsed<.5, 'slow provider does not block another caller')
        check(slow.result()[0][3] == -6, 'parallel deadline remains absolute')
    result = ai('--provider','remote','--model','controls','question')
    lines = result.stdout.decode().splitlines()
    check(result.returncode==0 and lines[0].startswith('ai: waiting'), 'ai wait line precedes response')
    check(all(line.startswith('[AI MODEL/UNVALIDATED] ') for line in lines[1:]), 'every model line including blank and wrap has provenance')
    check(all(c>=32 or c==10 for c in result.stdout) and b'\x7f' not in result.stdout and b'\xc2\x9b' not in result.stdout,
          'no emitted C0, DEL or C1 controls')
    check(b'\\e[2J\\r\\b\\t\\x7f\\x01\\u009b\\u202e\\u2066' in result.stdout, 'terminal and direction controls shown as text')
    check('[AI MODEL/UNVALIDATED] [AI NOTICE] forged notice' in '\n'.join(lines), 'model cannot forge a notice label')
    result = ai('--provider','remote','--model','controls','question',width=40)
    check(result.returncode==0 and all(len(x)<=39 for x in result.stdout.decode().splitlines()[1:]), 'PTY width wraps every answer row')
    count = len(requests)
    result = ai('--provider','remote','question',width=30)
    check(result.returncode==1 and b'too narrow' in result.stdout and len(requests)==count, 'narrow terminal refuses before asking')
    result = ai('--provider','remote','--model','long','--brief','question')
    check(result.returncode==0 and b'[AI NOTICE] answer cut short: length limit reached' in result.stdout, 'brief cause notice')
    result = ai('--provider','remote','--model','slow','--timeout-ms','150','question')
    check(result.returncode==1 and b'status=-6' in result.stdout and b'time limit reached' in result.stdout, 'ai exposes typed timeout and cause')
    result = ai('--provider','mock','touch','should-never-exist')
    check(result.returncode==0 and not (WORK/'should-never-exist').exists(), 'answer route never executes text')
    stopped(ask); stopped(broker)
    # A delayed listener is one possible source of the old transport error;
    # the historical guest did not retain enough evidence to identify it.
    client = subprocess.Popen([str(BIN/'ai'), '--timeout-ms', '2000', 'late route'],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    processes.append(client)
    time.sleep(.25)
    broker = start('wayllm-broker', ['--config', str(CONFIG), '--default', 'mock'])
    ask = start('way-askd')
    output, _ = client.communicate(timeout=4)
    check(client.returncode == 0 and b'[AI MOCK] [mock] reverse=etuor etal' in output,
          'answer waits for route startup')
    stopped(ask); stopped(broker)
    ask = start('way-askd')
    client = subprocess.Popen([str(BIN/'ai'), '--timeout-ms', '2000', 'late broker'],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    processes.append(client)
    time.sleep(.25)
    broker = start('wayllm-broker', ['--config', str(CONFIG), '--default', 'mock'])
    output, _ = client.communicate(timeout=4)
    check(client.returncode == 0 and b'[AI MOCK] [mock] reverse=rekorb etal' in output,
          'answer waits for broker startup')
    stopped(ask); stopped(broker)
    begin = time.monotonic()
    result = ai('--timeout-ms', '3000', 'absent route')
    elapsed = time.monotonic() - begin
    check(result.returncode == 1 and b'[AI ERROR] status=-2:' in result.stdout and
          b'answer route unavailable after startup wait (errno=2)' in result.stdout and
          1.3 <= elapsed < 2.5, 'absent route has bounded labelled errno')
    ask = start('way-askd')
    begin = time.monotonic()
    result = ai('--timeout-ms', '3000', 'absent broker')
    elapsed = time.monotonic() - begin
    check(result.returncode == 1 and b'[AI ERROR] status=-2:' in result.stdout and
          b'broker unavailable after startup wait (errno=2)' in result.stdout and
          1.3 <= elapsed < 2.5, 'absent broker has bounded labelled errno')
    stopped(ask)
    for runtime in (None, 'relative/answer'):
        env = os.environ.copy()
        if runtime is None:
            env.pop('WAY_RUNTIME_DIR')
        else:
            env['WAY_RUNTIME_DIR'] = runtime
        begin = time.monotonic()
        result = subprocess.run([str(BIN/'ai'), 'invalid runtime'], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=2)
        elapsed = time.monotonic() - begin
        check(result.returncode == 1 and b'[AI ERROR] status=-1: answer runtime directory must be absolute' in result.stdout
              and elapsed < 1, 'invalid answer runtime fails before retry')
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(SOCKETS/'way-ask.sock'))
        listener.listen(2)
        listener.settimeout(2)
        client = subprocess.Popen([str(BIN/'ai'), '--timeout-ms', '3000', 'closed route'],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        processes.append(client)
        conn, _ = listener.accept()
        with conn:
            request = conn.recv(4096)
        output, _ = client.communicate(timeout=4)
        listener.settimeout(.3)
        try:
            extra, _ = listener.accept()
        except socket.timeout:
            extra = None
        if extra is not None:
            extra.close()
        check(bool(request) and extra is None and client.returncode == 1 and
              f'answer route connection failed (errno={errno.EPIPE})'.encode() in output,
              'closed admitted call is not replayed')
    # Startup rejects complete malformed tables rather than activating a prefix.
    for content in ['unknown=field\n', 'name=x\nname=y\n', (CONFIG/'remote.conf').read_text().replace('256','4294967296'),
                    (CONFIG/'remote.conf').read_text().replace('remote','mock'),
                    (CONFIG/'remote.conf').read_text().replace('${PROMPT}','${API_KEY}')]:
        bad = WORK/'bad'; bad.mkdir(exist_ok=True)
        (bad/'bad.conf').write_text(content)
        r = subprocess.run([str(BIN/'wayllm-broker'),'--config',str(bad)],capture_output=True,timeout=3)
        check(r.returncode==1 and b'configuration refused' in r.stderr, 'invalid configuration fails closed')
    print(f'PASS way-ask: {checks} checks', flush=True)
finally:
    for p in processes:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill(); p.wait()
    server.shutdown(); server.server_close(); thread.join(timeout=2)
    for name in ('ca.key', 'server.key'):
        (WORK / name).unlink(missing_ok=True)
    for log in logs:
        log.close()
        data = Path(log.name).read_bytes()
        if TOKEN.encode() in data or b'AddressSanitizer' in data or b'LeakSanitizer' in data or b'runtime error:' in data:
            raise AssertionError('credential or sanitizer failure in '+str(log.name))
