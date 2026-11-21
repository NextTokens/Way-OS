#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the egress relay, its connector, its judge and the runner's helper.

No guest, no network: every case talks to stand-in servers of its own on the loopback
interface and to the relay's socket in this suite's scratch folder. Names are resolved by a
stand-in resolver; no real lookup is ever made (see "The stand-ins" below).

  relay     an allowed pair with the right server name passes, its bytes unaltered both ways and
            counted in the record (also a hello in two records, and a half-close); an unlisted
            host (also one that only ends like a listed one), an unlisted port, a request that is
            not a tunnel request (another method, also in the authority form), a malformed
            header, an address instead of a name; a TLS hello naming another host, one naming
            none, a record larger than the bound; bytes that are not TLS after the tunnel; a
            name that resolves to a private, a loopback, a mixed list and the build machine's
            own address; a name resolved once although a second lookup would answer otherwise;
            the bounds on connections at once, in total, on bytes up and down and on the run's
            duration; the seal; the end of the watched descriptor, the parent's death and
            SIGTERM; oversized requests (bytes, header lines) and slow ones (a request that stops,
            one that drips, a hello that stops); the socket folder (mode, length, existing
            path, relative path), the record (must not exist), no network listener; the lists
            the tracked file derives and the pin files it refuses.
  connector the relay reached through tools/egress-connect.c with a socket pair as its
            standard input and output (as the emulator gives it), bytes both ways and the
            half-close; wrong arguments; an absent socket; nothing written on standard error.
  judge     tools/check-egress.py on records the relay wrote and on made-up ones: corrupt,
            truncated, cut inside a line, empty, missing, a link, a gap in the sequence, a wrong
            count in the end line, an unknown kind or field, a host outside the expected set,
            a quiet run, --expect-none, usage; its verdict line.
  helper    tools/instance/egress.sh: start, the socket, the emulator's option, a refused
            connection through the connector, stop (nothing left), judge, a run folder whose path
            the emulator's option cannot carry, and the relay's end when the runner's shell dies.
  mutations every requirement of the relay (and the judge's rules) switched off in a copy: the
            case written for it must then fail. A mutation whose text is no longer in the tool
            fails the suite (the table is stale).

The stand-ins. The relay is started through a launcher this suite writes into its scratch
folder. It imports the relay's file and calls its main() with three arguments the command line
cannot give: a stand-in resolver (answers from the case's own table and logs each lookup), a
dialer that connects only to the case's stand-in servers (anything else is refused and logged),
and the loopback exception: the exact (address, port) pairs of those servers, let through
although they are not global. The real lookup and connection functions of the socket module
are replaced in that process by ones that refuse and log, so that even a mutated relay cannot
reach the network. The relay reads no environment and has no flag for any of it (a case shows
both), so neither a guest nor the runner's environment can switch the exception on.

Usage: python3 -B tests/way-egress/host_test.py   (WL_TOOLS_TEST_SCRATCH for the scratch)
"""
import ipaddress
import json
import os
from pathlib import Path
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

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
RELAY = ROOT / 'tools/egress-relay.py'
JUDGE = ROOT / 'tools/check-egress.py'
CONNECT = ROOT / 'tools/egress-connect.c'
HELPER = ROOT / 'tools/instance/egress.sh'
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'way-egress'
LIMITED = ['prlimit', '--core=1:1', 'timeout', '-k', '5']

LAUNCHER = r'''
import importlib.util, ipaddress, json, socket, sys
relay_path, config_path = sys.argv[1], sys.argv[2]
with open(config_path) as f:
    cfg = json.load(f)
def note(text):
    with open(cfg['log'], 'a') as f:
        f.write(text + '\n')
def no_network(*a, **k):
    note('real-network')
    raise OSError('no network in the host test')
socket.getaddrinfo = no_network
socket.create_connection = no_network
socket.gethostbyname = no_network
counts = {}
def resolver(host, port):
    counts[host] = counts.get(host, 0) + 1
    note(f'lookup {host}')
    answers = cfg['names'].get(host)
    if answers is None:
        raise OSError('stand-in resolver: no such name')
    return list(answers[min(counts[host], len(answers)) - 1])
exempt = {(a, p) for a, p in cfg['exempt']}
def dialer(address, port, timeout):
    if (address, port) not in exempt:
        note(f'dial-refused {address} {port}')
        raise OSError('the host test dials its stand-ins alone')
    note(f'dial {address} {port}')
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((address, port))
    return s
spec = importlib.util.spec_from_file_location('egress_relay', relay_path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
own = {ipaddress.ip_address(a) for a in cfg['own']}
sys.exit(m.main(sys.argv[3:], resolver=resolver, dialer=dialer, exempt=exempt if cfg['exception'] else (), own=own))
'''

PARENT = r'''
import os, subprocess, sys, time
p = subprocess.Popen(sys.argv[1:], stdout=subprocess.PIPE, text=True)
line = p.stdout.readline()
print(os.getpid(), p.pid, line.strip(), flush=True)
time.sleep(60)
'''


class Tools:
    def __init__(self, relay=RELAY, judge=JUDGE, connect=CONNECT):
        self.relay, self.judge, self.connect = Path(relay), Path(judge), Path(connect)


class Fail(Exception):
    pass


def check(ok, what):
    if not ok:
        raise Fail(what)


# ---- TLS hellos -----------------------------------------------------------------------------

def hello_message(sni=None, names=None, padding=0):
    exts = b''
    entries = [n.encode() for n in (names if names is not None else ([sni] if sni is not None else []))]
    if entries:
        body = b''.join(b'\x00' + len(n).to_bytes(2, 'big') + n for n in entries)
        lst = len(body).to_bytes(2, 'big') + body
        exts += b'\x00\x00' + len(lst).to_bytes(2, 'big') + lst
    exts += b'\x00\x0b\x00\x02\x01\x00'
    if padding:
        exts += b'\x00\x15' + padding.to_bytes(2, 'big') + bytes(padding)
    body = b'\x03\x03' + bytes(range(32)) + b'\x00' + b'\x00\x04\x13\x01\x13\x02' + b'\x01\x00'
    body += len(exts).to_bytes(2, 'big') + exts
    return b'\x01' + len(body).to_bytes(3, 'big') + body


def records(message, split=None):
    parts = [message] if split is None else [message[:split], message[split:]]
    return b''.join(b'\x16\x03\x01' + len(p).to_bytes(2, 'big') + p for p in parts)


def hello(sni=None, **kw):
    return records(hello_message(sni, **kw))


# ---- stand-in upstream servers --------------------------------------------------------------

class Upstream:
    """A stand-in for an approved host on 127.0.0.1: reads to the client's end, then replies."""

    def __init__(self, reply=b'', hold=False):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.reply, self.hold = reply, hold
        self.release = threading.Event()
        self.accepted = 0
        self.received = []
        self.lock = threading.Lock()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.accepted += 1
            threading.Thread(target=self.one, args=(conn,), daemon=True).start()

    def one(self, conn):
        conn.settimeout(20)
        got = bytearray()
        try:
            if self.hold:
                first = conn.recv(65536)
                got += first
                with self.lock:
                    self.received.append(got)
                self.release.wait(20)
                conn.close()
                return
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                got += chunk
            with self.lock:
                self.received.append(bytes(got))
            conn.sendall(self.reply)
        except OSError:
            with self.lock:
                self.received.append(bytes(got))
        finally:
            conn.close()

    def close(self):
        self.release.set()
        self.sock.close()


# ---- one relay ------------------------------------------------------------------------------

class Env:
    """A case's scratch: a root with the relay's copy, its list, pins, the stand-ins' table."""

    def __init__(self, tools, reply=b'', hold=False, own=('1.1.1.1',), exception=True):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(prefix='e', dir=SCRATCH))
        self.up = Upstream(reply=reply, hold=hold)
        p = self.up.port
        self.p = p
        self.root = self.dir / 'root'
        (self.root / 'tools').mkdir(parents=True)
        shutil.copy(tools.relay, self.root / 'tools/egress-relay.py')
        pins = {
            'WL_A': f'https://archive.test:{p}/debian', 'WL_B': f'https://private.test:{p}/x',
            'WL_C': f'https://loop.test:{p + 1 if p < 65535 else p - 1}/x', 'WL_D': f'https://mixed.test:{p}/x',
            'WL_E': f'https://own.test:{p}/x', 'WL_F': f'https://second.test:{p}/x',
            'WL_G': f'https://nowhere.test:{p}/x', 'WL_H': f'https://rebind.test:{p}/x',
        }
        (self.root / 'pins.env').write_text(''.join(f'{k}="{v}"\n' for k, v in pins.items()))
        (self.root / 'tools/egress-sources').write_text('# stand-in list\nstand-in pins.env ' + ' '.join(pins) + '\n')
        self.log = self.dir / 'log'
        self.log.write_text('')
        self.config = self.dir / 'config.json'
        self.config.write_text(json.dumps({
            'log': str(self.log), 'own': list(own), 'exception': exception,
            'exempt': [['127.0.0.1', p]],
            'names': {'archive.test': [['127.0.0.1']], 'second.test': [['127.0.0.1']],
                      'private.test': [['10.20.30.40']], 'loop.test': [['127.0.0.1']],
                      'mixed.test': [['127.0.0.1', '10.9.9.9']], 'own.test': [['1.1.1.1']],
                      'rebind.test': [['127.0.0.1'], ['10.1.2.3']], 'xarchive.test': [['127.0.0.1']],
                      'other.test': [['127.0.0.1']]},
        }))
        (self.dir / 'launch.py').write_text(LAUNCHER)
        self.folder = self.dir / 's'
        self.folder.mkdir(mode=0o700)
        self.sock = self.folder / 'sock'
        self.record = self.dir / 'record'
        self.proc = None
        self.pid = None

    def argv(self, *extra, record=None, sock=None):
        return [sys.executable, '-I', str(self.dir / 'launch.py'), str(self.root / 'tools/egress-relay.py'),
                str(self.config), '--socket', str(sock or self.sock), '--record', str(record or self.record),
                '--list', 'stand-in', *extra]

    def start(self, *extra, pass_fds=(), env=None, wait=True):
        self.proc = subprocess.Popen(LIMITED + ['60'] + self.argv(*extra), stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, pass_fds=pass_fds, env=env)
        if wait:
            line = readline(self.proc.stdout, 10)
            check(line.startswith(b'egress-relay: listening'), f'the relay did not start: {line!r} {self.stderr()}')
            self.pid = self.lines()[0]['pid']
        return self.proc

    def stderr(self):
        if self.proc and self.proc.poll() is not None:
            return self.proc.stderr.read().decode(errors='replace')[-400:]
        return ''

    def lines(self):
        data = self.record.read_bytes() if self.record.exists() else b''
        return [json.loads(x) for x in data.decode().splitlines()]

    def events(self, kind=None):
        return [e for e in self.lines() if kind is None or e['kind'] == kind]

    def wait_for(self, kind, n=1, seconds=5):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if len(self.events(kind)) >= n:
                return self.events(kind)
            time.sleep(0.02)
        raise Fail(f'no {n} record line(s) of kind {kind} within {seconds}s: {self.lines()}')

    def stop(self):
        """Stop the relay (SIGTERM to its exact process) and wait for it; its exit status."""
        if self.proc is None:
            return None
        if self.proc.poll() is None and self.pid:
            alive(self.pid) and os.kill(self.pid, signal.SIGTERM)
        try:
            return self.proc.wait(10)
        except subprocess.TimeoutExpired:
            for pid in (self.pid, self.proc.pid):
                if pid and alive(pid):
                    os.kill(pid, signal.SIGKILL)
            self.proc.wait(10)
            raise Fail('the relay did not end on SIGTERM')

    def done(self):
        try:
            self.stop()
        finally:
            self.up.close()
            if self.proc:
                self.proc.stdout.close()
                self.proc.stderr.close()
        log = self.log.read_text()
        shutil.rmtree(self.dir, ignore_errors=True)
        return log

    def client(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(str(self.sock))
        return s

    def judge(self, tools, *args):
        return run_judge(tools, *args, str(self.record))

    def expect_all(self):
        """--expect for every pair of the stand-in list (the judge refuses a list wider than its set)."""
        return [a for e in self.lines()[0]['pairs'] for a in ('--expect', e)]


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        with open(f'/proc/{pid}/stat') as f:
            return f.read().split(') ')[-1][0] != 'Z'
    except OSError:
        return False


def readline(stream, seconds):
    ready, _, _ = select.select([stream], [], [], seconds)
    return stream.readline() if ready else b''


def status_of(s, limit=1024):
    """The status code of the relay's reply, or None when it closed without one."""
    head = b''
    try:
        while b'\r\n\r\n' not in head and len(head) < limit:
            chunk = s.recv(1)
            if not chunk:
                break
            head += chunk
    except OSError:
        pass
    if not head.startswith(b'HTTP/1.1 '):
        return None
    return int(head[9:12])


def drain(s, limit=1 << 22):
    got = b''
    try:
        while len(got) < limit:
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
    except OSError:
        pass
    return got


def connect_line(host, port, method=b'CONNECT', target=None):
    target = target or f'{host}:{port}'.encode()
    return method + b' ' + target + b' HTTP/1.1\r\nHost: ' + f'{host}:{port}'.encode() + b'\r\n\r\n'


def send(s, data):
    """Send what the relay may refuse before it has read it all: its reply is still read."""
    try:
        s.sendall(data)
    except OSError:
        pass


def tunnel(env, host, port=None, payload=None, extra=b'', half_close=True):
    """One tunnel: request, status; on 200 the payload (a hello by default) and the reply."""
    port = env.p if port is None else port
    s = env.client()
    send(s, connect_line(host, port))
    code = status_of(s)
    reply = b''
    if code == 200:
        s.sendall((hello(host) if payload is None else payload) + extra)
        if half_close:
            s.shutdown(socket.SHUT_WR)
        reply = drain(s)
    s.close()
    return code, reply


def run_judge(tools, *args):
    p = subprocess.run(LIMITED + ['30', sys.executable, '-I', str(tools.judge), *args],
                       capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def verdict_ok(out, name, verdict):
    lines = out.splitlines()
    return (len(lines) == 1 and lines[0].startswith(f'WAY-VERDICT egress/{name} {verdict} lines=')
            and ' pairs=' in lines[0])


def refusal(env, tools, reason, kind='refuse', host=None):
    """The record holds one line of this kind and reason, and the judge fails the run on it."""
    lines = env.wait_for(kind)
    check(any(e['reason'] == reason and (host is None or e['host'] == host) for e in lines),
          f'no {kind} line with reason {reason}: {lines}')
    env.stop()
    status, out, err = env.judge(tools, '--name', 'case', '--expect', f'archive.test:{env.p}')
    check(status == 1 and verdict_ok(out, 'case', 'FAIL') and reason in err,
          f'the judge did not fail the run on {kind} {reason}: {status} {out} {err}')


# ---- the cases ------------------------------------------------------------------------------

CASES = {}


def case(fn):
    CASES[fn.__name__] = fn
    return fn


def with_env(tools, *start, env_kw=None, body):
    env = Env(tools, **(env_kw or {}))
    try:
        if start != (None,):
            env.start(*start)
        body(env)
    finally:
        log = env.done()
    check('real-network' not in log, 'a real lookup or connection was attempted')
    return log


@case
def allowed(tools):
    reply = bytes(range(256)) * 12
    def body(env):
        h = hello('archive.test')
        code, got = tunnel(env, 'archive.test', payload=h, extra=b'after-the-hello')
        check(code == 200, f'the allowed pair was not let through: {code}')
        check(got == reply, f'the reply did not arrive unaltered ({len(got)} of {len(reply)} bytes)')
        check(env.up.received == [h + b'after-the-hello'], f'the upstream got other bytes: {env.up.received}')
        line = env.wait_for('allow')[0]
        check((line['host'], line['port'], line['up'], line['down'], line['address']) ==
              ('archive.test', env.p, len(h) + 15, len(reply), '127.0.0.1'), f'the record is not the tunnel: {line}')
        env.stop()
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all())
        check(status == 0 and verdict_ok(out, 'case', 'PASS'), f'the judge did not pass it: {status} {out} {err}')
        status, out, err = env.judge(tools, '--name', 'case', '--expect', f'archive.test:{env.p}')
        check(status == 1 and 'outside the expected set' in err, f'a list wider than the expected set passed: {out} {err}')
        check(f'tunnels=1 refused=0 limits=0 unreached=0 sealed=no up={len(h) + 15} down={len(reply)} '
              f'pairs=archive.test:{env.p}' in out, f'the verdict line does not count it: {out}')
    with_env(tools, body=body, env_kw={'reply': reply})


@case
def allowed_split_hello(tools):
    def body(env):
        h = records(hello_message('archive.test'), split=7)
        code, got = tunnel(env, 'archive.test', payload=h)
        check(code == 200 and got == b'ok', f'a hello in two records was not let through: {code} {got!r}')
        check(env.up.received == [h], 'the two records did not arrive as sent')
    with_env(tools, body=body, env_kw={'reply': b'ok'})


@case
def unlisted_host(tools):
    def body(env):
        for host in ('other.test', 'xarchive.test'):
            code, _ = tunnel(env, host)
            check(code == 403, f'the unlisted host {host} got {code}')
        check(env.up.accepted == 0, 'an unlisted host was connected to')
        env.wait_for('refuse', 2)
        check(len([e for e in env.events('refuse') if e['reason'] == 'not-listed']) == 2, f'not two refusals: {env.lines()}')
        refusal(env, tools, 'not-listed', host='xarchive.test')
    log = with_env(tools, body=body)
    check('lookup' not in log, 'an unlisted host was looked up')


@case
def unlisted_port(tools):
    def body(env):
        port = env.p - 1 if env.p > 1024 else env.p + 2
        code, _ = tunnel(env, 'archive.test', port=port)
        check(code == 403 and env.up.accepted == 0, f'an unlisted port got {code}')
        refusal(env, tools, 'not-listed', host='archive.test')
    with_env(tools, body=body)


@case
def not_a_tunnel(tools):
    def body(env):
        for request in (connect_line('archive.test', env.p, b'GET', f'http://archive.test:{env.p}/'.encode()),
                        connect_line('archive.test', env.p, b'GET'), connect_line('archive.test', env.p, b'connect')):
            s = env.client()
            send(s, request)
            code = status_of(s)
            s.close()
            check(code == 405, f'a request that is no tunnel request got {code}: {request[:40]!r}')
        check(env.up.accepted == 0, 'a request that is no tunnel request reached the upstream')
        refusal(env, tools, 'not-a-tunnel')
    with_env(tools, body=body)


@case
def malformed(tools):
    def body(env):
        wants = []
        for request, want in ((b'CONNECT archive.test:%d HTTP/1.1\r\nno colon here\r\n\r\n' % env.p, 'malformed-request'),
                              (b'CONNECT archive.test:%d HTTP/1.1\r\nX: \xff\r\n\r\n' % env.p, 'malformed-request'),
                              (b'CONNECT archive.test:%d  HTTP/1.1\r\n\r\n' % env.p, 'malformed-request'),
                              (b'CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n' % env.p, 'bad-authority'),
                              (b'CONNECT archive.test.:%d HTTP/1.1\r\n\r\n' % env.p, 'bad-authority'),
                              (b'CONNECT archive.test:070000 HTTP/1.1\r\n\r\n', 'malformed-request')):
            s = env.client()
            send(s, request)
            code = status_of(s)
            s.close()
            check(code == 400, f'{request[:50]!r} got {code}')
            wants.append(want)
            env.wait_for('refuse', len(wants))
            got = sorted(e['reason'] for e in env.events('refuse'))
            check(got == sorted(wants), f'{request[:50]!r}: {got}')
        check(env.up.accepted == 0, 'a malformed request reached the upstream')
        refusal(env, tools, 'bad-authority')
    with_env(tools, body=body)


@case
def server_name_other_host(tools):
    def body(env):
        code, _ = tunnel(env, 'archive.test', payload=hello('second.test'))
        check(code == 200, f'the tunnel was not opened: {code}')
        check(env.up.accepted == 0, 'a hello naming another host reached the upstream')
        refusal(env, tools, 'server-name-mismatch')
    with_env(tools, body=body)


@case
def server_name_missing(tools):
    def body(env):
        tunnel(env, 'archive.test', payload=hello(None))
        tunnel(env, 'archive.test', payload=records(hello_message(names=['archive.test', 'second.test'])))
        env.wait_for('refuse', 2)
        check(env.up.accepted == 0, 'a hello without one server name reached the upstream')
        check(sorted(e['reason'] for e in env.events('refuse')) == ['bad-hello', 'no-server-name'], f'{env.lines()}')
        refusal(env, tools, 'no-server-name')
    with_env(tools, body=body)


@case
def hello_too_large(tools):
    def body(env):
        s = env.client()
        s.sendall(connect_line('archive.test', env.p))
        check(status_of(s) == 200, 'no tunnel')
        s.sendall(b'\x16\x03\x01\x4e\x20' + b'\x01')  # a record of 20000 bytes: over the bound
        start = time.monotonic()
        drain(s)
        s.close()
        check(time.monotonic() - start < 3, 'a hello over the bound was waited for')
        refusal(env, tools, 'bad-hello')
    with_env(tools, '--hello-timeout', '8', body=body)


@case
def not_tls(tools):
    def body(env):
        code, got = tunnel(env, 'archive.test', payload=b'GET / HTTP/1.1\r\nHost: archive.test\r\n\r\n')
        check(code == 200 and got == b'', f'bytes that are not TLS got an answer: {got!r}')
        check(env.up.accepted == 0, 'bytes that are not TLS reached the upstream')
        refusal(env, tools, 'not-tls')
    with_env(tools, body=body)


@case
def non_global_private(tools):
    def body(env):
        check(tunnel(env, 'private.test')[0] == 403, 'a private address was not refused')
        refusal(env, tools, 'non-global-address', host='private.test')
    log = with_env(tools, body=body)
    check('dial' not in log, 'a private address was dialled')


@case
def non_global_loopback(tools):
    def body(env):
        port = env.p + 1 if env.p < 65535 else env.p - 1
        check(tunnel(env, 'loop.test', port=port)[0] == 403, 'a loopback address was not refused')
        refusal(env, tools, 'non-global-address', host='loop.test')
    log = with_env(tools, body=body)
    check('dial' not in log, 'a loopback address was dialled')


@case
def non_global_mixed(tools):
    def body(env):
        check(tunnel(env, 'mixed.test')[0] == 403 and env.up.accepted == 0, 'a name with one private address was let through')
        refusal(env, tools, 'non-global-address', host='mixed.test')
    with_env(tools, body=body)


@case
def own_address(tools):
    def body(env):
        check(tunnel(env, 'own.test')[0] == 403, "the build machine's own address was not refused")
        refusal(env, tools, 'own-address', host='own.test')
    log = with_env(tools, body=body)
    check('dial' not in log, "the build machine's own address was dialled")


@case
def own_addresses_read(tools):
    sys.path.insert(0, str(tools.relay.parent))
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location('relay_under_test', tools.relay)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
    finally:
        sys.path.pop(0)
    own = m.own_addresses()
    check(ipaddress.ip_address('127.0.0.1') in own, f"the kernel's tables give no 127.0.0.1: {own}")
    for text, want in (('127.0.0.1', 'own-address'), ('10.0.0.1', 'non-global-address'), ('169.254.1.1', 'non-global-address'),
                       ('224.0.0.1', 'non-global-address'), ('::ffff:10.0.0.1', 'non-global-address'),
                       ('fe80::1', 'non-global-address'), ('2002:a00:1::1', 'non-global-address'), ('100.64.0.1', 'non-global-address'),
                       ('0.0.0.0', 'non-global-address'), ('255.255.255.255', 'non-global-address'), ('9.9.9.9', None)):
        got = m.address_refusal(text, own)
        check(got == want or (want == 'own-address' and got == 'own-address'), f'{text}: {got}, not {want}')


@case
def resolved_once(tools):
    def body(env):
        code, got = tunnel(env, 'rebind.test')
        check(code == 200 and got == b'ok', f'the tunnel did not run to the checked address: {code} {got!r}')
        check(env.wait_for('allow')[0]['address'] == '127.0.0.1', 'not the checked address')
    log = with_env(tools, body=body, env_kw={'reply': b'ok'})
    check(log.count('lookup rebind.test') == 1, f'the name was looked up {log.count("lookup rebind.test")} times')
    check('dial-refused' not in log, 'a second answer was dialled')


@case
def unreached(tools):
    def body(env):
        check(tunnel(env, 'nowhere.test')[0] == 502, 'a name without an answer did not get 502')
        line = env.wait_for('unreached')[0]
        check(line['reason'] == 'resolve-failed', f'{line}')
        env.stop()
        status, out, _ = env.judge(tools, '--name', 'case', *env.expect_all(), '--may-be-quiet')
        check(status == 0 and 'unreached=1' in out, f'an unreached approved host failed the run: {out}')
    with_env(tools, body=body)


@case
def limit_concurrent(tools):
    def body(env):
        a = env.client()
        a.sendall(connect_line('archive.test', env.p))
        check(status_of(a) == 200, 'the first tunnel did not open')
        a.sendall(hello('archive.test'))
        deadline = time.monotonic() + 5
        while not env.up.received and time.monotonic() < deadline:
            time.sleep(0.02)
        b = env.client()
        send(b, connect_line('archive.test', env.p))
        check(status_of(b) == 503, 'a second tunnel at once was not refused')
        b.close()
        env.up.release.set()
        a.close()
        refusal(env, tools, 'concurrent', kind='limit')
    with_env(tools, '--max-concurrent', '1', body=body, env_kw={'hold': True})


@case
def limit_connections(tools):
    def body(env):
        for n in range(2):
            check(tunnel(env, 'archive.test')[0] == 200, f'connection {n + 1} was not let through')
        check(tunnel(env, 'archive.test')[0] == 503, 'a third connection was let through')
        check(env.up.accepted == 2, f'the upstream saw {env.up.accepted} connections')
        refusal(env, tools, 'connections', kind='limit')
    with_env(tools, '--max-connections', '2', body=body, env_kw={'reply': b'ok'})


@case
def limit_bytes_down(tools):
    def body(env):
        code, got = tunnel(env, 'archive.test')
        check(code == 200 and len(got) <= 1000, f'more than the bound came down: {len(got)}')
        refusal(env, tools, 'bytes-down', kind='limit')
    with_env(tools, '--max-bytes-down', '1000', body=body, env_kw={'reply': bytes(5000)})


@case
def limit_bytes_up(tools):
    def body(env):
        h = hello('archive.test')
        code, _ = tunnel(env, 'archive.test', extra=bytes(4000))
        check(code == 200, 'no tunnel')
        time.sleep(0.2)
        check(sum(len(r) for r in env.up.received) <= len(h) + 500, f'more than the bound went up: {env.up.received}')
        refusal(env, tools, 'bytes-up', kind='limit')
    with_env(tools, '--max-bytes-up', str(len(hello('archive.test')) + 500), body=body, env_kw={'reply': b'ok'})


@case
def limit_duration(tools):
    def body(env):
        status = env.proc.wait(8)
        check(status == 0, f'the relay ended with {status}')
        kinds = [(e['kind'], e['reason']) for e in env.lines()]
        check(kinds[-2:] == [('limit', 'duration'), ('end', 'duration')], f'{kinds}')
        check(not os.path.lexists(env.sock), 'the socket stayed behind')
        refusal(env, tools, 'duration', kind='limit')
    with_env(tools, '--max-duration', '1', body=body)


@case
def seal(tools):
    def body(env):
        a = env.client()
        a.sendall(connect_line('archive.test', env.p))
        check(status_of(a) == 200, 'no tunnel before the seal')
        a.sendall(hello('archive.test'))
        deadline = time.monotonic() + 5
        while not env.up.received and time.monotonic() < deadline:
            time.sleep(0.02)
        os.kill(env.pid, signal.SIGUSR1)
        env.wait_for('seal')
        a.settimeout(3)
        check(drain(a) == b'', 'the open tunnel was not closed by the seal')
        a.close()
        check(env.wait_for('allow')[0]['reason'] == 'sealed', 'the open tunnel was not recorded as closed by the seal')
        b = env.client()
        send(b, connect_line('archive.test', env.p))
        check(status_of(b) == 403, 'a connection after the seal was not refused')
        b.close()
        check(env.up.accepted == 1, 'a connection after the seal reached the upstream')
        refusal(env, tools, 'sealed')
    with_env(tools, body=body, env_kw={'hold': True})


def ended(env, seconds=4):
    end = time.monotonic() + seconds
    while time.monotonic() < end and (alive(env.pid) or os.path.lexists(env.sock)):
        time.sleep(0.05)
    return not alive(env.pid) and not os.path.lexists(env.sock)


@case
def watched_end(tools):
    def body(env):
        r, w = os.pipe()
        env.start('--watch-fd', str(r), pass_fds=(r,))
        os.close(r)
        check(alive(env.pid), 'the relay did not run')
        os.close(w)
        check(ended(env), 'the relay did not end when the watched descriptor ended')
        check(env.lines()[-1]['reason'] == 'run-ended', f'{env.lines()[-1]}')
    with_env(tools, None, body=body)


def parent_case(tools, *extra):
    def body(env):
        script = env.dir / 'parent.py'
        script.write_text(PARENT)
        r, w = os.pipe()
        fds = (r,) if extra else ()
        argv = env.argv(*([a if a != 'R' else str(r) for a in extra]))
        parent = subprocess.Popen(LIMITED + ['60', sys.executable, '-I', str(script), *argv],
                                  stdout=subprocess.PIPE, pass_fds=fds)
        os.close(r)
        try:
            line = readline(parent.stdout, 10).split()
            check(len(line) >= 3 and line[2] == b'egress-relay:', f'the parent did not start the relay: {line}')
            ppid, env.pid = int(line[0]), int(line[1])
            os.kill(ppid, signal.SIGKILL)
            if extra:
                os.close(w)
                w = None
            check(ended(env), "the relay did not end with its parent")
            check(env.lines()[-1]['kind'] == 'end', 'no end line')
        finally:
            if w is not None:
                os.close(w)
            if env.pid and alive(env.pid):
                os.kill(env.pid, signal.SIGKILL)
            parent.wait(10)
            parent.stdout.close()
    with_env(tools, None, body=body)


@case
def parent_death(tools):
    parent_case(tools)


@case
def signal_cleanup(tools):
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        def body(env):
            os.kill(env.pid, sig)
            check(env.proc.wait(5) == 0, 'the relay did not end cleanly on a signal')
            check(not os.path.lexists(env.sock), f'the socket stayed behind after {sig.name}')
            check(env.lines()[-1] == {**env.lines()[-1], 'kind': 'end', 'reason': 'signal'}, f'{env.lines()[-1]}')
        with_env(tools, body=body)


@case
def oversized(tools):
    def body(env):
        s = env.client()
        send(s, b'CONNECT archive.test:%d HTTP/1.1\r\n' % env.p + b'X-Pad: ' + b'a' * 5000)
        start = time.monotonic()
        check(status_of(s) == 431 and time.monotonic() - start < 3, 'an oversized request was not refused at once')
        s.close()
        s = env.client()
        send(s, b'CONNECT archive.test:%d HTTP/1.1\r\n' % env.p + b'X: 1\r\n' * 40 + b'\r\n')
        check(status_of(s) == 431, 'a request of 40 header lines was not refused')
        s.close()
        env.wait_for('refuse', 2)
        check(sorted(e['reason'] for e in env.events('refuse')) == ['head-too-long', 'too-many-headers'], f'{env.lines()}')
        refusal(env, tools, 'too-many-headers')
    with_env(tools, '--head-timeout', '8', body=body)


@case
def slow_request(tools):
    def body(env):
        s = env.client()
        s.sendall(b'CONNECT')
        start = time.monotonic()
        check(status_of(s) == 408, 'a request that stopped was not refused')
        check(time.monotonic() - start < 2.5, 'a request that stopped was waited for past its deadline')
        s.close()
        s = env.client()
        start = time.monotonic()
        for b in connect_line('archive.test', env.p):
            try:
                s.send(bytes([b]))
            except OSError:
                break
            if time.monotonic() - start > 4:
                break
            time.sleep(0.15)
        check(status_of(s) == 408 and time.monotonic() - start < 3, 'a request that drips was not cut at its deadline')
        s.close()
        refusal(env, tools, 'head-timeout')
    with_env(tools, '--head-timeout', '1', body=body)


@case
def slow_hello(tools):
    def body(env):
        s = env.client()
        s.sendall(connect_line('archive.test', env.p))
        check(status_of(s) == 200, 'no tunnel')
        s.sendall(b'\x16\x03')
        start = time.monotonic()
        drain(s)
        check(time.monotonic() - start < 2.5, 'a hello that stopped was waited for past its deadline')
        s.close()
        refusal(env, tools, 'hello-timeout')
    with_env(tools, '--hello-timeout', '1', body=body)


@case
def socket_folder(tools):
    def body(env):
        os.chmod(env.folder, 0o755)
        p = subprocess.run(LIMITED + ['8'] + env.argv(), capture_output=True, text=True)
        check(p.returncode == 3 and 'mode 0700' in p.stderr, f'a folder others may enter was taken: {p.returncode} {p.stderr}')
        check(not os.path.lexists(env.sock), 'a socket was made in it')
        os.chmod(env.folder, 0o700)
        (env.dir / 'record').unlink(missing_ok=True)
        for sock, what in ((env.folder / ('x' * 120), 'path is'), (Path('relative/sock'), 'absolute'),
                           (env.dir / 'config.json' / 'sock', 'mode 0700')):
            p = subprocess.run(LIMITED + ['8'] + env.argv(sock=sock), capture_output=True, text=True)
            check(p.returncode == 3 and what in p.stderr, f'{sock}: {p.returncode} {p.stderr}')
            (env.dir / 'record').unlink(missing_ok=True)
        env.sock.write_text('')
        p = subprocess.run(LIMITED + ['8'] + env.argv(), capture_output=True, text=True)
        check(p.returncode == 3 and 'exists already' in p.stderr, f'an existing path was taken: {p.stderr}')
    with_env(tools, None, body=body)


@case
def record_fresh(tools):
    def body(env):
        env.record.write_text('')
        p = subprocess.run(LIMITED + ['8'] + env.argv(), capture_output=True, text=True)
        check(p.returncode == 3 and 'must not exist' in p.stderr, f'an existing record was written to: {p.stderr}')
    with_env(tools, None, body=body)


@case
def no_network_listener(tools):
    def body(env):
        inodes = set()
        for fd in os.listdir(f'/proc/{env.pid}/fd'):
            try:
                target = os.readlink(f'/proc/{env.pid}/fd/{fd}')
            except OSError:
                continue
            if target.startswith('socket:['):
                inodes.add(target[8:-1])
        net = set()
        for table in ('tcp', 'tcp6', 'udp', 'udp6', 'raw', 'raw6'):
            try:
                with open(f'/proc/net/{table}') as f:
                    net |= {line.split()[9] for line in list(f)[1:]}
            except OSError:
                pass
        with open('/proc/net/unix') as f:
            unix = {line.split()[6]: line.split()[-1] for line in list(f)[1:] if len(line.split()) >= 8}
        check(inodes and not inodes & net, f'the relay holds a network socket: {inodes & net}')
        check(any(unix.get(i) == str(env.sock) for i in inodes), 'the relay does not listen on its socket')
        check(stat.S_IMODE(os.stat(env.folder).st_mode) == 0o700, 'the folder is not 0700')
    with_env(tools, body=body)


@case
def exception_not_switchable(tools):
    text = tools.relay.read_text()
    check('os.environ' not in text and 'getenv' not in text, 'the relay reads the environment')
    p = subprocess.run(LIMITED + ['20', sys.executable, '-I', str(tools.relay), '--socket', '/x', '--record', '/x',
                                  '--list', 'debian', '--allow-loopback', '1'], capture_output=True, text=True)
    check(p.returncode == 2, f'the relay took a flag for the exception: {p.returncode}')
    env = dict(os.environ, WL_EGRESS_ALLOW_LOOPBACK='1', WL_EGRESS_EXEMPT='127.0.0.1')

    def body(e):
        e.start(env=env)
        check(tunnel(e, 'archive.test')[0] == 403 and e.up.accepted == 0, 'the stand-in was reached without the exception')
        e.wait_for('refuse')
        check(e.events('refuse')[0]['reason'] == 'non-global-address', f'{e.lines()}')
    with_env(tools, None, body=body, env_kw={'exception': False})


@case
def lists(tools):
    p = subprocess.run(LIMITED + ['20', sys.executable, '-I', str(tools.relay), '--print-list', 'debian'],
                       capture_output=True, text=True)
    check(p.returncode == 0 and p.stdout == 'snapshot.debian.org 443\n', f'debian: {p.stdout!r} {p.stderr}')
    p = subprocess.run(LIMITED + ['20', sys.executable, '-I', str(tools.relay), '--print-list', 'ubuntu'],
                       capture_output=True, text=True)
    check(p.returncode == 0 and p.stdout == 'snapshot.ubuntu.com 443\n', f'ubuntu: {p.stdout!r} {p.stderr}')

    def body(env):
        for pin, why in (('WL_A="http://archive.test/x"\n', 'not https'),
                         ('WL_A="https://archive.test/x"\nWL_A="https://other.test/x"\n', '2 times'),
                         ('WL_A="https://$HOST/x"\n', 'plain quoted'),
                         ('export WL_A="https://archive.test/x"\n', 'plain quoted'),
                         ('WL_A="https://10.0.0.1/x"\n', 'by a name'),
                         ('WL_A="https://user@archive.test/x"\n', 'plain host'),
                         ('WL_A="https://*.archive.test/x"\n', 'by a name'),
                         ('WL_B="https://archive.test/x"\n', '0 times')):
            (env.root / 'pins.env').write_text(pin)
            (env.root / 'tools/egress-sources').write_text('stand-in pins.env WL_A\n')
            p = subprocess.run(LIMITED + ['20', sys.executable, '-I', str(env.root / 'tools/egress-relay.py'),
                                          '--print-list', 'stand-in'], capture_output=True, text=True)
            check(p.returncode == 3 and why in p.stderr, f'{pin!r}: {p.returncode} {p.stderr}')
        p = subprocess.run(LIMITED + ['20', sys.executable, '-I', str(env.root / 'tools/egress-relay.py'),
                                      '--print-list', 'none'], capture_output=True, text=True)
        check(p.returncode == 3, 'a list that is not named was given')
    with_env(tools, None, body=body)


# ---- the connector --------------------------------------------------------------------------

def build_connector(tools, where):
    out = where / 'connect'
    p = subprocess.run(LIMITED + ['120', 'cc', '-O2', '-Wall', '-Wextra', '-Werror', '-o', str(out), str(tools.connect)],
                       capture_output=True, text=True)
    check(p.returncode == 0, f'tools/egress-connect.c did not build: {p.stderr}')
    return out


@case
def connector(tools):
    reply = bytes(range(256)) * 40

    def body(env):
        prog = build_connector(tools, env.dir)
        guest, mine = socket.socketpair()
        err_r, err_w = os.pipe()
        p = subprocess.Popen(LIMITED + ['30', str(prog), str(env.sock)], stdin=mine, stdout=mine, stderr=err_w)
        mine.close()
        os.close(err_w)
        try:
            guest.settimeout(5)
            guest.sendall(connect_line('archive.test', env.p))
            check(status_of(guest) == 200, 'no tunnel through the connector')
            h = hello('archive.test')
            guest.sendall(h + b'tail')
            guest.shutdown(socket.SHUT_WR)
            got = drain(guest)
            guest.close()
            check(p.wait(15) == 0, f'the connector ended with {p.returncode}')
        finally:
            if p.poll() is None:
                p.terminate()  # the time limit's process, which passes it on to the connector
                p.wait(10)
        check(got == reply and env.up.received == [h + b'tail'], 'bytes did not pass unaltered through the connector')
        check(os.read(err_r, 100) == b'', 'the connector wrote on its standard error')
        os.close(err_r)
        for argv, want in (([], 2), (['relative/sock'], 2), (['/' + 'x' * 120], 2), ([str(env.sock), 'more'], 2),
                           ([str(env.folder / 'absent')], 1)):
            q = subprocess.run(LIMITED + ['10', str(prog), *argv], stdin=subprocess.DEVNULL, capture_output=True)
            check(q.returncode == want and q.stdout == b'' and q.stderr == b'', f'{argv}: {q.returncode} {q.stderr!r}')
    with_env(tools, body=body, env_kw={'reply': reply})


# ---- the judge ------------------------------------------------------------------------------

def made(lines):
    return ''.join(json.dumps(x, separators=(',', ':')) + '\n' for x in lines)


def good_record():
    t = '2026-11-21T00:00:00.000Z'
    base = {'host': '-', 'port': 0, 'up': 0, 'down': 0}
    return [{'seq': 0, 'time': t, 'kind': 'start', **base, 'reason': 'list debian', 'pairs': ['snapshot.debian.org:443'], 'pid': 7},
            {'seq': 1, 'time': t, 'kind': 'allow', 'host': 'snapshot.debian.org', 'port': 443, 'up': 10, 'down': 20,
             'reason': 'closed', 'address': '93.184.216.34', 'ms': 5},
            {'seq': 2, 'time': t, 'kind': 'end', **base, 'up': 10, 'down': 20, 'reason': 'run-ended', 'events': 2, 'connections': 1}]


@case
def judge_records(tools):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='j', dir=SCRATCH))
    try:
        f = where / 'record'
        ok = ['--name', 'r', '--expect', 'snapshot.debian.org:443']

        def judged(text, *args, raw=None):
            f.unlink(missing_ok=True)
            if raw is not None:
                f.write_bytes(raw)
            elif text is not None:
                f.write_text(text)
            return run_judge(tools, *(args or ok), str(f))

        status, out, err = judged(made(good_record()))
        check(status == 0 and verdict_ok(out, 'r', 'PASS') and err == '', f'a good record failed: {out} {err}')
        g = good_record()
        bad = {
            'a corrupt line': made(g[:1]) + '{"seq":1,"time":\n' + made(g[2:]),
            'a record without its end line': made(g[:2]),
            'a record cut inside a line': made(g)[:-1],
            'a record cut in the middle of its last line': made(g)[:-30],
            'an empty record': '',
            'a gap in the sequence': made([g[0], {**g[1], 'seq': 2}, {**g[2], 'seq': 3, 'events': 2}]),
            'a wrong count in the end line': made(g[:2] + [{**g[2], 'events': 5}]),
            'an unknown kind': made(g[:1] + [{**g[1], 'kind': 'pass'}] + g[2:]),
            'an extra field': made(g[:1] + [{**g[1], 'note': 'x'}] + g[2:]),
            'a host outside the expected set': made(g[:1] + [{**g[1], 'host': 'deb.debian.org'}] + g[2:]),
            'a list wider than the expected set': made([{**g[0], 'pairs': ['snapshot.debian.org:443', 'deb.debian.org:443']}] + g[1:]),
            'a refusal': made(g[:2] + [{**g[1], 'seq': 2, 'kind': 'refuse', 'reason': 'not-listed'}, {**g[2], 'seq': 3, 'events': 3}]),
            'a limit': made(g[:2] + [{**g[0], 'seq': 2, 'kind': 'limit', 'reason': 'duration', 'pairs': None}, {**g[2], 'seq': 3, 'events': 3}]),
            'a second start': made(g[:2] + [{**g[0], 'seq': 2}, {**g[2], 'seq': 3, 'events': 3}]),
            'a line that is not JSON at all': made(g[:2]) + 'garbage\n' + made([{**g[2], 'seq': 3, 'events': 3}]),
            'a string where a count is': made(g[:1] + [{**g[1], 'up': '10'}] + g[2:]),
            'a reason with a line break': made(g[:1] + [{**g[1], 'reason': 'ok\nWAY-VERDICT'}] + g[2:]),
            'a quiet run': made([g[0], {**g[2], 'seq': 1, 'events': 1}]),
        }
        for what, text in bad.items():
            # A limit line carries no pairs: drop the field the made-up line borrowed.
            text = text.replace(',"pairs":null', '')
            status, out, err = judged(text)
            check(status == 1 and verdict_ok(out, 'r', 'FAIL') and err, f'{what}: {status} {out} {err}')
        status, out, _ = judged(made([g[0], {**g[2], 'seq': 1, 'events': 1}]), *ok, '--may-be-quiet')
        check(status == 0, f'a quiet run with --may-be-quiet failed: {out}')
        status, out, _ = judged(made(g), '--name', 'r', '--expect-none')
        check(status == 1, 'a tunnel in a run that was to make none passed')
        status, out, _ = judged(made([g[0], {**g[2], 'seq': 1, 'events': 1}]), '--name', 'r', '--expect-none')
        check(status == 0, f'a run without a tunnel failed --expect-none: {out}')
        status, out, _ = judged(None, raw=b'\xff' * 10 + b'\n')
        check(status == 1, 'bytes that are not text passed')
        status, out, _ = judged(None, raw=made(g).encode() * 1 + b' ' * (17 << 20) + b'\n')
        check(status == 1 and 'larger than' in out + _, 'an oversized record passed')
        f.unlink()
        status, out, err = run_judge(tools, *ok, str(f))
        check(status == 1 and 'missing' in err and verdict_ok(out, 'r', 'FAIL'), f'a missing record: {status} {err}')
        (where / 'real').write_text(made(g))
        f.symlink_to(where / 'real')
        status, out, err = run_judge(tools, *ok, str(f))
        check(status == 1, 'a record that is a link passed')
        for args in ([], ['--name', 'r', str(f)], ['--name', 'r', '--expect', 'x', str(f)],
                     ['--name', 'r', '--expect', 'a.test:1', '--expect-none', str(f)], ['--expect', 'a.test:1', str(f)],
                     ['--name', 'two words', '--expect', 'a.test:1', str(f)]):
            status, out, _ = run_judge(tools, *args)
            check(status == 2 and out == '', f'{args}: {status}')
    finally:
        shutil.rmtree(where, ignore_errors=True)


@case
def judge_killed_relay(tools):
    def body(env):
        check(tunnel(env, 'archive.test')[0] == 200, 'no tunnel')
        env.wait_for('allow')
        os.kill(env.pid, signal.SIGKILL)
        env.proc.wait(10)
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all())
        check(status == 1 and 'end line' in err and err.count('check-egress:') == 1,
              f'a record of a killed relay passed, or failed for another reason: {out} {err}')
    with_env(tools, body=body, env_kw={'reply': b'ok'})


# ---- the runner's helper ---------------------------------------------------------------------

def helper_root(where):
    """A copy of the tools the helper uses, under a path the emulator's option can carry."""
    root = where / 'wl'
    (root / 'tools/instance/debian').mkdir(parents=True)
    for name in ('tools/egress-relay.py', 'tools/check-egress.py', 'tools/egress-connect.c', 'tools/egress-sources',
                 'tools/instance/egress.sh', 'tools/instance/debian/image.env', 'tools/instance/image.env'):
        shutil.copy(ROOT / name, root / name)
    return root


def sh(root, script, *args, timeout=60):
    return subprocess.run(LIMITED + [str(timeout), 'sh', '-c', f'WL={root}; . "$WL/tools/instance/egress.sh"; ' + script, 'sh', *args],
                          capture_output=True, text=True)


@case
def helper(tools):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='h', dir=SCRATCH))
    try:
        root = helper_root(where)
        run = where / 'run'
        run.mkdir()
        script = r'''
egress_start "$1" debian 30 || exit 10
[ -S "$(egress_socket)" ] || exit 11
printf '%s\n' "$(egress_netdev)"
printf 'CONNECT deb.debian.org:443 HTTP/1.1\r\n\r\n' | "$EGRESS_CONNECT" "$EGRESS_SOCK" | head -c 12; echo
pid=$EGRESS_RELAY_PID
egress_seal || exit 16
egress_stop || exit 12
egress_stop || exit 13
kill -0 "$pid" 2>/dev/null && exit 14
[ ! -e "$1/egress/sock" ] || exit 15
egress_judge case
echo "judge=$?"
'''
        p = sh(root, script, str(run))
        out = p.stdout.splitlines()
        check(p.returncode == 0 and len(out) >= 4, f'the helper did not run: {p.returncode} {p.stdout} {p.stderr}')
        check(out[0] == f'user,id=net0,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:3128-cmd:{run}/egress/connect {run}/egress/sock',
              f'the emulator option: {out[0]}')
        check(out[1] == 'HTTP/1.1 403', f'the refused connection through the connector: {out[1]!r}')
        check(out[2].startswith('WAY-VERDICT egress/case FAIL') and 'sealed=yes' in out[2] and out[3] == 'judge=1' and 'not-listed' in p.stderr,
              f'the judge: {out[2:]} {p.stderr}')
        check(stat.S_IMODE(os.stat(run / 'egress').st_mode) == 0o700, 'the socket folder is not 0700')
        run2 = where / 'quiet'
        run2.mkdir()
        p = sh(root, 'egress_start "$1" ubuntu 30 || exit 10; egress_stop; egress_judge q --may-be-quiet; echo "a=$?"; '
                     'egress_judge q; echo "b=$?"', str(run2))
        check('a=0' in p.stdout and 'b=1' in p.stdout and 'pairs=-' in p.stdout, f'a quiet run: {p.stdout} {p.stderr}')
        bad = where / 'with space'
        bad.mkdir()
        p = sh(root, 'egress_start "$1" debian 30', str(bad))
        check(p.returncode != 0 and 'cannot carry' in p.stderr and not (bad / 'egress').exists(), f'a path with a space: {p.stderr}')
        p = sh(root, 'egress_start "$1" debian 30', str(run))
        check(p.returncode != 0 and 'must not exist' in p.stderr, 'an existing socket folder was taken')
        # The runner's shell dies: the relay ends with it (the watched pipe's last writer is gone).
        run3 = where / 'dies'
        run3.mkdir()
        q = subprocess.Popen(LIMITED + ['60', 'sh', '-c', f'WL={root}; . "$WL/tools/instance/egress.sh"; '
                                        'egress_start "$1" debian 30 || exit 10; echo "$$"; read -r never', 'sh', str(run3)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            shell = int(readline(q.stdout, 20) or b'0')
            check(shell > 0, 'the helper did not start in the dying shell')
            relay = json.loads((run3 / 'egress.log').read_text().splitlines()[0])['pid']
            os.kill(shell, signal.SIGKILL)
            end = time.monotonic() + 5
            while time.monotonic() < end and (alive(relay) or os.path.lexists(run3 / 'egress/sock')):
                time.sleep(0.05)
            check(not alive(relay) and not os.path.lexists(run3 / 'egress/sock'), 'the relay outlived the shell that started it')
            check(json.loads((run3 / 'egress.log').read_text().splitlines()[-1])['kind'] == 'end', 'no end line')
        finally:
            q.stdin.close()
            q.wait(10)
            q.stdout.close()
    finally:
        shutil.rmtree(where, ignore_errors=True)


# ---- mutations ------------------------------------------------------------------------------
# (requirement, tool, [(text, replacement)...], the case that must fail)

MUTATIONS = [
    ('the socket folder only this user may enter', 'relay',
     [("if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:", "if not stat.S_ISDIR(st.st_mode):")],
     'socket_folder'),
    ('only a tunnel request', 'relay',
     [("REQUEST = re.compile(rb'CONNECT (", "REQUEST = re.compile(rb'[A-Za-z]+ ("),
      ("        if not first.startswith(b'CONNECT '):", "        if False:")], 'not_a_tunnel'),
    ('the request read with a byte bound', 'relay', [('HEAD_BYTES = 4096', 'HEAD_BYTES = 1 << 20')], 'oversized'),
    ('the headers read with a count bound', 'relay', [('HEAD_LINES = 32', 'HEAD_LINES = 1 << 20')], 'oversized'),
    ('the request read with a deadline for the whole of it', 'relay',
     [("            conn.settimeout(left)\n            try:\n                chunk = conn.sock.recv(HEAD_BYTES - len(head))",
       "            conn.settimeout(self.o['head_timeout'])\n            deadline = time.monotonic() + self.o['head_timeout']\n"
       "            try:\n                chunk = conn.sock.recv(HEAD_BYTES - len(head))")], 'slow_request'),
    ('a pair on the list', 'relay', [("            if (host, port) not in self.pairs:\n                raise Refused('not-listed')",
                                      "            if False:\n                raise Refused('not-listed')")], 'unlisted_host'),
    ('a pair is one host, never a pattern', 'relay',
     [("            if (host, port) not in self.pairs:", "            if not any(host.endswith(h) and port == p for h, p in self.pairs):")],
     'unlisted_host'),
    ('one host and one port', 'relay',
     [("            if (host, port) not in self.pairs:", "            if host not in {h for h, _ in self.pairs}:")], 'unlisted_port'),
    ('the name resolved once, the checked address dialled', 'relay',
     [("            conn.up, address = self.connect(addresses, port)",
       "            conn.up, address = self.connect(self.resolver(host, port), port)")], 'resolved_once'),
    ('every address checked', 'relay', [("        for address in addresses:\n            why = address_refusal",
                                         "        for address in addresses[:1]:\n            why = address_refusal")],
     'non_global_mixed'),
    ('only globally routable addresses', 'relay',
     [("    if not ip.is_global or ip.is_multicast or ip.is_reserved:\n        return 'non-global-address'",
       "    if False:\n        return 'non-global-address'")], 'non_global_private'),
    ("never the build machine's own address", 'relay', [("    if ip in own:\n        return 'own-address'",
                                                          "    if False:\n        return 'own-address'")], 'own_address'),
    ('a TLS hello first', 'relay',
     [("            raw, message = read_hello(conn, time.monotonic() + self.o['hello_timeout'])\n"
       "            if server_name(message) != host:",
       "            raw, message = b'', b''\n            if False:")], 'not_tls'),
    ("the hello's server name is the tunnel's host", 'relay',
     [("            if server_name(message) != host:", "            if not server_name(message):")], 'server_name_other_host'),
    ('the hello read with a byte bound', 'relay', [('HELLO_BYTES = 16384', 'HELLO_BYTES = 1 << 30')], 'hello_too_large'),
    ('the hello read with a deadline', 'relay',
     [("read_hello(conn, time.monotonic() + self.o['hello_timeout'])", "read_hello(conn, time.monotonic() + 3600)")], 'slow_hello'),
    ('a bound on connections at once', 'relay',
     [("            elif len(self.active) >= self.o['max_concurrent']:", "            elif False:")], 'limit_concurrent'),
    ('a bound on connections in total', 'relay',
     [("            elif self.total > self.o['max_connections']:", "            elif False:")], 'limit_connections'),
    ('a bound on bytes down', 'relay', [("            if self.down + down > self.o['max_bytes_down']:", "            if False:")],
     'limit_bytes_down'),
    ('a bound on bytes up', 'relay', [("            if self.up + up > self.o['max_bytes_up']:", "            if False:")],
     'limit_bytes_up'),
    ("a bound on the run's duration", 'relay', [("            if time.monotonic() >= deadline:", "            if False:")],
     'limit_duration'),
    ('the seal', 'relay', [("signal.signal(signal.SIGUSR1, lambda *_: flags.__setitem__('seal', True))",
                            "signal.signal(signal.SIGUSR1, signal.SIG_IGN)")], 'seal'),
    ('the end of the watched descriptor', 'relay', [("                    if not data:\n                        flags['stop'] = 'run-ended'",
                                                     "                    if False:\n                        flags['stop'] = 'run-ended'")],
     'watched_end'),
    ("the parent's death", 'relay', [('    die_with_parent()\n', '\n'), ('            if os.getppid() != parent:', '            if False:')],
     'parent_death'),
    ('a signal cleans up', 'relay', [('    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):', '    for sig in ():')],
     'signal_cleanup'),
    ('no socket left behind', 'relay', [("        unlink_own(o['socket'], mine)\n", "\n")], 'signal_cleanup'),
    ('a record that must not exist yet', 'relay', [('os.O_CREAT | os.O_EXCL | os.O_APPEND', 'os.O_CREAT | os.O_APPEND')],
     'record_fresh'),
    ('the record counted by its end line', 'relay', [("reason=flags['stop'] or 'record-unwritable', events=record.seq,",
                                                      "reason=flags['stop'] or 'record-unwritable', events=record.seq + 1,")],
     'allowed'),
    ('the bytes of a tunnel counted in the record', 'relay', [('                    moved[way] += len(chunk)\n', '\n')], 'allowed'),
    ('connector: the end of one direction is passed on', 'connect',
     [('\tif (shutdown(fd, SHUT_WR) != 0)\n\t\tclose(fd);\n', '\t(void)fd;\n')], 'connector'),
    ('connector: one absolute path, the only argument', 'connect', [("\tif (argc != 2 || argv[1][0] != '/')", "\tif (argc < 2)")],
     'connector'),
    ('judge: a refusal fails the run', 'judge', [("        if e['kind'] in ('refuse', 'limit'):", "        if e['kind'] in ('limit',):")],
     'unlisted_host'),
    ('judge: a limit fails the run', 'judge', [("        if e['kind'] in ('refuse', 'limit'):", "        if e['kind'] in ('refuse',):")],
     'limit_duration'),
    ('judge: a host outside the expected set fails the run', 'judge',
     [("        if e['kind'] == 'allow' and (e['host'], e['port']) not in expect:", "        if False:")], 'judge_records'),
    ('judge: a line cut short fails the run', 'judge',
     [("    if pieces[-1]:\n        return None, 'the record ends inside a line: it was cut short'\n    raw = pieces[:-1]\n",
       "    raw = [x for x in pieces if x]\n")], 'judge_records'),
    ('judge: a missing end line fails the run', 'judge',
     [("        faults.append('the record does not close with its end line: the relay did not finish it')", "        pass")],
     'judge_killed_relay'),
    ('judge: a gap in the sequence fails the run', 'judge', [("    if entry['seq'] != n or type(entry['seq']) is not int:", "    if False:")],
     'judge_records'),
    ('judge: a quiet run fails unless allowed', 'judge', [("    if not none and not quiet and not tunnels:", "    if False:")],
     'judge_records'),
]


def mutated(tools, which, edits, where):
    names = {'relay': 'egress-relay.py', 'judge': 'check-egress.py', 'connect': 'egress-connect.c'}
    source = getattr(tools, which).read_text()
    for text, replacement in edits:
        if source.count(text) != 1:
            return None
        source = source.replace(text, replacement)
    path = where / names[which]
    path.write_text(source)
    copy = Tools(tools.relay, tools.judge, tools.connect)
    setattr(copy, which, path)
    return copy


def run_case(name, tools):
    try:
        CASES[name](tools)
        return None
    except Fail as error:
        return str(error)
    except Exception as error:  # noqa: BLE001 - a case that breaks is a case that failed
        return f'{type(error).__name__}: {error}'


def main():
    tools = Tools()
    wrong = 0
    only = sys.argv[1:]
    for name in CASES:
        if only and name not in only:
            continue
        why = run_case(name, tools)
        if why:
            wrong += 1
            print(f'egress-test: FAIL {name}: {why}')
        else:
            print(f'egress-test: ok {name}')
    mutations = 0
    if not only:
        SCRATCH.mkdir(parents=True, exist_ok=True)
        where = Path(tempfile.mkdtemp(prefix='m', dir=SCRATCH))
        try:
            for requirement, which, edits, name in MUTATIONS:
                copy = mutated(tools, which, edits, where)
                if copy is None:
                    wrong += 1
                    print(f'egress-test: FAIL mutation "{requirement}": its text is not in the {which} once (the table is stale)')
                    continue
                mutations += 1
                why = run_case(name, copy)
                if why is None:
                    wrong += 1
                    print(f'egress-test: FAIL mutation "{requirement}": {name} still passes without it')
                else:
                    print(f'egress-test: ok mutation "{requirement}" fails {name} ({why[:100]})')
        finally:
            shutil.rmtree(where, ignore_errors=True)
    print(f'egress-test: {len(CASES) if not only else len(only)} cases, {mutations} mutations, {wrong} wrong')
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
