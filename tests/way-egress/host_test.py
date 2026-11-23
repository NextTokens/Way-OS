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
  bounds and record (round 2)
            a flood after the total bound (the relay stops listening, the record grows no more);
            the connector against a relay that is gone, one whose queue is full, one that never
            answers, and its slots (at most so many alive at once); the seal as a barrier (at the
            return of egress_seal the open tunnel has ended and nothing passes; a relay that never
            acknowledges; an acknowledgement that appears between two reads); a send that fails
            part way (the bytes sent are counted, the tunnel is an error); an idle close (its own
            kind, no failure); an approved host unreached (fails the run); a relay that never
            listened, one whose record cannot be written out (status 4, refused by the helper);
            end totals and counts that differ from the lines, every abnormal end; the base bound
            to its list in the helper; a pin of port 0; pipelined requests; extensions of the
            hello in several orders and odd bytes in its server name; the launcher's own guard.
  round 5   the connector by enumerated orders of events (connector_orders): a driver with
            stand-ins on both sides holds the connector still (SIGSTOP), applies an order of the
            seven events (the relay sends, half-closes, fully closes, stops reading; the guest
            sends, ends, stops reading), lets it run, and checks against the rules: every byte
            sent toward a side that read to the end arrives once and in order, the ends are passed
            on, the status and the time bound are the stated ones. All 2280 orders the two sides
            can make, each queued while held and stepwise: 4560 runs. The two orders of the
            round-4 review on their own (connector_review_orders).
  round 4   the relay's half-close is not its full close: a guest that uploads after the host's
            answer and half-close (every byte arrives, the record counts them); a silent guest
            after the half-close (the connector ends after CLOSE_SECONDS); a full close with a
            guest that keeps sending (it ends at once); the round-3 full close with a silent guest,
            built with a long CLOSE_SECONDS (it still ends at once: by the hang-up).
  round 3   a flood after the seal (the total bound first: one line, the listener gone); the total
            bound with a tunnel still open; a connector that frees its slot when the relay has
            closed, though its guest keeps its side open; a guest that never reads (the connector
            ends within its idle bound); the overflow mark (one record line, the folder does not
            grow, egress_tripped trips; without a relay, the mark alone trips it); a recorded limit
            trips it; a relay killed in mid-run trips it; a clean run never does; the relay's
            status on the one verdict line, on a record that would otherwise pass.
  mutations every requirement of the relay (and the judge's rules) switched off in a copy: the
            case written for it must then fail. A mutation whose text is no longer in the tool
            fails the suite (the table is stale).

The stand-ins. The relay is started through a launcher this suite writes into its scratch
folder. It imports the relay's file and calls its main() with three arguments the command line
cannot give: a stand-in resolver (answers from the case's own table and logs each lookup), a
dialer that connects only to the case's stand-in servers (anything else is refused and logged),
and the loopback exception: the exact (address, port) pairs of those servers, let through
although they are not global. The real lookup and connection functions of the socket module
(lookups, the connection helper, and the socket's connect, connect_ex, sendto and sendmsg) are
replaced in that process by ones that refuse and log, so that neither the cases nor the
mutations of the suite's table reach the network: an in-process guard for the code this suite
runs, not a sandbox for arbitrary code. The relay reads no environment and has no flag for any of it (a case shows
both), so neither a guest nor the runner's environment can switch the exception on.

Usage: python3 -B tests/way-egress/host_test.py [--tools <folder>] [<case>...]
  (WL_TOOLS_TEST_SCRATCH for the scratch; --tools: run the cases on another copy of the tools,
  and no mutations; naming cases runs those alone, and no mutations)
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

CWD_LOCK = threading.Lock()   # by_name's working folder, one call at a time


def by_name(sock, op, path):
    """sock.bind or sock.connect (op) to the AF_UNIX socket at `path` by its name RELATIVE to its
    folder, from inside that folder, as the relay itself binds (tools/egress-relay.py listen): a
    case's folder in a deep scratch is longer than the 107 bytes a socket address holds. The folder
    is held as a descriptor that follows no link, must be the folder that was checked (device and
    inode, this user's, mode 0700), and is entered with fchdir for this one call; the working folder
    is restored right after, whatever the call did. The working folder is the process's, and the
    orders run in threads (run_orders): one call at a time holds it, under CWD_LOCK; what the other
    threads do meanwhile names no path relative to it."""
    folder, name = os.path.split(os.fspath(path))
    st = os.lstat(folder)
    held = os.open(folder, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        now = os.fstat(held)
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISDIR(now.st_mode) \
                or now.st_uid != os.geteuid() or now.st_mode & 0o077:
            raise RuntimeError(f'the socket folder {folder} is not the private folder that was checked')
        with CWD_LOCK:
            back = os.open('.', os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fchdir(held)
                try:
                    return getattr(sock, op)(name)
                finally:
                    os.fchdir(back)
            finally:
                os.close(back)
    finally:
        os.close(held)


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
exempt = {(a, p) for a, p in cfg['exempt']}
raw_connect = socket.socket.connect
def guarded_connect(self, address):
    # A raw connect too reaches the case's own stand-ins alone, whatever code calls it.
    if self.family not in (socket.AF_INET, socket.AF_INET6) or tuple(address[:2]) not in exempt:
        note('raw-connect-refused')
        raise OSError('the host test connects to its stand-ins alone')
    return raw_connect(self, address)
def no_send_to(self, *a, **k):
    note('raw-connect-refused')
    raise OSError('the host test sends to no address')
socket.socket.connect = guarded_connect
socket.socket.connect_ex = lambda self, address: guarded_connect(self, address) or 0
socket.socket.sendto = no_send_to
socket.socket.sendmsg = no_send_to
if cfg.get('probe'):
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(('127.0.0.1', 9))
        note('raw-connect-made')
    except OSError:
        pass
class Flaky:
    # An upstream that takes `budget` bytes and then fails every send (a transport error part way).
    def __init__(self, sock, budget):
        self.sock, self.budget = sock, budget
    def send(self, data):
        if self.budget <= 0:
            raise ConnectionResetError('the stand-in upstream failed')
        n = self.sock.send(data[:self.budget])
        self.budget -= n
        return n
    def sendall(self, data):
        while data:
            data = data[self.send(data):]
    def __getattr__(self, name):
        return getattr(self.sock, name)
counts = {}
def resolver(host, port):
    counts[host] = counts.get(host, 0) + 1
    note(f'lookup {host}')
    answers = cfg['names'].get(host)
    if answers is None:
        raise OSError('stand-in resolver: no such name')
    return list(answers[min(counts[host], len(answers)) - 1])
def dialer(address, port, timeout):
    if (address, port) not in exempt:
        note(f'dial-refused {address} {port}')
        raise OSError('the host test dials its stand-ins alone')
    note(f'dial {address} {port}')
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((address, port))
    return Flaky(s, cfg['flaky']) if cfg.get('flaky') is not None else s
spec = importlib.util.spec_from_file_location('egress_relay', relay_path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
own = {ipaddress.ip_address(a) for a in cfg['own']}
if cfg.get('fsync_fails'):
    import os
    def failing_fsync(fd):
        raise OSError(5, 'the stand-in disk failed')
    os.fsync = failing_fsync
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
    def __init__(self, relay=RELAY, judge=JUDGE, connect=CONNECT, helper=HELPER):
        self.relay, self.judge, self.connect, self.helper = Path(relay), Path(judge), Path(connect), Path(helper)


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

    def __init__(self, reply=b'', hold=False, answer_first=False):
        self.answer_first = answer_first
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
            if self.answer_first:
                # Answers at once, shuts down only its sending side, and goes on reading.
                got += conn.recv(65536)
                conn.sendall(self.reply)
                conn.shutdown(socket.SHUT_WR)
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

    def __init__(self, tools, reply=b'', hold=False, own=('1.1.1.1',), exception=True, answer_first=False, **extra):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(prefix='e', dir=SCRATCH))
        self.up = Upstream(reply=reply, hold=hold, answer_first=answer_first)
        p = self.up.port
        self.p = p
        self.root = self.dir / 'root'
        (self.root / 'tools').mkdir(parents=True)
        shutil.copy(tools.relay, self.root / 'tools/egress-relay.py')
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(('127.0.0.1', 0))
        self.closed = closed.getsockname()[1]   # a port nothing listens on once it is closed
        closed.close()
        pins = {
            'WL_I': f'https://closed.test:{self.closed}/x',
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
            'log': str(self.log), 'own': list(own), 'exception': exception, **extra,
            'exempt': [['127.0.0.1', p], ['127.0.0.1', self.closed]],
            'names': {'archive.test': [['127.0.0.1']], 'second.test': [['127.0.0.1']],
                      'private.test': [['10.20.30.40']], 'loop.test': [['127.0.0.1']],
                      'mixed.test': [['127.0.0.1', '10.9.9.9']], 'own.test': [['1.1.1.1']],
                      'rebind.test': [['127.0.0.1'], ['10.1.2.3']], 'xarchive.test': [['127.0.0.1']],
                      'other.test': [['127.0.0.1']], 'closed.test': [['127.0.0.1']]},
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
        by_name(s, 'connect', self.sock)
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


def with_env(tools, *start, env_kw=None, body, probe=False):
    env = Env(tools, **(env_kw or {}))
    try:
        if start != (None,):
            env.start(*start)
        body(env)
    finally:
        log = env.done()
    check('real-network' not in log and 'raw-connect-made' not in log, 'a real lookup or connection was attempted')
    check(probe or 'raw-connect-refused' not in log, 'a connection to something but the stand-ins was attempted')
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
        check(f'tunnels=1 refused=0 limits=0 unreached=0 errors=0 idle=0 sealed=no up={len(h) + 15} down={len(reply)} '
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
        codes = []
        for request in (connect_line('archive.test', env.p, b'GET', f'http://archive.test:{env.p}/'.encode()),
                        connect_line('archive.test', env.p, b'GET'), connect_line('archive.test', env.p, b'connect')):
            s = env.client()
            send(s, request)
            codes.append(status_of(s))
            if codes[-1] == 200:
                send(s, hello('archive.test'))
                s.shutdown(socket.SHUT_WR)
                drain(s)
            s.close()
        # Each input is judged on its own: none reached the upstream, each was refused with 405.
        check(env.up.accepted == 0, f'a request that is no tunnel request reached the upstream: {codes}')
        check(codes == [405, 405, 405], f'requests that are no tunnel requests got {codes}')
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
        check(tunnel(env, 'closed.test', port=env.closed)[1] == b'', 'a host that refuses the connection answered')
        check(tunnel(env, 'archive.test')[1] == b'ok', 'the tunnel that works did not')
        lines = env.wait_for('unreached', 2)
        check(sorted(e['reason'] for e in lines) == ['connect-failed', 'resolve-failed'], f'{lines}')
        env.wait_for('allow')
        env.stop()
        # A fetch that failed is not hidden by another tunnel that worked.
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all())
        check(status == 1 and 'unreached=2' in out and 'unreached resolve-failed' in err and 'connect-failed' in err,
              f'an unreached approved host did not fail the run: {out} {err}')
    with_env(tools, body=body, env_kw={'reply': b'ok'})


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
        # The relay binds its socket by its name relative to its folder, from inside it
        # (tools/egress-relay.py, listen): the kernel names it by that relative name, and the socket
        # file is at its path.
        check(any(unix.get(i) == env.sock.name for i in inodes) and stat.S_ISSOCK(os.lstat(env.sock).st_mode),
              f'the relay does not listen on its socket: {sorted(unix[i] for i in inodes if i in unix)}')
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
    check(p.returncode != 0, 'a retired base has a source list')

    def body(env):
        for pin, why in (('WL_A="http://archive.test/x"\n', 'not https'),
                         ('WL_A="https://archive.test/x"\nWL_A="https://other.test/x"\n', '2 times'),
                         ('WL_A="https://$HOST/x"\n', 'plain quoted'),
                         ('export WL_A="https://archive.test/x"\n', 'plain quoted'),
                         ('WL_A="https://10.0.0.1/x"\n', 'by a name'),
                         ('WL_A="https://user@archive.test/x"\n', 'plain host'),
                         ('WL_A="https://*.archive.test/x"\n', 'by a name'),
                         ('WL_A="https://archive.test:0/x"\n', 'port 0'),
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


# ---- round 2: the cap, the seal's barrier, counted bytes, the end, the forms --------------------

@case
def flood_after_cap(tools):
    def body(env):
        for n in range(3):
            check(tunnel(env, 'archive.test')[0] == 200, f'connection {n + 1} was not let through')
        made = 0
        for _ in range(60):
            try:
                s = env.client()
            except OSError:
                continue
            made += 1
            send(s, connect_line('archive.test', env.p))
            status_of(s)
            s.close()
        status = env.proc.wait(8)
        check(status == 0, f'the relay ended with {status}')
        check(not os.path.lexists(env.sock), 'the listener is still there after the total bound')
        kinds = [(e['kind'], e['reason']) for e in env.lines()]
        check(kinds.count(('limit', 'connections')) == 1, f'not one limit line for the total bound: {kinds}')
        check(len(kinds) == 1 + 3 + 1 + 1, f'the record grew past the bound ({len(kinds)} lines, {made} attempts)')
        check(kinds[-1] == ('end', 'connections'), f'{kinds[-1]}')
        refusal(env, tools, 'connections', kind='limit')
    with_env(tools, '--max-connections', '3', body=body, env_kw={'reply': b'ok'})


def build(tools, where, *defines, name='connect'):
    out = where / name
    # The selected tool root's compilers (tools/toolroot-bin first, as env.sh puts them), never the machine's.
    p = subprocess.run(LIMITED + ['120', str(ROOT / 'tools/toolroot-bin/cc'), '-O2', '-Wall', '-Wextra', '-Werror',
                                  *defines, '-o', str(out), str(tools.connect)], capture_output=True, text=True)
    check(p.returncode == 0, f'tools/egress-connect.c did not build: {p.stderr}')
    return out


def timed(argv, seconds=15, **kw):
    start = time.monotonic()
    p = subprocess.run(LIMITED + [str(seconds)] + [str(a) for a in argv], stdin=subprocess.DEVNULL,
                       capture_output=True, **kw)
    return p.returncode, time.monotonic() - start


@case
def connector_bounds(tools):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='c', dir=SCRATCH))
    held = []
    try:
        source = tools.connect.read_text()
        for constant, value in (('CONNECT_SECONDS', '5'), ('REPLY_SECONDS', '45'), ('SLOTS', '64'), ('CLOSE_SECONDS', '5')):
            check(f'#define {constant} {value}\n' in source, f'the connector does not set {constant} to {value}')
        prog = build(tools, where, '-DCONNECT_SECONDS=1', '-DREPLY_SECONDS=2', '-DSLOTS=2')
        folder = where / 's'
        folder.mkdir(mode=0o700)
        # A relay that is gone: at once.
        status, took = timed([prog, folder / 'gone'])
        check(status == 1 and took < 1.5, f'against a relay that is gone: {status} in {took:.1f}s')
        # A relay that does not accept, its queue full: within the connect bound.
        full = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        by_name(full, 'bind', folder / 'full')
        full.listen(0)
        for _ in range(4):
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.setblocking(False)
            try:
                by_name(c, 'connect', folder / 'full')
            except OSError:
                pass
            held.append(c)
        status, took = timed([prog, folder / 'full'])
        check(status == 1 and took < 3, f'against a relay that does not accept: {status} in {took:.1f}s')
        # A relay that takes the connection and never answers: within the reply bound.
        mute = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        by_name(mute, 'bind', folder / 'mute')
        mute.listen(8)
        held += [full, mute]
        status, took = timed([prog, folder / 'mute'])
        check(status == 3 and took < 4, f'against a relay that never answers: {status} in {took:.1f}s')
        # At most SLOTS alive at once: the next ends at once (4), a slot freed is taken again.
        talk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        by_name(talk, 'bind', folder / 'talk')
        talk.listen(8)
        held.append(talk)
        alive_ones = [subprocess.Popen(LIMITED + ['20', str(prog), str(folder / 'talk')], stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL) for _ in range(2)]
        peers = []
        for _ in alive_ones:
            talk.settimeout(5)
            peer, _ = talk.accept()
            peer.sendall(b'x')      # answered: the connector now waits on its idle bound only
            peers.append(peer)
        status, took = timed([prog, folder / 'talk'])
        check(status == 4 and took < 1.5, f'a third connector with two slots taken: {status} in {took:.1f}s')
        # The first ends (its input ended, and the relay's side, whichever peer was its own);
        # the second keeps its slot, waiting on its input.
        alive_ones[0].stdin.close()
        for peer in peers:
            peer.close()
        alive_ones[0].wait(10)
        third = subprocess.Popen(LIMITED + ['20', str(prog), str(folder / 'talk')], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL)
        peer, _ = talk.accept()
        peers.append(peer)
        check(third.poll() is None, 'a freed slot was not taken again')
        peer.close()
        for p in (alive_ones[1], third):
            p.stdin.close()
            p.wait(10)
    finally:
        for s in held:
            s.close()
        shutil.rmtree(where, ignore_errors=True)


def helper_sh(tools, script, *args, timeout=60):
    """The helper under test, in a root of the tools under test (its relay, judge, connector)."""
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='w', dir=SCRATCH))
    try:
        root = helper_root(where, tools)
        return subprocess.run(LIMITED + [str(timeout), 'sh', '-c', '. "$WL/tools/instance/egress.sh"; ' + script, 'sh',
                                         *map(str, args)], capture_output=True, text=True, env=dict(os.environ, WL=str(root)))
    finally:
        shutil.rmtree(where, ignore_errors=True)


@case
def seal_barrier(tools):
    def body(env):
        a = env.client()
        a.sendall(connect_line('archive.test', env.p))
        check(status_of(a) == 200, 'no tunnel before the seal')
        h = hello('archive.test')
        a.sendall(h)
        deadline = time.monotonic() + 5
        while not env.up.received and time.monotonic() < deadline:
            time.sleep(0.02)
        p = helper_sh(tools, 'EGRESS_RECORD=$1; EGRESS_RELAY_PID=$2; egress_seal 5', env.record, env.pid)
        check(p.returncode == 0, f'egress_seal did not return its acknowledgement: {p.stderr}')
        # At that moment the open tunnel has ended and its line stands before the acknowledgement.
        kinds = [(e['kind'], e['reason']) for e in env.lines()]
        at = {x: kinds.index(x) if x in kinds else None for x in (('allow', 'sealed'), ('seal', 'closed-all'))}
        check(None not in at.values() and at[('allow', 'sealed')] < at[('seal', 'closed-all')],
              f'at the return of egress_seal, the tunnel had not ended before the acknowledgement: {kinds}')
        send(a, b'after the seal' * 100)
        time.sleep(0.3)
        check(bytes(env.up.received[0]) == h, f'bytes passed through the tunnel after the seal: {env.up.received}')
        a.close()
        env.stop()
        status, out, _ = env.judge(tools, '--name', 'case', *env.expect_all())
        check(status == 0 and 'sealed=yes' in out, f'a sealed run with no connection after the seal: {out}')
    with_env(tools, body=body, env_kw={'hold': True})
    # A relay that never acknowledges: egress_seal fails within its deadline.
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='a', dir=SCRATCH))
    stub = subprocess.Popen(LIMITED + ['30', sys.executable, '-I', '-c',
                                       'import signal, time; signal.signal(signal.SIGUSR1, signal.SIG_IGN); time.sleep(20)'])
    try:
        (where / 'record').write_text(made(good_record()[:2]))
        time.sleep(0.3)
        start = time.monotonic()
        p = helper_sh(tools, 'EGRESS_RECORD=$1; EGRESS_RELAY_PID=$2; egress_seal 1', where / 'record', stub.pid)
        check(p.returncode != 0 and time.monotonic() - start < 4 and 'acknowledge' in p.stderr,
              f'egress_seal returned without an acknowledgement: {p.returncode} {p.stderr}')
        # The acknowledgement written just after a read of the record (a stand-in grep first on
        # PATH appends it once its first read is done): egress_seal takes it on its next read, and
        # does not mistake a line that appeared between two reads for an incomplete seal.
        ack = {**good_record()[0], 'seq': 2, 'kind': 'seal', 'reason': 'closed-all', 'open': 1}
        ack = {k: v for k, v in ack.items() if k not in ('pairs', 'pid')}
        (where / 'bin').mkdir()
        (where / 'bin/grep').write_text(f'''#!/bin/sh
{shutil.which("grep")} "$@"
status=$?
if [ ! -e "{where}/appended" ]; then
    : > "{where}/appended"
    printf '%s\\n' '{json.dumps(ack, separators=(",", ":"))}' >> "{where}/record"
fi
exit $status
''')
        (where / 'bin/grep').chmod(0o755)
        p = subprocess.run(LIMITED + ['30', 'sh', '-c', f'. "{tools.helper}"; EGRESS_RECORD=$1; EGRESS_RELAY_PID=$2; egress_seal 3',
                                      'sh', str(where / 'record'), str(stub.pid)], capture_output=True, text=True,
                           env=dict(os.environ, WL=str(ROOT), PATH=f'{where}/bin:' + os.environ['PATH']))
        check(p.returncode == 0, f'an acknowledgement that came between two reads was not taken: {p.stderr}')
    finally:
        stub.terminate()
        stub.wait(10)
        shutil.rmtree(where, ignore_errors=True)


@case
def partial_send(tools):
    def body(env):
        code, got = tunnel(env, 'archive.test')
        check(code == 200, 'no tunnel')
        line = env.wait_for('error')[0]
        check((line['reason'], line['up']) == ('send-failed', 3), f'the record does not count the 3 bytes sent: {line}')
        time.sleep(0.2)
        check(sum(len(r) for r in env.up.received) == 3, f'the upstream got {env.up.received}')
        env.stop()
        end = env.lines()[-1]
        check((end['up'], end['down']) == (3, 0), f'the end line does not count what was sent: {end}')
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all())
        check(status == 1 and 'error send-failed' in err, f'a transfer that failed passed: {out} {err}')
    with_env(tools, body=body, env_kw={'reply': b'ok', 'flaky': 3})


@case
def idle_kind(tools):
    def body(env):
        a = env.client()
        a.sendall(connect_line('archive.test', env.p))
        check(status_of(a) == 200, 'no tunnel')
        a.sendall(hello('archive.test'))
        line = env.wait_for('idle', seconds=6)[0]
        check(line['reason'] == 'idle' and line['up'] == len(hello('archive.test')), f'{line}')
        a.close()
        env.up.release.set()
        env.stop()
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all())
        check(status == 0 and 'idle=1' in out and 'tunnels=1' in out, f'an idle close failed the run: {out} {err}')
    with_env(tools, '--idle-timeout', '1', body=body, env_kw={'hold': True})


@case
def never_listened(tools):
    def body(env):
        os.chmod(env.folder, 0o755)
        p = subprocess.run(LIMITED + ['8'] + env.argv(), capture_output=True, text=True)
        check(p.returncode == 3, f'the relay started in a folder others may enter: {p.returncode}')
        check([e['kind'] for e in env.lines()] == ['start', 'end'] and env.lines()[-1]['reason'] == 'not-started',
              f'{env.lines()}')
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all(), '--may-be-quiet')
        check(status == 1 and 'not-started' in err, f'a relay that never listened passed: {out} {err}')
    with_env(tools, None, body=body)


@case
def write_out_fails(tools):
    def body(env):
        os.kill(env.pid, signal.SIGTERM)
        status = env.proc.wait(10)
        check(status == 4, f'a record that could not be written out gave status {status}')
        # On a record that passes as it reads, the relay's status decides the one verdict line.
        good = env.dir / 'good'
        good.write_text(made(good_record()))
        for status, want in (('0', 'PASS'), ('4', 'FAIL'), ('', 'FAIL')):
            p = helper_sh(tools, f'EGRESS_RECORD=$1; EGRESS_STATUS={status}; egress_judge case debian', good)
            check(verdict_ok(p.stdout, 'case', want) and (p.returncode == 0) == (want == 'PASS'),
                  f'relay status {status or "unset"}: {p.returncode} {p.stdout!r} {p.stderr}')
    with_env(tools, body=body, env_kw={'fsync_fails': True})


@case
def judge_totals_and_ends(tools):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='k', dir=SCRATCH))
    try:
        f = where / 'record'
        g = good_record()
        ok = ['--name', 'r', '--expect', 'snapshot.debian.org:443']
        cases = {
            'end totals above the lines': ([g[0], g[1], {**g[2], 'up': 999, 'down': 999}], 1),
            'end totals below the lines': ([g[0], g[1], {**g[2], 'up': 0}], 1),
            'a connection count that differs': ([g[0], g[1], {**g[2], 'connections': 2}], 1),
            'an unreached host': ([g[0], g[1], {**g[1], 'seq': 2, 'kind': 'unreached', 'reason': 'connect-failed', 'up': 0, 'down': 0},
                                   {**g[2], 'seq': 3, 'events': 3, 'connections': 2}], 1),
            'an error': ([g[0], {**g[1], 'kind': 'error', 'reason': 'send-failed'}, g[2]], 1),
            'a seal that did not close everything': ([g[0], g[1], {**g[0], 'seq': 2, 'kind': 'seal', 'reason': 'incomplete', 'open': 1},
                                                      {**g[2], 'seq': 3, 'events': 3}], 1),
            'an idle tunnel': ([g[0], {**g[1], 'kind': 'idle', 'reason': 'idle'}, g[2]], 0),
            'a seal that closed everything': ([g[0], g[1], {**g[0], 'seq': 2, 'kind': 'seal', 'reason': 'closed-all', 'open': 0},
                                               {**g[2], 'seq': 3, 'events': 3}], 0),
            'the end by a signal': ([g[0], g[1], {**g[2], 'reason': 'signal'}], 0),
        }
        for reason in ('not-started', 'parent-gone', 'stopped', 'duration', 'connections', 'watch-unusable',
                       'record-unwritable'):
            cases[f'the end {reason}'] = ([g[0], g[1], {**g[2], 'reason': reason}], 1)
        for what, (lines, want) in cases.items():
            lines = [{k: v for k, v in x.items() if not (x['kind'] == 'seal' and k in ('pairs', 'pid'))} for x in lines]
            f.write_text(made(lines))
            status, out, err = run_judge(tools, *ok, str(f))
            check(status == want and verdict_ok(out, 'r', 'FAIL' if want else 'PASS'), f'{what}: {status} {out} {err}')
    finally:
        shutil.rmtree(where, ignore_errors=True)


@case
def base_binding(tools):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='b', dir=SCRATCH))
    try:
        root = helper_root(where, tools)
        for base, other in (('debian', 'snapshot.ubuntu.com'),):
            run = where / base
            run.mkdir()
            script = (f'egress_start "$1" {base} 30 || exit 10; '
                      f"printf 'CONNECT {other}:443 HTTP/1.1\\r\\n\\r\\n' | \"$EGRESS_CONNECT\" \"$EGRESS_SOCK\" | head -c 12; echo; "
                      'egress_stop; egress_judge case ' + base + '; echo "own=$?"; '
                      'egress_judge case ubuntu --may-be-quiet; echo "other=$?"')
            p = sh(root, script, str(run))
            check('HTTP/1.1 403' in p.stdout, f'the {base} base reached {other}: {p.stdout} {p.stderr}')
            check('own=1' in p.stdout and 'not-listed' in p.stderr, f'{base}: the refusal did not fail the run: {p.stdout}')
            check('other=1' in p.stdout and 'not the name of a base' in p.stderr,
                  f'{base}: a record judged under the other base passed: {p.stdout} {p.stderr}')
        for word in ('stand-in', 'Debian', '../debian', 'debian ubuntu', ''):
            run = where / 'w'
            p = sh(root, 'mkdir -p "$1"; egress_start "$1" "$2" 30', str(run), word)
            check(p.returncode != 0 and 'not the name of a base' in p.stderr and not (run / 'egress').exists(),
                  f'egress_start took {word!r} for a base: {p.stderr}')
            p = sh(root, 'egress_judge case "$1"', word)
            check(p.returncode != 0 and 'not the name of a base' in p.stderr, f'egress_judge took {word!r}: {p.stderr}')
        p = sh(root, 'egress_judge case debian --quiet')
        check(p.returncode != 0 and 'nothing else' in p.stderr, 'egress_judge took another switch')
    finally:
        shutil.rmtree(where, ignore_errors=True)


@case
def pipelined(tools):
    def body(env):
        h = hello('archive.test')
        s = env.client()
        s.sendall(connect_line('archive.test', env.p) + h + b'early data')
        s.shutdown(socket.SHUT_WR)
        check(status_of(s) == 200 and drain(s) == b'ok', 'a request with its hello in one write was not let through')
        s.close()
        check(env.up.received == [h + b'early data'], f'the early bytes did not pass as sent: {env.up.received}')
        s = env.client()
        s.sendall(connect_line('archive.test', env.p) + connect_line('second.test', env.p))
        check(status_of(s) == 200 and drain(s) == b'', 'a second request after the first')
        s.close()
        check(env.up.accepted == 1, 'a second request reached the upstream')
        refusal(env, tools, 'not-tls')
    with_env(tools, body=body, env_kw={'reply': b'ok'})


@case
def hello_forms(tools):
    sni = lambda name: (lambda body: b'\x00\x00' + len(body).to_bytes(2, 'big') + body)(
        (lambda entry: len(entry).to_bytes(2, 'big') + entry)(b'\x00' + len(name).to_bytes(2, 'big') + name))
    other = [b'\x00\x0b\x00\x02\x01\x00', b'\x00\x0a\x00\x04\x00\x02\x00\x1d', b'\x00\x2b\x00\x03\x02\x03\x04']

    def message(exts):
        body = b'\x03\x03' + bytes(32) + b'\x00' + b'\x00\x02\x13\x01' + b'\x01\x00' + len(exts).to_bytes(2, 'big') + exts
        return records(b'\x01' + len(body).to_bytes(3, 'big') + body)

    def body(env):
        name = b'archive.test'
        good = [other[0] + sni(name) + other[1] + other[2], sni(name) + b''.join(other), b''.join(other) + sni(name),
                other[2] + sni(b'ARCHIVE.Test') + other[0]]
        for exts in good:
            code, got = tunnel(env, 'archive.test', payload=message(exts))
            check(code == 200 and got == b'ok', f'a hello with its extensions in another order was refused: {exts[:12]!r}')
        bad = [sni(name) + other[0] + other[0], sni(name) + sni(name), sni(b'archive.test.'), sni(b'arch\x00ive.test'),
               sni('archivé.test'.encode()), sni(b''), sni(b'archive_test.test'), sni(b' archive.test'),
               sni(b'archive.test\n'), other[0] + b'\x00\x00\x00\x05\x00\x03\x00\x00\x01']
        before = env.up.accepted
        for exts in bad:
            code, got = tunnel(env, 'archive.test', payload=message(exts))
            check(code == 200 and got == b'', f'an odd hello was let through: {exts[:24]!r}')
        check(env.up.accepted == before, 'an odd hello reached the upstream')
        lines = env.wait_for('refuse', len(bad))
        check(all(e['reason'] in ('bad-hello', 'no-server-name') for e in lines), f'{lines}')
        refusal(env, tools, 'bad-hello')
    with_env(tools, body=body, env_kw={'reply': b'ok'})


@case
def launcher_guard(tools):
    log = with_env(tools, body=lambda env: None, env_kw={'probe': True}, probe=True)
    check('raw-connect-refused' in log, 'the launcher let a raw connect to another address through')


# ---- round 3: the cap first, connectors that end, the overflow mark, the one verdict line ------

def flood(env, n):
    for _ in range(n):
        try:
            s = env.client()
        except OSError:
            continue
        send(s, connect_line('archive.test', env.p))
        status_of(s)
        s.close()


@case
def flood_after_seal(tools):
    def body(env):
        p = helper_sh(tools, 'EGRESS_RECORD=$1; EGRESS_RELAY_PID=$2; egress_seal 5', env.record, env.pid)
        check(p.returncode == 0, f'no acknowledgement: {p.stderr}')
        flood(env, 60)
        status = env.proc.wait(8)
        check(status == 0, f'the relay ended with {status}')
        check(not os.path.lexists(env.sock), 'the listener is still there after the total bound, sealed')
        kinds = [(e['kind'], e['reason']) for e in env.lines()]
        check(kinds.count(('limit', 'connections')) == 1 and kinds.count(('refuse', 'sealed')) == 4,
              f'not 4 sealed refusals and one total bound: {kinds}')
        check(len(kinds) == 1 + 1 + 4 + 1 + 1 and kinds[-1] == ('end', 'connections'), f'the record grew: {kinds}')
        refusal(env, tools, 'connections', kind='limit')
    with_env(tools, '--max-connections', '4', body=body)


@case
def cap_with_tunnel_open(tools):
    def body(env):
        a = env.client()
        a.sendall(connect_line('archive.test', env.p))
        check(status_of(a) == 200, 'no tunnel')
        h = hello('archive.test')
        a.sendall(h)
        deadline = time.monotonic() + 5
        while not env.up.received and time.monotonic() < deadline:
            time.sleep(0.02)
        flood(env, 5)
        check(env.proc.wait(8) == 0, 'the relay did not end on the total bound')
        a.settimeout(3)
        check(drain(a) == b'', 'the open tunnel was not closed by the total bound')
        send(a, b'after the bound' * 50)
        a.close()
        time.sleep(0.2)
        check(bytes(env.up.received[0]) == h, f'bytes passed after the total bound: {env.up.received}')
        kinds = [(e['kind'], e['reason']) for e in env.lines()]
        check(('allow', 'connections') in kinds and kinds.index(('allow', 'connections')) < len(kinds) - 1,
              f'the open tunnel has no line before the end: {kinds}')
        refusal(env, tools, 'connections', kind='limit')
    with_env(tools, '--max-connections', '2', body=body, env_kw={'hold': True})


def guest_pair():
    guest, mine = socket.socketpair()
    guest.settimeout(5)
    return guest, mine


@case
def connector_done_frees_slot(tools):
    def body(env):
        # CLOSE_SECONDS long: a prompt end can only be the relay's full close (its hang-up).
        prog = build(tools, env.dir, '-DSLOTS=1', '-DCONNECT_SECONDS=1', '-DREPLY_SECONDS=2', '-DIDLE_SECONDS=30',
                     '-DCLOSE_SECONDS=30')
        guests = []
        for n in range(2):
            guest, mine = guest_pair()
            p = subprocess.Popen(LIMITED + ['30', str(prog), str(env.sock)], stdin=mine, stdout=mine)
            mine.close()
            guest.sendall(connect_line('other.test', env.p))
            check(status_of(guest) == 403, f'connector {n + 1}: no refusal came through')
            # The guest keeps its side open; the relay is done: the connector ends, its slot free.
            try:
                status = p.wait(3)
            except subprocess.TimeoutExpired:
                p.terminate()
                p.wait(10)
                raise Fail(f'connector {n + 1} held its slot after the relay had closed')
            check(status == 0, f'connector {n + 1} ended with {status}')
            guests.append(guest)
        check(not os.path.lexists(env.folder / 'overflow'), 'a slot was found taken')
        for g in guests:
            g.close()
    with_env(tools, body=body)


@case
def connector_guest_never_reads(tools):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='n', dir=SCRATCH))
    held = []
    try:
        prog = build(tools, where, '-DIDLE_SECONDS=2', '-DREPLY_SECONDS=5')
        folder = where / 's'
        folder.mkdir(mode=0o700)
        talk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        by_name(talk, 'bind', folder / 'talk')
        talk.listen(4)
        held.append(talk)
        guest, mine = guest_pair()
        held.append(guest)
        start = time.monotonic()
        p = subprocess.Popen(LIMITED + ['30', str(prog), str(folder / 'talk')], stdin=mine, stdout=mine)
        mine.close()
        talk.settimeout(5)
        peer, _ = talk.accept()
        held.append(peer)
        peer.setblocking(False)
        sent = 0
        end = time.monotonic() + 4
        while time.monotonic() < end and p.poll() is None:
            try:
                sent += peer.send(bytes(65536))
            except BlockingIOError:
                time.sleep(0.05)
            except OSError:
                break
        try:
            status = p.wait(6)
        except subprocess.TimeoutExpired:
            p.terminate()
            p.wait(10)
            raise Fail('a connector whose guest never reads did not end within its idle bound')
        check(status == 3 and time.monotonic() - start < 7, f'it ended with {status} after {time.monotonic() - start:.1f}s')
        check(sent > 0, 'nothing was sent towards the guest')
        # A guest output that takes less than is held at once (a pipe nobody reads): a write must
        # not wait for room, or the idle bound would never come.
        guest2, mine2 = guest_pair()
        held.append(guest2)
        r_pipe, w_pipe = os.pipe()
        import fcntl
        fcntl.fcntl(w_pipe, 1031, 4096)     # F_SETPIPE_SZ: one page, less than the connector holds
        start = time.monotonic()
        p = subprocess.Popen(LIMITED + ['30', str(prog), str(folder / 'talk')], stdin=mine2, stdout=w_pipe)
        mine2.close()
        os.close(w_pipe)
        try:
            peer2, _ = talk.accept()
            held.append(peer2)
            peer2.setblocking(False)
            end = time.monotonic() + 4
            while time.monotonic() < end and p.poll() is None:
                try:
                    peer2.send(bytes(65536))
                except BlockingIOError:
                    time.sleep(0.05)
                except OSError:
                    break
            try:
                status = p.wait(6)
            except subprocess.TimeoutExpired:
                p.terminate()
                p.wait(10)
                raise Fail('a connector writing to an output with less room than it holds did not end within its idle bound')
        finally:
            os.close(r_pipe)
        check(status == 3 and time.monotonic() - start < 7, f'to a pipe nobody reads: {status} after {time.monotonic() - start:.1f}s')
    finally:
        for s in held:
            s.close()
        shutil.rmtree(where, ignore_errors=True)


def tripped(tools, env, pid=None):
    p = helper_sh(tools, 'EGRESS_SOCK=$1; EGRESS_RECORD=$2; EGRESS_PID=$3; EGRESS_RELAY_PID=$4; egress_tripped',
                  env.sock, env.record, pid or env.proc.pid, env.pid)
    return p.returncode == 0


@case
def overflow_trips(tools):
    def body(env):
        prog = build(tools, env.dir, '-DSLOTS=1', '-DCONNECT_SECONDS=1', '-DREPLY_SECONDS=20', '-DIDLE_SECONDS=30')
        check(not tripped(tools, env), 'a fresh relay trips')
        holder_guest, mine = guest_pair()
        holder = subprocess.Popen(LIMITED + ['30', str(prog), str(env.sock)], stdin=mine, stdout=mine)
        mine.close()
        holder_guest.sendall(b'CONN')     # admitted, its request not finished: it holds the one slot
        time.sleep(0.3)
        check(not tripped(tools, env), 'a relay with one open connection trips')
        listing = None
        for n in range(20):
            q = subprocess.run(LIMITED + ['10', str(prog), str(env.sock)], stdin=subprocess.DEVNULL,
                               capture_output=True)
            check(q.returncode in (1, 4), f'an overflowing connector ended with {q.returncode}')
            if n == 0:
                env.proc.wait(5)
                listing = sorted(os.listdir(env.folder))
        check(sorted(os.listdir(env.folder)) == listing, f'the folder grew: {listing} -> {sorted(os.listdir(env.folder))}')
        check((env.folder / 'overflow').read_text() == 'slots', 'the mark does not say slots')
        kinds = [(e['kind'], e['reason']) for e in env.lines()]
        check(kinds.count(('limit', 'connector-slots')) == 1 and kinds[-1][0] == 'end' and
              len([k for k in kinds if k[0] == 'limit']) == 1, f'not one overflow line: {kinds}')
        check(tripped(tools, env), 'an overflow does not trip egress_tripped')
        holder.terminate()
        holder.wait(10)
        holder_guest.close()
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all(), '--may-be-quiet')
        check(status == 1 and 'connector-slots' in err and 'overflow' in err, f'the judge took an overflow: {out} {err}')
    with_env(tools, '--head-timeout', '30', body=body)
    # Without a relay (gone): the mark alone, from the first connector that cannot reach it.
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='o', dir=SCRATCH))
    try:
        prog = build(tools, where, '-DCONNECT_SECONDS=1')
        folder = where / 's'
        folder.mkdir(mode=0o700)
        for _ in range(5):
            status, _ = timed([prog, folder / 'sock'])
            check(status == 1, f'a connector without its relay ended with {status}')
        check((folder / 'overflow').read_text() == 'unreached', 'no unreached mark')
        p = helper_sh(tools, 'EGRESS_SOCK=$1; EGRESS_RECORD=$2; egress_tripped', folder / 'sock', where / 'none')
        check(p.returncode == 0, 'the mark alone does not trip egress_tripped')
    finally:
        shutil.rmtree(where, ignore_errors=True)


@case
def limit_trips(tools):
    def body(env):
        a = env.client()
        a.sendall(connect_line('archive.test', env.p))
        check(status_of(a) == 200, 'no tunnel')
        a.sendall(hello('archive.test'))
        check(not tripped(tools, env), 'a relay with one tunnel trips')
        b = env.client()
        send(b, connect_line('archive.test', env.p))
        check(status_of(b) == 503, 'a second tunnel at once was not refused')
        b.close()
        env.wait_for('limit')
        check(env.proc.poll() is None and os.path.lexists(env.sock), 'the relay ended on the concurrent bound')
        check(tripped(tools, env), 'a recorded limit does not trip egress_tripped while the relay runs on')
        env.up.release.set()
        a.close()
    with_env(tools, '--max-concurrent', '1', body=body, env_kw={'hold': True})


@case
def killed_relay_trips(tools):
    def body(env):
        check(not tripped(tools, env), 'a fresh relay trips')
        os.kill(env.pid, signal.SIGKILL)
        env.proc.wait(10)
        check(os.path.lexists(env.sock), 'the stand-in did not leave its socket (the check needs it)')
        check(tripped(tools, env, pid=env.proc.pid), 'a relay killed in mid-run does not trip egress_tripped')
    with_env(tools, body=body)


@case
def clean_never_trips(tools):
    def body(env):
        for n in range(3):
            check(tunnel(env, 'archive.test')[1] == b'ok', f'tunnel {n + 1}')
            check(not tripped(tools, env), f'a clean run tripped after tunnel {n + 1}')
        env.wait_for('allow', 3)
        check(not tripped(tools, env), 'a clean run tripped')
    with_env(tools, body=body, env_kw={'reply': b'ok'})


# ---- round 4: the relay's half-close is not its full close ------------------------------------

def guest_drain(guest, limit=1 << 20):
    got = b''
    while len(got) < limit:
        try:
            chunk = guest.recv(65536)
        except OSError:
            break
        if not chunk:
            break
        got += chunk
    return got


@case
def half_close_upload(tools):
    upload = bytes(range(256)) * 400            # 100 KiB the guest sends after the host's answer

    def body(env):
        prog = build(tools, env.dir, '-DCLOSE_SECONDS=5')
        guest, mine = guest_pair()
        p = subprocess.Popen(LIMITED + ['30', str(prog), str(env.sock)], stdin=mine, stdout=mine)
        mine.close()
        try:
            guest.sendall(connect_line('archive.test', env.p))
            check(status_of(guest) == 200, 'no tunnel')
            h = hello('archive.test')
            guest.sendall(h)
            # The host answered and shut down its sending side: the guest sees the end of the stream.
            check(guest_drain(guest) == b'OK', 'the answer did not come through, or did not end')
            guest.sendall(upload)
            guest.shutdown(socket.SHUT_WR)
            status = p.wait(10)
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait(10)
            guest.close()
        check(status == 0, f'the connector ended with {status}')
        line = env.wait_for('allow')[0]
        check(bytes(env.up.received[0]) == h + upload, f'the host got {len(env.up.received[0])} of {len(h) + len(upload)} bytes')
        check((line['up'], line['down']) == (len(h) + len(upload), 2), f'the record does not count the upload: {line}')
        env.stop()
        status, out, err = env.judge(tools, '--name', 'case', *env.expect_all())
        check(status == 0 and f'up={len(h) + len(upload)} down=2' in out, f'{out} {err}')
    with_env(tools, body=body, env_kw={'reply': b'OK', 'answer_first': True})


@case
def half_close_silent_guest(tools):
    def body(env):
        prog = build(tools, env.dir, '-DCLOSE_SECONDS=2', '-DSLOTS=1')
        guest, mine = guest_pair()
        start = time.monotonic()
        p = subprocess.Popen(LIMITED + ['30', str(prog), str(env.sock)], stdin=mine, stdout=mine)
        mine.close()
        try:
            guest.sendall(connect_line('archive.test', env.p) + hello('archive.test'))
            check(status_of(guest) == 200 and guest_drain(guest) == b'OK', 'no answer')
            # The guest keeps its side open and says nothing: the connector ends after CLOSE_SECONDS.
            status = p.wait(8)
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait(10)
        took = time.monotonic() - start
        check(status == 3 and 1.5 < took < 6, f'after the half-close, a silent guest: {status} after {took:.1f}s')
        guest.close()
    with_env(tools, body=body, env_kw={'reply': b'OK', 'answer_first': True})


@case
def full_close_guest_keeps_sending(tools):
    def body(env):
        prog = build(tools, env.dir, '-DCLOSE_SECONDS=30', '-DSLOTS=1')
        guest, mine = guest_pair()
        p = subprocess.Popen(LIMITED + ['40', str(prog), str(env.sock)], stdin=mine, stdout=mine)
        mine.close()
        guest.setblocking(False)
        try:
            pending = connect_line('other.test', env.p)
            start = time.monotonic()
            while p.poll() is None and time.monotonic() - start < 6:
                try:
                    pending = pending[guest.send(pending):] or bytes(4096)
                except BlockingIOError:
                    time.sleep(0.01)
                except OSError:
                    break
            took = time.monotonic() - start
        finally:
            if p.poll() is None:
                p.terminate()
            status = p.wait(10)
            guest.close()
        check(took < 3 and status == 0, f'a full close with a guest that keeps sending: {status} after {took:.1f}s')
        env.wait_for('refuse')
    with_env(tools, body=body)


# ---- round 5: the connector by enumerated orders of events --------------------------------------
#
# A driver with stand-ins on both sides: the relay's end (a UNIX listener in a 0700 folder) and
# the guest's (one end of a socket pair, the other the connector's standard input and output).
# It holds the connector still (SIGSTOP to its own process), applies a sequence of events, lets
# it run (SIGCONT) and checks delivery, the ends passed on, the exit status and the time bound
# against a model of the rules. Two schedules: every event queued while the connector is held
# ("queued"), and the connector running a moment between events ("stepwise").

EVENTS = {'RS': 'the relay sends bytes', 'RH': 'the relay half-closes', 'RF': 'the relay fully closes',
          'RX': 'the relay stops reading', 'GS': 'the guest sends bytes', 'GE': 'the guest ends its side',
          'GX': 'the guest stops reading'}
ORDER_BUILD = ('-DIDLE_SECONDS=4', '-DCLOSE_SECONDS=1', '-DREPLY_SECONDS=3', '-DLIFE_SECONDS=40', '-DCONNECT_SECONDS=2')
IDLE, CLOSE, REPLY = 4, 1, 3
# A send is MEDIUM (more than the buffers on the way hold at once, so writes stop part way and go
# on) toward a side that reads, BIG toward one that stopped reading before it.
MEDIUM, BIG = 600 << 10, 4 << 20
# The two orders of the round-4 review: the relay's last bytes and full close with guest input
# queued; a relay that stops reading after its half-close while the guest has a burst to send.
REVIEW_ORDERS = ((('RS', 'RF', 'GS'), 'queued'), (('RS', 'RH', 'RX', 'GS'), 'queued'))


def all_orders():
    """Every order of the seven events that can happen: each side's own events in an order it can
    make them (bytes before an end, the half-close before the full close, no stop of reading after
    the full close; the guest's bytes before its end), and every interleaving of the two sides."""
    import itertools

    def before(c, a, b):
        return not (a in c and b in c) or c.index(a) < c.index(b)

    def stories(events, ok):
        return [c for n in range(len(events) + 1) for c in itertools.permutations(events, n) if ok(c)]

    def interleave(a, b):
        if not a or not b:
            yield a + b
            return
        for rest in interleave(a[1:], b):
            yield (a[0],) + rest
        for rest in interleave(a, b[1:]):
            yield (b[0],) + rest

    relay = stories(('RS', 'RH', 'RF', 'RX'), lambda c: before(c, 'RS', 'RH') and before(c, 'RS', 'RF') and
                    before(c, 'RH', 'RF') and before(c, 'RX', 'RF'))
    guest = stories(('GS', 'GE', 'GX'), lambda c: before(c, 'GS', 'GE'))
    return [o for r in relay for g in guest for o in interleave(r, g)]


def payload(tag, n):
    unit = bytes((i * 31 + tag) % 251 for i in range(251))
    return (unit * (n // 251 + 1))[:n]


class End:
    """One side held by the driver: reads (until told to stop, or the end of stream) and sends."""

    def __init__(self, sock):
        self.sock = sock
        sock.setblocking(False)
        self.got, self.eof, self.reading, self.sent, self.sending = bytearray(), False, True, 0, False
        self.reader = threading.Thread(target=self.read_loop, daemon=True)
        self.sender = None
        self.reader.start()

    def read_loop(self):
        end = time.monotonic() + 30
        while self.reading and time.monotonic() < end:
            r, _, _ = select.select([self.sock], [], [], 0.02)
            if not r or not self.reading:
                continue
            if not self.recv_once():
                return

    def recv_once(self):
        try:
            data = self.sock.recv(65536)
        except BlockingIOError:
            return True
        except OSError:
            self.eof = True
            return False
        if not data:
            self.eof = True
            return False
        self.got += data
        return True

    def stop_reading(self):
        self.reading = False
        self.reader.join(2)

    def drain(self):
        while not self.eof and self.recv_once():
            r, _, _ = select.select([self.sock], [], [], 0)
            if not r:
                break

    def send(self, data):
        self.sending = True

        def loop():
            end = time.monotonic() + 8
            view = memoryview(data)
            while self.sent < len(data) and self.sending and time.monotonic() < end:
                _, w, _ = select.select([], [self.sock], [], 0.02)
                if not w:
                    continue
                try:
                    self.sent += self.sock.send(view[self.sent:self.sent + 65536])
                except BlockingIOError:
                    continue
                except OSError:
                    return
        self.sender = threading.Thread(target=loop, daemon=True)
        self.sender.start()

    def stop_sending(self):
        self.sending = False
        if self.sender:
            self.sender.join(2)


def child_of(pid, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            with open(f'/proc/{pid}/task/{pid}/children') as f:
                kids = f.read().split()
            if kids:
                return int(kids[0])
        except OSError:
            pass
        time.sleep(0.01)
    raise Fail('the connector did not start under its time limit')


def expected(order):
    """(rs_big, gs_big, the outcomes each direction may have: {True} done, {False} not, or both).

    Every send is more than the buffers on the way hold at once (4 MiB when the other side stopped
    reading before it, 600 KiB else). Toward a side that stopped reading (before or after the send),
    whether what was sent by the end still fits the buffers is the kernel's, not the connector's:
    both outcomes are allowed for that direction, each with its own bound. Toward a side that reads
    to the end, the outcome is fixed."""
    has = set(order)

    def after(a, *later):
        return any(e in has and order.index(e) > order.index(a) for e in later)
    rs_big = 'RS' in has and 'GX' in has and order.index('GX') < order.index('RS')
    gs_big = 'GS' in has and 'RX' in has and order.index('RX') < order.index('GS')
    relay_ends = 'RH' in has or 'RF' in has
    if not relay_ends:
        down = {False}
    elif rs_big or ('RS' in has and after('RS', 'GX')):
        down = {True, False}          # bytes toward a guest that stopped reading: the buffers decide
    else:
        down = {True}
    if 'RF' in has:
        up = {True}
    elif 'GE' not in has:
        up = {False}
    elif gs_big or ('GS' in has and after('GS', 'RX')):
        up = {True, False}
    else:
        up = {True}
    return rs_big, gs_big, down, up


def run_order(prog, where, order, schedule):
    """One order on one schedule: None, or what went wrong."""
    folder = where / 'f'
    folder.mkdir(mode=0o700)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    by_name(listener, 'bind', folder / 'sock')
    listener.listen(1)
    guest_sock, mine = socket.socketpair()
    started = time.monotonic()
    p = subprocess.Popen(LIMITED + ['30', str(prog), str(folder / 'sock')], stdin=mine, stdout=mine)
    mine.close()
    relay = guest = None
    held = None
    try:
        listener.settimeout(5)
        relay_sock, _ = listener.accept()
        held = child_of(p.pid)
        relay, guest = End(relay_sock), End(guest_sock)
        rs_big, gs_big, downs, ups = expected(order)
        sent = {'R': b'', 'G': b''}
        os.kill(held, signal.SIGSTOP)
        for event in order:
            if schedule == 'stepwise':
                try:
                    os.kill(held, signal.SIGCONT)
                    time.sleep(0.1)
                    os.kill(held, signal.SIGSTOP)
                except ProcessLookupError:
                    pass                # it ended between events: what it did is judged below
            if event == 'RS':
                sent['R'] = payload(1, BIG if rs_big else MEDIUM)
                relay.send(sent['R'])
            elif event == 'GS':
                sent['G'] = payload(2, BIG if gs_big else MEDIUM)
                guest.send(sent['G'])
            elif event == 'RH':
                relay.sock.shutdown(socket.SHUT_WR)
            elif event == 'GE':
                guest.sock.shutdown(socket.SHUT_WR)
            elif event == 'RX':
                relay.stop_reading()
            elif event == 'GX':
                guest.stop_reading()
            elif event == 'RF':
                relay.stop_reading()
                relay.drain()
                relay.stop_sending()
                relay.sock.close()
        last = time.monotonic()
        try:
            os.kill(held, signal.SIGCONT)
        except ProcessLookupError:
            pass
        answered = bool({'RS', 'RH', 'RF'} & set(order))
        outcomes = {}
        for down_done in downs:
            for up_done in ups:
                if down_done and up_done:
                    outcomes.setdefault(0, []).append(last + 1.5)
                elif down_done:
                    outcomes.setdefault(3, []).append(last + CLOSE + 1.5)
                elif not answered:
                    outcomes.setdefault(3, []).append(started + REPLY + 1.5)
                else:
                    outcomes.setdefault(3, []).append(last + IDLE + 3)
        bound = max(b for bs in outcomes.values() for b in bs)
        try:
            status = p.wait(max(0.5, bound - time.monotonic()) + 5)
        except subprocess.TimeoutExpired:
            status = None
        ended = time.monotonic()
        if status is None:
            return 'it never ended'
        if status not in outcomes:
            return f'status {status}, not {" or ".join(map(str, sorted(outcomes)))}'
        if ended > max(outcomes[status]):
            return f'status {status} {ended - last:.1f}s after the last event, beyond its bound'
        for end in (relay, guest):
            end.stop_sending()
        # What reached each side: all of it where that side read to the end, else a prefix.
        guest.reader.join(2)
        if 'RF' not in order:
            relay.reader.join(2)
        r_sent = sent['R'][:relay.sent]
        g_sent = sent['G'][:guest.sent]
        if 'GX' not in order:
            if bytes(guest.got) != r_sent:
                return f'the guest got {len(guest.got)} bytes of the relay\'s {len(r_sent)}, or other ones'
            if True in downs and len(downs) == 1 and not guest.eof:
                return 'the relay\'s end did not reach the guest'
        elif not r_sent.startswith(bytes(guest.got)):
            return 'the guest got bytes the relay did not send in that order'
        relay_reads_all = 'RX' not in order and ('RF' not in order or (
            schedule == 'stepwise' and 'GS' in order and order.index('GS') < order.index('RF')))
        if relay_reads_all:
            if bytes(relay.got) != g_sent:
                return f'the relay got {len(relay.got)} bytes of the guest\'s {len(g_sent)}, or other ones'
            if 'GE' in order and 'RF' not in order and not relay.eof:
                return 'the guest\'s end did not reach the relay'
        elif not g_sent.startswith(bytes(relay.got)):
            return 'the relay got bytes the guest did not send in that order'
        return None
    finally:
        for end in (relay, guest):
            if end:
                end.reading = False
                end.sending = False
        if held:
            try:
                os.kill(held, signal.SIGCONT)
            except ProcessLookupError:
                pass
        if p.poll() is None:
            p.terminate()
            p.wait(10)
        for s in (listener, guest_sock):
            s.close()
        if relay:
            relay.sock.close()


def run_orders(tools, orders, workers=12, stop_after=5):
    import concurrent.futures
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='p', dir=SCRATCH))
    failures, count = [], [0]
    try:
        prog = build(tools, where, *ORDER_BUILD)

        def one(n, order, schedule):
            if len(failures) >= stop_after:
                return
            run_dir = where / f'r{n}'
            run_dir.mkdir()
            try:
                why = run_order(prog, run_dir, order, schedule)
            except Exception as error:  # noqa: BLE001 - a broken run is a failed one
                why = f'{type(error).__name__}: {error}'
            count[0] += 1
            if why:
                failures.append(f'{"-".join(order) or "(none)"} {schedule}: {why}')
        with concurrent.futures.ThreadPoolExecutor(workers) as pool:
            list(pool.map(lambda a: one(*a), [(n, o, s) for n, (o, s) in enumerate(orders)]))
    finally:
        shutil.rmtree(where, ignore_errors=True)
    return count[0], failures


@case
def connector_review_orders(tools):
    ran, failures = run_orders(tools, list(REVIEW_ORDERS), workers=2)
    check(not failures, '; '.join(failures))


@case
def connector_orders(tools):
    import random
    orders = all_orders()
    check(len(orders) == 2280, f'{len(orders)} orders, not the 2280 the rules allow')
    runs = [(o, s) for o in orders for s in ('queued', 'stepwise')]
    random.Random(5).shuffle(runs)          # a mutation shows on an early run, whatever it breaks
    ran, failures = run_orders(tools, runs)
    check(not failures, f'{len(failures)} of {ran} runs failed (first ones): ' + '; '.join(failures[:5]))
    print(f'egress-test: note connector_orders: {len(orders)} orders x 2 schedules = {ran} runs, all as the rules say')


# ---- the connector --------------------------------------------------------------------------

def build_connector(tools, where):
    return build(tools, where)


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
        # The socket's folder named through a link or an odd component: never followed to the relay.
        # A trailing slash would make the open follow a link as the last component (link//sock), so a
        # path with an empty, "." or ".." component is a wrong call; a link named plainly is refused
        # by the open; a folder others may enter, by the check of what was opened.
        link = env.dir / 'link'
        link.symlink_to(env.folder, target_is_directory=True)
        loose = env.dir / 'loose'
        loose.mkdir(mode=0o755)
        os.chmod(loose, 0o755)
        slots = sorted(x.name for x in env.folder.iterdir())
        name = env.sock.name
        for path, want in ((f'{link}/{name}', 1), (f'{link}//{name}', 2), (f'{link}///{name}', 2),
                           (f'{env.folder}/./{name}', 2), (f'{env.folder}/../{env.folder.name}/{name}', 2),
                           (f'{env.folder}/{name}/', 2), (f'{env.folder}/.', 2), (f'{env.folder}/..', 2),
                           (f'{loose}/{name}', 1), ('/' + name, 1)):
            q = subprocess.run(LIMITED + ['10', str(prog), path], stdin=subprocess.DEVNULL, capture_output=True)
            check(q.returncode == want and q.stdout == b'' and q.stderr == b'', f'{path}: {q.returncode} (expected {want})')
        check(sorted(x.name for x in env.folder.iterdir()) == slots, 'a refused path made a file in the relay\'s folder')
        check(not list(loose.iterdir()), 'a connector made a file in a folder others may enter')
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
            'a quiet run': made([g[0], {**g[2], 'seq': 1, 'events': 1, 'up': 0, 'down': 0, 'connections': 0}]),
        }
        for what, text in bad.items():
            # A limit line carries no pairs: drop the field the made-up line borrowed.
            text = text.replace(',"pairs":null', '')
            status, out, err = judged(text)
            check(status == 1 and verdict_ok(out, 'r', 'FAIL') and err, f'{what}: {status} {out} {err}')
        status, out, _ = judged(made([g[0], {**g[2], 'seq': 1, 'events': 1, 'up': 0, 'down': 0, 'connections': 0}]), *ok, '--may-be-quiet')
        check(status == 0, f'a quiet run with --may-be-quiet failed: {out}')
        status, out, _ = judged(made(g), '--name', 'r', '--expect-none')
        check(status == 1, 'a tunnel in a run that was to make none passed')
        status, out, _ = judged(made([g[0], {**g[2], 'seq': 1, 'events': 1, 'up': 0, 'down': 0, 'connections': 0}]), '--name', 'r', '--expect-none')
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

def helper_root(where, tools):
    """A copy of the tools the helper uses (those under test), under a path the emulator's option can carry."""
    root = where / 'wl'
    (root / 'tools/instance/debian').mkdir(parents=True)
    for name in ('tools/egress-sources', 'tools/instance/debian/image.env'):
        shutil.copy(ROOT / name, root / name)
    for source, name in ((tools.relay, 'tools/egress-relay.py'), (tools.judge, 'tools/check-egress.py'),
                         (tools.connect, 'tools/egress-connect.c'), (tools.helper, 'tools/instance/egress.sh')):
        shutil.copy(source, root / name)
    # The helper builds its connector with the checkout's wrapper cc, which finds its checkout by
    # its physical path: the copy links that folder.
    (root / 'tools/toolroot-bin').symlink_to(ROOT / 'tools/toolroot-bin')
    return root


def sh(root, script, *args, timeout=60):
    return subprocess.run(LIMITED + [str(timeout), 'sh', '-c', f'WL={root}; . "$WL/tools/instance/egress.sh"; ' + script, 'sh', *args],
                          capture_output=True, text=True)


@case
def deep_checkout(tools):
    """A run folder deep in a checkout, its socket's path far longer than the 107 bytes a socket
    address holds: the helper starts the relay there, the connector reaches it (a tunnel refused
    and recorded, its slot file in the deep folder), the seal, the stop and the judge work as in a
    short one, and a connector that cannot reach the relay leaves its mark in the deep folder."""
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='d', dir=SCRATCH))
    try:
        deep = where / ('deep-' + 'd' * 70) / ('checkout-' + 'c' * 70)
        deep.mkdir(parents=True)
        root = helper_root(deep, tools)
        run = deep / 'run'
        run.mkdir()
        check(len(os.fsencode(str(run / 'egress/sock'))) > 200, 'the case\'s socket path is not deep enough')
        script = r'''
egress_start "$1" debian 30 || exit 10
[ -S "$(egress_socket)" ] || exit 11
printf 'CONNECT deb.debian.org:443 HTTP/1.1\r\n\r\n' | "$EGRESS_CONNECT" "$EGRESS_SOCK" | head -c 12; echo
[ -f "$1/egress/slot-0" ] || exit 17
egress_seal || exit 16
egress_stop || exit 12
[ ! -e "$1/egress/sock" ] || exit 15
egress_judge case debian
echo "judge=$?"
'''
        p = sh(root, script, str(run))
        out = p.stdout.splitlines()
        check(p.returncode == 0 and len(out) >= 3, f'the helper did not run from a deep folder: {p.returncode} {p.stdout} {p.stderr}')
        check(out[:1] == ['HTTP/1.1 403'], f'the connector did not reach the relay from a deep folder: {out[:1]} {p.stderr}')
        check(len(out) >= 3 and out[1].startswith('WAY-VERDICT egress/case FAIL') and 'sealed=yes' in out[1]
              and out[2] == 'judge=1' and 'not-listed' in p.stderr, f'the judge of a deep run: {out[1:]} {p.stderr}')
        # A connector whose relay is not there: its mark in the deep folder, its word "unreached".
        lone = deep / ('lone-' + 'l' * 40)
        lone.mkdir(mode=0o700)
        connector = run / 'egress/connect'
        q = subprocess.run(LIMITED + ['20', str(connector), str(lone / 'sock')], input=b'', capture_output=True)
        check(q.returncode == 1 and (lone / 'overflow').read_text() == 'unreached' and (lone / 'slot-0').exists(),
              f'the connector without a relay in a deep folder: {q.returncode} {sorted(x.name for x in lone.iterdir())}')
        # The relay itself, on a deep path: a name too long even through its folder is still refused.
        long_name = lone / ('x' * 120)
        p = subprocess.run(LIMITED + ['20', 'python3', '-I', str(root / 'tools/egress-relay.py'), '--socket', str(long_name),
                                      '--record', str(deep / 'r.log'), '--list', 'debian'], capture_output=True, text=True)
        check(p.returncode == 3 and 'path is' in p.stderr and not os.path.lexists(long_name),
              f'a socket name too long for an address was taken: {p.returncode} {p.stderr}')
    finally:
        shutil.rmtree(where, ignore_errors=True)


@case
def helper(tools):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    where = Path(tempfile.mkdtemp(prefix='h', dir=SCRATCH))
    try:
        root = helper_root(where, tools)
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
egress_judge case debian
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
        p = sh(root, 'egress_start "$1" debian 30 || exit 10; egress_judge q debian --may-be-quiet; echo "n=$?"; egress_stop; '
                     'egress_judge q debian --may-be-quiet; echo "a=$?"; egress_judge q debian; echo "b=$?"', str(run2))
        check('n=1' in p.stdout and 'not stopped' in p.stderr, f'a record judged before the relay was stopped: {p.stdout}')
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

# egress_tripped's look at the record's limit lines, as it stands in the helper.
LIMIT_LINE = '    grep -q \'"kind":"limit",\' "$EGRESS_RECORD" 2>/dev/null && return 0\n'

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
     [("            if self.total > self.o['max_connections']:", "            if False:")], 'limit_connections'),
    ('a bound on bytes down', 'relay', [("            if way == 1 and self.down + n > self.o['max_bytes_down']:", "            if False:")],
     'limit_bytes_down'),
    ('a bound on bytes up', 'relay', [("            if way == 0 and self.up + n > self.o['max_bytes_up']:", "            if False:")],
     'limit_bytes_up'),
    ("a bound on the run's duration", 'relay', [("            if time.monotonic() >= deadline:", "            if False:")],
     'limit_duration'),
    ('the seal', 'relay', [("signal.signal(signal.SIGUSR1, lambda *_: (relay.gate(), flags.__setitem__('seal', True)))",
                            "signal.signal(signal.SIGUSR1, signal.SIG_IGN)")], 'seal'),
    ('round 2: the seal acknowledged only after the open tunnels ended', 'relay',
     [("        for conn in open_now:\n            conn.cancel('sealed')\n        deadline = time.monotonic() + wait\n",
       "        self.write('seal', host='-', port=0, up=0, down=0, reason='closed-all', open=len(open_now))\n"
       "        for conn in open_now:\n            conn.cancel('sealed')\n        deadline = time.monotonic() + wait\n")],
     'seal_barrier'),
    ('round 2: egress_seal waits for the acknowledgement', 'helper',
     [('    kill -USR1 "$EGRESS_RELAY_PID" || { egress_fail "the relay could not be signalled"; return 1; }\n',
       '    kill -USR1 "$EGRESS_RELAY_PID" || { egress_fail "the relay could not be signalled"; return 1; }\n    return 0\n')],
     'seal_barrier'),
    ('round 2: the acknowledgement judged from one read', 'helper',
     [('''        egress_line=$(grep -m 1 '"kind":"seal",' "$EGRESS_RECORD" 2>/dev/null) || egress_line=""
        case $egress_line in
        "") ;;
        *'"kind":"seal","host":"-","port":0,"up":0,"down":0,"reason":"closed-all",'*) return 0 ;;
        *) egress_fail "the seal did not close every tunnel"; return 1 ;;
        esac''', '''        if grep -q '"kind":"seal","host":"-","port":0,"up":0,"down":0,"reason":"closed-all"' "$EGRESS_RECORD"; then
            return 0
        fi
        if grep -q '"kind":"seal",' "$EGRESS_RECORD"; then
            egress_fail "the seal did not close every tunnel"
            return 1
        fi''')], 'seal_barrier'),
    ('round 2: the total bound ends the network', 'relay', [("                why = ('limit', 'connections')\n                self.capped = True",
                                                            "                why = ('limit', 'connections')")], 'flood_after_cap'),
    ('round 2: each part of a send counted', 'relay',
     [("                n = dst.send(data[sent:sent + CHUNK])\n                if n <= 0:\n                    raise OSError('nothing was sent')\n"
       "                sent += n\n                moved[way] += n",
       "                dst.sendall(data)\n                n = len(data)\n                sent += n\n                moved[way] += n")],
     'partial_send'),
    ('round 2: a failed send is an error, not a tunnel that ran', 'relay',
     [("            elif conn.up:\n                kind, reason = 'error', 'send-failed'",
       "            elif conn.up:\n                kind, reason = 'allow', 'closed'")], 'partial_send'),
    ('round 2: an idle close is its own kind', 'relay', [("                if not ready:\n                    return 'idle', 'idle'",
                                                         "                if not ready:\n                    return 'allow', 'idle'")],
     'idle_kind'),
    ('round 2: a record that cannot be written out fails the relay', 'relay',
     [("        try:\n            os.fsync(self.fd)\n        except OSError:\n            ok = False",
       "        try:\n            os.fsync(self.fd)\n        except OSError:\n            pass")], 'write_out_fails'),
    ('round 3: the helper folds the relay status into the one verdict line', 'helper',
     [('        --relay-status "${EGRESS_STATUS:-none}" "$EGRESS_RECORD"', '        "$EGRESS_RECORD"')], 'write_out_fails'),
    ('judge, round 3: a relay status other than 0 fails the run', 'judge',
     [("    if status is None or status == '0':\n        return None", "    if True:\n        return None")], 'write_out_fails'),
    ('round 3: the total bound first, also when sealed', 'relay',
     [("            if self.total > self.o['max_connections']:\n                why = ('limit', 'connections')\n"
       "                self.capped = True\n            elif uid != os.geteuid():\n                why = ('refuse', 'peer-not-this-user')\n"
       "            elif self.stopping:\n                why = ('refuse', 'stopped')\n            elif self.sealed:\n"
       "                why = ('refuse', 'sealed')\n",
       "            if uid != os.geteuid():\n                why = ('refuse', 'peer-not-this-user')\n"
       "            elif self.stopping:\n                why = ('refuse', 'stopped')\n            elif self.sealed:\n"
       "                why = ('refuse', 'sealed')\n            elif self.total > self.o['max_connections']:\n"
       "                why = ('limit', 'connections')\n                self.capped = True\n")], 'flood_after_seal'),
    ('round 3: the total bound closes a tunnel still open', 'relay',
     [("                        flags['stop'] = 'connections'\n                        break",
       "                        pass")], 'cap_with_tunnel_open'),
    ('round 5: a direction reads only into its empty buffer', 'connect',
     [("\treturn !done(w) && !w->ended && w->off == w->len;", "\treturn !done(w) && !w->ended;")], 'connector_orders'),
    ('round 5: a failed destination ends its own direction only', 'connect',
     [("\tw->closed = 1;\n\tif (n < 0 && !peer_gone(errno))\n\t\tw->error = 1;\n\treturn 0;\n}\n\n/* A direction",
       "\t_exit(1);\n}\n\n/* A direction")], 'connector_orders'),
    ('round 5: the program ends only when both directions are done', 'connect',
     [("\t\tif (done(&up) && done(&down))\n", "\t\tif (done(&up) || done(&down))\n")], 'connector_review_orders'),
    ("round 5: the relay's full close closes the guest's direction only", 'connect',
     [("\t\tif (r >= 0 && (fds[r].revents & (POLLHUP | POLLERR)) && !done(&up))\n\t\t\tup.closed = 1;",
       "\t\tif (r >= 0 && (fds[r].revents & (POLLHUP | POLLERR)) && !done(&up))\n\t\t\tup.closed = down.closed = 1;")],
     'connector_review_orders'),
    ("round 5: the relay's full close (its hang-up) ends the guest's direction at once", 'connect',
     [("\t\tif (r >= 0 && (fds[r].revents & (POLLHUP | POLLERR)) && !done(&up))\n\t\t\tup.closed = 1;", "")],
     'connector_done_frees_slot'),
    ('round 5: after the relay\'s half-close the guest\'s bytes go on', 'connect',
     [("\t\tif (done(&up) && done(&down))\n", "\t\tif (done(&down))\n")], 'half_close_upload'),
    ("round 5: one deadline: the guest's silence once the relay's direction is done", 'connect',
     [("\t\tif (down_done)\n\t\t\tdeadline = sooner(", "\t\tif (0)\n\t\t\tdeadline = sooner(")], 'connector_review_orders'),
    ("round 5: one deadline: the relay's first answer", 'connect',
     [("\t\tif (!answered)\n\t\t\tdeadline = sooner(", "\t\tif (answered < 0)\n\t\t\tdeadline = sooner(")], 'connector_bounds'),
    ("round 5: one deadline: no byte moved for the idle time", 'connect',
     [("\t\tdeadline = moved + IDLE_SECONDS * 1000LL;\n", "\t\tdeadline = moved + 3600 * 1000LL;\n")],
     'connector_guest_never_reads'),
    ('round 3: the connector never blocks in a write', 'connect',
     [("nonblocking(0) != 0 || nonblocking(1) != 0 || ", "")], 'connector_guest_never_reads'),
    ('round 3: a connector without a slot leaves the mark', 'connect', [('\t\tmark(argv[1], len, "slots");\n', '\n')],
     'overflow_trips'),
    ('round 3: a connector that cannot reach the relay leaves the mark', 'connect',
     [('\t\tmark(argv[1], len, "unreached");\n', '\n')], 'overflow_trips'),
    ('round 3: the mark is made once', 'connect', [("O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);\n\tif (fd < 0)\n\t\treturn;",
                                                    "O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);\n\tif (fd < 0)\n\t\treturn;\n"
                                                    "\tif (write(fd, word, strlen(word)) < 0) {\n\t}")],
     'overflow_trips'),
    ('round 3: the relay records the overflow once and ends', 'relay',
     [("            over = overflow_reason(os.path.dirname(o['socket']))", "            over = None")], 'overflow_trips'),
    ('round 3: egress_tripped sees the mark', 'helper', [('    [ ! -e "${EGRESS_SOCK%/*}/overflow" ] || return 0\n', '')],
     'overflow_trips'),
    ('round 3: egress_tripped sees a relay gone', 'helper',
     [('        { [ -n "$EGRESS_RELAY_PID" ] && kill -0 "$EGRESS_RELAY_PID" 2>/dev/null; } || return 0\n', '')],
     'killed_relay_trips'),
    ('round 3: egress_tripped sees a limit line', 'helper', [(LIMIT_LINE, '')],
     'limit_trips'),
    ('round 2: the helper takes a base, never a list', 'helper',
     [("    debian) printf '%s\\n' \"$1\" ;;", "    *[!a-z-]*|\"\") ;;\n    *) printf '%s\\n' \"$1\" ;;")],
     'base_binding'),
    ('round 2: the helper judges by the base it is given', 'helper',
     [('    egress_list=$(egress_list "$2") || return 1\n    egress_expect=',
       '    egress_list=$(egress_list "$2") || return 1\n    egress_list=$(egress_list ubuntu) || return 1\n    egress_expect=')],
     'base_binding'),
    ('round 2: a pin of port 0 refused', 'relay', [("    if port == 0:\n        raise Unstartable", "    if False:\n        raise Unstartable")],
     'lists'),
    ('round 2: the connector reaches the relay within its bound', 'connect',
     [("\t\tif (now_ms() >= end)\n", "\t\tif (end < 0)\n")], 'connector_bounds'),
    ('round 2: at most SLOTS connectors at once', 'connect',
     [('\tif (slot == -1) {\n\t\tmark(argv[1], len, "slots");\n\t\treturn 4;\n\t}\n', '\n')], 'connector_bounds'),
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
    ('the bytes of a tunnel counted in the record', 'relay', [('                moved[way] += n\n', '\n')], 'allowed'),
    ('connector: the end of one direction is passed on', 'connect',
     [('\tif (shutdown(fd, SHUT_WR) != 0)\n\t\tclose(fd);\n', '\t(void)fd;\n')], 'connector'),
    ('connector: one absolute path, the only argument', 'connect', [("\tif (argc != 2 || argv[1][0] != '/')", "\tif (argc < 2)")],
     'connector'),
    ('judge: a refusal fails the run', 'judge', [("FAILING = ('refuse', 'limit', 'unreached', 'error')",
                                                  "FAILING = ('limit', 'unreached', 'error')")], 'unlisted_host'),
    ('judge: a limit fails the run', 'judge', [("FAILING = ('refuse', 'limit', 'unreached', 'error')",
                                                "FAILING = ('refuse', 'unreached', 'error')")], 'limit_concurrent'),
    ('judge, round 2: an unreached approved host fails the run', 'judge',
     [("FAILING = ('refuse', 'limit', 'unreached', 'error')", "FAILING = ('refuse', 'limit', 'error')")], 'unreached'),
    ('judge, round 2: a transport error fails the run', 'judge',
     [("FAILING = ('refuse', 'limit', 'unreached', 'error')", "FAILING = ('refuse', 'limit', 'unreached')")], 'partial_send'),
    ('judge, round 2: the end totals are the lines\' sums', 'judge',
     [("        if (end['up'], end['down']) != (up, down):", "        if False:")], 'judge_totals_and_ends'),
    ('judge, round 2: the end count of connections is the lines\'', 'judge',
     [("        if end['connections'] != made:", "        if False:")], 'judge_totals_and_ends'),
    ('judge, round 2: an abnormal end fails the run', 'judge',
     [("        if end['reason'] not in ENDS:", "        if False:")], 'never_listened'),
    ('judge, round 2: an incomplete seal fails the run', 'judge',
     [("        if e['kind'] == 'seal' and e['reason'] != 'closed-all':", "        if False:")], 'judge_totals_and_ends'),
    ('judge: a host outside the expected set fails the run', 'judge',
     [("        if e['kind'] in TUNNELS and (e['host'], e['port']) not in expect:", "        if False:")], 'judge_records'),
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
    names = {'relay': 'egress-relay.py', 'judge': 'check-egress.py', 'connect': 'egress-connect.c', 'helper': 'egress.sh'}
    source = getattr(tools, which).read_text()
    for text, replacement in edits:
        if source.count(text) != 1:
            return None
        source = source.replace(text, replacement)
    path = where / names[which]
    if which == 'relay':
        # Beside the tracked list and the pin files it names, as in the tree.
        path = where / 'root/tools' / names[which]
        for name in ('tools/egress-sources', 'tools/instance/debian/image.env'):
            (where / 'root' / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, where / 'root' / name)
    path.write_text(source)
    copy = Tools(tools.relay, tools.judge, tools.connect, tools.helper)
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
    args = sys.argv[1:]
    tools = Tools()
    if args[:1] == ['--tools']:
        # Another copy of the four tools (egress-relay.py, check-egress.py, egress-connect.c,
        # instance/egress.sh in one folder): to show what a case says of an earlier version.
        where = Path(args[1])
        tools = Tools(where / 'egress-relay.py', where / 'check-egress.py', where / 'egress-connect.c',
                      where / 'instance/egress.sh')
        args = args[2:]
    wrong = 0
    only = args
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
    if not only and tools.relay == RELAY:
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
