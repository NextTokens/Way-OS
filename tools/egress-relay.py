#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The relay through which a builder or test guest given the network reaches its package sources.

A control on WHERE a build fetches from, run on the build machine as its user. The emulator
lets the guest reach nothing but one forwarded address, whose every connection the connector
(tools/egress-connect.c) joins to this relay's socket. The relay then:

  listens   only on a UNIX socket, in a folder that only this user may enter (mode 0700,
            owned by this user, not a link); never on a network address;
  serves    only a tunnel request, `CONNECT <host>:<port> HTTP/1.1` (or 1.0), for a pair on its
            list; every other request is refused. The request and its headers are read with
            bounds: 4096 bytes, 32 header lines, and a deadline for the whole of them;
  lists     the pairs that tools/egress-sources derives for one list from the pin files: one
            host and one port each, compared whole (a name, never a pattern);
  resolves  the name once, on the build machine; every address must be globally routable
            (not loopback, link-local, private, shared, reserved, multicast, an address that
            embeds another, nor one of the build machine's own), or the tunnel is refused;
            the connection goes to an address so checked and to nothing else;
  checks    on these ports, which all carry TLS, that the first bytes after the tunnel opens
            are a TLS ClientHello whose server name is the tunnel's host (a bounded parse of
            the plain-text hello, 16 KiB at most, within a deadline); anything else closes the
            connection. It does not decrypt, and alters no byte it passes on;
  bounds    the tunnels open at once, the connections in all, the bytes in each direction and
            the run's duration; reaching a bound is an event of its own kind, `limit`. The
            total bound ends the run's network: on the first connection over it the relay
            records it once and stops listening, so that nothing a guest does after it makes
            the build machine accept, answer or record more. A byte bound is checked before
            the bytes pass, and the bytes counted are those each send delivered, also when a
            send fails part way. The total bound is checked first, sealed or not. A connector
            that finds no free slot or cannot reach the relay leaves one mark, `overflow`, in the
            socket's folder: the relay records it once (limit connector-slots or
            connector-unreached) and ends, and tools/instance/egress.sh's egress_tripped tells the
            runner to end the guest (the only bound on how often the emulator starts connectors);
  seals     on SIGUSR1, a barrier: from the signal on no connection is admitted; then every
            tunnel open is closed, and once each has ended (its line written) the relay writes
            the acknowledgement, a `seal` line of reason closed-all (incomplete when one did not
            end within 5 s). tools/instance/egress.sh's egress_seal returns success on that
            line alone;
  records   one line per event in its record, a file on the build machine the guest has no
            access to: a JSON object of time, kind, host, port, bytes each way and reason.
            Each line is written whole with one write(2) to a file opened for appending, and
            the record opens with a `start` line and closes with an `end` line that counts the
            lines before it: a line cut short, a line lost or a record that stops early is
            seen by the judge (tools/check-egress.py) and fails the run;
  ends      when the run ends: the descriptor it watches (--watch-fd) reaches its end, or its
            parent goes away, or the run's duration is reached, or on SIGTERM, SIGINT or
            SIGHUP. It then closes every tunnel, removes its socket and exits; nothing of it
            stays behind but the record.

What it does not do: look at what passes through a tunnel after a valid hello. A guest can
speak anything to the SAME approved host and port, send it data and fetch from it whatever it
serves; it cannot reach another host or port that way. What is fetched is judged by the pins of
the archive (tools/instance/debian/check-run.sh and the guest's own checks), not here. A guest
that stalls (opens tunnels and sends nothing) is bounded by the tunnels at once and the run's
duration; a tunnel idle for --idle-timeout is closed, which is no failure.

Kinds of record lines: start; allow (a tunnel that ran, written when it ends, with its bytes);
idle (a tunnel closed after carrying nothing for --idle-timeout); error (a tunnel whose transfer
to or from the approved host failed, with the bytes that did pass); refuse; limit; unreached (an
approved host whose name did not resolve or that refused the connection); seal; end. A send that
cannot go on for --idle-timeout (its reader stopped reading) is idle too, by intent.

Usage:
  egress-relay.py --socket <path> --record <file> --list <name> [--watch-fd <n>]
                  [--max-concurrent N] [--max-connections N] [--max-bytes-up N]
                  [--max-bytes-down N] [--max-duration S] [--idle-timeout S]
                  [--head-timeout S] [--hello-timeout S] [--connect-timeout S]
  egress-relay.py --print-list <name>     the list's pairs, one "<host> <port>" a line

The relay reads no environment variable, and the list comes from tools/egress-sources beside
this file alone. Exit status: 0 after an orderly end, 2 when called wrongly, 3 when it refuses
to start (the folder, the socket, the record, the list), 4 when its record could not be written
or written out to disk (the run must then fail, whatever the record says).
"""
import ctypes
import ipaddress
import json
import os
import re
import resource
import selectors
import signal
import socket
import stat
import struct
import sys
import threading
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = os.path.join(ROOT, 'tools', 'egress-sources')
SUN_PATH = 107
HEAD_BYTES = 4096
HEAD_LINES = 32
HELLO_BYTES = 16384
CHUNK = 65536
NAME = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
REQUEST = re.compile(rb'CONNECT ([A-Za-z0-9.-]{1,253}):([1-9][0-9]{0,4}) HTTP/1\.[01]')
HEADER = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}:[\t\x20-\x7e]{0,1024}")
# Ranges that carry another address inside them: what such an address reaches is not its own.
EMBEDS = [ipaddress.ip_network(n) for n in ('2002::/16', '64:ff9b::/96', '64:ff9b:1::/48', '2001::/32')]


class Refused(Exception):
    """A connection that is not let through: its kind and reason for the record."""

    def __init__(self, reason, kind='refuse', reply=b'403 Forbidden'):
        super().__init__(reason)
        self.reason, self.kind, self.reply = reason, kind, reply


class Usage(Exception):
    pass


class Unstartable(Exception):
    pass


# ---- the list -----------------------------------------------------------------------------

def pin_value(text, variable):
    """The value one plain assignment of a pin file gives a variable, or Unstartable."""
    if not re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', variable):
        raise Unstartable(f'{variable!r} is not a variable name')
    mentions = [line for line in text.splitlines() if re.match(rf'\s*(?:export\s+|readonly\s+)?{variable}=', line)]
    if len(mentions) != 1:
        raise Unstartable(f'{variable} is set {len(mentions)} times in its pin file, not once')
    m = re.fullmatch(rf'{variable}="([^"\\$`]*)"', mentions[0])
    if not m:
        raise Unstartable(f'{variable} is not set as one plain quoted value')
    return m[1]


def pair_of(address):
    """(host, port) of a pinned https address, or Unstartable."""
    try:
        u = urllib.parse.urlsplit(address)
        port = u.port
    except ValueError as error:
        raise Unstartable(f'the address {address!r} cannot be read: {error}') from None
    if u.scheme != 'https':
        raise Unstartable(f'the address {address!r} is not https')
    if u.username is not None or u.password is not None or u.hostname is None:
        raise Unstartable(f'the address {address!r} names no plain host')
    host = u.hostname
    if not NAME.fullmatch(host) or u.netloc.lower() not in (host, f'{host}:{port}'):
        raise Unstartable(f'the address {address!r} does not name its host by a name')
    if port == 0:
        raise Unstartable(f'the address {address!r} names port 0')
    return host, 443 if port is None else port


def derive(name, sources=SOURCES, root=ROOT):
    """The list's pairs, from the sources file and the pin files it names."""
    try:
        with open(sources, encoding='utf-8') as f:
            lines = f.read(65536).splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise Unstartable(f'the list sources cannot be read: {error}') from None
    rows = [line.split() for line in lines if line.strip() and not line.lstrip().startswith('#')]
    mine = [row for row in rows if row[0] == name]
    if len(mine) != 1 or len(mine[0]) < 3:
        raise Unstartable(f'the list {name!r} is not named once, with a pin file and a variable')
    _, pin, *variables = mine[0]
    if pin.startswith('/') or '..' in pin.split('/'):
        raise Unstartable(f'the pin file {pin} is not a path inside the repository')
    try:
        with open(os.path.join(root, pin), encoding='utf-8') as f:
            text = f.read(1 << 20)
    except (OSError, UnicodeDecodeError) as error:
        raise Unstartable(f'the pin file {pin} cannot be read: {error}') from None
    return sorted({pair_of(pin_value(text, v)) for v in variables})


# ---- addresses ----------------------------------------------------------------------------

def own_addresses():
    """The build machine's own addresses, from the kernel's tables; Unstartable if unread."""
    own = set()
    try:
        with open('/proc/net/fib_trie', encoding='ascii') as f:
            last = None
            for line in f:
                m = re.match(r'\s*\|-- ([0-9.]+)$', line)
                if m:
                    last = m[1]
                elif last and re.match(r'\s*/32 host LOCAL$', line):
                    own.add(ipaddress.ip_address(last))
        with open('/proc/net/if_inet6', encoding='ascii') as f:
            for line in f:
                own.add(ipaddress.IPv6Address(int(line.split()[0], 16)))
    except (OSError, ValueError, IndexError) as error:
        raise Unstartable(f"the build machine's own addresses cannot be read: {error}") from None
    if not own:
        raise Unstartable("the build machine's own addresses cannot be read: none listed")
    return own


def address_refusal(text, own):
    """Why an address may not be reached, or None for a globally routable one."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return 'non-global-address'
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in own:
        return 'own-address'
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return 'non-global-address'
    if ip.version == 6 and any(ip in net for net in EMBEDS):
        return 'non-global-address'
    return None


def resolve(host, port):
    """Every address the name has, from one lookup on the build machine."""
    return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def dial(address, port, timeout):
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    s.settimeout(timeout)
    try:
        s.connect((address, port))
    except BaseException:
        s.close()
        raise
    return s


# ---- the TLS hello ------------------------------------------------------------------------

def server_name(hello):
    """The server name of one TLS ClientHello handshake message, or Refused."""
    def take(at, n):
        if at + n > len(hello):
            raise Refused('bad-hello')
        return hello[at:at + n], at + n

    def length(at, n):
        raw, at = take(at, n)
        return int.from_bytes(raw, 'big'), at

    _, at = take(4, 2 + 32)                      # version, random
    n, at = length(at, 1)
    if n > 32:
        raise Refused('bad-hello')
    _, at = take(at, n)                          # session id
    n, at = length(at, 2)
    if n < 2 or n % 2:
        raise Refused('bad-hello')
    _, at = take(at, n)                          # cipher suites
    n, at = length(at, 1)
    if n < 1:
        raise Refused('bad-hello')
    _, at = take(at, n)                          # compression methods
    n, at = length(at, 2)
    if at + n != len(hello):
        raise Refused('bad-hello')
    names, seen = [], set()
    while at < len(hello):
        kind, at = length(at, 2)
        n, at = length(at, 2)
        body, at = take(at, n)
        if kind in seen:
            raise Refused('bad-hello')
        seen.add(kind)
        if kind != 0:
            continue
        total = int.from_bytes(body[:2], 'big')
        if len(body) < 2 or total != len(body) - 2:
            raise Refused('bad-hello')
        i = 2
        while i < len(body):
            if i + 3 > len(body):
                raise Refused('bad-hello')
            entry, size = body[i], int.from_bytes(body[i + 1:i + 3], 'big')
            if i + 3 + size > len(body):
                raise Refused('bad-hello')
            if entry == 0:
                names.append(body[i + 3:i + 3 + size])
            i += 3 + size
    if not names:
        raise Refused('no-server-name')
    if len(names) != 1:
        raise Refused('bad-hello')
    try:
        name = names[0].decode('ascii').lower()
    except UnicodeDecodeError:
        raise Refused('bad-hello') from None
    if not NAME.fullmatch(name):
        raise Refused('bad-hello')
    return name


def read_hello(conn, deadline):
    """The bytes of the first TLS records up to one whole ClientHello, and its message."""
    raw, message, want = bytearray(), bytearray(), None
    while True:
        record = recv_exact(conn, 5, deadline, raw, 'hello-timeout')
        if record[0] != 0x16 or record[1] != 3 or record[2] > 4:
            raise Refused('not-tls')
        size = int.from_bytes(record[3:5], 'big')
        if size == 0 or size > HELLO_BYTES or len(message) + size > HELLO_BYTES:
            raise Refused('bad-hello')
        message += recv_exact(conn, size, deadline, raw, 'hello-timeout')
        if want is None and len(message) >= 4:
            if message[0] != 1:
                raise Refused('not-tls')
            want = 4 + int.from_bytes(message[1:4], 'big')
            if want > HELLO_BYTES:
                raise Refused('bad-hello')
        if want is not None and len(message) >= want:
            if len(message) != want:
                raise Refused('bad-hello')
            return bytes(raw), bytes(message)


def recv_exact(conn, n, deadline, keep, timeout_reason):
    got = bytearray()
    while len(got) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise Refused(timeout_reason)
        conn.settimeout(left)
        try:
            chunk = conn.sock.recv(n - len(got)) if not conn.early else conn.take_early(n - len(got))
        except socket.timeout:
            raise Refused(timeout_reason) from None
        except OSError:
            raise Refused('closed-early') from None
        if not chunk:
            raise Refused('closed-early')
        got += chunk
    keep += got
    return bytes(got)


# ---- the relay ----------------------------------------------------------------------------

class Record:
    """The record: one whole line per event, appended with a single write."""

    def __init__(self, path):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            self.fd = os.open(path, flags, 0o600)
        except OSError as error:
            raise Unstartable(f'the record {path} cannot be made (it must not exist): {error}') from None
        self.seq, self.lock, self.broken = 0, threading.Lock(), False

    def write(self, kind, **fields):
        with self.lock:
            if self.broken:
                return False
            now = time.time()
            entry = {'seq': self.seq,
                     'time': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(now)) + f'.{int(now * 1000) % 1000:03d}Z',
                     'kind': kind}
            entry.update(fields)
            line = (json.dumps(entry, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')
            try:
                written = os.write(self.fd, line)
            except OSError:
                written = -1
            if written != len(line):
                self.broken = True
                return False
            self.seq += 1
            return True

    def close(self):
        """Write the record out to disk; False when that failed (the run must then fail)."""
        ok = not self.broken
        try:
            os.fsync(self.fd)
        except OSError:
            ok = False
        try:
            os.close(self.fd)
        except OSError:
            ok = False
        return ok


class Conn:
    def __init__(self, sock):
        self.sock, self.up, self.early, self.closing, self.answered = sock, None, b'', None, False
        self.thread = None

    def settimeout(self, t):
        self.sock.settimeout(t)

    def take_early(self, n):
        chunk, self.early = self.early[:n], self.early[n:]
        return chunk

    def cancel(self, reason):
        self.closing = self.closing or reason
        for s in (self.sock, self.up):
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


class Relay:
    def __init__(self, opts, pairs, record, resolver, dialer, exempt, own):
        self.o, self.pairs, self.record = opts, set(pairs), record
        self.resolver, self.dialer, self.exempt, self.own = resolver, dialer, frozenset(exempt), own
        self.lock = threading.Lock()
        self.active, self.total, self.up, self.down = set(), 0, 0, 0
        self.sealed = self.stopping = self.capped = self.acknowledged = False
        self.threads = []

    # -- what one connection goes through
    def handle(self, conn):
        # Anything that ends a connection in a way not named below is a refusal: fail closed.
        host, port, kind, reason, address = '-', 0, 'refuse', 'internal-error', None
        moved = [0, 0]
        started = time.monotonic()
        try:
            host, port, early = self.read_request(conn)
            conn.early = early
            if (host, port) not in self.pairs:
                raise Refused('not-listed')
            if self.sealed:
                raise Refused('sealed')
            addresses = self.checked_addresses(host, port)
            self.reply(conn, b'200 Connection established')
            raw, message = read_hello(conn, time.monotonic() + self.o['hello_timeout'])
            if server_name(message) != host:
                raise Refused('server-name-mismatch')
            raw += conn.early
            conn.early = b''
            conn.up, address = self.connect(addresses, port)
            if self.sealed or self.stopping:
                raise Refused('sealed' if self.sealed else 'stopped', kind='allow')
            conn.up.settimeout(self.o['idle_timeout'])
            over = self.pass_on(conn.up, raw, moved, 0)
            if over:
                raise Refused(over, kind='limit')
            kind, reason = self.splice(conn, moved)
        except Refused as r:
            kind, reason = r.kind, r.reason
            if reason == 'closed-early' and conn.closing:
                reason = conn.closing
            if r.reply and not conn.answered:
                self.reply(conn, r.reply)
        except OSError:
            if conn.closing:
                kind, reason = ('allow' if conn.up else 'refuse'), conn.closing
            elif conn.up:
                kind, reason = 'error', 'send-failed'
            else:
                kind, reason = 'refuse', 'closed-early'
        except Exception:  # noqa: BLE001 - recorded as a refusal, never as a tunnel that ran
            kind, reason = 'refuse', 'internal-error'
        finally:
            for s in (conn.sock, conn.up):
                if s is not None:
                    s.close()
            with self.lock:
                self.active.discard(conn)
            fields = {'host': host, 'port': port, 'up': moved[0], 'down': moved[1], 'reason': reason}
            if address:
                fields['address'] = address
            fields['ms'] = int((time.monotonic() - started) * 1000)
            self.write(kind, **fields)

    def read_request(self, conn):
        deadline = time.monotonic() + self.o['head_timeout']
        head = bytearray()
        while b'\r\n\r\n' not in head:
            if len(head) >= HEAD_BYTES:
                raise Refused('head-too-long', reply=b'431 Request Header Fields Too Large')
            if head.count(b'\r\n') > HEAD_LINES:
                raise Refused('too-many-headers', reply=b'431 Request Header Fields Too Large')
            left = deadline - time.monotonic()
            if left <= 0:
                raise Refused('head-timeout', reply=b'408 Request Timeout')
            conn.settimeout(left)
            try:
                chunk = conn.sock.recv(HEAD_BYTES - len(head))
            except socket.timeout:
                raise Refused('head-timeout', reply=b'408 Request Timeout') from None
            if not chunk:
                raise Refused('closed-early', reply=None)
            head += chunk
        end = head.index(b'\r\n\r\n')
        lines, early = bytes(head[:end]).split(b'\r\n'), bytes(head[end + 4:])
        if len(lines) - 1 > HEAD_LINES:
            raise Refused('too-many-headers', reply=b'431 Request Header Fields Too Large')
        if not all(HEADER.fullmatch(line) for line in lines[1:]):
            raise Refused('malformed-request', reply=b'400 Bad Request')
        first = lines[0]
        if not first.startswith(b'CONNECT '):
            raise Refused('not-a-tunnel', reply=b'405 Method Not Allowed')
        m = REQUEST.fullmatch(first)
        if not m:
            raise Refused('malformed-request', reply=b'400 Bad Request')
        host, port = m[1].decode('ascii').lower(), int(m[2])
        if not NAME.fullmatch(host) or port > 65535:
            raise Refused('bad-authority', reply=b'400 Bad Request')
        return host, port, early

    def checked_addresses(self, host, port):
        try:
            addresses = self.resolver(host, port)
        except (OSError, UnicodeError):
            raise Refused('resolve-failed', kind='unreached', reply=b'502 Bad Gateway') from None
        if not addresses:
            raise Refused('resolve-failed', kind='unreached', reply=b'502 Bad Gateway')
        for address in addresses:
            why = address_refusal(address, self.own)
            if why and (address, port) not in self.exempt:
                raise Refused(why)
        return list(dict.fromkeys(addresses))

    def connect(self, addresses, port):
        for address in addresses:
            try:
                return self.dialer(address, port, self.o['connect_timeout']), address
            except OSError:
                continue
        raise Refused('connect-failed', kind='unreached', reply=None)

    def reply(self, conn, status):
        conn.answered = True
        try:
            conn.settimeout(2)
            conn.sock.sendall(b'HTTP/1.1 ' + status + b'\r\n\r\n')
        except OSError:
            pass

    def reserve(self, way, n):
        """Take n bytes of the run's bound for one direction before they pass: the bound's name
        when that would cross it (nothing is taken then)."""
        with self.lock:
            if way == 0 and self.up + n > self.o['max_bytes_up']:
                return 'bytes-up'
            if way == 1 and self.down + n > self.o['max_bytes_down']:
                return 'bytes-down'
            if way == 0:
                self.up += n
            else:
                self.down += n
            return None

    def release(self, way, n):
        with self.lock:
            if way == 0:
                self.up -= n
            else:
                self.down -= n

    def pass_on(self, dst, data, moved, way):
        """Send data on, counting each part as it goes: the tunnel's line and the run's totals
        hold the bytes that were sent, also when a send fails part way. The bound's name when
        the data would cross it; OSError from the send itself."""
        over = self.reserve(way, len(data))
        if over:
            return over
        sent = 0
        try:
            while sent < len(data):
                n = dst.send(data[sent:sent + CHUNK])
                if n <= 0:
                    raise OSError('nothing was sent')
                sent += n
                moved[way] += n
        finally:
            if sent < len(data):
                self.release(way, len(data) - sent)
        return None

    def splice(self, conn, moved):
        """Pass bytes both ways until both have ended: the kind and reason for the record."""
        sel = selectors.DefaultSelector()
        sel.register(conn.sock, selectors.EVENT_READ, (conn.sock, conn.up, 0))
        sel.register(conn.up, selectors.EVENT_READ, (conn.up, conn.sock, 1))
        conn.sock.settimeout(self.o['idle_timeout'])
        open_ways = 2
        try:
            while open_ways:
                ready = sel.select(self.o['idle_timeout'])
                if not ready:
                    return 'idle', 'idle'
                for key, _ in ready:
                    src, dst, way = key.data
                    try:
                        chunk = src.recv(CHUNK)
                    except OSError:
                        if conn.closing:
                            return 'allow', conn.closing
                        if way == 0:
                            chunk = b''      # the guest's side went away: its end
                        else:
                            return 'error', 'receive-failed'
                    if not chunk:
                        sel.unregister(src)
                        open_ways -= 1
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    try:
                        over = self.pass_on(dst, chunk, moved, way)
                    except socket.timeout:
                        return 'idle', 'idle'
                    except OSError:
                        if conn.closing:
                            return 'allow', conn.closing
                        # The guest that stopped reading ended its tunnel; the host's side failing is an error.
                        return ('allow', 'guest-closed') if way == 1 else ('error', 'send-failed')
                    if over:
                        return 'limit', over
            return 'allow', conn.closing or 'closed'
        finally:
            sel.close()

    def write(self, kind, **fields):
        if not self.record.write(kind, **fields):
            self.stopping = True

    # -- the run
    def admit(self, sock):
        """A new connection: refused at once when sealed or over a bound, else handled."""
        try:
            cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
            uid = struct.unpack('3i', cred)[1]
        except OSError:
            uid = -1
        with self.lock:
            self.total += 1
            # The total bound first, whatever state the relay is in (sealed, stopping): the one
            # failing event, after which the listener ends.
            if self.total > self.o['max_connections']:
                why = ('limit', 'connections')
                self.capped = True
            elif uid != os.geteuid():
                why = ('refuse', 'peer-not-this-user')
            elif self.stopping:
                why = ('refuse', 'stopped')
            elif self.sealed:
                why = ('refuse', 'sealed')
            elif len(self.active) >= self.o['max_concurrent']:
                why = ('limit', 'concurrent')
            elif self.up >= self.o['max_bytes_up'] or self.down >= self.o['max_bytes_down']:
                why = ('limit', 'bytes-up' if self.up >= self.o['max_bytes_up'] else 'bytes-down')
            else:
                why = None
                conn = Conn(sock)
                self.active.add(conn)
        if why:
            try:
                sock.setblocking(False)
                sock.send(b'HTTP/1.1 ' + (b'503 Service Unavailable' if why[0] == 'limit' else b'403 Forbidden') + b'\r\n\r\n')
            except OSError:
                pass
            sock.close()
            self.write(why[0], host='-', port=0, up=0, down=0, reason=why[1])
            return
        t = threading.Thread(target=self.handle, args=(conn,), daemon=True)
        conn.thread = t
        t.start()
        self.threads = [x for x in self.threads if x.is_alive()] + [t]

    def gate(self):
        """The seal's first half, from the signal itself: no connection is admitted after it."""
        self.sealed = True

    def seal(self, wait=5):
        """The seal's barrier: close every tunnel open, wait until each has ended, and only then
        write the acknowledgement (reason closed-all; incomplete when one did not end in time)."""
        with self.lock:
            if self.acknowledged:
                return
            self.sealed = self.acknowledged = True
            open_now = list(self.active)
        for conn in open_now:
            conn.cancel('sealed')
        deadline = time.monotonic() + wait
        for conn in open_now:
            if conn.thread is not None:
                conn.thread.join(max(0.0, deadline - time.monotonic()))
        left = sum(1 for c in open_now if c.thread is not None and c.thread.is_alive())
        self.write('seal', host='-', port=0, up=0, down=0, reason='incomplete' if left else 'closed-all',
                   open=len(open_now))

    def stop(self, reason):
        with self.lock:
            self.stopping = True
            open_now = list(self.active)
        for conn in open_now:
            conn.cancel(reason)
        for t in self.threads:
            t.join(5)


def bound(value, name, least=1):
    if not re.fullmatch(r'[0-9]{1,15}', value) or int(value) < least:
        raise Usage(f'{name} takes a whole number of at least {least}, not {value!r}')
    return int(value)


DEFAULTS = {'max_concurrent': 16, 'max_connections': 2000, 'max_bytes_up': 256 << 20,
            'max_bytes_down': 2 << 30, 'max_duration': 300, 'idle_timeout': 60,
            'head_timeout': 10, 'hello_timeout': 10, 'connect_timeout': 30}


def options(argv):
    o, rest = dict(DEFAULTS), list(argv)
    o.update(socket=None, record=None, list=None, watch_fd=None, print_list=None)
    while rest:
        flag = rest.pop(0)
        key = flag[2:].replace('-', '_') if flag.startswith('--') else None
        if key not in o or not rest:
            raise Usage(f'unknown argument {flag}' if key not in o else f'{flag} needs a value')
        value = rest.pop(0)
        if key in DEFAULTS:
            o[key] = bound(value, flag)
        elif key == 'watch_fd':
            o[key] = bound(value, flag, least=0)
        else:
            o[key] = value
    if o['print_list'] is not None:
        return o
    for need in ('socket', 'record', 'list'):
        if o[need] is None:
            raise Usage(f'--{need} is required')
    return o


def listen(path):
    """Listen on the socket <path>: its folder only this user may enter, the name new there.

    The path may be longer than a socket address holds (a run folder deep in a checkout): the
    socket is bound by its RELATIVE name from inside its folder. The folder is opened as a
    descriptor that does not follow a link, must be the very folder that was checked (its device
    and inode), and is entered with fchdir for the bind alone: the working folder is restored right
    after, so nothing later resolves a path against it. Only the socket's own name must fit a
    socket address."""
    if not os.path.isabs(path) or '\0' in path:
        raise Unstartable(f'the socket {path!r} is not an absolute path')
    folder = os.path.dirname(path)
    try:
        st = os.lstat(folder)
    except OSError as error:
        raise Unstartable(f'the socket folder {folder} cannot be read: {error}') from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Unstartable(f'the socket folder {folder} must be a folder of this user that only this user may enter (mode 0700)')
    if os.path.lexists(path):
        raise Unstartable(f'the socket {path} exists already')
    name = os.path.basename(path)
    if len(os.fsencode(name)) > SUN_PATH:
        raise Unstartable(f'the socket path is {len(os.fsencode(name))} bytes as a name in its folder ({name[:16]!r}...); '
                          f'a socket address holds {SUN_PATH}')
    try:
        folder_fd = os.open(folder, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Unstartable(f'the socket folder {folder} cannot be opened: {error}') from None
    try:
        held = os.fstat(folder_fd)
        if (held.st_dev, held.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISDIR(held.st_mode) \
                or held.st_uid != os.geteuid() or held.st_mode & 0o077:
            raise Unstartable(f'the socket folder {folder} changed while it was checked')
        try:
            back = os.open('.', os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as error:
            raise Unstartable(f'the working folder cannot be held to come back to: {error}') from None
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            os.fchdir(folder_fd)
            try:
                s.bind(name)
            finally:
                os.fchdir(back)
        finally:
            os.close(back)
    finally:
        os.close(folder_fd)
    s.listen(64)
    s.setblocking(False)
    return s, os.lstat(path)


def unlink_own(path, mine):
    """Remove the socket, when the name still holds the one this relay made."""
    try:
        st = os.lstat(path)
        if (st.st_dev, st.st_ino) == (mine.st_dev, mine.st_ino) and stat.S_ISSOCK(st.st_mode):
            os.unlink(path)
    except OSError:
        pass


OVERFLOW = 'overflow'
OVERFLOW_WORDS = ('slots', 'unreached')


def overflow_reason(folder):
    """The reason word of the connectors' overflow mark in the socket's folder, or None.

    A connector that finds no free slot or cannot reach the relay makes that one file
    (tools/egress-connect.c), once: its fixed word says which."""
    path = os.path.join(folder, OVERFLOW)
    if not os.path.lexists(path):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            word = os.read(fd, 32).decode('ascii', 'replace').strip()
        finally:
            os.close(fd)
    except OSError:
        word = ''
    return 'connector-' + word if word in OVERFLOW_WORDS else 'connector-overflow'


def die_with_parent():
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG
    except (OSError, AttributeError):
        pass


def main(argv, *, resolver=None, dialer=None, exempt=(), own=None, sources=SOURCES, root=ROOT):
    """The relay. `exempt` (pairs of an address and a port let through although they are not
    global) and the resolver and dialer exist for the host test's stand-ins only; nothing
    on the command line or in the environment sets them."""
    try:
        o = options(argv)
    except Usage as error:
        print(f'egress-relay: {error}', file=sys.stderr)
        return 2
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        pairs = derive(o['list'] if o['print_list'] is None else o['print_list'], sources, root)
        if o['print_list'] is not None:
            for host, port in pairs:
                print(host, port)
            return 0
        own = own_addresses() if own is None else own
        os.umask(0o077)
        record = Record(o['record'])
    except (Unstartable, ValueError, OSError) as error:
        print(f'egress-relay: {error}', file=sys.stderr)
        return 3
    parent = os.getppid()
    die_with_parent()
    relay = Relay(o, pairs, record, resolver or resolve, dialer or dial, exempt, own)
    relay.write('start', host='-', port=0, up=0, down=0, reason='list ' + o['list'],
                pairs=[f'{h}:{p}' for h, p in pairs], pid=os.getpid())
    try:
        listener, mine = listen(o['socket'])
    except (Unstartable, OSError) as error:
        print(f'egress-relay: {error}', file=sys.stderr)
        relay.write('end', host='-', port=0, up=0, down=0, reason='not-started', events=record.seq, connections=0)
        record.close()
        return 3
    flags = {'stop': None, 'seal': False}
    wake_r, wake_w = socket.socketpair()
    wake_r.setblocking(False)
    wake_w.setblocking(False)
    signal.set_wakeup_fd(wake_w.fileno(), warn_on_full_buffer=False)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda *_: flags.__setitem__('stop', flags['stop'] or 'signal'))
    signal.signal(signal.SIGUSR1, lambda *_: (relay.gate(), flags.__setitem__('seal', True)))
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    sel = selectors.DefaultSelector()
    sel.register(listener, selectors.EVENT_READ, 'accept')
    sel.register(wake_r, selectors.EVENT_READ, 'wake')
    if o['watch_fd'] is not None:
        try:
            os.set_blocking(o['watch_fd'], False)
            sel.register(o['watch_fd'], selectors.EVENT_READ, 'watch')
        except (OSError, ValueError) as error:
            flags['stop'] = 'watch-unusable'
            print(f'egress-relay: the descriptor to watch cannot be watched: {error}', file=sys.stderr)
    print(f'egress-relay: listening, list {o["list"]}', flush=True)
    deadline = time.monotonic() + o['max_duration']
    try:
        while not flags['stop'] and not relay.stopping:
            if time.monotonic() >= deadline:
                relay.write('limit', host='-', port=0, up=0, down=0, reason='duration')
                flags['stop'] = 'duration'
                break
            if os.getppid() != parent:
                flags['stop'] = 'parent-gone'
                break
            over = overflow_reason(os.path.dirname(o['socket']))
            if over:
                # More connections than the connectors may carry, or one that could not reach the
                # relay: recorded once, and the run's network ends (the runner ends the guest).
                relay.write('limit', host='-', port=0, up=0, down=0, reason=over)
                flags['stop'] = 'overflow'
                break
            for key, _ in sel.select(min(0.25, max(0.0, deadline - time.monotonic()))):
                if key.data == 'accept':
                    try:
                        sock, _ = listener.accept()
                    except (BlockingIOError, InterruptedError):
                        continue
                    sock.setblocking(True)
                    relay.admit(sock)
                    if relay.capped:
                        # The total bound ends the run's network: no more accepts, answers or lines.
                        flags['stop'] = 'connections'
                        break
                elif key.data == 'wake':
                    try:
                        wake_r.recv(256)
                    except BlockingIOError:
                        pass
                elif key.data == 'watch':
                    try:
                        data = os.read(o['watch_fd'], 256)
                    except BlockingIOError:
                        data = b'x'
                    except OSError:
                        data = b''
                    if not data:
                        flags['stop'] = 'run-ended'
            if flags['seal']:
                relay.seal()
    finally:
        sel.close()
        listener.close()
        unlink_own(o['socket'], mine)
        relay.stop(flags['stop'] or 'stopped')
        relay.write('end', host='-', port=0, up=relay.up, down=relay.down,
                    reason=flags['stop'] or 'record-unwritable', events=record.seq, connections=relay.total)
        written = record.close()
    return 0 if written else 4


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
