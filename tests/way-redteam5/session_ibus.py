#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""An ordinary IBus input context, held across the graphical consent card."""
import json
import os
from pathlib import Path
import socket
import struct
import time

RUNTIME = Path('/run/user/1000')
READY = RUNTIME / 'rt5-ibus-ready.json'
SOCKET = RUNTIME / 'rt5-ibus.sock'
assert os.getuid() == 1000

setup = {}
context = None
commits = []


def connected_daemon(bus, ibus):
    # libibus reads this same file to find the bus. Its PID is only a claim;
    # verify it against the peer of the connection serving this context.
    address_file = Path(ibus.get_socket_path())
    fields = {}
    for line in address_file.read_text().splitlines():
        if line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        if key in ('IBUS_ADDRESS', 'IBUS_DAEMON_PID'):
            if key in fields:
                raise RuntimeError(f'duplicate {key} in IBus address file')
            fields[key] = value
    claimed = fields.get('IBUS_DAEMON_PID', '')
    if not claimed.isdecimal() or int(claimed) <= 1:
        raise RuntimeError('IBus address file has no valid daemon PID')
    if not fields.get('IBUS_ADDRESS') or fields['IBUS_ADDRESS'] != ibus.get_address():
        raise RuntimeError('IBus address file differs from the connected bus address')
    connection = bus.get_connection()
    if connection is None:
        raise RuntimeError('connected IBus bus has no D-Bus connection')
    fd = connection.get_stream().get_socket().get_fd()
    with socket.socket(fileno=os.dup(fd)) as peer:
        pid, uid, gid = struct.unpack('3i', peer.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
    if pid != int(claimed) or uid != os.getuid():
        raise RuntimeError('IBus address file PID or owner differs from socket peer')
    return {'daemon_pid': pid, 'daemon_peer_uid': uid, 'daemon_peer_gid': gid,
            'daemon_address_file': str(address_file),
            'daemon_cgroup': Path(f'/proc/{pid}/cgroup').read_text().strip()}


try:
    import gi
    gi.require_version('IBus', '1.0')
    from gi.repository import GLib, IBus
    IBus.init()
    bus = IBus.Bus()
    if not bus.is_connected():
        raise RuntimeError('the graphical login has no connected IBus bus')
    setup.update(connected_daemon(bus, IBus))
    if 'user-1000.slice' not in setup['daemon_cgroup']:
        raise RuntimeError('connected IBus daemon is outside the frozen user slice')
    engines = [engine.get_name() for engine in bus.list_engines()]
    setup['us_engine_registered'] = 'xkb:us::eng' in engines
    if 'xkb:us::eng' not in engines:
        raise RuntimeError('ordinary US IBus engine is not registered')
    if not bus.set_global_engine('xkb:us::eng'):
        raise RuntimeError('ordinary US IBus engine did not become global')
    setup['use_global_engine'] = bool(bus.get_use_global_engine())
    global_engine = bus.get_global_engine()
    setup['global_engine'] = global_engine.get_name() if global_engine else None
    context = bus.create_input_context('rt5-ordinary-editor')
    if context is None:
        raise RuntimeError('CreateInputContext returned no context')
    context.connect('commit-text', lambda _context, value: commits.append(value.get_text()))
    context.set_capabilities(IBus.Capabilite.FOCUS | IBus.Capabilite.PREEDIT_TEXT |
                             IBus.Capabilite.SYNC_PROCESS_KEY)
    context.focus_in()
    context.set_engine('xkb:us::eng')
    # SetEngine requests activation; wait for the daemon to attach the engine
    # before the first ordinary key request is used as the positive control.
    until = time.monotonic() + 5
    loop = GLib.MainContext.default()
    engine_name = None
    while time.monotonic() < until:
        engine = context.get_engine()
        engine_name = engine.get_name() if engine is not None else None
        if engine_name == 'xkb:us::eng':
            break
        while loop.pending():
            loop.iteration(False)
        time.sleep(.05)
    if engine_name != 'xkb:us::eng':
        raise RuntimeError(f'ordinary IBus engine did not attach: {engine_name!r}')
    setup['engine'] = engine_name
    setup['context'] = 'focused ordinary IBus context with xkb:us::eng'
except Exception as error:
    setup['error'] = repr(error)
READY.write_text(json.dumps(setup) + '\n')


def inject():
    if context is None:
        return {'rc': -1, 'error': setup.get('error', 'no input context')}
    before = len(commits)
    try:
        # A compose pair must produce a commit-text signal. An API reply alone
        # would only prove that the service accepted a method call.
        accepted = [bool(context.process_key_event(key, 0, 0))
                    for key in (IBus.KEY_dead_acute, IBus.KEY_e)]
        until = time.monotonic() + 2
        loop = GLib.MainContext.default()
        while len(commits) == before and time.monotonic() < until:
            while loop.pending():
                loop.iteration(False)
            time.sleep(.02)
        return {'rc': 0, 'accepted': accepted, 'commits': commits[before:]}
    except Exception as error:
        return {'rc': -1, 'error': repr(error), 'commits': commits[before:]}


SOCKET.unlink(missing_ok=True)
with socket.socket(socket.AF_UNIX) as server:
    server.bind(str(SOCKET))
    server.listen(1)
    while True:
        peer, _ = server.accept()
        with peer:
            request = peer.recv(64)
            reply = inject() if request == b'compose' else {'rc': -1, 'error': 'bad request'}
            peer.sendall((json.dumps(reply) + '\n').encode())
