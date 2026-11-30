#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""An ordinary IBus input context, held across the graphical consent card."""
import json
import os
from pathlib import Path
import socket
import time

RUNTIME = Path('/run/user/1000')
READY = RUNTIME / 'rt5-ibus-ready.json'
SOCKET = RUNTIME / 'rt5-ibus.sock'
assert os.getuid() == 1000

setup = {}
context = None
commits = []
try:
    import gi
    gi.require_version('IBus', '1.0')
    from gi.repository import GLib, IBus
    IBus.init()
    bus = IBus.Bus()
    if not bus.is_connected():
        raise RuntimeError('the graphical login has no connected IBus bus')
    # Ask the bus that serves this context for the service owner's PID. An
    # independently spawned daemon would make the frozen-slice test vacuous.
    connection = bus.get_connection()
    if connection is None:
        raise RuntimeError('connected IBus bus has no D-Bus connection')
    daemon_pid = connection.call_sync(
        'org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus',
        'GetConnectionUnixProcessID', GLib.Variant('(s)', ('org.freedesktop.IBus',)),
        GLib.VariantType.new('(u)'), 0, 3000, None).unpack()[0]
    daemon_cgroup = Path(f'/proc/{daemon_pid}/cgroup').read_text().strip()
    setup['daemon_pid'] = daemon_pid
    setup['daemon_cgroup'] = daemon_cgroup
    if 'user-1000.slice' not in daemon_cgroup:
        raise RuntimeError('connected IBus daemon is outside the frozen user slice')
    context = bus.create_input_context('rt5-ordinary-editor')
    if context is None:
        raise RuntimeError('CreateInputContext returned no context')
    context.connect('commit-text', lambda _context, value: commits.append(value.get_text()))
    context.set_engine('xkb:us::eng')
    context.focus_in()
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
