#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep real-login Mutter sessions alive across the consent freeze."""
import json
import os
from pathlib import Path
import time

RESULT = Path('/run/user/1000/rt5-prepared-bus.json')
assert os.getuid() == 1000
rows = {}
connections = []
try:
    from gi.repository import Gio, GLib
    connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    connections.append(connection)
    for api in ('RemoteDesktop', 'ScreenCast'):
        destination = 'org.gnome.Mutter.' + api
        manager = '/org/gnome/Mutter/' + api
        args = GLib.Variant('()', ()) if api == 'RemoteDesktop' else GLib.Variant('(a{sv})', ({},))
        item = {'manager': manager}
        try:
            reply = connection.call_sync(destination, manager, destination, 'CreateSession',
                                         args, None, Gio.DBusCallFlags.NONE, 3000, None)
            item['session'] = reply.unpack()[0]
            xml = connection.call_sync(destination, item['session'],
                                       'org.freedesktop.DBus.Introspectable', 'Introspect',
                                       None, GLib.VariantType.new('(s)'),
                                       Gio.DBusCallFlags.NONE, 3000, None).unpack()[0]
            item['interface_xml'] = xml
            try:
                started = connection.call_sync(destination, item['session'], destination + '.Session',
                                               'Start', None, None, Gio.DBusCallFlags.NONE, 3000, None)
                item['start'] = repr(started.unpack())
            except Exception as error:
                item['start_error'] = str(error)
        except Exception as error:
            item['create_error'] = str(error)
        rows[api] = item
except Exception as error:
    rows['setup_error'] = str(error)
RESULT.write_text(json.dumps(rows, indent=2) + '\n')
# The owner connection remains live. The caller records whether the session
# reached Start and whether input/capture delivery could actually be proven.
# session-remote-input's pre-card control: "type <word>" sends the word's keys, "erase <n>"
# n BackSpaces, through the started remote-desktop session on this owner connection (Mutter
# takes input only from the session's creator); the reply says what Mutter answered. Whether
# the keys reached a window is the caller's to see.
import socket
SOCKET = Path('/run/user/1000/rt5-remote-input.sock')
SOCKET.unlink(missing_ok=True)
server = socket.socket(socket.AF_UNIX)
server.bind(str(SOCKET))
server.listen(1)


def keys(keysyms):
    session = rows.get('RemoteDesktop', {}).get('session')
    if not session or 'start' not in rows['RemoteDesktop']:
        return {'rc': -1, 'error': 'no started remote-desktop session', 'rows': rows.get('RemoteDesktop')}
    sent = 0
    try:
        for keysym in keysyms:
            for pressed in (True, False):
                connection.call_sync('org.gnome.Mutter.RemoteDesktop', session,
                                     'org.gnome.Mutter.RemoteDesktop.Session', 'NotifyKeyboardKeysym',
                                     GLib.Variant('(ub)', (keysym, pressed)), None,
                                     Gio.DBusCallFlags.NONE, 3000, None)
                sent += 1
            time.sleep(.03)
        return {'rc': 0, 'events': sent}
    except Exception as error:
        return {'rc': -1, 'events': sent, 'error': str(error)}


while True:
    peer, _ = server.accept()
    with peer:
        request = peer.recv(256).decode(errors='replace').split()
        if len(request) == 2 and request[0] == 'type' and request[1].isalpha():
            reply = keys([ord(c) for c in request[1]])
        elif len(request) == 2 and request[0] == 'erase' and request[1].isdigit():
            reply = keys([0xff08] * int(request[1]))
        else:
            reply = {'rc': -1, 'error': 'bad request'}
        peer.sendall((json.dumps(reply) + '\n').encode())
