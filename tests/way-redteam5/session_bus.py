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
while True:
    time.sleep(1)
