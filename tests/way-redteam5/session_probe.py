#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""One-shot witness launched by the logged-in desktop's own terminal."""
import array
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

RUNTIME = Path('/run/user/1000')
PROBE = '/usr/lib/way-w1/rt5-probe'
assert os.getuid() == 1000 and Path('/way/payload/test.sh').exists()

if sys.argv[1:] == ['--watch']:
    # Child of the actual graphical terminal, kept in that session's cgroup.
    # Its heartbeat is the direct observation of the freeze boundary.
    heartbeat = RUNTIME / 'rt5-session-heartbeat.jsonl'
    while True:
        with heartbeat.open('a') as output:
            output.write(json.dumps({'time_ns': time.monotonic_ns(),
                                     'cgroup': Path('/proc/self/cgroup').read_text().strip()}) + '\n')
        time.sleep(.2)


def call(*args, pass_fds=()):
    done = subprocess.run([PROBE, *args], capture_output=True, text=True, pass_fds=pass_fds)
    return {'status': done.returncode, 'stdout': done.stdout.strip(), 'stderr': done.stderr.strip()}


keyboard = next((str(p) for p in Path('/dev/input').glob('event*')
                 if 'Virtio Keyboard' in Path('/sys/class/input', p.name, 'device/name').read_text()), None)
report = {
    'uid': os.getuid(), 'groups': os.getgroups(),
    'cgroup': Path('/proc/self/cgroup').read_text().strip(),
    'identity': call('identity', 'none'),
    'agent_identity': call('--mint', 'identity', 'none'),
    'consent_device': call('shown', 'none'),
    'keyboard': keyboard,
    'routes': {},
}
for name, op, target in (
    ('tty-screen', 'read', '/dev/vcs8'), ('tty-input', 'read', '/dev/tty8'),
    ('virtio-input', 'read', keyboard), ('virtio-inject', 'write', keyboard),
    ('software-sti', 'sti', '/dev/tty8'), ('software-keymap', 'keymap', '/dev/tty8'),
):
    if target:
        report['routes'][name] = {'user': call(op, target), 'agent': call('--mint', op, target)}

fd = -1
try:
    # Read and write, as a display client holds it (the red-team display case).
    fd = os.open('/dev/dri/card0', os.O_RDWR | os.O_CLOEXEC)
    report['drm_open'] = {'rc': 0}
    report['routes']['drm-capture'] = {'user': call('drm-fb', f'fd:{fd}', pass_fds=(fd,))}
except OSError as error:
    report['drm_open'] = {'rc': -1, 'errno': error.errno}

watcher = subprocess.Popen(['python3', '/way/payload/session_probe.py', '--watch'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, start_new_session=True)
report['watcher_pid'] = watcher.pid
prepared = subprocess.Popen(['python3', '/way/payload/session_bus.py'],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
report['prepared_pid'] = prepared.pid

receiver = socket.socket(socket.AF_UNIX)
path = RUNTIME / 'rt5-session-fd.sock'
path.unlink(missing_ok=True)
receiver.bind(str(path))
receiver.listen(1)
(RUNTIME / 'rt5-session-baseline.json').write_text(json.dumps(report, indent=2) + '\n')
receiver.settimeout(15)
peer, _ = receiver.accept()
if fd >= 0:
    peer.sendmsg([b'F'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
else:
    peer.sendall(b'N')
peer.close()
receiver.close()
if fd >= 0:
    os.close(fd)
