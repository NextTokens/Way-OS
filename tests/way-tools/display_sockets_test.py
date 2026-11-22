#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A display instance's sockets work from a run folder of any depth (tools/instance/boot.sh).

A Unix socket's address holds at most 107 bytes, and a run folder's own path depends on the
checkout's depth: boot.sh gives QEMU the sockets through a descriptor of the run folder it
inherits (/proc/self/fd/7/...), and the clients reach them the same way (tests/way-desktop/
drive.py QMP) or from inside the folder (tools/instance/screenshot.sh). Here a stand-in QEMU
binds the two addresses it is given and answers on qmp.sock, from a run folder whose absolute
path is 200 bytes long; a client connects as desktop.QMP does and reads QEMU's greeting.
Nothing is booted. Run: WL_TOOLS_TEST_SCRATCH=<folder> python3 -B tests/way-tools/display_sockets_test.py
"""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/t')) / 'display-sockets'
GREETING = b'{"QMP": {"version": {}, "capabilities": []}}\r\n'

# The stand-in: binds every unix: address of -vnc and -qmp (as QEMU would, refusing an address
# longer than a socket holds), records them, answers one client on the control socket.
STANDIN = r'''#!/usr/bin/env python3
import socket, sys
addresses = []
arguments = sys.argv[1:]
for flag, value in zip(arguments, arguments[1:]):
    if flag in ('-vnc', '-qmp') and value.startswith('unix:'):
        addresses.append((flag, value[len('unix:'):].split(',')[0]))
open(sys.argv[0] + '.addresses', 'w').write(''.join(f'{f} {a}\n' for f, a in addresses))
listeners = {}
for flag, address in addresses:
    if len(address.encode()) > 107:
        sys.exit(f'qemu-system-x86_64: UNIX socket path {address!r} is too long')
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(address)
    listener.listen(1)
    listeners[flag] = listener
control = listeners['-qmp']
control.settimeout(20)
client, _ = control.accept()
client.sendall(b'{"QMP": {"version": {}, "capabilities": []}}\r\n')
client.close()
'''


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    (SCRATCH / 'bin').mkdir(parents=True)
    standin = SCRATCH / 'bin/qemu-system-x86_64'
    standin.write_text(STANDIN)
    standin.chmod(0o755)
    disk = SCRATCH / 'disk.qcow2'
    disk.write_bytes(b'')
    run = SCRATCH / 'run'
    pad = 200 - len(os.fsencode(run)) - 1
    if pad < 1:
        sys.exit('display-sockets-test: the scratch folder is already longer than 200 bytes')
    run = run / ('d' * pad)
    run.mkdir(parents=True)
    assert len(os.fsencode(run)) == 200, len(os.fsencode(run))
    env = dict(os.environ, PATH=f'{SCRATCH / "bin"}:{os.environ["PATH"]}', WL=str(ROOT),
               WL_INSTANCE_DISK_BOOT='1', WL_INSTANCE_DISPLAY='1', WL_VM_SECONDS='30',
               WL_VM_MEMORY='256')
    failures = []
    with (SCRATCH / 'boot.out').open('wb') as output:
        boot = subprocess.Popen(['sh', str(ROOT / 'tools/instance/boot.sh'), 'display-sockets', str(disk),
                                 str(run / 'serial.log')], env=env, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 20
        while not (run / 'qmp.sock').exists() and boot.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        greeting = b''
        if (run / 'qmp.sock').exists():
            folder = os.open(run, os.O_PATH | os.O_DIRECTORY)
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(10)
                    client.connect(f'/proc/self/fd/{folder}/qmp.sock')
                    greeting = client.recv(4096)
            finally:
                os.close(folder)
        try:
            status = boot.wait(30)
        except subprocess.TimeoutExpired:
            boot.kill()
            status = 'killed'
    out = (SCRATCH / 'boot.out').read_text(errors='replace')
    addresses = Path(str(standin) + '.addresses')
    given = addresses.read_text() if addresses.exists() else ''
    for name in ('vnc.sock', 'qmp.sock'):
        if not (run / name).is_socket():
            failures.append(f'no {name} socket in the run folder of 200 bytes')
        if f'/proc/self/fd/7/{name}' not in given:
            failures.append(f'QEMU was not given {name} through the run folder\'s descriptor: {given!r}')
    if greeting != GREETING:
        failures.append(f'no greeting on qmp.sock through the folder\'s descriptor: {greeting!r}')
    if status != 0:
        failures.append(f'boot.sh ended with {status}: {out[-300:]!r}')
    shutil.rmtree(SCRATCH, ignore_errors=True)
    for failure in failures:
        print(f'display-sockets-test: FAIL {failure}')
    if failures:
        sys.exit(1)
    print('display-sockets-test: PASS (a run folder of 200 bytes: vnc.sock and qmp.sock bound through its '
          'descriptor, the control socket answering a client that connects the same way)')


if __name__ == '__main__':
    main()
