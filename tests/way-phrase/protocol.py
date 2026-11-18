#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the installed verifier protocol across real guest credentials."""
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

SOCKET = '/run/way-prompt/phrase.sock'
INDICATOR = Path('/etc/way-prompt/indicators/50003')
TARGET = Path('/run/way-prompt/phrase-target')


def client():
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(5)
        connection.connect(SOCKET)
        print('CONNECTED', flush=True)
        response = connection.recv(32)
        print(response.decode().strip() if response else 'EOF', flush=True)
        if response == b'READY\n':
            connection.sendall(sys.stdin.buffer.read())
            response = connection.recv(32)
            print(response.decode().strip() if response else 'EOF', flush=True)


def start():
    Path(SOCKET).unlink(missing_ok=True)
    Path('/run/way-prompt/phrase-used').unlink(missing_ok=True)
    if unit_state() == 'failed':
        subprocess.run(['systemctl', 'reset-failed', 'way-phrase.service'], check=True)
    subprocess.run(['systemctl', 'start', '--no-block', 'way-phrase.service'], check=True)
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if Path(SOCKET).is_socket():
            return
        if unit_state() == 'failed':
            raise AssertionError('hardened verifier unit exited before opening its socket')
        time.sleep(.05)
    raise AssertionError('verifier socket never opened')


def request(uid, gid, payload=b''):
    command = ['setpriv', f'--reuid={uid}', f'--regid={gid}', '--clear-groups',
               'python3', '/way/payload/protocol.py', 'client']
    done = subprocess.run(command, input=payload, capture_output=True, timeout=7)
    assert done.returncode == 0, (done.stdout, done.stderr)
    return done.stdout.decode().splitlines()


def unit_state():
    return subprocess.check_output(['systemctl', 'show', 'way-phrase.service',
                                    '-p', 'ActiveState', '--value'], text=True).strip()


def finish(successful):
    deadline = time.monotonic() + 7
    while unit_state() not in ('inactive', 'failed'):
        if time.monotonic() >= deadline:
            raise AssertionError('hardened verifier unit did not exit')
        time.sleep(.05)
    code = int(subprocess.check_output(['systemctl', 'show', 'way-phrase.service',
                                        '-p', 'ExecMainStatus', '--value'], text=True).strip())
    assert (code == 0) == successful, (code, unit_state())
    assert not Path(SOCKET).exists()


def main():
    password = secrets.token_hex(12)
    subprocess.run(['chpasswd'], input=f'wayphrasetest:{password}\n'.encode(), check=True)
    group = int(subprocess.check_output(['id', '-g', 'way-prompt']).strip())
    peer = int(subprocess.check_output(['id', '-u', 'wayphrasepeer']).strip())
    TARGET.write_text('50003\n')
    stale = Path('/etc/way-prompt/indicators/.50003-999999')
    stale.write_text('crashed temporary phrase\n')
    first = b'First private phrase'
    start()
    assert request(61200, group, password.encode() + b'\t' + first + b'\t' + first + b'\n') == \
        ['CONNECTED', 'READY', 'SAVED']
    finish(True)
    assert not stale.exists(), 'crashed temporary file survived'
    assert INDICATOR.read_bytes() == first + b'\n'
    assert b' ' in first and first.strip() == first, 'inner spaces acceptance control'
    meta = INDICATOR.stat()
    assert meta.st_uid == 0 and meta.st_gid == group and meta.st_mode & 0o777 == 0o640

    spaces = b' ' * 8
    start()
    assert request(61200, group, password.encode() + b'\t' + spaces + b'\t' + spaces + b'\n') == \
        ['CONNECTED', 'READY', 'INVALID']
    finish(False)
    assert INDICATOR.read_bytes() == first + b'\n', 'spaces-only phrase replaced the marker'

    start()
    agent = subprocess.run(['/usr/lib/way-w1/way-launch', 'agent', '--uid', '50003',
                            '/usr/lib/way-w1/phrase-agent-probe'],
                           capture_output=True, timeout=7)
    assert agent.returncode == 0, (agent.returncode, agent.stdout, agent.stderr)
    assert b'WAY-PHRASE agent read, write, and socket refused' in agent.stdout
    # This peer has the socket's group and can traverse the directory. The
    # connection reaches accept(), where SO_PEERCRED must refuse its uid.
    assert request(peer, group) == ['CONNECTED', 'EOF']
    finish(False)
    assert INDICATOR.read_bytes() == first + b'\n'

    start()
    assert request(61200, group, b'\tSecond private phrase\tSecond private phrase\n') == \
        ['CONNECTED', 'READY', 'INVALID']
    finish(False)
    assert INDICATOR.read_bytes() == first + b'\n'

    for _ in range(5):
        start()
        assert request(61200, group,
                       b'not-the-password\tSecond private phrase\tSecond private phrase\n') == \
            ['CONNECTED', 'READY', 'DENIED']
        finish(False)
    start()
    assert request(61200, group, password.encode() +
                   b'\tSecond private phrase\tSecond private phrase\n') == \
        ['CONNECTED', 'READY', 'DENIED'], 'PAM did not lock out repeated attempts'
    finish(False)
    assert INDICATOR.read_bytes() == first + b'\n'
    print('WAY-PHRASE PASS hardened unit, inner spaces accepted, all spaces refused, direct empty-password refusal, peer uid, agent isolation, file mode, stale cleanup, PAM lockout')


if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] == 'client':
        client()
    else:
        main()
