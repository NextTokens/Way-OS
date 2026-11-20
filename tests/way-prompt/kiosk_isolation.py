#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only, live checks for the two privileged display units."""
import os
import contextlib
import fcntl
import io
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import time
import traceback


def property_of(unit, name):
    return subprocess.check_output(
        ['systemctl', 'show', unit, '-p', name, '--value'], text=True).strip()


def descendants(pid):
    found = set()
    pending = [pid]
    while pending:
        child = pending.pop()
        if child in found:
            continue
        found.add(child)
        try:
            pending.extend(int(item) for item in
                           Path(f'/proc/{child}/task/{child}/children').read_text().split())
        except OSError:
            pass
    return found


def owned_sockets(pids, table):
    inodes = set()
    for pid in pids:
        try:
            for fd in Path(f'/proc/{pid}/fd').iterdir():
                match = re.fullmatch(r'socket:\[(\d+)\]', os.readlink(fd))
                if match:
                    inodes.add(match[1])
        except OSError:
            pass
    return [fields[7] for line in table.splitlines()[1:]
            if len(fields := line.split(maxsplit=7)) == 8 and fields[6] in inodes]


def desktop_uid():
    # The ordinary account the kiosk must keep out: the desktop the card hands over from
    # (session-control's record), else the local desktop group's member (installed image).
    record = Path('/etc/way-prompt/desktop')
    if record.is_file():
        return int(record.read_text().split()[1])
    members = subprocess.check_output(['getent', 'group', 'way-prompt-desktop'],
                                      text=True).strip().split(':')[3].split(',')
    uids = sorted(int(subprocess.check_output(['id', '-u', name], text=True)) for name in members if name)
    assert uids and uids[0] >= 1000, members
    return uids[0]


def connect_as(uid, address):
    code = ('import socket,sys; s=socket.socket(socket.AF_UNIX); '
            'a=sys.argv[1]; s.connect("\\0"+a[1:] if a.startswith("@") else a); s.close()')
    command = ['python3', '-c', code, address]
    if uid != 0:
        command = ['setpriv', f'--reuid={uid}', f'--regid={uid}', '--init-groups', *command]
    return subprocess.run(command, capture_output=True, text=True, timeout=4)


def live_isolation(pid):
    status = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines()
                  if ':' in line)
    assert int(status['CapBnd'].strip(), 16) == 0, status['CapBnd']
    assert status['NoNewPrivs'].strip() == '1', status['NoNewPrivs']
    assert status['Seccomp'].strip() == '2', status['Seccomp']
    for namespace in ('net', 'ipc', 'mnt'):
        assert os.stat(f'/proc/{pid}/ns/{namespace}').st_ino != os.stat(
            f'/proc/self/ns/{namespace}').st_ino, namespace
    mounts = {}
    for line in Path(f'/proc/{pid}/mountinfo').read_text().splitlines():
        fields = line.split(' - ', 1)[0].split()
        mounts[fields[4]] = fields[5].split(',')
    for path in ('/', '/tmp', '/home', '/root', '/proc/sys', '/sys', '/sys/fs/cgroup'):
        assert path in mounts, (path, mounts.keys())
    for path in ('/', '/proc/sys', '/sys', '/sys/fs/cgroup'):
        assert 'ro' in mounts[path], (path, mounts[path])
    # ProtectHome masks these paths with an inaccessible mount in this process.
    for path in ('/home', '/root'):
        assert 'ro' in mounts[path], (path, mounts[path])
    print(f'WAY-KIOSK live isolation pid={pid} CapBnd=0 NoNewPrivs=1 '
          'Seccomp=2 private net/ipc/mnt; mounts=' + str({
              path: mounts[path] for path in ('/', '/tmp', '/home', '/root',
                                              '/proc/sys', '/sys', '/sys/fs/cgroup')}),
          flush=True)


def kiosk_principal(pid):
    # WAY_IOC_PEER takes a process pidfd and returns a 24-byte principal.
    # The guest's root inspector can query the live unit's MainPID.
    request = bytearray(32)
    pidfd = os.pidfd_open(pid)
    try:
        struct.pack_into('<i', request, 0, pidfd)
        with os.fdopen(os.open('/dev/way', os.O_RDONLY), 'rb') as device:
            fcntl.ioctl(device.fileno(), 0xc020e801, request, True)
    finally:
        os.close(pidfd)
    principal, rights, flags, acts_for = struct.unpack_from('<QQII', request, 8)
    uid = [int(value) for value in next(line for line in
           Path(f'/proc/{pid}/status').read_text().splitlines()
           if line.startswith('Uid:')).split()[1:]]
    assert uid[:2] == [61200, 61200] and (principal, rights, flags, acts_for) == \
        (0, 0, 0, 61200), (uid, principal, rights, flags, acts_for)
    print(f'WAY-KIOSK principal pid={pid} real/effective uid=61200 '
          'id=0 rights=0 flags=0 acts-for=61200', flush=True)


KIOSK_UID = 61200
# What runs as the kiosk account while a kiosk is up: the compositor, its one client and the
# PAM session holder systemd keeps for the unit. Nothing of a user service manager.
KIOSK_PROCESSES = {'cage', 'gjs', '(sd-pam)'}


def real_uid(pid):
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        if line.startswith('Uid:'):
            return int(line.split()[1])
    return -1


def kiosk_account(unit):
    """The kiosk account has no user service manager, session bus, accessibility bus or portal:
    every process of it is in the unit's control group or in a logind session scope of the
    account (where pam_systemd moves a session that gets a scope, as class user does on
    logind 257) and is one of KIOSK_PROCESSES; its manager unit is not running; its runtime
    directory under /run/user holds nothing; it does not linger."""
    group = property_of(unit, 'ControlGroup')
    scope = re.compile(r'/user\.slice/user-%d\.slice/session-[^/]+\.scope' % KIOSK_UID)
    processes = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if real_uid(entry.name) != KIOSK_UID:
                continue
            processes[int(entry.name)] = ((entry / 'comm').read_text().strip(),
                                          (entry / 'cgroup').read_text().strip().split('::', 1)[-1])
        except OSError:
            pass
    names = sorted(name for name, _ in processes.values())
    outside = {pid: value for pid, value in processes.items()
               if not (value[1] == group or value[1].startswith(group + '/') or scope.fullmatch(value[1]))}
    groups = sorted({value[1] for value in processes.values()})
    manager = 'user@%d.service' % KIOSK_UID
    manager_state = (property_of(manager, 'LoadState'), property_of(manager, 'ActiveState'))
    runtime = Path('/run/user/%d' % KIOSK_UID)
    runtime_entries = sorted(path.name for path in runtime.iterdir()) if runtime.is_dir() else None
    linger = Path('/var/lib/systemd/linger/way-prompt').exists()
    print(f'WAY-KIOSK account {unit}: uid={KIOSK_UID} processes={names} cgroups={groups} outside={outside} '
          f'{manager}={manager_state[0]}/{manager_state[1]} /run/user/{KIOSK_UID}={runtime_entries} '
          f'linger={linger}', flush=True)
    assert not outside, f'kiosk account process outside the unit and its session scope: {outside}'
    assert set(names) <= KIOSK_PROCESSES and {'cage', 'gjs'} <= set(names), \
        f'kiosk account processes {names}, not {sorted(KIOSK_PROCESSES)}'
    assert manager_state[1] in ('inactive', 'failed'), f'kiosk account user manager {manager_state}'
    assert not runtime_entries, f'kiosk account runtime directory holds {runtime_entries}'
    assert not linger, 'kiosk account lingers'
    session_record(unit, group)


def session_record(unit, group):
    """What logind gives the compositor's session, for comparing the bases (not a verdict)."""
    sessions = subprocess.check_output(['loginctl', 'list-sessions', '--no-legend'], text=True)
    ids = [line.split()[0] for line in sessions.splitlines()
           if len(line.split()) > 1 and line.split()[1] == str(KIOSK_UID)]
    cage = int(property_of(unit, 'MainPID'))
    environment = sorted(entry.decode(errors='replace') for entry in
                         Path(f'/proc/{cage}/environ').read_bytes().split(b'\0')
                         if entry.startswith((b'XDG_', b'DBUS_', b'WAYLAND', b'DISPLAY', b'LD_PRELOAD')))
    for session in ids:
        facts = subprocess.check_output(['loginctl', 'show-session', session, '-p', 'Class', '-p', 'Type',
                                         '-p', 'Seat', '-p', 'VTNr', '-p', 'Active', '-p', 'State',
                                         '-p', 'Service', '-p', 'Scope', '-p', 'Remote', '-p', 'Leader'],
                                        text=True).split()
        print(f'WAY-KIOSK session {unit} {session}: {" ".join(facts)}', flush=True)
    print(f'WAY-KIOSK environment {unit} cage: {" ".join(environment)}', flush=True)
    results = os.environ.get('WAY_RESULTS')
    if results and Path(results).is_dir():
        with open(Path(results) / f'kiosk-session-{unit}.txt', 'a') as out:
            for session in ids:
                out.write(subprocess.check_output(['loginctl', 'show-session', session], text=True) + '\n')
            out.write(subprocess.check_output(['systemctl', 'show', unit, '-p', 'Environment',
                                               '-p', 'ExecStartPre', '-p', 'DropInPaths',
                                               '-p', 'ControlGroup'], text=True))
            out.write(f'cgroup {group}\n' + '\n'.join(environment) + '\n')


def check(unit, runtime_name):
    pid = int(property_of(unit, 'MainPID'))
    assert pid > 1 and property_of(unit, 'ActiveState') == 'active', unit
    kiosk_principal(pid)
    pids = descendants(pid)
    unix_table = Path(f'/proc/{pid}/net/unix').read_text()
    sockets = owned_sockets(pids, unix_table)
    for line in unix_table.splitlines():
        if '/bus/cage/system' in line:
            fields = line.split(maxsplit=7)
            owners = []
            for child in pids:
                try:
                    if any(os.readlink(fd) == f'socket:[{fields[6]}]'
                           for fd in Path(f'/proc/{child}/fd').iterdir()):
                        owners.append(child)
                except OSError:
                    pass
            libraries = []
            for child in owners:
                maps = Path(f'/proc/{child}/maps').read_text()
                libraries.append((Path(f'/proc/{child}/exe').resolve().name,
                                  'libsystemd' in maps, 'libseat' in maps))
            address = fields[7]
            inside = subprocess.run(['nsenter', '-t', str(pid), '-n', 'python3', '-c',
                                     'import socket,sys; s=socket.socket(socket.AF_UNIX); '
                                     's.connect("\\0"+sys.argv[1][1:])', address],
                                    capture_output=True, text=True, timeout=4)
            assert inside.returncode != 0 and 'Connection refused' in inside.stderr, inside
            print(f'WAY-KIOSK abstract bus socket flags={fields[3]} type={fields[4]} '
                  f'state={fields[5]} inode={fields[6]} owners={owners} '
                  f'libraries={libraries} inside-connect=ECONNREFUSED', flush=True)
    x_sockets = [name for name in sockets if 'X11-unix' in name or 'Xwayland' in name]
    x_processes = [str(Path(f'/proc/{child}/exe').resolve()) for child in pids
                   if Path(f'/proc/{child}/exe').exists() and
                   Path(f'/proc/{child}/exe').resolve().name == 'Xwayland']
    # Cage hands its client the X display wlroots made (DISPLAY in the client's environment).
    x_displays = set()
    for child in pids:
        try:
            x_displays.update(entry.decode(errors='replace') for entry in
                              Path(f'/proc/{child}/environ').read_bytes().split(b'\0')
                              if entry.startswith(b'DISPLAY='))
        except OSError:
            pass
    print(f'WAY-KIOSK {unit} pids={sorted(pids)} sockets={sockets} X={x_sockets} '
          f'X-processes={x_processes} X-displays={sorted(x_displays)}', flush=True)
    assert not x_sockets and not x_processes and not x_displays, 'kiosk exposed an X server'

    kiosk_account(unit)

    expected = Path('/run') / runtime_name
    assert property_of(unit, 'RuntimeDirectory') == runtime_name
    assert property_of(unit, 'RuntimeDirectoryMode') == '0700'
    assert property_of(unit, 'PrivateNetwork') == 'yes'
    assert property_of(unit, 'PrivateTmp') == 'yes'
    assert property_of(unit, 'PrivateIPC') == 'yes'
    live_isolation(pid)
    directory = expected.stat()
    assert stat.S_IMODE(directory.st_mode) == 0o700 and directory.st_uid == 61200
    assert stat.S_IMODE(Path('/usr/lib/way-prompt/no-xwayland.so').stat().st_mode) == 0o644
    wayland = [path for path in expected.glob('wayland-*') if path.is_socket()]
    assert len(wayland) == 1, wayland
    assert not (expected / 'bus').is_socket()
    assert not (expected / 'at-spi/bus').is_socket()
    assert str(wayland[0]) in sockets, sockets
    for child in pids:
        if Path(f'/proc/{child}/exe').exists() and Path(f'/proc/{child}/exe').resolve().name == 'cage':
            environment = Path(f'/proc/{child}/environ').read_bytes().split(b'\0')
            assert f'XDG_RUNTIME_DIR={expected}'.encode() in environment
            assert '/usr/lib/way-prompt/no-xwayland.so' in Path(f'/proc/{child}/maps').read_text()
            break
    else:
        raise AssertionError('live Cage process missing')

    user = desktop_uid()
    owner = connect_as(61200, str(wayland[0]))
    outsider = connect_as(user, str(wayland[0]))
    assert owner.returncode == 0, owner.stderr
    assert outsider.returncode != 0 and 'Permission denied' in outsider.stderr, outsider
    control_name = f'@way-kiosk-control-{pid}'
    with socket.socket(socket.AF_UNIX) as control:
        control.bind('\0' + control_name[1:])
        control.listen(2)
        good = connect_as(user, control_name)
        assert good.returncode == 0, good.stderr
        inside = subprocess.run(['nsenter', '-t', str(pid), '-n', 'python3', '-c',
                                 'import socket,sys; s=socket.socket(socket.AF_UNIX); '
                                 's.connect("\\0"+sys.argv[1][1:])', control_name],
                                capture_output=True, text=True, timeout=4)
        assert inside.returncode != 0 and 'Connection refused' in inside.stderr, inside
    # A listener created in the kiosk's namespace is visible to a control
    # client in that namespace, while the ordinary account stays outside it.
    private_name = f'@way-kiosk-private-{pid}'
    server_code = ('import socket,sys,time; s=socket.socket(socket.AF_UNIX); '
                   's.bind("\\0"+sys.argv[1][1:]); s.listen(2); '
                   'print("ready",flush=True); time.sleep(5)')
    server = subprocess.Popen(['nsenter', '-t', str(pid), '-n', 'python3', '-c',
                               server_code, private_name], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
    try:
        assert server.stdout.readline().strip() == 'ready', server.stderr.read()
        outside = connect_as(user, private_name)
        assert outside.returncode != 0 and 'Connection refused' in outside.stderr, outside
        inside = subprocess.run(['nsenter', '-t', str(pid), '-n', 'python3', '-c',
                                 'import socket,sys; s=socket.socket(socket.AF_UNIX); '
                                 's.connect("\\0"+sys.argv[1][1:])', private_name],
                                capture_output=True, text=True, timeout=4)
        assert inside.returncode == 0, inside.stderr
    finally:
        server.terminate()
        server.wait(timeout=3)
    print(f'WAY-KIOSK PASS {unit}: effective XDG_RUNTIME_DIR={expected}; '
          'no X server; private network, tmp and 0700 '
          'Wayland runtime; ordinary-user abstract control connected; '
          'private abstract controls isolated in both directions', flush=True)


def watch_installed_image():
    """Root-only test fixture in the walk's private installed disk copy."""
    output = Path('/run/way-kiosk-probe')
    output.mkdir(mode=0o755, exist_ok=True)
    output.chmod(0o755)
    for label, unit, runtime in (
        ('attention', 'way-sak-kiosk', 'way-prompt-attention'),
        ('card', 'way-prompt-kiosk', 'way-prompt-card'),
    ):
        deadline = time.monotonic() + 280
        while time.monotonic() < deadline:
            if (property_of(unit, 'ActiveState') == 'active' and
                any(path.is_socket() for path in (Path('/run') / runtime).glob('wayland-*'))):
                break
            time.sleep(.05)
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            if time.monotonic() >= deadline:
                print(f'WAY-KIOSK FAIL {unit}: live Wayland listener did not appear')
            else:
                try:
                    check(unit, runtime)
                except Exception:
                    traceback.print_exc(file=log)
                    print(f'WAY-KIOSK FAIL {unit}: live check raised')
        result = output / (label + '.log')
        result.write_text(log.getvalue())
        result.chmod(0o644)


if __name__ == '__main__':
    assert (Path('/way/payload').is_dir() or Path('/etc/way/image-version').is_file()) and os.geteuid() == 0
    if sys.argv[1:] == ['--watch']:
        watch_installed_image()
    else:
        check(sys.argv[1], sys.argv[2])
