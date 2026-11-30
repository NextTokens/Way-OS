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


def uids(pid):
    """The real, effective, saved and file-system uids of a process."""
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        if line.startswith('Uid:'):
            return [int(value) for value in line.split()[1:5]]
    return []


def cgroup_processes(group):
    """Every process of a control group and the groups below it. Never the root group, which
    holds every process of the machine and would make "outside" always empty."""
    assert group and group.startswith('/') and group.strip('/') and '..' not in group.split('/'), \
        f'not a control group of its own: {group!r}'
    found = set()
    for procs in (Path('/sys/fs/cgroup') / group.lstrip('/')).rglob('cgroup.procs'):
        try:
            found.update(int(value) for value in procs.read_text().split())
        except OSError:
            pass
    return found


def kiosk_session(unit):
    """The kiosk's one logind session: the account has exactly one session, the unit's main
    process leads it. Returns its id, class and the control group of its scope (or None)."""
    sessions = subprocess.check_output(['loginctl', 'list-sessions', '--no-legend'], text=True)
    ids = [line.split()[0] for line in sessions.splitlines()
           if len(line.split()) > 1 and line.split()[1] == str(KIOSK_UID)]
    assert len(ids) == 1, f'kiosk account sessions {ids}, not exactly one'
    facts = dict(line.split('=', 1) for line in subprocess.check_output(
        ['loginctl', 'show-session', ids[0], '-p', 'Leader', '-p', 'Scope', '-p', 'Class'],
        text=True).splitlines() if '=' in line)
    assert facts.get('Leader') == property_of(unit, 'MainPID'), \
        f'kiosk session {ids[0]} led by {facts.get("Leader")}, not the unit\'s main process'
    scope = facts.get('Scope') or None
    return ids[0], facts.get('Class'), (f'/user.slice/user-{KIOSK_UID}.slice/{scope}' if scope else None)


def kiosk_processes(unit):
    """Every process of the unit's control group and of the kiosk session's scope."""
    group = property_of(unit, 'ControlGroup')
    session, session_class, scope = kiosk_session(unit)
    pids = cgroup_processes(group) | (cgroup_processes(scope) if scope else set())
    return pids, group, session, session_class, scope


def program(pid):
    try:
        return os.path.realpath(f'/proc/{pid}/exe')
    except OSError:
        return '?'


def kiosk_account(unit):
    """The kiosk account has no user service manager, session bus, accessibility bus or portal:
    every process with the kiosk uid among its four uids is in the unit's control group or its
    one session's scope and is, by its executable file, the compositor (once), the card program
    (once) or systemd's PAM session holder (at most once); its manager unit is not running, and
    masked where the session class is user; its runtime directory under /run/user holds
    nothing; it does not linger."""
    pids, group, session, session_class, scope = kiosk_processes(unit)
    holders = {os.path.realpath(path) for path in ('/usr/lib/systemd/systemd-executor',
                                                   '/usr/lib/systemd/systemd') if os.path.exists(path)}
    cage, gjs = os.path.realpath('/usr/bin/cage'), os.path.realpath('/usr/bin/gjs')
    account = {}
    for entry in Path('/proc').iterdir():
        if entry.name.isdigit():
            try:
                if KIOSK_UID in uids(entry.name):
                    account[int(entry.name)] = program(entry.name)
            except OSError:
                pass
    outside = {pid: exe for pid, exe in account.items() if pid not in pids}
    programs = sorted(account.values())
    unknown = [exe for exe in programs if exe not in (cage, gjs) and exe not in holders]
    manager = 'user@%d.service' % KIOSK_UID
    manager_state = (property_of(manager, 'LoadState'), property_of(manager, 'ActiveState'))
    runtime = Path('/run/user/%d' % KIOSK_UID)
    runtime_entries = sorted(path.name for path in runtime.iterdir()) if runtime.is_dir() else None
    linger = Path('/var/lib/systemd/linger/way-prompt').exists()
    print(f'WAY-KIOSK account {unit}: uid={KIOSK_UID} session={session} class={session_class} '
          f'scope={scope} programs={programs} outside={outside} '
          f'{manager}={manager_state[0]}/{manager_state[1]} /run/user/{KIOSK_UID}={runtime_entries} '
          f'linger={linger}', flush=True)
    assert not outside, f'kiosk account process outside the unit and its session scope: {outside}'
    assert not unknown and programs.count(cage) == 1 and programs.count(gjs) == 1 and \
        sum(programs.count(holder) for holder in holders) <= 1, \
        f'kiosk account programs {programs}, not one {cage}, one {gjs} and at most one PAM holder'
    assert manager_state[1] in ('inactive', 'failed'), f'kiosk account user manager {manager_state}'
    if session_class == 'user':
        assert manager_state[0] == 'masked', f'kiosk session of class user, its manager {manager_state[0]}, not masked'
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
    # Every process of the unit and of its session's scope: the card program is not a child
    # cage's main thread lists, and a scope may hold what a unit's tree does not.
    pids = kiosk_processes(unit)[0]
    unix_table = Path(f'/proc/{pid}/net/unix').read_text()
    sockets = owned_sockets(pids, unix_table)
    bus_lines = [line for line in unix_table.splitlines() if '/bus/cage/system' in line]
    assert bus_lines, 'Cage system-bus client socket missing'
    for line in bus_lines:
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
            # The card program too: cage makes its socket before its client has started.
            if (property_of(unit, 'ActiveState') == 'active' and
                any(path.is_socket() for path in (Path('/run') / runtime).glob('wayland-*')) and
                subprocess.run(['pgrep', '-u', str(KIOSK_UID), '-x', 'gjs'],
                               stdout=subprocess.DEVNULL).returncode == 0):
                break
            time.sleep(.05)
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            if time.monotonic() >= deadline:
                print(f'WAY-KIOSK FAIL {unit}: live Wayland listener and card program did not appear')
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
