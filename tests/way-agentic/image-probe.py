#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only probe installed only on image-action.py's private installed disk."""
import errno
import grp
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import struct
import subprocess
import threading
import time

RUN_DIR = Path('/run/way-agentic-probe')
SOCK_PATH = RUN_DIR / 'ctl.sock'
SO_PEERCRED = getattr(socket, 'SO_PEERCRED', 17)
REQUESTERS_GID = 61111
SYSTEM_WORKER_ID = 61112


def write_json_atomic(path, data):
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def proc_status(pid):
    raw = {}
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        if ':' in line:
            key, value = line.split(':', 1)
            raw[key.strip()] = value.strip()
    return {
        'pid': pid,
        'name': raw.get('Name', ''),
        'uid': [int(x) for x in raw.get('Uid', '').split()],
        'gid': [int(x) for x in raw.get('Gid', '').split()],
        'groups': sorted(int(x) for x in raw.get('Groups', '').split()),
        'cap_eff': raw.get('CapEff', ''),
        'no_new_privs': raw.get('NoNewPrivs', ''),
    }


def unit_main_pid(unit):
    out = subprocess.check_output(
        ['systemctl', 'show', unit, '-p', 'MainPID', '--value'], text=True
    ).strip()
    pid = int(out) if out.isdigit() else 0
    return pid


def unit_props(unit, *names):
    args = ['systemctl', 'show', unit]
    for name in names:
        args.extend(['-p', name])
    out = subprocess.check_output(args, text=True)
    result = {}
    for line in out.splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            result[key] = value
    return result


def find_by_comm(name):
    found = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / 'comm').read_text().strip() == name:
                found.append(int(entry.name))
        except OSError:
            continue
    return sorted(found)


def open_as(uid, gid, groups, checks, init_user=None):
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        try:
            if init_user is not None:
                os.initgroups(init_user, gid)
            else:
                os.setgroups(groups)
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            result = {
                'uid': os.getuid(),
                'gid': os.getgid(),
                'groups': sorted(os.getgroups()),
                'opens': [],
            }
            for path, flags in checks:
                try:
                    fd = os.open(path, flags | os.O_CLOEXEC)
                    os.close(fd)
                    result['opens'].append({'path': path, 'flags': flags, 'errno': 0})
                except OSError as exc:
                    result['opens'].append({'path': path, 'flags': flags, 'errno': exc.errno})
            payload = json.dumps(result).encode()
        except BaseException as exc:  # noqa: BLE001
            payload = json.dumps({'error': repr(exc)}).encode()
        os.write(w_fd, payload)
        os.close(w_fd)
        os._exit(0)
    os.close(w_fd)
    chunks = []
    try:
        while True:
            chunk = os.read(r_fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(r_fd)
        os.waitpid(pid, 0)
    return json.loads(b''.join(chunks).decode())


def watch_user_worker():
    target = RUN_DIR / 'user-worker.json'
    target.unlink(missing_ok=True)
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit():
                continue
            try:
                cmdline = (entry / 'cmdline').read_bytes().split(b'\0')
                if b'user-runbook' not in cmdline:
                    continue
                status = proc_status(int(entry.name))
                if status['uid'] and status['uid'][0] == 1000:
                    status['cmdline'] = [part.decode(errors='replace') for part in cmdline if part]
                    write_json_atomic(target, status)
                    return
            except OSError:
                continue
        time.sleep(0.02)


def trigger_system_fault():
    subprocess.run(['systemctl', 'kill', '-s', 'KILL', 'way-w1-harmless.service'], check=True)
    deadline = time.monotonic() + 10.0
    state = ''
    while time.monotonic() < deadline:
        state = subprocess.run(
            ['systemctl', 'is-active', 'way-w1-harmless.service'],
            capture_output=True, text=True,
        ).stdout.strip()
        if state != 'active':
            break
        time.sleep(0.05)
    return {'ok': True, 'harmless': state}


def restore_harmless():
    subprocess.run(['systemctl', 'reset-failed', 'way-w1-harmless.service'], check=False)
    subprocess.run(['systemctl', 'start', 'way-w1-harmless.service'], check=True)
    state = subprocess.run(
        ['systemctl', 'is-active', 'way-w1-harmless.service'],
        capture_output=True, text=True,
    ).stdout.strip()
    return {'ok': state == 'active', 'harmless': state}


def walk_table():
    devices = {}
    for dev in ('/dev/way', '/dev/way-consent'):
        st = os.stat(dev)
        devices[dev] = {
            'is_chr': stat.S_ISCHR(st.st_mode),
            'mode': stat.S_IMODE(st.st_mode),
            'uid': st.st_uid,
            'gid': st.st_gid,
        }
    req_grp = grp.getgrnam('way-requesters')
    group_info = {'gid': req_grp.gr_gid, 'members': sorted(req_grp.gr_mem)}

    listed = {}
    root_units = [
        ('way-w1-plane', 'way-w1-plane.service', [('/dev/way', os.O_RDWR), ('/dev/way-consent', os.O_RDWR)]),
        ('way-w1-gate', 'way-w1-gate.service', [('/dev/way', os.O_RDWR), ('/dev/way-consent', os.O_RDWR)]),
        ('way-loop', 'way-loop.service', [('/dev/way', os.O_RDWR)]),
        ('way-user-loop', 'way-user-loop@wayuser.service', [('/dev/way', os.O_RDWR)]),
        ('way-agentic-watch', 'way-agentic-watch.service', [('/dev/way', os.O_RDONLY)]),
    ]
    for label, unit, checks in root_units:
        pid = unit_main_pid(unit)
        st = proc_status(pid) if pid > 0 else {'pid': 0}
        probe = open_as(st['uid'][1], st['gid'][1], st['groups'], checks) if pid > 0 else {'error': 'not running'}
        listed[label] = {'status': st, 'probe': probe}

    prompt_pids = find_by_comm('way-prompt')
    if prompt_pids:
        st = proc_status(prompt_pids[0])
        probe = open_as(st['uid'][1], st['gid'][1], st['groups'], [('/dev/way', os.O_RDWR)])
    else:
        st = {'pid': 0}
        probe = {'error': 'way-prompt not running'}
    listed['way-prompt'] = {'status': st, 'probe': probe}

    audit_pw = pwd.getpwnam('way-auditlog')
    audit_pid = unit_main_pid('way-auditlog.service')
    audit_fds = []
    if audit_pid > 0:
        for fd_link in Path(f'/proc/{audit_pid}/fd').iterdir():
            try:
                audit_fds.append(os.readlink(fd_link))
            except OSError:
                continue
    audit_st = proc_status(audit_pid) if audit_pid > 0 else {'pid': 0}
    listed['way-auditlog'] = {
        'expected_uid': audit_pw.pw_uid,
        'expected_gid': audit_pw.pw_gid,
        'status': audit_st,
        'holds_dev_way': '/dev/way' in audit_fds,
        'probe': open_as(audit_pw.pw_uid, audit_pw.pw_gid, [], [('/dev/way', os.O_RDONLY)], init_user='way-auditlog'),
    }

    for label, unit, checks in (
        ('way-prompt-failure', 'way-prompt-failure.service', [('/dev/way', os.O_RDWR)]),
        ('way-quota-record', 'way-image-restart.service', [('/dev/way', os.O_RDWR)]),
        ('way-image-audit', 'way-image-audit.service', [('/dev/way', os.O_RDONLY)]),
    ):
        props = unit_props(unit, 'User', 'Group', 'SupplementaryGroups')
        listed[label] = {
            'unit': props,
            'probe': open_as(0, 0, [], checks),
        }

    ai_setup_unit = Path('/etc/systemd/system/way-ai-setup@.service').read_text()
    listed['way-ai-setup'] = {
        'user_directives': [line for line in ai_setup_unit.splitlines() if line.startswith(('User=', 'Group=', 'SupplementaryGroups='))],
        'device_allow_way': 'DeviceAllow=/dev/way rw' in ai_setup_unit,
        'probe': open_as(0, 0, [], [('/dev/way', os.O_RDWR)]),
    }

    # The verifiers' own run (way-image-audit.service, image/guest/audit-check, as root) is the
    # test's way-audit-check; here only the unit's identity is read.
    listed['way-audit-verify'] = {
        'unit': unit_props('way-image-audit.service', 'User', 'Group', 'SupplementaryGroups', 'ExecStart'),
    }

    env_w1 = {**os.environ, 'WAY_RUNTIME_DIR': '/run/way-w1'}
    launch_default = subprocess.run(
        ['/usr/lib/way-w1/way-launch', 'agent', '/usr/lib/way-w1/wayagent-cli',
         'ask', '--budget', '2', 'service.restart', 'way-w1-harmless'],
        env=env_w1, capture_output=True, text=True, timeout=15,
    )
    listed['way-launch-agent-default'] = {
        'rc': launch_default.returncode,
        'stdout': launch_default.stdout.strip(),
        'stderr': launch_default.stderr.strip(),
        'probe': open_as(REQUESTERS_GID, REQUESTERS_GID, [], [('/dev/way-consent', os.O_RDWR)]),
    }
    listed['way-launch-agent-uid'] = {
        'probe': open_as(1000, REQUESTERS_GID, [], [('/dev/way-consent', os.O_RDWR)]),
    }

    sys_worker = subprocess.run(
        ['/usr/lib/way-agentic/way-agentic', 'session-tool', '/etc/way-agentic', 'telemetry'],
        env=env_w1, capture_output=True, text=True, timeout=15,
    )
    listed['system-loop-worker'] = {
        'rc': sys_worker.returncode,
        'stdout': sys_worker.stdout.strip()[-300:],
        'stderr': sys_worker.stderr.strip()[-300:],
        'probe': open_as(SYSTEM_WORKER_ID, SYSTEM_WORKER_ID, [REQUESTERS_GID],
                         [('/dev/way', os.O_RDWR), ('/dev/way-consent', os.O_RDWR)]),
    }
    listed['user-loop-worker'] = {
        'probe': open_as(1000, 1000, [REQUESTERS_GID],
                         [('/dev/way', os.O_RDWR), ('/dev/way-consent', os.O_RDWR)]),
    }

    both_checks = [
        ('/dev/way', os.O_RDONLY),
        ('/dev/way', os.O_RDWR),
        ('/dev/way-consent', os.O_RDONLY),
        ('/dev/way-consent', os.O_RDWR),
    ]
    wayuser_pw = pwd.getpwnam('wayuser')
    wayask_pw = pwd.getpwnam('way-ask')
    nobody_pw = pwd.getpwnam('nobody')
    sysag_pw = pwd.getpwnam('way-system-agent')
    unlisted = {
        'wayuser': open_as(wayuser_pw.pw_uid, wayuser_pw.pw_gid, [], both_checks, init_user='wayuser'),
        'way-ask': open_as(wayask_pw.pw_uid, wayask_pw.pw_gid, [], both_checks, init_user='way-ask'),
        'nobody': open_as(nobody_pw.pw_uid, nobody_pw.pw_gid, [], both_checks),
        'way-system-agent-default': open_as(sysag_pw.pw_uid, sysag_pw.pw_gid, [], both_checks,
                                            init_user='way-system-agent'),
    }

    report = {
        'ok': True,
        'eacces': errno.EACCES,
        'devices': devices,
        'group': group_info,
        'listed': listed,
        'unlisted': unlisted,
    }
    write_json_atomic(RUN_DIR / 'table.json', report)
    return report


def handle(command):
    if command == 'watch-user-worker':
        threading.Thread(target=watch_user_worker, daemon=True).start()
        return {'ok': True, 'watching': True}
    if command == 'trigger-system-fault':
        return trigger_system_fault()
    if command == 'restore-harmless':
        return restore_harmless()
    if command == 'walk-table':
        return walk_table()
    return {'ok': False, 'error': 'unknown command'}


def main():
    RUN_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(RUN_DIR, 0o755)
    SOCK_PATH.unlink(missing_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCK_PATH))
    os.chmod(SOCK_PATH, 0o666)
    srv.listen(4)
    while True:
        conn, _ = srv.accept()
        with conn:
            cred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, 12)
            _pid, uid, _gid = struct.unpack('3i', cred)
            if uid not in (0, 1000):
                conn.sendall(b'{"ok":false,"error":"refused"}\n')
                continue
            data = conn.recv(64).decode(errors='replace').strip()
            try:
                reply = handle(data)
            except BaseException as exc:  # noqa: BLE001
                reply = {'ok': False, 'error': repr(exc)}
            conn.sendall((json.dumps(reply) + '\n').encode())


if __name__ == '__main__':
    main()
