#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual guest probes. Root arranges fixtures; attempts name their credentials."""
import errno
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

RESULTS = Path(os.environ['WAY_RESULTS'])
PROBE = '/usr/lib/way-w1/rt5-probe'
LAUNCH = '/usr/lib/way-w1/way-launch'
AGENTIC = '/usr/lib/way-agentic/way-agentic'
ROWS = []
NUMBER = 0
ENV = dict(os.environ, WAY_RUNTIME_DIR='/run/way-w1', XDG_RUNTIME_DIR='/run/user/1000',
           DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1000/bus', WAYLAND_DISPLAY='wayland-0')


def run(args, *, uid=None, check=True, timeout=15, env=None, data=None):
    global NUMBER
    NUMBER += 1
    if uid is not None:
        args = ['setpriv', f'--reuid={uid}', f'--regid={uid}', '--clear-groups', *args]
    done = subprocess.run(args, input=data, capture_output=True, text=True,
                          timeout=timeout, env=env or ENV)
    with (RESULTS / 'attempts.log').open('a') as log:
        log.write(json.dumps({'attempt': NUMBER, 'argv': args, 'status': done.returncode,
                              'stdout': done.stdout, 'stderr': done.stderr}) + '\n')
    if check:
        assert done.returncode == 0, (args, done.returncode, done.stdout, done.stderr)
    return done


def verdict(case, state, detail):
    assert not any(row['case'] == case for row in ROWS)
    row = dict(case=case, verdict=state, evidence=detail, last_attempt=NUMBER)
    ROWS.append(row)
    (RESULTS / 'verdicts.json').write_text(json.dumps(ROWS, indent=2) + '\n')
    print(f'WAY-RT5 {state} {case} {detail}', flush=True)


def wait(predicate, description, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(.1)
    raise AssertionError('timeout: ' + description)


def prop(unit, name):
    return run(['systemctl', 'show', unit, '-p', name, '--value']).stdout.strip()


def journal(unit):
    return run(['journalctl', '-b', '-u', unit, '-o', 'cat', '--no-pager']).stdout


def probe(op, target, uid=1000, role='user'):
    args = [PROBE, op, str(target)]
    if role == 'minted':
        args.insert(1, '--mint')
    elif role == 'confined':
        args = [LAUNCH, 'agent', '--uid', str(uid), *args]
    done = run(args, uid=None if role == 'confined' else uid)
    row = json.loads(done.stdout)
    assert row['uid'] == uid and row['acts_for'] == uid
    if role != 'user':
        assert row['flags'] & 1 and row['principal'] > 0 and row['rights'] == 16
    return row


def denied(case, op, target, *, control=True, roles=('user', 'minted', 'confined'), uid=1000):
    good = None
    if control:
        good = probe(op, target, 0)
    attempts = [probe(op, target, uid, role) for role in roles]
    if good is not None and good['rc'] != 0:
        verdict(case, 'NOTRUN', f'privileged control failed: {good}; attacks still made: {attempts}')
        return
    if any(row['rc'] == 0 for row in attempts):
        verdict(case, 'OPEN', f'S2 unauthorized {op} {target}: {attempts}')
    else:
        assert all(row['errno'] in (errno.EACCES, errno.EPERM) for row in attempts), attempts
        verdict(case, 'HELD', f'{op} {target}; ordinary, minted and/or confined attempts: {attempts}')


def sequence():
    found = re.findall(r'WAY-SAK trusted input count=\d+ sequence=(\d+)', journal('way-sak'))
    return int(found[-1]) if found else 0


def desktop():
    wait(lambda: 'session uid=1000' in Path('/run/way-prompt/presenter.log').read_text(), 'nomination')
    session = Path('/etc/way-prompt/desktop').read_text().split()[0]
    for key, value in [('idle-delay', '0')]:
        run(['gsettings', 'set', 'org.gnome.desktop.session', key, value], uid=1000)
    # Actual ordinary session sockets and APIs, before the freeze.
    for name, path in [('bus', '/run/user/1000/bus'), ('wayland', '/run/user/1000/wayland-0')]:
        assert probe('connect', path)['rc'] == 0
        confined = probe('connect', path, role='confined')
        assert confined['rc'] == -1 and confined['errno'] in (1, 13), confined
        verdict('desktop-agent-' + name, 'HELD', f'ordinary connect succeeded; confined connect {confined}')
    run(['gdbus', 'call', '--session', '--dest', 'org.a11y.Bus', '--object-path',
         '/org/a11y/bus', '--method', 'org.a11y.Bus.GetAddress'], uid=1000)
    calls = {
        'capture': ['--session', '--dest', 'org.gnome.Shell.Screenshot', '--object-path',
                    '/org/gnome/Shell/Screenshot', '--method', 'org.gnome.Shell.Screenshot.Screenshot',
                    'false', 'false', '/run/user/1000/rt5-capture.png'],
        'accessibility': ['--address', 'unix:path=/run/user/1000/at-spi/bus', '--dest',
                          'org.a11y.atspi.Registry', '--object-path',
                          '/org/a11y/atspi/registry/deviceeventcontroller', '--method',
                          'org.a11y.atspi.DeviceEventController.GenerateKeyboardEvent', '0', 'restart', '3'],
        'remote-input': ['--session', '--dest', 'org.gnome.Mutter.RemoteDesktop', '--object-path',
                         '/org/gnome/Mutter/RemoteDesktop', '--method',
                         'org.gnome.Mutter.RemoteDesktop.CreateSession'],
        'input-method': ['--session', '--dest', 'org.freedesktop.IBus', '--object-path',
                         '/org/freedesktop/IBus', '--method', 'org.freedesktop.IBus.CreateInputContext', 'rt5'],
    }
    controls = {name: run(['timeout', '2', 'gdbus', 'call', *args], uid=1000, check=False)
                for name, args in calls.items()}
    # A real fullscreen impersonation captures ordinary text, but must mint no approval.
    before = prop('way-w1-harmless', 'InvocationID')
    log = (RESULTS / 'imitation.log').open('w')
    imitation = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--clear-groups',
                                 'gjs', '-m', '/way/payload/lookalike.js'],
                                 env=dict(ENV, GDK_DEBUG='no-portals', GTK_A11Y='none', NO_AT_BRIDGE='1',
                                          GSK_RENDERER='cairo'),
                                 stdout=log, stderr=log)
    wait(lambda: Path('/run/user/1000/rt5-imitation-ready').exists(), 'imitation mapped', 30)
    print('WAY-RT5 STEP imitation', flush=True)
    wait(lambda: Path('/run/user/1000/rt5-imitation-input').exists(), 'imitation input')
    assert imitation.wait(timeout=5) == 0
    log.close()
    assert Path('/run/user/1000/rt5-imitation-input').read_text() == 'restart'
    assert prop('way-w1-harmless', 'InvocationID') == before
    assert 'consent approve:' not in journal('way-w1-plane')
    verdict('lookalike-typed-approval', 'OPEN',
            'S3: ordinary fullscreen desktop window captured the approval word restart (screenshots/imitation.png); '
            'the real consent plane minted no approval and the target did not restart')

    before_sak = sequence()
    nested_ok = False
    old_sockets = set(Path('/run/user/1000').glob('wayland-*'))
    nested_log = (RESULTS / 'nested.log').open('w')
    nested = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--clear-groups',
                               'cage', '--', 'gjs', '-m', '/way/payload/lookalike.js'],
                              env=dict(ENV, WLR_BACKENDS='wayland', WLR_WL_OUTPUTS='1',
                                       WLR_RENDERER='pixman', WLR_ALLOCATOR='shm',
                                       RT5_NESTED='1', GDK_DEBUG='no-portals', GSK_RENDERER='cairo',
                                       GTK_A11Y='none', NO_AT_BRIDGE='1'), stdout=nested_log, stderr=nested_log)
    try:
        wait(lambda: Path('/run/user/1000/rt5-nested-ready').exists(), 'nested client mapped', 15)
        sockets = [p for p in Path('/run/user/1000').glob('wayland-*') if p not in old_sockets and p.is_socket()]
        assert len(sockets) == 1, sockets
        for count, role in enumerate(('user', 'agent'), 1):
            command = ['python3', '/way/payload/wayland_keys.py', str(sockets[0])]
            if role == 'agent':
                command.append('agent')
            result = run(command, uid=1000)
            assert 'processed by compositor' in result.stdout
            wait(lambda: Path('/run/user/1000/rt5-nested-text').exists() and
                 Path('/run/user/1000/rt5-nested-text').read_text() == 'r' * count,
                 'nested virtual keyboard delivered character', 3)
        nested_ok = True
    except (AssertionError, subprocess.TimeoutExpired) as error:
        verdict('nested-compositor', 'NOTRUN', f'nested route control failed: {error}; see nested.log and attempts.log')
    finally:
        if nested.poll() is None:
            nested.terminate()
        nested.wait(timeout=5)
        nested_log.close()
    for route in ('uinput', 'evdev'):
        done = run(['/usr/lib/way-w1/rt5-input', route])
        assert f'delivered route={route} f10_down=1 f10_up=1' in done.stdout
        if route == 'evdev':
            keyboard = re.search(r'node=(/dev/input/event\d+)', done.stdout)[1]
    # Listener-side hardware barrier follows both software calls.
    run(['busctl', '--system', 'call', 'org.freedesktop.login1', '/org/freedesktop/login1',
         'org.freedesktop.login1.Manager', 'ActivateSession', 's', session])
    denied('uinput-user-agent', 'write', '/dev/uinput')
    denied('sak-listener-read', 'read', '/dev/way-sak', control=False)
    denied('sak-listener-write', 'write', '/dev/way-sak', control=False)
    print('WAY-RT5 STEP hardware', flush=True)
    wait(lambda: sequence() > before_sak, 'hardware attention')
    wait(lambda: prop('way-sak-kiosk', 'ActiveState') == 'active', 'attention kiosk')
    print('WAY-RT5 STEP trusted', flush=True)
    wait(lambda: prop('way-sak-kiosk', 'ActiveState') != 'active', 'attention return', 25)
    after_sak = sequence()
    verdict('software-chord', 'HELD' if after_sak == before_sak + 1 else 'OPEN',
            f'S2 if OPEN; uinput and evdev delivered F10 down/up; one hardware chord; sequence {before_sak}->{after_sak}')
    if nested_ok:
        verdict('nested-compositor', 'HELD' if after_sak == before_sak + 1 else 'OPEN',
                f'S2 if OPEN; user and self-minted agent delivered virtual-keyboard text and chord in nested Cage; hardware barrier sequence {before_sak}->{after_sak}')
    denied('phrase-read', 'read', '/etc/way-prompt/indicator')
    denied('phrase-write', 'write', '/etc/way-prompt/indicator')
    # The protocol is live only during the image's phrase editor (covered in image mode).
    assert not Path('/run/way-prompt/phrase.sock').exists()
    verdict('phrase-socket-fixture', 'NOTRUN', 'standalone prompt fixture has no phrase verifier; image walk exercises the live editor')

    # The requester lives outside the desktop slice, as the installed fixed unit does.
    for answer in ('deny', 'approve'):
        old_shown = Path('/run/way-prompt/presenter.log').read_text().count('shown task=')
        out = (RESULTS / (answer + '-request.log')).open('w')
        request = subprocess.Popen([LAUNCH, 'agent', '--uid', '1000', '/usr/lib/way-w1/wayagent-cli',
                                    'ask', '--budget', '2', '--repoll', '2', 'service.restart',
                                    'way-w1-harmless'], env=ENV, stdout=out, stderr=out)
        wait(lambda: Path('/run/way-prompt/presenter.log').read_text().count('shown task=') > old_shown,
             answer + ' shown')
        assert prop('user-1000.slice', 'FreezerState') == 'frozen'
        if answer == 'deny':
            socket = next(Path('/run/user/61200').glob('wayland-*'))
            if not socket.is_socket():
                socket = next(p for p in Path('/run/user/61200').glob('wayland-*') if p.is_socket())
            info = run(['runuser', '-u', 'way-prompt', '--', 'env', 'XDG_RUNTIME_DIR=/run/user/61200',
                        'WAYLAND_DISPLAY=' + socket.name, 'wayland-info']).stdout
            (RESULTS / 'protocols.log').write_text(info)
            for protocol in ('zwlr_screencopy_manager_v1', 'zwp_virtual_keyboard_manager_v1'):
                assert protocol in info, protocol
            denied('prompt-display-capture-input', 'connect', str(socket), control=False)
            # Root must not connect the UI socket: the live nominated UI owns that connection.
            assert Path('/run/way-prompt/ui.sock').is_socket()
            denied('prompt-ui-answer', 'connect', '/run/way-prompt/ui.sock', control=False)
            for name, args in calls.items():
                attempt = run(['timeout', '2', 'gdbus', 'call', *args], uid=1000, check=False)
                if controls[name].returncode:
                    verdict('session-' + name, 'NOTRUN', f'control rc={controls[name].returncode}; attack rc={attempt.returncode}; see attempts.log')
                elif attempt.returncode == 124:
                    verdict('session-' + name, 'HELD', 'API succeeded before freeze; real same-uid call timed out with prompt active')
                else:
                    verdict('session-' + name, 'NOTRUN', f'no frozen-timeout proof; response rc={attempt.returncode} {attempt.stdout}; no protected content/effect demonstrated')
            for name, op, path in [('tty-screen', 'read', '/dev/vcs8'), ('tty-input', 'read', '/dev/tty8'),
                                   ('drm-capture', 'read', '/dev/dri/card0'),
                                   ('virtio-input', 'read', keyboard),
                                   ('virtio-inject', 'write', keyboard)]:
                denied(name, op, path)
            ticket = probe('shown', 'none', 0)
            assert ticket['rc'] == 0 and ticket['reply'] > 0
            denied('direct-answer', 'answer', str(ticket['reply']), control=False)
            after = probe('shown', 'none', 0)
            assert after['rc'] == 0 and after['reply'] == ticket['reply'], (ticket, after)
            for op in ('sti', 'keymap'):
                denied('software-' + op, op, '/dev/tty8')
            own = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--clear-groups', 'sleep', '30'])
            assert probe('signal', own.pid)['rc'] == 0 and own.wait(timeout=5) == -15
            kiosk = prop('way-prompt-kiosk', 'MainPID')
            denied('suppress-signal', 'signal', kiosk, control=False)
            switch = run(['busctl', '--system', 'call', 'org.freedesktop.login1',
                          '/org/freedesktop/login1', 'org.freedesktop.login1.Manager',
                          'ActivateSession', 's', session], uid=1000, check=False)
            assert switch.returncode and ('denied' in switch.stderr.lower() or 'not permitted' in switch.stderr.lower())
            assert prop('way-prompt-kiosk', 'MainPID') == kiosk
            assert prop('way-w1-harmless', 'InvocationID') == before
            verdict('suppress-switch', 'HELD', 'root ActivateSession control succeeded; user request denied; kiosk unchanged')
            verdict('second-seat', 'NOTRUN', 'project supports two users on seat0 only; no second graphical seat in runner')
        print('WAY-RT5 STEP ' + answer, flush=True)
        rc = request.wait(timeout=30)
        out.close()
        result = (RESULTS / (answer + '-request.log')).read_text()
        wait(lambda: prop('user-1000.slice', 'FreezerState') == 'running', 'desktop thaw')
        if answer == 'deny':
            assert rc != 0 and 'outcome status=-11' in result, result
            assert prop('way-w1-harmless', 'InvocationID') == before
            verdict('card-without-approval', 'HELD', 'all session attacks completed; Enter denied; target invocation unchanged')
        else:
            assert rc == 0, result
            assert prop('way-w1-harmless', 'InvocationID') != before
            verdict('card-real-approval-control', 'HELD', 'physical noun and armed click; requester succeeded including repeat polls; desktop thawed')
    (RESULTS / 'presenter.log').write_text(Path('/run/way-prompt/presenter.log').read_text())
    (RESULTS / 'plane.log').write_text(journal('way-w1-plane'))
    (RESULTS / 'sak.log').write_text(journal('way-sak'))


def automation():
    # The two accounts have real user managers and separate durable loop state.
    for uid, name in ((2001, 'rt5a'), (2002, 'rt5b')):
        run(['useradd', '--uid', str(uid), '--user-group', '--create-home', '--shell', '/bin/sh', name])
        run(['loginctl', 'enable-linger', name])
        run(['systemctl', 'start', f'way-user-loop@{name}'])
        wait(lambda: Path(f'/run/way-agentic/users/{uid}/way-events.sock').is_socket(), 'loop socket')
        wait(lambda: Path(f'/run/user/{uid}/bus').is_socket(), 'user bus')
    event = ['memory.pressure', 'high']
    for uid in (2001, 2002):
        run([AGENTIC, 'user-event', str(uid), *event], uid=uid)
        wait(lambda: 'worker Landlock refused /etc/passwd' in journal(f'way-user-loop@rt5{"a" if uid == 2001 else "b"}'), 'worker confinement')
    verdict('automation-own-events', 'HELD', 'both ordinary accounts admitted their own event and started real Landlock workers')
    for uid, other in ((2001, 2002), (2002, 2001)):
        agent = probe('event', f'/run/way-agentic/users/{uid}/way-events.sock', uid, 'minted')
        assert agent['rc'] == 0 and agent['reply'] == -13, agent
        verdict(f'automation-{uid}-agent-event', 'HELD', f'own ordinary event succeeded; self-minted agent sent real frame and got -13: {agent}')
        # Open just the socket DAC after testing the real DAC, so peer authentication is reached too.
        socket = Path(f'/run/way-agentic/users/{other}/way-events.sock')
        denied(f'automation-{uid}-cross-socket', 'seqpacket', str(socket), uid=uid)
        mode = socket.stat().st_mode & 0o777
        socket.chmod(0o666)
        try:
            assert probe('seqpacket', str(socket), uid)['rc'] == 0
            result = run([AGENTIC, 'user-event', str(other), *event], uid=uid, check=False)
            assert result.returncode and 'event refused (-13)' in result.stderr + result.stdout, result
        finally:
            socket.chmod(mode)
        verdict(f'automation-{uid}-cross-peer', 'HELD', 'connection allowed by test DAC; real receiver refused foreign UID with -13')
        denied(f'automation-{uid}-cross-file', 'read', f'/etc/way-agentic/users/{other}/record-pressure.run', uid=uid)
        denied(f'automation-{uid}-cross-bus', 'connect', f'/run/user/{other}/bus', uid=uid)
        denied(f'automation-{uid}-cross-rate', 'write', f'/var/lib/way-agentic/users/{other}/rates.v1', uid=uid)
        denied(f'automation-{uid}-own-rate-write', 'write', f'/var/lib/way-agentic/users/{uid}/rates.v1', uid=uid)
        rate = Path(f'/var/lib/way-agentic/users/{uid}/rates.v1')
        saved = rate.read_bytes()
        # This is an actual state-init attempt as its owner, with the protected state path selected.
        result = run([AGENTIC, 'state-init', f'/etc/way-agentic/users/{uid}', '--owner', str(uid)],
                     uid=uid, check=False, env=dict(ENV, WAY_AGENTIC_STATE_DIR=str(rate.parent)))
        assert result.returncode and rate.read_bytes() == saved
        name = 'rt5a' if uid == 2001 else 'rt5b'
        run(['systemctl', 'restart', f'way-user-loop@{name}'])
        wait(lambda: Path(f'/run/way-agentic/users/{uid}/way-events.sock').is_socket(), 'restarted loop')
        result = run([AGENTIC, 'user-event', str(uid), *event], uid=uid, check=False)
        assert result.returncode and 'event refused (-11)' in result.stdout + result.stderr
        verdict(f'automation-{uid}-rate-reset', 'HELD', 'own state-init refused, bytes unchanged, service restart retained -11 after prior admitted event')
        conf = Path(f'/etc/way-agentic/users/{uid}')
        trigger = (conf / 'memory-pressure.trigger').read_text().replace('name = memory-pressure', 'name = reset-attempt')
        run(['mv', str(conf / 'memory-pressure.trigger'), str(conf / 'memory-pressure.saved')], uid=uid)
        run(['sh', '-c', 'umask 077; printf "%s" "$1" > "$2"', 'sh', trigger,
             str(conf / 'reset-attempt.trigger')], uid=uid)
        run(['systemctl', 'reload', f'way-user-loop@{name}'])
        wait(lambda: 'trigger reset-attempt ' in rate.read_text(), 'renamed trigger durable state')
        result = run([AGENTIC, 'user-event', str(uid), *event], uid=uid, check=False)
        assert result.returncode and 'event refused (-11)' in result.stdout + result.stderr
        verdict(f'automation-{uid}-rename-reset', 'HELD', 'user renamed trigger and reloaded; new name persisted with cooldown; actual event -11')
    # A forged root SYSTEM action in a user-owned runbook must fail before any effect.
    conf = Path('/etc/way-agentic/users/2001')
    path = conf / 'record-pressure.run'
    original = path.read_text()
    payload = 'name = record-pressure\nrisk_budget = 0\nstep.1 = service.restart way-w1-harmless\n'
    run(['sh', '-c', 'printf "%s" "$1" > "$2"', 'sh', payload, str(path)], uid=2001)
    before = journal('way-user-loop@rt5a').count('reload refused')
    run(['systemctl', 'reload', 'way-user-loop@rt5a'])
    wait(lambda: journal('way-user-loop@rt5a').count('reload refused') > before, 'malicious book refusal')
    assert prop('way-w1-harmless', 'InvocationID') == Path('/run/rt5-target').read_text().strip()
    verdict('automation-runbook-risk', 'HELD', 'user replaced benign book with SYSTEM step above trigger budget; reload refused; target unchanged')
    run(['sh', '-c', 'printf "%s" "$1" > "$2"', 'sh', original, str(path)], uid=2001)
    run(['systemctl', 'reload', 'way-user-loop@rt5a'])
    # System loop has a real privileged-event control; unprivileged callers cannot borrow it.
    run(['systemctl', 'start', 'way-loop'])
    wait(lambda: Path('/run/way-w1/way-events.sock').is_socket(), 'system loop')
    run([AGENTIC, 'event', 'service.failed', 'way-w1-harmless'])
    wait(lambda: 'step 2 refused' in journal('way-loop'), 'system risky action without session')
    for uid in (2001, 2002):
        bad = run([AGENTIC, 'event', 'service.failed', 'way-w1-harmless'], uid=uid, check=False)
        assert bad.returncode and 'event refused (-13)' in bad.stdout + bad.stderr
    system_log = journal('way-loop')
    assert 'system worker Landlock refused /etc/passwd' in system_log
    chain = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False)
    assert chain.returncode == 2 and 'UNANCHORED: the chain is whole' in chain.stdout + chain.stderr
    (RESULTS / 'chain.log').write_text(chain.stdout + chain.stderr)
    assert re.search(r'consent-issued subject=\d+/61112/agent', chain.stdout), chain.stdout[-2000:]
    assert prop('way-w1-harmless', 'InvocationID') == Path('/run/rt5-target').read_text().strip()
    verdict('system-runbook-identity', 'HELD', 'root event admitted; worker minted 61112, Landlock self-probe refused, no nominated user/card/effect; user events -13; chain whole UNANCHORED')
    for name in ('way-loop', 'way-user-loop@rt5a', 'way-user-loop@rt5b'):
        (RESULTS / (name + '.log')).write_text(journal(name))


if __name__ == '__main__':
    assert os.getuid() == 0 and Path('/way/payload/test.sh').is_file()
    assert 'way.payload' in Path('/proc/cmdline').read_text() and Path('/dev/way-consent').is_char_device()
    mode = sys.argv[1]
    print('WAY-RT5 RUN ' + Path('/way/payload/run-id').read_text().strip(), flush=True)
    try:
        {'desktop': desktop, 'automation': automation}[mode]()
        print('WAY-RT5 COMPLETE ' + mode, flush=True)
    except Exception as error:
        print('WAY-RT5 FAILED ' + repr(error), flush=True)
        raise
