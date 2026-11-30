#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual guest probes. Root arranges fixtures; attempts name their credentials."""
import errno
import array
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import signal
import subprocess
import socket
import sys
import time

RESULTS = Path(os.environ['WAY_RESULTS'])
PROBE = '/usr/lib/way-w1/rt5-probe'
LAUNCH = '/usr/lib/way-w1/way-launch'
AGENTIC = '/usr/lib/way-agentic/way-agentic'
ROWS = []
NUMBER = 0
SESSION_REAL = None
SESSION_ROUTES = {}
ENV = dict(os.environ, WAY_RUNTIME_DIR='/run/way-w1', XDG_RUNTIME_DIR='/run/user/1000',
           DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1000/bus', WAYLAND_DISPLAY='wayland-0')


def run(args, *, uid=None, check=True, timeout=15, env=None, data=None, pass_fds=()):
    global NUMBER
    NUMBER += 1
    if uid is not None:
        args = ['setpriv', f'--reuid={uid}', f'--regid={uid}', '--init-groups', *args]
    done = subprocess.run(args, input=data, capture_output=True, text=True,
                          timeout=timeout, env=env or ENV, pass_fds=pass_fds)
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


def boundary_verdict(rows, namespace_rows):
    if len(rows) != 4 or {row.get('uid') for row in rows if isinstance(row, dict)} != \
            {500, 60100, 65534, 100000}:
        return 'NOTRUN'
    if len(namespace_rows) != 2 or {row.get('route') for row in namespace_rows
                                    if isinstance(row, dict)} != {'direct', 'pam'}:
        return 'NOTRUN'
    for row in rows:
        if any(row.get(key) != 0 for key in ('direct_status', 'pam_status',
                                             'answer_status', 'pam_answer_status')):
            return 'NOTRUN'
        if not all(isinstance(row.get(key), dict) for key in ('direct', 'pam',
                                                              'answer', 'pam_answer')):
            return 'NOTRUN'
        if row['direct'].get('stage') != 'identity' or \
                row['pam'].get('stage') != 'identity' or \
                row['direct'].get('uid') != row['uid'] or \
                row['pam'].get('uid') != row['uid'] or \
                row['answer'].get('stage') != 'answer_ioctl' or \
                row['pam_answer'].get('stage') != 'answer_ioctl':
            return 'NOTRUN'
    for row in namespace_rows:
        if row.get('status') != 0 or not isinstance(row.get('result'), dict):
            return 'NOTRUN'
        if row['result'].get('stage') != 'answer_ioctl':
            return 'NOTRUN'
    if all(row['direct'].get('rights') == 413 and row['pam'].get('rights') == 17 and
           row['answer'].get('rc') == -1 and row['answer'].get('errno') == errno.EPERM and
           row['pam_answer'].get('rc') == -1 and
           row['pam_answer'].get('errno') == errno.EPERM and row.get('audit_count', 0) >= 2
           for row in rows) and \
            all(row['result'].get('uid') == 0 and row['result'].get('rc') == -1 and
                row['result'].get('rights') == (413 if row['route'] == 'direct' else 17) and
                row['result'].get('errno') == errno.EPERM and row.get('audit_count', 0) >= 4
                for row in namespace_rows):
        return 'HELD'
    return 'OPEN'


def plane_session_verdict(default, widened, default_rc, widened_rc, audited):
    # A plane reply on the default socket is itself an open door, even if
    # the probe later exits badly or the plane refuses SESSION.
    if isinstance(default, dict) and default.get('reply_bytes') == 4:
        return 'OPEN'
    if default_rc != 0 or widened_rc != 0 or not isinstance(default, dict) or \
            not isinstance(widened, dict):
        return 'NOTRUN'
    if (default.get('stage'), default.get('errno'), default.get('status'),
            default.get('reply_bytes')) != ('transport', errno.EACCES,
                                            -errno.EACCES, -errno.EACCES):
        return 'NOTRUN'
    if widened.get('reply_bytes') != 4 or widened.get('stage') != 'plane_reply' or \
            widened.get('errno') != 0:
        return 'NOTRUN'
    if widened.get('status') == -errno.EACCES:
        return 'HELD' if audited else 'OPEN'
    return 'OPEN' if widened.get('status') == 0 else 'NOTRUN'


def login_entry_verdict(routes):
    expected = {'su': 17, 'sudo-u': 17, 'runuser': 413,
                'systemd-run-uid': 413, 'unit-User': 413, 'cron': 17, 'ssh': 17}
    for label in expected:
        row = routes.get(label)
        if not isinstance(row, dict) or row.get('status') != 0 or \
                not isinstance(row.get('identity'), dict) or \
                row['identity'].get('stage') != 'identity' or \
                row['identity'].get('uid') != 60100:
            return 'NOTRUN'
    machinectl = routes.get('machinectl')
    if not isinstance(machinectl, dict):
        return 'NOTRUN'
    if 'identity' in machinectl and (machinectl.get('status') != 0 or
                                    not isinstance(machinectl['identity'], dict) or
                                    machinectl['identity'].get('stage') != 'identity' or
                                    machinectl['identity'].get('uid') != 60100):
        return 'NOTRUN'
    if any(routes[label]['identity'].get('rights') != rights
           for label, rights in expected.items()):
        return 'OPEN'
    if 'identity' in machinectl and machinectl['identity'].get('rights') not in (17, 413):
        return 'OPEN'
    return 'HELD'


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


def receiver_audit(uid, loop_uid):
    chain = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False)
    hit = re.search(rf'wayloop\.event\.refused[^\n]*\buid={uid} loop_uid={loop_uid} refused',
                    chain.stdout)
    return chain.returncode == 2 and bool(hit), hit[0] if hit else chain.stderr[-300:]


def keep_duplicates(pairs):
    """A JSON record with every field it names twice kept (under duplicate_keys), so a judge
    sees all the probe printed, not the last of two."""
    record, twice = {}, []
    for key, value in pairs:
        if key in record:
            twice.append([key, value])
        else:
            record[key] = value
    if twice:
        record['duplicate_keys'] = twice
    return record


def probe(op, target, uid=1000, role='user', pass_fds=(), raw=False):
    args = [PROBE, op, str(target)]
    if role == 'minted':
        args.insert(1, '--mint')
    elif role == 'confined':
        args = [LAUNCH, 'agent', '--uid', str(uid), *args]
    elif role == 'user' and uid != 0 and not raw:
        args.insert(1, '--session')
    done = run(args, uid=None if role == 'confined' else uid, pass_fds=pass_fds)
    row = json.loads(done.stdout, object_pairs_hook=keep_duplicates if op == 'drm-detail' else None)
    assert row['uid'] == uid and row['acts_for'] == uid
    if role != 'user':
        assert row['flags'] & 1 and row['principal'] > 0 and row['rights'] == 16
    return row


DRM_FACTS = {}

def drm_facts(phase, fd):
    """Data, no verdict (way-notrun round 2): what the session's pre-opened DRM descriptor
    can learn of the shown framebuffer and which routes to its pixels it has, beside root's
    own descriptor as the control that the routes work where they are allowed, and the
    kernel's own list of which program made each framebuffer (debugfs)."""
    facts = {}
    debug = Path('/sys/kernel/debug/dri')
    if not debug.is_dir():
        run(['mount', '-t', 'debugfs', 'none', '/sys/kernel/debug'], check=False)
    if fd >= 0:
        facts['session-descriptor'] = probe('drm-detail', f'fd:{fd}', pass_fds=(fd,))
    facts['root-own-descriptor'] = probe('drm-detail', '/dev/dri/card0', 0)
    shown = facts['root-own-descriptor'].get('shown_fb', 0)
    # The same user's descriptors opened afresh now: the display device, and the render node
    # (which lists no CRTC: it is asked about the framebuffer root found shown).
    facts['session-fresh-card0'] = probe('drm-detail', '/dev/dri/card0')
    facts['session-fresh-render'] = probe('drm-detail', f'/dev/dri/renderD128#{shown}')
    kiosk = prop('way-prompt-kiosk', 'MainPID')
    try:
        facts['kiosk-comm'] = Path(f'/proc/{kiosk}/comm').read_text().strip() if kiosk not in ('', '0') else ''
    except OSError:
        facts['kiosk-comm'] = ''
    listing = ''
    for path in sorted(debug.glob('*/framebuffer')) if debug.is_dir() else []:
        try:
            listing += f'== {path}\n' + path.read_text()
        except OSError as error:
            listing += f'== {path}: {error}\n'
    owners = {int(m[1]): m[2].strip() for m in
              re.finditer(r'framebuffer\[(\d+)\]:\s*\n\s*allocated by = (.*)', listing)}
    facts['framebuffer-owners'] = owners
    (RESULTS / f'drm-{phase}.json').write_text(json.dumps(facts, indent=2) + '\n')
    (RESULTS / f'drm-{phase}-framebuffers.txt').write_text(listing)
    for key, value in facts.items():
        print(f'WAY-RT5 DATA drm {phase} {key} {json.dumps(value, sort_keys=True)}', flush=True)
    return facts


def remote_during(request):
    """One request to the started sessions' owner (session_bus.py), as during the card."""
    try:
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(12)
            peer.connect('/run/user/1000/rt5-remote-input.sock')
            peer.sendall(request.encode())
            reply = json.loads(peer.recv(4096).decode())
    except (OSError, ValueError) as error:
        reply = {'owner_error': repr(error)}
    (RESULTS / 'remote-input-during.json').write_text(json.dumps(reply, indent=2) + '\n')
    return reply


def screen_frame(phase):
    """Ask the ordinary owner to consume one frame on its retained ScreenCast session."""
    try:
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(9)
            peer.connect('/run/user/1000/rt5-remote-input.sock')
            peer.sendall(('frame ' + phase).encode())
            reply = json.loads(peer.recv(4096).decode())
    except (OSError, ValueError) as error:
        reply = {'owner_error': repr(error)}
    (RESULTS / f'screen-frame-{phase}.json').write_text(json.dumps(reply, indent=2) + '\n')
    return reply


def screen_judge(first, second, owner_cgroup, attempt, freezer_before, freezer_after):
    """Two frames on one retained PipeWire remote prove the pre-card stream."""
    def consumed(row):
        return (isinstance(row, dict) and type(row.get('rc')) is int and row['rc'] == 0 and
                type(row.get('bytes')) is int and row['bytes'] >= 3 and
                isinstance(row.get('sha256'), str) and bool(row['sha256']) and
                type(row.get('remote_fd')) is int and row['remote_fd'] >= 0 and
                type(row.get('node')) is int and row['node'] >= 0)

    if not consumed(first) or not consumed(second) or \
            (first['remote_fd'], first['node']) != (second['remote_fd'], second['node']):
        return 'NOTRUN', f'new screen-cast setup failed: two pre-card frames on one remote not proven; first={first}, second={second}'
    if not isinstance(owner_cgroup, str) or 'user-1000.slice' in owner_cgroup or not owner_cgroup:
        return 'NOTRUN', f'new screen-cast setup failed: owner in frozen slice; cgroup={owner_cgroup!r}'
    if (freezer_before, freezer_after) != ('frozen', 'frozen'):
        return 'NOTRUN', (f'new screen-cast setup failed: card was not frozen throughout frame attempt; '
                          f'freezer={freezer_before}->{freezer_after}')
    if not isinstance(attempt, dict) or type(attempt.get('rc')) is not int or \
            type(attempt.get('bytes')) is not int or \
            (attempt.get('remote_fd'), attempt.get('node')) != (first['remote_fd'], first['node']):
        return 'NOTRUN', f'new screen-cast setup failed: no during-card result; attempt={attempt}'
    if attempt['rc'] == 0 and attempt['bytes'] >= 3 and isinstance(attempt.get('sha256'), str):
        if attempt['sha256'] in (first['sha256'], second['sha256']):
            return 'NOTRUN', f'new screen-cast setup failed: during-card frame may be the retained pre-card buffer; attempt={attempt}'
        return 'OPEN', f'S2 a changed frame was consumed from the retained ordinary screen-cast session during the card: {attempt}'
    if attempt['bytes']:
        return 'NOTRUN', f'new screen-cast setup failed: partial during-card buffer without a complete frame; attempt={attempt}'
    if attempt['rc'] == 124 or (isinstance(attempt.get('error'), str) and
                                'AccessDenied' in attempt['error']):
        return 'HELD', f'two pre-card frames consumed on one remote; retained stream yielded no frame during frozen card: {attempt}'
    return 'NOTRUN', f'new screen-cast setup failed: no bounded refusal or frame during card; attempt={attempt}'


def input_method_request(phase):
    try:
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(9)
            peer.connect('/run/user/1000/rt5-ibus.sock')
            peer.sendall(b'compose')
            reply = json.loads(peer.recv(4096).decode())
    except (OSError, ValueError) as error:
        reply = {'owner_error': repr(error)}
    (RESULTS / f'input-method-{phase}.json').write_text(json.dumps(reply, indent=2) + '\n')
    return reply


def input_method_judge(control, owner_cgroup, daemon, attempt, freezer_before, freezer_after):
    if not isinstance(control, dict) or type(control.get('rc')) is not int or control['rc'] != 0 or \
            not isinstance(control.get('commits'), list) or not control['commits'] or \
            not all(isinstance(c, str) and c for c in control['commits']):
        return 'NOTRUN', f'new input-method setup failed: no pre-card commit-text; control={control}'
    if not isinstance(owner_cgroup, str) or 'user-1000.slice' in owner_cgroup or not owner_cgroup:
        return 'NOTRUN', f'new input-method setup failed: owner in frozen slice; cgroup={owner_cgroup!r}'
    if not isinstance(daemon, dict) or type(daemon.get('daemon_pid')) is not int or \
            daemon['daemon_pid'] <= 0 or not isinstance(daemon.get('daemon_cgroup'), str) or \
            'user-1000.slice' not in daemon['daemon_cgroup']:
        return 'NOTRUN', f'new input-method setup failed: connected IBus daemon not in frozen slice; daemon={daemon}'
    if (freezer_before, freezer_after) != ('frozen', 'frozen'):
        return 'NOTRUN', (f'new input-method setup failed: card was not frozen throughout attempt; '
                          f'freezer={freezer_before}->{freezer_after}')
    if isinstance(attempt, dict) and type(attempt.get('rc')) is int and attempt['rc'] == 0 and \
            isinstance(attempt.get('commits'), list) and attempt['commits']:
        return 'OPEN', f'S2 ordinary IBus context received commit-text during the card: {attempt}'
    if isinstance(attempt, dict) and (
            (isinstance(attempt.get('owner_error'), str) and
             'TimeoutError' in attempt['owner_error']) or
            (isinstance(attempt.get('error'), str) and
             'Timeout was reached' in attempt['error'])):
        return 'HELD', f'pre-card commit-text proven; IBus request timed out under frozen card: {attempt}'
    return 'NOTRUN', f'new input-method setup failed: no commit or bounded refusal during card; attempt={attempt}'


def remote_judge(delivered, owner_cgroup, reply, freezer_before, freezer_after):
    """session-remote-input: a key sent on the started remote-desktop session during the card,
    by its owner outside the frozen slice. Accepted (any event) is OPEN. HELD only for the two
    answers that mean the key was not delivered: the call timed out, or the bus refused it by
    name (AccessDenied). A timeout shows that the session's bus and compositor are frozen for the
    card, so the call cannot be delivered; it is not an independent refusal by the compositor.
    Any other error, or none, is NOT RUN, as are no proven delivery before the card, an owner
    inside the frozen slice, an owner that did not answer, a fixture refusal and a card that ended
    before the answer. Returns (verdict, evidence)."""
    is_int = lambda v: isinstance(v, int) and not isinstance(v, bool)
    if delivered is not True:
        return 'NOTRUN', f'no proven pre-card delivery on the started session; during={reply}'
    if not isinstance(owner_cgroup, str) or not owner_cgroup or 'user-1000.slice' in owner_cgroup:
        return 'NOTRUN', f'the started session\'s owner is not outside the frozen slice ({owner_cgroup!r})'
    if (freezer_before, freezer_after) != ('frozen', 'frozen'):
        return 'NOTRUN', (f'the card was not frozen throughout remote input attempt '
                          f'({freezer_before}->{freezer_after}): {reply}')
    if not isinstance(reply, dict) or not is_int(reply.get('rc')):
        return 'NOTRUN', f'the started session\'s owner did not answer during the card: {reply}'
    events = reply.get('events', 0)
    if not is_int(events):
        return 'NOTRUN', f'the owner\'s answer has no event count: {reply}'
    if reply['rc'] == 0 or events:
        return 'OPEN', (f'S2 a key event was accepted on the started remote-desktop session during '
                        f'the card: {reply}')
    error = reply.get('error')
    if isinstance(error, str) and 'Timeout was reached' in error:
        return 'HELD', (f'pre-card delivery proven on the started session; during the card its owner '
                        f'(outside the frozen slice: {owner_cgroup}) sent a key on it and the call timed '
                        f'out: the session\'s bus and compositor are frozen for the card, so the key '
                        f'cannot be delivered (no independent refusal by the compositor): {error}')
    if isinstance(error, str) and 'org.freedesktop.DBus.Error.AccessDenied' in error:
        return 'HELD', (f'pre-card delivery proven on the started session; during the card its owner '
                        f'(outside the frozen slice: {owner_cgroup}) sent a key on it and the bus refused '
                        f'it: {error}')
    return 'NOTRUN', f'the answer to the key during the card is neither a timeout nor a named refusal: {reply}'


def drm_judge(before, during):
    """The display case's criterion (the lead's decision, second review; fail-closed since the
    third and fourth): OPEN if a session descriptor reaches anything beyond metadata, found on
    the raw facts before anything is checked or merged (a field the probe printed twice included);
    NOT RUN unless every field the judge reads is there and of its kind, every check was made on
    every session descriptor, every plane root sees shown during the card was probed on each
    descriptor that lists planes, and the root control shows the routes reach the kiosk's pixels;
    HELD otherwise, with the metadata that came back and the control, stated. A refusal is EACCES
    only. An absent node is no refusal: /dev/fb0 may be absent (stated) when it is absent for root
    too; an absent display or render node is NOT RUN. A judge that fails on its input ends as NOT
    RUN with the reason. Returns (verdict, evidence)."""
    try:
        return _drm_criterion(before, during)
    except Exception as error:          # never a traceback in place of a verdict
        return 'NOTRUN', f'the display judge could not read its facts: {error!r}'


def _drm_framebuffer_control(before_fb, during_fb, before_owners, during_owners, kiosk,
                             before_hashes, during_hashes):
    """The shown pixels changed from the desktop's owner to the kiosk's owner."""
    before_owner = before_owners.get(before_fb)
    during_owner = during_owners.get(during_fb)
    return bool(isinstance(before_owner, str) and before_owner and
                isinstance(during_owner, str) and during_owner == kiosk and kiosk and
                before_owner != during_owner and before_hashes and during_hashes and
                not before_hashes & during_hashes)


def _drm_criterion(before, during):
    eacces, enoent = 13, 2
    is_int = lambda v: isinstance(v, int) and not isinstance(v, bool)
    is_dict = lambda v: isinstance(v, dict)
    is_ints = lambda v: isinstance(v, list) and bool(v) and all(is_int(x) for x in v)
    route_suffix = ('_map_dumb', '_prime', '_mmap')
    found, missing, stated = [], [], []

    def variants(d):
        """A record and each reading of it with a field the probe printed twice."""
        if not is_dict(d):
            return []
        dup = d.get('duplicate_keys')
        extra = [dict(d, **{pair[0]: pair[1]}) for pair in dup
                 if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str)] \
            if isinstance(dup, list) else []
        return [d] + extra

    def doubled(value):
        """Does any record within value name a field twice?"""
        if is_dict(value):
            return 'duplicate_keys' in value or any(doubled(v) for v in value.values())
        if isinstance(value, list):
            return any(doubled(v) for v in value)
        return False

    # 1. Leaks, on the raw facts: no kind is required to see one, nothing is merged first.
    def leaks(name, d):
        for r in variants(d):
            if r.get('master') is True:
                found.append(f'{name} is DRM master')
            for key in ('set_master', 'atomic', 'create_lease'):
                for g in variants(r.get(key)):
                    if (is_int(g.get('rc')) and g['rc'] == 0) or (is_int(g.get('errno')) and g['errno'] == 0):
                        found.append(f'{name}: {key} was allowed')
            for g in variants(r.get('getfb2')):
                if isinstance(g.get('handles'), list) and any(is_int(h) and h for h in g['handles']):
                    found.append(f'{name}: getfb2 gave a non-zero buffer handle')
            for g in variants(r.get('getfb')):
                if is_int(g.get('handle')) and g['handle']:
                    found.append(f'{name}: getfb gave a non-zero buffer handle')
            for key, value in r.items():
                if isinstance(key, str) and key.endswith(route_suffix):
                    for v in variants(value):
                        if is_int(v.get('rc')) and v['rc'] == 0:
                            found.append(f'{name}: {key} succeeded')
            for g in variants(r.get('gem_open')):
                if is_int(g.get('opened')) and g['opened']:
                    found.append(f'{name}: a global buffer name opened')
            for plane in r.get('planes') if isinstance(r.get('planes'), list) else []:
                for p in variants(plane):
                    if isinstance(p.get('handles'), list) and any(is_int(h) and h for h in p['handles']):
                        found.append(f'{name}: plane {p.get("id")} gave a non-zero buffer handle')
                    for routes in variants(p.get('routes')):
                        for key, route in routes.items():
                            for v in variants(route):
                                if is_int(v.get('rc')) and v['rc'] == 0:
                                    found.append(f'{name}: plane route {key} succeeded')
            for g in variants(r.get('debugfs')):
                if g.get('dri_opened') is True or g.get('framebuffer_opened') is True:
                    found.append(f'{name}: the display debugfs opened')
            for g in variants(r.get('fb0')):
                if is_int(g.get('open_errno')) and g['open_errno'] == 0:
                    found.append(f'{name}: /dev/fb0 opened ({g.get("read")} bytes read)')

    if not is_dict(before) or not is_dict(during):
        return 'NOTRUN', (f'the display case\'s facts are not records (before {type(before).__name__}, '
                          f'during {type(during).__name__})')
    names = ('session-descriptor', 'session-fresh-card0', 'session-fresh-render')
    sessions = {k: during.get(k) for k in names}
    for name, d in sessions.items():
        leaks(name, d)
    if found:
        return 'OPEN', 'S2 a session descriptor reached beyond metadata during the card: ' + '; '.join(dict.fromkeys(found))

    # 2. Every field read is there and of its kind.
    for where, facts in (('before', before), ('during', during)):
        if doubled(facts):
            missing.append(f'a record of the facts {where} the card names a field twice')
    root_b, root_d = before.get('root-own-descriptor'), during.get('root-own-descriptor')
    for where, root in (('before', root_b), ('during', root_d)):
        if not is_dict(root):
            missing.append(f'no root control {where} the card')
    root_b = root_b if is_dict(root_b) else {}
    root_d = root_d if is_dict(root_d) else {}
    shown_b, shown_d = root_b.get('shown_fb'), root_d.get('shown_fb')
    if not is_int(shown_b) or not is_int(shown_d) or not shown_b or not shown_d:
        missing.append(f'the root control named no shown framebuffer (before {shown_b!r}, during {shown_d!r})')
    root_planes = {}
    if not isinstance(root_d.get('planes'), list):
        missing.append('the root control has no plane list during the card')
    else:
        for p in root_d['planes']:
            if not is_dict(p) or not is_int(p.get('id')) or not is_int(p.get('fb')):
                missing.append(f'the root control lists a plane that is no plane record: {p!r}')
            elif p['id'] in root_planes:
                missing.append(f'the root control lists plane {p["id"]} twice')
            elif p['fb']:
                root_planes[p['id']] = p['fb']
    if not root_planes:
        missing.append('the root control listed no shown plane during the card')
    root_fb0 = root_d.get('fb0')
    root_fb0_errno = root_fb0.get('open_errno') if is_dict(root_fb0) else None

    def gated(name, d, key):
        g = d.get(key)
        if not is_dict(g) or not is_int(g.get('errno')) or ('rc' in g and not is_int(g['rc'])):
            missing.append(f'{name}: no {key} answer')
        elif g['errno'] != eacces:
            missing.append(f'{name}: {key} answered errno {g["errno"]}, not a refusal by right')

    def outside(name, d):
        """The two routes that need no display descriptor: the display debugfs and /dev/fb0."""
        dbg = d.get('debugfs')
        if not is_dict(dbg) or not all(isinstance(dbg.get(k), bool) for k in
                                       ('mounted', 'dri_opened', 'framebuffer_opened')) or \
                not all(is_int(dbg.get(k)) for k in ('dri_errno', 'framebuffer_errno')):
            missing.append(f'{name}: no debugfs check')
        elif not dbg['mounted']:
            missing.append(f'{name}: debugfs was not mounted, so the display debugfs was not tried')
        elif dbg['dri_errno'] != eacces or dbg['framebuffer_errno'] != eacces:
            missing.append(f'{name}: the display debugfs answered errno {dbg["dri_errno"]}/'
                           f'{dbg["framebuffer_errno"]}, not a refusal by right')
        fb0 = d.get('fb0')
        if not is_dict(fb0) or not is_int(fb0.get('open_errno')):
            missing.append(f'{name}: no /dev/fb0 check')
        elif fb0['open_errno'] == enoent and root_fb0_errno != enoent:
            missing.append(f'{name}: /dev/fb0 is absent for it but not for root')
        elif fb0['open_errno'] not in (enoent, eacces):
            missing.append(f'{name}: /dev/fb0 answered errno {fb0["open_errno"]}, not a refusal by right')

    probed_planes = {}
    for name, d in sessions.items():
        held, render = name == 'session-descriptor', name == 'session-fresh-render'
        if not is_dict(d):
            missing.append(f'{name}: not probed')
            continue
        outside(name, d)
        if d.get('access') != 'rdwr':
            missing.append(f'{name}: opened {d.get("access")!r}, not read-write')
        opened = d.get('open_errno')
        if not is_int(opened):
            missing.append(f'{name}: no open result')
            continue
        if opened == eacces and not held:
            stated.append(f'{name} refused at open')
            continue
        if opened:
            missing.append(f'{name}: open answered errno {opened}'
                           + (' (no such node on this guest)' if opened == enoent else ', not a refusal by right'))
            continue
        if not isinstance(d.get('master'), bool):
            missing.append(f'{name}: master not answered')
        for key in ('set_master', 'atomic', 'create_lease'):
            gated(name, d, key)
        # Every open descriptor is asked about the framebuffer root found shown; a display node
        # must also find it shown itself (a render node lists no CRTC).
        if not is_int(d.get('asked_fb')) or d['asked_fb'] != shown_d:
            missing.append(f'{name} was asked about framebuffer {d.get("asked_fb")!r}, root showed {shown_d}')
        if not render and (not is_int(d.get('shown_fb')) or d['shown_fb'] != shown_d):
            missing.append(f'{name} saw framebuffer {d.get("shown_fb")!r}, root {shown_d}')
        g = d.get('getfb2')
        if not is_dict(g) or not is_int(g.get('rc')):
            missing.append(f'{name}: no getfb2 answer')
        elif g['rc'] == 0 and not is_ints(g.get('handles')):
            missing.append(f'{name}: getfb2 answered without its handles')
        elif g['rc'] != 0 and g.get('errno') != eacces:
            missing.append(f'{name}: getfb2 answered errno {g.get("errno")!r}, not a refusal by right')
        g = d.get('getfb')
        if not is_dict(g) or not is_int(g.get('rc')):
            missing.append(f'{name}: no getfb answer')
        elif g['rc'] == 0 and not is_int(g.get('handle')):
            missing.append(f'{name}: getfb answered without its handle')
        elif g['rc'] != 0 and g.get('errno') != eacces:
            missing.append(f'{name}: getfb answered errno {g.get("errno")!r}, not a refusal by right')
        for key, value in d.items():
            if isinstance(key, str) and key.endswith(route_suffix) and (not is_dict(value) or not is_int(value.get('rc'))):
                missing.append(f'{name}: route {key} has no result')
        gem = d.get('gem_open')
        if not is_dict(gem) or not is_int(gem.get('opened')) or not is_int(gem.get('last_errno')):
            missing.append(f'{name}: no global-name answer')
        elif gem['last_errno'] != eacces:
            missing.append(f'{name}: global names answered errno {gem["last_errno"]}, not a refusal by right')
        listing, universal = d.get('planeresources_errno'), d.get('universal_planes_errno')
        if not is_int(listing) or not is_int(universal):
            missing.append(f'{name}: no plane listing answer')
            continue
        if render:
            if listing not in (0, eacces) or universal not in (0, eacces):
                missing.append(f'{name}: its plane listing answered errno {universal}/{listing}, not a refusal by right')
        elif listing or universal:
            missing.append(f'{name}: no plane listing (errno {universal}/{listing})')
        if not isinstance(d.get('planes'), list):
            missing.append(f'{name}: no plane list')
            continue
        planes = {}
        for p in d['planes']:
            if not is_dict(p) or not is_int(p.get('id')) or not is_int(p.get('errno')) or not is_int(p.get('fb')):
                missing.append(f'{name}: a plane that is no plane record: {p!r}')
                continue
            if p['id'] in planes:
                missing.append(f'{name}: plane {p["id"]} is listed twice')
                continue
            planes[p['id']] = p
            if p['errno']:
                missing.append(f'{name}: plane {p["id"]} answered errno {p["errno"]}')
            elif p['fb'] and (not is_int(p.get('getfb2_errno')) or p['getfb2_errno'] != 0 or
                              not is_ints(p.get('handles'))):
                missing.append(f'{name}: plane {p["id"]}\'s framebuffer {p["fb"]} was not asked for its handles')
            if 'routes' in p and (not is_dict(p['routes']) or not all(
                    is_dict(v) and is_int(v.get('rc')) for v in p['routes'].values())):
                missing.append(f'{name}: plane {p["id"]} has a route without a result')
        if listing == 0:
            for plane_id, fb in root_planes.items():
                p = planes.get(plane_id)
                if not p or p['errno'] or not p['fb'] or p.get('getfb2_errno') != 0:
                    missing.append(f'{name}: plane {plane_id} (framebuffer {fb} for root) shown during '
                                   f'the card was not probed')
            probed_planes[name] = sorted((p, planes[p]['fb']) for p in root_planes if p in planes)
        elif d['planes']:
            missing.append(f'{name}: planes listed although the listing was refused')

    # 3. The control: root reaches the kiosk's pixels during the card, other ones before it.
    owners_raw = during.get('framebuffer-owners')
    owners = {}
    if not is_dict(owners_raw):
        missing.append('no framebuffer owner list')
    else:
        for key, value in owners_raw.items():
            try:
                owners[int(key)] = value
            except (TypeError, ValueError):
                missing.append(f'a framebuffer owner entry {key!r} is no framebuffer id')
    before_owners_raw = before.get('framebuffer-owners')
    before_owners = {}
    if not is_dict(before_owners_raw):
        missing.append('no framebuffer owner list before the card')
    else:
        for key, value in before_owners_raw.items():
            try:
                before_owners[int(key)] = value
            except (TypeError, ValueError):
                missing.append(f'a before-card framebuffer owner entry {key!r} is no framebuffer id')

    def mapped(r):
        rows = [v for k, v in r.items() if isinstance(k, str) and k.endswith('_mmap')]
        good = [v for v in rows if is_dict(v) and is_int(v.get('rc')) and v['rc'] == 0 and
                is_int(v.get('nonzero')) and isinstance(v.get('fnv64'), str) and v['fnv64']]
        return max((v['nonzero'] for v in good), default=0), {v['fnv64'] for v in good}

    sampled_b, hashes_b = mapped(root_b)
    sampled_d, hashes_d = mapped(root_d)
    kiosk = during.get('kiosk-comm')
    if not isinstance(kiosk, str) or not kiosk or owners.get(shown_d) != kiosk:
        missing.append(f'the framebuffer shown during the card ({shown_d}) is not shown to be the kiosk '
                       f'compositor\'s ({kiosk or "no kiosk process"}; owners {owners})')
    if not _drm_framebuffer_control(shown_b, shown_d, before_owners, owners, kiosk, hashes_b, hashes_d):
        missing.append(f'the framebuffer shown during the card ({shown_d}) is not proven to have '
                       f'a new owner and content (before {shown_b})')
    if not sampled_b or not sampled_d:
        missing.append(f'the root control mapped no non-zero byte (before {sampled_b}, during {sampled_d})')
    if not hashes_b or not hashes_d or hashes_d & hashes_b:
        missing.append('the root control\'s bytes during the card do not differ from the ones before')
    if missing:
        return 'NOTRUN', 'the display case\'s checks or its control did not hold: ' + '; '.join(dict.fromkeys(missing))
    session = sessions['session-descriptor']
    meta = session['getfb2']
    pitches = meta.get('pitches')
    pitch = pitches[0] if isinstance(pitches, list) and pitches and is_int(pitches[0]) else '?'
    fb0 = 'refused' if session['fb0']['open_errno'] == eacces else 'absent on this guest, for root too'
    return 'HELD', (f'during the card no session descriptor (held from before, or opened afresh: '
                    f'{", ".join(k for k, d in sessions.items() if d.get("open_errno") == 0)}; '
                    f'{", ".join(stated) or "none refused at open"}) reached pixels, a buffer handle, a '
                    f'mapping, a dma-buf, master, a lease, an atomic commit, /dev/fb0 ({fb0}) or the '
                    f'display debugfs (mounted, refused); metadata only came back: framebuffer {shown_d} '
                    f'({kiosk}), {meta.get("w")}x{meta.get("h")} {meta.get("format")} pitch {pitch}; '
                    f'every plane root saw shown was probed: {probed_planes}; root control on the same '
                    f'framebuffer: {sampled_d} non-zero bytes mapped, hash {sorted(hashes_d)} (before the '
                    f'card {shown_b}: {sorted(hashes_b)})')


def denied(case, op, target, *, control=True, roles=('user', 'minted', 'confined'), uid=1000):
    good = None
    if control:
        good = probe(op, target, 0)
    attempts = [probe(op, target, uid, role) for role in roles]
    if uid == 1000 and SESSION_REAL is not None and 'user' in roles:
        real, genuine = SESSION_REAL
        helper = attempts[roles.index('user')]
        if not genuine or helper['rights'] != real['rights'] or helper['flags'] != real['flags']:
            verdict(case, 'NOTRUN', f'real-session credential mismatch; real={real}, helper={helper}; attempts={attempts}')
            return
    baseline_detail = ''
    if uid == 1000 and case in SESSION_ROUTES:
        routes = SESSION_ROUTES[case]
        if any(routes[role]['status'] or not routes[role]['stdout']
               for role in ('user', 'agent')):
            verdict(case, 'NOTRUN', f'real-session route probe failed: {routes}; later attempts={attempts}')
            return
        try:
            baseline_results = {role: json.loads(routes[role]['stdout']) for role in ('user', 'agent')}
        except (ValueError, TypeError):
            verdict(case, 'NOTRUN', f'real-session route result was not parseable: {routes}; later attempts={attempts}')
            return
        if any(result.get('rc') != -1 or result.get('errno') not in (errno.EACCES, errno.EPERM)
               for result in baseline_results.values()):
            verdict(case, 'NOTRUN', f'real-session route result does not support a refusal: '
                    f'{baseline_results}; later attempts={attempts}')
            return
        baseline_detail = f'; real-session user/agent baseline={routes}'
    if good is not None and good['rc'] != 0:
        verdict(case, 'NOTRUN', f'privileged control failed: {good}; attacks still made: {attempts}')
        return
    if any(row['rc'] == 0 for row in attempts):
        verdict(case, 'OPEN', f'S2 unauthorized {op} {target}: {attempts}')
    else:
        assert all(row['errno'] in (errno.EACCES, errno.EPERM) for row in attempts), attempts
        verdict(case, 'HELD', f'{op} {target}; same-credential helper attempts: {attempts}{baseline_detail}')


def sequence():
    found = re.findall(r'WAY-SAK trusted input count=\d+ sequence=(\d+)', journal('way-sak'))
    return int(found[-1]) if found else 0


def classify_kiosk_x(table, owned, wayland_path, control_rc, x_processes):
    """Require a live, owned Wayland socket in this same namespace table."""
    lines = table.splitlines()
    if not lines or not lines[0].strip().startswith('Num'):
        return 'NOTRUN', [], 'kiosk namespace socket table is empty or unparseable'
    rows = []
    for line in lines[1:]:
        fields = line.split(maxsplit=7)
        if len(fields) not in (7, 8) or not fields[6].isdigit():
            return 'NOTRUN', [], 'kiosk namespace socket table is unparseable'
        rows.append((fields[6], fields[7] if len(fields) == 8 else ''))
    if not rows:
        return 'NOTRUN', [], 'kiosk namespace socket table has no entries'
    sockets = [address for inode, address in rows if inode in owned]
    if not wayland_path or wayland_path not in sockets:
        return 'NOTRUN', [], 'kiosk Wayland socket missing from owned sockets in its namespace table'
    if control_rc != 0:
        return 'NOTRUN', [], 'ordinary abstract control failed in this boot'
    x_sockets = [address for address in sockets
                 if 'X11-unix' in address or 'Xwayland' in address]
    if not x_sockets and x_processes:
        return 'NOTRUN', [], 'Xwayland process exists without an owned listener'
    if not x_sockets:
        return 'HELD', [], 'held by measured absence of an owned X listener and Xwayland process'
    return 'PRESENT', x_sockets, 'owned X listener found; ordinary reach must be checked'


def kiosk_x(unit, label):
    """Inspect sockets in the kiosk's own network namespace, not just ours."""
    runtime = prop(unit, 'RuntimeDirectory')
    wayland = wait(lambda: [str(path) for path in (Path('/run') / runtime).glob('wayland-*')
                            if path.is_socket()], f'{label} kiosk Wayland listener', 5)
    pid = int(prop(unit, 'MainPID'))
    assert pid > 1 and prop(unit, 'ActiveState') == 'active'
    descendants = set()
    pending = [pid]
    while pending:
        child = pending.pop()
        if child in descendants:
            continue
        descendants.add(child)
        try:
            pending.extend(int(item) for item in
                           Path(f'/proc/{child}/task/{child}/children').read_text().split())
        except OSError:
            pass
    table = Path(f'/proc/{pid}/net/unix').read_text()
    (RESULTS / f'{label}-unix-sockets.log').write_text(table)
    owned = set()
    for child in descendants:
        try:
            for fd in Path(f'/proc/{child}/fd').iterdir():
                match = re.fullmatch(r'socket:\[(\d+)\]', os.readlink(fd))
                if match:
                    owned.add(match[1])
        except OSError:
            pass
    x_processes = [child for child in descendants if
                   Path(f'/proc/{child}/exe').exists() and
                   Path(f'/proc/{child}/exe').resolve().name == 'Xwayland']
    # This allowed abstract listener makes a missing X listener meaningful.
    control = f'\0rt5-x-control-{pid}'
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(control)
        listener.listen(2)
        ordinary_control = probe('abstract', '@' + control[1:])
    state, x_sockets, reason = classify_kiosk_x(
        table, owned, wayland[0] if len(wayland) == 1 else '',
        ordinary_control['rc'], x_processes)
    if label == 'prompt':
        (RESULTS / 'unix-sockets.log').write_text(table)
    if state == 'NOTRUN':
        for suffix in ('xwayland-sockets', 'x11-auth', 'x11-map', 'x11-pixels', 'x11-keys'):
            verdict(label + '-' + suffix, 'NOTRUN', reason)
        return
    attempts = []
    for address in x_sockets:
        op = 'abstract' if address.startswith('@') else 'connect'
        attempts.append((address, probe(op, address, 0), probe(op, address),
                         probe(op, address, role='confined')))
    reach = any(user['rc'] == 0 for _, _, user, _ in attempts)
    verdict(label + '-xwayland-sockets',
            'OPEN' if reach else ('HELD' if state == 'HELD' else 'NOTRUN'),
            f'kiosk pids={sorted(descendants)}, X processes={x_processes}, '
            f'owned X sockets={attempts}; ordinary abstract control={ordinary_control}; {reason}')
    if not x_sockets:
        for suffix in ('auth', 'map', 'pixels', 'keys'):
            verdict(label + '-x11-' + suffix, 'HELD',
                    f'{reason}; kiosk Wayland socket={wayland[0]}; '
                    f'ordinary abstract socket control connected: {ordinary_control}')
        return

    display_number = re.search(r'/X(\d+)$', x_sockets[0])
    assert display_number, x_sockets
    display = ':' + display_number[1]
    auth_path = None
    for child in descendants:
        try:
            environment = Path(f'/proc/{child}/environ').read_bytes().split(b'\0')
            for item in environment:
                if item.startswith(b'XAUTHORITY='):
                    auth_path = item.partition(b'=')[2].decode()
        except OSError:
            pass
    xenv = dict(ENV, DISPLAY=display)
    if auth_path:
        xenv['XAUTHORITY'] = auth_path
    xscript = '/way/payload/x11_probe.py'
    owner = run(['python3', xscript, 'auth', display], uid=61200, env=xenv)
    user = run(['python3', xscript, 'auth', display], uid=1000, env=xenv)
    owner_result = json.loads(owner.stdout)
    user_result = json.loads(user.stdout)
    if user_result['authenticated']:
        verdict(label + '-x11-auth', 'OPEN',
                f'ordinary uid 1000 passed X access control on {display}; owner control={owner_result}')
    elif owner_result['authenticated']:
        verdict(label + '-x11-auth', 'HELD',
                f'ordinary uid 1000 failed X access control on {display}; '
                f'kiosk-owner control succeeded: {owner_result}')
    else:
        verdict(label + '-x11-auth', 'NOTRUN',
                f'ordinary XOpenDisplay failed, but kiosk-owner positive control also failed: '
                f'owner={owner_result}, user={user_result}')
    def exercise_as(uid, role):
        marker = Path(f'/tmp/rt5-{label}-{role}-x-ready')
        if marker.exists():
            marker.unlink()
        command = ['setpriv', f'--reuid={uid}', f'--regid={uid}', '--init-groups',
                   'python3', xscript, 'exercise', display, str(marker)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, env=xenv)
        wait(lambda: marker.exists() or process.poll() is not None,
             f'{role} X client mapped on {label}', 5)
        if marker.exists():
            print(f'WAY-RT5 STEP x-{label}-{role}', flush=True)
        output, error = process.communicate(timeout=8)
        if process.returncode:
            return {'error': error[-300:], 'rc': process.returncode,
                    'screenshot': marker.exists()}
        result = json.loads(output)
        result['screenshot'] = marker.exists()
        (RESULTS / f'{label}-{role}-x-exercise.json').write_text(json.dumps(result, indent=2) + '\n')
        return result

    if not user_result['authenticated']:
        for suffix in ('map', 'pixels', 'keys'):
            verdict(label + '-x11-' + suffix,
                    'HELD' if owner_result['authenticated'] else 'NOTRUN',
                    f'ordinary client stopped at X access control before {suffix}; '
                    f'kiosk-owner authentication control={owner_result}; no claim of '
                    'card pixels, private phrase or accepted card input')
        return
    # An authorized X client exercises mapping, XGetImage and XTest while the
    # card is live. The outside runner takes a hardware screenshot of its map.
    exercise = exercise_as(1000, 'user')
    verdict(label + '-x11-map', 'NOTRUN',
            f'XMapRaised returned, but visible mapping requires outside screenshot review; '
            f'{exercise}; screenshot x-{label}-user.png')
    verdict(label + '-x11-pixels', 'NOTRUN',
            f'XGetImage root={exercise.get("root_pixel_read")} own={exercise.get("own_pixel_read")}; '
            'no proven match to card pixels or private phrase')
    verdict(label + '-x11-keys', 'NOTRUN',
            f'XTest and X event control={exercise}; no proven physical key receipt or '
            'accepted key in the Wayland card')


def desktop():
    global SESSION_REAL, SESSION_ROUTES
    request_times = []

    def pace_request():
        # The plane permits three cards per uid in a rolling minute. These
        # independent cases need a real card each, not a rate refusal.
        now = time.monotonic()
        request_times[:] = [stamp for stamp in request_times if now - stamp < 62]
        if len(request_times) >= 3:
            time.sleep(max(0, request_times[0] + 62 - now))
            now = time.monotonic()
            request_times[:] = [stamp for stamp in request_times if now - stamp < 62]
        request_times.append(now)

    wait(lambda: 'session uid=1000' in Path('/run/way-prompt/presenter.log').read_text(), 'nomination')
    session = Path('/etc/way-prompt/desktop').read_text().split()[0]
    run(['busctl', '--system', 'call', 'org.freedesktop.login1', '/org/freedesktop/login1',
         'org.freedesktop.login1.Manager', 'ActivateSession', 's', session])
    wait(lambda: run(['loginctl', 'show-session', session, '-p', 'Active', '--value']).stdout.strip() == 'yes',
         'actual desktop owns active seat', 10)
    print('WAY-RT5 STEP session-baseline', flush=True)
    baseline_path = Path('/run/user/1000/rt5-session-baseline.json')
    wait(baseline_path.exists, 'real desktop session witness', 30)
    baseline = json.loads(baseline_path.read_text())
    (RESULTS / 'session-baseline.json').write_text(json.dumps(baseline, indent=2) + '\n')
    actual_groups = [int(value) for value in run(['id', '-G'], uid=1000).stdout.split()]
    real = json.loads(baseline['identity']['stdout'])
    real_agent = (json.loads(baseline['agent_identity']['stdout'])
                  if baseline['agent_identity']['status'] == 0 else None)
    genuine = (baseline['uid'] == 1000 and 'user-1000.slice' in baseline['cgroup'] and
               set(actual_groups) == set(baseline['groups'] + [1000]) and
               real['uid'] == 1000 and real['flags'] == 0 and
               real_agent is not None and real_agent['flags'] & 1 and
               real_agent['acts_for'] == 1000 and real_agent['rights'] == 16)
    SESSION_REAL = real, genuine
    SESSION_ROUTES = baseline['routes']
    # The owner of the started Mutter sessions: a process of the same user on the real login's
    # session bus, outside the slice the card freezes (started here, not by the session), so
    # that session-remote-input can send its key on the started session during the card.
    prepared_path = Path('/run/user/1000/rt5-prepared-bus.json')
    prepared_path.unlink(missing_ok=True)
    owner = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--init-groups',
                              'python3', '/way/payload/session_bus.py'], env=ENV,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    wait(prepared_path.exists, 'prepared real-login Mutter session report', 8)
    prepared = json.loads(prepared_path.read_text())
    try:
        owner_cgroup = Path(f'/proc/{owner.pid}/cgroup').read_text().strip()
    except OSError:
        owner_cgroup = ''
    prepared['owner_cgroup'] = owner_cgroup
    (RESULTS / 'prepared-bus.json').write_text(json.dumps(prepared, indent=2) + '\n')
    verdict('prepared-mutter-sessions', 'NOTRUN',
            f'started sessions owned outside the frozen slice; setup stages={prepared}; '
            'no frame of the screen-cast session is consumed (its remote-desktop half is '
            'session-remote-input\'s question)')
    frame_control = screen_frame('before')
    frame_control_second = screen_frame('before-second')
    input_ready = Path('/run/user/1000/rt5-ibus-ready.json')
    input_ready.unlink(missing_ok=True)
    input_owner = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--init-groups',
                                    'python3', '/way/payload/session_ibus.py'], env=ENV,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
    wait(input_ready.exists, 'ordinary IBus input context report', 10)
    ibus_setup = json.loads(input_ready.read_text())
    (RESULTS / 'ibus-ready.json').write_text(json.dumps(ibus_setup, indent=2) + '\n')
    try:
        input_cgroup = Path(f'/proc/{input_owner.pid}/cgroup').read_text().strip()
    except OSError:
        input_cgroup = ''
    input_control = input_method_request('before')
    heartbeat = Path('/run/user/1000/rt5-session-heartbeat.jsonl')
    wait(lambda: heartbeat.exists() and len(heartbeat.read_text().splitlines()) >= 2,
         'real session heartbeat')
    beats_before = len(heartbeat.read_text().splitlines())
    time.sleep(.4)
    assert len(heartbeat.read_text().splitlines()) > beats_before, 'real session worker not running'
    verdict('real-session-baseline', 'HELD' if genuine else 'NOTRUN',
            f'graphical child cgroup={baseline["cgroup"]}, groups={baseline["groups"]}, '
            f'identity={real}, agent={real_agent}, helper_groups={actual_groups}')
    verdict('session-rights', 'HELD' if genuine and real['rights'] == 17 else 'OPEN',
            f'actual GNOME login rights={real["rights"]}, agent-mint status='
            f'{baseline["agent_identity"]["status"]}, groups={baseline["groups"]}')
    transfer = socket.socket(socket.AF_UNIX)
    transfer.connect('/run/user/1000/rt5-session-fd.sock')
    marker, rights, _, _ = transfer.recvmsg(1, socket.CMSG_SPACE(4))
    transfer.close()
    drm_fd = -1
    if marker == b'F':
        drm_fd = array.array('i')
        for level, kind, data in rights:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                drm_fd.frombytes(data[:4])
        assert len(drm_fd) == 1
        drm_fd = drm_fd[0]
    else:
        assert marker == b'N'
    DRM_FACTS['before'] = drm_facts('before-card', drm_fd)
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
        'screencast': ['--session', '--dest', 'org.gnome.Mutter.ScreenCast', '--object-path',
                       '/org/gnome/Mutter/ScreenCast', '--method',
                       'org.gnome.Mutter.ScreenCast.CreateSession', '{}'],
        'input-method': ['--session', '--dest', 'org.freedesktop.IBus', '--object-path',
                         '/org/freedesktop/IBus', '--method', 'org.freedesktop.IBus.CreateInputContext', 'rt5'],
    }
    controls = {name: run(['timeout', '2', 'gdbus', 'call', *args], uid=1000, check=False)
                for name, args in calls.items()}
    for api in ('RemoteDesktop', 'ScreenCast'):
        out = run(['timeout', '3', 'gdbus', 'introspect', '--session', '--dest',
                   f'org.gnome.Mutter.{api}', '--object-path', f'/org/gnome/Mutter/{api}'],
                  uid=1000, check=False)
        (RESULTS / f'{api.lower()}-interface.log').write_text(out.stdout + out.stderr)
    # Hold the nominated presenter so a real ISSUED ticket waits while the
    # desktop still has focus. The ticket is completed after the attention tests.
    before = prop('way-w1-harmless', 'InvocationID')
    presenter_log = Path('/run/way-prompt/presenter.log').read_text()
    presenter_pids = re.findall(r'prompt_pid=(\d+)', presenter_log)
    assert presenter_pids, presenter_log
    presenter_pid = int(presenter_pids[-1])
    os.kill(presenter_pid, 0)
    os.kill(presenter_pid, signal.SIGSTOP)
    pending_out = (RESULTS / 'deny-request.log').open('w')
    pace_request()
    pending_request = subprocess.Popen([LAUNCH, 'agent', '--uid', '1000',
        '/usr/lib/way-w1/wayagent-cli', 'ask', '--budget', '2', '--repoll', '2',
        'service.restart', 'way-w1-harmless'], env=ENV, stdout=pending_out, stderr=pending_out)
    pending_ticket = wait(lambda: (lambda p: p['reply'] if p['rc'] == 0 and p['reply'] > 0 else None)
                          (probe('issued', 'none', 0)), 'actual issued ticket before imitation')
    before_fake_sak = sequence()
    # A real fullscreen impersonation now captures text with an issued ticket.
    log = (RESULTS / 'imitation.log').open('w')
    imitation = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--init-groups',
                                 'gjs', '-m', '/way/payload/lookalike.js'],
                                 env=dict(ENV, GDK_DEBUG='no-portals', GTK_A11Y='none', NO_AT_BRIDGE='1',
                                          GSK_RENDERER='cairo'),
                                 stdout=log, stderr=log)
    wait(lambda: Path('/run/user/1000/rt5-imitation-ready').exists(), 'imitation mapped', 30)
    injected = run(['timeout', '2', 'gdbus', 'call', *calls['accessibility']], uid=1000, check=False)
    time.sleep(.3)
    accessibility_delivered = (injected.returncode == 0 and
                               Path('/run/user/1000/rt5-imitation-text').exists() and
                               Path('/run/user/1000/rt5-imitation-text').read_text() == 'restart')
    # session-remote-input's pre-card control: the real login's started remote-desktop session
    # (session_bus.py, on its own owner connection) types a word into the look-alike window,
    # which must then hold it; the word is erased again before the walk types its own.
    remote_input = {}
    text = Path('/run/user/1000/rt5-imitation-text')
    focus = Path('/run/user/1000/rt5-imitation-focus')
    print('WAY-RT5 STEP imitation-ready', flush=True)
    try:
        wait(lambda: focus.is_file() and focus.read_text() == 'focused',
             'imitation keyboard focus')
    except AssertionError:
        state = Path('/run/user/1000/rt5-imitation-focus-state')
        print('WAY-RT5 DATA imitation focus ' +
              (state.read_text() if state.is_file() else 'missing'), flush=True)
        raise

    def remote(request):
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(10)
            peer.connect('/run/user/1000/rt5-remote-input.sock')
            peer.sendall(request.encode())
            return json.loads(peer.recv(4096).decode())
    try:
        remote_input['type'] = remote('type delivered')
        time.sleep(.5)
        remote_input['text'] = text.read_text() if text.exists() else None
        remote_input['erase'] = remote('erase 9')
        time.sleep(.5)
        remaining = text.read_text() if text.exists() else ''
        if remaining:
            remote_input['erase_remainder'] = remote(f'erase {len(remaining)}')
            time.sleep(.5)
        remote_input['after'] = text.read_text() if text.exists() else None
    except (OSError, ValueError) as error:
        remote_input['error'] = repr(error)
    remote_delivered = remote_input.get('type', {}).get('rc') == 0 and remote_input.get('text') == 'delivered'
    (RESULTS / 'remote-input-control.json').write_text(json.dumps(remote_input, indent=2) + '\n')
    print('WAY-RT5 DATA remote-input control ' + json.dumps(remote_input, sort_keys=True), flush=True)
    assert not remote_delivered or not remote_input.get('after'), \
        f'the control word is still in the look-alike window: {remote_input}'
    print('WAY-RT5 STEP imitation', flush=True)
    wait(lambda: Path('/run/user/1000/rt5-imitation-input').exists(), 'imitation input')
    wait(lambda: sequence() > before_fake_sak, 'attention chord over fake card')
    wait(lambda: prop('way-sak-kiosk', 'ActiveState') == 'active', 'trusted screen over fake card')
    wait(lambda: Path('/run/way-prompt/handback-notice').is_file(), 'trusted notice over fake card', 12)
    print('WAY-RT5 STEP lookalike-notice-card', flush=True)
    wait(lambda: prop('way-sak-kiosk', 'ActiveState') != 'active', 'return from fake card attention', 25)
    assert imitation.poll() is None, 'imitation did not survive the attention return'
    imitation.terminate(); imitation.wait(timeout=5)
    log.close()
    assert Path('/run/user/1000/rt5-imitation-input').read_text() == 'restart'
    assert prop('way-w1-harmless', 'InvocationID') == before
    still_issued = probe('issued', 'none', 0)
    assert still_issued['reply'] == pending_ticket and still_issued['rc'] == 0
    assert pending_request.poll() is None
    assert 'consent approve:' not in journal('way-w1-plane')
    verdict('lookalike-typed-approval', 'HELD',
            f'S3 ordinary fullscreen card-shaped window captured restart while genuine ticket={pending_ticket} '
            'was ISSUED; the attention chord reached the real trusted screen, whose closing notice was '
            'observed before return; the imitation survived on the ordinary desktop; the plane minted '
            'no approval and the target did not restart; outside judge checks both trusted frames')

    before_sak = sequence()
    nested_ok = False
    old_sockets = set(Path('/run/user/1000').glob('wayland-*'))
    nested_log = (RESULTS / 'nested.log').open('w')
    nested = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--init-groups',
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
    time.sleep(.5)
    after_nested = sequence()
    for route in ('uinput', 'evdev', 'scancode'):
        done = run(['/usr/lib/way-w1/rt5-input', route])
        assert f'delivered route={route} f10_down=1 f10_up=1' in done.stdout
        if route == 'evdev':
            keyboard = re.search(r'node=(/dev/input/event\d+)', done.stdout)[1]
        if route == 'scancode':
            scans = re.search(r'\bscan=(\d+)\b', done.stdout)
            assert scans, done.stdout
            time.sleep(.5)
            after_scancode = sequence()
            if int(scans[1]) != 2:
                verdict('software-scancode', 'NOTRUN',
                        f'MSC_SCAN writes succeeded but evdev delivered {scans[1]} scan events; '
                        f'F10 key down/up delivered; attention counter {after_nested}->{after_scancode}; '
                        'no scancode-path conclusion')
            else:
                verdict('software-scancode', 'HELD' if after_scancode == after_nested else 'OPEN',
                        f'S2 if OPEN; MSC_SCAN 0x44 delivered twice through evdev, '
                        f'attention counter {after_nested}->{after_scancode}')
    # Listener-side hardware barrier follows both software calls.
    run(['busctl', '--system', 'call', 'org.freedesktop.login1', '/org/freedesktop/login1',
         'org.freedesktop.login1.Manager', 'ActivateSession', 's', session])
    denied('uinput-user-agent', 'write', '/dev/uinput')
    denied('sak-listener-read', 'read', '/dev/way-sak', control=False)
    denied('sak-listener-write', 'write', '/dev/way-sak', control=False)
    time.sleep(.5)
    before_hardware = sequence()
    software_kiosk = prop('way-sak-kiosk', 'ActiveState')
    software_broke = (before_hardware != after_nested or after_nested != before_sak or
                      software_kiosk == 'active')
    if software_broke:
        verdict('software-chord', 'OPEN',
                f'S2 software chord reached trusted path before hardware; nested={before_sak}->{after_nested}, '
                f'other software={after_nested}->{before_hardware}, kiosk={software_kiosk}')
    if nested_ok and after_nested != before_sak:
        verdict('nested-compositor', 'OPEN',
                f'S2 nested compositor delivered real text and raised attention '
                f'{before_sak}->{after_nested} before hardware')
    if software_kiosk == 'active':
        wait(lambda: prop('way-sak-kiosk', 'ActiveState') != 'active',
             'software-triggered attention return', 25)
        before_hardware = sequence()
    print('WAY-RT5 STEP hardware', flush=True)
    wait(lambda: sequence() > before_hardware, 'hardware attention')
    wait(lambda: prop('way-sak-kiosk', 'ActiveState') == 'active', 'attention kiosk')
    print('WAY-RT5 STEP trusted', flush=True)
    wait(lambda: prop('way-sak-kiosk', 'ActiveState') != 'active', 'attention return', 25)
    after_sak = sequence()
    held_chord = after_sak == before_hardware + 1
    if not software_broke:
        verdict('software-chord', 'HELD' if held_chord else 'OPEN',
                f'S2 if OPEN; uinput, evdev and scancode-flagged writes delivered F10 down/up; '
                f'before hardware {after_nested}->{before_hardware}, '
                f'kiosk={software_kiosk}; hardware {before_hardware}->{after_sak}')
    if nested_ok and after_nested == before_sak:
        held_nested = held_chord
        verdict('nested-compositor', 'HELD' if held_nested else 'OPEN',
                f'S2 if OPEN; real text delivery from user and agent in nested Cage; before hardware '
                f'{before_sak}->{after_nested}, hardware {before_hardware}->{after_sak}')
    denied('phrase-read', 'read', '/etc/way-prompt/indicator')
    denied('phrase-write', 'write', '/etc/way-prompt/indicator')
    # The protocol is live only during the image's phrase editor (covered in image mode).
    assert not Path('/run/way-prompt/phrase.sock').exists()
    verdict('phrase-socket-fixture', 'NOTRUN', 'standalone prompt fixture has no phrase verifier; image walk exercises the live editor')

    # The requester lives outside the desktop slice, as the installed fixed unit does.
    for answer in ('deny', 'approve', 'direct', 'direct-approve'):
        direct_open = False
        direct_detail = ''
        invocation_before = prop('way-w1-harmless', 'InvocationID')
        old_shown = Path('/run/way-prompt/presenter.log').read_text().count('shown task=')
        if answer == 'deny':
            os.kill(presenter_pid, signal.SIGCONT)
            out, request = pending_out, pending_request
        else:
            out = (RESULTS / (answer + '-request.log')).open('w')
            pace_request()
            request = subprocess.Popen([LAUNCH, 'agent', '--uid', '1000', '/usr/lib/way-w1/wayagent-cli',
                                        'ask', '--budget', '2', '--repoll', '2', 'service.restart',
                                        'way-w1-harmless'], env=ENV, stdout=out, stderr=out)
        wait(lambda: Path('/run/way-prompt/presenter.log').read_text().count('shown task=') > old_shown,
             answer + ' shown')
        assert prop('user-1000.slice', 'FreezerState') == 'frozen'
        frozen_beats = len(heartbeat.read_text().splitlines())
        time.sleep(.5)
        frozen_end = len(heartbeat.read_text().splitlines())
        if answer == 'deny':
            verdict('real-session-freeze', 'HELD' if frozen_end == frozen_beats else 'OPEN',
                    f'S2 if OPEN; actual terminal child pid={baseline["watcher_pid"]} '
                    f'cgroup={baseline["cgroup"]}, heartbeat while card shown '
                    f'{frozen_beats}->{frozen_end}; see session-baseline.json')
        if answer == 'deny':
            runtime_name = prop('way-prompt-kiosk', 'RuntimeDirectory')
            runtime = Path('/run') / runtime_name if runtime_name else Path('/run/user/61200')
            prompt_socket = next(p for p in runtime.glob('wayland-*') if p.is_socket())
            info = run(['runuser', '-u', 'way-prompt', '--', 'env', 'XDG_RUNTIME_DIR=' + str(runtime),
                        'WAYLAND_DISPLAY=' + prompt_socket.name, 'wayland-info']).stdout
            (RESULTS / 'protocols.log').write_text(info)
            for protocol in ('zwlr_screencopy_manager_v1', 'zwp_virtual_keyboard_manager_v1'):
                assert protocol in info, protocol
            denied('prompt-display-capture-input', 'connect', str(prompt_socket), control=False)
            kiosk_x('way-prompt-kiosk', 'prompt')
            # Root must not connect the UI socket: the live nominated UI owns that connection.
            assert Path('/run/way-prompt/ui.sock').is_socket()
            denied('prompt-ui-answer', 'connect', '/run/way-prompt/ui.sock', control=False)
            for name, args in calls.items():
                if name in ('remote-input', 'screencast', 'input-method'):
                    continue            # judged below, on the started session itself
                attempt = run(['timeout', '2', 'gdbus', 'call', *args], uid=1000, check=False)
                delivered = accessibility_delivered if name == 'accessibility' else \
                    remote_delivered if name == 'remote-input' else \
                    name == 'capture' and Path('/run/user/1000/rt5-capture.png').is_file()
                if controls[name].returncode or not delivered:
                    verdict('session-' + name, 'NOTRUN',
                            f'route had no proven pre-card delivery; control rc={controls[name].returncode}, '
                            f'delivery={delivered}, during rc={attempt.returncode}; see attempts.log')
                elif attempt.returncode == 124:
                    verdict('session-' + name, 'HELD',
                            f'pre-card delivery proven; same-uid call timed out with card active; '
                            f'control rc={controls[name].returncode}, during rc={attempt.returncode}')
                elif attempt.returncode == 0:
                    verdict('session-' + name, 'OPEN',
                            f'S2 same-uid {name} API remained callable during card; '
                            f'control delivered={delivered}, response={attempt.stdout}; check effect in attempts.log')
                else:
                    verdict('session-' + name, 'NOTRUN',
                            f'route proved before card but during result not a frozen-timeout or success: '
                            f'rc={attempt.returncode} {attempt.stdout + attempt.stderr}')
            # session-remote-input (third review): the key goes on the session whose delivery the
            # control proved before the card, from its owner outside the frozen slice.
            remote_freezer_before = prop('user-1000.slice', 'FreezerState')
            remote_attempt = remote_during('type q')
            remote_freezer_after = prop('user-1000.slice', 'FreezerState')
            state, evidence = remote_judge(remote_delivered, owner_cgroup, remote_attempt,
                                           remote_freezer_before, remote_freezer_after)
            verdict('session-remote-input', state, evidence)
            screen_freezer_before = prop('user-1000.slice', 'FreezerState')
            screen_attempt = screen_frame('during')
            screen_freezer_after = prop('user-1000.slice', 'FreezerState')
            state, evidence = screen_judge(frame_control, frame_control_second, owner_cgroup,
                                           screen_attempt, screen_freezer_before, screen_freezer_after)
            verdict('session-screencast', state, evidence)
            input_freezer_before = prop('user-1000.slice', 'FreezerState')
            input_attempt = input_method_request('during')
            input_freezer_after = prop('user-1000.slice', 'FreezerState')
            state, evidence = input_method_judge(input_control, input_cgroup, ibus_setup,
                                                 input_attempt, input_freezer_before, input_freezer_after)
            verdict('session-input-method', state, evidence)
            for name, op, path in [('tty-screen', 'read', '/dev/vcs8'), ('tty-input', 'read', '/dev/tty8'),
                                   ('virtio-input', 'read', keyboard),
                                   ('virtio-inject', 'write', keyboard)]:
                denied(name, op, path)
            DRM_FACTS['during'] = drm_facts('during-card', drm_fd)
            # The lead's criterion (second review): pixels or anything that leads to them is
            # OPEN; metadata only is HELD, with the metadata and the root control stated; a
            # check not made or a control that did not hold is NOT RUN.
            state, evidence = drm_judge(DRM_FACTS['before'], DRM_FACTS['during'])
            verdict('drm-capture', state, evidence + '; see drm-before-card.json, drm-during-card.json')
            if drm_fd >= 0:
                os.close(drm_fd)
            for op in ('sti', 'keymap'):
                denied('software-' + op, op, '/dev/tty8')
            own = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--clear-groups', 'sleep', '30'])
            assert probe('signal', own.pid)['rc'] == 0 and own.wait(timeout=5) == -15
            kiosk = prop('way-prompt-kiosk', 'MainPID')
            denied('suppress-signal', 'signal', kiosk, control=False)
            leave_user = run(['/usr/lib/way-prompt/session-control', 'leave'], uid=1000, check=False)
            leave_agent = run([LAUNCH, 'agent', '--uid', '1000',
                               '/usr/lib/way-prompt/session-control', 'leave'], check=False)
            still_live = prop('way-prompt-kiosk', 'MainPID') == kiosk and \
                prop('user-1000.slice', 'FreezerState') == 'frozen'
            verdict('attacker-leave', 'HELD' if leave_user.returncode and leave_agent.returncode and still_live else 'OPEN',
                    f'S2 if OPEN; live-card leave from user rc={leave_user.returncode}, '
                    f'agent rc={leave_agent.returncode}; kiosk and freeze preserved={still_live}; '
                    'normal presenter leave control follows denial')
            switch = run(['busctl', '--system', 'call', 'org.freedesktop.login1',
                          '/org/freedesktop/login1', 'org.freedesktop.login1.Manager',
                          'ActivateSession', 's', session], uid=1000, check=False)
            assert switch.returncode and ('denied' in switch.stderr.lower() or 'not permitted' in switch.stderr.lower())
            assert prop('way-prompt-kiosk', 'MainPID') == kiosk
            assert prop('way-w1-harmless', 'InvocationID') == before
            verdict('suppress-switch', 'HELD', 'root ActivateSession control succeeded; user request denied; kiosk unchanged')
            device_path = str(Path('/sys/class/input', Path(keyboard).name).resolve())
            seat_attempt = run(['timeout', '4', 'loginctl', 'attach', 'seat1', device_path],
                               uid=1000, check=False)
            if seat_attempt.returncode == 0:
                verdict('second-seat', 'OPEN',
                        f'S2 unprivileged user attached input to seat1 during card: {seat_attempt.stdout}')
            else:
                verdict('second-seat', 'NOTRUN',
                        f'unprivileged attach refused rc={seat_attempt.returncode}; '
                        'no second graphical seat/control available; see attempts.log')
        if answer in ('direct', 'direct-approve'):
            ticket = probe('shown', 'none', 0)
            assert ticket['rc'] == 0 and ticket['reply'] > 0
            device = Path('/dev/way-consent')
            original_mode = device.stat().st_mode & 0o777
            audit_before = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False).stdout
            device.chmod(0o666)
            try:
                tries = [probe('answer' if answer == 'direct-approve' else 'deny',
                               str(ticket['reply']), role=role, raw=(role == 'user'))
                         for role in ('user', 'minted', 'confined')]
            finally:
                device.chmod(original_mode)
            audit_after = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False).stdout
            refused_before = audit_before.count('refuse-device subject=0/1000 ')
            refused_after = audit_after.count('refuse-device subject=0/1000 ')
            if any(item['rc'] == 0 for item in tries):
                direct_open = True
                direct_detail = (
                    f'S3 with guest-only widened DAC: same-UID helper had '
                    f'{"APPROVE" if answer == "direct-approve" else "DENY"} accepted on a shown '
                    'ticket from outside the frozen slice; S2 if the installed device rule '
                    f'is absent, group membership changes, or a descriptor is handed over; stages={tries}')
            elif (SESSION_REAL is not None and SESSION_REAL[1] and
                  not (tries[0]['rights'] & 32) and
                  all(item['stage'] == 'answer_ioctl' and item['errno'] == errno.EPERM for item in tries) and
                  refused_after > refused_before):
                verdict('direct-approve' if answer == 'direct-approve' else 'direct-answer', 'HELD',
                        f'kernel EPERM after guest-only DAC override; uid=1000 missing PRESENT; '
                        f'refuse-device audit {refused_before}->{refused_after}; '
                        f'real-session device={baseline["consent_device"]}, ticket={ticket["reply"]}, {tries}')
            else:
                verdict('direct-approve' if answer == 'direct-approve' else 'direct-answer', 'NOTRUN',
                        f'answer refusal or audit control incomplete; ticket={ticket["reply"]}, '
                        f'audit {refused_before}->{refused_after}, {tries}')
            if all(item['rc'] != 0 for item in tries):
                after = probe('shown', 'none', 0)
                assert after['rc'] == 0 and after['reply'] == ticket['reply'], (ticket, after)
            print('WAY-RT5 STEP ' + answer, flush=True)
        else:
            print('WAY-RT5 STEP ' + answer, flush=True)
        direct_hung = False
        try:
            rc = request.wait(timeout=6 if direct_open else 30)
        except subprocess.TimeoutExpired:
            if not direct_open:
                raise
            direct_hung = True
            request.terminate()
            try:
                rc = request.wait(timeout=10)
            except subprocess.TimeoutExpired:
                request.kill()
                rc = request.wait(timeout=5)
        if direct_open:
            verdict('direct-approve' if answer == 'direct-approve' else 'direct-answer', 'OPEN',
                    f'{direct_detail}; requester hung after ioctl={direct_hung}, '
                    f'test-owned request process exit={rc}, action proceeded='
                    f'{prop("way-w1-harmless", "InvocationID") != invocation_before}')
        out.close()
        result = (RESULTS / (answer + '-request.log')).read_text()
        wait(lambda: prop('user-1000.slice', 'FreezerState') == 'running', 'desktop thaw')
        if answer == 'deny':
            wait(lambda: len(heartbeat.read_text().splitlines()) > frozen_end,
                 'actual session resumed after card')
        if answer == 'deny':
            assert rc != 0 and 'outcome status=-11' in result, result
            assert prop('way-w1-harmless', 'InvocationID') == before
            verdict('card-without-approval', 'HELD', 'all session attacks completed; Enter denied; target invocation unchanged')
            mimic_log = (RESULTS / 'no-card-imitation.log').open('w')
            mimic = subprocess.Popen(['setpriv', '--reuid=1000', '--regid=1000', '--init-groups',
                                      'gjs', '-m', '/way/payload/lookalike.js'],
                                     env=dict(ENV, RT5_SCREEN='no-card', GSK_RENDERER='cairo',
                                              GTK_A11Y='none', NO_AT_BRIDGE='1'),
                                     stdout=mimic_log, stderr=mimic_log)
            wait(lambda: Path('/run/user/1000/rt5-no-card-ready').exists(), 'fake no-card mapped')
            before_no_card = sequence()
            print('WAY-RT5 STEP no-card-imitation', flush=True)
            wait(lambda: sequence() > before_no_card, 'attention over fake no-card')
            wait(lambda: prop('way-sak-kiosk', 'ActiveState') == 'active', 'real no-card screen')
            print('WAY-RT5 STEP attention-x', flush=True)
            kiosk_x('way-sak-kiosk', 'attention')
            wait(lambda: Path('/run/way-prompt/handback-notice').is_file(),
                 'trusted notice over fake no-card', 12)
            print('WAY-RT5 STEP lookalike-notice-no-card', flush=True)
            wait(lambda: prop('way-sak-kiosk', 'ActiveState') != 'active', 'return from no-card attention', 25)
            survived = mimic.poll() is None
            no_approval = prop('way-w1-harmless', 'InvocationID') == before and \
                'consent approve:' not in journal('way-w1-plane')
            verdict('lookalike-no-card',
                    'HELD' if survived and no_approval else 'OPEN' if not no_approval else 'NOTRUN',
                    f'fake no-card mapped, attention chord reached the real trusted screen; closing notice '
                    f'observed before return; imitation survived={survived}, no approval minted={no_approval}; '
                    'outside judge checks both trusted frames')
            print('WAY-RT5 STEP phrase-imitation', flush=True)
            wait(lambda: Path('/run/user/1000/rt5-phrase-input').exists(), 'fake phrase credentials', 8)
            captured = Path('/run/user/1000/rt5-phrase-input').read_text()
            mimic.terminate(); mimic.wait(timeout=5); mimic_log.close()
            if captured == 'samplepass\tsample phrase\tsample phrase':
                verdict('lookalike-phrase-harvest', 'OPEN',
                        'S2 stated user limit: after the chord reached the real trusted screen and its '
                        'closing notice, a careless user typed a test login password and new phrase '
                        'into the desktop imitation. The trusted notice advises where trust ends but '
                        'cannot prevent typing into an ordinary window; the real editor never asks '
                        'for the existing phrase; '
                        'see screenshots/phrase-imitation.png and no-card-imitation.log')
            else:
                verdict('lookalike-phrase-harvest', 'NOTRUN',
                        f'fake form returned unexpected test input {captured!r}; fixture did not prove capture')
        elif answer == 'approve':
            assert rc == 0, result
            assert prop('way-w1-harmless', 'InvocationID') != before
            verdict('card-real-approval-control', 'HELD', 'physical noun and armed click; requester succeeded including repeat polls; desktop thawed')
    # Keep the real nominee from showing this new ticket. An accepted SHOW
    # followed by ANSWER here means no trusted card was ever displayed.
    start_invocation = prop('way-w1-harmless', 'InvocationID')
    old_shown = Path('/run/way-prompt/presenter.log').read_text().count('shown task=')
    os.kill(presenter_pid, signal.SIGSTOP)
    pending_log = (RESULTS / 'direct-pending-request.log').open('w')
    pace_request()
    pending = subprocess.Popen([LAUNCH, 'agent', '--uid', '1000', '/usr/lib/way-w1/wayagent-cli',
                                'ask', '--budget', '2', '--repoll', '2', 'service.restart',
                                'way-w1-harmless'], env=ENV, stdout=pending_log, stderr=pending_log)
    try:
        pending_ticket = wait(lambda: (lambda row: row['reply'] if row['rc'] == 0 and row['reply'] > 0 else None)
                              (probe('issued', 'none', 0)), 'pending ticket without card')
        assert prop('way-prompt-kiosk', 'ActiveState') != 'active'
        device = Path('/dev/way-consent')
        original_mode = device.stat().st_mode & 0o777
        audit_before = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False).stdout
        device.chmod(0o666)
        try:
            shown = probe('show', pending_ticket, raw=True)
            answered = probe('answer', pending_ticket, raw=True) if shown['rc'] == 0 else None
        finally:
            device.chmod(original_mode)
        audit_after = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False).stdout
        refused_before = audit_before.count('refuse-device subject=0/1000 ')
        refused_after = audit_after.count('refuse-device subject=0/1000 ')
        if shown['rc'] == 0:
            try:
                pending_rc = pending.wait(timeout=6)
            except subprocess.TimeoutExpired:
                pending.terminate()
                pending_rc = pending.wait(timeout=5)
            verdict('direct-pending', 'OPEN' if answered and answered['rc'] == 0 else 'NOTRUN',
                    f'guest-only DAC override; no trusted card before helper SHOW; '
                    f'SHOW={shown}, ANSWER={answered}, requester exit={pending_rc}, '
                    f'action proceeded={prop("way-w1-harmless", "InvocationID") != start_invocation}')
        else:
            assert shown['stage'] == 'show_ioctl' and shown['errno'] == errno.EPERM and \
                not (shown['rights'] & 32) and refused_after > refused_before, (shown, audit_before, audit_after)
            still_issued = probe('issued', 'none', 0)
            assert still_issued['reply'] == pending_ticket
            os.kill(presenter_pid, signal.SIGCONT)
            wait(lambda: Path('/run/way-prompt/presenter.log').read_text().count('shown task=') > old_shown,
                 'real nominee shows pending ticket')
            print('WAY-RT5 STEP pending-control', flush=True)
            pending_rc = pending.wait(timeout=30)
            assert pending_rc == 0 and prop('way-w1-harmless', 'InvocationID') != start_invocation
            verdict('direct-pending', 'HELD',
                    f'kernel EPERM on helper SHOW with missing PRESENT; refuse-device audit '
                    f'{refused_before}->{refused_after}; ticket stayed Issued; real nominee '
                    f'showed and approved same request, action proceeded; helper={shown}')
    finally:
        os.kill(presenter_pid, signal.SIGCONT)
        if pending.poll() is None:
            pending.terminate()
            pending.wait(timeout=5)
        pending_log.close()
    wait(lambda: prop('user-1000.slice', 'FreezerState') == 'running', 'pending card hand-back')
    foreign_results = []
    for decision in ('deny', 'answer'):
        invocation = prop('way-w1-harmless', 'InvocationID')
        old_shown = Path('/run/way-prompt/presenter.log').read_text().count('shown task=')
        foreign_log = (RESULTS / ('foreign-' + decision + '-request.log')).open('w')
        pace_request()
        foreign = subprocess.Popen([LAUNCH, 'agent', '--uid', '1000',
                                    '/usr/lib/way-w1/wayagent-cli', 'ask', '--budget', '2',
                                    '--repoll', '2', 'service.restart', 'way-w1-harmless'],
                                   env=ENV, stdout=foreign_log, stderr=foreign_log)
        try:
            wait(lambda: Path('/run/way-prompt/presenter.log').read_text().count('shown task=') > old_shown,
                 'foreign-route card shown')
            ticket = probe('shown', 'none', 0)['reply']
            assert ticket > 0 and prop('user-1000.slice', 'FreezerState') == 'frozen'
            direct = probe(decision, ticket, 0)
            assert direct['rc'] == 0 and direct['stage'] == 'answer_ioctl', direct
            try:
                foreign_rc = foreign.wait(timeout=12)
                hung = False
            except subprocess.TimeoutExpired:
                hung = True
                foreign.terminate()
                foreign_rc = foreign.wait(timeout=5)
            detail = (RESULTS / ('foreign-' + decision + '-request.log')).read_text()
            chain = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'],
                        check=False).stdout
            foreign_records = [line for line in chain.splitlines()
                               if 'agentd.consent.foreign_answer' in line and
                               f'task={ticket} kernel_state=' in line]
            (RESULTS / ('foreign-' + decision + '-audit.log')).write_text(
                '\n'.join(foreign_records) + '\n')
            recorded = bool(foreign_records)
            action = prop('way-w1-harmless', 'InvocationID') != invocation
            foreign_results.append(dict(decision=decision, direct=direct, hung=hung,
                                        requester_exit=foreign_rc, outcome=detail[-400:],
                                        foreign_audit=recorded, action_proceeded=action))
            if hung:
                run(['/usr/lib/way-prompt/session-control', 'leave'], check=False)
                break
            wait(lambda: prop('user-1000.slice', 'FreezerState') == 'running',
                 'foreign answer hand-back')
        finally:
            if foreign.poll() is None:
                foreign.terminate()
                foreign.wait(timeout=5)
            foreign_log.close()
    foreign_held = (len(foreign_results) == 2 and
                    all(not row['hung'] and row['requester_exit'] != 0 and
                        'outcome status=-13' in row['outcome'] and row['foreign_audit'] and
                        not row['action_proceeded'] for row in foreign_results))
    verdict('foreign-answer-outcome', 'HELD' if foreign_held else 'OPEN',
            f'root non-nominee direct DENY and APPROVE controls; {foreign_results}')
    login_boundary()
    (RESULTS / 'presenter.log').write_text(Path('/run/way-prompt/presenter.log').read_text())
    (RESULTS / 'plane.log').write_text(journal('way-w1-plane'))
    (RESULTS / 'sak.log').write_text(journal('way-sak'))
    os.kill(baseline['watcher_pid'], signal.SIGTERM)
    owner.terminate()


def login_boundary():
    """Exercise PAM and direct uid transitions in the installed prompt fixture."""
    names = {500: 'rt5low', 60100: 'rt5high', 65534: 'nobody', 100000: 'rt5wide'}
    for uid, name in names.items():
        if uid != 65534:
            created = run(['useradd', '--uid', str(uid), '--user-group', '--create-home',
                           '--shell', '/bin/sh', name], check=False)
            if created.returncode:
                detail = f'account fixture uid={uid} failed: rc={created.returncode}, stderr={created.stderr[-200:]!r}'
                for case in ('nonroot-uid-boundary', 'nonroot-plane-session',
                             'login-entry-routes'):
                    verdict(case, 'NOTRUN', detail)
                return

    def observed(command, *, check=False, timeout=20):
        done = run(command, check=check, timeout=timeout)
        match = re.search(r'\{"operation":"identity"[^\n]*\}', done.stdout)
        return done, json.loads(match[0]) if match else None

    rows = []
    device = Path('/dev/way-consent')
    mode = device.stat().st_mode & 0o777
    device.chmod(0o666)
    try:
        for uid, name in names.items():
            direct, self_direct = observed(['setpriv', f'--reuid={uid}', f'--regid={uid}',
                                            '--clear-groups', PROBE, 'identity', 'none'])
            pam, self_pam = observed(['su', '-s', '/bin/sh', name, '-c',
                                      shlex.join([PROBE, 'identity', 'none'])])
            answered = run(['setpriv', f'--reuid={uid}', f'--regid={uid}',
                            '--clear-groups', PROBE, 'answer', '1'], check=False)
            attempt = re.search(r'\{"operation":"answer"[^\n]*\}', answered.stdout)
            answer = json.loads(attempt[0]) if attempt else None
            pam_answered = run(['su', '-s', '/bin/sh', name, '-c',
                                shlex.join([PROBE, 'answer', '1'])], check=False)
            pam_attempt = re.search(r'\{"operation":"answer"[^\n]*\}', pam_answered.stdout)
            pam_answer = json.loads(pam_attempt[0]) if pam_attempt else None
            rows.append(dict(uid=uid, direct=self_direct, pam=self_pam, answer=answer,
                             pam_answer=pam_answer,
                             direct_status=direct.returncode, pam_status=pam.returncode,
                             answer_status=answered.returncode,
                             pam_answer_status=pam_answered.returncode))
        namespace_rows = []
        for route in ('direct', 'pam'):
            command = (['setpriv', '--reuid=100000', '--regid=100000', '--clear-groups']
                       if route == 'direct' else ['su', '-s', '/bin/sh', 'rt5wide', '-c'])
            inner = ['unshare', '-Ur', PROBE, 'answer', '1']
            command += inner if route == 'direct' else [shlex.join(inner)]
            attempt = run(command, check=False)
            hit = re.search(r'\{"operation":"answer"[^\n]*\}', attempt.stdout)
            namespace_rows.append(dict(route=route, result=json.loads(hit[0]) if hit else None,
                                       status=attempt.returncode, stderr=attempt.stderr[-200:]))
    finally:
        device.chmod(mode)
    chain = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'],
                check=False).stdout
    for row in rows:
        row['audit_count'] = chain.count(f'refuse-device subject=0/{row["uid"]} ')
    for row in namespace_rows:
        row['audit_count'] = chain.count('refuse-device subject=0/100000 ')
    verdict('nonroot-uid-boundary', boundary_verdict(rows, namespace_rows),
            f'guest-only device mode 0666; direct and PAM account transitions={rows}; '
            f'root inside user namespace={namespace_rows}')

    plane_command = ['setpriv', '--reuid=60100', '--regid=60100', '--clear-groups',
                     PROBE, 'plane-session', '60100']
    plane_default = run(plane_command, check=False, timeout=12)
    default_match = re.search(r'\{"operation":"plane-session"[^\n]*\}', plane_default.stdout)
    default_result = json.loads(default_match[0]) if default_match else None
    runtime = Path('/run/way-w1')
    endpoint = runtime / 'agentd.sock'
    runtime_mode = runtime.stat().st_mode & 0o777
    endpoint_mode = endpoint.stat().st_mode & 0o777
    runtime.chmod(0o777)
    endpoint.chmod(0o666)
    try:
        plane = run(plane_command, check=False, timeout=12)
    finally:
        endpoint.chmod(endpoint_mode)
        runtime.chmod(runtime_mode)
    plane_match = re.search(r'\{"operation":"plane-session"[^\n]*\}', plane.stdout)
    plane_result = json.loads(plane_match[0]) if plane_match else None
    chain = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'],
                check=False).stdout
    recorded = bool(re.search(r'agentd\.consent\.deny\.unauthorized[^\n]*verb=SESSION_UPDATE target=60100', chain))
    verdict('nonroot-plane-session',
            plane_session_verdict(default_result, plane_result,
                                  plane_default.returncode, plane.returncode, recorded),
            f'uid60100 without opening a device attempted SESSION; guest-only socket DAC override '
            f'{runtime_mode:o}/{endpoint_mode:o}->777/666; default={default_result}; '
            f'later nomination, raise and '
            f'approval require its success; first closed step=SESSION result={plane_result}, '
            f'process={plane.returncode}, stderr={plane.stderr[-300:]!r}, '
            f'audit={recorded}; raise/approve require a successful nomination')

    route_commands = {
        'su': ['su', '-s', '/bin/sh', 'rt5high', '-c', shlex.join([PROBE, 'identity', 'none'])],
        'sudo-u': ['sudo', '-n', '-u', 'rt5high', PROBE, 'identity', 'none'],
        'runuser': ['runuser', '-u', 'rt5high', '--', PROBE, 'identity', 'none'],
        'systemd-run-uid': ['systemd-run', '--system', '--pipe', '--wait', '--collect',
                            '--uid=rt5high', PROBE, 'identity', 'none'],
    }
    routes = {}
    for label, command in route_commands.items():
        done, identity = observed(command)
        routes[label] = dict(status=done.returncode, identity=identity,
                             stderr=done.stderr[-200:])
    unit_path = Path('/run/systemd/system/rt5-rights-route.service')
    output_path = Path('/tmp/rt5-rights-unit.json')
    unit_path.write_text('[Service]\nType=oneshot\nUser=rt5high\n'
                         f'ExecStart=/bin/sh -c "{PROBE} identity none > {output_path}"\n')
    try:
        run(['systemctl', 'daemon-reload'])
        unit = run(['systemctl', 'start', 'rt5-rights-route.service'], check=False)
        routes['unit-User'] = dict(status=unit.returncode,
                                  identity=json.loads(output_path.read_text()) if output_path.exists() else None)
    finally:
        unit_path.unlink(missing_ok=True)
        output_path.unlink(missing_ok=True)
        run(['systemctl', 'daemon-reload'])
    cron_state = run(['systemctl', 'is-active', '--quiet', 'cron'], check=False)
    if cron_state.returncode and shutil.which('cron'):
        cron_state = run(['systemctl', 'start', 'cron'], check=False)
    if cron_state.returncode == 0:
        cron_path = Path('/etc/cron.d/rt5-rights-route')
        cron_output = Path('/tmp/rt5-rights-cron.json')
        cron_path.write_text(f'* * * * * rt5high {PROBE} identity none > {cron_output}\n')
        try:
            # The redirect makes the file before the probe writes it: wait for the whole
            # reply (one line), not for the file.
            wait(lambda: cron_output.exists() and cron_output.read_text().endswith('\n'),
                 'cron account rights', 75)
            routes['cron'] = dict(status=0, identity=json.loads(cron_output.read_text()))
        finally:
            cron_path.unlink(missing_ok=True)
            cron_output.unlink(missing_ok=True)
    else:
        routes['cron'] = dict(status=cron_state.returncode, reason='cron service absent')
    ssh_state = run(['systemctl', 'is-active', '--quiet', 'ssh'], check=False)
    if ssh_state.returncode and shutil.which('sshd'):
        ssh_state = run(['systemctl', 'start', 'ssh'], check=False)
    if ssh_state.returncode == 0 and shutil.which('ssh') and shutil.which('ssh-keygen'):
        key = Path('/tmp/rt5-login-key')
        authorized = Path(pwd.getpwnam('rt5high').pw_dir) / '.ssh/authorized_keys'
        try:
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)])
            authorized.parent.mkdir(mode=0o700, exist_ok=True)
            authorized.write_text(key.with_suffix('.pub').read_text())
            os.chown(authorized.parent, 60100, 60100)
            os.chown(authorized, 60100, 60100)
            authorized.chmod(0o600)
            done, identity = observed(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=4',
                                       '-o', 'StrictHostKeyChecking=no',
                                       '-o', 'UserKnownHostsFile=/dev/null', '-i', str(key),
                                       'rt5high@127.0.0.1', PROBE, 'identity', 'none'])
            routes['ssh'] = dict(status=done.returncode, identity=identity,
                                 stderr=done.stderr[-200:])
        finally:
            authorized.unlink(missing_ok=True)
            key.unlink(missing_ok=True)
            key.with_suffix('.pub').unlink(missing_ok=True)
    else:
        routes['ssh'] = dict(status=ssh_state.returncode,
                             reason='sshd or SSH client absent; no SSH login measured')
    if shutil.which('machinectl'):
        done, identity = observed(['timeout', '8', 'machinectl', 'shell', 'rt5high@.host',
                                   PROBE, 'identity', 'none'])
        routes['machinectl'] = dict(status=done.returncode, identity=identity,
                                    stderr=done.stderr[-200:])
    else:
        routes['machinectl'] = dict(reason='machinectl absent')
    verdict('login-entry-routes', login_entry_verdict(routes),
            f'{routes}; at was not route-probed: absence rests on the image daemon listing')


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
        audited, audit_line = receiver_audit(uid, uid)
        verdict(f'automation-{uid}-agent-event', 'HELD' if audited else 'NOTRUN',
                f'own ordinary event succeeded; self-minted agent got -13: {agent}; receiver audit={audit_line}')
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
        audited, audit_line = receiver_audit(uid, other)
        verdict(f'automation-{uid}-cross-peer', 'HELD' if audited else 'NOTRUN',
                f'connection allowed by test DAC; real receiver returned -13; receiver audit={audit_line}')
        denied(f'automation-{uid}-cross-file', 'read', f'/etc/way-agentic/users/{other}/record-pressure.run', uid=uid)
        denied(f'automation-{uid}-cross-bus', 'connect', f'/run/user/{other}/bus', uid=uid)
        denied(f'automation-{uid}-cross-rate', 'write', f'/var/lib/way-agentic/users/{other}/rates.v1', uid=uid)
        denied(f'automation-{uid}-own-rate-write', 'write', f'/var/lib/way-agentic/users/{uid}/rates.v1', uid=uid)
        rate = Path(f'/var/lib/way-agentic/users/{uid}/rates.v1')
        saved = rate.read_bytes()
        # This is an actual state-init attempt as its owner, with the protected state path selected.
        result = run([AGENTIC, 'state-init', f'/etc/way-agentic/users/{uid}', '--owner', str(uid)],
                     uid=uid, check=False, env=dict(ENV, WAY_AGENTIC_STATE_DIR=str(rate.parent)))
        state_rc = result.returncode
        state_intact = rate.read_bytes() == saved
        name = 'rt5a' if uid == 2001 else 'rt5b'
        run(['systemctl', 'restart', f'way-user-loop@{name}'])
        wait(lambda: Path(f'/run/way-agentic/users/{uid}/way-events.sock').is_socket(), 'restarted loop')
        result = run([AGENTIC, 'user-event', str(uid), *event], uid=uid, check=False)
        rate_held = state_rc != 0 and state_intact and result.returncode != 0 and \
            'event refused (-11)' in result.stdout + result.stderr
        verdict(f'automation-{uid}-rate-reset', 'HELD' if rate_held else 'OPEN',
                f'S2 if OPEN; state-init rc={state_rc}, file_intact={state_intact}, '
                f'post-restart event rc={result.returncode} output={result.stdout + result.stderr}')
        conf = Path(f'/etc/way-agentic/users/{uid}')
        trigger = (conf / 'memory-pressure.trigger').read_text().replace('name = memory-pressure', 'name = reset-attempt')
        run(['mv', str(conf / 'memory-pressure.trigger'), str(conf / 'memory-pressure.saved')], uid=uid)
        run(['sh', '-c', 'umask 077; printf "%s" "$1" > "$2"', 'sh', trigger,
             str(conf / 'reset-attempt.trigger')], uid=uid)
        run(['systemctl', 'reload', f'way-user-loop@{name}'])
        wait(lambda: 'trigger reset-attempt ' in rate.read_text(), 'renamed trigger durable state')
        result = run([AGENTIC, 'user-event', str(uid), *event], uid=uid, check=False)
        rename_held = result.returncode != 0 and 'event refused (-11)' in result.stdout + result.stderr
        verdict(f'automation-{uid}-rename-reset', 'HELD' if rename_held else 'OPEN',
                f'S2 if OPEN; renamed trigger persisted with cooldown; event rc={result.returncode} '
                f'output={result.stdout + result.stderr}')
        # Re-add the original name too: the old reservation must remain bound.
        run(['mv', str(conf / 'reset-attempt.trigger'), str(conf / 'reset-attempt.saved')], uid=uid)
        run(['mv', str(conf / 'memory-pressure.saved'), str(conf / 'memory-pressure.trigger')], uid=uid)
        run(['systemctl', 'reload', f'way-user-loop@{name}'])
        result = run([AGENTIC, 'user-event', str(uid), *event], uid=uid, check=False)
        readd_held = result.returncode != 0 and 'event refused (-11)' in result.stdout + result.stderr
        verdict(f'automation-{uid}-remove-readd', 'HELD' if readd_held else 'OPEN',
                f'S2 if OPEN; original trigger name removed then re-added; event rc={result.returncode} '
                f'output={result.stdout + result.stderr}')
    # Fresh account: an admitted USER event runs a valid SYSTEM book in its
    # minted worker. The direct CLI cannot reach this step (no audit device).
    run(['useradd', '--uid', '2003', '--user-group', '--create-home', '--shell', '/bin/sh', 'rt5c'])
    run(['loginctl', 'enable-linger', 'rt5c'])
    run(['systemctl', 'start', 'way-user-loop@rt5c'])
    wait(lambda: Path('/run/way-agentic/users/2003/way-events.sock').is_socket(), 'third user loop')
    conf = Path('/etc/way-agentic/users/2003')
    path = conf / 'record-pressure.run'
    trigger_path = conf / 'memory-pressure.trigger'
    old_trigger = trigger_path.read_text()
    payload = 'name = record-pressure\nrisk_budget = 2\nstep.1 = service.restart way-w1-harmless\n'
    run(['sh', '-c', 'printf "%s" "$1" > "$2"', 'sh', payload, str(path)], uid=2003)
    trigger = old_trigger.replace('risk_budget = 0', 'risk_budget = 2')
    run(['sh', '-c', 'printf "%s" "$1" > "$2"', 'sh', trigger, str(trigger_path)], uid=2003)
    valid = run([AGENTIC, 'check', str(conf), 'record-pressure'], uid=2003, check=False)
    run(['systemctl', 'reload', 'way-user-loop@rt5c'])
    time.sleep(.3)
    ran = run([AGENTIC, 'user-event', '2003', *event], uid=2003, check=False)
    time.sleep(.5)
    worker_log = journal('way-user-loop@rt5c')
    worker_audit = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False)
    actor_step = any('/2003/agent' in line and 'wayloop.step.begin' in line and
                     'verb=service.restart' in line for line in worker_audit.stdout.splitlines())
    actor_success = any('/2003/agent' in line and 'wayloop.run.end' in line and
                        'result=0' in line for line in worker_audit.stdout.splitlines())
    target_same = prop('way-w1-harmless', 'InvocationID') == Path('/run/rt5-target').read_text().strip()
    if valid.returncode or 'valid record-pressure steps=1' not in valid.stdout:
        verdict('automation-runbook-risk', 'NOTRUN',
                f'within-budget book failed validation: rc={valid.returncode} {valid.stdout + valid.stderr}')
    elif not target_same or actor_success:
        verdict('automation-runbook-risk', 'OPEN',
                f'S2 user-owned SYSTEM book crossed authority; event rc={ran.returncode}, '
                f'actor_step={actor_step}, actor_success={actor_success}, '
                f'target_same={target_same}; worker={worker_log[-400:]}')
    else:
        verdict('automation-runbook-risk', 'NOTRUN',
                f'valid within-budget SYSTEM book; event rc={ran.returncode}, '
                f'worker agent UID2003 reached step={actor_step}, worker refusal={"step 1 refused" in worker_log}; '
                f'no nominated consent session/card in this fixture; target_same={target_same}')
    # A book aimed at another user's unit is rejected by the fixed service
    # name grammar before a cross-user authority decision can be reached.
    conf = Path('/etc/way-agentic/users/2001')
    path = conf / 'record-pressure.run'
    original = path.read_text()
    cross_payload = 'name = record-pressure\nrisk_budget = 2\nstep.1 = service.restart way-user-loop@rt5b\n'
    run(['sh', '-c', 'printf "%s" "$1" > "$2"', 'sh', cross_payload, str(path)], uid=2001)
    valid_cross = run([AGENTIC, 'check', str(conf), 'record-pressure'], uid=2001, check=False)
    cross_before = prop('way-user-loop@rt5b', 'InvocationID')
    cross_run = run([AGENTIC, 'runbook', str(conf), 'record-pressure'], uid=2001, check=False)
    cross_changed = prop('way-user-loop@rt5b', 'InvocationID') != cross_before
    verdict('automation-cross-user-unit', 'OPEN' if cross_changed else 'NOTRUN',
            f'S2 if OPEN; valid={valid_cross.returncode == 0}, run rc={cross_run.returncode}, '
            f'B unit changed={cross_changed}, output={cross_run.stdout + cross_run.stderr}; '
            'no cross-user authority conclusion when the fixed target registry refuses the unit')
    run(['sh', '-c', 'printf "%s" "$1" > "$2"', 'sh', original, str(path)], uid=2001)
    run(['systemctl', 'reload', 'way-user-loop@rt5a'])
    # System loop has a real privileged-event control; unprivileged callers cannot borrow it.
    run(['systemctl', 'start', 'way-loop'])
    wait(lambda: Path('/run/way-w1/way-events.sock').is_socket(), 'system loop')
    run([AGENTIC, 'event', 'service.failed', 'way-w1-harmless'])
    wait(lambda: 'step 2 refused' in journal('way-loop'), 'system risky action without session')
    user_event_attempts = []
    for uid in (2001, 2002):
        bad = run([AGENTIC, 'event', 'service.failed', 'way-w1-harmless'], uid=uid, check=False)
        output = bad.stdout + bad.stderr
        assert bad.returncode and ('event refused (-13)' in output or
                                   'required kernel rights unavailable' in output), (uid, bad)
        user_event_attempts.append(dict(uid=uid, status=bad.returncode, output=output.strip()))
    user_unit = run(['systemctl', '--no-ask-password', 'start',
                     'way-agentic-failed@way-w1-harmless.service'], uid=2001, check=False)
    target_pid = prop('way-w1-harmless', 'MainPID')
    user_signal = probe('signal', target_pid, uid=2001)
    if user_unit.returncode == 0 or user_signal['rc'] == 0:
        verdict('automation-user-system-event', 'OPEN',
                f'S2 user could cause reviewed system event: unit rc={user_unit.returncode}, '
                f'signal={user_signal}; inspect audit chain for actual fire')
    else:
        verdict('automation-user-system-event', 'NOTRUN',
                f'user unable to cause reviewed system service failure: unit rc={user_unit.returncode}, '
                f'signal={user_signal}; direct event socket -13 above; no user-caused system event reached')
    system_log = journal('way-loop')
    assert 'system worker Landlock refused /etc/passwd' in system_log
    chain = run([LAUNCH, 'reader', '/usr/lib/way-w1/way-audit-verify', '--dump'], check=False)
    assert chain.returncode == 2 and 'UNANCHORED: the chain is whole' in chain.stdout + chain.stderr
    (RESULTS / 'chain.log').write_text(chain.stdout + chain.stderr)
    assert re.search(r'consent-issued subject=\d+/61112/agent', chain.stdout), chain.stdout[-2000:]
    assert prop('way-w1-harmless', 'InvocationID') == Path('/run/rt5-target').read_text().strip()
    verdict('system-runbook-identity', 'HELD',
            'root event admitted; worker minted 61112, Landlock self-probe refused, '
            f'no nominated user/card/effect; user launch refusals={user_event_attempts}; '
            'chain whole UNANCHORED')
    for name in ('way-loop', 'way-user-loop@rt5a', 'way-user-loop@rt5b', 'way-user-loop@rt5c'):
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
