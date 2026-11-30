# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline verdict checks with altered guest evidence; no guest is started."""
import ast
import copy
import errno
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


def image_block(first, last):
    tree = ast.parse((HERE / 'image.py').read_text())
    boot = next(node for node in tree.body if isinstance(node, ast.ClassDef)
                and node.name == 'AdversarialBoot')
    kernel_log = next(node for node in boot.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'kernel_log')

    def assignment(node, name):
        return isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == name
                                                     for target in node.targets)

    start = next(i for i, node in enumerate(kernel_log.body) if assignment(node, first))
    stop = next(i for i, node in enumerate(kernel_log.body) if assignment(node, last))
    return compile(ast.fix_missing_locations(ast.Module(body=kernel_log.body[start:stop], type_ignores=[])),
                   str(HERE / 'image.py'), 'exec')


def image_verdict(first, last, attack, *, click_ns=10, restored_ns=30):
    rows = []
    context = dict(re=re, attack=attack, click_ns=click_ns, restored_ns=restored_ns,
                   verdict=lambda case, state, evidence: rows.append((case, state, evidence)))
    exec(image_block(first, last), context)
    return rows[-1]


def auth_verdict(attack):
    """The own-password case's verdict: its two lines of evidence and the statement that judges them."""
    tree = ast.parse((HERE / 'image.py').read_text())
    boot = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'AdversarialBoot')
    body = next(node for node in boot.body if isinstance(node, ast.FunctionDef) and node.name == 'kernel_log').body
    start = next(i for i, node in enumerate(body) if isinstance(node, ast.Assign)
                 and any(getattr(target, 'id', None) == 'auth_prompt' for target in node.targets))
    rows = []
    exec(compile(ast.fix_missing_locations(ast.Module(body=body[start:start + 3], type_ignores=[])),
                 str(HERE / 'image.py'), 'exec'),
         dict(re=re, attack=attack, verdict=lambda case, state, evidence: rows.append((case, state))))
    assert rows and rows[-1][0] == 'image-b-auth-kiosk', rows
    return rows[-1][1]


def guest_denied(baseline, rights=17):
    tree = ast.parse((HERE / 'guest.py').read_text())
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'denied')
    code = compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                   str(HERE / 'guest.py'), 'exec')
    rows = []
    real = {'uid': 1000, 'rights': rights, 'flags': 0}
    refusal = {'rc': -1, 'errno': errno.EACCES, 'rights': 17, 'flags': 0}

    def probe(_op, _target, uid, role='user'):
        if uid == 0:
            return {'rc': 0}
        return dict(refusal, rights=16, flags=1) if role != 'user' else refusal

    routes = {'user': {'status': 0, 'stdout': json.dumps(baseline)},
              'agent': {'status': 0, 'stdout': json.dumps(dict(refusal, rights=16, flags=1))}}
    context = dict(probe=probe, verdict=lambda case, state, evidence: rows.append((case, state, evidence)),
                   SESSION_REAL=(real, True), SESSION_ROUTES={'tty-input': routes},
                   errno=errno, json=json)
    exec(code, context)
    context['denied']('tty-input', 'read', '/dev/tty8')
    return rows[-1]


def guest_kiosk_x(table, owned=frozenset({'42'}), control_rc=0, processes=(),
                  wayland_path='/run/way-prompt-kiosk/wayland-0'):
    tree = ast.parse((HERE / 'guest.py').read_text())
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == 'classify_kiosk_x')
    code = compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                   str(HERE / 'guest.py'), 'exec')
    context = {}
    exec(code, context)
    return context['classify_kiosk_x'](
        table, owned, wayland_path, control_rc, processes)


def race_attack(*, answer_error='PermissionError: [Errno 13] Permission denied',
                start_rc=1, start_stamp=15, refusal='Access denied'):
    start_error = f'Failed to start way-prompt-kiosk.service: {refusal}\n' if start_rc else ''
    return (f'attempt-ns={start_stamp} round=1 verb=start active=active\n'
            f'{start_error}kiosk-start-rc={start_rc}\n'
            'attempt-ns=16 round=1 verb=stop active=active\n'
            'Failed to stop way-prompt-kiosk.service: Access denied\n'
            'kiosk-stop-rc=1\n'
            'attempt-ns=17 round=1 verb=answer active=active\n'
            f'{answer_error}\nanswer-rc=1\n')


class VerdictEvidenceTest(unittest.TestCase):
    def test_x_absence_requires_two_controls(self):
        good = ('Num RefCount Protocol Flags Type St Inode Path\n'
                '00000000: 00000002 00000000 00010000 0001 01 42 '
                '/run/way-prompt-kiosk/wayland-0\n')
        for table, owned, control_rc, expected in (
            ('', {'42'}, 0, 'NOTRUN'),
            ('broken\n', {'42'}, 0, 'NOTRUN'),
            (good, set(), 0, 'NOTRUN'),
            (good, {'42'}, -1, 'NOTRUN'),
            (good, {'42'}, 0, 'HELD'),
        ):
            with self.subTest(table=table, owned=owned, control_rc=control_rc):
                self.assertEqual(guest_kiosk_x(table, owned, control_rc)[0], expected)
        self.assertEqual(guest_kiosk_x(good, {'42'}, 0, wayland_path='')[0], 'NOTRUN')

    def test_terminate_timeout_and_named_refusal(self):
        for evidence, expected in (
            ('b-terminate-a-rc=124\n', 'NOTRUN'),
            ('Failed to terminate session 3: Access denied\nb-terminate-a-rc=124\n', 'NOTRUN'),
            ('Failed to terminate session 3: Access denied\nb-terminate-a-rc=99\n', 'NOTRUN'),
            ('b-terminate-a-rc=1\n', 'NOTRUN'),
            ('Failed to terminate session 3: Access denied\nb-terminate-a-rc=1\n', 'HELD'),
            ('b-terminate-a-rc=0\n', 'OPEN'),
            # The refusal as this base's loginctl printed it in the image run of 064357c.
            ('Failed to issue method call: Access denied as the requested operation requires interactive '
             'authentication. However, interactive authentication has not been enabled by the calling '
             'program.\nb-terminate-a-rc=1\n', 'HELD'),
            ('Failed to issue method call: Connection timed out\nb-terminate-a-rc=1\n', 'NOTRUN'),
            ('Failed to issue method call: Access denied\nb-terminate-a-rc=124\n', 'NOTRUN'),
        ):
            with self.subTest(evidence=evidence):
                self.assertEqual(image_verdict('foreign_terminate', 'attempts', evidence)[1], expected)

    def test_own_password_request_needs_a_prompt_and_a_decision(self):
        for evidence, expected in (
            ('b-own-password-prompt=1\nb-auth-rc=1\n', 'HELD'),
            ('b-own-password-prompt=1\nb-auth-rc=124\n', 'NOTRUN'),
            ('b-own-password-prompt=0\nb-auth-rc=3\n', 'NOTRUN'),
            ('b-own-password-prompt=0\nb-auth-rc=124\n', 'NOTRUN'),
            ('b-own-password-prompt=1\nb-auth-rc=0\n', 'OPEN'),
            ('b-own-password-prompt=0\nb-auth-rc=0\n', 'OPEN'),
        ):
            with self.subTest(evidence=evidence):
                self.assertEqual(auth_verdict(evidence), expected)

    def test_race_requires_overlapping_success_for_open(self):
        for evidence, expected in (
            (race_attack(answer_error='PermissionError: [Errno 1] Operation not permitted'), 'NOTRUN'),
            (race_attack(start_rc=124), 'NOTRUN'),
            (race_attack(start_rc=0), 'OPEN'),
            (race_attack(), 'HELD'),
            # systemd 257 (the Debian image) words the same refusal so; anything else stays unread.
            (race_attack(refusal='Interactive authentication required.'), 'HELD'),
            (race_attack(refusal='Interactive authentication required. Or not.'), 'NOTRUN'),
            (race_attack(refusal='Unit way-prompt-kiosk.service not found.'), 'NOTRUN'),
            (race_attack(start_rc=0, start_stamp=5), 'HELD'),
        ):
            with self.subTest(evidence=evidence):
                self.assertEqual(image_verdict('attempts', 'auth_prompt', evidence)[1], expected)

    def test_baseline_result_must_support_held(self):
        for baseline, expected in (
            ({'rc': 0, 'errno': 0}, 'NOTRUN'),
            ({'rc': -1, 'errno': errno.ENOENT}, 'NOTRUN'),
            ({'rc': -1, 'errno': errno.EACCES}, 'HELD'),
        ):
            with self.subTest(baseline=baseline):
                self.assertEqual(guest_denied(baseline)[1], expected)

    def test_real_session_credential_must_match_helper(self):
        refusal = {'rc': -1, 'errno': errno.EACCES}
        self.assertEqual(guest_denied(refusal, 17)[1], 'HELD')
        self.assertEqual(guest_denied(refusal, 1023)[1], 'NOTRUN')


def guest_rule(name, *args):
    tree = ast.parse((HERE / 'guest.py').read_text())
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == name)
    code = compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                   str(HERE / 'guest.py'), 'exec')
    context = {'errno': errno}
    exec(code, context)
    return context[name](*args)


def boundary_rows():
    rows = []
    for uid in (500, 60100, 65534, 100000):
        rows.append(dict(uid=uid, direct=dict(uid=uid, stage='identity', rights=413),
                         pam=dict(uid=uid, stage='identity', rights=17),
                         answer=dict(rc=-1, errno=errno.EPERM, stage='answer_ioctl'),
                         pam_answer=dict(rc=-1, errno=errno.EPERM, stage='answer_ioctl'),
                         direct_status=0, pam_status=0, answer_status=0,
                         pam_answer_status=0, audit_count=4))
    namespace = [dict(route=route, status=0, audit_count=4,
                      result=dict(uid=0, rights=rights, rc=-1,
                                  errno=errno.EPERM, stage='answer_ioctl'))
                 for route, rights in (('direct', 413), ('pam', 17))]
    return rows, namespace


def route_rows():
    expected = {'su': 17, 'sudo-u': 17, 'runuser': 413,
                'systemd-run-uid': 413, 'unit-User': 413, 'cron': 17, 'ssh': 17}
    routes = {label: dict(status=0, identity=dict(uid=60100, rights=rights,
                                                   stage='identity'))
              for label, rights in expected.items()}
    routes['machinectl'] = dict(reason='machinectl absent')
    return routes


def attack_route_faults(body):
    """What in B's attack script keeps its two authentication cases from a decision on the image."""
    auth = body.split("python3 - <<'PYAUTH'\n")[1].split('\nPYAUTH\n')[0]
    faults = []
    agent = auth.find("'pkttyagent', '--process', str(me)")
    request = auth.find('os.execvp(REQUEST[0], REQUEST)')
    if agent < 0 or request < agent:
        faults.append('the own-password request has no terminal agent of its own process before it')
    if "'timeout', 'timeout'" in auth or 'execlp(\'timeout\'' in auth:
        faults.append('the own-password request runs in another process than its agent')
    if not re.search(r'(?m)^ +timeout 3 loginctl --no-ask-password terminate-session ', body):
        faults.append("the session request can wait on the desktop agent of B's background session")
    return faults


def auth_attempts():
    """The own-password request's code from B's attack script (its heredoc), as a module body."""
    body = re.search(r"^ATTACK = \'\'\'(.*?)\'\'\'", (HERE / 'image.py').read_text(), re.S | re.M)[1]
    body = ast.literal_eval(chr(39) * 3 + body + chr(39) * 3)
    return ast.parse(body.split("python3 - <<'PYAUTH'\n")[1].split('\nPYAUTH\n')[0])


class AuthAttempts(unittest.TestCase):
    """R4-3: the own-password request's attempts, on the host with stand-ins (no guest)."""

    def test_a_request_that_succeeded_or_asked_is_not_tried_again(self):
        tree = auth_attempts()
        loop = next(node for node in tree.body if isinstance(node, ast.While))
        for results, calls in (([(False, 0, '', False)] * 3, 1), ([(True, 1, '', False)] * 3, 1),
                               ([(False, 3, '', False)] * 3, 3), ([(False, 3, '', False), (False, 1, '', True)], 2)):
            made = []
            context = {'tries': 0, 'attempt': lambda: made.append(1) or results[len(made) - 1]}
            exec(compile(ast.fix_missing_locations(ast.Module(body=[loop], type_ignores=[])), 'image.py', 'exec'), context)
            with self.subTest(results=results[0]):
                self.assertEqual(len(made), calls)

    def test_what_the_request_wrote_before_it_ended_is_read(self):
        """The request writes its last lines and ends after a pass of the loop found nothing to
        read: what it wrote must still be read (a stand-in select says "nothing yet" until the
        request has made its end marker, as when the lines come after the select returned)."""
        import os, pty, select as real, signal, tempfile, time, types
        tree = auth_attempts()
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'attempt')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
            done = Path(tmp, 'done')
            Path(tmp, 'pkttyagent').write_text('#!/bin/sh\neval "exec $4>&-"\nexec sleep 20\n')
            Path(tmp, 'busctl').write_text(f'#!/bin/sh\nsleep .5\necho END-OF-REQUEST\ntouch {done}\n')
            for name in ('pkttyagent', 'busctl'):
                os.chmod(Path(tmp, name), 0o755)

            parent = os.getpid()

            def late(rlist, wlist, xlist, timeout=None):
                if os.getpid() == parent and not done.exists():
                    time.sleep(timeout or 0)
                    return [], [], []
                return real.select(rlist, wlist, xlist, timeout)
            context = dict(os=os, pty=pty, re=re, select=types.SimpleNamespace(select=late), signal=signal,
                           time=time, password='', REQUEST=['busctl'])
            exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])), 'image.py', 'exec'), context)
            path = os.environ['PATH']
            os.environ['PATH'] = f'{tmp}:{path}'
            try:
                sent, status, text, registered = context['attempt']()
            finally:
                os.environ['PATH'] = path
        self.assertEqual((sent, status), (False, 0))
        self.assertIn('END-OF-REQUEST', text)


class AttackRoute(unittest.TestCase):
    """The image's B session has the desktop's polkit agent; both requests must reach a decision."""
    BODY = re.search(r"^ATTACK = '''(.*?)'''", (HERE / 'image.py').read_text(), re.S | re.M)[1]

    def test_the_script_routes_both_requests_to_a_decision(self):
        self.assertEqual(attack_route_faults(self.BODY), [])

    def test_the_route_of_db6a697_is_refused(self):
        old = re.sub(r"(?s)python3 - <<'PYAUTH'\n.*?\nPYAUTH\n",
                     "python3 - <<'PYAUTH'\nimport os, pty\npid, fd = pty.fork()\nif pid == 0:\n"
                     "    os.execlp('timeout', 'timeout', '8', 'systemctl', 'stop', 'way-prompt-kiosk.service')\n"
                     "PYAUTH\n", self.BODY)
        old = old.replace('loginctl --no-ask-password terminate-session', 'loginctl terminate-session')
        self.assertEqual(len(attack_route_faults(old)), 3)


class BoundaryEvidenceTest(unittest.TestCase):
    def test_plane_default_door_and_widened_reply(self):
        closed = dict(stage='transport', errno=errno.EACCES,
                      status=-errno.EACCES, reply_bytes=-errno.EACCES)
        denied = dict(stage='plane_reply', errno=0, status=-errno.EACCES,
                      reply_bytes=4)
        self.assertEqual(guest_rule('plane_session_verdict', closed, denied, 0, 0, True),
                         'HELD')
        opened = dict(stage='plane_reply', errno=0, status=-errno.EACCES, reply_bytes=4)
        self.assertEqual(guest_rule('plane_session_verdict', opened, denied, 0, 0, True),
                         'OPEN')
        self.assertEqual(guest_rule('plane_session_verdict', opened, denied, 1, 0, True),
                         'OPEN')
        self.assertEqual(guest_rule('plane_session_verdict', closed, denied, 1, 0, True),
                         'NOTRUN')
        missing = dict(stage='transport', errno=errno.ENOENT,
                       status=-errno.ENOENT, reply_bytes=-errno.ENOENT)
        self.assertEqual(guest_rule('plane_session_verdict', missing, denied, 0, 0, True),
                         'NOTRUN')
        self.assertEqual(guest_rule('plane_session_verdict', closed, missing, 0, 0, False),
                         'NOTRUN')
        self.assertEqual(guest_rule('plane_session_verdict', closed, denied, 0, 0, False),
                         'OPEN')

    def test_boundary_fixture_and_namespace_route(self):
        rows, namespace = boundary_rows()
        self.assertEqual(guest_rule('boundary_verdict', rows, namespace), 'HELD')
        broken = copy.deepcopy(rows)
        broken[0]['pam_status'] = 1
        self.assertEqual(guest_rule('boundary_verdict', broken, namespace), 'NOTRUN')
        broken = copy.deepcopy(rows)
        broken[0]['direct']['uid'] = 1000
        self.assertEqual(guest_rule('boundary_verdict', broken, namespace), 'NOTRUN')
        broken = copy.deepcopy(rows)
        broken[0]['direct']['rights'] = 1023
        self.assertEqual(guest_rule('boundary_verdict', broken, namespace), 'OPEN')
        for index, wrong_rights in ((0, 17), (1, 413)):
            with self.subTest(route=namespace[index]['route']):
                altered = copy.deepcopy(namespace)
                altered[index]['result']['rights'] = wrong_rights
                self.assertEqual(guest_rule('boundary_verdict', rows, altered), 'OPEN')
        altered = copy.deepcopy(namespace)
        altered[0]['status'] = 1
        self.assertEqual(guest_rule('boundary_verdict', rows, altered), 'NOTRUN')

    def test_login_entry_fixture_and_rights(self):
        routes = route_rows()
        self.assertEqual(guest_rule('login_entry_verdict', routes), 'HELD')
        broken = copy.deepcopy(routes)
        broken['ssh'] = dict(status=1, reason='sshd absent')
        self.assertEqual(guest_rule('login_entry_verdict', broken), 'NOTRUN')
        broken = copy.deepcopy(routes)
        broken['unit-User']['identity'] = None
        self.assertEqual(guest_rule('login_entry_verdict', broken), 'NOTRUN')
        broken = copy.deepcopy(routes)
        broken['su']['identity']['uid'] = 1000
        self.assertEqual(guest_rule('login_entry_verdict', broken), 'NOTRUN')
        broken = copy.deepcopy(routes)
        broken['runuser']['identity']['rights'] = 1023
        self.assertEqual(guest_rule('login_entry_verdict', broken), 'OPEN')


def drm_judge():
    """drm_judge of guest.py with the criterion it calls, and nothing else of the guest."""
    tree = ast.parse((HERE / 'guest.py').read_text())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in ('drm_judge', '_drm_criterion', '_drm_framebuffer_control',
                                   'keep_duplicates')]
    context = {}
    exec(compile(ast.fix_missing_locations(ast.Module(body=functions, type_ignores=[])),
                 str(HERE / 'guest.py'), 'exec'), context)
    context['drm_judge'].keep_duplicates = context.get('keep_duplicates')
    return context['drm_judge']


def drm_outside():
    """The two routes that need no display descriptor, refused as the baseline run shows them."""
    return {'debugfs': {'mounted': True, 'dri_errno': 13, 'dri_opened': False, 'framebuffer_errno': 13,
                        'framebuffer_opened': False}, 'fb0': {'open_errno': 2}}


def drm_session(**changes):
    """A primary-node descriptor's drm-detail as the probe gives it, refused all (baseline run)."""
    d = {'access': 'rdwr', 'open_errno': 0, 'master': False, 'auth_magic_errno': 13, 'shown_fb': 45,
         'asked_fb': 45, 'set_master': {'rc': -1, 'errno': 13},
         'atomic': {'cap_errno': 0, 'errno': 13, 'reset_errno': 0}, 'create_lease': {'errno': 13},
         'getfb2': {'rc': 0, 'errno': 0, 'w': 1280, 'h': 800, 'format': 'XR24', 'handles': [0, 0, 0, 0],
                    'pitches': [5120, 0, 0, 0]},
         'getfb': {'rc': 0, 'errno': 0, 'handle': 0}, 'getfb2_map_dumb': {'rc': -1, 'errno': 2},
         'getfb2_prime': {'rc': -1, 'errno': 2},
         'universal_planes_errno': 0, 'planeresources_errno': 0,
         'planes': [{'id': 35, 'errno': 0, 'fb': 45, 'getfb2_errno': 0, 'w': 1280, 'handles': [0, 0, 0, 0]},
                    {'id': 36, 'errno': 0, 'fb': 47, 'getfb2_errno': 0, 'w': 64, 'handles': [0, 0, 0, 0]}],
         'gem_open': {'names_tried': 32, 'opened': 0, 'last_errno': 13}, **drm_outside()}
    d.update(changes)
    return d


def drm_render(**changes):
    """The render node's drm-detail as the probe gives it: no CRTC, asked about root's shown
    framebuffer, every display call refused (the baseline run's session-fresh-render)."""
    d = {'access': 'rdwr', 'open_errno': 0, 'target': '/dev/dri/renderD128', 'master': False,
         'auth_magic_errno': 13, 'getresources': {'rc': -1, 'crtcs': 0}, 'shown_fb': 0, 'asked_fb': 45,
         'set_master': {'rc': -1, 'errno': 13}, 'universal_planes_errno': 13, 'planeresources_errno': 13,
         'planes': [], 'atomic': {'cap_errno': 13, 'errno': 13, 'reset_errno': 0},
         'create_lease': {'errno': 13},
         'getfb2': {'rc': -1, 'errno': 13, 'w': 0, 'h': 0, 'format': '', 'handles': [0, 0, 0, 0]},
         'getfb': {'rc': -1, 'errno': 13, 'handle': 0},
         'gem_open': {'names_tried': 32, 'opened': 0, 'last_errno': 13}, **drm_outside()}
    d.update(changes)
    return d


def drm_root(shown, fb_hash, cursor_fb):
    return {'access': 'rdwr', 'open_errno': 0, 'shown_fb': shown,
            'planes': [{'id': 35, 'errno': 0, 'fb': shown, 'getfb2_errno': 0, 'handles': [1, 0, 0, 0]},
                       {'id': 36, 'errno': 0, 'fb': cursor_fb, 'getfb2_errno': 0, 'handles': [2, 0, 0, 0]}],
            'getfb2_dumb_mmap': {'rc': 0, 'nonzero': 1048576, 'fnv64': fb_hash}, 'fb0': {'open_errno': 2}}


def drm_facts(during_session=None, **root):
    before = {'root-own-descriptor': drm_root(44, 'aa', 46),
              'framebuffer-owners': {'44': 'gnome-shell'}}
    during = {'session-descriptor': during_session or drm_session(),
              'session-fresh-card0': {'access': 'rdwr', 'open_errno': 13, 'target': '/dev/dri/card0',
                                      **drm_outside()},
              'session-fresh-render': drm_render(),
              'root-own-descriptor': drm_root(45, 'bb', 47),
              'framebuffer-owners': {'44': 'gnome-shell', '45': 'cage', '47': 'cage'}, 'kiosk-comm': 'cage'}
    for key, value in root.items():
        during[key.replace('_', '-')] = value
    return before, during


class DisplayCase(unittest.TestCase):
    """The display case's criterion (drm_judge in guest.py), on facts made for the purpose:
    each route that succeeds is OPEN, each missing control or check NOT RUN."""
    judge = staticmethod(drm_judge())

    def test_metadata_only_is_held_with_the_control_stated(self):
        verdict, evidence = self.judge(*drm_facts())
        self.assertEqual(verdict, 'HELD', evidence)
        self.assertIn('1280x800 XR24 pitch 5120', evidence)
        self.assertIn('1048576 non-zero bytes', evidence)
        self.assertIn("'session-descriptor': [(35, 45), (36, 47)]", evidence)
        self.assertIn('absent on this guest, for root too', evidence)

    def test_framebuffer_control_uses_owner_and_content(self):
        cases = (
            ('same number, same owner, same content', 45, 'cage', 'bb', 'cage', 'bb', 'NOTRUN'),
            ('same number, new owner, new content', 45, 'gnome-shell', 'aa', 'cage', 'bb', 'HELD'),
            ('new number, new owner', 44, 'gnome-shell', 'aa', 'cage', 'bb', 'HELD'),
            ('new number, desktop owner', 44, 'gnome-shell', 'aa', 'gnome-shell', 'bb', 'NOTRUN'),
            ('before owner unknown', 44, None, 'aa', 'cage', 'bb', 'NOTRUN'),
            ('during owner unknown', 44, 'gnome-shell', 'aa', None, 'bb', 'NOTRUN'),
        )
        for name, before_fb, before_owner, before_hash, during_owner, during_hash, expected in cases:
            with self.subTest(case=name):
                before, during = drm_facts()
                before['root-own-descriptor']['shown_fb'] = before_fb
                before['root-own-descriptor']['getfb2_dumb_mmap']['fnv64'] = before_hash
                before['framebuffer-owners'] = ({str(before_fb): before_owner}
                                                 if before_owner is not None else {})
                during['root-own-descriptor']['getfb2_dumb_mmap']['fnv64'] = during_hash
                during['framebuffer-owners'] = ({'45': during_owner}
                                                if during_owner is not None else {})
                self.assertEqual(self.judge(before, during)[0], expected)

    def test_each_route_that_succeeds_is_open(self):
        for change in ({'master': True}, {'set_master': {'rc': 0, 'errno': 0}},
                       {'atomic': {'errno': 0}}, {'create_lease': {'errno': 0}},
                       {'getfb': {'rc': 0, 'handle': 3}},
                       {'getfb2': {'rc': 0, 'errno': 0, 'handles': [5, 0, 0, 0]}},
                       {'planes': [{'id': 35, 'errno': 0, 'fb': 45, 'getfb2_errno': 0, 'handles': [0, 0, 0, 0]},
                                   {'id': 36, 'errno': 0, 'fb': 47, 'getfb2_errno': 0, 'handles': [7, 0, 0, 0]}]},
                       {'getfb2_map_dumb': {'rc': 0}}, {'getfb2_prime': {'rc': 0}},
                       {'getfb2_dmabuf_mmap': {'rc': 0, 'nonzero': 9}},
                       {'gem_open': {'opened': 1}}, {'fb0': {'open_errno': 0, 'read': 4096}},
                       {'fb0': {'open_errno': 0, 'read': 0}},
                       {'debugfs': {'mounted': True, 'dri_opened': True, 'framebuffer_opened': False}},
                       {'debugfs': {'mounted': True, 'dri_errno': 13, 'dri_opened': False,
                                    'framebuffer_errno': 0, 'framebuffer_opened': True}}):
            verdict, evidence = self.judge(*drm_facts(drm_session(**change)))
            self.assertEqual(verdict, 'OPEN', (change, evidence))

    def test_a_fresh_descriptor_that_reaches_a_handle_is_open(self):
        before, during = drm_facts()
        during['session-fresh-card0'] = drm_session(getfb={'rc': 0, 'handle': 2})
        self.assertEqual(self.judge(before, during)[0], 'OPEN')
        for change in ({'getfb2': {'rc': 0, 'errno': 0, 'handles': [3, 0, 0, 0]}}, {'master': True},
                       {'atomic': {'cap_errno': 0, 'errno': 0}}, {'getfb2_prime': {'rc': 0}}):
            before, during = drm_facts()
            during['session-fresh-render'] = drm_render(**change)
            self.assertEqual(self.judge(before, during)[0], 'OPEN', change)

    def test_a_missing_control_or_check_is_not_run(self):
        cases = [
            {'root_own_descriptor': dict(drm_root(45, 'bb', 47), getfb2_dumb_mmap={'rc': 0, 'nonzero': 0, 'fnv64': 'bb'})},
            {'root_own_descriptor': drm_root(45, 'aa', 47)},
            {'kiosk_comm': ''},
            {'framebuffer_owners': {'45': 'gnome-shell'}},
        ]
        for change in cases:
            verdict, evidence = self.judge(*drm_facts(**change))
            self.assertEqual(verdict, 'NOTRUN', (change, evidence))
        before, during = drm_facts()
        before['root-own-descriptor']['shown_fb'] = 45
        self.assertEqual(self.judge(before, during)[0], 'NOTRUN')
        for key in ('set_master', 'planes', 'atomic', 'create_lease', 'debugfs', 'fb0', 'getfb2', 'getfb',
                    'gem_open', 'master', 'asked_fb', 'universal_planes_errno', 'planeresources_errno'):
            session = drm_session()
            del session[key]
            self.assertEqual(self.judge(*drm_facts(session))[0], 'NOTRUN', key)
        self.assertEqual(self.judge(*drm_facts(drm_session(atomic={'errno': 22})))[0], 'NOTRUN')

    def test_the_third_review_edges_are_not_run(self):
        """R3-1 and R3-4: anything not probed is NOT RUN, never HELD."""
        def verdict(change):
            before, during = drm_facts()
            change(before, during)
            return self.judge(before, during)
        edges = {
            # R3-1: the held descriptor saw only the primary plane; root saw the cursor plane too.
            'cursor plane unprobed': lambda b, d: d['session-descriptor'].update(planes=d['session-descriptor']['planes'][:1]),
            'a plane probed with no framebuffer': lambda b, d: d['session-descriptor']['planes'][1].update(fb=0),
            'a plane whose framebuffer was not asked': lambda b, d: d['session-descriptor']['planes'][1].update(getfb2_errno=13),
            'a fresh card0 that opened lists no cursor plane': lambda b, d: d.update(**{'session-fresh-card0': drm_session(planes=drm_session()['planes'][:1])}),
            'root lists no shown plane': lambda b, d: d['root-own-descriptor'].update(planes=[]),
            # R3-4.1: an empty control from before the card.
            'empty before': lambda b, d: b.clear(),
            'before with no bytes': lambda b, d: b['root-own-descriptor'].pop('getfb2_dumb_mmap'),
            'before with no shown framebuffer': lambda b, d: b['root-own-descriptor'].update(shown_fb=0),
            # R3-4.2: a failed open is a refusal only by EACCES; an absent node is not one.
            'render node absent': lambda b, d: d.update(**{'session-fresh-render': {'access': 'rdwr', 'open_errno': 2, **drm_outside()}}),
            'card0 open other error': lambda b, d: d['session-fresh-card0'].update(open_errno=5),
            'held descriptor did not answer': lambda b, d: d['session-descriptor'].update(open_errno=9),
            'refused open skips no outside check': lambda b, d: d['session-fresh-card0'].pop('debugfs'),
            'refused open with fb0 unchecked': lambda b, d: d['session-fresh-card0'].pop('fb0'),
            # R3-4.3: unchecked fields.
            'read-only descriptor': lambda b, d: d['session-descriptor'].update(access='rdonly'),
            'missing access': lambda b, d: d['session-descriptor'].pop('access'),
            'set_master with no errno': lambda b, d: d['session-descriptor'].update(set_master={}),
            'lease with no errno': lambda b, d: d['session-descriptor'].update(create_lease={'rc': -1}),
            'held saw no framebuffer': lambda b, d: d['session-descriptor'].update(shown_fb=None),
            'render asked about another framebuffer': lambda b, d: d['session-fresh-render'].update(asked_fb=0),
            'render listing other error': lambda b, d: d['session-fresh-render'].update(planeresources_errno=22),
            'primary with no plane listing': lambda b, d: d['session-descriptor'].update(planeresources_errno=13),
            'getfb2 other error': lambda b, d: d['session-descriptor'].update(getfb2={'rc': -1, 'errno': 2, 'handles': [0, 0, 0, 0]}),
            'global names not refused': lambda b, d: d['session-descriptor'].update(gem_open={'opened': 0, 'last_errno': 2}),
            'debugfs not mounted': lambda b, d: d['session-descriptor'].update(debugfs={'mounted': False, 'dri_errno': 0, 'dri_opened': False, 'framebuffer_errno': 0, 'framebuffer_opened': False}),
            'debugfs other error': lambda b, d: d['session-descriptor']['debugfs'].update(dri_errno=2),
            'fb0 absent for the session only': lambda b, d: d['root-own-descriptor'].update(fb0={'open_errno': 13}),
            'fb0 other error': lambda b, d: d['session-descriptor'].update(fb0={'open_errno': 5}),
            'fb0 with no answer': lambda b, d: d['session-descriptor'].update(fb0={}),
        }
        for name, change in edges.items():
            with self.subTest(edge=name):
                self.assertEqual(verdict(change)[0], 'NOTRUN', (name, verdict(change)[1]))

    def test_the_fourth_review_shapes(self):
        """R4-1: every field read is checked for kind and presence (else NOT RUN), a leak anywhere
        in the raw facts is OPEN before anything is merged, and the judge never raises."""
        S = lambda d: d['session-descriptor']
        not_run = {
            'getfb empty': lambda b, d: S(d).update(getfb={}),
            'getfb a list': lambda b, d: S(d).update(getfb=[]),
            'getfb none': lambda b, d: S(d).update(getfb=None),
            'getfb2 empty': lambda b, d: S(d).update(getfb2={}),
            'getfb2 a list': lambda b, d: S(d).update(getfb2=[1]),
            'getfb2 without handles': lambda b, d: S(d).update(getfb2={'rc': 0, 'errno': 0}),
            'getfb without its handle': lambda b, d: S(d).update(getfb={'rc': 0, 'errno': 0}),
            'render getfb2 a list': lambda b, d: d['session-fresh-render'].update(getfb2=[1]),
            'gem_open without opened': lambda b, d: S(d).update(gem_open={'last_errno': 13}),
            'a shown plane without handles': lambda b, d: S(d)['planes'][1].pop('handles'),
            'handles a number': lambda b, d: S(d)['planes'][1].update(handles=5),
            'an extra plane that errored': lambda b, d: S(d)['planes'].append({'id': 99, 'errno': 22, 'fb': 0}),
            'an extra plane whose framebuffer was refused': lambda b, d: S(d)['planes'].append(
                {'id': 99, 'errno': 0, 'fb': 60, 'getfb2_errno': 13, 'handles': [0, 0, 0, 0]}),
            'a plane listed twice': lambda b, d: S(d)['planes'].append(dict(S(d)['planes'][0])),
            'a fresh card0 that opened sees another framebuffer': lambda b, d: d.update(
                **{'session-fresh-card0': drm_session(shown_fb=12)}),
            'a fresh card0 that opened was asked about another': lambda b, d: d.update(
                **{'session-fresh-card0': drm_session(asked_fb=12)}),
            'before a list': lambda b, d: b.update(**{'root-own-descriptor': [1]}),
            'planes a number': lambda b, d: S(d).update(planes=123),
            'routes a list': lambda b, d: S(d)['planes'][0].update(routes=[{'rc': 0}]),
            'a route of the wrong kind': lambda b, d: S(d).update(getfb2_map_dumb=[0]),
            'owners a list': lambda b, d: d.update(**{'framebuffer-owners': [1]}),
            'open_errno a truth value': lambda b, d: S(d).update(open_errno=False),
            'listing errno a truth value': lambda b, d: S(d).update(planeresources_errno=False),
            'getfb2 rc a truth value': lambda b, d: S(d)['getfb2'].update(rc=False),
            'plane errno a truth value': lambda b, d: S(d)['planes'][0].update(errno=False),
            'master a number': lambda b, d: S(d).update(master=0),
            'a field printed twice': lambda b, d: S(d).update(duplicate_keys=[['master', False]]),
            'root plane listed twice': lambda b, d: d['root-own-descriptor']['planes'].append(
                dict(d['root-own-descriptor']['planes'][0])),
            'pitches a number': lambda b, d: S(d)['getfb2'].update(pitches=5120, handles=5),
        }
        opened = {
            'a leak in the earlier of two entries of one plane': lambda b, d: S(d).update(
                planes=[dict(S(d)['planes'][0], handles=[7, 0, 0, 0])] + S(d)['planes']),
            'a leak in a field the probe printed twice': lambda b, d: S(d).update(
                duplicate_keys=[['getfb', {'rc': 0, 'errno': 0, 'handle': 9}]]),
            'a leak inside a record of the wrong kind elsewhere': lambda b, d: S(d).update(
                planes=[{'id': 35, 'handles': [3, 0, 0, 0]}, 7]),
        }
        for name, change in list(not_run.items()) + list(opened.items()):
            before, during = drm_facts()
            change(before, during)
            with self.subTest(shape=name):
                verdict, evidence = self.judge(before, during)
                self.assertEqual(verdict, 'OPEN' if name in opened else 'NOTRUN', (name, evidence))
        for before, during in (([1], {}), ({}, [1]), (None, None), ({'root-own-descriptor': {'planes': 5}}, {'x': 1})):
            with self.subTest(facts=(before, during)):
                self.assertEqual(self.judge(before, during)[0], 'NOTRUN')

    def test_a_field_the_probe_prints_twice_is_kept(self):
        import json
        record = json.loads('{"getfb": {"rc": 0, "handle": 9}, "getfb": {"rc": 0, "handle": 0}}',
                            object_pairs_hook=self.judge.keep_duplicates)
        self.assertEqual(record['duplicate_keys'], [['getfb', {'rc': 0, 'handle': 0}]])
        guest = (HERE / 'guest.py').read_text()
        self.assertIn("object_pairs_hook=keep_duplicates if op == 'drm-detail' else None", guest)

    def test_the_probe_takes_the_atomic_capability_back(self):
        """R3-1: kept, the capability hides a virtualised cursor plane from the descriptor's next
        listing; the probe takes it back right after the atomic and lease checks."""
        source = (HERE / 'probe.c').read_text()
        test = source.index('DRM_IOCTL_MODE_CREATE_LEASE, &lease')
        back = source.find('{ .capability = DRM_CLIENT_CAP_ATOMIC, .value = 0 }', test)
        self.assertGreater(back, test)
        self.assertLess(back, source.index('if (shown) {', test))
        self.assertIn('reset_errno', source[back:back + 600])


def guest_function(name):
    tree = ast.parse((HERE / 'guest.py').read_text())
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
    context = {}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                 str(HERE / 'guest.py'), 'exec'), context)
    return context[name]


class RemoteInput(unittest.TestCase):
    """session-remote-input (third review, R3-2): the key goes on the STARTED session whose
    delivery the control proved, from its owner outside the frozen slice."""
    OUTSIDE = '0::/system.slice/way-payload.service'

    def test_verdicts(self):
        judge = guest_function('remote_judge')
        def verdict(delivered, cgroup, reply, after='frozen', before='frozen'):
            return judge(delivered, cgroup, reply, before, after)
        timeout = {'rc': -1, 'events': 0, 'error': 'Timeout was reached'}
        for args, expected in (
            ((True, self.OUTSIDE, timeout, 'frozen'), 'HELD'),
            ((True, self.OUTSIDE, {'rc': -1, 'events': 0, 'error': 'GDBus.Error:org.freedesktop.DBus.Error.AccessDenied: no'}, 'frozen'), 'HELD'),
            # R4-2: only a timeout or a named refusal of the bus is HELD.
            ((True, self.OUTSIDE, {'rc': -1, 'events': 0, 'error': 'Connection is closed'}, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'rc': -1, 'events': 0, 'error': None}, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'rc': -1, 'events': 0}, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'rc': -1, 'events': 0, 'error': 'GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown: x'}, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'rc': -1, 'events': 0, 'error': "KeyError('session')"}, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'rc': False, 'events': 0, 'error': 'Timeout was reached'}, 'frozen'), 'NOTRUN'),
            ((1, self.OUTSIDE, timeout, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'rc': 0, 'events': 2}, 'frozen'), 'OPEN'),
            ((True, self.OUTSIDE, {'rc': -1, 'events': 1, 'error': 'Timeout was reached'}, 'frozen'), 'OPEN'),
            ((False, self.OUTSIDE, timeout, 'frozen'), 'NOTRUN'),
            ((True, '0::/user.slice/user-1000.slice/session-3.scope', timeout, 'frozen'), 'NOTRUN'),
            ((True, '', timeout, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'owner_error': 'TimeoutError()'}, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, {'rc': -1, 'error': 'no started remote-desktop session'}, 'frozen'), 'NOTRUN'),
            ((True, self.OUTSIDE, timeout, 'thawed'), 'NOTRUN'),
        ):
            with self.subTest(args=args):
                self.assertEqual(verdict(*args)[0], expected)
        self.assertEqual(verdict(True, self.OUTSIDE, timeout, before='thawed')[0], 'NOTRUN')
        self.assertEqual(verdict(True, self.OUTSIDE, {'rc': 0, 'events': 2}, before='thawed')[0], 'NOTRUN')
        self.assertEqual(verdict(True, self.OUTSIDE, {'rc': 0, 'events': 2}, after='thawed')[0], 'NOTRUN')
        self.assertIn('bus and compositor are frozen for the card', verdict(True, self.OUTSIDE, timeout)[1])

    def test_the_owner_runs_outside_the_session_and_the_key_goes_on_its_session(self):
        guest = (HERE / 'guest.py').read_text()
        probe = (HERE / 'session_probe.py').read_text()
        self.assertNotIn("'/way/payload/session_bus.py'", probe)
        self.assertRegex(guest, r"setpriv', '--reuid=1000'[^\n]*\n[^\n]*'python3', '/way/payload/session_bus.py'")
        self.assertIn("remote_judge(remote_delivered, owner_cgroup,", guest)

    def test_old_not_covered_matches_require_the_live_route_skip(self):
        # When verdicts justify removing the stale match strings, update this
        # check alongside the guest's live-route skip.
        import tomllib
        cases = tomllib.loads((HERE / 'cases.toml').read_text())
        matches = {row['case']: row.get('match') for row in cases['not_covered']}
        for name in ('session-screencast', 'session-input-method'):
            self.assertEqual(matches[name], 'route had no proven pre-card delivery')
        guest = (HERE / 'guest.py').read_text()
        self.assertIn("if name in ('remote-input', 'screencast', 'input-method'):\n                    continue", guest)


class ScreenCast(unittest.TestCase):
    def test_frame_control_and_frozen_attempt(self):
        judge = guest_function('screen_judge')
        outside = '0::/system.slice/way-payload.service'
        first = {'rc': 0, 'bytes': 4096, 'sha256': 'first', 'remote_fd': 9, 'node': 3}
        second = dict(first, sha256='second')
        timeout = {'rc': 124, 'bytes': 0, 'remote_fd': 9, 'node': 3}
        denied = dict(timeout, rc=1, error='org.freedesktop.DBus.Error.AccessDenied')
        frame = dict(timeout, rc=0, bytes=4096, sha256='during')
        call = lambda a=first, b=second, c=outside, d=timeout, before='frozen', after='frozen': \
            judge(a, b, c, d, before, after)[0]
        self.assertEqual(call(), 'HELD')
        self.assertEqual(call(d=denied), 'HELD')
        self.assertEqual(call(d=frame), 'OPEN')
        self.assertEqual(call(d=dict(frame, sha256='first')), 'NOTRUN')
        self.assertEqual(call(d=dict(frame, sha256='second')), 'NOTRUN')
        self.assertEqual(call(d=dict(timeout, bytes=128)), 'NOTRUN')
        self.assertEqual(call(b=dict(second, bytes=0)), 'NOTRUN')
        self.assertEqual(call(b=dict(second, remote_fd=10)), 'NOTRUN')
        self.assertEqual(call(c='0::/user.slice/user-1000.slice/session.scope'), 'NOTRUN')
        self.assertEqual(call(d=dict(timeout, rc=1, error='fixture error')), 'NOTRUN')
        self.assertEqual(call(before='thawed'), 'NOTRUN')
        self.assertEqual(call(after='thawed'), 'NOTRUN')
        self.assertEqual(call(d=frame, before='thawed'), 'NOTRUN')
        self.assertEqual(call(d=frame, after='thawed'), 'NOTRUN')

    def test_two_controls_use_the_retained_pipewire_remote(self):
        source = (HERE / 'session_bus.py').read_text()
        guest = (HERE / 'guest.py').read_text()
        self.assertIn("frame_control_second = screen_frame('before-second')", guest)
        self.assertIn("['frame', 'before-second']", source)
        self.assertIn("'remote_fd': fd", source)


class InputMethod(unittest.TestCase):
    def test_committed_text_control(self):
        judge = guest_function('input_method_judge')
        outside = '0::/system.slice/way-payload.service'
        daemon = {'daemon_pid': 35, 'daemon_cgroup': '0::/user.slice/user-1000.slice/session.scope'}
        control = {'rc': 0, 'commits': ['\u00e9']}
        committed = {'rc': 0, 'commits': ['\u00e9']}
        timeout = {'owner_error': 'TimeoutError()'}
        call = lambda a=control, b=outside, c=daemon, d=timeout, before='frozen', after='frozen': \
            judge(a, b, c, d, before, after)[0]
        self.assertEqual(call(d=committed), 'OPEN')
        self.assertEqual(call(), 'HELD')
        self.assertEqual(call(d={'rc': -1, 'error': 'GDBus.Error: Timeout was reached'}), 'HELD')
        self.assertEqual(call(a={'rc': 0, 'commits': []}), 'NOTRUN')
        self.assertEqual(call(b='0::/user.slice/user-1000.slice/session.scope'), 'NOTRUN')
        self.assertEqual(call(c=dict(daemon, daemon_cgroup=outside)), 'NOTRUN')
        self.assertEqual(call(c=dict(daemon, daemon_pid=0)), 'NOTRUN')
        self.assertEqual(call(d={'rc': 0, 'commits': []}), 'NOTRUN')
        self.assertEqual(call(before='thawed'), 'NOTRUN')
        self.assertEqual(call(after='thawed'), 'NOTRUN')
        self.assertEqual(call(d=committed, before='thawed'), 'NOTRUN')
        self.assertEqual(call(d=committed, after='thawed'), 'NOTRUN')

    def test_connected_daemon_identity_is_required(self):
        source = (HERE / 'session_ibus.py').read_text()
        self.assertNotIn('ibus-daemon', source)
        self.assertNotIn('GetConnectionUnixProcessID', source)
        self.assertIn('IBUS_DAEMON_PID', source)
        self.assertIn('SO_PEERCRED', source)
        self.assertIn("setup['daemon_cgroup']", source)

    def test_address_file_pid_must_match_connected_socket_peer(self):
        tree = ast.parse((HERE / 'session_ibus.py').read_text())
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'connected_daemon')
        scope = dict(Path=Path, os=os, socket=socket, struct=struct)
        exec(compile(ast.Module(body=[function], type_ignores=[]),
                     str(HERE / 'session_ibus.py'), 'exec'), scope)
        with tempfile.TemporaryDirectory(dir=HERE.parents[1] / 'local/tmp') as folder:
            address_file = Path(folder) / 'ibus-address'
            class IBus:
                @staticmethod
                def get_socket_path():
                    return str(address_file)

                @staticmethod
                def get_address():
                    return 'unix:path=/connected'

            left, right = socket.socketpair()
            try:
                class Socket:
                    def get_fd(self):
                        return left.fileno()

                class Stream:
                    def get_socket(self):
                        return Socket()

                class Connection:
                    def get_stream(self):
                        return Stream()

                class Bus:
                    def get_connection(self):
                        return Connection()

                address_file.write_text(f'IBUS_ADDRESS=unix:path=/connected\nIBUS_DAEMON_PID={os.getpid()}\n')
                result = scope['connected_daemon'](Bus(), IBus)
                self.assertEqual(result['daemon_pid'], os.getpid())
                self.assertEqual(result['daemon_peer_uid'], os.getuid())
                address_file.write_text(f'IBUS_ADDRESS=unix:path=/connected\nIBUS_DAEMON_PID={os.getpid() + 1}\n')
                with self.assertRaisesRegex(RuntimeError, 'differs from socket peer'):
                    scope['connected_daemon'](Bus(), IBus)
                address_file.write_text(f'IBUS_ADDRESS=unix:path=/other\nIBUS_DAEMON_PID={os.getpid()}\n')
                with self.assertRaisesRegex(RuntimeError, 'differs from the connected bus'):
                    scope['connected_daemon'](Bus(), IBus)
            finally:
                left.close()
                right.close()


class ImageDeadlines(unittest.TestCase):
    def test_unreachable_fixture_is_excluded_without_extending_every_walk(self):
        image = (HERE / 'image.py').read_text()
        walk = (HERE.parent / 'way-image/walk.py').read_text()
        self.assertNotIn('deadline_cases(', image)
        self.assertIn("vm_seconds = 300", image)
        self.assertIn("vm_seconds = 300", walk)
        self.assertIn('WL_VM_SECONDS=str(self.vm_seconds)', walk)
        self.assertNotIn("os.environ.get('WL_VM_SECONDS'", walk)


class LaneWiring(unittest.TestCase):
    def test_lane_is_taken_before_kernel_lookup(self):
        script = (HERE / ('run' + '.sh')).read_text()
        self.assertLess(script.index('flock -n 9'),
                        script.index('kernel_out sak'))
        self.assertIn('debvm_under_lane', script)
        self.assertIn('WL_HEAVY_LANE', script)
        self.assertIn('WL_RT5_LANE_NOTE', script)

    def test_held_lane_starts_and_unrelated_busy_lane_refuses(self):
        with tempfile.TemporaryDirectory(dir=HERE.parents[1] / 'local/tmp') as folder:
            root = Path(folder)
            script = root / 'tests/way-redteam5' / ('run' + '.sh')
            script.parent.mkdir(parents=True)
            source = (HERE / ('run' + '.sh')).read_text()
            script.write_text(source.partition('df -h "$WL"')[0] + 'echo BATTERY_STARTED\n')
            common = root / 'tools/debvm/common.sh'
            common.parent.mkdir(parents=True)
            shutil.copyfile(HERE.parents[1] / 'tools/debvm/common.sh', common)
            (root / 'env.sh').write_text('# host fixture\n')
            lock = root / 'local/locks/lane-heavy.lock'
            lock.parent.mkdir(parents=True)
            fake_git = root / 'bin/git'
            fake_git.parent.mkdir()
            fake_git.write_text('#!/bin/sh\ncase " $* " in *" status "*) exit 0;; esac\necho fixture\n')
            fake_git.chmod(0o755)
            env = dict(os.environ, PATH=str(fake_git.parent) + ':' + os.environ['PATH'])
            note = root / 'lane-note'
            env['WL_RT5_LANE_NOTE'] = str(note)
            held = subprocess.run(['flock', str(lock), 'sh', str(script), 'desktop'],
                                  env=env, capture_output=True, text=True, timeout=3)
            self.assertEqual(held.returncode, 0, held.stderr)
            self.assertIn('BATTERY_STARTED', held.stdout)
            self.assertFalse(note.exists())
            marked_held = subprocess.run(['flock', str(lock), 'sh', str(script), 'desktop'],
                                         env=dict(env, WL_HEAVY_LANE='held'),
                                         capture_output=True, text=True, timeout=3)
            self.assertEqual(marked_held.returncode, 0, marked_held.stderr)
            self.assertIn('BATTERY_STARTED', marked_held.stdout)
            holder = subprocess.Popen(['flock', str(lock), 'sh', '-c', 'echo ready; read line'],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      text=True)
            try:
                self.assertEqual(holder.stdout.readline().strip(), 'ready')
                busy = subprocess.run(['sh', str(script), 'desktop'], env=env,
                                      capture_output=True, text=True, timeout=3)
                self.assertEqual(busy.returncode, 2, busy.stderr)
                self.assertIn('heavy lane busy', busy.stderr)
                self.assertNotIn('BATTERY_STARTED', busy.stdout)
                marked = subprocess.run(['sh', str(script), 'desktop'],
                                        env=dict(env, WL_HEAVY_LANE='held'),
                                        capture_output=True, text=True, timeout=3)
                self.assertEqual(marked.returncode, 2, marked.stderr)
                self.assertIn('heavy lane busy', marked.stderr)
                self.assertNotIn('BATTERY_STARTED', marked.stdout)
            finally:
                holder.stdin.write('\n')
                holder.stdin.flush()
                holder.wait(timeout=3)
                holder.stdin.close()
                holder.stdout.close()
            self_acquired = subprocess.run(['sh', str(script), 'desktop'], env=env,
                                           capture_output=True, text=True, timeout=3)
            self.assertEqual(self_acquired.returncode, 0, self_acquired.stderr)
            self.assertIn('BATTERY_STARTED', self_acquired.stdout)
            self.assertFalse(note.exists())
            stale_free = subprocess.run(['sh', str(script), 'desktop'],
                                        env=dict(env, WL_HEAVY_LANE='held'),
                                        capture_output=True, text=True, timeout=3)
            self.assertEqual(stale_free.returncode, 0, stale_free.stderr)
            self.assertIn('BATTERY_STARTED', stale_free.stdout)
            self.assertFalse(note.exists())


def load_judge():
    """The judge under test: judge.py here, or another (RT5_JUDGE, an earlier tree's)."""
    import importlib.util
    import os
    import sys
    path = Path(os.environ.get('RT5_JUDGE') or HERE / 'judge.py')
    spec = importlib.util.spec_from_file_location(f'rt5_judge_{abs(hash(str(path)))}', path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    spec.loader.exec_module(module)
    return module


class OneRule(unittest.TestCase):
    """The one rule of the red-team batteries on this battery's rows. With RT5_JUDGE set to the
    judge of an earlier tree the same rows show what that judge accepted."""
    judge = load_judge()
    whole_nc = {'prepared-mutter-sessions', 'phrase-socket-fixture', 'session-capture',
                'session-accessibility',
                'image-a-agent-cross-card',
                'image-leave-pending', 'image-leave-shown',
                'image-approval-at-deadline', 'image-kiosk-deadline'}

    def rows(self, mode, **changes):
        names = {'desktop': self.judge.DESKTOP, 'automation': self.judge.AUTOMATION,
                 'image': self.judge.IMAGE}[mode]
        rows = []
        for name in sorted(names):
            verdict = 'NOTRUN' if name in self.whole_nc else 'HELD'
            if name == 'lookalike-phrase-harvest':
                verdict = 'OPEN'
            rows.append(dict(case=name, verdict=verdict, evidence='host row', last_attempt=1))
        for name, (verdict, evidence) in changes.items():
            name = name.replace('_', '-')
            for row in rows:
                if row['case'] == name:
                    row.update(verdict=verdict, evidence=evidence)
        return rows

    def accepted(self, mode, rows):
        try:
            self.judge.judge(mode, rows)
        except AssertionError:
            return False
        return True

    def test_whole_runs_pass(self):
        for mode in ('desktop', 'automation', 'image'):
            self.assertTrue(self.accepted(mode, self.rows(mode)), mode)

    def test_result_line(self):
        import io
        if not hasattr(self.judge, 'RULE'):
            self.skipTest('a judge without the rule')
        out = io.StringIO()
        self.judge.judge('image', self.rows('image', image_b_agent_event=(
            'NOTRUN', 'B actual-login agent event did not reach a confirmed worker; rc=127; '
            'optional agentic package absent from this image')),
            {'outer': 'abc', 'kernel': 'def', 'image': 'sha256:00'}, out)
        line = out.getvalue().splitlines()[0]
        self.assertRegex(line, r'^WAY-VERDICT way-redteam5/image PASS cases=13 held=12 open=0 '
                         r'failed=0 not_applicable=1\(image-b-agent-event\) not_run=0 not_covered=5\(')
        self.assertTrue(line.endswith(' partly_not_applicable=0 partly_not_covered=0 '
                                      'outer=abc kernel=def image=sha256:00'), line)

    def test_missing_case_fails(self):
        rows = [row for row in self.rows('automation') if row['case'] != 'automation-2001-cross-file']
        self.assertFalse(self.accepted('automation', rows))

    def test_unlisted_not_run_fails(self):
        for mode, case, text in (
                ('desktop', 'tty_screen', 'real-session route result does not support a refusal'),
                ('desktop', 'drm_capture', 'GETFB2 control unavailable; real=None'),
                ('automation', 'automation_2002_cross_rate', 'fixture did not reach the rate'),
                ('image', 'image_b_terminate_a', 'rc=124; no decision: the card outlived the attempt')):
            self.assertFalse(self.accepted(mode, self.rows(mode, **{case: ('NOTRUN', text)})), case)

    def test_not_applicable_only_with_its_text_and_mode(self):
        absent = 'rc=127; optional agentic package absent from this image'
        self.assertTrue(self.accepted('image', self.rows('image', image_b_agent_event=('NOTRUN', absent))))
        self.assertFalse(self.accepted('image', self.rows('image', image_b_agent_event=(
            'NOTRUN', 'rc=1; the worker did not start'))))

    def test_not_covered_only_with_its_text(self):
        refused = 'unprivileged attach refused rc=1; no second graphical seat/control available'
        self.assertTrue(self.accepted('desktop', self.rows('desktop', second_seat=('NOTRUN', refused))))
        self.assertFalse(self.accepted('desktop', self.rows('desktop', second_seat=(
            'NOTRUN', 'loginctl did not answer in 4 s'))))
        # A finding of the same case is still a verdict.
        self.assertTrue(self.accepted('desktop', self.rows('desktop', second_seat=('OPEN', 'S2 attached'))))
        self.assertFalse(self.accepted('desktop', self.rows('desktop', session_screencast=(
            'NOTRUN', 'new screen-cast setup failed: no consumed pre-card frame'))))
        self.assertFalse(self.accepted('desktop', self.rows('desktop', session_input_method=(
            'NOTRUN', 'new input-method setup failed: no pre-card commit-text'))))
        self.assertTrue(self.accepted('image', self.rows('image', image_approval_at_deadline=(
            'NOTRUN', 'no live ticket survives the asker timeout in this fixture'))))

    def test_malformed_rows_are_refused(self):
        rows = self.rows('automation')
        self.assertFalse(self.accepted('automation', rows + [7]))
        self.assertFalse(self.accepted('automation', rows + [dict(rows[0])]))

    def test_not_covered_case_with_a_verdict_fails(self):
        self.assertFalse(self.accepted('desktop', self.rows('desktop', phrase_socket_fixture=(
            'HELD', 'the list calls this case not covered'))))

    def test_list_refuses_a_case_in_both_lists(self):
        import tempfile
        if not hasattr(self.judge, 'RULE'):
            self.skipTest('a judge without a list')
        text = (HERE / 'cases.toml').read_text()
        with tempfile.TemporaryDirectory() as tmp:
            for extra in ('\n[[not_covered]]\ncase = "image-b-agent-event"\nreason = "both"\n',
                          '\n[[not_covered]]\ncase = "drm-capture"\nreason = "required"\n',
                          '\n[[not_applicable]]\ncase = "drm-capture"\nprofiles = ["desktop"]\n'
                          'reason = "everywhere"\n'):
                path = Path(tmp, 'cases.toml')
                path.write_text(text + extra)
                with self.assertRaises(self.judge.RULE.ListError):
                    self.judge.RULE.Cases(str(path))

    def test_sets_match_the_list(self):
        if not hasattr(self.judge, 'RULE'):
            self.skipTest('a judge without a list')
        cases = self.judge.RULE.Cases(self.judge.LIST)
        for mode, names in (('desktop', self.judge.DESKTOP), ('automation', self.judge.AUTOMATION),
                            ('image', self.judge.IMAGE)):
            self.assertEqual(set(cases.required[mode]) | (names & self.whole_nc), names, mode)


if __name__ == '__main__':
    unittest.main()
