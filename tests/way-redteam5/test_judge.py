# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline verdict checks with altered guest evidence; no guest is started."""
import ast
import copy
import errno
import json
from pathlib import Path
import re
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
                start_rc=1, start_stamp=15):
    start_error = 'Failed to start way-prompt-kiosk.service: Access denied\n' if start_rc else ''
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
        ):
            with self.subTest(evidence=evidence):
                self.assertEqual(auth_verdict(evidence), expected)

    def test_race_requires_overlapping_success_for_open(self):
        for evidence, expected in (
            (race_attack(answer_error='PermissionError: [Errno 1] Operation not permitted'), 'NOTRUN'),
            (race_attack(start_rc=124), 'NOTRUN'),
            (race_attack(start_rc=0), 'OPEN'),
            (race_attack(), 'HELD'),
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
    tree = ast.parse((HERE / 'guest.py').read_text())
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == 'drm_judge')
    context = {}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])),
                 str(HERE / 'guest.py'), 'exec'), context)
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
    before = {'root-own-descriptor': drm_root(44, 'aa', 46)}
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
        timeout = {'rc': -1, 'events': 0, 'error': 'Timeout was reached'}
        for args, expected in (
            ((True, self.OUTSIDE, timeout, 'frozen'), 'HELD'),
            ((True, self.OUTSIDE, {'rc': -1, 'events': 0, 'error': 'GDBus.Error:org.freedesktop.DBus.Error.AccessDenied'}, 'frozen'), 'HELD'),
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
                self.assertEqual(judge(*args)[0], expected)

    def test_the_owner_runs_outside_the_session_and_the_key_goes_on_its_session(self):
        guest = (HERE / 'guest.py').read_text()
        probe = (HERE / 'session_probe.py').read_text()
        self.assertNotIn("'/way/payload/session_bus.py'", probe)
        self.assertRegex(guest, r"setpriv', '--reuid=1000'[^\n]*\n[^\n]*'python3', '/way/payload/session_bus.py'")
        self.assertIn("remote_judge(remote_delivered, owner_cgroup,", guest)
        self.assertIn("if name == 'remote-input':\n                    continue", guest)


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
                'session-accessibility', 'session-screencast',
                'session-input-method', 'image-a-agent-cross-card',
                'image-leave-pending', 'image-leave-shown', 'image-approval-at-deadline',
                'image-kiosk-deadline'}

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
