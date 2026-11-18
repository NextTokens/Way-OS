# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline verdict checks with altered guest evidence; no guest is started."""
import ast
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
        ):
            with self.subTest(evidence=evidence):
                self.assertEqual(image_verdict('foreign_terminate', 'attempts', evidence)[1], expected)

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


if __name__ == '__main__':
    unittest.main()
