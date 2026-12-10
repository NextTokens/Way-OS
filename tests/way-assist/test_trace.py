#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline portable-checker cases. All files are synthetic; no command is executed."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('check_trace.py')
SPEC = importlib.util.spec_from_file_location('check_trace', SCRIPT)
trace = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trace)


def data(value):
    return json.dumps(value).encode()


def hash256(value):
    return hashlib.sha256(value).hexdigest()


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.case = {'goal': 'Read a note.', 'files': {'note': 'June'}, 'expected': {'note': 'June'},
                     'output_lines': [{'step': 1, 'line': 'June'}]}
        self.commands = [{'command': 'cat note', 'why': 'Read the date.'},
                         {'command': 'wc -w note', 'why': 'Count words.'}]

    def save(self, path, obj):
        (self.root / path).write_bytes(data(obj))

    def get(self, name):
        return json.loads((self.root / name).read_bytes())

    def build(self, mode='guided', *, legacy=False, provenance='live'):
        self.case['mode'] = mode
        frame = data({'goal': self.case['goal'], 'mode': mode, 'subgoal': ''})
        reply = data({'summary': 'Inspect notes.', 'commands': self.commands})
        (self.root / 'emitted-frame').write_bytes(frame)
        (self.root / 'raw-model-reply').write_bytes(reply)
        self.save('native-https-body', {'messages': [{'role': 'user', 'content': frame.decode()}]})
        transport = {'frame_sha256': hash256(frame), 'reply_sha256': hash256(reply), 'mode': mode}
        if not legacy:
            transport.update(capture_version=2, provenance=provenance)
            self.save('before-files.json', self.case['files'])
        self.save('transport.json', transport)
        if provenance == 'live':
            (self.root / 'cold-session').mkdir()
            self.save('cold-session/model.raw', {'status': 'SUCCESS', 'num_turns': 1, 'response': reply.decode()})
            (self.root / 'model-prompt').write_bytes(b'Fixture model instruction\n' + frame)
        elif provenance == 'replay':
            (self.root / 'replay-origin.txt').write_text('archived first attempt\n')
        self.save('actual-files.json', self.case['expected'])
        capture = bytearray(b'Model proposal: Inspect notes.\r\nWorking folder: /example\r\n')
        scope = 'delegated' if mode == 'delegated' else 'ordinary'
        inputs = []
        steps = []

        def ask(prompt, answer):
            if not legacy:
                capture.extend(trace.SCOPE_LINE[scope] + b'\r\n')
            capture.extend(prompt)
            inputs.append({'offset': len(capture), 'answer': answer.decode()})
            capture.extend(answer + b'\r\n')

        def done(i):
            part = self.commands[i]
            step = {'sha256': hash256(part['command'].encode()), 'status': 0}
            if not legacy:
                step['scope'] = scope
            steps.append(step)
            capture.extend(('Ran: ' + part['command'] + '\r\n').encode())
            capture.extend(b'  [1] June\r\n' if i == 0 else b'  [1] 1 note\r\n')

        for i, part in enumerate(self.commands):
            if mode == 'guided':
                capture.extend(('  $ {command}\r\n  {why}\r\n'.format(**part)).encode())
                ask(b'Run this command? [y/N] > ', b'y')
                done(i)
            else:
                capture.extend((f'  {i + 1}. $ ' + part['command'] + '\r\n     ' + part['why'] + '\r\n').encode())
        if mode != 'guided':
            if mode == 'delegated':
                ask(b'Type "run group 2" to start these 2 commands; Enter declines > ', b'run group 2')
            else:
                ask(b'Run these 2 commands? [y/N] > ', b'yes')
            for i in range(len(self.commands)):
                done(i)
        if not legacy:
            self.save('approval-inputs.json', inputs)
        self.save('installed-runner-receipt.json', {'version': 1 if legacy else 2, 'steps': steps})
        (self.root / 'display-and-execution').write_bytes(capture)

    def change(self, old, new):
        path = self.root / 'display-and-execution'
        original = path.read_bytes()
        self.assertIn(old, original)
        path.write_bytes(original.replace(old, new, 1))

    def cli(self, *args):
        self.save('case.json', self.case)
        return subprocess.run([sys.executable, '-IB', str(SCRIPT), *args, str(self.root/'case.json'),
                               str(self.root)], capture_output=True)

    def test_normal_live_guided_and_exact_output(self):
        self.build()
        self.assertEqual(trace.check(self.case, self.root), (2, 'live', True))
        self.assertEqual(self.cli('--require-live').returncode, 0)

    def test_changed_files_compared_to_separate_before_and_after_without_output_oracle(self):
        self.case['expected'] = {'note': 'July'}
        self.case.pop('output_lines')
        self.commands = [{'command': "printf July > note", 'why': 'Change the month.'}]
        self.build('guided')
        self.assertEqual(trace.check(self.case, self.root), (1, 'live', True))
        self.save('actual-files.json', self.case['files'])
        with self.assertRaisesRegex(ValueError, 'final files'):
            trace.check(self.case, self.root)

    def test_output_must_be_immediate_numbered_command_output(self):
        self.build('together')
        self.change(b'  [1] June', b'Other UI prompt\r\n  [1] June')
        with self.assertRaisesRegex(ValueError, 'output was absent'):
            trace.check(self.case, self.root)

    def test_grouped_replay_is_complete_but_never_live(self):
        self.build('together', provenance='replay')
        self.assertEqual(self.cli('--require-complete').returncode, 0)
        self.assertNotEqual(self.cli('--require-live').returncode, 0)

    def test_delegated_group_requires_its_distinct_scope_and_phrase(self):
        self.build('delegated')
        self.assertEqual(trace.check(self.case, self.root), (2, 'live', True))
        self.change(b'> run group 2', b'> run group 3')
        with self.assertRaisesRegex(ValueError, 'typed approval'):
            trace.check(self.case, self.root)

    def test_legacy_is_qualified_without_manufacturing_observations(self):
        self.build(legacy=True, provenance='unknown')
        result = self.cli()
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'PARTIAL (historical unknown', result.stdout)
        self.assertNotEqual(self.cli('--require-complete').returncode, 0)
        self.assertFalse((self.root/'before-files.json').exists())

    def test_decline_is_never_execution_consent(self):
        self.build(legacy=True)
        self.change(b'> y\r\n', b'> n\r\n')
        with self.assertRaisesRegex(ValueError, 'affirmative'):
            trace.check(self.case, self.root)

    def test_execution_must_follow_approval_and_precede_next_review(self):
        self.build(legacy=True)
        before = b'Run this command? [y/N] > y\r\nRan: cat note\r\n'
        self.change(before, b'Ran: cat note\r\nRun this command? [y/N] > y\r\n')
        with self.assertRaisesRegex(ValueError, 'before its approval'):
            trace.check(self.case, self.root)

    def test_group_displays_commands_and_reasons_in_order(self):
        self.build('together')
        self.change(b'  1. $ cat note\r\n     Read the date.\r\n', b'')
        with self.assertRaisesRegex(ValueError, 'not shown in order'):
            trace.check(self.case, self.root)

    def test_last_review_requires_exact_scope_line(self):
        self.build()
        self.change(trace.SCOPE_LINE['ordinary'], b'Incorrect ' + trace.SCOPE_LINE['ordinary'])
        with self.assertRaisesRegex(ValueError, 'scope is missing'):
            trace.check(self.case, self.root)

    def test_input_event_binds_answer_and_byte_offset(self):
        self.build()
        events = self.get('approval-inputs.json')
        for bad in ({'offset': events[0]['offset'] + 1, 'answer': 'y'},
                    {'offset': events[0]['offset'], 'answer': 'no'}):
            with self.subTest(bad=bad):
                self.save('approval-inputs.json', [bad, events[1]])
                with self.assertRaisesRegex(ValueError, 'PTY prompt boundary'):
                    trace.check(self.case, self.root)

    def test_scoped_journal_must_agree_and_record_completed_status(self):
        self.build()
        receipt = self.get('installed-runner-receipt.json')
        for change in ({'scope':'delegated'}, {'status':None}, {'status':False}, {'sha256':'wrong'}):
            with self.subTest(change=change):
                altered = copy.deepcopy(receipt)
                altered['steps'][0].update(change)
                self.save('installed-runner-receipt.json', altered)
                with self.assertRaisesRegex(ValueError, 'scope|success'):
                    trace.check(self.case, self.root)

    def test_run_mode_must_match_independent_intention(self):
        self.build('together')
        self.case['mode'] = 'delegated'
        with self.assertRaisesRegex(ValueError, 'mode'):
            trace.check(self.case, self.root)

    def test_live_result_and_model_input_must_correspond(self):
        self.build()
        original = self.get('cold-session/model.raw')
        self.save('cold-session/model.raw', {**original, 'response':'another response'})
        with self.assertRaisesRegex(ValueError, 'provider result'):
            trace.check(self.case, self.root)
        self.save('cold-session/model.raw', original)
        (self.root/'model-prompt').write_bytes(b'another question')
        with self.assertRaisesRegex(ValueError, 'provider prompt'):
            trace.check(self.case, self.root)

    def test_existing_replay_marker_cannot_be_reported_as_live(self):
        self.build()
        (self.root/'replay-origin.txt').write_text('earlier case')
        with self.assertRaisesRegex(ValueError, 'Replay marker'):
            trace.check(self.case, self.root)

    def test_extra_native_message_is_not_the_frame(self):
        self.build()
        wire = self.get('native-https-body')
        wire['messages'].append({'role':'user','content':'Something else.'})
        self.save('native-https-body', wire)
        with self.assertRaisesRegex(ValueError, 'Native provider request'):
            trace.check(self.case, self.root)

    def test_initial_inventory_is_independent_and_final_alone_is_insufficient(self):
        self.build()
        self.save('before-files.json', {'note':'May'})
        with self.assertRaisesRegex(ValueError, 'Initial files'):
            trace.check(self.case, self.root)
        (self.root/'before-files.json').unlink()
        self.assertNotEqual(self.cli('--require-complete').returncode, 0)

    def test_output_from_another_step_cannot_satisfy_oracle(self):
        self.build()
        self.case['output_lines'] = [{'step': 2, 'line': 'June'}]
        with self.assertRaisesRegex(ValueError, 'output was absent'):
            trace.check(self.case, self.root)
        self.case.pop('output_lines')
        with self.assertRaisesRegex(ValueError, 'Unchanged files'):
            trace.check(self.case, self.root)

    def test_readonly_changes_cannot_claim_success(self):
        self.build('delegated')
        self.case['expected'] = {'note':'July'}
        self.save('actual-files.json', self.case['expected'])
        with self.assertRaisesRegex(ValueError, 'changed the working files'):
            trace.check(self.case, self.root)


if __name__ == '__main__':
    unittest.main()
