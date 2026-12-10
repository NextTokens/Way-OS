#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Session control tests with a local planner double, inert runner and in-memory receipt."""
import json
import os
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2] / 'image/guest/way-assist'
APP = runpy.run_path(str(SOURCE))
Session, Problem = APP['Session'], APP['Problem']
ONE = {'summary':'Count the lines', 'commands':[{'command':'wc -l notes.txt', 'why':'Count lines.'}]}
TWO = {'summary':'Inspect two facts', 'commands':[
    {'command':'pwd', 'why':'Show the current directory.'}, {'command':'wc -l notes.txt', 'why':'Count lines.'}]}


class Journal:
    id = 'sample'
    def __init__(self):
        self.events = []

    def begin(self, command, scope):
        self.events.append(('begin', command))
        return len(self.events)

    def end(self, index, status):
        self.events.append(('end', index, status))


class Fixture:
    def __init__(self, responses=(), plan=ONE, outcomes=(), opener=None):
        self.responses = list(responses)
        self.plan = plan
        self.outcomes = list(outcomes)
        self.transcript, self.sent, self.ran = [], [], []
        self.journal = Journal()
        self.session = Session('Understand the local notes', self.ask, self.transcript.append,
                               self.plan_call, self.run, opener or (lambda: self.journal), prepare_approval=lambda: None)

    def ask(self, prompt):
        self.transcript.append(prompt)
        if not self.responses:
            raise AssertionError(f'unexpected question {prompt}')
        return self.responses.pop(0)

    def plan_call(self, data):
        self.sent.append(data)
        return json.dumps(self.plan).encode() if isinstance(self.plan, dict) else self.plan

    def run(self, command, *, delegated, timeout):
        self.ran.append((command, delegated, timeout))
        value = self.outcomes.pop(0) if self.outcomes else (0, '5 notes.txt')
        if isinstance(value, BaseException):
            raise value
        return value

    @property
    def text(self):
        return '\n'.join(self.transcript)


class SessionTests(unittest.TestCase):
    def test_session_refuses_piped_approvals(self):
        p = subprocess.run([sys.executable, '-IB', str(SOURCE), 'Inspect this folder'],
                           input=b'\nsend\nrun\n', capture_output=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(p.stdout)
        if os.geteuid() != 0:
            self.assertIn(b'foreground terminal', p.stderr)

    @unittest.skipIf(os.geteuid() == 0, 'interactive assistant needs an ordinary user')
    def test_real_prompt_cursor_backspace_delete_clear_recall_and_interrupt(self):
        with tempfile.TemporaryDirectory() as state:
            pid, fd = pty.fork()
            if pid == 0:
                os.environ.update(TERM='xterm-256color', XDG_STATE_HOME=state, INPUTRC='/dev/null')
                os.execv(sys.executable, [sys.executable, '-IB', str(SOURCE)])
            pending = bytearray()
            def wait_for(word):
                end = time.monotonic() + 6
                while word not in pending:
                    remaining = end - time.monotonic()
                    if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                        self.fail(f'Missing terminal prompt {word!r}')
                    pending.extend(os.read(fd, 8192))
                pos = pending.index(word) + len(word)
                window = bytes(pending[:pos])
                del pending[:pos]
                return window
            try:
                wait_for(b'help doing? > ')
                os.write(fd, b'old draft\x15Check toxay\x1b[D\x1b[D\x7fd\x05!x\x1b[D\x1b[3~\r')
                received = wait_for(b'Send this request? [y/N] > ')
                self.assertIn(b'Request: Check today!\r\n', received)
                os.write(fd, b'n\r')
                wait_for(b'help for options) > ')
                os.write(fd, b'\x1b[A\r')
                received = wait_for(b'Send this request? [y/N] > ')
                self.assertIn(b'Request: Check today!\r\n', received)
                os.write(fd, b'\x03')
                wait_for(b'Leaving Way Assist')
            finally:
                os.close(fd)
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

    def test_selected_step_includes_status_and_only_selected_output(self):
        f = Fixture(['step', 'lines', '2'], outcomes=[(1, 'private\nshare this')])
        f.session.execute('Guided', 'test -f result', False)
        evidence = f.session.evidence()
        self.assertIn('exit 1', evidence['outcome'])
        self.assertIn('test -f result', evidence['outcome'])
        self.assertEqual(evidence['excerpt'], 'share this')
        self.assertNotIn('private', str(evidence))

    def test_changing_folder_clears_previous_evidence_without_running_anything(self):
        original = os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as folder:
                f = Fixture([folder, 'step'])
                f.session.last_command = 'old'
                f.session.observe('old evidence')
                f.session.choose_folder()
                self.assertEqual(f.session.cwd, os.path.realpath(folder))
                self.assertFalse(f.session.output or f.ran or f.sent)
                with self.assertRaisesRegex(Problem, 'No command outcome'):
                    f.session.evidence()
        finally:
            os.chdir(original)

    def test_display_prose_can_use_the_broker_reply_budget(self):
        prose = 'Description of the observation. ' * 12
        f = Fixture(['send', 'decline'], {
            'summary': prose, 'commands': [{'command': 'pwd', 'why': prose}]})
        f.session.plan('guided')
        self.assertFalse(f.ran)
        f = Fixture(['send', ''], {'question': prose})
        f.session.plan('guided')
        self.assertFalse(f.ran)
        f = Fixture(['send', ''], {'check': 'pwd', 'expect': '/work', 'why': prose})
        f.session.proposed_check()
        self.assertFalse(f.ran)
        f = Fixture(['send'], {'question': 'x' * 1024})
        with self.assertRaisesRegex(Problem, 'broker response limit'):
            f.session.plan('guided')

    def test_send_decline_keeps_everything_local(self):
        f = Fixture(['evidence', 'private sample', 'no'])
        f.session.plan('guided')
        self.assertEqual((f.sent, f.ran, f.journal.events), ([], [], []))
        self.assertIn('Excerpt: private sample', f.text)

    def test_exact_preview_only_selected_evidence(self):
        f = Fixture(['evidence', 'lines', '2-3', 'details', 'send', 'decline'])
        f.session.observe('private first row\nselected row\nsecond selected row\nprivate last row')
        f.session.plan('guided')
        self.assertEqual(f.ran, [])
        payload, = f.sent
        self.assertTrue(payload.startswith(b'{') and payload.endswith(b'}'))
        self.assertNotIn(b'\n', payload)
        self.assertLessEqual(len(payload), APP['MAX_PROMPT'])
        self.assertIn(payload.decode(), f.transcript)
        envelope = json.loads(payload)
        self.assertEqual(envelope['evidence']['excerpt'], 'selected row\nsecond selected row')
        self.assertNotIn('private', envelope['evidence']['excerpt'])
        self.assertNotIn(b'private first row', payload)

    def test_oversize_preview_never_sent(self):
        f = Fixture(['evidence', '界' * 145, 'send'])
        f.session.goal = '界' * 150
        f.session.subgoal = '界' * 130
        with self.assertRaisesRegex(Problem, '3072'):
            f.session.plan('guided')
        self.assertFalse(f.sent)

    def test_clarification_is_a_separate_preview(self):
        f = Fixture(['send', 'Only notes.txt'], {'question':'Which local file?'})
        f.session.plan('guided')
        self.assertFalse(f.ran)
        self.assertNotIn(b'Only notes.txt', f.sent[0])
        f.responses += ['send', 'decline']
        f.plan = ONE
        f.session.plan('guided')
        self.assertEqual(json.loads(f.sent[1])['clarification']['answer'], 'Only notes.txt')

    def test_validate_whole_response_before_first_command(self):
        raws = [
            b'{"summary":"ok","commands":[{"command":"pwd","why":"ok"},{"command":"date","why":"ok","run":true}]}',
            b'{"question":"one","question":"two"}',
            b'{"summary":"ok","commands":[{"command":"pwd\\nwhoami","why":"ok"}]}',
            b'{"summary":"ok","commands":[{"command":"pwd\\u202e","why":"ok"}]}',
            json.dumps(dict(ONE, completed=True)).encode(), b'not JSON',
            json.dumps(dict(ONE, commands=ONE['commands']*4)).encode(),
        ]
        for raw in raws:
            with self.subTest(raw=raw):
                f = Fixture(['send'], raw)
                with self.assertRaises(Problem):
                    f.session.plan('guided')
                self.assertFalse(f.ran)

    def test_guided_edit_needs_separate_run(self):
        f = Fixture(['send', 'edit', 'wc -w notes.txt', 'run'])
        f.session.plan('guided')
        self.assertEqual(f.ran, [('wc -w notes.txt', False, 30)])
        self.assertIn('Edited by you', f.text)
        self.assertIn('goal not independently verified', f.session.last_action)
        self.assertEqual(f.journal.events, [('begin','wc -w notes.txt'),('end',1,0)])

    def test_guided_decline_after_edit(self):
        f = Fixture(['send', 'edit', 'wc -w notes.txt', 'decline'])
        f.session.plan('guided')
        self.assertFalse(f.ran)

    def test_manual_takeover_discards_the_pending_step(self):
        f = Fixture(['send', 'run', 'manual', 'outside', 'Counted five independently'], TWO)
        f.session.plan('guided')
        self.assertEqual(f.ran, [('pwd', False, 30)])
        self.assertEqual(f.session.output, ['Counted five independently'])
        self.assertEqual(len(f.sent), 1)
        self.assertIn('outside actions were not observed', f.text)

    def test_new_subgoal_is_not_another_submission(self):
        f = Fixture(['send', 'subgoal', 'Count blank lines'], TWO)
        f.session.plan('guided')
        self.assertEqual(len(f.sent), 1)
        self.assertFalse(f.ran)
        f.responses += ['send', 'run group 2']
        f.session.plan('delegated')
        self.assertEqual(json.loads(f.sent[-1])['subgoal'], 'Count blank lines')
        self.assertEqual(f.ran, [('pwd', True, 30), ('wc -l notes.txt', True, 30)])
        self.assertEqual(len(f.sent), 2)
        self.assertIn('Control returned to you', f.text)

    def test_group_approval_matches_current_group_only(self):
        for wrong in ('run', 'run group 0', 'start group 1', ''):
            with self.subTest(wrong=wrong):
                f = Fixture(['send', wrong], TWO)
                f.session.plan('delegated')
                self.assertFalse(f.ran)

    def test_delegated_failure_timeout_and_interrupt_stop_prefix(self):
        for outcome in ((1, 'unavailable'), (124, 'timeout'), (125, 'isolation refused'), KeyboardInterrupt()):
            with self.subTest(outcome=outcome):
                f = Fixture(['send', 'run group 1'], TWO, [outcome])
                f.session.plan('delegated')
                self.assertEqual(f.ran, [('pwd', True, 30)])
                self.assertEqual(len(f.sent), 1)
                self.assertIn('Remaining commands were not run', f.text)
                self.assertNotIn('User assessment', f.text)

    def test_ordinary_plan_requires_each_exact_approval_and_final_start(self):
        f = Fixture(['send', 'approve 1', 'approve 2', 'start group 1'], TWO)
        f.session.plan('ordinary-plan')
        self.assertEqual(f.ran, [('pwd', False, 30), ('wc -l notes.txt', False, 30)])
        self.assertIn('can change your files and use your network access', f.text)
        self.assertEqual(len(f.sent), 1)

    def test_ordinary_decline_or_missing_final_start_runs_nothing(self):
        for choices in (['approve 1','decline',''], ['approve 1','approve 2',''], ['approve 2','']):
            with self.subTest(choices=choices):
                f = Fixture(['send', *choices], TWO)
                f.session.plan('ordinary-plan')
                self.assertFalse(f.ran)
                self.assertFalse(f.journal.events)

    def test_ordinary_edit_invalidates_earlier_approval(self):
        f = Fixture(['send', 'approve 1', 'edit', 'wc -w notes.txt',
                     'approve 1','approve 2','start group 1'], TWO)
        f.session.plan('ordinary-plan')
        self.assertIn('All approvals cleared', f.text)
        self.assertEqual(sum('Type "approve 1"' in row for row in f.transcript), 2)
        self.assertEqual(f.ran, [('pwd', False, 30), ('wc -w notes.txt', False, 30)])
        self.assertEqual(len(f.sent), 1)

    def test_no_automatic_fallback_or_restart_after_partial_ordinary_plan(self):
        f = Fixture(['send', 'approve 1','approve 2','start group 1'], TWO,
                    [(0,'observation'),(124,'timed out')])
        f.session.plan('ordinary-plan')
        self.assertEqual(len(f.ran), 2)
        self.assertEqual(len(f.sent), 1)
        self.assertIn('outcome uncertain, partial effects possible', f.text)
        self.assertEqual(f.journal.events[-1], ('end',3,124))

    def test_verification_needs_new_command_and_human_judgment(self):
        f = Fixture(['command', 'notes.txt has five lines', 'wc -l notes.txt', 'run', 'no'])
        f.session.verify()
        self.assertEqual(f.ran, [('wc -l notes.txt', False, 30)])
        self.assertIn('User assessment from a separate command check: did not match', f.text)
        self.assertFalse(f.sent)

    def test_manual_verification(self):
        f = Fixture(['manual','Five notes are visible','Only four were visible','uncertain'])
        f.session.verify()
        self.assertFalse(f.ran)
        self.assertIn('separate manual check: uncertain', f.session.verdict)

    def test_failed_verification_does_not_claim_success(self):
        f = Fixture(['command','five lines','wc -l notes.txt','run'], outcomes=[(1,'unavailable')])
        f.session.verify()
        self.assertIn('result remains unknown', f.text)
        self.assertNotIn('matched', f.text)

    def test_escaped_output_cannot_create_a_terminal_control(self):
        f = Fixture([])
        f.session.observe('first\x1b[31m\r\\control\nsecond\u202e\u2028third')
        self.assertNotIn('\x1b', f.text)
        self.assertNotIn('\r', f.text)
        self.assertNotIn('\u202e', f.text)
        self.assertIn(r'\u001b', f.text)
        self.assertIn(r'\u2028', f.text)

    def test_receipt_failures_block_start_or_stop_group(self):
        def fail(*_):
            raise OSError('private detail')
        f = Fixture(['send', 'run group 1'], TWO, opener=fail)
        f.session.plan('delegated')
        self.assertFalse(f.ran)
        self.assertNotIn('private detail', f.text)
        g = Fixture(['send', 'run group 1'], TWO)
        g.journal.begin = fail
        g.session.plan('delegated')
        self.assertFalse(g.ran)
        h = Fixture(['send', 'run group 1'], TWO)
        h.journal.end = fail
        h.session.plan('delegated')
        self.assertEqual(h.ran, [('pwd', True, 30)])
        self.assertIn('completion receipt unavailable, outcome uncertain', h.text)

    def test_default_verification_compares_own_observation(self):
        plan = {'check':'wc -l notes.txt','expect':'5 notes.txt', 'why':'Read the current line count.'}
        for seen, verdict in [((0,'5 notes.txt'), 'matched the expected whole'),
                              ((0,'15 notes.txt'), 'did not match the expected whole'),
                              ((0,'5 notes.txt extra'), 'did not match the expected whole'),
                              ((124,'5 notes.txt'), 'inconclusive'),
                              ((0,'5 notes.txt\n' + 'data\n' * 85), 'inconclusive')]:
            with self.subTest(seen=seen[0], verdict=verdict):
                f = Fixture(['', 'send', 'run'], plan, [seen])
                f.session.verify()
                self.assertEqual(json.loads(f.sent[0])['mode'], 'verify')
                self.assertEqual(f.ran, [('wc -l notes.txt', True, 30)])
                self.assertIn(verdict, f.session.verdict)
                self.assertIn('only the proposed check', f.session.verdict)

    def test_live_verification_requires_its_own_explicit_scope(self):
        f = Fixture(['', 'send', 'run live'], {'check':'pwd', 'expect':'/work','why':'Read cwd.'}, [(0,'/work')])
        f.session.verify()
        self.assertEqual(f.ran, [('pwd', False, 30)])
        self.assertIn('(ordinary account)', f.session.verdict)

    def test_verification_refuses_empty_and_model_only_assertion(self):
        for obj in [{'check':'pwd','expect':'','why':'Read cwd.'},
                    {'check':'echo done','expect':'done','why':'Say done.'},
                    {'check':'pwd','expect':'/tmp','why':'Read cwd.','done':True}]:
            f = Fixture(['', 'send'], obj)
            with self.assertRaises(Problem):
                f.session.verify()
            self.assertFalse(f.ran)

    def test_manual_shell_is_explicit_and_invalidates_prior_observations(self):
        f = Fixture(['shell','New count observed'])
        calls=[]
        f.session.takeover = lambda cwd: calls.append(cwd) or 0
        f.session.tty_ready = lambda: True
        f.session.observe('stale output')
        f.session.verdict = 'prior check matched'
        f.session.manual()
        self.assertEqual(calls,[f.session.cwd])
        self.assertEqual(f.session.output,['New count observed'])
        self.assertNotIn('prior check matched', f.session.verdict)
        self.assertIn('original directory', f.text)
        self.assertFalse(f.sent)

    def test_real_manual_terminal_returns_control_and_original_cwd(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'nested').mkdir()
            pid, master = pty.fork()
            if pid == 0:
                try:
                    os.chdir(folder)
                    os.environ.pop('ENV', None)
                    os.environ['HOME'], os.environ['PS1'] = folder, 'TAKEOVER> '
                    status = APP['manual_shell'](folder)
                    restored = os.getcwd() == folder and os.tcgetpgrp(0) == os.getpgrp()
                    os.write(1, f'RETURN {status} {restored}\n'.encode())
                finally:
                    os._exit(0)
            data = bytearray()
            sent = False
            deadline = time.monotonic() + 5
            try:
                while time.monotonic() < deadline and b'RETURN 7 True' not in data:
                    if not select.select([master], [], [], .2)[0]:
                        continue
                    try:
                        part = os.read(master,4096)
                    except OSError:
                        break
                    if not part:
                        break
                    data.extend(part)
                    if not sent and b'TAKEOVER> ' in data:
                        os.write(master, b'cd nested; printf "human-input-%d\\n" "$((20+22))"; exit 7\n')
                        sent = True
                self.assertIn(b'human-input-42', data)
                self.assertIn(b'RETURN 7 True', data)
            finally:
                os.close(master)
                if os.waitpid(pid, os.WNOHANG)[0] == 0:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.waitpid(pid, 0)

    def test_no_shell_without_tty(self):
        f = Fixture(['shell'])
        f.session.tty_ready = lambda: False
        f.session.takeover = lambda cwd: self.fail('must not open shell')
        f.session.manual()
        self.assertIn('needs a foreground terminal', f.text)

    def test_conversation_accepts_plain_english_without_implicit_execution(self):
        f = Fixture(['send','decline','Count the blank lines instead','send','yes','done'])
        f.session.run()
        self.assertEqual(json.loads(f.sent[1])['goal'],'Count the blank lines instead')
        self.assertEqual(json.loads(f.sent[1])['subgoal'],'')
        self.assertEqual(f.ran,[('wc -l notes.txt',False,30)])
        self.assertNotIn('Understand the local notes', f.sent[1].decode())
        self.assertNotIn('Session summary', f.text)

    def test_plain_english_can_change_a_pending_step_after_confirmation(self):
        f = Fixture(['yes','subgoal','I only want to inspect the notes'])
        f.session.plan('guided')
        self.assertEqual(f.session.subgoal,'I only want to inspect the notes')
        self.assertFalse(f.ran)
        self.assertEqual(len(f.sent), 1)

    def test_together_requires_one_explicit_current_plan_approval(self):
        for choice in ('', 'n', 'NO', 'y', 'YES'):
            with self.subTest(choice=choice):
                f = Fixture(['send', choice], TWO)
                f.session.plan('together')
                self.assertEqual(len(f.ran), 2 if choice.lower() in ('y','yes') else 0)
                for step in TWO['commands']:
                    self.assertIn('$ ' + step['command'], f.text)
                self.assertNotIn('"instructions":', f.text)
                self.assertNotIn('Evidence >', f.text)

    def test_together_failure_stops_and_mode_each_remains_user_controlled(self):
        f = Fixture(['send', 'y'], TWO, [(1, 'failed')])
        f.session.plan('together')
        self.assertEqual(len(f.ran), 1)
        self.assertIn('Remaining commands were not run', f.text)
        g = Fixture(['send', 'each', 'run', 'decline'], TWO)
        saved = []
        g.session.save_review = saved.append
        g.session.plan('together')
        self.assertEqual(saved, ['each'])
        self.assertEqual(len(g.ran), 1)
        self.assertEqual(g.session.review, 'each')

    def test_abandoned_approval_does_not_become_a_request_named_send(self):
        f = Fixture(['', 'send', 'retry', 'yes', 'n', ''])
        f.session.run()
        self.assertEqual([json.loads(frame)['goal'] for frame in f.sent], [f.session.goal])
        self.assertFalse(f.ran)
        self.assertIn('no pending approval', f.text)

    def test_retry_keeps_delegation_and_new_task_uses_review_preference(self):
        for pref in ('each', 'together'):
            for first_approval in ('', 'run group 1'):
                with self.subTest(preference=pref, first=first_approval):
                    f = Fixture(['n', 'delegate', 'y', first_approval, 'retry', 'y',
                                 'run group 2', 'A different task', 'y', 'n', ''],
                                outcomes=[(1, 'measurement failed'), (0, 'measured')])
                    f.session.review = pref
                    f.session.run()
                    requested_modes = [json.loads(payload)['mode'] for payload in f.sent]
                    self.assertEqual(requested_modes, ['delegated', 'delegated',
                                     'guided' if pref == 'each' else 'together'])
                    self.assertEqual([delegated for _, delegated, _ in f.ran],
                                     [True] * (2 if first_approval else 1))
                    scope = APP['ISOLATED_SCOPE']
                    self.assertEqual(f.transcript.count(scope), 2)
                    self.assertIn(APP['ORDINARY_SCOPE'], f.transcript)

    def test_delegated_retry_after_clarification_preserves_scope(self):
        f = Fixture(['n', 'delegate', 'y', 'the working folder', 'retry', 'yes', '', ''])
        replies = iter([{'question':'Which location?'}, ONE])
        def clarify_then_propose(payload):
            f.sent.append(json.loads(payload))
            return json.dumps(next(replies)).encode()
        f.session.planner = clarify_then_propose
        f.session.run()
        self.assertEqual([req['mode'] for req in f.sent], ['delegated', 'delegated'])
        self.assertEqual(f.sent[-1]['clarification']['answer'], 'the working folder')
        self.assertFalse(f.ran)

    def test_losing_terminal_at_execution_approval_refuses_the_command(self):
        f = Fixture(['y'], plan=ONE)
        # First the owner confirms sending. The terminal is then lost during planning.
        def require_terminal():
            if f.sent:
                raise Problem('Return to the foreground terminal before approving.')
        f.session.prepare_approval = require_terminal
        with self.assertRaisesRegex(Problem, 'foreground terminal'):
            f.session.plan('together')
        self.assertEqual(len(f.sent), 1)
        self.assertFalse(f.ran or f.journal.events)

    def test_user_target_precedes_model_and_survives_verification_retry(self):
        for actual, answer in [('expected local value', 'matched the expected whole'),
                               ('different', 'did not match the expected whole')]:
            with self.subTest(actual=actual):
                f = Fixture(['n', 'verify', 'target', 'expected local value', 'n',
                             'retry', 'yes', 'run', ''], {'check': 'inspect-state', 'why': 'Read the current value.'},
                            [(0, actual)])
                f.session.run()
                self.assertEqual(len(f.sent), 1)
                self.assertNotIn(b'expected local value', f.sent[0])
                self.assertEqual(json.loads(f.sent[0])['mode'], 'verify')
                self.assertEqual(f.ran, [('inspect-state', True, 30)])
                self.assertIn('Your private target', f.session.verdict)
                self.assertIn(answer, f.session.verdict)

    def test_model_cannot_replace_the_users_verification_target(self):
        f = Fixture(['target', 'user value', 'yes'],
                    {'check':'measure', 'why':'Observe', 'expect':'model value'})
        with self.assertRaises(Problem):
            f.session.verify()
        self.assertFalse(f.ran)
        self.assertNotIn(b'user value', f.sent[0])

    def test_approval_discards_input_queued_while_planner_is_busy(self):
        ready, release = os.pipe()
        pid, master = pty.fork()
        if pid == 0:
            os.close(release)
            try:
                def planner(_):
                    print('PREPARING', flush=True)
                    os.read(ready, 1)
                    return json.dumps(ONE).encode()
                def inert_runner(*args, **kwargs):
                    return 0, 'FRESH APPROVAL OBSERVED'
                session = Session('Inspect the notes', planner=planner, runner=inert_runner,
                                  journal_open=Journal, sharing='requests')
                session.plan('together')
                sys.stdout.flush()
            finally:
                os._exit(0)
        os.close(ready)
        data = bytearray()
        def wait_for(marker):
            end = time.monotonic() + 5
            while marker not in data:
                delay = end - time.monotonic()
                if delay <= 0 or not select.select([master], [], [], delay)[0]:
                    self.fail(f'Timed out waiting for {marker!r}')
                data.extend(os.read(master, 16384))
        try:
            wait_for(b'PREPARING')
            os.write(master, b'n\n')
            os.write(release, b'1')
            wait_for(b'Run this command? [y/N] > ')
            self.assertIn(APP['ORDINARY_SCOPE'].encode(), data)
            os.write(master, b'y\n')
            wait_for(b'FRESH APPROVAL OBSERVED')
        finally:
            os.close(release)
            os.close(master)
            if os.waitpid(pid, os.WNOHANG)[0] == 0:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

    def test_same_words_execute_only_the_approved_model_selection(self):
        goal = 'How busy is my CPU?'
        for command in ('different-tool --first-sample', 'another-tool --sample'):
            f = Fixture(['yes', 'y', ''], {'summary':'Inspect the live machine',
                        'commands':[{'command':command, 'why':'Measure usage.'}]})
            f.session.goal = goal
            f.session.run()
            self.assertEqual([json.loads(frame)['goal'] for frame in f.sent], [goal])
            self.assertEqual([event[0] for event in f.ran], [command])
            self.assertIn('$ ' + command, f.text)
        f = Fixture(['yes', ''])
        f.session.goal = goal
        def unavailable(_):
            raise Problem('No model available.')
        f.session.planner = unavailable
        f.session.run()
        self.assertFalse(f.ran)
        self.assertIn('No model available.', f.text)

    def test_auto_send_shares_only_typed_requests_and_still_requires_approval(self):
        f = Fixture(['always', 'no', 'yes'])
        saved = []
        f.session.save_sharing = saved.append
        f.session.plan('together')
        self.assertEqual(saved, ['requests'])
        self.assertFalse(f.ran)
        f.session.observe('private output')
        f.session.plan('together')
        self.assertEqual(len(f.sent), 2)
        self.assertNotIn(b'private output', f.sent[1])
        self.assertEqual(len(f.ran), 1)
        f.session.subgoal = 'Inspect the result'
        f.responses = ['no']
        f.session.plan('together')
        self.assertEqual(len(f.sent), 2)
        f.session.subgoal = ''
        f.responses = ['no']
        f.session.proposed_check()
        self.assertEqual(len(f.sent), 2)

    def test_control_c_ends_the_session_at_a_pending_question(self):
        for where in ('Send this request?', 'Run this command?'):
            f = Fixture()
            def reply(prompt):
                if where in prompt:
                    raise KeyboardInterrupt
                self.assertIn('Send this request?', prompt)
                return 'yes'
            f.session.ask = reply
            f.session.run()
            self.assertFalse(f.ran)
            self.assertIn('Leaving Way Assist', f.text)

    def test_bridge_uses_only_fixed_argv_and_preview_bytes(self):
        payload = b'{"goal":"Count notes","evidence":{"excerpt":"selected"}}'
        with patch('subprocess.run') as run:
            run.return_value.returncode, run.return_value.stdout = 0, b'{"question":"Which file?"}'
            self.assertEqual(APP['request_model'](payload), run.return_value.stdout)
            args, kwargs = run.call_args
            self.assertEqual(args[0], ('/usr/local/bin/ai','--assist-propose'))
            self.assertEqual(kwargs['input'], payload)
            self.assertNotIn('shell', kwargs)

    def test_bridge_failure_never_runs_a_command(self):
        f = Fixture(['send'])
        def broken(_):
            raise Problem('Bridge unavailable.')
        f.session.planner = broken
        with self.assertRaises(Problem):
            f.session.plan('guided')
        self.assertFalse(f.ran)


if __name__ == '__main__':
    unittest.main()
