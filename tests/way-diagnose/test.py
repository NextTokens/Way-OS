#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the installed diagnostic with synthetic, unit-scoped manager and journal replies."""
import contextlib
import io
import json
import os
import pty
import select
import tempfile
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'image/guest/way-diagnose'
D = runpy.run_path(str(SCRIPT))
UNIT = D['UNIT']
ID = '84c394171c084a05ada8e170e6c24ccc'
START = '39f53479d3a045ac8e11786248231fbf'
FAILED = 'd9b373ed55a64feb8242e02dbe79a49c'


def snapshot(**edits):
    values = dict(Id=UNIT, LoadState='loaded', ActiveState='active', SubState='running',
                  Result='success', InvocationID=ID)
    values.update(edits)
    return ('', ''.join(f'{key}={value}\n' for key, value in values.items()).encode())


def row(kind, stamp=1234000, **fields):
    record = {'_PID': '1', 'UNIT': UNIT, 'MESSAGE_ID': kind, '__MONOTONIC_TIMESTAMP': str(stamp)}
    record.update(fields)
    return json.dumps(record).encode() + b'\n'


def run(status, journal, args=None):
    seen = []
    def fixture(cmd):
        seen.append(cmd)
        return {D['JOURNAL']: journal, D['SHOW']: status}[cmd]
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = D['main'](['way-w1-harmless'] if args is None else args, fixture)
    return rc, stdout.getvalue(), stderr.getvalue(), seen


class Diagnostic(unittest.TestCase):
    def test_normal_snapshot_and_fixed_evidence(self):
        rc, text, err, calls = run(snapshot(), ('', row(START)))
        self.assertEqual((rc, err, calls), (0, '', [D['JOURNAL'], D['SHOW']]))
        for arg in ('--system', '--boot=0', '--lines=16', '--unit=' + UNIT):
            self.assertIn(arg, calls[0])
        self.assertNotIn('MESSAGE', calls[0][-1].split('=')[1].split(','))
        self.assertEqual(calls[1][0:4], ('/usr/bin/systemctl', '--system', '--no-pager', 'show'))
        for item in (UNIT, ID, 'active=active', 'Boot +1.234s: start completed.'):
            self.assertIn(item, text)
        self.assertNotIn('Suggestion:', text)

    def test_stale_failure_after_recovery(self):
        _, text, *_ = run(snapshot(), ('', row(FAILED, UNIT_RESULT='timeout') + row(START, 3456789)))
        self.assertIn('active now', text)
        self.assertIn('unit failed (result=timeout).', text)
        self.assertNotIn('Suggestion:', text)

    def test_failure_after_recovery(self):
        state = snapshot(ActiveState='failed', SubState='failed', Result='exit-code',
                         ExecMainCode='1', ExecMainStatus='203')
        _, text, *_ = run(state, ('', row(FAILED, 100) + row(START, 200) + row(FAILED, 300)))
        self.assertIn('active=failed', text)
        self.assertIn('Recorded exit status: 203', text)
        self.assertIn('Suggestion: verify /usr/lib/way-w1/way-launch', text)
        self.assertNotIn('active now', text)

    def test_nonzero_exit_signal_and_oom_evidence(self):
        for result, code, status, evidence in [('exit-code', '1', '7', 'Recorded exit status: 7.'),
                                               ('signal', '2', '15', 'Recorded signal number: 15.'),
                                               ('oom-kill', '2', '9', 'inspect memory pressure')]:
            with self.subTest(result=result):
                state = snapshot(ActiveState='failed', Result=result, ExecMainCode=code, ExecMainStatus=status)
                _, text, *_ = run(state, ('', row(FAILED, UNIT_RESULT=result)))
                self.assertIn(evidence, text)
                self.assertIn(f'unit failed (result={result})', text)

    def test_filtered_empty_not_proof_of_health_or_cause(self):
        state = snapshot(ActiveState='failed', Result='exit-code')
        rc, text, *_ = run(state, ('', b'-- No entries --\n'))
        self.assertEqual(rc, 0)
        self.assertIn('no matching records visible to this account', text)
        self.assertNotIn('203', text)
        self.assertNotIn('healthy', text)

    def test_explicit_limited_and_denied(self):
        for error, data in (('', b'Hint: You are currently not seeing messages from other users and the system.\n'),
                            ('query failed', b'Failed to open journal: Permission denied')):
            with self.subTest(error=error):
                _, text, *_ = run(snapshot(), (error, data))
                self.assertIn('access restricted for this account', text)
                self.assertNotIn('no matching', text)
        rc, text, *_ = run(('query failed', b'Access denied'), ('', row(START)))
        self.assertEqual(rc, 1)
        self.assertIn('Current manager status unavailable (access denied)', text)
        self.assertNotIn('active now', text)

    def test_partial_records_and_status(self):
        records = row(START) + b'{bad json}\n' + row(FAILED, UNIT='unrelated.service')
        state = ('', ('Id=' + UNIT + '\nLoadState=loaded\nActiveState=active\n').encode())
        rc, text, *_ = run(state, ('', records))
        self.assertEqual(rc, 0)
        self.assertIn('1 identified record', text)
        self.assertIn('partial or unreadable', text)
        self.assertIn('substate=unavailable', text)
        self.assertNotIn('unit failed.', text)
        for value in (snapshot(Id='other.service'), ('', b'Id=' + UNIT.encode() + b'\n')):
            self.assertEqual(run(value, ('', row(START)))[0], 1)

    def test_current_failures_do_not_guess(self):
        for result, suggestion in [('exit-code', 'review the unit journal'),
                                   ('timeout', 'compare the service'), ('start-limit-hit', 'earlier start failure')]:
            with self.subTest(result=result):
                rc, text, *_ = run(snapshot(ActiveState='failed', Result=result), ('', b''))
                self.assertEqual(rc, 0)
                self.assertIn(suggestion, text)
                self.assertNotIn('Recorded exit status: 203', text)
        rc, text, *_ = run(snapshot(LoadState='not-found', ActiveState='inactive'), ('', b''))
        self.assertIn('verify this image contains', text)
        self.assertNotIn('active now', text)

    def test_service_output_is_never_a_manager_verdict_or_terminal_text(self):
        sample_message = 'synthetic-marker-123'
        extra = {'_PID': '731', '_SYSTEMD_UNIT': UNIT, 'MESSAGE': sample_message + '\x1b[2J\nclick here'}
        data = row(FAILED, **extra) + row(['not', 'an id']) + row(START, stamp='bad')
        rc, text, *_ = run(snapshot(), ('', data))
        self.assertEqual(rc, 0)
        self.assertNotIn('unit failed.', text)
        self.assertNotIn(sample_message, text)
        self.assertTrue(all(c == '\n' or ' ' <= c <= '~' for c in text))
        rc, text, *_ = run(snapshot(SubState='safe\x1b[2J'), ('query failed', sample_message.encode()))
        self.assertEqual(rc, 1)
        self.assertNotIn(sample_message, text)
        self.assertNotIn('\x1b', text)

    def test_result_is_bounded_and_reports_latest_manager_events(self):
        records = b''.join(row(START, i * 1000000) for i in range(16))
        _, text, *_ = run(snapshot(), ('', records))
        self.assertEqual(text.count('Boot +'), 3)
        self.assertIn('Boot +15.000s', text)
        self.assertLess(len(text), 2048)
        self.assertLessEqual(len(text.splitlines()), 12)

    def test_bad_usage_never_queries(self):
        for args in ([], ['other.service'], ['way-w1-harmless', '--all']):
            rc, text, err, seen = run(snapshot(), ('', b''), args)
            self.assertEqual((rc, text, seen), (2, '', []))
            self.assertIn('Usage: way-diagnose way-w1-harmless', err)

    def test_native_query_timeout_cap_missing_and_errors(self):
        def utility(code, **options):
            return D['query']((sys.executable, '-I', '-c', code), **options)
        self.assertEqual(utility("print('small')"), ('', b'small\n'))
        self.assertEqual(utility('import time; time.sleep(2)', seconds=.05), ('query timed out', b''))
        self.assertEqual(utility("print('z'*80000)", limit=4096), ('output limit reached', b''))
        self.assertEqual(D['query'](('/nonexistent/way-diagnose-tool',)), ('utility unavailable', b''))
        self.assertEqual(utility('raise SystemExit(3)'), ('query failed', b''))
        rc, text, *_ = run(('query timed out', b''), ('query timed out', b''))
        self.assertEqual(rc, 1)
        self.assertEqual(text.count('query timed out'), 2)

    def test_normal_installer_ships_the_same_executable(self):
        self.assertTrue(SCRIPT.stat().st_mode & 0o111)
        self.assertIn('install -m 755 guest/way-diagnose /usr/local/bin/way-diagnose',
                      (ROOT/'image/debian/root.sh').read_text())
        self.assertIn("git ls-files -z guest", (ROOT/'image/build.sh').read_text())
        self.assertIn('installed\tpython3\t', (ROOT/'image/debian/THIRD-PARTY-NOTICES.tsv').read_text())
        result = subprocess.run([SCRIPT, '--help'], capture_output=True, timeout=2)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'')


class OptionalExplanation(unittest.TestCase):
    args = ['--explain','way-w1-harmless']

    def exercise(self, status=None, journal=None, consent=True, answer=None, args=None):
        sent=[]
        def runner(argv, **bounds):
            if argv == D['SHOW']:
                return snapshot() if status is None else status
            if argv == D['JOURNAL']:
                return ('', row(START)) if journal is None else journal
            sent.append((argv, bounds))
            return ('', b'[AI MODEL/UNVALIDATED] synthetic explanation\n') if answer is None else answer
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc=D['main'](self.args if args is None else args, runner, lambda: consent)
        return rc, output.getvalue(), sent

    def test_question_is_exactly_previewed_and_allowlisted(self):
        sample_message='arbitrary-unique-test-string'
        with tempfile.TemporaryDirectory() as tmp:
            log_text=Path(tmp)/'logged-fixture-path'
            marker=Path(tmp)/'ran'
            log_text.write_text('#!/bin/sh\ntouch "'+str(marker)+'"\n')
            log_text.chmod(0o755)
            journal=('',row(FAILED, UNIT_RESULT='timeout', MESSAGE=str(log_text), _HOSTNAME=sample_message, _UID='62918'))
            state=snapshot(ActiveState='failed', Result='exit-code', ExecMainCode='1', ExecMainStatus='203', SubState=sample_message)
            rc, output, sent=self.exercise(state, journal)
            self.assertFalse(marker.exists())
        self.assertEqual(rc,0)
        self.assertEqual(len(sent),1)
        argv,bounds=sent[0]
        self.assertEqual(argv[:-1],('/usr/local/bin/ai','--timeout-ms','18000','--'))
        self.assertEqual(bounds,{'seconds':20,'limit':32768})
        preview=output.split('Exact question for your configured AI provider:\n')[1].splitlines()[0]
        self.assertEqual(argv[-1],preview)
        self.assertIn('load=loaded, active=failed, result=exit-code',preview)
        self.assertIn('unit failed (result=timeout)',preview)
        self.assertIn('executable startup failure',preview)
        for excluded in (ID,sample_message,'62918','1234000',str(log_text),'203','/','InvocationID'):
            self.assertNotIn(excluded,preview)
        self.assertIn('Invocation ID: '+ID,output)
        self.assertIn('[AI MODEL/UNVALIDATED] synthetic explanation',output)
        self.assertLess(len(preview.encode()),1024)

    def test_defaults_cancel_and_missing_manager_never_dispatch(self):
        for args, consent in [(['way-w1-harmless'],True), (self.args,False)]:
            rc,out,calls=self.exercise(consent=consent,args=args)
            self.assertEqual((rc,calls),(0,[]))
            self.assertIn('Manager: load=loaded',out)
            if consent:
                self.assertNotIn('Exact question',out)
            else:
                self.assertIn('Nothing sent.',out)
        rc,out,calls=self.exercise(status=('query failed',b'Permission denied'))
        self.assertEqual((rc,calls),(1,[]))
        self.assertIn('access denied',out)
        self.assertIn('Nothing sent.',out)

    def test_partial_and_restricted_metadata_never_turn_into_values(self):
        for journal, visibility in [(('output limit reached',b''),'unavailable'),
                                    (('',b'Permission denied'),'restricted'),(('',b'-- No entries --'),'none visible'),
                                    (('',b'{malformed}\n'+row(START)),'partial')]:
            _,_,calls=self.exercise(snapshot(ActiveState='private-value',Result='node-name-119'),journal)
            prompt=calls[0][0][-1]
            self.assertIn('active=unknown, result=unknown',prompt)
            self.assertIn(f'journal visibility: {visibility}.',prompt)
            self.assertNotIn('private-value',prompt)
            self.assertNotIn('node-name-119',prompt)

    def test_model_and_error_lines_remain_identified(self):
        for label in ('AI not configured. Set up a provider.', 'AI is off.', 'access denied'):
            rc,out,_=self.exercise(answer=('query failed',('[AI ERROR] '+label+'\n').encode()))
            self.assertEqual(rc,1)
            self.assertIn('[AI ERROR] '+label,out)
            self.assertIn('Manager: load=loaded',out)
        for value in [('query timed out',b''),('output limit reached',b''),
                      ('',b'[AI LOCAL FACT] no model'),('',b'[AI MODEL/UNVALIDATED] '),
                      ('',b'[AI MODEL/UNVALIDATED] unsafe\x1b[2J\n')]:
            rc,out,_=self.exercise(answer=value)
            self.assertEqual(rc,1)
            self.assertTrue('unavailable' in out)
            self.assertNotIn('\x1b',out)
        rc,out,_=self.exercise(answer=('',b'ai: waiting for the answer\n[AI MODEL/UNVALIDATED] data\n'
                                         b'[AI NOTICE] answer cut short: length limit reached\n'))
        self.assertEqual(rc,0)
        self.assertIn('[AI NOTICE] answer cut short',out)

    def test_only_three_recognized_event_categories_and_no_timestamps(self):
        _,_,calls=self.exercise(journal=('',row(FAILED,13579999)+row(START,13580000)*3))
        question=calls[0][0][-1]
        self.assertEqual(question.count('start completed'),3)
        self.assertNotIn('unit failed',question)
        self.assertNotIn('1358',question)

    def test_confirmation_requires_foreground_ordinary_terminal(self):
        # A pipe containing SEND must never act as a terminal confirmation.
        r,w=os.pipe()
        os.write(w,b'SEND\n'); os.close(w)
        with os.fdopen(r) as source, patch.object(sys,'stdin',source), \
                patch.object(sys,'stdout',io.StringIO()):
            self.assertFalse(D['confirm_send']())
        for uid,euid,gid,egid in [(0,0,1000,1000),(1000,0,1000,1000),(1000,1000,1000,0)]:
            with patch('os.getuid',return_value=uid),patch('os.geteuid',return_value=euid), \
                    patch('os.getgid',return_value=gid),patch('os.getegid',return_value=egid), \
                    patch('os.isatty',side_effect=AssertionError('queried tty for privileged identity')), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(D['confirm_send']())

    def test_standin_child_gets_only_the_preview(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub=Path(tmp)/'ai'
            info=Path(tmp)/'received'
            stub.write_text('#!/usr/bin/python3 -I\nfrom pathlib import Path\nimport sys,json\n'
                            f'Path({str(info)!r}).write_text(json.dumps(sys.argv[1:]))\n'
                            'print("[AI MODEL/UNVALIDATED] local test reply")\n')
            stub.chmod(0o755)
            def runner(argv, **limits):
                if argv==D['SHOW']: return snapshot()
                if argv==D['JOURNAL']: return '', row(START)
                self.assertEqual(argv[0],'/usr/local/bin/ai')
                return D['query']((str(stub),*argv[1:]),**limits)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(D['main'](self.args,runner,lambda:False),0)
                self.assertFalse(info.exists())
                self.assertEqual(D['main'](self.args,runner,lambda:True),0)
            self.assertEqual(json.loads(info.read_text())[-1],out.getvalue().split('Exact question for your configured AI provider:\n')[-1].splitlines()[0])
            self.assertIn('[AI MODEL/UNVALIDATED] local test reply',out.getvalue())

    def test_foreground_tty_decision(self):
        for response, expected in [(b'SEND\n',True),(b'\n',False),(b'yes\n',False),(b'SEND extra\n',False)]:
            child,master=pty.fork()
            if child==0:
                try:
                    code=("import runpy,os; from unittest.mock import patch; "
                          f"f=runpy.run_path({str(SCRIPT)!r})['confirm_send']; "
                          "c=patch('os.getuid',return_value=1000); d=patch('os.geteuid',return_value=1000); "
                          "c.start(); d.start(); raise SystemExit(0 if f() else 1)")
                    os.execv(sys.executable,[sys.executable,'-I','-c',code])
                finally: os._exit(3)
            try:
                self.assertTrue(select.select([master],[],[],3)[0])
                self.assertIn(b'Type SEND',os.read(master,1024))
                os.write(master,response)
                _,status=os.waitpid(child,0)
                self.assertEqual(os.waitstatus_to_exitcode(status),0 if expected else 1)
            finally:
                os.close(master)


if __name__ == '__main__':
    unittest.main()
