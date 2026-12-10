# SPDX-License-Identifier: GPL-3.0-or-later
"""Focused wire check, called by tests/way-ask/modes.py --sample-explanation."""
import contextlib
import io
from pathlib import Path
import runpy


def verify(start, broker, stop, ai, setup, endpoint, token, requests, work, check):
    fixtures = runpy.run_path(str(Path(__file__).with_name('test.py')))
    helper = fixtures['D']

    def runner(argv, **limits):
        if argv == helper['SHOW']:
            return fixtures['snapshot'](ActiveState='failed', Result='exit-code',
                                        ExecMainCode='1', ExecMainStatus='203')
        if argv == helper['JOURNAL']:
            return '', fixtures['row'](fixtures['FAILED'], MESSAGE='synthetic journal text')
        assert argv[:-1] == ('/usr/local/bin/ai', '--timeout-ms', '18000', '--')
        assert limits == {'seconds': 20, 'limit': 32768}
        # The ordinary product ai binary uses the fixture's private IPC directory.
        child = ai(*argv[1:])
        return ('query failed' if child.returncode else ''), child.stdout + child.stderr

    def explain(confirm):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            rc = helper['main'](['--explain', 'way-w1-harmless'], runner, lambda: confirm)
        return rc, output.getvalue()

    start('way-askd', [])
    b = broker()
    rc, out = explain(True)
    check(rc == 1 and '[AI ERROR] AI not configured.' in out and not requests,
          'an unconfigured product broker sends no request and preserves local evidence')
    stop(b)
    setup('set', endpoint, 'test-model', token)
    b = broker()
    rc, out = explain(False)
    check(rc == 0 and 'Nothing sent.' in out and not requests, 'cancellation keeps the configured provider idle')
    rc, out = explain(True)
    question = out.split('Exact question for your configured AI provider:\n')[1].splitlines()[0]
    check(rc == 0 and len(requests) == 1 and '[AI MODEL/UNVALIDATED]' in out,
          'the ordinary product client and broker return one labelled model response')
    _, body = requests[0]
    check(body['messages'] == [{'role': 'user', 'content': question}] and body['model'] == 'test-model'
          and set(body) == {'messages', 'model', 'temperature', 'max_tokens'}
          and all(item not in question for item in ('synthetic journal text', fixtures['ID'], token, '/')),
          'the HTTPS stand-in receives exactly the printed sanitized question and normal model settings')
    stop(b)
    b = broker('--setup-file', str(work/'absent-firstboot-choice'))
    rc, out = explain(True)
    check(rc == 1 and 'AI is off' in out and len(requests) == 1,
          'the product broker refuses an unauthorized setup state before outbound dispatch')
    stop(b)
