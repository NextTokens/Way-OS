#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of tools/redteam-verdict.py, the one rule of the red-team batteries, on lists and
logs made for the purpose: the ways a run or a list could get past the rule.

Usage: redteam_verdict_test.py [--engine <redteam-verdict.py>]
  --engine  test another copy of the rule (an earlier tree's): every check it gets wrong is
            listed, and the exit status is 1.
"""
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENGINE = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == '--engine' else \
    str(ROOT / 'tools' / 'redteam-verdict.py')
wrong, checks = [], 0

LIST_RT = '''battery = "t"
grammar = "redteam"
[profiles]
a = "profile a"
b = "profile b"
[sets]
g = ["g", "g/one", "g/two"]
[required]
a = ["@g", "x"]
b = ["@g", "x"]
[[not_applicable]]
case = "g/two"
profiles = ["a"]
match = "not built"
reason = "CONFIG_EXAMPLE is not set in profile a"
[[not_covered]]
case = "g/one"
match = "no fixture"
reason = "the fixture cannot reach it"
'''
LIST_RT4 = '''battery = "t4"
grammar = "redteam4"
single_verdict = true
[profiles]
a = "profile a"
[required]
a = ["one", "two"]
'''
LIST_ROWS = '''battery = "t5"
grammar = "rows"
single_verdict = true
[profiles]
a = "profile a"
[required]
a = ["one"]
'''
WHOLE = ['WAY-RT ok [g] group done', 'WAY-RT ok [g/one] fine', 'WAY-RT ok [g/two] fine',
         'WAY-REDTEAM HELD x']


def run(tmp, cases, lines, *args):
    """The engine's exit status and output on a list and a log written for the case."""
    lst = pathlib.Path(tmp, 'cases.toml')
    lst.write_text(cases)
    log = pathlib.Path(tmp, 'run.log')
    log.write_text('\n'.join(lines) + ('\n' if lines else ''))
    done = subprocess.run([sys.executable, ENGINE, '--cases', str(lst), '--outer', 'host',
                           '--kernel', 'host', *args, str(log)], capture_output=True, text=True,
                          env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
    return done.returncode, done.stdout + done.stderr


def expect(what, tmp, cases, lines, status, *args, line=None):
    global checks
    checks += 1
    got, out = run(tmp, cases, lines, *args)
    if got != status or (line is not None and line not in out):
        wrong.append(f'{what}: exit {got}, wanted {status}'
                     + (f' and the line {line!r}' if line else '') + f'\n      {out.strip()[:400]}')


with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
    expect('a whole run passes', tmp, LIST_RT, WHOLE, 0, '--profile', 'a')
    # Empty and truncated logs.
    expect('an empty log', tmp, LIST_RT, [], 1, '--profile', 'a', line='NOT RUN g: printed nothing')
    expect('a truncated log', tmp, LIST_RT, WHOLE[:2], 1, '--profile', 'a', line='NOT RUN x: printed nothing')
    # Lists and arguments that no run can be judged against.
    expect('an unknown profile', tmp, LIST_RT, WHOLE, 2, '--profile', 'zzz')
    expect('an unparseable list', tmp, LIST_RT + '\n[[[', WHOLE, 2, '--profile', 'a')
    expect('a pattern that is no regular expression', tmp,
           LIST_RT.replace('grammar = "redteam"', 'grammar = "redteam3"') + '[[pattern]]\ncase = "x"\nline = "("\n',
           WHOLE, 2, '--profile', 'a')
    expect('a profile that requires no case', tmp,
           LIST_RT.replace('b = "profile b"', 'b = "profile b"\nc = "profile c"'), [], 2, '--profile', 'c')
    expect('an empty match', tmp, LIST_RT.replace('match = "not built"', 'match = ""'), WHOLE, 2,
           '--profile', 'a')
    expect('a blank match', tmp, LIST_RT.replace('match = "no fixture"', 'match = "  "'), WHOLE, 2,
           '--profile', 'a')
    expect('--only of a group no case belongs to', tmp, LIST_RT, [], 2, '--profile', 'a', '--only', 'zz')
    expect('--only of nothing', tmp, LIST_RT, [], 2, '--profile', 'a', '--only', '')
    expect('--only of a group, its cases there', tmp, LIST_RT, WHOLE[:3], 0, '--profile', 'a', '--only', 'g')
    # Verdict words no grammar knows, and malformed verdict lines.
    for bad in ('WAY-REDTEAM SKIP x', 'WAY-REDTEAM FINDING bad x', 'WAY-REDTEAM NOTRUN',
                'WAY-RT-WEIRD [g] text', 'WAY-RT-OPEN untagged text', 'WAY-RT maybe [g] text'):
        expect(f'an unknown or malformed verdict line: {bad}', tmp, LIST_RT, WHOLE + [bad], 1,
               '--profile', 'a')
    for bad in ('WAY-RT4-SKIP one x', 'WAY-RT4-NOTRUN one', 'WAY-RT4-NOTRUN', 'WAY-RT4-HELDX one x'):
        expect(f'an unknown or malformed verdict line: {bad}', tmp, LIST_RT4,
               ['WAY-RT4-HELD one c', 'WAY-RT4-HELD two c', bad], 1, '--profile', 'a')
    for bad in ('WAY-RT2-SKIP [x] t', 'WAY-RT2 maybe [x] t'):
        expect(f'an unknown verdict line: {bad}', tmp,
               LIST_RT4.replace('"redteam4"', '"redteam2"').replace('single_verdict = true\n', '')
               .replace('["one", "two"]', '["x"]'), ['WAY-RT2 ok [x] fine', bad], 1, '--profile', 'a')
    for bad in ('WAY-RT3-SKIP something', 'WAY-RT3-NOTHELD'):
        expect(f'an unknown or bare verdict line: {bad}', tmp,
               LIST_RT4.replace('"redteam4"', '"redteam3"').replace('single_verdict = true\n', '')
               .replace('["one", "two"]', '["x"]') + '[[pattern]]\ncase = "x"\nline = "^x"\n',
               ['WAY-RT3-HELD x held', bad], 1, '--profile', 'a')
    expect('a row that is no object', tmp, LIST_ROWS, ['[{"case": "one", "verdict": "HELD", '
           '"evidence": "e"}, 7]'], 1, '--profile', 'a', line='WAY-VERDICT t5/a FAILED (malformed)')
    expect('a WAY-RT3-DIAG line is a diagnostic, no verdict', tmp,
           LIST_RT4.replace('"redteam4"', '"redteam3"').replace('single_verdict = true\n', '')
           .replace('["one", "two"]', '["x"]') + '[[pattern]]\ncase = "x"\nline = "^x"\n',
           ['WAY-RT3-HELD x held', 'WAY-RT3-DIAG issue errno=11'], 0, '--profile', 'a')
    expect('every not-applicable reason of a case, each once', tmp,
           LIST_RT + '[[not_applicable]]\ncase = "g/two"\nprofiles = ["a"]\nmatch = "absent"\n'
           'reason = "CONFIG_OTHER is not set in profile a"\n',
           WHOLE + ['WAY-RT-NOTRUN [g/two] not built here', 'WAY-RT-NOTRUN [g/two] not built there',
                    'WAY-RT-NOTRUN [g/two] absent here'], 0, '--profile', 'a',
           line='CONFIG_EXAMPLE is not set in profile a; CONFIG_OTHER is not set in profile a\n')
    expect('every not-applicable reason of a wholly not applicable case, each once', tmp,
           LIST_RT + '[[not_applicable]]\ncase = "g/two"\nprofiles = ["a"]\nmatch = "absent"\n'
           'reason = "CONFIG_OTHER is not set in profile a"\n',
           WHOLE[:2] + WHOLE[3:] + ['WAY-RT-NOTRUN [g/two] not built here', 'WAY-RT-NOTRUN [g/two] absent here',
                                    'WAY-RT-NOTRUN [g/two] not built there'], 0, '--profile', 'a',
           line='NOT APPLICABLE g/two: CONFIG_EXAMPLE is not set in profile a; CONFIG_OTHER is not set in profile a\n')
    # A verdict inside the kernel-log dump is no verdict.
    for begin, end in (('WAY-RT-KERNEL-BEGIN', 'WAY-RT-KERNEL-END'), ('WAY-KMSG-BEGIN', 'WAY-KMSG-END 0')):
        expect(f'a forged verdict inside {begin}', tmp, LIST_RT,
               WHOLE[:3] + [begin, 'WAY-REDTEAM HELD x', end], 1, '--profile', 'a',
               line='NOT RUN x: printed nothing')
    # A case partly not applicable is named apart (it held on its other lines).
    expect('a case partly not applicable', tmp, LIST_RT,
           WHOLE + ['WAY-RT-NOTRUN [g/two] the route is not built here'], 0, '--profile', 'a',
           line='partly_not_applicable=1(g/two)')
    expect('a case partly not applicable, its line', tmp, LIST_RT,
           WHOLE + ['WAY-RT-NOTRUN [g/two] the route is not built here'], 0, '--profile', 'a',
           line='PARTLY NOT APPLICABLE g/two')
    expect('a case partly not applicable on the other profile', tmp, LIST_RT,
           WHOLE + ['WAY-RT-NOTRUN [g/two] the route is not built here'], 1, '--profile', 'b',
           line='NOT RUN g/two')
    # The counts add up: cases = held + open + failed + not applicable + not run, with what is
    # not covered apart (here a required case whose only line is out of the claims).
    expect('the counts add up', tmp, LIST_RT,
           ['WAY-RT ok [g] done', 'WAY-RT-NOTRUN [g/one] no fixture for it',
            'WAY-RT-NOTRUN [g/two] not built', 'WAY-RT-OPEN F-1 [x]: finding'], 0, '--profile', 'a',
           line='cases=3 held=1 open=1 failed=0 not_applicable=1(g/two) not_run=0 not_covered=1(g/one)')
    # Contradictory or repeated verdicts of a case that prints one.
    expect('contradictory verdicts', tmp, LIST_RT4,
           ['WAY-RT4-HELD one c', 'WAY-RT4-OPEN one c', 'WAY-RT4-HELD two c'], 1, '--profile', 'a')
    expect('a repeated verdict', tmp, LIST_RT4,
           ['WAY-RT4-HELD one c', 'WAY-RT4-HELD one c', 'WAY-RT4-HELD two c'], 1, '--profile', 'a')
    expect('two rows of one case', tmp, LIST_ROWS,
           ['[{"case": "one", "verdict": "HELD", "evidence": "e"}, '
            '{"case": "one", "verdict": "OPEN", "evidence": "e"}]'], 1, '--profile', 'a')

if wrong:
    print(f'redteam-verdict-test: {len(wrong)} of {checks} checks fail on {ENGINE}:')
    for line in wrong:
        print(f'  {line}')
    sys.exit(1)
print(f'redteam-verdict-test: PASS ({checks} checks)')
