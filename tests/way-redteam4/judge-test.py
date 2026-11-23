#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside-judge checks; no governance ioctl or guest payload runs on the host.

Usage: judge-test.py [--judge <judge.py>]
  --judge  put the same logs through another judge (the judge of an earlier tree): the
           checks of the one rule then report which of them that judge gets wrong.
"""
import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent


def load(path):
    spec = importlib.util.spec_from_file_location(f'judge_{abs(hash(str(path)))}', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OTHER = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == '--judge' else None
JUDGE = load(OTHER or HERE / 'judge.py')
CASES = JUDGE.CASES
RULE = load(HERE.parents[1] / 'tools' / 'redteam-verdict.py')
checks = 0
wrong = []


def accepts(case, text, expected, what='table'):
    global checks
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            JUDGE.judge(case, text)
        accepted = True
    except (ValueError, KeyError, RULE.ListError):
        accepted = False
    checks += 1
    if accepted != expected:
        if OTHER:
            wrong.append(f'{what}: {case}: accepted={accepted}, the rule says {expected}')
        else:
            raise AssertionError((case, what, text))


def rows_of(case, verdict='HELD'):
    return [f'WAY-RT4-{verdict} {name} checked control' for name in CASES[case]]


def run(rows, case):
    return '\n'.join(rows + [f'WAY-RT4-DONE {case}', 'run-vm: PASS (serial.log)'])


for case, names in CASES.items():
    rows = rows_of(case) + [f'WAY-RT4-DONE {case}', 'run-vm: PASS (serial.log)']
    text = '\n'.join(rows)
    accepts(case, text, True)
    accepts(case, text.replace('\n', '\r\n'), True)
    accepts(case, text.replace('HELD', 'OPEN'), True)
    accepts(case, text + '\nWAY-RT4-FAILED child fixture', False)
    for index in range(len(rows)):
        accepts(case, '\n'.join(rows[:index] + rows[index+1:]), False)
    accepts(case, text + '\n' + rows[0], False)
    accepts(case, text + '\nWAY-RT4-HELD unrelated invented', False)
table = checks

# The one rule. Every case of every profile that says NOTRUN fails its run, whatever the case:
# the old judge let eight named cases say it (seven timing cases and audit-shared-debt, which
# never prints it), so a run could end PASS with no verdict on them.
for case, names in CASES.items():
    for i, name in enumerate(names):
        rows = rows_of(case)
        rows[i] = f'WAY-RT4-NOTRUN {name} scheduling missed the window in each of 3 tries'
        accepts(case, run(rows, case), False, 'an unlisted not run')
# A required case that printed nothing, in a run whose other cases all held: fails.
for case, names in CASES.items():
    if len(names) > 1:
        accepts(case, run(rows_of(case)[1:], case), False, 'a required case missing')

# The rule's lists, on a list made for the purpose: one case not applicable on one profile.
with tempfile.TemporaryDirectory() as tmp:
    good = pathlib.Path(tmp, 'cases.toml')
    good.write_text('''battery = "rt4-test"
grammar = "redteam4"
[profiles]
a = "profile a"
b = "profile b"
[required]
a = ["one", "two"]
b = ["one", "two"]
[[not_applicable]]
case = "two"
profiles = ["a"]
reason = "CONFIG_EXAMPLE is not set in the variant of profile a"
''')
    cases = RULE.Cases(str(good))
    ident = {'outer': 'host', 'kernel': 'host', 'image': '-'}

    def rule(profile, lines, expected, what):
        global checks
        results, nc, unexpected, partly = RULE.judge(cases, profile, lines)
        out = io.StringIO()
        ok = RULE.report(cases, profile, results, nc, unexpected, ident, out, partly)
        checks += 1
        assert ok == expected, (what, out.getvalue())
        return out.getvalue()

    na = ['WAY-RT4-HELD one control', 'WAY-RT4-NOTRUN two not built in this variant']
    out = rule('a', na, True, 'a listed not applicable')
    assert 'PASS cases=2 held=1 open=0 failed=0 not_applicable=1(two) not_run=0 not_covered=0 ' \
        'partly_not_applicable=0 partly_not_covered=0 outer=host kernel=host image=-' in out, out
    assert 'NOT APPLICABLE two: CONFIG_EXAMPLE is not set' in out, out
    out = rule('b', na, False, 'not applicable on a profile the list does not name')
    assert 'NOT RUN two: not built in this variant' in out, out
    out = rule('a', ['WAY-RT4-HELD one control'], False, 'a required case missing')
    assert 'NOT RUN two: printed nothing' in out, out
    for name, extra in (
            ('both lists', '[[not_covered]]\ncase = "two"\nreason = "out of the claims"\n'),
            ('required and not covered', '[[not_covered]]\ncase = "one"\nreason = "x"\n'),
            ('not applicable where not required',
             '[[not_applicable]]\ncase = "three"\nprofiles = ["a"]\nreason = "x"\n'),
            ('no reason', '[[not_applicable]]\ncase = "one"\nprofiles = ["b"]\nreason = ""\n'),
            ('not applicable everywhere',
             '[[not_applicable]]\ncase = "two"\nprofiles = ["b"]\nreason = "x"\n')):
        bad = pathlib.Path(tmp, 'bad.toml')
        bad.write_text(good.read_text() + extra)
        try:
            RULE.Cases(str(bad))
        except RULE.ListError:
            checks += 1
            continue
        raise AssertionError(f'the list with {name} was accepted')

# The retries of the seven timing cases (retry.h, compiled here): an attempt that saw the
# contract broken is the verdict, whatever its timing; only an attempt that neither reached
# its question nor saw a violation is tried again. The rule of fa49633 retried on the timing
# alone (`retry = not reached and not last`), which this table refuses.
import subprocess
with tempfile.TemporaryDirectory() as tmp:
    pathlib.Path(tmp, 't.c').write_text('''#include "retry.h"
#include <stdio.h>
int main(void) {
    for (int r = 0; r < 2; r++) for (int b = 0; b < 2; b++) for (unsigned a = 1; a <= 3; a++)
        printf("%d %d %u %d\\n", r, b, a, (int)rt4_next(r, b, a));
    return 0;
}
''')
    # The checkout's wrapper: the selected tool root's compiler (local/toolroot-debian when
    # WL_TOOLROOT is unset), never the build machine's.
    cc = str(HERE.parents[1] / 'tools/toolroot-bin/cc')
    subprocess.run([cc, '-Wall', '-Wextra', '-Werror', '-I', str(HERE), '-o', f'{tmp}/t', f'{tmp}/t.c'],
                   check=True)
    decisions = [tuple(int(x) for x in line.split())
             for line in subprocess.run([f'{tmp}/t'], capture_output=True, text=True,
                                        check=True).stdout.splitlines()]
JUDGE_, AGAIN_, NOTRUN_ = 0, 1, 2
for reached, broken, attempt, step in decisions:
    want = JUDGE_ if reached or broken else (AGAIN_ if attempt < 3 else NOTRUN_)
    checks += 1
    assert step == want, (reached, broken, attempt, step)
    old = AGAIN_ if not reached and attempt < 3 else (NOTRUN_ if not reached else JUDGE_)
    if broken and not reached:
        assert old != want, 'the old rule must be the one this table refuses'
for name in ('consent.c', 'cross.c', 'decide.c'):
    source = (HERE / name).read_text()
    checks += 1
    assert 'retry.h' in source and 'rt4_next(' in source, f'{name} does not decide its retries by retry.h'
    assert 'that is the verdict, not a retry' in source, f'{name} has no verdict for a broken missed try'
# Every call site, by its exact arguments: 3 in decide.c, 1 in consent.c, 1 in cross.c.
SITES = {
    'decide.c': ['rt4_next(overlap,!(old_ok && recovered),last?RT4_TRIES:1)',
                 'rt4_next(observed,!all,last?RT4_TRIES:1)',
                 'rt4_next(observed,!(quota && served && causal),last?RT4_TRIES:1)'],
    'consent.c': ['rt4_next(near,!consistent,attempt)'],
    'cross.c': ['rt4_next(overlapping,victim_lost || blurred || eagain,last?RT4_TRIES:1)'],
}
for name, sites in SITES.items():
    source = (HERE / name).read_text()
    checks += 1
    assert source.count('rt4_next(') == len(sites), f'{name}: {source.count("rt4_next(")} call sites, wanted {len(sites)}'
    for site in sites:
        assert source.count(site) == 1, f'{name}: the retry is no longer decided as {site}'
# The callers' two loop shapes, driven with attempt 1 = timing missed and invariant broken,
# attempt 2 = clean: exactly one attempt runs and it is judged OPEN. consent.c passes the
# attempt number; cross.c and decide.c pass RT4_TRIES on the last try and 1 before it.
with tempfile.TemporaryDirectory() as tmp:
    pathlib.Path(tmp, 'l.c').write_text('''#include "retry.h"
#include <stdio.h>
static char run(const int s[3][2], int shape, int *ran) {
    unsigned attempt; enum rt4_next step = RT4_JUDGE;
    *ran = 0;
    for (attempt = 1; attempt <= RT4_TRIES; attempt++) {
        ++*ran;
        step = rt4_next(s[attempt - 1][0], s[attempt - 1][1],
                        shape ? (attempt == RT4_TRIES ? RT4_TRIES : 1) : attempt);
        if (step != RT4_AGAIN) break;
    }
    if (step == RT4_NOTRUN) return 'N';
    return s[*ran - 1][1] ? 'O' : 'H';
}
int main(void) {
    static const int s[][3][2] = {{{0,1},{1,0},{1,0}}, {{0,0},{0,1},{1,0}}, {{0,0},{0,0},{1,0}},
                                  {{0,0},{0,0},{0,0}}, {{1,0},{0,1},{0,1}}};
    for (int shape = 0; shape < 2; shape++)
        for (unsigned i = 0; i < sizeof(s) / sizeof(s[0]); i++) { int ran; char o = run(s[i], shape, &ran); printf("%d %u %d %c\\n", shape, i, ran, o); }
    return 0;
}
''')
    subprocess.run([cc, '-Wall', '-Wextra', '-Werror', '-I', str(HERE), '-o', f'{tmp}/l', f'{tmp}/l.c'], check=True)
    loops = subprocess.run([f'{tmp}/l'], capture_output=True, text=True, check=True).stdout.split('\n')
want = {0: (1, 'O'), 1: (2, 'O'), 2: (3, 'H'), 3: (3, 'N'), 4: (1, 'H')}
for line in filter(None, loops):
    shape, case, ran, out = line.split()
    checks += 1
    assert (int(ran), out) == want[int(case)], f'loop shape {shape} case {case}: {ran} attempts, {out}'

# This battery's own list is consistent.
RULE.Cases(str(HERE / 'cases.toml'))
if OTHER:
    print(f'judge-test: {len(wrong)} checks are judged otherwise than the rule says by {OTHER}:')
    for line in wrong:
        print(f'  {line}')
    sys.exit(1 if wrong else 0)
print(f'judge-test: PASS ({checks} assertions: {table} of the table, {checks - table} of the '
      f'one rule; no guest cases run)')
