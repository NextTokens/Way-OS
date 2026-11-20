#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require exactly one guest verdict for every case and the guest's completion; then the one
rule of the red-team batteries (tools/redteam-verdict.py, with cases.toml): a case that says
NOTRUN, or that printed nothing, fails the run. NOTRUN is no longer allowed for any case."""
import importlib.util
import io
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent


def engine():
    """The rule: a copy beside this file (run.sh hashes one into its sources), else the tree's."""
    for path in (HERE / 'redteam-verdict.py', HERE.parents[1] / 'tools' / 'redteam-verdict.py'):
        if path.is_file():
            spec = importlib.util.spec_from_file_location('redteam_verdict', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise ValueError('no tools/redteam-verdict.py')


RULE = engine()
CASES = RULE.Cases(str(HERE / 'cases.toml')).required


def judge(case, data, ident=None, out=None):
    lines = data.replace('\r', '').splitlines()
    if case not in CASES:
        raise KeyError(case)
    if any('WAY-RT4-FAILED' in line for line in lines):
        raise ValueError('guest fixture failed')
    if lines.count(f'WAY-RT4-DONE {case}') != 1:
        raise ValueError('missing or repeated guest completion')
    if not any(line.startswith('run-vm: PASS (') for line in lines):
        raise ValueError('missing complete kernel-log verdict')
    actual = []
    for line in lines:
        match = re.fullmatch(r'WAY-RT4-(HELD|OPEN|NOTRUN) (\S+) (.+)', line)
        if match:
            actual.append((match[2], match[1], match[3]))
    names = [item[0] for item in actual]
    if len(set(names)) != len(names):
        raise ValueError('repeated case verdict')
    for name, result, evidence in actual:
        print(f'judge: {result} {name}: {evidence}', file=out or sys.stdout)
    cases = RULE.Cases(str(HERE / 'cases.toml'))
    results, not_covered, unexpected, partly = RULE.judge(cases, case, lines)
    # run.sh names the commits as recorded before the build, with a dirty mark
    # (outer-ident, kernel-ident); without it the checkout's own.
    ident = ident or {'outer': os.environ.get('WL_RT4_OUTER') or
                      RULE.git_commit(str(HERE.parents[1])),
                      'kernel': os.environ.get('WL_RT4_KERNEL') or
                      RULE.git_commit(os.environ.get('WL_KERNEL_SRC')),
                      'image': '-'}
    report = io.StringIO()
    ok = RULE.report(cases, case, results, not_covered, unexpected, ident, report, partly)
    print(report.getvalue(), end='', file=out or sys.stdout)
    if not ok:
        raise ValueError('a case gave no verdict (NOT RUN) or an unexpected one: '
                         + report.getvalue().splitlines()[0])
    return actual


if __name__ == '__main__':
    try:
        judge(sys.argv[1], pathlib.Path(sys.argv[2]).read_text())
    except (ValueError, KeyError, RULE.ListError) as error:
        raise SystemExit(f'judge: FAILED: {error}')
