#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host case: every rewrite a harness makes of another suite's script matches that script today.

A harness that runs another suite's script from a private copy rewrites lines of the copy
through tools/rewrite.py, whose check() fails when a rewrite matched nothing. That check runs
only when the harness runs, and most harnesses boot guests. Here each harness's rewrite step
runs on the host against the scripts as they are (reads real, writes discarded, nothing
started), so a rewrite that went stale fails on every host run:

  1. tools/rewrite.py itself: a rewrite that matches nothing fails, alternatives under one key
     pass when one of them matched, a rewrite applied to several files passes when it matched
     in one, and check() names every stale key.
  2. Every tracked script that uses tools/rewrite.py: its rewrite step passes on today's tree.
  3. The same steps, with every rewrite counted as a miss, must fail in check(): each harness
     really checks its rewrites (a control; the scripts are read and rewritten as they are).
  4. A stale rewrite as it happens: tests/way-w1/build.sh with one of its rewritten lines changed
     (as read, in memory) fails both harnesses that rewrite it, naming that line; a copied
     script's root line changed fails each harness that swaps it, by name.
  5. No harness swaps a copied script's root line (`WL=$(cd ...`) outside the helper: every line
     of a tracked script that names that line in code is a call of the helper, or stands in
     NOT_A_REWRITE with its reason.

What it cannot find: a harness that copies another suite's script and rewrites it with plain
str.replace or sed on lines other than the root line. A reading of the code cannot tell such an
edit from a script editing its own data (a search for scripts that read a file, edit its text
and write it elsewhere names 19 scripts at this commit, almost all of them editing their own
fixtures), and the step is not run unless the script uses the helper. The root line is the one
mark every copied shell script carries, so 5 looks for that.

Usage: python3 tests/way-tools/rewrites_test.py [<repository>]
"""
import ast
import contextlib
import io
import os
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2])
sys.path.insert(0, str(REPO / 'tools'))
from rewrite import Rewrites  # noqa: E402

failures = []
count = 0


def case(ok, what):
    global count
    count += 1
    print(f'rewrites-test: {"ok" if ok else "FAIL"} {what}')
    if not ok:
        failures.append(what)


def stale_exit(fn):
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            fn()
    except SystemExit as e:
        return str(e)
    return None


# 1. The helper.
rw = Rewrites('one')
rw.sub('a b c', 'b', 'x')
case(stale_exit(rw.check) is None, 'a rewrite that matches passes')
rw = Rewrites('one')
rw.sub('a b c', 'z', 'x')
case(stale_exit(rw.check) is not None, 'a rewrite that matches nothing fails')
rw = Rewrites('alt')
rw.sub('call "$HERE/build.sh"', '$WL/tests/x/build.sh', 'y', key='x: build call')
rw.sub('call "$HERE/build.sh"', '"$HERE/build.sh"', 'y', key='x: build call')
case(stale_exit(rw.check) is None, 'alternatives under one key pass when one of them matched')
rw = Rewrites('alt')
rw.sub('call', 'p', 'y', key='k')
rw.sub('call', 'q', 'y', key='k')
case(stale_exit(rw.check) is not None, 'alternatives that all miss fail')
rw = Rewrites('loop')
for text in ('build: $WL/local/tmp/s', 'run: nothing'):
    rw.sub(text, '$WL/local/tmp/s', 'z')
case(stale_exit(rw.check) is None, 'a rewrite applied to several files passes when it matched in one')
rw = Rewrites('names')
rw.sub('t', 'one', 'x')
rw.sub('t', 'two', 'x')
message = stale_exit(rw.check) or ''
case(rw.stale() == ['one', 'two'] and '2 stale' in message, 'check() names every stale key')
case(Rewrites('s').sub('aXbX', 'X', '-') == 'a-b-', 'sub() replaces as str.replace does')
rw = Rewrites('count')
rw.sub('a X b', 'X', '-', count=1)
case(stale_exit(rw.check) is None, 'count=1 passes on one match')
rw = Rewrites('count')
rw.sub('a X b X', 'X', '-', count=1)
case('1 miscounted' in (stale_exit(rw.check) or ''), 'count=1 fails on two matches')
rw = Rewrites('optional')
case(rw.sub('nothing here', 'X', '-', required=False) == 'nothing here' and stale_exit(rw.check) is None,
     'required=False applies the rewrite and claims nothing')
rw = Rewrites('per-file')
rw.sub('build: $WL/local/tmp/s', '$WL/local/tmp/s', 'z', key='build.sh: scratch')
rw.sub('run: ${WL}/local/tmp/s', '$WL/local/tmp/s', 'z', key='run.sh: scratch')
case(rw.stale() == ['run.sh: scratch'], 'a key per file: stale in one file while it matches in the other fails')
rw = Rewrites('line')
got = rw.line('#!/bin/sh\nWL=$(cd "$(dirname "$0")/../.." && pwd)\necho $WL\n', 'WL=$(cd ', 'WL=/r')
case(got == '#!/bin/sh\nWL=/r\necho $WL\n' and stale_exit(rw.check) is None, 'line() swaps the one whole line')
rw = Rewrites('line')
rw.line('WL=/elsewhere\n', 'WL=$(cd ', 'WL=/r')
case(stale_exit(rw.check) is not None, 'line() fails when no line starts so')
rw = Rewrites('line')
rw.line('WL=$(cd a)\nWL=$(cd b)\n', 'WL=$(cd ', 'WL=/r')
case('miscounted' in (stale_exit(rw.check) or ''), 'line() fails on two such lines (count=1)')


# 2 and 3. The harnesses' rewrite steps.
class Stop(Exception):
    """A harness started something after its rewrite step: the step is over."""


def harnesses():
    listed = subprocess.run(['git', '-C', str(REPO), 'ls-files', 'tests', 'tools'],
                            capture_output=True, text=True, check=True).stdout.split()
    for rel in listed:
        if rel.endswith(('.sh', '.py')) and rel not in ('tools/rewrite.py', 'tests/way-tools/rewrites_test.py'):
            text = (REPO / rel).read_text(errors='replace')
            if 'from rewrite import Rewrites' in text:
                yield rel, text


def steps(rel, text):
    """The Python code of the harness's rewrite step(s), with the arguments it passes."""
    if rel.endswith('.py'):
        yield text, [str(REPO / 'local/tmp/rewrites-test/run')]
        return
    for m in re.finditer(r"^python3 [^\n]*?-\s*(.*?)<<'PY'\n(.*?)^PY$", text, re.M | re.S):
        if 'Rewrites(' in m.group(2):
            args = [a.strip('"') for a in m.group(1).split()]
            yield m.group(2), [str(REPO) if a in ('$WL', '$root') else str(REPO / 'local/tmp/rewrites-test/work')
                               for a in args]


import rewrite  # noqa: E402
real_sub = rewrite.Rewrites.sub
real_line = rewrite.Rewrites.line


def missing_sub(self, text, old, new, key=None, count=None, required=True):
    # The control: the rewrite is made as usual, but counted as if old were not in the text.
    real_sub(self, '', old, new, key, None, required)
    return text.replace(old, new)


def missing_line(self, text, prefix, new, key=None, count=1):
    real_line(self, '', prefix, new, key, None)
    return real_line(rewrite.Rewrites('control'), text, prefix, new, key, None)


MUTATE = {}


def run_step(rel, code, args, empty):
    """Run one step; return the SystemExit text of its check(), or None when it passed."""
    saved = {name: getattr(pathlib.Path, name) for name in ('read_text', 'write_text', 'mkdir', 'chmod', 'open')}
    saved_run = subprocess.run
    env = dict(os.environ)
    scratch = REPO / 'local/tmp/rewrites-test'
    os.environ.update({'WL_PROJECT_ROOT': str(REPO), 'WAY_IMAGE_ROOT': str(REPO), 'WAY_ASK_ROOT': str(REPO),
                       'WL_PROMPT_SOURCE_ROOT': str(REPO), 'WAY_IMAGE_WORK': str(scratch / 'work'),
                       'TMPDIR': str(scratch / 'tmp'), 'WL': str(REPO)})
    rewrite.Rewrites.sub = missing_sub if empty else real_sub
    rewrite.Rewrites.line = missing_line if empty else real_line
    real_read = saved['read_text']

    def read_text(self, *a, **k):
        text = real_read(self, *a, **k)
        for path, (old, new) in MUTATE.items():
            if str(self).endswith(path):
                text = text.replace(old, new)
        return text
    pathlib.Path.read_text = read_text
    pathlib.Path.write_text = lambda self, *a, **k: None
    pathlib.Path.mkdir = lambda self, *a, **k: None
    pathlib.Path.chmod = lambda self, *a, **k: None

    real_open = saved['open']

    def no_write_open(self, mode='r', *a, **k):
        # Reading goes on (read_text opens the file); opening for writing ends the step.
        if any(c in mode for c in 'wax+'):
            raise Stop()
        return real_open(self, mode, *a, **k)
    pathlib.Path.open = no_write_open

    def no_run(*a, **k):
        raise Stop()
    subprocess.run = no_run
    argv = sys.argv
    sys.argv = [str(REPO / rel)] + args
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            exec(compile(ast.parse(code), str(REPO / rel), 'exec'),
                 {'__name__': '__main__', '__file__': str(REPO / rel)})
        return None
    except SystemExit as e:
        return str(e)
    except Stop:
        return None
    finally:
        rewrite.Rewrites.sub = real_sub
        rewrite.Rewrites.line = real_line
        for name, value in saved.items():
            setattr(pathlib.Path, name, value)
        subprocess.run = saved_run
        sys.argv = argv
        os.environ.clear()
        os.environ.update(env)
        # A step may have imported rewrite from tools/: the same module, nothing to undo.


found = list(harnesses())
case(len(found) >= 9, f'the scripts that rewrite other suites\' scripts are found ({len(found)})')
for rel, text in found:
    code_args = list(steps(rel, text))
    case(bool(code_args), f'{rel}: its rewrite step is found')
    for i, (code, args) in enumerate(code_args, 1):
        got = run_step(rel, code, args, empty=False)
        case(got is None, f'{rel}: step {i}: every rewrite matches today\'s scripts' + (f' ({got})' if got else ''))
        got = run_step(rel, code, args, empty=True)
        case(got is not None and 'stale rewrite' in got,
             f'{rel}: step {i}: with every rewrite counted as a miss, its check() fails (control)')

# 4. One line of the W1 build changed as a later commit might change it.
MUTATE['tests/way-w1/build.sh'] = ('BACKEND=kernel KERNEL_SRC=', 'BACKEND=kernel KERNEL_DIR=')
w1_users = [(rel, text) for rel, text in found if "'tests/way-w1/build.sh'" in text]
case(len(w1_users) == 2, f'two harnesses rewrite tests/way-w1/build.sh ({[r for r, _ in w1_users]})')
for rel, text in w1_users:
    code, args = next(steps(rel, text))
    got = run_step(rel, code, args, empty=False) or ''
    case('1 stale rewrite' in got, f'{rel}: a changed line of tests/way-w1/build.sh fails its step')
MUTATE.clear()
# The root line of a copied suite's script, changed as a later commit might change it.
ROOT_LINE = 'WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}'
ROOT_USERS = {
    'tests/way-lsm/build.sh': ['tests/way-ask/regressions.sh', 'tests/way-decide/regressions.sh',
                               'tests/way-store/regressions.sh', 'tests/way-redteam5/regressions.py'],
    'tests/way-store/build.sh': ['tests/way-secureboot/build-probes.sh'],
}
for suite_script, names in ROOT_USERS.items():
    MUTATE[suite_script] = (ROOT_LINE, 'WL=$(realpath "$(dirname "$0")/../..")')
    users = [(rel, text) for rel, text in found if rel in names]
    case(len(users) == len(names), f'the harnesses that copy {suite_script} are found ({len(users)})')
    for rel, text in users:
        for code, args in steps(rel, text):
            got = run_step(rel, code, args, empty=False) or ''
            case('stale rewrite' in got, f'{rel}: a changed root line of {suite_script} fails its step')
    MUTATE.clear()

# 5. The root line is swapped through the helper only.
NOT_A_REWRITE = {
    'tests/way-tools/run.sh': 'writes a made-up script for a case of its own; rewrites nothing',
}
listed = subprocess.run(['git', '-C', str(REPO), 'ls-files', 'tests', 'tools', 'hosttests'],
                        capture_output=True, text=True, check=True).stdout.split()
outside = []
for rel in listed:
    if not rel.endswith(('.sh', '.py')) or rel in ('tools/rewrite.py', 'tests/way-tools/rewrites_test.py'):
        continue
    for n, line in enumerate((REPO / rel).read_text(errors='replace').splitlines(), 1):
        if 'WL=$(cd ' in line and not line.lstrip().startswith('WL=$(cd ') \
                and not re.search(r'\brw\.(line|sub)\(', line) and rel not in NOT_A_REWRITE:
            outside.append(f'{rel}:{n}')
case(not outside, 'no script swaps a copied script\'s root line outside the helper'
     + (f' (found: {", ".join(outside)})' if outside else ''))
case(all(rel in listed for rel in NOT_A_REWRITE), 'every script NOT_A_REWRITE names is tracked')

print(f'rewrites-test: {"PASS" if not failures else "FAIL"} ({count} cases, {len(failures)} failed)')
sys.exit(1 if failures else 0)
