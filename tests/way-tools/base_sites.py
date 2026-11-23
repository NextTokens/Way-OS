#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host case: every place executable code names the earlier base is listed, with its role.

The second layer of "every independent base consumer defaults to Debian" (tests/way-tools/run.sh).
The first layer reads the forms a fallback takes, and a new spelling of a default can pass it.
This layer does not depend on spelling: it takes every SITE where tracked code names the earlier
base, and each must stand in the tracked list tests/way-tools/earlier-base-sites.tsv with its role.

Code is every tracked regular file that is Python (*.py, or a python #! line), shell (*.sh,
*.bash, or an sh, bash or dash #! line) or make (Makefile, GNUmakefile, *.mk); documents and
data are not read. A site is
  - in Python, found with the parser, not a pattern: a string (or bytes) constant whose value is
    the base's name, in any case and with blanks around it, also when it is assembled from
    constants ('ub' 'untu', 'ub' + 'untu'); comments are not in the tree, and a docstring or
    message that only contains the name is not such a constant;
  - in shell and make, a line whose code (a line starting with # skipped, a # comment after the
    code cut off outside quotes) holds the base's name as a word, in any case.

A list entry is: file, count, role, the line as written (without its indentation). A site is
known by its file and the text of its line, so the list does not move with line numbers, and a
changed line needs a new entry. The roles:
  selection   an explicit selection of the earlier base for one command (env WL_INSTANCE_DIST=...,
              --base ...) or one judged object;
  refusal     a refusal of the earlier base or of an unknown base, its message, or a host test
              or retire test of the earlier base's path or of a refusal;
  comparison  the earlier base's build or test path, kept for comparison (a case arm, a branch on
              the selected base, the base's profile in a table, a step of its builder);
  vendor-word the vendor's name of something that is not a base selection (a user, a host name
              left out of a privacy check, firmware or console text in a fixture).

The case fails on any site not listed (naming file:line), on more sites of a line than listed, on
an entry with no site left (a stale entry), and on an entry that cannot be read. Its own controls
run first, on sources in memory: a new unlisted mention fails, each blocking dodge of the first
review of the pattern layer fails, listed one-command selections pass, comments and documents are
not sites, and the parser finds what a pattern over the text would miss.

What it cannot see: a name assembled at run time (from a variable, a file, an f-string with a
value in it), the name split by shell quoting (ub"un"tu), and a Python string that holds the name
inside a longer text (a path, a message, a shell command in a string): those are not sites. Data
files (tests/*/bases, tools/instance/image.env, .github/workflows) are not code and not read.

Usage: python3 tests/way-tools/base_sites.py [--repo DIR] [--list FILE]
"""
import argparse
import ast
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

# Built here from two parts, so this file is no site of its own beyond this one listed line.
OLD = 'ubu' + 'ntu'
WORD = re.compile(r'(?<![A-Za-z0-9])' + OLD + r'(?![A-Za-z0-9])', re.I)
ROLES = ('selection', 'refusal', 'comparison', 'vendor-word')
LIST = 'tests/way-tools/earlier-base-sites.tsv'
SHELL_LINE = re.compile(rb'^#!\s*\S*(?:/|\s)(?:env\s+)?(?:ba|da)?sh\b')
PYTHON_LINE = re.compile(rb'^#!\s*\S*(?:/|\s)(?:env\s+)?python')


def kind(name, data):
    """'python', 'shell', 'make' or None (not code) for a tracked file."""
    base = name.rsplit('/', 1)[-1]
    if name.endswith('.py'):
        return 'python'
    if name.endswith(('.sh', '.bash')):
        return 'shell'
    if base in ('Makefile', 'GNUmakefile') or name.endswith('.mk'):
        return 'make'
    first = data.split(b'\n', 1)[0]
    if PYTHON_LINE.match(first):
        return 'python'
    if SHELL_LINE.match(first):
        return 'shell'
    return None


def folded(node):
    """The value of a string or bytes constant, or of a sum of them; None for anything else."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value if isinstance(node.value, str) else node.value.decode('latin-1')
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = folded(node.left), folded(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def python_sites(text):
    """Line numbers of the Python sites: one per constant (or sum of constants) equal to the name."""
    tree = ast.parse(text)
    inner = set()
    lines = []
    for node in ast.walk(tree):
        if id(node) in inner:
            continue
        value = folded(node)
        if value is None:
            continue
        if isinstance(node, ast.BinOp):
            # The parts of a sum are not sites of their own.
            inner.update(id(part) for part in ast.walk(node) if part is not node)
        if value.strip().lower() == OLD:
            lines.append(node.lineno)
    return sorted(lines)


def code_of(line):
    """A shell or make line without its comment: '' for a comment line, the text before a # that
    starts a word outside quotes otherwise."""
    if line.lstrip().startswith('#'):
        return ''
    quote, previous = None, ' '
    for at, char in enumerate(line):
        if quote:
            if char == quote and (quote == "'" or previous != '\\'):
                quote = None
        elif char in '"\'' and previous != '\\':
            quote = char
        elif char == '#' and previous in ' \t;&|(':
            return line[:at]
        previous = char
    return line


def text_sites(text):
    return [number for number, line in enumerate(text.splitlines(), 1) if WORD.search(code_of(line))]


def sites(files):
    """{(name, line text): [line numbers]} over {name: bytes}; refused: [(name, reason)]."""
    found, refused = {}, []
    for name in sorted(files):
        data = files[name]
        what = kind(name, data)
        if what is None:
            continue
        text = data.decode('utf-8', errors='replace')
        try:
            numbers = python_sites(text) if what == 'python' else text_sites(text)
        except SyntaxError as error:
            refused.append((name, f'cannot be read as Python ({error.msg}, line {error.lineno})'))
            continue
        lines = text.splitlines()
        for number in numbers:
            found.setdefault((name, lines[number - 1].strip()), []).append(number)
    return found, refused


def read_list(text):
    """{(name, line text): (count, role)}; problems: [str]."""
    entries, problems = {}, []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split('\t', 3)
        if len(fields) != 4 or not fields[1].isdigit() or int(fields[1]) < 1:
            problems.append(f'{LIST}:{number}: not "file<TAB>count<TAB>role<TAB>line"')
            continue
        name, count, role, code = fields
        if role not in ROLES:
            problems.append(f'{LIST}:{number}: role {role!r} is not one of {", ".join(ROLES)}')
            continue
        if (name, code) in entries:
            problems.append(f'{LIST}:{number}: {name}: the same line twice')
            continue
        entries[(name, code)] = (int(count), role)
    return entries, problems


def judge(files, list_text):
    """Every fault of the tree against the list, in a fixed order; [] when it passes."""
    found, refused = sites(files)
    entries, faults = read_list(list_text)
    faults += [f'{name}: {reason}' for name, reason in refused]
    for (name, code), numbers in sorted(found.items()):
        listed = entries.get((name, code), (0, None))[0]
        for number in numbers[listed:]:
            faults.append(f'{name}:{number}: names the earlier base and is not listed '
                          f'({len(numbers)} on this line, {listed} listed): {code[:120]}')
    for (name, code), (count, _role) in sorted(entries.items()):
        have = len(found.get((name, code), ()))
        if have < count:
            faults.append(f'{LIST}: {name}: listed {count}, found {have} (a stale entry): {code[:120]}')
    return faults


def tracked(repo):
    names = subprocess.check_output(['git', '-C', str(repo), 'ls-files', '-z']).decode().split('\0')
    files = {}
    for name in names:
        path = repo / name
        if name and not path.is_symlink() and path.is_file():
            files[name] = path.read_bytes()
    return files


def entry(name, code, role='refusal', count=1):
    return f'{name}\t{count}\t{role}\t{code}\n'


def controls():
    """(what, ok) for each control, on sources in memory."""
    B = OLD
    results = []

    def control(what, files, list_text, expect_faults, needle=None):
        faults = judge({k: v.encode() for k, v in files.items()}, list_text)
        ok = bool(faults) == expect_faults and (needle is None or any(needle in f for f in faults))
        results.append((what, ok, faults))

    # A new unlisted mention fails and is named by file and line; listed, it passes.
    script = '#!/bin/sh\nset -eu\necho start\ndist=${1:-' + B + '}\n'
    control('a new unlisted mention fails, by file:line', {'tools/new.sh': script}, '', True,
            'tools/new.sh:4: names the earlier base and is not listed')
    control('the same mention, listed, passes', {'tools/new.sh': script},
            entry('tools/new.sh', 'dist=${1:-' + B + '}'), False)
    control('a second such line fails the count', {'tools/new.sh': script + 'dist=${1:-' + B + '}\n'},
            entry('tools/new.sh', 'dist=${1:-' + B + '}'), True, 'tools/new.sh:5:')
    control('an entry with no site left fails (stale)', {'tools/new.sh': '#!/bin/sh\necho start\n'},
            entry('tools/new.sh', 'dist=${1:-' + B + '}'), True, 'a stale entry')
    control('a role that is not one of the four fails', {}, entry('tools/new.sh', 'x', role='other'), True, 'is not one of')
    control('a mention in an unknown case still counts', {'tools/new.sh': '#!/bin/sh\nD=' + B.upper() + '\n'}, '', True,
            'tools/new.sh:2:')
    # Each blocking dodge of the first review of the pattern layer names the base in code: unlisted,
    # each fails here, whatever its spelling of the default.
    dodges = (
        ('tools/x.py', f"base = os.getenv('WL_INSTANCE_DIST', '{B}')\n"),
        ('tools/x.py', f"base = os.getenv('WL_INSTANCE_DIST') or '{B}'\n"),
        ('tools/x.py', f"base = os.environ.get('WL_INSTANCE_DIST', '') or '{B}'\n"),
        ('tools/x.py', f"base = os.environ.get('WL_INSTANCE_DIST')\nbase = base or '{B}'\n"),
        ('tools/x.py', f"DEFAULT = '{B}'\nbase = os.environ.get('WL_INSTANCE_DIST', DEFAULT)\n"),
        ('tools/x.py', f"default_base = '{B}'\nbase = os.environ.get('WL_INSTANCE_DIST') or default_base\n"),
        ('tools/x.py', f"os.environ['WL_INSTANCE_DIST'] = '{B}'\n"),
        ('tools/x.py', f"env['WL_INSTANCE_DIST'] = '{B}'\n"),
        ('tools/x.sh', f'd={B}\nWL_INSTANCE_DIST=${{WL_INSTANCE_DIST:-$d}}\n'),
        ('tools/x.sh', f'd={B}\nenv WL_INSTANCE_DIST="${{WL_INSTANCE_DIST:-$d}}" cmd\n'),
        ('tools/Makefile', f'DIST = {B}\n'),
        ('tools/x.mk', f'BASE := {B}\n'),
        ('tools/x.sh', f'WL_INSTANCE_DIST = {B}\n'),
    )
    for name, text in dodges:
        control(f'review dodge {text.strip()!r} fails', {name: text}, '', True, f'{name}:')
    # And the forms the first layer cannot read: split by quoting the shell joins is not seen by
    # either layer (named in the limits above); assembled from constants, the parser sees it.
    control('a name assembled from constants is a Python site', {'tools/x.py': "base = 'ub' + 'untu'\n"}, '', True,
            'tools/x.py:1:')
    control('implicitly joined constants are a Python site', {'tools/x.py': "base = ('ub'\n        'untu')\n"}, '', True,
            'tools/x.py:1:')
    control('a Python site on a continued line is named where it stands',
            {'tools/x.py': f"base = os.environ.get(\n    'WL_INSTANCE_DIST',\n    '{B}',\n)\n"}, '', True, 'tools/x.py:3:')
    # The one-command selections, listed, pass: shell and Python.
    selection = f'env WL_INSTANCE_DIST={B} python3 tests/way-release/host.py\n'
    control('a listed one-command selection passes (shell)', {'tests/x.sh': selection},
            entry('tests/x.sh', selection.strip(), role='selection'), False)
    python_selection = f"subprocess.run(cmd, env=dict(os.environ, WL_INSTANCE_DIST='{B}'))\n"
    control('a listed one-command selection passes (Python)', {'tests/x.py': python_selection},
            entry('tests/x.py', python_selection.strip(), role='selection'), False)
    # Not sites: comments, documents and data, a message or docstring that only contains the name,
    # another word that contains it.
    quiet = {
        'tools/c.sh': f'#!/bin/sh\n# DIST={B}\necho hi # {B} is retired\n',
        'tools/c.py': f'"""On {B} the default was other."""\n# DIST = \'{B}\'\nprint("not on {B}")\n',
        'tools/c.mk': f'# DIST = {B}\nall:\n',
        'docs/c.md': f'DIST={B}\n',
        'tests/way-x/bases': f'{B} debian\n',
        'tools/d.sh': f'#!/bin/sh\necho xx{B}yy\n',
    }
    control('comments, documents, data and longer words are not sites', quiet, '', False)
    control('a # inside quotes is not a comment', {'tools/q.sh': f'#!/bin/sh\necho "a #{B}"\n'}, '', True, 'tools/q.sh:2:')
    control('an extensionless script with a #! line is code',
            {'tools/run': f'#!/usr/bin/env bash\nDIST={B}\n', 'tools/data': f'DIST={B}\n'}, '', True, 'tools/run:2:')
    control('a Python file that does not parse fails', {'tools/bad.py': 'def (:\n'}, '', True, 'cannot be read as Python')
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--list', type=Path)
    args = parser.parse_args()
    failed = 0
    for what, ok, faults in controls():
        print(f'base-sites: {"ok" if ok else "WRONG"} control: {what}' + ('' if ok else f' ({faults[:2]})'))
        failed += not ok
    files = tracked(args.repo)
    list_path = args.list or args.repo / LIST
    faults = judge(files, list_path.read_text())
    for fault in faults:
        print(f'base-sites: WRONG {fault}')
    # The same on today's tree with one line more, in memory: a new mention in a real selector,
    # and each Python dodge of the review in a real consumer, fail by file and line.
    planted = [('tools/instance/base.sh', f'export WL_INSTANCE_DIST={OLD}\n')]
    planted += [('tests/way-release/host.py', text) for text in (
        f"base = os.getenv('WL_INSTANCE_DIST') or '{OLD}'\n",
        f"DEFAULT = '{OLD}'\n",
        f"os.environ['WL_INSTANCE_DIST'] = '{OLD}'\n")]
    for name, text in planted:
        if name not in files:
            print(f'base-sites: WRONG control: {name} is not tracked here')
            failed += 1
            continue
        line = files[name].decode().count('\n') + 1
        got = judge(dict(files, **{name: files[name] + text.encode()}), list_path.read_text())
        ok = any(f.startswith(f'{name}:{line}: names the earlier base and is not listed') for f in got)
        print(f'base-sites: {"ok" if ok else "WRONG"} control: on this tree, {text.strip()!r} added to {name} fails at line {line}')
        failed += not ok
    found, _refused = sites(files)
    entries, _problems = read_list(list_path.read_text())
    roles = Counter()
    for key, (count, role) in entries.items():
        roles[role] += count
    total = sum(len(v) for v in found.values())
    print(f'base-sites: {total} sites in {len({name for name, _ in found})} files, {len(entries)} entries; '
          + ', '.join(f'{role}={roles[role]}' for role in ROLES))
    if failed or faults:
        print(f'base-sites: FAIL ({failed} control(s) wrong, {len(faults)} fault(s) in the tree)')
        return 1
    print('base-sites: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
