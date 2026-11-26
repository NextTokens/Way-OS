#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: the staging commands that decide an image's bytes run as the tool root's Python.

Three host-side commands decide the bytes of a shipped image: image/build.sh stages the file
systems' identities (image/reproducible.py identities, kernel/repro-ids: the root and boot UUIDs
the builder guest gives mke2fs) and their ext4 features (image/reproducible.py features,
mke2fs.features), and services/agentic/image.sh stages the agentic image's runtime files by the
list image/packages/check.py --agentic-members prints. Decision 23 (docs/DECISIONS.md): the
machine's Python may orchestrate and check; Python that sets file-system identifiers or
features, or that otherwise makes bytes of a shipped image, runs as the tool root's pinned
Debian Python or in the builder guest. So:

1. A static check of the callers: in every tracked file outside tests/ and docs (and the two
   programs' own usage texts), every start of one of the three is
   `toolroot_python [options] <...>reproducible.py identities|features` or
   `toolroot_python [options] <...>packages/check.py --agentic-members` (tools/toolroot-select.sh:
   the root's [host-run] python3.13 through its own loader, -B -I -S); any other word before the
   program (python3, a path to one, env, a variable, sys.executable in a Python caller) is a
   fault, and so is the earlier inline form (`python3 -c '... import reproducible;
   print(reproducible.FEATURES)'`). Comment lines are not calls. Exactly the expected calls are
   found (two in image/build.sh, one in services/agentic/image.sh), so a caller that moved away
   cannot pass unseen.
2. Self-controls: the check finds each earlier form and its variants (continuation lines, an
   interpreter by path, through env or prlimit, in a subshell, in a command substitution, a
   Python caller), passes the allowed forms, ignores comments, and finds a fault in the two
   builders' own texts with any of their calls put back on the machine's python3.
3. Fail closed: image/build.sh and services/agentic/image.sh with a tool root that is missing, or
   a folder without its host-run Python, stop at the tool-root check, before a kernel is chosen
   (no kernel_out line); with the selected root they pass that check and stop at the kernel (a
   missing output), as they must.
"""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
# A start of one of the three commands: the program's name, then the command word.
ENTRY = re.compile(r'''reproducible\.py["']?,?\s+["']?(identities|features)\b'''
                   r'''|packages/check\.py["']?,?\s+["']?(--agentic-members)\b''')
INLINE = re.compile(r'reproducible\.FEATURES')
ALLOWED = {'toolroot_python', 'toolroot_python_exec'}
# The files (outside tests/) where a call of each command is expected, and how many.
EXPECTED = {('image/build.sh', 'identities'): 1, ('image/build.sh', 'features'): 1,
            ('services/agentic/image.sh', '--agentic-members'): 1}
# The programs themselves: their usage texts name the commands and are no calls.
PROGRAMS = ('image/reproducible.py', 'image/packages/check.py')
# Files that run only in the builder guest, where Debian's own python3 is the pinned one; none
# calls one of the commands today. An entry here needs its reason.
GUEST_SIDE = {}


def logical_lines(text):
    """The text's lines with each trailing backslash's continuation joined, comment lines dropped."""
    for line in re.sub(r'\\\n', ' ', text).splitlines():
        if not line.strip().startswith('#'):
            yield line


def word_before(line, start):
    """The word that starts the program at START (the path's own start): the last word before it
    that is not an option (-X), from its last shell separator on (`$(toolroot_python` is
    toolroot_python)."""
    head = line[:start].rstrip()
    while True:
        match = re.search(r'(\S+)$', head)
        if not match:
            return ''
        word = re.split(r'[;&|({`]', match[1])[-1]
        if word.startswith('-') and not word.startswith('--'):
            head = head[:match.start()].rstrip()
            continue
        return word


def calls(text, python=False):
    """(command, allowed, line) for each start of one of the three commands in a text."""
    found = []
    for line in logical_lines(text):
        for match in ENTRY.finditer(line):
            command = match[1] or match[2]
            if python:
                # A Python caller: the program as a string in an argument list. None is allowed.
                found.append((command, False, line))
                continue
            start = match.start()
            while start > 0 and not line[start - 1].isspace() and line[start - 1] not in ';&|(':
                start -= 1
            found.append((command, word_before(line, start) in ALLOWED, line))
        if INLINE.search(line):
            allowed = re.search(r'(?:^|[\s;&|({])toolroot_python(?:_exec)?\s+(?:-\S+\s+)*-c\b', line) is not None
            found.append(('features', allowed, line))
    return found


def faults(text, python=False):
    return [f'{command} started by another Python: {line.strip()[:200]}'
            for command, allowed, line in calls(text, python) if not allowed]


def tracked():
    listed = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, capture_output=True, check=True).stdout
    for name in filter(None, listed.decode().split('\0')):
        if name.startswith(('tests/', 'docs/')) or name.endswith('.md') or name in PROGRAMS:
            continue
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if b'\0' in data[:8192] or not (b'reproducible' in data or b'--agentic-members' in data):
            continue
        yield name, data.decode('utf-8', 'replace')


def static_check(check):
    found, counted = [], {}
    for name, text in tracked():
        python = name.endswith('.py') or text.startswith('#!/usr/bin/env python')
        for command, allowed, line in calls(text, python):
            if name in GUEST_SIDE:
                continue
            if allowed:
                counted[(name, command)] = counted.get((name, command), 0) + 1
            else:
                found.append(f'{name}: {command} started by another Python: {line.strip()[:200]}')
    check(f'every tracked start of the three staging commands is the tool root\'s Python ({sum(counted.values())} calls)',
          not found and counted == EXPECTED,
          '; '.join(found) or f'the calls found are {counted}, not {EXPECTED}')


def self_controls(check):
    bad = {
        'the earlier identities call':
            'python3 image/reproducible.py identities "$outer_commit" "$kernel_commit" > "$PAYLOAD/kernel/repro-ids"\n',
        'the earlier inline features call':
            '''python3 -c 'import sys; sys.path.insert(0, "image"); import reproducible; print(reproducible.FEATURES)' > "$PAYLOAD/mke2fs.features"\n''',
        'the earlier agentic members call':
            'members=$(python3 -I image/packages/check.py --agentic-members)\n',
        'an isolated machine python3 under prlimit':
            'prlimit --core=1:1 -- python3 -I -B "$WL/image/reproducible.py" identities a b\n',
        'python3 through env':
            '/usr/bin/env python3 image/reproducible.py features > f\n',
        'an interpreter in a variable':
            '"$py" image/reproducible.py features > f\n',
        'an interpreter by path':
            '/usr/bin/python3.13 -I image/reproducible.py identities a b\n',
        'a continuation line':
            'python3 \\\n    image/reproducible.py identities a b > ids\n',
        'a subshell in image/':
            '(cd image && python3 reproducible.py features) > f\n',
        'a quoted program path':
            'python3 "$WL"/image/packages/check.py --agentic-members\n',
        'the inline form with options':
            'x=$(python3 -B -c "import reproducible; print(reproducible.FEATURES)")\n',
        'backquotes':
            'members=`python3 image/packages/check.py --agentic-members`\n',
    }
    for label, text in bad.items():
        check(f'self-control: {label} is found', faults(text) != [], f'not found in {text!r}')
    check('self-control: a Python caller is found',
          faults("subprocess.run([sys.executable, '-I', 'image/reproducible.py', 'identities', a, b])\n", python=True) != []
          and faults("run([sys.executable, 'image/packages/check.py', '--agentic-members'])\n", python=True) != [])
    good = ('toolroot_python image/reproducible.py identities "$outer_commit" "$kernel_commit" > "$PAYLOAD/kernel/repro-ids" || {\n'
            'toolroot_python image/reproducible.py features > "$PAYLOAD/mke2fs.features" || {\n'
            'members=$(toolroot_python image/packages/check.py --agentic-members) || {\n'
            '# python3 image/reproducible.py identities a b (a comment)\n')
    check('self-control: the allowed forms pass and a comment is no call',
          faults(good) == [] and
          [command for command, allowed, _ in calls(good) if allowed] == ['identities', 'features', '--agentic-members'],
          f'{calls(good)}')
    for name, command, allowed_line in (
            ('image/build.sh', 'identities', 'toolroot_python image/reproducible.py identities'),
            ('image/build.sh', 'features', 'toolroot_python image/reproducible.py features'),
            ('services/agentic/image.sh', '--agentic-members', 'toolroot_python image/packages/check.py --agentic-members')):
        text = (ROOT / name).read_text()
        present = text.count(allowed_line) == 1
        mutated = text.replace(allowed_line, allowed_line.replace('toolroot_python', 'python3'))
        check(f'self-control: {name} with its {command} call put back on python3 is found',
              present and faults(mutated) != [] and faults(text) == [],
              f'call present once: {present}')


BUILDERS = {
    'image/build.sh': ("image/build.sh: the tool root's Python (host-run python3.13) is not usable",
                       ['--stage-only']),
    'services/agentic/image.sh': ("services/agentic/image.sh: the tool root's Python (host-run python3.13) is not usable",
                                  []),
}


def until_root_check(builder, scratch, toolroot):
    """BUILDER with WL_TOOLROOT (None: the selected default) and a kernel output that does not
    exist, every scratch and output under SCRATCH; returns (status, output)."""
    env = {k: v for k, v in os.environ.items()
           if k not in ('WL_KERNEL_BUILDER', 'WL_TOOLROOT', 'WL_PEAK_MONITOR', 'WL_INSTANCE_DIST')}
    env.update(WL_KERNEL_OUT=str(scratch / 'no-kernel-output'),
               WL_IMAGE_SCRATCH=str(scratch / 'image'), WL_IMAGE_OUT=str(scratch / 'out'),
               WL_AGENTIC_IMAGE_SCRATCH=str(scratch / 'image'), WL_AGENTIC_IMAGE_OUT=str(scratch / 'out'),
               WL_AGENTIC_SCRATCH=str(scratch / 'image/agentic-build'), WL_AGENTIC_OUT=str(scratch / 'agentic-kernel'))
    if toolroot is not None:
        env['WL_TOOLROOT'] = str(toolroot)
    done = subprocess.run(['sh', str(ROOT / builder), *BUILDERS[builder][1]], env=env, cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
    return done.returncode, done.stdout


def fail_closed(check):
    base = ROOT / 'local/tmp'
    base.mkdir(parents=True, exist_ok=True)
    for builder, (refusal, _) in BUILDERS.items():
        with tempfile.TemporaryDirectory(prefix='staging-python-', dir=base) as folder:
            scratch = Path(folder)
            empty = scratch / 'empty-root'
            empty.mkdir()
            for label, root in (('a missing tool root', scratch / 'no-root'),
                                ('a tool root without its host-run Python', empty)):
                code, out = until_root_check(builder, scratch, root)
                check(f'fail closed: {label} stops {builder} before a kernel is chosen',
                      code != 0 and refusal in out and 'kernel_out' not in out
                      and not (scratch / 'image').exists() and not (scratch / 'out').exists(),
                      f'status {code}: {out[-600:]}')
            code, out = until_root_check(builder, scratch, None)
            check(f'fail closed, positive half: with the selected tool root {builder} passes the check and stops at the kernel',
                  code != 0 and refusal not in out and 'kernel_out: no kernel build at' in out,
                  f'status {code}: {out[-600:]}')


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"staging-python test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    static_check(check)
    self_controls(check)
    fail_closed(check)
    print(f"staging-python test: {'PASS' if not failures else 'FAIL'} ({failures} failed)")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
