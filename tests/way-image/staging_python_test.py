#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: the two staging commands that decide an image's bytes run as the tool root's Python.

image/build.sh stages two small builder inputs that decide the bytes of every shipped image: the
file systems' identities (image/reproducible.py identities, kernel/repro-ids: the root and boot
UUIDs the builder guest gives mke2fs) and their ext4 features (image/reproducible.py features,
mke2fs.features). Decision 23 (docs/DECISIONS.md): the machine's Python may orchestrate and
check, Python that sets file-system identifiers or features runs as the tool root's pinned
Debian Python or in the builder guest. So:

1. A static check of the callers: in every tracked file outside tests/ and docs, every start of
   either command is `toolroot_python [options] <...>reproducible.py identities|features`
   (tools/toolroot-select.sh: the root's [host-run] python3.13 through its own loader, -B -I -S);
   any other word before the program (python3, a path to one, env, a variable, sys.executable in
   a Python caller) is a fault, and so is the earlier inline form (`python3 -c '... import
   reproducible; print(reproducible.FEATURES)'`). Comment lines are not calls. Exactly the two
   calls of image/build.sh are found, so a caller that moved away cannot pass unseen.
2. Self-controls: the check finds each earlier form and its variants (continuation lines, an
   interpreter by path, through env or prlimit, in a subshell, a Python caller), passes the
   allowed form, ignores comments, and finds a fault in image/build.sh's own text with either
   call put back on the machine's python3.
3. Fail closed: image/build.sh with a tool root that is missing, or a folder without its host-run
   Python, stops at the tool-root check, before a kernel is chosen (no kernel_out line); with the
   selected root it passes that check and stops at the kernel (a missing output), as it must.
"""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
# A start of one of the two commands: the program's name, then the command word.
ENTRY = re.compile(r'''reproducible\.py["']?,?\s+["']?(identities|features)\b''')
INLINE = re.compile(r'reproducible\.FEATURES')
ALLOWED = {'toolroot_python', 'toolroot_python_exec'}
# The files (outside tests/) where a call of either command is expected, and how many.
EXPECTED = {('image/build.sh', 'identities'): 1, ('image/build.sh', 'features'): 1}
# Files that run only in the builder guest, where Debian's own python3 is the pinned one; none
# calls either command today. An entry here needs its reason.
GUEST_SIDE = {}


def logical_lines(text):
    """The text's lines with each trailing backslash's continuation joined, comment lines dropped."""
    for line in re.sub(r'\\\n', ' ', text).splitlines():
        if not line.strip().startswith('#'):
            yield line


def word_before(line, start):
    """The word that starts the program at START (the path's own start): the last word before it
    that is not an option (-X)."""
    head = line[:start].rstrip()
    while True:
        match = re.search(r'(\S+)$', head)
        if not match:
            return ''
        word = match[1]
        if word.startswith('-') and not word.startswith('--'):
            head = head[:match.start()].rstrip()
            continue
        return word


def calls(text, python=False):
    """(command, allowed, line) for each start of either command in a text."""
    found = []
    for line in logical_lines(text):
        for match in ENTRY.finditer(line):
            if python:
                # A Python caller: the program as a string in an argument list. None is allowed.
                found.append((match[1], False, line))
                continue
            start = match.start()
            while start > 0 and not line[start - 1].isspace() and line[start - 1] not in ';&|(':
                start -= 1
            found.append((match[1], word_before(line, start) in ALLOWED, line))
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
        if name.startswith(('tests/', 'docs/')) or name.endswith('.md') or name == 'image/reproducible.py':
            continue
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if b'\0' in data[:8192] or b'reproducible' not in data:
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
    check(f'every tracked start of the two staging commands is the tool root\'s Python ({sum(counted.values())} calls)',
          not found and counted == EXPECTED,
          '; '.join(found) or f'the calls found are {counted}, not {EXPECTED}')


def self_controls(check):
    bad = {
        'the earlier identities call':
            'python3 image/reproducible.py identities "$outer_commit" "$kernel_commit" > "$PAYLOAD/kernel/repro-ids"\n',
        'the earlier inline features call':
            '''python3 -c 'import sys; sys.path.insert(0, "image"); import reproducible; print(reproducible.FEATURES)' > "$PAYLOAD/mke2fs.features"\n''',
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
            'python3 "$WL"/image/reproducible.py identities "$o" "$k"\n',
        'the inline form with options':
            'x=$(python3 -B -c "import reproducible; print(reproducible.FEATURES)")\n',
    }
    for label, text in bad.items():
        check(f'self-control: {label} is found', faults(text) != [], f'not found in {text!r}')
    check('self-control: a Python caller is found',
          faults("subprocess.run([sys.executable, '-I', 'image/reproducible.py', 'identities', a, b])\n", python=True) != [])
    good = ('toolroot_python image/reproducible.py identities "$outer_commit" "$kernel_commit" > "$PAYLOAD/kernel/repro-ids" || {\n'
            'toolroot_python image/reproducible.py features > "$PAYLOAD/mke2fs.features" || {\n'
            '# python3 image/reproducible.py identities a b (a comment)\n')
    check('self-control: the allowed form passes and a comment is no call',
          faults(good) == [] and [command for command, allowed, _ in calls(good) if allowed] == ['identities', 'features'],
          f'{calls(good)}')
    build = (ROOT / 'image/build.sh').read_text()
    for command, allowed_line in (('identities', 'toolroot_python image/reproducible.py identities'),
                                  ('features', 'toolroot_python image/reproducible.py features')):
        present = build.count(allowed_line) == 1
        mutated = build.replace(allowed_line, allowed_line.replace('toolroot_python', 'python3'))
        check(f'self-control: image/build.sh with its {command} call put back on python3 is found',
              present and faults(mutated) != [] and faults(build) == [],
              f'call present once: {present}')


def build_until_root_check(scratch, toolroot):
    """image/build.sh --stage-only with WL_TOOLROOT (None: the selected default) and a kernel output
    that does not exist; returns (status, output)."""
    env = {k: v for k, v in os.environ.items()
           if k not in ('WL_KERNEL_BUILDER', 'WL_TOOLROOT', 'WL_PEAK_MONITOR')}
    env.update(WL_KERNEL_OUT=str(scratch / 'no-kernel-output'),
               WL_IMAGE_SCRATCH=str(scratch / 'image'), WL_IMAGE_OUT=str(scratch / 'out'))
    if toolroot is not None:
        env['WL_TOOLROOT'] = str(toolroot)
    done = subprocess.run(['sh', str(ROOT / 'image/build.sh'), '--stage-only'], env=env, cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
    return done.returncode, done.stdout


def fail_closed(check):
    base = ROOT / 'local/tmp'
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='staging-python-', dir=base) as folder:
        scratch = Path(folder)
        empty = scratch / 'empty-root'
        empty.mkdir()
        refusal = "the tool root's Python (host-run python3.13) is not usable"
        for label, root in (('a missing tool root', scratch / 'no-root'),
                            ('a tool root without its host-run Python', empty)):
            code, out = build_until_root_check(scratch, root)
            check(f'fail closed: {label} stops image/build.sh before a kernel is chosen',
                  code != 0 and refusal in out and 'kernel_out' not in out and not (scratch / 'image').exists(),
                  f'status {code}: {out[-600:]}')
        code, out = build_until_root_check(scratch, None)
        check('fail closed, positive half: the selected tool root passes the check and the build stops at the kernel',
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
