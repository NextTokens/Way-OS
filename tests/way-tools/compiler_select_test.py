#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: every tracked entry point that compiles takes the selected tool root's compilers.

With nothing set (no WL_TOOLROOT, PATH holding only the machine's folders), an entry point that
neither sources env.sh nor puts tools/toolroot-bin first would take the build machine's cc. The
test reads every tracked entry point a person or the integration run starts on the host
(tests/*/run.sh and host.sh, the test builders, the Python tests that compile, the services
Makefiles, image/*.sh, tools/*.sh) and requires, for each that compiles:

  - a shell file: `. "$WL/env.sh"` before its first compiler call (the guarded form for the
    recipes the builder guest stages without env.sh);
  - a Makefile: services/compat/compilers.mk included before its first compiler variable;
  - a Python file: tools/toolroot-bin first on the PATH it compiles with;
  - a file that only starts another builder: every builder it names selects itself.

Files that run only in a guest, that are sourced by a selecting caller, or whose compiler words
are data are listed below, each with its reason; a listed file that is gone fails the test.
Then, with PATH=/usr/bin:/bin and nothing else set, it shows that env.sh's cc resolves into
the tool root and that each services Makefile's first compiler command (make -n) is the
wrapper's. It prints the table's counts, and shows that it finds an entry point without the
selection.

    python3 -B tests/way-tools/compiler_select_test.py
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PATTERNS = ('tests/*/run.sh', 'tests/*/host.sh', 'tests/**/*.sh', 'tests/**/*.py', 'hosttests/*/run.sh',
            'image/*.sh', 'image/**/*.sh', 'tools/*.sh', 'tools/**/*.sh', 'desktop/build.sh',
            'desktop/*/build.sh', 'services/*/build.sh', 'services/Makefile', 'services/*.mk',
            'services/*/Makefile', 'services/*/*.mk', 'tests/*/Makefile')
GUEST = {
    'image/ask-build.sh': 'runs in the builder guest with its own compilers',
    'image/builder.sh': 'runs in the earlier base\'s builder guest',
    'image/debian/builder.sh': 'runs in the Debian builder guest',
    'image/guest-build.sh': 'runs in the Debian builder guest and names gcc and rustc itself',
    'image/secureboot/debian-loader.sh': 'GUEST ONLY: the Secure Boot loader step of the builder guest',
    'tests/way-auditquote/test.sh': 'the guest side of the auditquote walk',
    'tests/way-linkpolicy/guest/run.sh': 'the guest side of the link-policy walk',
    'tools/guest/build-kernel.sh': 'runs in the kernel builder guest',
}
SOURCED = {
    'tests/way-interface/common.sh': ('tests/way-interface/run.sh', 'tests/way-interface/guest-build.sh'),
}
INCLUDED = {
    'services/broker/targets.mk': 'services/broker/Makefile',
}
DATA = {
    'tests/way-reprobuild/selftest.py': 'compiler names are stand-in program names and record keys',
    'tests/way-sources/selftest.py': 'compiler names are package record keys',
    'tests/way-tools/boot-names.py': 'compiler names are the names it looks up, not runs',
    'tests/way-tools/compiler_select_test.py': 'this test',
}
GUARDED = ('desktop/build.sh', 'desktop/prompt/build.sh', 'image/programs.sh', 'services/agentic/build.sh')
SH_CC = re.compile(r'(^|[\s;|&(`]|\$\()(cc|gcc|clang|rustc|cargo|"\$CC"|\$CC|\$\{CC\}|"\$RUSTC"|\$RUSTC)'
                   r'\s+[-$"]|(^|[\s;|&(`])ar\s+-?rc', re.M)
SH_BUILD = re.compile(r'(^|[\s;|&(`])make\s+(-\S+\s+)*-C\s+"?([^"\s]+)|'
                      r'((?:desktop|image|services|tests)/[\w/-]*(?:build|programs)\.sh)')
# A Python file's make runs a Makefile, which is judged as its own entry point.
PY_CC = re.compile(r"""['"](cc|gcc|clang|rustc|cargo)['"]\s*,""")
MK_CC = re.compile(r'\$\((CC|AR|RUSTC)\)')
SELECT = re.compile(r'^\s*\.\s+"\$WL/env\.sh"\s*$', re.M)
FAILED = []


def check(label, good, detail=''):
    print(f"compiler-select test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))
    if not good:
        FAILED.append(label)


def code_of(text):
    return '\n'.join('' if line.lstrip().startswith('#') else line for line in text.splitlines())


def judge(name, text):
    """(compiles, selects, callees) of one entry point's text."""
    code = code_of(text)
    if name.endswith('.py'):
        compiles = bool(PY_CC.search(code))
        return compiles, 'toolroot-bin' in code or 'build_env()' in code, []
    if name.endswith(('Makefile', '.mk')):
        first = MK_CC.search(code)
        include = re.search(r'^include\s+\S*compat/compilers\.mk\s*$', code, re.M)
        return bool(first), bool(first and include and include.start() < first.start()), []
    first = SH_CC.search(code)
    selected = SELECT.search(code)
    selects = bool(selected and (first is None or selected.start() < first.start()))
    if not selects and 'toolroot-bin/cc' in code:
        selects = True  # a compiler called by the wrapper's path (tools/instance/egress.sh)
    callees = []
    for match in SH_BUILD.finditer(code):
        callee = match[3] or match[4]
        if callee:
            callees.append(callee.replace('$WL/', '').replace('"', '').rstrip('/'))
    return bool(first), selects, callees


def callee_selects(callee, verdicts):
    """A builder another entry point starts: a recipe file, or a folder make runs (its Makefile)."""
    if callee in GUEST:
        return None  # staged for a guest, which names its own compilers
    for name in (callee, f'{callee}/Makefile'):
        if name in verdicts:
            compiles, selects, _ = verdicts[name]
            return selects or not compiles  # one that starts others is judged as an entry point itself
    return None  # not a tracked builder of ours (the kernel tree, a guest folder): not judged here


def static_cases():
    listed = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z', *PATTERNS], capture_output=True,
                            check=True).stdout.decode().split('\0')
    names = sorted({n for n in listed if n})
    for name in (*GUEST, *SOURCED, *INCLUDED, *DATA):
        check(f'{name}: a listed exception is tracked', name in names)
    verdicts = {name: judge(name, (ROOT / name).read_text(errors='replace')) for name in names}
    table = {'entry points': len(names), 'compile directly': 0, 'select': 0, 'start a builder only': 0,
             'guest side': 0, 'sourced or included': 0, 'compiler words as data': 0}
    wrong = []
    for name in names:
        compiles, selects, callees = verdicts[name]
        if name in GUEST or name in DATA:
            table['guest side' if name in GUEST else 'compiler words as data'] += compiles or bool(callees)
            continue
        if name in SOURCED or name in INCLUDED:
            parents = SOURCED.get(name) or (INCLUDED[name],)
            table['sourced or included'] += 1
            if not all(verdicts.get(p, (0, False))[1] for p in parents):
                wrong.append(f'{name}: a caller that does not select ({", ".join(parents)})')
            continue
        if compiles:
            table['compile directly'] += 1
            table['select'] += selects
            if not selects:
                wrong.append(f'{name}: compiles without the selected tool root')
            elif name in GUARDED and 'if [ -f "$WL/env.sh" ]' not in (ROOT / name).read_text():
                wrong.append(f'{name}: a recipe the guest stages without its env.sh guard')
            continue
        judged = [(c, callee_selects(c, verdicts)) for c in callees]
        judged = [(c, s) for c, s in judged if s is not None]
        if judged:
            table['start a builder only'] += 1
            for callee, good in judged:
                if not good:
                    wrong.append(f'{name}: starts {callee}, which compiles without the selected tool root')
    check(f'every compiling entry point selects the tool root ({table["compile directly"]} compile directly)',
          not wrong and table['compile directly'] >= 60, '; '.join(wrong) or f'only {table["compile directly"]}')
    print('compiler-select test: table: ' + ', '.join(f'{k} {v}' for k, v in table.items()))
    # Controls: an entry point without the selection, and one that selects after compiling.
    bare = judge('x.sh', 'WL=/repo\ncc -O2 -o x x.c\n')
    late = judge('x.sh', 'WL=/repo\ncc -O2 -o x x.c\n. "$WL/env.sh"\n')
    good = judge('x.sh', 'WL=/repo\n. "$WL/env.sh"\ngcc $CFLAGS -o x x.c\n')
    check('a shell entry point that compiles without env.sh is found', bare == (True, False, []))
    check('env.sh sourced only after the first compiler call is found', late == (True, False, []))
    check('env.sh before the first compiler call is accepted', good == (True, True, []))
    mk = judge('Makefile', 'CC ?= cc\nall:\n\t$(CC) -o x x.c\n')
    check('a Makefile without services/compat/compilers.mk is found', mk == (True, False, []))


def machine_env(**extra):
    env = {'PATH': '/usr/bin:/bin', 'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C'}
    env.update(extra)
    return env


def dynamic_cases():
    """With PATH=/usr/bin:/bin and nothing set: env.sh's cc is the wrapper and resolves into the
    tool root; each services Makefile's first compiler command is the wrapper's."""
    shown = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/env.sh"; command -v cc; cc --way-resolve', 'sh', str(ROOT)],
                           capture_output=True, text=True, env=machine_env(), timeout=60)
    lines = shown.stdout.splitlines()
    root = (ROOT / 'local/toolroot-debian').resolve()
    check('with nothing set, env.sh puts the wrapper cc first',
          shown.returncode == 0 and lines[:1] == [str(ROOT / 'tools/toolroot-bin/cc')], shown.stdout + shown.stderr)
    check('the wrapper cc resolves into the Debian tool root',
          len(lines) > 1 and Path(lines[1]).resolve().is_relative_to(root), shown.stdout + shown.stderr)
    kernel = os.environ.get('WL_KERNEL_SRC', str(ROOT / 'linux'))
    scratch = Path(tempfile.mkdtemp(prefix='compiler-select-', dir=os.environ.get('TMPDIR', ROOT / 'local/tmp')))
    builds = (('services/auditlog', ['-C', 'services/auditlog', f'OUT={scratch}/auditlog', f'KERNEL_SRC={kernel}']),
              ('services (kernel)', ['-C', 'services', 'BACKEND=kernel', f'OUT={scratch}/w1', f'KERNEL_SRC={kernel}']),
              ('services (stand-ins)', ['-C', 'services', f'OUT_ROOT={scratch}/plain']),
              ('services/broker', ['-C', 'services', '-f', 'broker/Makefile', 'way-ask', f'OUT_ROOT={scratch}/ask',
                                   'TEST_MOCK=0', 'SAN=0']),
              ('tests/way-services', ['-C', 'tests/way-services', f'OUT_ROOT={scratch}/tests']))
    wrapper = re.compile(r'(^|\s)' + re.escape(str(ROOT / 'tools/toolroot-bin')) + r'/(cc|rustc|ar)\s')
    machine = re.compile(r'^(cc|gcc|rustc|ar)\s', re.M)
    have_kernel = (Path(kernel) / 'include/uapi/linux/way.h').is_file()
    for label, argv in builds:
        if 'BACKEND=kernel' in argv and not have_kernel:
            print(f'compiler-select test: skipped {label}: no kernel tree at {kernel} (WL_KERNEL_SRC)')
            continue
        # -k: a test Makefile's later rules need the services built; the first command is enough.
        done = subprocess.run(['make', '-n', '-B', '-k', *argv], cwd=ROOT, capture_output=True, text=True,
                              env=machine_env(TMPDIR=str(scratch)), timeout=120)
        commands = [line for line in done.stdout.splitlines() if wrapper.search(line) or machine.match(line)]
        check(f'{label}: with nothing set, the first compiler command is the tool root\'s wrapper',
              bool(commands) and wrapper.search(commands[0]) is not None,
              (commands[:1] or [done.stderr[-300:]])[0][:300])
    subprocess.run(['rm', '-rf', '--', str(scratch)], check=False)


def main():
    static_cases()
    dynamic_cases()
    print(f'compiler-select test: {"FAIL (" + str(len(FAILED)) + ")" if FAILED else "PASS"}')
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
