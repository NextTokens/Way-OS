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
import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PATTERNS = ('tests/*/run.sh', 'tests/*/host.sh', 'tests/**/*.sh', 'tests/**/*.py', 'hosttests/*/run.sh',
            'image/*.sh', 'image/**/*.sh', 'tools/*.sh', 'tools/**/*.sh', 'desktop/build.sh',
            'desktop/*/build.sh', 'services/*.sh', 'services/*/*.sh', 'services/Makefile', 'services/*.mk',
            'services/*/Makefile', 'services/*/*.mk', 'tests/*/Makefile', 'kernel/**/Makefile')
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
# A Makefile only one selecting script drives (with its compilers and variables given).
DRIVEN = {
    'kernel/bpf/sched/Makefile': 'tools/build-bpf.sh',
}
# A script whose make targets the test cannot read from its text: the tracked folders it runs.
CALLEES = {
    'tests/way-services/run.sh': ('services', 'tests/way-services'),
}
DATA = {
    'tests/way-reprobuild/selftest.py': 'compiler names are stand-in program names and record keys',
    'tests/way-sources/selftest.py': 'compiler names are package record keys',
    'tests/way-tools/boot-names.py': 'compiler names are the names it looks up, not runs',
    'tests/way-tools/compiler_select_test.py': 'this test (its controls hold every form as text)',
}
GUARDED = ('desktop/build.sh', 'desktop/prompt/build.sh', 'image/programs.sh', 'services/agentic/build.sh')
COMPILER = r'(?:cc|gcc|g\+\+|c\+\+|clang(?:-\d+)?|ld(?:\.bfd|\.gold)?|ar|as|rustc|cargo)'
NAMES = re.compile(COMPILER + r'\Z')
WRAPPED = re.compile(r"toolroot-bin/(?:cc|gcc|ar|rustc|rustc-kernel|cargo-kernel)\b|"
                     r"wrapper_dir / '(?:cc|gcc|ar|rustc)'")
SH_CC = re.compile(r'(^|[\s;|&(`]|\$\()(cc|gcc|clang|rustc|cargo|"\$CC"|\$CC|\$\{CC\}|"\$RUSTC"|\$RUSTC)'
                   r'\s+[-$"]|(^|[\s;|&(`])ar\s+-?rc|(^|[\s;|&(`])(command\s+-v|which)\s+' + COMPILER + r'\b', re.M)
SH_MACHINE = re.compile(r'(^|[\s;|&(`"])/usr/(local/)?bin/' + COMPILER + r'(\s|"|$)', re.M)
SH_WRAPPER_CALL = re.compile(r'(^|[\s;|&(`=])(sh\s+)?"?\$(WL|root|ROOT)\}?/tools/toolroot-bin/'
                             r'(cc|gcc|ar|rustc|rustc-kernel|cargo-kernel)\b|"\$EGRESS_TOOLS/toolroot-bin/cc"', re.M)
SH_BUILD = re.compile(r'(^|[\s;|&(`])make\s+(-\S+\s+)*-C\s+"?([^"\s]+)|'
                      r'((?:desktop|image|services|tests)/[\w/-]*(?:build|programs)\.sh)')
SH_MAKE = re.compile(r'(^|[\s;|&(`])make\s+-', re.M)
MK_CC = re.compile(r'\$\((CC|AR|RUSTC|CLANG)\)')
SELECT = re.compile(r'^\s*\.\s+"\$WL/env\.sh"\s*$', re.M)
# PATH given with the wrappers first: their folder (or a test's copy of it) is its first element.
FIRST = re.compile(r"""PATH['"]?\]?\s*[=:]\s*(?:os\.pathsep\.join\(\[\s*)?[^,+:\n]*?(?:toolroot-bin|wrapper_dir)""")
FAILED = []


def check(label, good, detail=''):
    print(f"compiler-select test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))
    if not good:
        FAILED.append(label)


def code_of(text):
    """The text without comments and without the messages it prints (echo, printf, fail ...)."""
    code = '\n'.join('' if line.lstrip().startswith('#') else line for line in text.splitlines())
    return re.sub(r'\b(echo|printf|fail|warn|die|say)\s+"[^"\n]*"', r'\1 ""', code)


def py_judge(text):
    """(compiles, selects, machine findings) of a Python file, read call by call: a compiler name
    anywhere in an argv list or as a helper's first argument is a compiler call; it is selected
    only when it runs a wrapper by its path, or the environment it is given (or its helper's, or
    the module's own os.environ) puts the wrappers first on PATH. shutil.which() of a compiler
    and an absolute /usr/bin/<compiler> are the machine's compiler, whatever else the file does."""
    tree = ast.parse(text)
    source = lambda node: ast.get_source_segment(text, node) or ''  # noqa: E731
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    def values_of(expr, at):
        """The strings an argument can be: a literal, or a name whose parameter default or loop
        over literals (in the scopes around it) gives them."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [expr.value]
        if not isinstance(expr, ast.Name):
            return []
        found, node = [], at
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                arguments = node.args.args[-len(node.args.defaults):] if node.args.defaults else []
                found += [d.value for a, d in zip(arguments, node.args.defaults)
                          if a.arg == expr.id and isinstance(d, ast.Constant) and isinstance(d.value, str)]
            if isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.target, ast.Name) and \
                    node.target.id == expr.id:
                found += [e.value for e in ast.walk(node.iter) if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return found

    machine = []
    defs = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[node.name] = source(node)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    defs[target.id] = source(node)
        if isinstance(node, ast.Call) and source(node.func).endswith('which') and node.args and \
                any(NAMES.match(v) for v in values_of(node.args[0], node)):
            machine.append(f'line {node.lineno}: {source(node)[:80]}')
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and \
                re.fullmatch(r'/usr/(local/)?bin/' + COMPILER, node.value):
            machine.append(f'line {node.lineno}: {node.value}')
    # The module's own environment, changed (os.environ[...] = ..., os.environ.update(...),
    # os.environ.setdefault(...), os.putenv(...)) with the wrappers first: a copy of it
    # (env = dict(os.environ, ...)) changes nothing that a call without env= inherits.
    def mutates_environ(node):
        if isinstance(node, ast.Assign):
            return any(isinstance(t, ast.Subscript) and source(t.value) == 'os.environ' for t in node.targets)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            func = source(node.value.func)
            return func in ('os.environ.update', 'os.environ.setdefault', 'os.putenv')
        return False
    module_first = any(mutates_environ(node) and FIRST.search(source(node)) for node in tree.body)

    def enclosing(node):
        while node in parents and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            node = parents[node]
        return node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else tree

    def env_first(call):
        keyword = next((k for k in call.keywords if k.arg == 'env'), None)
        if keyword is None:
            return module_first
        value = source(keyword.value)
        if FIRST.search(value):
            return True
        # env=build_env(): a function of the file that gives PATH with the wrappers first.
        called = {source(n.func).split('.')[-1] for n in ast.walk(keyword.value) if isinstance(n, ast.Call)}
        if any(name in defs and FIRST.search(defs[name]) for name in called):
            return True
        names = {n.id for n in ast.walk(keyword.value) if isinstance(n, ast.Name)}
        # PATH=path: a name bound to a value whose first element is the wrappers' folder.
        given = set(re.findall(r'PATH=(\w+)', value))
        scopes, scope = [], enclosing(call)
        while True:
            scopes.append(scope)
            if scope is tree:
                break
            scope = enclosing(parents[scope]) if scope in parents else tree
        for node in (n for scope in scopes for n in ast.walk(scope)):
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                bound = {t.id for t in targets if isinstance(t, ast.Name)} | \
                        {t.value.id for t in targets if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)}
                if bound & names and FIRST.search(source(node)):
                    return True
                if bound & given and re.match(r"""\s*f?['"]\{?[^:,'"]*(?:toolroot-bin|wrapper_dir)""",
                                              source(node.value)):
                    return True
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and \
                    source(node.value.func).split('.')[-1] == 'update' and \
                    source(node.value.func).split('.')[0] in names and FIRST.search(source(node)):
                return True  # env.update({'PATH': wrappers first, ...})
        return False

    wrapper_names = {t.id for node in ast.walk(tree) if isinstance(node, ast.Assign) and WRAPPED.search(source(node.value))
                     for t in node.targets if isinstance(t, ast.Name)}
    # The argv a name in a launched argv can hold: a list or tuple literal (or one joined to more)
    # assigned to it, another name assigned to it, or the element of such a list a loop takes it
    # from (for step in steps: subprocess.run(LIMITED + step), steps a list of argv lists). Read
    # in the scopes around the call only (the function, the functions around it, the module), as
    # Python resolves the name; a path expression (folder / name) is no argv.
    def own_nodes(scope):
        todo, out = list(ast.iter_child_nodes(scope)), []
        while todo:
            node = todo.pop()
            out.append(node)
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                todo.extend(ast.iter_child_nodes(node))
        return out

    def scopes_of(node):
        found, scope = [], enclosing(node)
        while True:
            found.append(scope)
            if scope is tree:
                return found
            scope = enclosing(parents[scope]) if scope in parents else tree

    def literal_words(value):
        return [e for e in ast.walk(value) if isinstance(e, ast.Constant) and isinstance(e.value, str)]

    def argv_like(expr):
        return isinstance(expr, (ast.Name, ast.List, ast.Tuple, ast.Starred)) or \
            (isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add) and argv_like(expr.left) and argv_like(expr.right))

    def name_words(expr, at, depth=0):
        if depth > 4 or not argv_like(expr):
            return []
        if isinstance(expr, ast.Name):
            names = [expr]
        elif isinstance(expr, ast.Starred):
            names = [expr.value] if isinstance(expr.value, ast.Name) else []
        elif isinstance(expr, ast.BinOp):
            return name_words(expr.left, at, depth) + name_words(expr.right, at, depth)
        else:
            names = [e for e in expr.elts if isinstance(e, ast.Name)] + \
                    [e.value for e in expr.elts if isinstance(e, ast.Starred) and isinstance(e.value, ast.Name)]
        found = []
        for name in names:
            for scope in scopes_of(at):
                for node in own_nodes(scope):
                    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name.id for t in node.targets):
                        value = node.value
                        if isinstance(value, ast.Name):
                            found += name_words(value, node, depth + 1)
                        elif argv_like(value) and not isinstance(value, ast.Name):
                            found += literal_words(value)
                    elif isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.target, ast.Name) and \
                            node.target.id == name.id:
                        over = node.iter
                        found += literal_words(over) if isinstance(over, (ast.List, ast.Tuple)) else \
                            name_words(over, node, depth + 1) if isinstance(over, ast.Name) else []
        return found

    LAUNCHERS = ('run', 'Popen', 'call', 'check_call', 'check_output')
    launches = lambda call: source(call.func).split('.')[-1] in LAUNCHERS or \
        (source(call.func) in defs and 'subprocess.' in defs[source(call.func)])  # noqa: E731

    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        # An argv: a list or tuple, or a list joined to more ([...] + args); a path expression
        # (folder / 'rustc') is not one.
        listed = [a for a in node.args[:1] if isinstance(a, (ast.List, ast.Tuple)) or
                  (isinstance(a, ast.BinOp) and (isinstance(a.left, (ast.List, ast.Tuple)) or
                                                 isinstance(a.right, (ast.List, ast.Tuple))))]
        words = [e for a in listed for e in ast.walk(a) if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        first = node.args[0] if node.args else None
        if first is not None and launches(node):
            words += name_words(first, node)
        named = isinstance(first, ast.Constant) and isinstance(first.value, str) and NAMES.match(first.value)
        head = listed[0].elts[0] if listed and isinstance(listed[0], (ast.List, ast.Tuple)) and listed[0].elts else None
        if any(NAMES.match(w.value) for w in words) or named:
            calls.append(node)
        elif listed and (WRAPPED.search(source(listed[0])) or
                         (isinstance(head, ast.Name) and head.id in wrapper_names) or
                         (isinstance(head, ast.Call) and source(head).startswith('str(') and head.args and
                          isinstance(head.args[0], ast.Name) and head.args[0].id in wrapper_names)):
            calls.append(node)
    selected, unselected = 0, []
    for call in calls:
        args = source(call.args[0]) if call.args else ''
        helper = source(call.func).split('.')[-1]
        whole = source(call)
        if 'WL_HOST_LINK' in whole and 'PATH' not in whole and not re.search(
                r'(\w+)\s*=\s*dict\([^\n]*WL_HOST_LINK[^\n]*PATH', text):
            # A host tool link runs the next cc on PATH: the call must name that PATH (a stand-in).
            unselected.append(f'line {call.lineno}: a host tool link without its own PATH')
            continue
        if WRAPPED.search(args) or env_first(call) or (helper in defs and FIRST.search(defs[helper])) or \
                any(isinstance(n, ast.Name) and n.id in wrapper_names for n in ast.walk(call.args[0])):
            selected += 1
        elif helper in defs and 'env=' in defs[helper]:
            # A helper given its environment by name (run = lambda: subprocess.run(..., env=env)).
            lam = defs[helper]
            scope_text = source(enclosing(call))
            good = bool(FIRST.search(scope_text) and 'env=env' in lam)
            selected += good
            if not good:
                unselected.append(f'line {call.lineno}')
        else:
            unselected.append(f'line {call.lineno}')
    compiles = bool(calls) or bool(machine)
    callees = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
            items = node.args[0].elts
            words = [e.value if isinstance(e, ast.Constant) else source(e) for e in items]
            if 'make' in words and '-C' in words[words.index('make'):]:
                folder = words[words.index('-C', words.index('make')) + 1]
                found = re.search(r"/ '([\w/.-]+)'", folder)
                callees.append('@' + (found[1] if found else '?'))
    return compiles, compiles and not machine and selected == len(calls), machine + unselected + callees


def judge(name, text):
    """(compiles, selects, callees) of one entry point's text."""
    code = code_of(text)
    if name.endswith('.py'):
        compiles, selects, findings = py_judge(text)
        return compiles, selects, [f if f.startswith('@') else '!' + f for f in findings]
    if name.endswith(('Makefile', '.mk')):
        first = MK_CC.search(code)
        include = re.search(r'^include\s+\S*compat/compilers\.mk\s*$', code, re.M)
        return bool(first), bool(first and include and include.start() < first.start()), []
    first = SH_CC.search(code)
    wrapper = SH_WRAPPER_CALL.search(code)
    machine = SH_MACHINE.search(code)
    selected = SELECT.search(code)
    selects = not machine and (first is None or bool(selected and selected.start() < first.start()))
    compiles = bool(first or wrapper or machine)
    callees = []
    for match in SH_BUILD.finditer(code):
        callee = match[3] or match[4]
        if callee:
            callees.append(callee.replace('$WL/', '').replace('"', '').rstrip('/'))
    if not compiles and SH_MAKE.search(code) and not callees:
        callees.append('?')  # make of a folder the text does not name: the file must select itself
    return compiles, selects and (compiles or bool(selected) or not callees), callees


def callee_selects(callee, verdicts):
    """A builder another entry point starts: a recipe file, or a folder make runs (its Makefile)."""
    if callee in GUEST:
        return None  # staged for a guest, which names its own compilers
    for name in (callee, f'{callee}/Makefile'):
        if name in verdicts:
            compiles, selects, _ = verdicts[name]
            return selects or not compiles  # one that starts others is judged as an entry point itself
    return None  # not a tracked builder of ours (the kernel tree, a guest folder): not judged here


def classify(names, verdicts):
    """One row per entry point that compiles or starts a builder: (name, selects, kind, note),
    and the defects found."""
    rows, wrong = [], []
    for name in names:
        compiles, selects, callees = verdicts[name]
        findings = [c[1:] for c in callees if c.startswith('!')]
        callees = list(CALLEES.get(name, [c[1:] if c.startswith('@') else c for c in callees if not c.startswith('!')]))
        if name in GUEST or name in DATA:
            if compiles or callees:
                rows.append((name, False, 'in a guest' if name in GUEST else 'no (words as data)',
                             GUEST.get(name) or DATA[name]))
            continue
        parents = SOURCED.get(name) or ((INCLUDED[name],) if name in INCLUDED else None) or \
            ((DRIVEN[name],) if name in DRIVEN else None)
        if parents:
            good = all(verdicts.get(p, (0, False, []))[1] for p in parents)
            how = 'sourced by' if name in SOURCED else 'included by' if name in INCLUDED else 'driven only by'
            rows.append((name, good, 'yes (' + how.split()[0] + ')', f'{how} ' + ', '.join(parents)))
            if not good:
                wrong.append(f'{name}: {how} {", ".join(parents)}, which does not select')
            continue
        if compiles:
            rows.append((name, selects, 'yes', ''))
            if not selects:
                wrong.append(f'{name}: compiles without the selected tool root' +
                             (f' ({", ".join(findings[:4])})' if findings else ''))
            elif name in GUARDED and 'if [ -f "$WL/env.sh" ]' not in (ROOT / name).read_text():
                wrong.append(f'{name}: a recipe the guest stages without its env.sh guard')
            continue
        if '?' in callees:
            rows.append((name, selects, 'through a builder', 'runs make on a folder its text does not name'))
            if not selects:
                wrong.append(f'{name}: runs make on a folder it does not name, without selecting itself')
            continue
        judged = [(c, callee_selects(c, verdicts)) for c in callees]
        outside = sorted({c for c, good in judged if good is None and c not in GUEST and '$' in c})
        judged = [(c, good) for c, good in judged if good is not None]
        if outside and not judged:
            # make of a folder that is not one of our Makefiles (the kernel tree): the file selects.
            rows.append((name, selects, 'through a builder', 'runs make on ' + ', '.join(outside)))
            if not selects:
                wrong.append(f'{name}: runs make on {", ".join(outside)} without selecting itself')
            continue
        if judged:
            rows.append((name, selects, 'through a builder', 'starts ' + ', '.join(sorted({c for c, _ in judged}))))
            for callee, good in judged:
                if not good:
                    wrong.append(f'{name}: starts {callee}, which compiles without the selected tool root')
    return rows, wrong


def static_cases(table_out=None):
    listed = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z', *PATTERNS], capture_output=True,
                            check=True).stdout.decode().split('\0')
    names = sorted({n for n in listed if n})
    for name in (*GUEST, *SOURCED, *INCLUDED, *DRIVEN, *CALLEES, *DATA):
        check(f'{name}: a listed exception is tracked', name in names)
    verdicts = {name: judge(name, (ROOT / name).read_text(errors='replace')) for name in names}
    rows, wrong = classify(names, verdicts)
    direct = sum(1 for r in rows if r[2] == 'yes')
    # A harness that runs suite scripts from a stage of copies (tests/*/regressions.sh): the stage
    # carries the selection too (env.sh, and the selected root by its absolute path), or its
    # builders, whose root is the stage, would find no env.sh.
    staged = []
    for name in names:
        if not name.endswith('.sh'):
            continue
        text = code_of((ROOT / name).read_text(errors='replace'))
        if re.search(r'cp -R "\$WL/tools/toolroot-bin" "\$stage/tools/"', text) and not (
                'cp "$WL/env.sh" "$stage/"' in text and 'export WL_TOOLROOT="$WL_TOOLROOT_SELECTED"' in text):
            staged.append(name)
    check('every stage of copied suite scripts carries env.sh and the selected root', not staged, ', '.join(staged))
    check(f'every compiling entry point selects the tool root ({direct} compile directly)',
          not wrong and direct >= 60, '; '.join(wrong) or f'only {direct}')
    counts = {}
    for row in rows:
        counts[row[2]] = counts.get(row[2], 0) + 1
    print(f'compiler-select test: table: entry points {len(names)}, rows {len(rows)}, ' +
          ', '.join(f'{k} {v}' for k, v in sorted(counts.items())) +
          f', select {sum(1 for r in rows if r[2] == "yes" and r[1])} of {direct}')
    if table_out:
        Path(table_out).write_text('entry point\tsources the selection\tcompiles\tnote\n' + ''.join(
            f'{n}\t{"yes" if good else "no"}\t{kind}\t{note}\n' for n, good, kind, note in rows))
    # Controls: every form the text check must find, and the ones it must accept.
    shell = (
        ('a shell entry point that compiles without env.sh is found', 'WL=/repo\ncc -O2 -o x x.c\n', (True, False)),
        ('env.sh sourced only after the first compiler call is found', 'WL=/repo\ncc -O2 -o x x.c\n. "$WL/env.sh"\n',
         (True, False)),
        ('env.sh before the first compiler call is accepted', 'WL=/repo\n. "$WL/env.sh"\ngcc $CFLAGS -o x x.c\n',
         (True, True)),
        ('an absolute /usr/bin compiler after env.sh is found', 'WL=/repo\n. "$WL/env.sh"\n/usr/bin/gcc -o x x.c\n',
         (True, False)),
        ('a compiler looked up (command -v) without env.sh is found', 'WL=/repo\nCC=$(command -v gcc)\n',
         (True, False)),
        ('a call of the wrapper by its path (cargo-kernel) is a selected compile',
         'WL=/repo\nsh "$WL/tools/toolroot-bin/cargo-kernel" build --offline\n', (True, True)),
    )
    for label, text, want in shell:
        check(label, judge('x.sh', text)[:2] == want, str(judge('x.sh', text)))
    python = (
        ('shutil.which() of a compiler, any argument position, is found',
         "import shutil, subprocess\ncc = shutil.which('gcc') or shutil.which('cc')\nsubprocess.run([cc, 'x.c'])\n",
         (True, False)),
        ('shutil.which(cc, path=/usr/bin:/bin) is found even with the wrappers first',
         "import os, shutil, subprocess\nos.environ['PATH'] = os.pathsep.join(['/r/tools/toolroot-bin', '/usr/bin'])\n"
         "cc = shutil.which('cc', path='/usr/bin:/bin')\n", (True, False)),
        ('an absolute /usr/bin compiler is found', "import subprocess\nsubprocess.run(['/usr/bin/cc', 'x.c'])\n",
         (True, False)),
        ('a compiler later in argv (prlimit -- cc) without the wrappers is found',
         "import subprocess\nsubprocess.run(['prlimit', '--core=1:1', '--', 'cc', 'x.c'])\n", (True, False)),
        ('a mention of toolroot-bin is not a selection',
         "import shutil, subprocess\nshutil.copy2('tools/toolroot-bin/toolroot-args.py', 'x')\n"
         "subprocess.run(['cc', '-static', 'x.c'], check=True)\n", (True, False)),
        ('the wrappers last on PATH are not a selection',
         "import os, subprocess\nenv = dict(os.environ, PATH=os.environ['PATH'] + ':/r/tools/toolroot-bin')\n"
         "subprocess.run(['cc', 'x.c'], env=env)\n", (True, False)),
        ('the wrappers first on the call\'s PATH are a selection',
         "import os, subprocess\nenv = dict(os.environ, PATH=f\"{ROOT / 'tools/toolroot-bin'}:{os.environ['PATH']}\")\n"
         "subprocess.run(['cc', 'x.c'], env=env)\n", (True, True)),
        ('the wrapper called by its path is a selection',
         "import subprocess\nsubprocess.run([str(ROOT / 'tools/toolroot-bin/cc'), 'x.c'])\n", (True, True)),
        ('shutil.which() of a name whose default is a compiler is found',
         "import shutil\ndef machine_cc(name='cc'):\n    return shutil.which(name, path='/usr/bin')\n", (True, False)),
        ('a variable bound to the wrapper\'s path, run as argv[0], is a selected compile',
         "import subprocess\ncc = str(ROOT / 'tools/toolroot-bin/cc')\nsubprocess.run([cc, 'x.c'])\n", (True, True)),
        ('a host tool link without its own PATH is found (it runs the machine\'s compiler)',
         "import os, subprocess\nenv = dict(os.environ, PATH=f\"{ROOT / 'tools/toolroot-bin'}:x\")\n"
         "subprocess.run(['cc', 'x.c'], env=dict(env, WL_HOST_LINK='1'))\n", (True, False)),
        ('a module-level copy of the environment with the wrappers first does not select a call without env=',
         "import os, subprocess\nenv = dict(os.environ, PATH=os.pathsep.join([str(ROOT / 'tools/toolroot-bin'), 'x']))\n"
         "subprocess.run(['cc', 'x.c'], check=True)\n", (True, False)),
        ('the machine\'s folder before the wrappers (a colon before them) is not a selection',
         "import os, subprocess\nenv = dict(os.environ, PATH='/usr/bin:/r/tools/toolroot-bin')\n"
         "subprocess.run(['cc', 'x.c'], env=env)\n", (True, False)),
        ('the machine\'s folder before the wrappers in an f-string is not a selection',
         "import os, subprocess\nenv = dict(os.environ, PATH=f\"/usr/bin:{ROOT / 'tools/toolroot-bin'}\")\n"
         "subprocess.run(['cc', 'x.c'], env=env)\n", (True, False)),
        ('a compiler in a list of steps run through the loop variable is found',
         "import os, subprocess\nsteps = [['cc', '-c', 'x.c'], ['rustc', 'x.rs']]\nenv = dict(os.environ)\n"
         "for step in steps:\n    subprocess.run(['prlimit', '--'] + step, env=env)\n", (True, False)),
        ('a list of steps with the wrappers first on the call\'s PATH is a selection',
         "import os, subprocess\nsteps = [['cc', '-c', 'x.c'], ['rustc', 'x.rs']]\nenv = dict(os.environ)\n"
         "env['PATH'] = os.pathsep.join([str(ROOT / 'tools/toolroot-bin'), env['PATH']])\n"
         "for step in steps:\n    subprocess.run(['prlimit', '--'] + step, env=env)\n", (True, True)),
        ('a compiler argv held in a name is found',
         "import subprocess\ncmd = ['cc', '-o', 'x', 'x.c']\nsubprocess.run(cmd, check=True)\n", (True, False)),
        ('a compiler argv held in a name, the wrappers first, is a selection',
         "import os, subprocess\ncmd = ['cc', '-o', 'x', 'x.c']\n"
         "subprocess.run(cmd, env=dict(os.environ, PATH=os.pathsep.join([str(ROOT / 'tools/toolroot-bin'), 'x'])))\n",
         (True, True)),
        ('a loop over a name holding the steps, inside a function, is found',
         "import subprocess\ndef build(where):\n    steps = [['rustc', 'x.rs', '-o', where]]\n    todo = steps\n"
         "    for step in todo:\n        subprocess.run(step)\n", (True, False)),
        ('a name holding no compiler is no compile',
         "import subprocess\nLIMITED = ['prlimit', '--core=1:1']\nsubprocess.run(LIMITED + ['true'])\n", (False, False)),
        ('the module\'s own PATH with the wrappers first is a selection',
         "import os, subprocess\nos.environ['PATH'] = os.pathsep.join([str(ROOT / 'tools/toolroot-bin'), 'x'])\n"
         "subprocess.run(['cc', 'x.c'])\n", (True, True)),
    )
    for label, text, want in python:
        got = py_judge(text)[:2]
        check(label, got == want, str(got))
    mk = judge('Makefile', 'CC ?= cc\nall:\n\t$(CC) -o x x.c\n')
    check('a Makefile without services/compat/compilers.mk is found', mk[:2] == (True, False), str(mk))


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
    # The static Rust link of services/auditlog, built for real with nothing set: the tool root's
    # libm.a is an ld script naming /usr/lib/x86_64-linux-gnu/libm-2.41.a and libmvec.a, which
    # only the root as the link's sysroot (the wrapper cc that toolroot-bin's rustc links with)
    # finds inside the root; a link of the machine's would read this machine's /usr/lib.
    if have_kernel:
        built = scratch / 'auditlog-built'
        done = subprocess.run(['make', '-s', '-C', 'services/auditlog', f'OUT={built}', f'KERNEL_SRC={kernel}',
                               f'RUSTFLAGS=-C link-arg=-Wl,-Map={built}.map'], cwd=ROOT, capture_output=True,
                              text=True, env=machine_env(TMPDIR=str(scratch)), timeout=600)
        linked = Path(f'{built}.map').read_text(errors='replace') if Path(f'{built}.map').exists() else ''
        found = sorted(set(re.findall(r'[^\s(]*/lib(?:m-2\.41|mvec)\.a', linked)))
        check('a bare make of services/auditlog links the tool root\'s libm-2.41.a and libmvec.a',
              done.returncode == 0 and len(found) >= 2 and all(Path(f).resolve().is_relative_to(root) for f in found),
              f'{found} {done.stderr[-300:]}')
    else:
        print(f'compiler-select test: skipped the auditlog link: no kernel tree at {kernel} (WL_KERNEL_SRC)')
    subprocess.run(['rm', '-rf', '--', str(scratch)], check=False)


def main():
    out = sys.argv[sys.argv.index('--table') + 1] if '--table' in sys.argv else None
    static_cases(out)
    dynamic_cases()
    print(f'compiler-select test: {"FAIL (" + str(len(FAILED)) + ")" if FAILED else "PASS"}')
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
