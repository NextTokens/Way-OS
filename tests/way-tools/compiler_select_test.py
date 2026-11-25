#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: every tracked entry point that compiles or runs binutils takes the selected tool
root's tools.

With nothing set (no WL_TOOLROOT, PATH holding only the machine's folders), an entry point that
neither sources env.sh nor puts tools/toolroot-bin first would take the build machine's cc. The
test reads every tracked entry point a person or the integration run starts on the host
(tests/*/run.sh and host.sh, the test builders, the Python tests that compile, the services
Makefiles, image/*.sh, tools/*.sh) and requires, for each that compiles or runs binutils:

  - a shell file: `. "$WL/env.sh"` before its first compiler/binutils call (the guarded form
    for the recipes the builder guest stages without env.sh), or `. "$WL/tools/toolroot-select.sh"`
    with `toolroot_program usr/bin/x86_64-linux-gnu-<tool>` for binutils;
  - a Makefile: services/compat/compilers.mk included before its first compiler/binutils use,
    with no unconditional override of CC/AR/RUSTC/... after it;
  - a Python file: tools/toolroot-bin first on the PATH it compiles with (for compilers/ar),
    and the selected tool root's x86_64-linux-gnu-<tool> (via toolroot-select.sh) or env.sh's
    tool-root usr/bin for binutils (readelf, objdump, objcopy, nm, strip: tools/toolroot-bin
    carries no wrappers for them);
  - a file that only starts another builder: every builder it names (including make -C DIR -f FILE
    and `cd DIR && make`) selects itself.

Static coverage vs limits:
  - Covered statically: direct shell calls, here-docs (shell and embedded python3), `echo ... | sh`,
    `make -C DIR -f FILE` and `cd DIR && make`, Makefile variables `$(...)`/`${...}`, bare recipe
    commands, implicit-rule Makefiles, post-include overrides, Python subprocess/Popen/call/
    check_call/check_output (positional or `args=`), `shell=True`, `sh -c`, `os.system`/`os.popen`,
    `os.exec*`/`os.posix_spawn*`, same-file helper-returned argvs, local dict/list lookups, and
    `.o.cmd` `shlex.split` replays.
  - Not followable statically: commands loaded dynamically from external files at runtime,
    cross-module helper builders, computed/concatenated program names, `eval`/`getattr`, or
    dynamically generated Makefiles. The authoritative evidence is the trapped runtime run (a
    logging trap folder first on PATH), exercised in dynamic_cases() below and across host suites.

    python3 -B tests/way-tools/compiler_select_test.py
"""
import ast
import os
from pathlib import Path
import posixpath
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

COMPILER = r'(?:cc|gcc|g\+\+|c\+\+|x86_64-linux-gnu-gcc|clang(?:-\d+)?|ld(?:\.bfd|\.gold)?|ar|as|rustc|cargo)'
BINUTIL = r'(?:readelf|objcopy|objdump|nm|strip)'
TOOL = r'(?:' + COMPILER + '|' + BINUTIL + ')'
NAMES = re.compile(TOOL + r'\Z')
BINUTIL_NAMES = re.compile(BINUTIL + r'\Z')
COMPILER_NAMES = re.compile(COMPILER + r'\Z')
WRAPPED = re.compile(r"toolroot-bin/(?:cc|gcc|x86_64-linux-gnu-gcc|ar|rustc|rustc-kernel|cargo-kernel)\b|"
                     r"wrapper_dir / '(?:cc|gcc|ar|rustc)'")
TOOLROOT_BINUTIL_SEL = re.compile(r'toolroot-select\.sh|toolroot_select\.program\s*\(|'
                                  r'x86_64-linux-gnu-(?:readelf|objcopy|objdump|nm|strip)|'
                                  r'root_binutil\(')

# Command position in shell: start of line or after ; & | ( ` $(, optionally preceded by
# simple shell keywords (if/!/then/do/else/elif/exec), `command`, `env [VAR=val...]`, or
# VAR=val assignments. Strictly linear (no nested quantifiers).
_SH_CMD = (r'(?:^|[;&|(`]|\$\()[ \t]*'
           r'(?:(?:if|!|then|do|else|elif|exec)[ \t]+)?'
           r'(?:(?:env|command)[ \t]+)?'
           r'(?:[A-Za-z_][A-Za-z0-9_]*=[^\s;&|]*[ \t]+)?')
SH_COMPILER_CALL = re.compile(
    _SH_CMD +
    r'(?:(cc|gcc|g\+\+|c\+\+|x86_64-linux-gnu-gcc|clang(?:-\d+)?|rustc|cargo|ld(?:\.bfd|\.gold)?|'
    r'"\$CC"|\$CC|\$\{CC\}|"\$RUSTC"|\$RUSTC|\$\{RUSTC\})[ \t]+(?:[-$"/\']|\S+\.(?:[cCsSoOa]|cc|cpp|rs)\b|'
    r'(?:build|test|clippy|check|run)\b)|'
    r'(as)[ \t]+(?:[-$"/]|\S+\.[sS]\b)|'
    r'(ar)[ \t]+-?[rtcxpdmq]|'
    r'(command[ \t]+-v|which)[ \t]+' + COMPILER + r'\b)',
    re.M,
)
SH_BINUTIL_CALL = re.compile(
    _SH_CMD +
    r'(?:(readelf|objcopy|objdump|nm|strip)[ \t]+(?:[-$"/\']|\S+\.(?:o|ko|so|a)\b)|'
    r'(command[ \t]+-v|which)[ \t]+' + BINUTIL + r'\b)',
    re.M,
)
SH_MACHINE = re.compile(r'(^|[\s;|&(`"])/usr/(local/)?bin/' + TOOL + r'(\s|"|\'|$)', re.M)
SH_WRAPPER_CALL = re.compile(r'(^|[\s;|&(`=])(sh\s+)?"?\$(WL|root|ROOT)\}?/tools/toolroot-bin/'
                             r'(cc|gcc|x86_64-linux-gnu-gcc|ar|rustc|rustc-kernel|cargo-kernel)\b|'
                             r'"\$EGRESS_TOOLS/toolroot-bin/cc"', re.M)
SH_BINUTIL_WRAPPER = re.compile(r'toolroot_program\s+["\']?usr/bin/x86_64-linux-gnu-(?:readelf|objcopy|objdump|nm|strip)\b|'
                                r'WL_TOOLROOT_SELECTED[^;\n]*/usr/bin/x86_64-linux-gnu-(?:readelf|objcopy|objdump|nm|strip)\b')
SH_SCRIPT_BUILD = re.compile(r'((?:desktop|image|services|tests)/[\w/-]*(?:build|programs)\.sh)')
SH_CD_MAKE = re.compile(r'(?:^|[;&|(`])[ \t]*cd[ \t]+"?([^"\s;&|]+)"?[ \t]*&&[ \t]*make\b', re.M)
SH_MAKE_LINE = re.compile(_SH_CMD + r'make(?:[ \t]+([^\n;&|]+)|[ \t]*(?=[;&|\n]|$))', re.M)
MK_VAR_CC = re.compile(r'\$[\(\{](CC|CXX|AR|LD|AS|RUSTC|CLANG|HOSTCC|OBJCOPY|OBJDUMP|READELF|NM|STRIP)[\)\}]')
MK_RECIPE_CC = re.compile(
    r'^\t[@+-]?\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:env\s+(?:-\S+\s+)*|prlimit\s+(?:--\S+\s+)*--\s+)?'
    r'(cc|gcc|g\+\+|c\+\+|x86_64-linux-gnu-gcc|clang(?:-\d+)?|rustc|cargo|ar|ld(?:\.bfd|\.gold)?|as|'
    r'objcopy|objdump|readelf|nm|strip)\s', re.M,
)
MK_OVERRIDE_CC = re.compile(
    r'^\s*(?:override\s+)?(CC|CXX|AR|LD|AS|RUSTC|CLANG|HOSTCC)\s*(?::|::)?=(?!=)', re.M,
)
SELECT = re.compile(r'^\s*\.\s+"\$WL/env\.sh"\s*$', re.M)
SELECT_TOOLROOT = re.compile(r'^\s*\.\s+"\$WL/tools/toolroot-select\.sh"\s*$', re.M)
# PATH given with the wrappers first: their folder (or a test's copy of it) is its first element.
FIRST = re.compile(r"""PATH['"]?\]?\s*[=:]\s*(?:os\.pathsep\.join\(\[\s*)?[^,+:\n]*?(?:toolroot-bin|wrapper_dir)""")
PY_HEREDOC = re.compile(r'''python3\b[^\n]*<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n(.*?)\n[ \t]*\2(?:\n|\Z)''', re.S)
FAILED = []


def check(label, good, detail=''):
    print(f"compiler-select test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))
    if not good:
        FAILED.append(label)


def code_of(text):
    """The text without comments and without plain printed messages (echo, printf, fail ...).
    Lines piping echo/printf into a shell expose the quoted payload as a command line."""
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith('#'):
            lines.append('')
        elif re.search(r'\|\s*(?:/bin/)?(?:sh|bash|dash)\b', line):
            unquoted = re.sub(r'\b(?:echo|printf)\s+["\']([^"\'\n]*)["\']', r'\1', line)
            lines.append(unquoted)
        else:
            cleaned = re.sub(r'\b(echo|printf|fail|fault|warn|die|say)\s+"[^"\n]*"', r'\1 ""', line)
            cleaned = re.sub(r"\b(echo|printf|fail|fault|warn|die|say)\s+'[^'\n]*'", r"\1 ''", cleaned)
            lines.append(cleaned)
    return '\n'.join(lines)


def _clean_path(token):
    return token.replace('$WL/', '').replace('${WL}/', '').replace('$root/', '').replace('"', '').replace("'", '').rstrip('/')


def parse_make_callee(arg_text):
    """Extract the target Makefile or folder from a shell `make` argument string, handling both
    `-C DIR` and `-f FILE` in either order."""
    tokens = re.findall(r'"[^"]*"|\'[^\']*\'|\S+', arg_text or '')
    c_dir = f_file = None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == '-C' and i + 1 < len(tokens):
            c_dir = _clean_path(tokens[i + 1])
            i += 2
            continue
        if tok.startswith('-C') and len(tok) > 2:
            c_dir = _clean_path(tok[2:])
            i += 1
            continue
        if tok == '-f' and i + 1 < len(tokens):
            f_file = _clean_path(tokens[i + 1])
            i += 2
            continue
        if tok.startswith('-f') and len(tok) > 2:
            f_file = _clean_path(tok[2:])
            i += 1
            continue
        i += 1
    if c_dir and f_file:
        if f_file.startswith('/'):
            return f_file
        if c_dir in ('.', '$WL', '${WL}'):
            return posixpath.normpath(f_file)
        return posixpath.normpath(f'{c_dir}/{f_file}')
    if c_dir:
        return c_dir
    if f_file:
        return f_file
    return None


def shell_string_compiles(snippet):
    """Judge a shell command string (from shell=True, os.system, sh -c) -> (compiles, selects, kind)."""
    code = code_of(snippet)
    comp = SH_COMPILER_CALL.search(code)
    binu = SH_BINUTIL_CALL.search(code)
    wrap = SH_WRAPPER_CALL.search(code)
    bwrap = SH_BINUTIL_WRAPPER.search(code)
    mach = SH_MACHINE.search(code)
    sel = SELECT.search(code)
    bsel = SELECT_TOOLROOT.search(code)
    if not (comp or binu or wrap or bwrap or mach):
        return False, False, 'none'
    kind = 'binutil' if (binu and not comp and not wrap) else 'compiler'
    if mach:
        return True, False, kind
    comp_ok = comp is None or bool(sel and sel.start() < comp.start())
    binu_ok = binu is None or bool((sel and sel.start() < binu.start()) or
                                   (bsel and bsel.start() < binu.start()))
    return True, comp_ok and binu_ok, kind


# The wrappers' own test sets WL_HOST_LINK to prove every wrapper refuses it (decision 22): its
# calls that name it are judged as any other call. Anywhere else setting it is a finding: in a
# call, in an environment bound earlier (dict(...), {...}, env[...] = ..., os.environ, putenv,
# setdefault), as an env argv word or a shell assignment in a string, and in a shell entry point
# or Makefile (VAR=, export, env, ${VAR:=...}, :=, ?=, +=, override). Unsetting it is not.
HOST_LINK_REFUSAL_TESTS = frozenset({'tests/way-tools/toolroot_test.py'})
HOST_LINK_SHELL_WORD = re.compile(r'(?:^|[;&|`]\s*|\benv\s+(?:-\S+\s+)*)(?:export\s+)?WL_HOST_LINK=')
HOST_LINK_SH = re.compile(r'(?:^|[\s;&|(`{])(?:export\s+|override\s+)*WL_HOST_LINK\s*[:+?!]?=', re.M)


def host_link_settings(tree):
    """The line numbers of a Python tree (or of one node) that set WL_HOST_LINK (see
    HOST_LINK_REFUSAL_TESTS). A string that stands alone as a statement (a docstring) sets nothing."""
    def named(node):
        return isinstance(node, ast.Constant) and node.value == 'WL_HOST_LINK'
    lines = set()
    prose = {id(node.value) for node in ast.walk(tree)
             if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}
    for node in ast.walk(tree):
        if id(node) in prose:
            continue
        if isinstance(node, ast.keyword) and node.arg == 'WL_HOST_LINK':
            lines.add(node.value.lineno)
        elif isinstance(node, ast.Dict) and any(named(k) for k in node.keys if k is not None):
            lines.add(node.lineno)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) and named(node.slice):
            lines.add(node.lineno)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                node.func.attr in ('putenv', 'setdefault', '__setitem__') and node.args and named(node.args[0]):
            lines.add(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and \
                HOST_LINK_SHELL_WORD.search(node.value):
            lines.add(node.lineno)
    return sorted(lines)


def py_judge(text, host_link_refusal_test=False):
    """(compiles, selects, findings) of a Python file, read call by call.
    Handles subprocess.* (positional or args=), shell=True, sh -c, os.system/popen, os.exec*,
    os.posix_spawn*, helper-returned argvs, local dict/list lookups, and .o.cmd shlex.split
    replays. Distinguishes compilers/ar (selected by tools/toolroot-bin) from binutils
    (readelf/objdump/objcopy/nm/strip, which tools/toolroot-bin does not wrap)."""
    tree = ast.parse(text)
    src_lines = text.splitlines(True)

    def source(node):
        lineno = getattr(node, 'lineno', None)
        end_lineno = getattr(node, 'end_lineno', None)
        col = getattr(node, 'col_offset', None)
        end_col = getattr(node, 'end_col_offset', None)
        if lineno is None or end_lineno is None or col is None or end_col is None:
            return ''
        if lineno == end_lineno:
            return src_lines[lineno - 1][col:end_col]
        parts = [src_lines[lineno - 1][col:]]
        parts.extend(src_lines[lineno:end_lineno - 1])
        parts.append(src_lines[end_lineno - 1][:end_col])
        return ''.join(parts)

    def func_tail(call):
        f = call.func
        if isinstance(f, ast.Name):
            return f.id
        if isinstance(f, ast.Attribute):
            return f.attr
        return source(f).split('.')[-1]

    def func_full(call):
        f = call.func
        if isinstance(f, ast.Name):
            return f.id
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            return f'{f.value.id}.{f.attr}'
        return source(f)
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    own_cache = {}
    assign_index = {}
    loop_index = {}

    def own_nodes(scope):
        sid = id(scope)
        if sid not in own_cache:
            todo, out = list(ast.iter_child_nodes(scope)), []
            while todo:
                node = todo.pop()
                out.append(node)
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                    todo.extend(ast.iter_child_nodes(node))
            own_cache[sid] = out
            amap, lmap = {}, {}
            for node in out:
                if isinstance(node, ast.Assign):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            amap.setdefault(t.id, []).append(node)
                elif isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.target, ast.Name):
                    lmap.setdefault(node.target.id, []).append(node)
            assign_index[sid] = amap
            loop_index[sid] = lmap
        return own_cache[sid]

    def scope_assigns(scope, name):
        own_nodes(scope)
        return assign_index[id(scope)].get(name, ())

    def scope_loops(scope, name):
        own_nodes(scope)
        return loop_index[id(scope)].get(name, ())

    def enclosing(node):
        while node in parents and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            node = parents[node]
        return node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else tree

    def scopes_of(node):
        found, scope = [], enclosing(node)
        while True:
            found.append(scope)
            if scope is tree:
                return found
            scope = enclosing(parents[scope]) if scope in parents else tree

    def values_of(expr, at, depth=0):
        """Strings an expression can hold: literal, parameter default, loop item, or local assign."""
        if depth > 4:
            return []
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [expr.value]
        if isinstance(expr, ast.JoinedStr):
            return [''.join(v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else ' X '
                            for v in expr.values)]
        if isinstance(expr, ast.Subscript):
            return [w.value for w in name_words(expr, at, depth + 1)]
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
        for scope in scopes_of(at):
            for n in scope_assigns(scope, expr.id):
                if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                    found.append(n.value.value)
                elif isinstance(n.value, ast.JoinedStr):
                    found += values_of(n.value, n, depth + 1)
        return found

    machine = []
    defs = {}
    func_nodes = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[node.name] = source(node)
            func_nodes[node.name] = node
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    defs[target.id] = source(node)
        if isinstance(node, ast.Call) and func_tail(node) == 'which' and node.args and \
                any(NAMES.match(v) for v in values_of(node.args[0], node)):
            machine.append(f'line {node.lineno}: {source(node)[:80]}')
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and \
                re.fullmatch(r'/usr/(local/)?bin/' + TOOL, node.value):
            machine.append(f'line {node.lineno}: {node.value}')

    def mutates_environ(node):
        if isinstance(node, ast.Assign):
            return any(isinstance(t, ast.Subscript) and source(t.value) == 'os.environ' for t in node.targets)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            func = source(node.value.func)
            return func in ('os.environ.update', 'os.environ.setdefault', 'os.putenv')
        return False
    module_first = any(mutates_environ(node) and FIRST.search(source(node)) for node in tree.body)

    def env_expr_first(expr, call):
        value = source(expr)
        if FIRST.search(value):
            return True
        called = {source(n.func).split('.')[-1] for n in ast.walk(expr) if isinstance(n, ast.Call)}
        if any(name in defs and FIRST.search(defs[name]) for name in called):
            return True
        names = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name)}
        given = set(re.findall(r'PATH=(\w+)', value))
        for scope in scopes_of(call):
            for node in ast.walk(scope):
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
                    return True
        return False

    def env_first(call, pos_env=None):
        keyword = next((k for k in call.keywords if k.arg == 'env'), None)
        if keyword is not None:
            return env_expr_first(keyword.value, call)
        if pos_env is not None:
            return env_expr_first(pos_env, call)
        return module_first

    wrapper_names = {t.id for node in ast.walk(tree) if isinstance(node, ast.Assign) and WRAPPED.search(source(node.value))
                     for t in node.targets if isinstance(t, ast.Name)}
    wrapper_dirs = {t.id for node in ast.walk(tree) if isinstance(node, ast.Assign) and
                    re.search(r"""['"][^'"]*tools/toolroot-bin['"]\s*$""", source(node.value))
                    for t in node.targets if isinstance(t, ast.Name)}

    def is_wrapped_expr(expr):
        if expr is None:
            return False
        if isinstance(expr, ast.Call) and source(expr.func) == 'str' and expr.args:
            return is_wrapped_expr(expr.args[0])
        if isinstance(expr, ast.Name) and expr.id in wrapper_names:
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div) and \
                isinstance(expr.left, ast.Name) and expr.left.id in wrapper_dirs and \
                isinstance(expr.right, ast.Constant) and isinstance(expr.right.value, str) and \
                WRAPPED.search('toolroot-bin/' + expr.right.value):
            return True
        return bool(WRAPPED.search(source(expr)))

    def literal_words(value):
        return [e for e in ast.walk(value) if isinstance(e, ast.Constant) and isinstance(e.value, str)]

    def argv_like(expr):
        return isinstance(expr, (ast.Name, ast.List, ast.Tuple, ast.Starred, ast.Subscript, ast.Call)) or \
            (isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add) and argv_like(expr.left) and argv_like(expr.right))

    def name_words(expr, at, depth=0):
        if depth > 4 or expr is None:
            return []
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [expr]
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return name_words(expr.left, at, depth) + name_words(expr.right, at, depth)
        if isinstance(expr, ast.Starred):
            return name_words(expr.value, at, depth)
        if isinstance(expr, (ast.List, ast.Tuple)):
            out = []
            for e in expr.elts:
                if isinstance(e, ast.Constant) and isinstance(e.value, str):
                    out.append(e)
                else:
                    out += name_words(e, at, depth + 1)
            return out
        if isinstance(expr, ast.Call):
            fname = source(expr.func).split('.')[-1]
            if fname in func_nodes:
                fn = func_nodes[fname]
                out = []
                for n in own_nodes(fn):
                    if isinstance(n, ast.Return) and n.value is not None:
                        out += name_words(n.value, n, depth + 1)
                return out
            return []
        if isinstance(expr, ast.Subscript):
            # CMDS['c'] or cmd[0]: walk values of the container assigned in enclosing scopes.
            if isinstance(expr.value, ast.Name):
                found = []
                for scope in scopes_of(at):
                    for node in scope_assigns(scope, expr.value.id):
                        if isinstance(node.value, ast.Dict):
                            for v in node.value.values:
                                found += name_words(v, node, depth + 1)
                        elif isinstance(node.value, (ast.List, ast.Tuple)):
                            found += literal_words(node.value)
                        else:
                            found += name_words(node.value, node, depth + 1)
                return found
            return []
        if not isinstance(expr, ast.Name):
            return []
        found = []
        for scope in scopes_of(at):
            for node in scope_assigns(scope, expr.id):
                value = node.value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    found.append(value)
                elif isinstance(value, (ast.Name, ast.Call, ast.Subscript)):
                    found += name_words(value, node, depth + 1)
                elif argv_like(value):
                    found += literal_words(value)
            for node in scope_loops(scope, expr.id):
                over = node.iter
                found += literal_words(over) if isinstance(over, (ast.List, ast.Tuple)) else \
                    name_words(over, node, depth + 1) if isinstance(over, (ast.Name, ast.Call, ast.Subscript)) else []
        return found

    def assigned_from_ocmd(expr, at):
        """True when expr is a variable populated by shlex.split(...) on a .o.cmd file."""
        if not isinstance(expr, ast.Name):
            return False
        scope_src = source(enclosing(at))
        return '.o.cmd' in scope_src and 'shlex.split' in scope_src

    SUBPROC_LAUNCHERS = ('run', 'Popen', 'call', 'check_call', 'check_output')
    EXEC_V = ('execv', 'execve', 'execvp', 'execvpe')
    EXEC_L = ('execl', 'execle', 'execlp', 'execlpe')
    SPAWN = ('posix_spawn', 'posix_spawnp')
    SHELL_LAUNCHERS = ('system', 'popen')
    ALL_LAUNCHERS = SUBPROC_LAUNCHERS + EXEC_V + EXEC_L + SPAWN + SHELL_LAUNCHERS

    def launches(call):
        tail = func_tail(call)
        return tail in ALL_LAUNCHERS or (func_full(call) in defs and 'subprocess.' in defs[func_full(call)])

    def is_shell_true(call):
        kw = next((k for k in call.keywords if k.arg == 'shell'), None)
        return kw is not None and isinstance(kw.value, ast.Constant) and kw.value.value is True

    # Each entry in `calls`: (call_node, kind, inline_selected, pos_env_expr)
    # kind in ('compiler', 'binutil', 'wrapped')
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        tail = func_tail(node)
        first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == 'args'), None)

        # 1) os.system / os.popen / subprocess(..., shell=True)
        if tail in SHELL_LAUNCHERS or (launches(node) and is_shell_true(node)):
            if first is not None:
                for val in values_of(first, node):
                    comp, sel, kind = shell_string_compiles(val)
                    if comp:
                        calls.append((node, kind, sel, None))
                        break
            continue

        # 2) os.exec* / os.posix_spawn*
        if tail in EXEC_V or tail in EXEC_L or tail in SPAWN:
            pos_env = None
            if tail in ('execve', 'execvpe', 'posix_spawn', 'posix_spawnp') and len(node.args) >= 3:
                pos_env = node.args[2]
            elif tail in ('execle', 'execlpe') and len(node.args) >= 3:
                pos_env = node.args[-1]
            words = name_words(first, node)
            if tail in EXEC_V + SPAWN and len(node.args) >= 2:
                words += name_words(node.args[1], node)
            elif tail in EXEC_L and len(node.args) >= 2:
                for a in node.args[1:]:
                    words += name_words(a, node)
            matched_tools = [w.value for w in words if NAMES.match(w.value)]
            if matched_tools:
                kind = 'binutil' if all(BINUTIL_NAMES.match(t) for t in matched_tools) else 'compiler'
                calls.append((node, kind, False, pos_env))
            elif first is not None and WRAPPED.search(source(first)):
                calls.append((node, 'wrapped', True, pos_env))
            continue

        # 3) ['sh'|'/bin/sh'|'bash', '-c', <script>, ...]
        if launches(node) and isinstance(first, (ast.List, ast.Tuple)) and len(first.elts) >= 3:
            e0 = first.elts[0]
            e1 = first.elts[1]
            if isinstance(e0, ast.Constant) and e0.value in ('sh', '/bin/sh', 'bash', '/bin/bash') and \
                    isinstance(e1, ast.Constant) and e1.value == '-c':
                for val in values_of(first.elts[2], node):
                    comp, sel, kind = shell_string_compiles(val)
                    if comp:
                        calls.append((node, kind, sel, None))
                        break
                continue

        # 4) Dynamic .o.cmd compiler replay (e.g. tests/way-hook/compare-off.py)
        if tail in SUBPROC_LAUNCHERS and assigned_from_ocmd(first, node):
            calls.append((node, 'compiler', False, None))
            continue

        # 5) Standard list/tuple argv or helper call (including args= kwarg, helper-returned argv, dict lookup)
        listed = [first] if first is not None and (
            isinstance(first, (ast.List, ast.Tuple)) or
            (isinstance(first, ast.BinOp) and (isinstance(first.left, (ast.List, ast.Tuple)) or
                                               isinstance(first.right, (ast.List, ast.Tuple))))
        ) else []
        words = [e for a in listed for e in ast.walk(a) if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        if first is not None and launches(node):
            words += name_words(first, node)
        named = isinstance(first, ast.Constant) and isinstance(first.value, str) and NAMES.match(first.value)
        head = listed[0].elts[0] if listed and isinstance(listed[0], (ast.List, ast.Tuple)) and listed[0].elts else None
        matched_tools = [w.value for w in words if NAMES.match(w.value)]
        if named:
            matched_tools.append(first.value)
        if listed and is_wrapped_expr(head):
            calls.append((node, 'wrapped', True, None))
        elif matched_tools:
            kind = 'binutil' if all(BINUTIL_NAMES.match(t) for t in matched_tools) else 'compiler'
            calls.append((node, kind, False, None))
        elif listed and WRAPPED.search(source(listed[0])):
            calls.append((node, 'wrapped', True, None))

    binutil_helpers = {name for name, body in defs.items() if TOOLROOT_BINUTIL_SEL.search(body)}
    for _ in range(2):
        binutil_helpers |= {
            name for name, body in defs.items()
            if any(re.search(r'\b' + re.escape(h) + r'\s*\(', body) for h in binutil_helpers)
        }
    binutil_vars = {
        t.id for node in ast.walk(tree) if isinstance(node, ast.Assign) and
        (TOOLROOT_BINUTIL_SEL.search(source(node.value)) or
         any(re.search(r'\b' + re.escape(h) + r'\s*\(', source(node.value)) for h in binutil_helpers))
        for target in node.targets
        for t in (target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target])
        if isinstance(t, ast.Name)
    }

    selected, unselected_compiler, unselected_binutil = 0, [], []
    for call, kind, inline_sel, pos_env in calls:
        first = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == 'args'), None)
        args_src = source(first) if first is not None else ''
        helper = func_tail(call)
        whole = source(call)
        # WL_HOST_LINK is refused by every wrapper (docs/DECISIONS.md, decision 22): a call that sets
        # it is a compile that cannot succeed, and the route it once asked for is gone, whatever
        # PATH the call has.
        if host_link_settings(call) and not host_link_refusal_test:
            unselected_compiler.append(f'line {call.lineno}: WL_HOST_LINK, refused since decision 22')
            continue
        if kind == 'wrapped' or inline_sel:
            selected += 1
            continue
        if kind == 'binutil':
            # tools/toolroot-bin does NOT wrap readelf/objdump/objcopy/nm/strip: only a tool-root
            # binutil helper (toolroot-select.sh / x86_64-linux-gnu-<tool> / root_binutil) selects it.
            if TOOLROOT_BINUTIL_SEL.search(whole) or helper in binutil_helpers or \
                    (first is not None and any(isinstance(n, ast.Name) and n.id in binutil_vars
                                               for n in ast.walk(first))):
                selected += 1
            else:
                unselected_binutil.append(f'line {call.lineno} (binutil)')
            continue
        if WRAPPED.search(args_src) or env_first(call, pos_env) or (helper in defs and FIRST.search(defs[helper])) or \
                (first is not None and any(isinstance(n, ast.Name) and n.id in wrapper_names for n in ast.walk(first))):
            selected += 1
        elif helper in defs and 'env=' in defs[helper]:
            lam = defs[helper]
            scope_text = source(enclosing(call))
            good = bool(FIRST.search(scope_text) and 'env=env' in lam)
            selected += good
            if not good:
                unselected_compiler.append(f'line {call.lineno}')
        else:
            unselected_compiler.append(f'line {call.lineno}')

    host_link = [] if host_link_refusal_test else \
        [f'line {n}: sets WL_HOST_LINK, refused since decision 22' for n in host_link_settings(tree)]
    compiles = bool(calls) or bool(machine) or bool(host_link)
    callees = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == 'args'), None)
            if isinstance(first, (ast.List, ast.Tuple)):
                items = first.elts
                words = [e.value if isinstance(e, ast.Constant) else source(e) for e in items]
                if 'make' in words:
                    rest = words[words.index('make') + 1:]
                    c_dir = f_file = None
                    j = 0
                    while j < len(rest):
                        tok = rest[j]
                        if tok == '-C' and j + 1 < len(rest):
                            raw = rest[j + 1]
                            m = re.search(r"/\s*['\"]([\w/.-]+)['\"]", raw)
                            c_dir = m[1] if m else (raw if re.fullmatch(r'[\w/.-]+', raw) else '?')
                            j += 2
                            continue
                        if tok == '-f' and j + 1 < len(rest):
                            raw = rest[j + 1]
                            m = re.search(r"/\s*['\"]([\w/.-]+)['\"]", raw)
                            f_file = m[1] if m else (raw if re.fullmatch(r'[\w/.-]+', raw) else '?')
                            j += 2
                            continue
                        j += 1
                    if c_dir and f_file and '?' not in (c_dir, f_file):
                        callees.append('@' + posixpath.normpath(f'{c_dir}/{f_file}'))
                    elif c_dir:
                        callees.append('@' + c_dir)
                    elif f_file:
                        callees.append('@' + f_file)
    findings = machine + host_link + unselected_compiler + ['~' + u for u in unselected_binutil] + callees
    return compiles, compiles and not machine and not host_link and selected == len(calls), findings


def judge(name, text):
    """(compiles, selects, callees) of one entry point's text."""
    code = code_of(text)
    if name.endswith('.py'):
        compiles, selects, findings = py_judge(text, name in HOST_LINK_REFUSAL_TESTS)
        return compiles, selects, [f if f.startswith(('@', '~')) else '!' + f for f in findings]
    host_link = HOST_LINK_SH.search(code)
    if host_link and name not in HOST_LINK_REFUSAL_TESTS:
        line = code.count('\n', 0, host_link.start()) + 1
        return True, False, [f'!line {line}: sets WL_HOST_LINK, refused since decision 22']
    if name.endswith(('Makefile', '.mk')):
        first_var = MK_VAR_CC.search(code)
        first_rec = MK_RECIPE_CC.search(code)
        first = first_var if (first_var and (not first_rec or first_var.start() < first_rec.start())) else first_rec
        # Implicit-rule Makefile: sets CFLAGS/CXXFLAGS/LDFLAGS with a target rule and no recipes.
        implicit = bool(not first and re.search(r'^\s*(?:CFLAGS|CXXFLAGS|LDFLAGS|CPPFLAGS)\s*[:+?]?=', code, re.M) and
                        re.search(r'^[A-Za-z0-9_./-]+\s*:\s*\S+', code, re.M) and '\n\t' not in code)
        include = re.search(r'^include\s+\S*compat/compilers\.mk\s*$', code, re.M)
        if not first and not implicit:
            return False, False, []
        if not include:
            return True, False, []
        if first and include.start() >= first.start():
            return True, False, []
        # An unconditional override of CC/AR/RUSTC/... after including compilers.mk defeats it.
        if MK_OVERRIDE_CC.search(code, include.end()):
            return True, False, ['!overrides compiler after compilers.mk']
        if first_rec:
            return True, False, ['!bare compiler command in Make recipe']
        return True, True, []

    first_comp = SH_COMPILER_CALL.search(code)
    first_binu = SH_BINUTIL_CALL.search(code)
    wrapper = SH_WRAPPER_CALL.search(code)
    bwrapper = SH_BINUTIL_WRAPPER.search(code)
    machine = SH_MACHINE.search(code)
    selected = SELECT.search(code)
    selected_tr = SELECT_TOOLROOT.search(code)

    # Embedded Python here-docs: judge their Python body too.
    py_compiles = False
    py_unselected = False
    for m in PY_HEREDOC.finditer(text):
        body = m.group(3)
        try:
            pc, ps, pf = py_judge(body)
        except SyntaxError:
            continue
        if name not in HOST_LINK_REFUSAL_TESTS and any('sets WL_HOST_LINK' in f for f in pf):
            line = text.count('\n', 0, m.start()) + 1
            return True, False, [f'!line {line}: a here-doc sets WL_HOST_LINK, refused since decision 22']
        if pc:
            py_compiles = True
            if not ps and not (selected and selected.start() < m.start()):
                py_unselected = True

    comp_ok = first_comp is None or bool(selected and selected.start() < first_comp.start())
    binu_ok = first_binu is None or bool(
        (selected and selected.start() < first_binu.start()) or
        (selected_tr and selected_tr.start() < first_binu.start() and bwrapper is not None)
    )
    selects = not machine and not py_unselected and comp_ok and binu_ok
    compiles = bool(first_comp or first_binu or wrapper or bwrapper or machine or py_compiles)

    extra = []
    if not binu_ok and comp_ok and not machine and not py_unselected:
        extra.append('~bare binutil call')

    callees = []
    for m in SH_MAKE_LINE.finditer(code):
        line_start = code.rfind('\n', 0, m.start()) + 1
        prefix = code[line_start:m.start()]
        if prefix.count('"') % 2 == 1 or prefix.count("'") % 2 == 1:
            continue
        callee = parse_make_callee(m.group(1))
        if callee:
            callees.append(callee)
        elif not compiles:
            # Bare `make` without -C/-f: check if preceded by `cd DIR &&` on the same line.
            cdm = SH_CD_MAKE.search(code[line_start:m.end()])
            if cdm:
                callees.append(_clean_path(cdm.group(1)))
            else:
                callees.append('?')
    for m in SH_SCRIPT_BUILD.finditer(code):
        callees.append(_clean_path(m.group(1)))
    return compiles, selects and (compiles or bool(selected) or not callees), extra + callees


def callee_selects(callee, verdicts):
    """A builder another entry point starts: a recipe file, or a folder make runs (its Makefile)."""
    if callee in GUEST:
        return None
    for name in (callee, f'{callee}/Makefile'):
        if name in verdicts:
            compiles, selects, _ = verdicts[name]
            return selects or not compiles
    return None


def classify(names, verdicts):
    """One row per entry point that compiles or starts a builder: (name, selects, kind, note),
    and the defects found."""
    rows, wrong = [], []
    for name in names:
        compiles, selects, callees = verdicts[name]
        findings = [c[1:] for c in callees if c.startswith('!')]
        binutil_findings = [c[1:] for c in callees if c.startswith('~')]
        callees = list(CALLEES.get(name, [c[1:] if c.startswith('@') else c for c in callees
                                          if not c.startswith(('!', '~'))]))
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
                all_f = findings + binutil_findings
                wrong.append(f'{name}: compiles without the selected tool root' +
                             (f' ({", ".join(all_f[:4])})' if all_f else ''))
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
    # Verify real tracked misses from BLOCK-7 are now in the table as normal selected entries.
    by_name = {r[0]: r for r in rows}
    for graduated in ('tests/way-hook/compare-off.py', 'tests/way-engine/run.sh', 'tests/way-linkpolicy/cases.py'):
        row = by_name.get(graduated)
        check(f'{graduated} is in the table as a normal selected entry',
              row is not None and row[1] is True and row[2] == 'yes', str(row))
    for broker_caller in ('tests/way-image/ai_product_check_test.py', 'tests/way-agentic/host.sh',
                          'tests/way-linkpolicy/run.sh'):
        note = by_name.get(broker_caller, ('', False, '', ''))[3]
        check(f'{broker_caller} records services/broker/Makefile',
              'services/broker/Makefile' in note, note)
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
        ('bare cc/rustc/cargo/triplet/binutils without flags are found', 'WL=/repo\ncc hello.c\n', (True, False)),
        ('bare rustc hello.rs without env.sh is found', 'WL=/repo\nrustc hello.rs\n', (True, False)),
        ('bare cargo build --offline without env.sh is found', 'WL=/repo\ncargo build --offline\n', (True, False)),
        ('bare x86_64-linux-gnu-gcc without env.sh is found', 'WL=/repo\nx86_64-linux-gnu-gcc -o x x.c\n', (True, False)),
        ('bare g++/ld/as without env.sh is found', 'WL=/repo\ng++ -o x x.cpp\n', (True, False)),
        ('bare objdump without env.sh or toolroot-select is found', 'WL=/repo\nobjdump -d mod.ko\n', (True, False)),
        ('objdump via toolroot-select.sh + toolroot_program is accepted',
         'WL=/repo\n. "$WL/tools/toolroot-select.sh"\nOBJDUMP=$(toolroot_program usr/bin/x86_64-linux-gnu-objdump objdump)\n',
         (True, True)),
        ('shell here-doc compiling without env.sh is found', "WL=/repo\nsh <<'EOF'\ncc hello.c\nEOF\n", (True, False)),
        ('embedded python3 here-doc compiling without env.sh is found',
         "WL=/repo\npython3 - <<'EOF'\nimport subprocess\nsubprocess.run(['cc', '-o', 'x', 'x.c'])\nEOF\n",
         (True, False)),
        ('echo piped to sh compiling without env.sh is found', 'WL=/repo\necho "cc -o x x.c" | sh\n', (True, False)),
        ('env VAR=val cc without env.sh is found', 'WL=/repo\nenv CFLAGS=-O2 cc -o x x.c\n', (True, False)),
        ('command cc without env.sh is found', 'WL=/repo\ncommand cc -o x x.c\n', (True, False)),
        ('WL_HOST_LINK=1 before a selected cc is found (refused since decision 22)',
         'WL=/repo\n. "$WL/env.sh"\nWL_HOST_LINK=1 cc -o x x.c\n', (True, False)),
        ('export WL_HOST_LINK in a shell entry point that compiles nothing is found',
         'WL=/repo\nexport WL_HOST_LINK=1\nsh "$WL/tests/x/run.sh"\n', (True, False)),
        ('env WL_HOST_LINK=1 after env.sh is found', 'WL=/repo\n. "$WL/env.sh"\nenv WL_HOST_LINK=1 gcc x.c\n',
         (True, False)),
        ('${WL_HOST_LINK:=1} is found', 'WL=/repo\n. "$WL/env.sh"\n: "${WL_HOST_LINK:=1}"\ncc x.c\n', (True, False)),
        ('WL_HOST_LINK in a python here-doc after env.sh is found',
         "WL=/repo\n. \"$WL/env.sh\"\npython3 - <<'EOF'\nimport os\nos.environ['WL_HOST_LINK'] = '1'\nEOF\n",
         (True, False)),
        ('unsetting WL_HOST_LINK (env -u, unset, a test of it) is not a finding',
         'WL=/repo\n. "$WL/env.sh"\nunset WL_HOST_LINK\n[ -z "${WL_HOST_LINK:-}" ]\n'
         'env -u WL_HOST_LINK make -C services\ncc -o x x.c\n', (True, True)),
        ('a comment or a message naming WL_HOST_LINK=1 is not a finding',
         'WL=/repo\n# WL_HOST_LINK=1 is refused\necho "WL_HOST_LINK=1 is refused"\n', (False, True)),
    )
    for label, text, want in shell:
        check(label, judge('x.sh', text)[:2] == want, str(judge('x.sh', text)))
    toolroot_binutil_py = (
        'import os, subprocess, toolroot_select\n'
        'def binutil(name):\n'
        '    p = toolroot_select.program(f"usr/bin/x86_64-linux-gnu-{name}", name)\n'
        '    return p, os.environ\n'
        'def output(*args):\n'
        '    p, env = binutil(args[0])\n'
        '    return subprocess.check_output([p, *args[1:]], env=env)\n'
        'output("objdump", "-t", "x.o")\n'
        'objcopy, env = binutil("objcopy")\n'
        'subprocess.run([objcopy, "--dump-section", ".text=t", "x.o"], env=env)\n'
    )
    check('toolroot_select.program() + binutil()/output() is accepted as selected',
          judge('x.py', toolroot_binutil_py)[:2] == (True, True), str(judge('x.py', toolroot_binutil_py)))
    check('cd services && make all records services as callee',
          'services' in judge('x.sh', 'cd services && make all\n')[2],
          str(judge('x.sh', 'cd services && make all\n')))
    check('make -C services -f broker/Makefile records services/broker/Makefile',
          'services/broker/Makefile' in judge('x.sh', 'make -C services -f broker/Makefile way-ask\n')[2],
          str(judge('x.sh', 'make -C services -f broker/Makefile way-ask\n')))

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
        ('a call that sets WL_HOST_LINK is found (refused since decision 22)',
         "import os, subprocess\nenv = dict(os.environ, PATH=f\"{ROOT / 'tools/toolroot-bin'}:x\")\n"
         "subprocess.run(['cc', 'x.c'], env=dict(env, WL_HOST_LINK='1'))\n", (True, False)),
        ('a call that sets WL_HOST_LINK with the wrappers first on its own PATH is found too',
         "import os, subprocess\n"
         "subprocess.run(['cc', 'x.c'], env=dict(os.environ, WL_HOST_LINK='1', "
         "PATH=f\"{ROOT / 'tools/toolroot-bin'}:x\"))\n", (True, False)),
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
        # BLOCK-7 launch classes:
        ('shell=True string compiling without env is found',
         "import subprocess\nsubprocess.run('cc -o x x.c', shell=True)\n", (True, False)),
        ('Popen shell=True string compiling without env is found',
         "import subprocess\nsubprocess.Popen('gcc -static x.c', shell=True)\n", (True, False)),
        ('sh -c compiling without env.sh is found',
         "import subprocess\nsubprocess.run(['sh', '-c', 'cc -o x x.c'])\n", (True, False)),
        ('os.system compiling without env is found',
         "import os\nos.system('cc -o x x.c')\n", (True, False)),
        ('os.execvp with variable prog is found',
         "import os\nprog = 'cc'\nos.execvp(prog, [prog, 'x.c'])\n", (True, False)),
        ('os.execvp with subscript cmd[0] is found',
         "import os\ncmd = ['cc', 'x.c']\nos.execvp(cmd[0], cmd)\n", (True, False)),
        ('os.execvpe with os.environ is found',
         "import os\ncmd = ['cc', 'x.c']\nos.execvpe(cmd[0], cmd, os.environ)\n", (True, False)),
        ('helper-returned argv passed directly is found',
         "import subprocess\ndef make_cmd(src):\n    return ['cc', '-O2', '-o', 'x', src]\n"
         "subprocess.run(make_cmd('x.c'))\n", (True, False)),
        ('helper-returned argv stored in variable is found',
         "import subprocess\ndef make_cmd(src):\n    return ['cc', '-O2', '-o', 'x', src]\n"
         "cmd = make_cmd('x.c')\nsubprocess.run(cmd)\n", (True, False)),
        ('subprocess.run(args=...) kwarg is found',
         "import subprocess\nsubprocess.run(args=['cc', 'x.c'])\n", (True, False)),
        ('dict lookup argv is found',
         "import subprocess\nCMDS = {'c': ['cc', '-o', 'x', 'x.c']}\nsubprocess.run(CMDS['c'])\n", (True, False)),
        ('bare readelf with only toolroot-bin on PATH is NOT selected',
         "import os, subprocess\nos.environ['PATH'] = os.pathsep.join(['/r/tools/toolroot-bin', '/usr/bin'])\n"
         "subprocess.run(['readelf', '-n', 'x'])\n", (True, False)),
    )
    host_link_python = (
        ('an environment bound earlier with WL_HOST_LINK (keyword) is found',
         "import os, subprocess\nhost_env = dict(os.environ, WL_HOST_LINK='1', "
         "PATH=f\"{ROOT / 'tools/toolroot-bin'}:x\")\nsubprocess.run(['cc', 'x.c'], env=host_env)\n"),
        ('os.environ[\'WL_HOST_LINK\'] = ... is found',
         "import os, subprocess\nos.environ['WL_HOST_LINK'] = '1'\n"),
        ('os.environ.setdefault / os.putenv of WL_HOST_LINK are found',
         "import os\nos.environ.setdefault('WL_HOST_LINK', '1')\nos.putenv('WL_HOST_LINK', '1')\n"),
        ('a dict literal or update with WL_HOST_LINK is found',
         "import os\nenv = dict(os.environ)\nenv.update({'WL_HOST_LINK': '1'})\n"),
        ('an env argv word WL_HOST_LINK=1 is found',
         "import subprocess\nsubprocess.run(['env', 'WL_HOST_LINK=1', str(ROOT / 'tools/toolroot-bin/cc'), 'x.c'])\n"),
        ('a shell string assigning WL_HOST_LINK is found',
         "import subprocess\nsubprocess.run('WL_HOST_LINK=1 make -C services', shell=True)\n"),
    )
    for label, text in host_link_python:
        got = py_judge(text)
        check(label, got[:2] == (True, False) and any('sets WL_HOST_LINK' in f for f in got[2]), str(got))
        got = judge('x.py', text)
        check(f'{label} (judged as an entry point)', got[:2] == (True, False), str(got))
    for label, text, want in (
            ('unsetting WL_HOST_LINK in Python (pop, del, env -u) is not a finding',
             "import os, subprocess\nenv = dict(os.environ)\nenv.pop('WL_HOST_LINK', None)\n"
             "del os.environ['WL_HOST_LINK']\nsubprocess.run(['env', '-u', 'WL_HOST_LINK', "
             "str(ROOT / 'tools/toolroot-bin/cc'), 'x.c'])\n", (True, True)),
            ('a docstring naming WL_HOST_LINK=1 is not a finding',
             "def f():\n    \"\"\"WL_HOST_LINK=1 is refused since decision 22.\"\"\"\n", (False, False)),
    ):
        got = py_judge(text)
        check(label, got[:2] == want and not any('WL_HOST_LINK' in f for f in got[2]), str(got))
    for label, text, want in python:
        got = py_judge(text)[:2]
        check(label, got == want, str(got))
    host_link_proof = ("import os, subprocess\n"
                       "subprocess.run(['cc', 'x.c'], env=dict(os.environ, WL_HOST_LINK='1', "
                       "PATH=f\"{ROOT / 'tools/toolroot-bin'}:x\"))\n")
    got = py_judge(host_link_proof, host_link_refusal_test=True)[:2]
    check('in the wrappers\' own refusal test a WL_HOST_LINK call with the wrappers first is a selection',
          got == (True, True), str(got))
    check('only the wrappers\' own test is a WL_HOST_LINK refusal test',
          HOST_LINK_REFUSAL_TESTS == {'tests/way-tools/toolroot_test.py'}, str(HOST_LINK_REFUSAL_TESTS))

    make_controls = (
        ('a Makefile without services/compat/compilers.mk is found', 'CC ?= cc\nall:\n\t$(CC) -o x x.c\n', (True, False)),
        ('a Makefile with bare cc in recipe is found', 'all:\n\tcc -o x x.c\n', (True, False)),
        ('a Makefile with ${CC} curly-brace syntax without compilers.mk is found', 'all:\n\t${CC} -o x x.c\n', (True, False)),
        ('a Makefile with $(OBJCOPY) without compilers.mk is found', 'all:\n\t$(OBJCOPY) -O binary a b\n', (True, False)),
        ('a Makefile relying on implicit C rules without compilers.mk is found', 'CFLAGS = -O2\nall: hello\n', (True, False)),
        ('a Makefile overriding CC = cc after include compilers.mk is found',
         'include compat/compilers.mk\nCC = cc\nall:\n\t$(CC) -o x x.c\n', (True, False)),
        ('a Makefile with include compilers.mk and CC ?= cc is accepted',
         'include compat/compilers.mk\nCC ?= cc\nall:\n\t$(CC) -o x x.c\n', (True, True)),
        ('a Makefile exporting WL_HOST_LINK is found',
         'include compat/compilers.mk\nexport WL_HOST_LINK := 1\nall:\n\t$(CC) -o x x.c\n', (True, False)),
        ('a Makefile recipe setting WL_HOST_LINK is found',
         'include compat/compilers.mk\nall:\n\tWL_HOST_LINK=1 $(CC) -o x x.c\n', (True, False)),
        ('a Makefile override of WL_HOST_LINK is found',
         'include compat/compilers.mk\noverride WL_HOST_LINK = 1\nall:\n\t$(CC) -o x x.c\n', (True, False)),
    )
    for label, text, want in make_controls:
        mk = judge('Makefile', text)
        check(label, mk[:2] == want, str(mk))


def machine_env(**extra):
    env = {'PATH': '/usr/bin:/bin', 'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C'}
    env.update(extra)
    return env


def dynamic_cases():
    """Authoritative trapped runtime checks: with a logging trap folder for compilers, linkers
    and binutils first on PATH and nothing else set, env.sh's cc resolves into the tool root,
    each services Makefile's first compiler command is the wrapper's, and the live static Rust
    build of services/auditlog links the tool root's libraries with 0 trap hits."""
    scratch_base = Path(os.environ.get('TMPDIR') or (ROOT / 'local/tmp'))
    scratch_base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix='compiler-select-', dir=scratch_base))
    trap = scratch / 'trap'
    trap.mkdir()
    trap_log = scratch / 'trap.log'
    for name in ('cc', 'gcc', 'g++', 'x86_64-linux-gnu-gcc', 'ld', 'ld.bfd', 'as', 'ar',
                 'rustc', 'cargo', 'readelf', 'objcopy', 'objdump', 'nm', 'strip'):
        t = trap / name
        t.write_text(f'#!/bin/sh\necho "{name} $*" >> {trap_log}\nexit 127\n', encoding='ascii')
        t.chmod(0o755)
    trapped_path = f'{trap}:/usr/bin:/bin'

    shown = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/env.sh"; command -v cc; cc --way-resolve', 'sh', str(ROOT)],
                           capture_output=True, text=True, env=machine_env(PATH=trapped_path), timeout=60)
    lines = shown.stdout.splitlines()
    root = (ROOT / 'local/toolroot-debian').resolve()
    check('with nothing set, env.sh puts the wrapper cc first',
          shown.returncode == 0 and lines[:1] == [str(ROOT / 'tools/toolroot-bin/cc')], shown.stdout + shown.stderr)
    check('the wrapper cc resolves into the Debian tool root',
          len(lines) > 1 and Path(lines[1]).resolve().is_relative_to(root), shown.stdout + shown.stderr)
    kernel = os.environ.get('WL_KERNEL_SRC', str(ROOT / 'linux'))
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
        done = subprocess.run(['make', '-n', '-B', '-k', *argv], cwd=ROOT, capture_output=True, text=True,
                              env=machine_env(PATH=trapped_path, TMPDIR=str(scratch)), timeout=120)
        commands = [line for line in done.stdout.splitlines() if wrapper.search(line) or machine.match(line)]
        check(f'{label}: with nothing set, the first compiler command is the tool root\'s wrapper',
              bool(commands) and wrapper.search(commands[0]) is not None,
              (commands[:1] or [done.stderr[-300:]])[0][:300])
    if have_kernel:
        built = scratch / 'auditlog-built'
        done = subprocess.run(['make', '-s', '-C', 'services/auditlog', f'OUT={built}', f'KERNEL_SRC={kernel}',
                               f'RUSTFLAGS=-C link-arg=-Wl,-Map={built}.map'], cwd=ROOT, capture_output=True,
                              text=True, env=machine_env(PATH=trapped_path, TMPDIR=str(scratch)), timeout=600)
        linked = Path(f'{built}.map').read_text(errors='replace') if Path(f'{built}.map').exists() else ''
        found = sorted(set(re.findall(r'[^\s(]*/lib(?:m-2\.41|mvec)\.a', linked)))
        check('a bare make of services/auditlog links the tool root\'s libm-2.41.a and libmvec.a',
              done.returncode == 0 and len(found) >= 2 and all(Path(f).resolve().is_relative_to(root) for f in found),
              f'{found} {done.stderr[-300:]}')
    else:
        print(f'compiler-select test: skipped the auditlog link: no kernel tree at {kernel} (WL_KERNEL_SRC)')
    agentic_out = scratch / 'agentic-san'
    agentic_done = subprocess.run(
        ['sh', 'services/agentic/build.sh', 'san'], cwd=ROOT, capture_output=True, text=True,
        env=machine_env(PATH=trapped_path, TMPDIR=str(scratch),
                        WL_AGENTIC_OUT=str(agentic_out), WL_AGENTIC_SCRATCH=str(scratch / 'agentic-tmp')),
        timeout=300,
    )
    check('services/agentic/build.sh san builds through the tool root without widening to the machine compiler',
          agentic_done.returncode == 0
          and "machine's compiler" not in agentic_done.stderr
          and (agentic_out / 'bin/way-agentic').is_file(),
          (agentic_done.stdout + agentic_done.stderr)[-400:])
    hits = trap_log.read_text().splitlines() if trap_log.exists() else []
    check('trapped runtime runs record 0 host compiler/linker/binutils trap hits', not hits, '; '.join(hits[:5]))
    subprocess.run(['rm', '-rf', '--', str(scratch)], check=False)


def main():
    out = sys.argv[sys.argv.index('--table') + 1] if '--table' in sys.argv else None
    static_cases(out)
    dynamic_cases()
    print(f'compiler-select test: {"FAIL (" + str(len(FAILED)) + ")" if FAILED else "PASS"}')
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
