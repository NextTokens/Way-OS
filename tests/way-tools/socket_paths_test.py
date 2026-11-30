#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""AF_UNIX sockets of the host tests work from a scratch root of any depth, and no new one is
bound or reached by an absolute path built from a checkout, scratch or TMPDIR folder.

A Unix socket's address holds at most 107 bytes. A test that binds or connects a socket at
<scratch>/.../sock fails with "AF_UNIX path too long" in any checkout deep enough (a clean VM's
checkout, nested regression scratch). The project's pattern: hold the socket's folder as a
descriptor that follows no link, check it is the verified private folder, fchdir to it, bind or
connect by the RELATIVE name, and restore the working folder (tools/egress-relay.py listen,
tools/instance/boot.sh's display sockets, tests/way-desktop/drive.py QMP).

  deep    from a scratch root of DEEP_BYTES (more than 120) bytes: tests/way-ask/serve_test.py
          (its listener, the real client and the hand-made one, on test builds made here) and the
          egress cases that bind or reach a socket of their own (tests/way-egress/host_test.py:
          a relay's client, the connector's bounds, a guest that never reads, the review's
          orders, which run in threads) all pass, their sockets' whole paths longer than 107 bytes.
  guard   the tracked tree: a Python bind, connect, connect_ex or sendto whose address is built
          from a folder (a temporary folder, an environment value, __file__, the working folder,
          a resolved or absolute path), followed through the names and the self.<attribute>s it is
          assigned from; a socket address in a QEMU, swtpm or socat argument written in Python
          ('unix:', 'UNIX-CONNECT:', 'unixio,path=', 'socket,...path=') built the same way; in
          shell, socat UNIX-*, nc -U, QEMU unix: and socket or unixio path= on a $variable; in C,
          a sun_path printed from "%s/...". Each such use is a finding unless ALLOWED names it
          with its reason (product paths whose fix is not local, reported); an entry that no longer
          matches fails too. The guard's own cases (CASES) show what it flags and what it leaves.
          Not seen: an address built in another function and passed in (a parameter), Rust, and
          C that copies a whole path into sun_path (strcpy, memcpy) from a variable.

Run: WL_TOOLS_TEST_SCRATCH=<folder> python3 -B tests/way-tools/socket_paths_test.py
       [--root <checkout>]   the guard and the deep cases on another checkout's files and tests
                             (to show what they say of an earlier version)
       [guard|deep]          only one part
"""
import ast
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', HERE / 'local/tmp/way-tools-test')) / 'socket-paths'
DEEP_BYTES = 160
SUN_PATH = 107
LIMITED = ['prlimit', '--core=1:1', 'timeout', '-k', '5']

# The tracked uses the guard finds that are not fixed here, by file and the line's text (stripped),
# and why. All are on the TPM emulator's socket or on the runtime folder of the product's IPC
# library, where the fix is not local to a test.
ALLOWED = {
    ('tools/run-vm.sh', 'set -- "$@" -chardev socket,id=chrtpm,path="$RUN/tpm/sock" \\'):
        'product: the small guest\'s TPM (WL_VM_TPM=1) under $WL/local/tmp/vm-<name>-<stamp>-<pid>; '
        'QEMU and swtpm would both have to start inside the TPM folder',
    ('tools/run-vm.sh', 'swtpm socket --tpm2 --tpmstate dir="$run/tpm" --ctrl type=unixio,path="$run/tpm/sock" --flags not-need-init &'):
        'product: the same TPM socket, swtpm\'s side',
    ('image/secureboot/boot.sh', '--ctrl "type=unixio,path=$run/tpm.sock" --flags not-need-init \\'):
        'product: the Secure Boot runs\' TPM; QEMU\'s side goes through tools/instance/boot.sh, whose '
        'closed rule takes -chardev path= only as an absolute path',
    ('image/secureboot/boot.sh', '-chardev "socket,id=waytpm,path=$run/tpm.sock" -tpmdev emulator,id=waytpm,chardev=waytpm \\'):
        'product: the same TPM socket, QEMU\'s side (tools/instance/boot.sh\'s closed rule)',
    ('tests/way-auditquote/secureboot-replay.py', "'type=unixio,path=' + str(emulator), '--flags', 'not-need-init',"):
        'guest suite: the Secure Boot TPM, as image/secureboot/boot.sh (QEMU\'s path= must be absolute)',
    ('tests/way-auditquote/secureboot-replay.py', "'-chardev', 'socket,id=waytpm,path=' + str(socket),"):
        'guest suite: QEMU\'s side of the same TPM socket (tools/instance/boot.sh\'s closed rule)',
    ('tests/way-release/permissive.py', "'type=unixio,path=' + str(socket), '--flags', 'not-need-init',"):
        'guest suite: the Secure Boot TPM, as image/secureboot/boot.sh (QEMU\'s path= must be absolute)',
    ('tests/way-release/permissive.py', "'-chardev', 'socket,id=waytpm,path=' + str(socket),"):
        'guest suite: QEMU\'s side of the same TPM socket (tools/instance/boot.sh\'s closed rule)',
    ('tests/way-tools/display_sockets_test.py', "'-chardev', f'socket,id=waytpm,path={absolute}/tpm.sock',"):
        'an argument boot.sh\'s closed rule is shown to accept; the stand-in QEMU never binds it',
    ('tests/way-interface/client/transport.c', 'int n = snprintf(addr->sun_path, sizeof addr->sun_path, "%s/%s.sock", dir, endpoint);'):
        'the product IPC library (services/compat/way_ipc.c) takes only an absolute WAY_RUNTIME_DIR '
        '(/run/way-w1 in the product) and binds <dir>/<name>.sock; its host suites set a scratch folder',
    ('tests/way-services/tools/t_raiser.c', 'snprintf(addr.sun_path, sizeof addr.sun_path, "%s/%s.sock",'):
        'the product IPC library\'s absolute WAY_RUNTIME_DIR, as transport.c',
    ('tests/way-services/unit/t_ipc.c', 'snprintf(addr.sun_path, sizeof addr.sun_path, "%s/%s",'):
        'the product IPC library\'s absolute WAY_RUNTIME_DIR, as transport.c',
    ('tests/way-services/unit/t_ipc.c', 'snprintf(addr.sun_path, sizeof addr.sun_path, "%s/%s.sock",'):
        'the product IPC library\'s absolute WAY_RUNTIME_DIR, as transport.c',
}

# ---- the guard ---------------------------------------------------------------------------------

SOCKET_CALLS = {'bind': 0, 'connect': 0, 'connect_ex': 0, 'sendto': 1}
FOLDER_CALLS = {'mkdtemp', 'mkstemp', 'gettempdir', 'TemporaryDirectory', 'resolve', 'absolute',
                'abspath', 'realpath', 'getcwd', 'cwd', 'home', 'expanduser', 'getenv'}
THROUGH_CALLS = {'str', 'Path', 'PurePath', 'PosixPath', 'fspath', 'fsencode', 'fsdecode', 'join',
                 'joinpath', 'with_name', 'with_suffix', 'format', 'encode', 'decode'}
ADDRESS_WORD = re.compile(r'(?:\bunix:|UNIX-[A-Z]+:|unixio,path=|\bsocket,(?:[^\s,]*,)*path=)$')


class Python:
    """The kinds of a Python file's socket addresses: 'folder' (an absolute path built from a
    folder), 'fixed' (an absolute literal), 'relative', 'abstract' or None (not known here)."""

    def __init__(self, tree):
        self.tree = tree
        self.parents = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node

    def enclosing(self, node, kinds):
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, kinds):
                return node
        return None

    def assigned(self, scope, target):
        """The values a name (or self.<attribute> when target is ('self', name)) is given in scope."""
        values = []
        for node in ast.walk(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    values += self.unpack(t, node.value, target)
            elif isinstance(node, ast.NamedExpr):
                values += self.unpack(node.target, node.value, target)
            elif isinstance(node, (ast.For, ast.comprehension)):
                values += [None] if self.names(node.target, target) else []
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                if self.names(node.optional_vars, target):
                    values.append(node.context_expr)
        return values

    def names(self, t, target):
        if isinstance(target, tuple):
            return isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and \
                t.value.id == target[0] and t.attr == target[1]
        if isinstance(t, ast.Name):
            return t.id == target
        if isinstance(t, (ast.Tuple, ast.List)):
            return any(self.names(e, target) for e in t.elts)
        if isinstance(t, ast.Starred):
            return self.names(t.value, target)
        return False

    def unpack(self, t, value, target):
        if isinstance(t, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(t.elts):
                return [v for e, val in zip(t.elts, value.elts) for v in self.unpack(e, val, target)]
            if isinstance(value, (ast.GeneratorExp, ast.ListComp)):
                return [value.elt] if any(self.names(e, target) for e in t.elts) else []
            return [None] if self.names(t, target) else []
        return [value] if value is not None and self.names(t, target) else []

    def kind(self, node, at, seen=frozenset()):
        if node is None or node in seen:
            return None
        seen = seen | {node}
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            text = node.value if isinstance(node.value, str) else node.value.decode('latin-1')
            if text.startswith('\0') or text.startswith('@'):
                return 'abstract'
            return 'fixed' if text.startswith('/') else 'relative'
        if isinstance(node, ast.JoinedStr):
            if not node.values:
                return 'relative'
            first = node.values[0]
            return self.kind(first.value if isinstance(first, ast.FormattedValue) else first, at, seen)
        if isinstance(node, ast.IfExp):
            return self.worst([self.kind(node.body, at, seen), self.kind(node.orelse, at, seen)])
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.Add, ast.Mod)):
            return self.kind(node.left, at, seen)
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ''
            if name in FOLDER_CALLS:
                return 'folder'
            if name == 'get' and isinstance(func, ast.Attribute) and self.environ(func.value):
                return 'folder'
            if name == 'basename':
                return 'relative'
            if name in THROUGH_CALLS:
                if isinstance(func, ast.Attribute) and name in ('joinpath', 'with_name', 'with_suffix', 'format',
                                                                'encode', 'decode'):
                    return self.kind(func.value, at, seen)
                return self.kind(node.args[0], at, seen) if node.args else None
            return None
        if isinstance(node, ast.Subscript):
            return 'folder' if self.environ(node.value) else None
        if isinstance(node, ast.Attribute):
            if node.attr in ('name', 'stem'):
                return 'relative'
            if node.attr in ('parent', 'parents'):
                return self.kind(node.value, at, seen)
            if isinstance(node.value, ast.Name) and node.value.id == 'self':
                cls = self.enclosing(at, ast.ClassDef)
                if cls is not None:
                    return self.worst([self.kind(v, v, seen) for v in self.assigned(cls, ('self', node.attr))])
            return None
        if isinstance(node, ast.Name):
            if node.id == '__file__':
                return 'folder'
            kinds = []
            function = self.enclosing(at, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            if function is not None:
                kinds = [self.kind(v, v, seen) for v in self.assigned(function, node.id)]
                arguments = function.args
                if node.id in [a.arg for a in arguments.args + arguments.kwonlyargs + arguments.posonlyargs]:
                    kinds.append(None)
            if not kinds:
                kinds = [self.kind(v, v, seen) for v in self.module_assigned(node.id)]
            return self.worst(kinds)
        return None

    def module_assigned(self, name):
        values = []
        for statement in self.tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            values += self.assigned(statement, name)
        return values

    @staticmethod
    def environ(node):
        return (isinstance(node, ast.Attribute) and node.attr == 'environ') or \
            (isinstance(node, ast.Name) and node.id == 'environ')

    @staticmethod
    def worst(kinds):
        for kind in ('folder', None, 'fixed', 'relative', 'abstract'):
            if kind in kinds:
                return kind
        return None

    def findings(self):
        """(line, what) of each address built from a folder."""
        found = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    node.func.attr in SOCKET_CALLS and not node.keywords:
                index = SOCKET_CALLS[node.func.attr]
                if len(node.args) == index + 1 and not isinstance(node.args[index], ast.Tuple) and \
                        self.kind(node.args[index], node) == 'folder':
                    found.append((node.lineno, f'{node.func.attr} on an absolute path built from a folder'))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and \
                    isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) and \
                    ADDRESS_WORD.search(node.left.value) and self.kind(node.right, node) == 'folder':
                found.append((node.lineno, f'a socket address {node.left.value!r} on an absolute path built from a folder'))
            elif isinstance(node, ast.JoinedStr):
                for before, value in zip(node.values, node.values[1:]):
                    if isinstance(before, ast.Constant) and isinstance(value, ast.FormattedValue) and \
                            ADDRESS_WORD.search(before.value) and self.kind(value.value, node) == 'folder':
                        found.append((node.lineno, f'a socket address {before.value!r} on an absolute path built from a folder'))
        return found


SHELL = [
    (re.compile(r'UNIX-(?:CONNECT|LISTEN|CLIENT|SENDTO|RECVFROM|RECV):"?\$'), 'socat on a $variable path'),
    (re.compile(r'\bn(?:c|cat)\b[^|;&]*\s-U\s+"?\$'), 'nc -U on a $variable path'),
    (re.compile(r'(?<![\w.-])unix:(?!path=|abstract=)"?\$'), 'a unix: address on a $variable path'),
    (re.compile(r'\b(?:unixio|socket),(?:[^\s,]*,)*path="?\$'), 'a socket path= on a $variable path'),
]
C_SUN_PATH = re.compile(r'snprintf\s*\(\s*[\w.>-]*sun_path\s*,[^"]*"%s/')


def shell_like(name, text):
    if name.endswith('.sh'):
        return True
    first = text.split('\n', 1)[0]
    return first.startswith('#!') and re.search(r'\b(?:sh|bash|dash)\b', first) is not None


def python_like(name, text):
    first = text.split('\n', 1)[0]
    return name.endswith('.py') or (first.startswith('#!') and 'python' in first)


def scan_file(name, text):
    """(line, line text stripped, what) of each finding in one file."""
    lines = text.split('\n')
    found = []
    if python_like(name, text):
        try:
            tree = ast.parse(text)
        except SyntaxError as error:
            return [(error.lineno or 0, '', f'not Python the guard can read: {error.msg}')]
        found = [(n, lines[n - 1].strip(), what) for n, what in Python(tree).findings()]
    elif shell_like(name, text):
        for n, line in enumerate(lines, 1):
            if line.lstrip().startswith('#'):
                continue
            found += [(n, line.strip(), what) for pattern, what in SHELL if pattern.search(line)]
    elif name.endswith(('.c', '.h')):
        found = [(n, line.strip(), 'a sun_path printed from "%s/..."')
                 for n, line in enumerate(lines, 1) if C_SUN_PATH.search(line)]
    return found


def tracked(root):
    listed = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'], capture_output=True, check=True).stdout
    for name in sorted(listed.decode().split('\0')):
        if not name or name.startswith(('docs/', 'LICENSES/', 'linux/')):
            continue
        path = root / name
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if b'\0' in data[:4096]:
            continue
        yield name, data.decode('utf-8', 'replace')


def guard(root):
    failures, used, findings = [], set(), 0
    for name, text in tracked(root):
        for line, source, what in scan_file(name, text):
            findings += 1
            if (name, source) in ALLOWED:
                used.add((name, source))
                continue
            failures.append(f'{name}:{line}: {what}: {source[:160]} (bind or connect by the name relative '
                            'to its verified folder, from inside it; see tools/egress-relay.py listen)')
    for name, source in sorted(set(ALLOWED) - used):
        failures.append(f'ALLOWED names {name}: {source[:100]!r}, which the guard no longer finds (remove it)')
    return failures, findings


# The guard's own cases: (name, file name, text, flagged).
CASES = [
    ('a listener at WORK/sock, WORK from the command line, resolved (serve_test.py before)', 't.py',
     'import socket, sys\nfrom pathlib import Path\nBIN, WORK = (Path(v).resolve() for v in sys.argv[1:3])\n'
     "SOCKET = WORK / 'sock'\nlistener = socket.socket(socket.AF_UNIX)\nlistener.bind(str(SOCKET))\n", True),
    ("a client of self.sock in a mkdtemp folder (host_test.py's Env before)", 't.py',
     'import socket, tempfile\nfrom pathlib import Path\nclass Env:\n    def __init__(self):\n'
     "        self.dir = Path(tempfile.mkdtemp(prefix='e'))\n        self.folder = self.dir / 's'\n"
     "        self.sock = self.folder / 'sock'\n    def client(self):\n"
     '        s = socket.socket(socket.AF_UNIX)\n        s.connect(str(self.sock))\n', True),
    ('a bind in a local folder of a mkdtemp folder (connector_bounds before)', 't.py',
     'import socket, tempfile\nfrom pathlib import Path\ndef case():\n'
     "    where = Path(tempfile.mkdtemp(prefix='c'))\n    folder = where / 's'\n"
     "    full = socket.socket(socket.AF_UNIX)\n    full.bind(str(folder / 'full'))\n", True),
    ('an f-string address from an environment folder', 't.py',
     "import os, socket\nSCRATCH = os.environ['WL_X']\ns = socket.socket(socket.AF_UNIX)\ns.connect(f'{SCRATCH}/sock')\n", True),
    ('a sendto on a path from os.environ.get', 't.py',
     "import os, socket\nrun = os.environ.get('RUN', '/x')\ns = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n"
     "s.sendto(b'x', os.path.join(run, 'sock'))\n", True),
    ("QEMU's -chardev socket path= from a scratch folder, in Python", 't.py',
     "import os\nfrom pathlib import Path\nSCRATCH = Path(os.environ['S'])\n"
     "args = ['-chardev', 'socket,id=t,path=' + str(SCRATCH / 'tpm.sock')]\n", True),
    ('a socat UNIX-CONNECT on a variable', 't.sh', 'socat -t 2 - UNIX-CONNECT:"$run/qmp.sock"\n', True),
    ('nc -U on a variable', 't.sh', 'printf x | nc -q 1 -U "$S/sock"\n', True),
    ("QEMU's -qmp unix: on a variable", 't.sh', 'qemu-system-x86_64 -qmp unix:$RUN/qmp.sock,server=on,wait=off\n', True),
    ("swtpm's unixio path= on a variable", 't.sh', 'swtpm socket --ctrl type=unixio,path="$run/tpm.sock" &\n', True),
    ('a sun_path printed from a folder, in C', 't.c',
     'snprintf(a.sun_path, sizeof a.sun_path, "%s/x.sock", getenv("D"));\n', True),
    ('a fixed product path', 't.py', "import socket\ns = socket.socket(socket.AF_UNIX)\ns.connect('/run/way-prompt/ui.sock')\n", False),
    ('a fixed path through a module constant', 't.py',
     "import socket\nfrom pathlib import Path\nRUN = Path('/run/way-x')\nSOCK = RUN / 'ctl.sock'\n"
     's = socket.socket(socket.AF_UNIX)\ns.bind(str(SOCK))\n', False),
    ('an abstract address', 't.py', "import socket\ns = socket.socket(socket.AF_UNIX)\ns.bind('\\0rt-control')\n", False),
    ('an internet address', 't.py', "import os\ndef reach(s):\n    host = os.environ['H']\n    s.connect((host, 9))\n", False),
    ("the relative name inside a verified folder (tools/egress-relay.py's listen)", 't.py',
     'import os, socket\ndef listen(path):\n    name = os.path.basename(path)\n'
     '    s = socket.socket(socket.AF_UNIX)\n    s.bind(name)\n', False),
    ("a folder's file name (tests/way-desktop/drive.py's QMP)", 't.py',
     'import socket, os\nfrom pathlib import Path\nclass Q:\n    def __init__(self, path):\n'
     '        self.sock = socket.socket(socket.AF_UNIX)\n        self.sock.connect(Path(path).name)\n', False),
    ("the helper of this change (host_test.py's by_name)", 't.py',
     'import socket, tempfile\nfrom pathlib import Path\ndef by_name(sock, op, path):\n'
     '    return getattr(sock, op)(Path(path).name)\n'
     "where = Path(tempfile.mkdtemp())\nt = socket.socket(socket.AF_UNIX)\nby_name(t, 'bind', where / 'talk')\n", False),
    ('socat by a relative name from inside the folder', 't.sh', '(cd "$1" && socat -t 2 - UNIX-CONNECT:qmp.sock)\n', False),
    ("a D-Bus address in the user's runtime folder", 't.sh',
     'export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus\n', False),
    ("QEMU's relative display addresses", 't.sh', '-vnc unix:vnc.sock -qmp unix:qmp.sock,server=on,wait=off\n', False),
    ('a comment', 't.sh', '# socat - UNIX-CONNECT:"$run/qmp.sock" is what this does not do\n', False),
]


def guard_cases():
    failures = []
    for name, file_name, text, flagged in CASES:
        found = scan_file(file_name, text)
        if bool(found) != flagged:
            failures.append(f'guard case "{name}": {"not flagged" if flagged else "flagged"}: {found}')
    return failures


# ---- the deep scratch root ---------------------------------------------------------------------

def deep_root():
    base = SCRATCH / 'deep-'
    pad = DEEP_BYTES - len(os.fsencode(base))
    if pad < 8:
        pad = 8
    deep = Path(str(base) + 'd' * pad)
    return deep


def deep(root):
    failures = []
    shutil.rmtree(SCRATCH, ignore_errors=True)
    where = deep_root()
    where.mkdir(parents=True)
    os.chmod(where, 0o700)
    if len(os.fsencode(where)) <= 120:
        return [f'the deep scratch root is only {len(os.fsencode(where))} bytes']
    build = where / 'b'
    build.mkdir()
    # serve_test.py's test builds, as tests/way-ask/run.sh makes them.
    steps = [
        ['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-DWAY_AI_SETUP_TEST', '-c',
         str(root / 'image/ai_setup_peer.c'), '-o', str(build / 'peer.o')],
        ['/bin/sh', '-c', 'WL=$0; . "$WL/tools/toolroot-select.sh" && toolroot_sh "$WL/tools/toolroot-bin/rustc" "$@"', str(root),
             '--edition=2024', '-D', 'warnings', '--cfg', 'way_ai_setup_test',
         '-C', f'link-arg={build / "peer.o"}', str(root / 'image/ai_setup.rs'), '-o', str(build / 'setup')],
        ['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-DWAY_AI_SETUP_TEST',
         str(root / 'image/ai_setup_client.c'), '-o', str(build / 'client')],
        ['make', '-s', '-C', str(root / 'services'), '-f', 'broker/Makefile', 'way-ask', f'OUT_ROOT={build / "out"}',
         'TEST_MOCK=0', 'SAN=0', 'EXTRA_CFLAGS=-Werror'],
    ]
    env = {key: value for key, value in os.environ.items() if key != 'OUT_ROOT'}
    env['TMPDIR'] = str(where)
    # The selected tool root's compilers, tools/toolroot-bin first as env.sh puts them (tests/way-ask/
    # run.sh sources it), never a compiler of the machine's.
    env['PATH'] = os.pathsep.join([str(root / 'tools/toolroot-bin'), env.get('PATH', os.defpath)])
    for step in steps:
        p = subprocess.run(LIMITED + ['600'] + step, capture_output=True, text=True, env=env)
        if p.returncode != 0:
            return [f'{step[0]} for serve_test.py failed ({p.returncode}): {(p.stdout + p.stderr)[-400:]}']
    work = where / 'serve'
    p = subprocess.run(LIMITED + ['900', sys.executable, '-B', str(root / 'tests/way-ask/serve_test.py'),
                                  str(build / 'out/product/bin'), str(build / 'setup'), str(build / 'client'), str(work)],
                       capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL)
    last = (p.stdout.strip().splitlines() or [''])[-1]
    if p.returncode != 0 or not last.startswith('PASS way-ai-setup service host contract'):
        failures.append(f'serve_test.py from a WORK of {len(os.fsencode(work))} bytes '
                        f'(its socket {len(os.fsencode(work / "sock"))}): {p.returncode} {(p.stdout + p.stderr)[-500:]}')
    else:
        print(f'socket-paths-test: ok deep serve_test.py: {last} (WORK {len(os.fsencode(work))} bytes, '
              f'its socket {len(os.fsencode(work / "sock"))})')
    # The egress cases that bind or reach a socket of their own. Their sockets lie at
    # <scratch>/way-egress/<8>/s/sock and deeper.
    cases = ['allowed', 'connector_bounds', 'connector_guest_never_reads', 'connector_review_orders']
    p = subprocess.run(LIMITED + ['1200', sys.executable, '-B', str(root / 'tests/way-egress/host_test.py'), *cases],
                       capture_output=True, text=True, env={**env, 'WL_TOOLS_TEST_SCRATCH': str(where)},
                       stdin=subprocess.DEVNULL)
    shortest = len(os.fsencode(where / 'way-egress/e0000000/s/sock'))
    oks = [line for line in p.stdout.splitlines() if line.startswith('egress-test: ok ')]
    if p.returncode != 0 or len(oks) != len(cases):
        failures.append(f'host_test.py {" ".join(cases)} from a scratch of {len(os.fsencode(where))} bytes '
                        f'(its sockets {shortest} and more): {p.returncode} '
                        + '; '.join(line for line in p.stdout.splitlines() if 'FAIL' in line)[-600:]
                        + p.stderr[-300:])
    else:
        print(f'socket-paths-test: ok deep host_test.py: {len(oks)} cases pass, their sockets {shortest} bytes and more')
    if shortest <= SUN_PATH or len(os.fsencode(work / 'sock')) <= SUN_PATH:
        failures.append('the deep sockets are not longer than a socket address holds')
    return failures


def main():
    args = sys.argv[1:]
    root = HERE
    if args[:1] == ['--root']:
        root = Path(args[1]).resolve()
        args = args[2:]
    parts = args or ['guard', 'deep']
    failures = []
    if 'guard' in parts:
        cases = guard_cases()
        failures += cases
        if not cases:
            print(f'socket-paths-test: ok guard cases: {sum(c[3] for c in CASES)} forms flagged, '
                  f'{sum(not c[3] for c in CASES)} left')
        found, findings = guard(root)
        failures += found
        if not found:
            print(f'socket-paths-test: ok guard: the tracked tree holds {findings} uses, each one of the '
                  f'{len(ALLOWED)} reasoned in ALLOWED')
    if 'deep' in parts:
        failures += deep(root)
        shutil.rmtree(SCRATCH, ignore_errors=True)
    for failure in failures:
        print(f'socket-paths-test: FAIL {failure}')
    if failures:
        sys.exit(1)
    print(f'socket-paths-test: PASS ({", ".join(parts)}; a scratch root of {DEEP_BYTES} bytes or more)')


if __name__ == '__main__':
    main()
