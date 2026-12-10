#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline refusal of private-walk and other test content in a shipped root.

Walk write targets and source bytes are derived from the walk itself. Every
unowned image file is inspected; no private disk, key, or network is needed.
"""
import ast
import hashlib
import json
import posixpath
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'tools/release'), str(ROOT / 'image')]

import ext4
import importlib.util
_route_spec = importlib.util.spec_from_file_location('way_action_route', Path(__file__).with_name('action_route.py'))
action_route = importlib.util.module_from_spec(_route_spec)
_route_spec.loader.exec_module(action_route)
from product_ai_check import CREDENTIAL, TEST_DOUBLE


WALK = ROOT / 'tests/way-image/walk.py'
KEYS = ROOT / 'image/secureboot/keys.sh'
TEST_FILES = ROOT / 'tests/way-image'
UNKNOWN = '<dynamic>'
# The only walk entry points authorized to install onto its private disk.
# Pin only the installers and disk-writing call sites. Refresh with --repin
# after reviewing a change to those parts of the private walk.
INSTALLER_AST_SHA256 = {
    'walk.install_kiosk_probe': 'aea1e54c774a49af07bbdfe48406875b5d153863fd150ee58bde3f508ecce253',
    'walk.install': '3a33351d67ca37dfa8469faf6ef4d577b4609805d98644cfa94e12f7fce70098',
    'walk.install_dropin': '92d4bba4fba6200d281461e05894337481d1e234716ddce2e4fc7ca8ce4aaf1a',
    'walk.install_flush_at_stop': '8f225c263f730ac73face390e74e08c8481a825cba9d3ea2314f814c9b2aa1f0',
    'walk.install_with_kiosk_probe': '06142bf1f5bfa6769767a7afd871ceb22841f3809d40973b57073b3eaa950f0e',
}
WALK_CALLS_SHA256 = {
    'walk.<module>': 'e5e72e45dd055c074f4bbd60a9ab9d08b0c077653d86d84de1342168699bcd4d',
    'walk.<module>.Boot.__init__': '459962c8642b274f6d8c5084afa02d44b0f0e4bb677d02163f81010010032605',
    'walk.<module>.Boot.audit_count': '857c469abeaf9a7b571f6d5b5863a9fb70965fa26229e85d1474d7beaaecbdb1',
    'walk.<module>.Boot.desktop_visible': 'b8cb0dce754bcea07ebfba252d65ee6c6d304457d2eda07a17c645888014e931',
    'walk.<module>.Boot.graphical_login': '21195ecb3c685885356030edf9d4c7ea8e69b92eb74e1372bea0d63e8b804580',
    'walk.<module>.Boot.judge_boot': '5a61d14f7e9122a7605feb29c5d22ad31a88ed11763002ecb92c22d337382616',
    'walk.<module>.Boot.kernel_log': '058eeb8fa3f0a12263ffada99e2e662d462ba1f6bf4b2c7e6123153a119900af',
    'walk.<module>.Boot.set_phrase': '5bc9a3fe325d36b6b66ba11ab40fe5d258827db045801f13cfc5b312adeaa53b',
    'walk.<module>.Boot.shutdown_log': '523c37d254695aba6f845db98a1e5474fd12781839957e0fe5d9d4debcd49db9',
    'walk.<module>.Boot.wait_desktop': '00b2746e675c43a1efa94325dcfc5f0f7f8d4f050f6602c76733fc0458d9157e',
    'walk.<module>.Boot.wait_terminal': 'ae765210159141f66af2f14bf11a0a288676c519168a523b14da5811578758e5',
    'walk.<module>.ai_configuration_on_disk': '44ed7a5e8e02abeab69d7473002264d9960584789c86c74d32dc5d095f2c24e3',
    'walk.<module>.guest_ui_font': '960212a392c3ce44de65b3d431d90bfaf5ee2f7d6133cb259769c893154e0869',
    'walk.<module>.main': 'a3eba579ab3014205a1fe351c914551c8be630f0917137e1ec5779249106c990',
    'walk.<module>.serial_brand_faults': '8a8c7a5faff88ea06b095ba534a2cc7ce17c805feb05d2c50b01b84d851c0049',
}
# These pins cover selected calls and aliases in walk.py, including calls
# through imported modules. The bodies of those modules are not pinned: an
# edit inside an already-called helper still requires a separate source review.
TEST_FILES_TRACKED = frozenset('''
action_route_test.py
ai_product_check_test.py
apparmor-control.sh
audit_check_test.py
boot_packages_test.py
check_callers_test.py
control-start.sh
control_plant_test.py
evidence/README.md
evidence/debian13/01-login.png
evidence/debian13/02-desktop.png
evidence/debian13/03-terminal.png
evidence/debian13/04-ask.png
evidence/debian13/05-consent.png
evidence/debian13/06-armed.png
evidence/debian13/07-approved.png
evidence/debian13/08-power-dialog.png
evidence/debian13/09-first-boot-setup.png
evidence/debian13/result.json
evidence/result.json
firstboot-layout.js
firstboot-layout.sh
firstboot_test.py
flush-at-stop.service
flush-at-stop.sh
guest_signed_test.py
index-control.sh
kiosk-control.sh
kiosk-probe.service
pe_reader_test.py
preview_kernels_test.py
probe_contract_test.py
product_kernel_test.py
purge_plan_test.py
ratelimit_window_test.sh
regressions.sh
rereadpt_test.py
run.sh
scheduler-control.sh
scheduler_host_test.py
screens.py
screens_test.py
secureboot_swtpm_test.py
services.sh
session-loop.sh
shipguard_test.py
shipped_qcow2_test.py
source_inputs_test.py
staging_python_test.py
timer_set_test.py
walk.py
walk_checks_test.py
'''.split()) | {'hang-' + 'probe.conf', 'shutdown-' + 'status.conf'}
# The root script installs this labelled consent example and ai's base action client, which
# starts the same request units. Neither is a walk write: the walk must reach them as shipped.
RESTART_DEMO = frozenset({'usr/local/bin/way-restart-demo',
                          'usr/lib/way-image/way-action',
                          'etc/systemd/system/way-image-restart.service',
                          'etc/systemd/system/way-seats-restart@.service'})
FAULT_NAME = re.compile(r'(?:fault|failure)[-_]?inject|inject[-_]?fault|fail[-_]?inject|'
                        r'fault[-_]?inj|mock[-_]?provider|provider[-_]?mock', re.I)
PRIVATE_PEM = re.compile(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
MOCK_SETTING = re.compile(rb'(?i)\b(?:name|provider)\s*=\s*mock\b')
MARKERS = CREDENTIAL + TEST_DOUBLE
OVERLAP = 256
# The retired desktop approval dialog (the GNOME presenter and its Shell client, removed from
# the tree): its program and session unit by name, its socket, and its runtime folder in a
# unit or a temporary-files setting. Each is a whole word: the Ask Bar keeps its own
# way-desktop names (way-desktop@waylinux, /usr/lib/way-desktop/ask, way-desktop-ask).
_WORD = rb'(?<![A-Za-z0-9_-])%s(?![A-Za-z0-9_-])'
OLD_DIALOG_HINT = b'way-desktop'
OLD_DIALOG_NAME = re.compile(_WORD % rb'way-desktop-(?:presenter|session\.service)')
OLD_DIALOG_SOCKET = re.compile(_WORD % rb'way-desktop/presenter\.sock')
# Unit, drop-in and temporary-files files are judged by whole logical lines, read as systemd
# reads them (systemd.syntax(7), systemd.unit(5), tmpfiles.d(5)): continuations, comments, quoting,
# C escapes and specifiers. The folders are resolved inside the image root first, so a link put in
# place of a folder is judged at its target; a link that leaves the root is refused. Such a file is
# small; one above UNIT_MAX is refused, never skipped.
UNIT_FOLDERS = tuple(f'{base}/systemd/{kind}' for base in ('etc', 'run', 'usr/local/lib', 'usr/lib', 'lib')
                     for kind in ('system', 'system.control', 'system.attached',
                                  'user', 'user.control')) + (
    'run/systemd/transient', 'run/systemd/generator.early', 'run/systemd/generator',
    'run/systemd/generator.late', 'usr/local/share/systemd/user', 'usr/share/systemd/user')
TMPFILES_FOLDERS = tuple(f'{base}/tmpfiles.d' for base in ('etc', 'run', 'usr/local/lib', 'usr/lib', 'lib'))
GENERATOR_FOLDERS = tuple(f'{base}/systemd/{kind}-generators'
                          for base in ('etc', 'run', 'usr/local/lib', 'usr/lib', 'lib')
                          for kind in ('system', 'user', 'system-environment', 'user-environment'))
# Per account (home/<name>, root, etc/skel): the user manager's units, user tmpfiles, extensions.
HOME_UNITS = ('.config/systemd/user', '.local/share/systemd/user')
HOME_TMPFILES = ('.config/user-tmpfiles.d', '.local/share/user-tmpfiles.d')
UNIT_MAX = 4 * 1024 * 1024
UNIT_SUFFIXES = ('.service', '.socket', '.device', '.mount', '.automount', '.swap', '.target',
                 '.path', '.timer', '.slice', '.scope')
# The unit settings that make a folder, and the folder each is relative to.
DIRECTORY_KEYS = {b'RuntimeDirectory': '/run', b'StateDirectory': '/var/lib', b'CacheDirectory': '/var/cache',
                  b'LogsDirectory': '/var/log', b'ConfigurationDirectory': '/etc'}
OLD_DIALOG_FOLDER = 'way-desktop'
OLD_DIALOG_RUNTIME_PATHS = ('/run/way-desktop', '/var/run/way-desktop')
# GNOME Shell extensions: only ours may be in an image, and only as its tracked files. The compiled
# schema is made from the tracked one in the image's own build and is not compared: a change there
# can change settings only, not code. No file of any extension may use the Shell's modal dialog,
# the retired dialog's means.
EXTENSION = re.compile(r'(?:^|/)gnome-shell/extensions/([^/]+)/(.+)$')
EXTENSION_FOLDERS = ('usr/share/gnome-shell/extensions', 'usr/local/share/gnome-shell/extensions')
HOME_EXTENSIONS = ('.local/share/gnome-shell/extensions',)
OUR_EXTENSION = 'way-desktop@waylinux'
EXTENSION_SOURCE = 'desktop/extension'
EXTENSION_BUILT = frozenset({'schemas/gschemas.compiled'})
MODAL_DIALOG = re.compile(_WORD % rb'ModalDialog')
# These four product artifacts contain a marker as data. The three immutable
# payloads are pinned to the built preview's bytes; the manifest exception is
# confined to its source-list line, whose digest changes with each build.
PRODUCT_MARKERS = {
    'usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js':
        ('AI MOCK UI provenance styling', 'dc4f2412c0a8de97ed6efb9fa4000ba650896788b8aac5dc29611e493042b851',
         (b'AI MOCK',)),
    'usr/share/mime/magic':
        ('MIME database PEM signature text', 'e748a2a8516f1ef90fe17a29de24fbb227dd87a0d6609eea9222e2bc0d19d636',
         (b'private PEM key',)),
    'usr/share/mime/mime.cache':
        ('MIME cache PEM signature text', 'ed8ef79b20be2a6e57f806843c9ba11bd8c56d22ec952133ebd971f548df980e',
         (b'private PEM key',)),
    'etc/way/image-manifest':
        ('previously built preview source-list record',
         '1c60666b8cc4d1b6f83722c0483d96e5e4be53a8586bc923f0835f3cbb80d54a',
         (b'provider_mock',)),
}


PIN_PROGRAM = r'''
import ast, hashlib, json, sys
tree = ast.parse(sys.stdin.read())
digest = lambda node: hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()
installers = {'walk.' + node.name: digest(node) for node in tree.body
              if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
              and node.name.startswith('install')}
calls = {}
def chain(node):
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        return chain(node.value) + (node.attr,)
    if isinstance(node, ast.Call):
        return chain(node.func) + ('()',)
    return ()
ui_calls = {
    ('desktop', 'QMP'),
    ('desktop', 'Image'),
    ('desktop', 'Image', 'open'),
    ('desktop', 'Image', 'open', '()', 'convert'),
    ('desktop', 'Image', 'open', '()', 'convert', '()', 'getpixel'),
}
class Sites(ast.NodeVisitor):
    owner = ['walk.<module>']
    partial_aliases = {'partial'}
    def visit_FunctionDef(self, node):
        if len(self.owner) == 1 and node.name.startswith('install'):
            return  # This full function, including nested helpers, is pinned above.
        self.owner.append(self.owner[-1] + '.' + node.name)
        self.generic_visit(node)
        self.owner.pop()
    visit_AsyncFunctionDef = visit_FunctionDef
    def visit_ClassDef(self, node):
        self.owner.append(self.owner[-1] + '.' + node.name)
        self.generic_visit(node)
        self.owner.pop()
    def record(self, node):
        calls.setdefault(self.owner[-1], []).append(ast.dump(node, include_attributes=False))
    def visit_Import(self, node):
        self.record(node)  # A new disk-writing helper import needs review.
    def visit_ImportFrom(self, node):
        if node.module == 'functools':
            self.partial_aliases.update(alias.asname or alias.name for alias in node.names
                                        if alias.name == 'partial')
        self.record(node)
    def visit_Assign(self, node):
        value = node.value
        value_chain = chain(value)
        if (isinstance(value, ast.Name) and value.id == 'subprocess') or (
                isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name)
                and value.value.id == 'subprocess') or value_chain in (
                ('functools', 'partial'), ('partial',)):
            self.record(node)  # Module, call, or partial aliases need review.
        if value_chain in (('functools', 'partial'), ('partial',)):
            self.partial_aliases.update(target.id for target in node.targets
                                        if isinstance(target, ast.Name))
        self.generic_visit(node)
    def visit_Call(self, node):
        fn = node.func
        parts = chain(fn)
        root = parts[0] if parts else ''
        name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ''
        target = chain(node.args[0]) if name == 'getattr' and node.args else ()
        getattr_root = target[0] if target else ''
        if name.startswith('install') or root in ('subprocess', 'debugfs', 'functools') or (
                root == 'os' and (name in ('system', 'popen') or
                                  name.startswith(('exec', 'spawn', 'posix_spawn')))) or (
                getattr_root in ('os', 'subprocess', 'desktop', 'readback', 'screens',
                                 'phrase_image', 'functools')) or (
                root in ('desktop', 'readback', 'screens', 'phrase_image')
                and parts not in ui_calls) or root in self.partial_aliases or (
                'debugfs' in ast.dump(node).lower()):
            self.record(node)
        self.generic_visit(node)
Sites().visit(tree)
sites = {name: hashlib.sha256(repr(nodes).encode()).hexdigest() for name, nodes in calls.items()}
print(json.dumps({'installers': installers, 'calls': sites}, sort_keys=True))
'''


def _pin_data(source):
    """Use only the selected tool root's sealed Python for AST serialization."""
    command = 'WL="$1"; . "$WL/tools/toolroot-select.sh"; toolroot_select && toolroot_python -c "$2"'
    result = subprocess.run(['sh', '-c', command, 'shipguard', str(ROOT), PIN_PROGRAM],
                            input=source, capture_output=True, text=True)
    if result.returncode:
        raise ValueError('tool-root Python could not pin the walk AST: ' + result.stderr.strip())
    return json.loads(result.stdout)


def _tracked_test_names():
    """The source set Git supplies to image/build.sh, excluding worktree debris."""
    result = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '--cached', '-z', '--',
                             'tests/way-image'], capture_output=True)
    if result.returncode:
        raise ValueError('cannot list tracked walk test sources: ' +
                         result.stderr.decode(errors='replace').strip())
    prefix = 'tests/way-image/'
    names = {entry.decode('utf-8') for entry in result.stdout.split(b'\0') if entry}
    if any(not name.startswith(prefix) for name in names):
        raise ValueError('Git returned a walk source outside tests/way-image')
    return frozenset(name[len(prefix):] for name in names)


def _approved_walk(source):
    """Refuse changed private-disk call structure before deriving its known writes."""
    pinned = _pin_data(source)
    for label, expected, actual in (
            ('installer entry points', INSTALLER_AST_SHA256, pinned['installers']),
            ('disk-writing call sites or imports', WALK_CALLS_SHA256, pinned['calls'])):
        added, removed = sorted(actual.keys() - expected.keys()), sorted(expected.keys() - actual.keys())
        changed = sorted(name for name in actual.keys() & expected.keys() if actual[name] != expected[name])
        if added or removed or changed:
            raise ValueError(f'unapproved walk {label}: added {added}, removed {removed}, '
                             f'changed {changed}; review and run python3 -I -B '
                             f'image/packages/shipguard.py --repin')
    names = _tracked_test_names()
    added, removed = sorted(names - TEST_FILES_TRACKED), sorted(TEST_FILES_TRACKED - names)
    if added or removed:
        raise ValueError(f'unapproved tracked walk test source inventory: added {added}, '
                         f'removed {removed}; review and run python3 -I -B '
                         f'image/packages/shipguard.py --repin')


def staged_source_prefix():
    """The source-list prefix actually copied into and hashed by image/build.sh."""
    build = (ROOT / 'image/build.sh').read_text()
    stages = re.findall(r'git ls-files -z services\b.{0,800}?xargs -0 cp --parents -t "\$PAYLOAD/([a-z0-9-]+)"',
                        build, re.S)
    files = re.findall(r"(?m)^build_files='([^']+)'$", build)
    if len(stages) != 1 or len(files) != 1 or stages[0] not in files[0].split() or \
            build.count('find packages $build_files -type f | LC_ALL=C sort | xargs sha256sum') != 1:
        raise ValueError('builder source-list staging rule is unrecognized')
    return stages[0]


def gdm_edit_bytes():
    """The exact conffile edit written by the Debian root builder."""
    edits = [line.split()[0] for line in (ROOT / 'image/debian/conffile-edits').read_text().splitlines()
             if line and not line.startswith('#')]
    if edits != ['/etc/gdm3/daemon.conf']:
        raise ValueError('unreviewed Debian conffile edit')
    root = (ROOT / 'image/debian/root.sh').read_text()
    matches = re.findall(r"printf '([^']+)' > /etc/gdm3/daemon\.conf", root)
    if len(matches) != 1:
        raise ValueError('GDM conffile builder edit is unrecognized')
    printed = subprocess.run(['sh', '-c', 'printf "$1"', 'shipguard', matches[0]],
                             capture_output=True)
    if printed.returncode:
        raise ValueError('GDM conffile builder printf failed')
    return printed.stdout


def _value(node, env):
    """Fold only the literal part of walk expressions; dynamic values stay unknown."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, (str, int)) else UNKNOWN
    if isinstance(node, ast.Name):
        return env.get(node.id, UNKNOWN)
    if isinstance(node, (ast.Tuple, ast.List)):
        return [_value(item, env) for item in node.elts]
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
        left, right = _value(node.left, env), _value(node.right, env)
        if isinstance(left, list) and isinstance(right, list) and isinstance(node.op, ast.Add):
            return left + right
        if isinstance(left, str) and isinstance(right, str):
            return (left.rstrip('/') + '/' + right.lstrip('/')) if isinstance(node.op, ast.Div) else left + right
    if isinstance(node, ast.JoinedStr):
        return ''.join(str(_value(item.value, env)) if isinstance(item, ast.FormattedValue)
                       else item.value for item in node.values)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('str', 'Path') \
            and len(node.args) == 1:
        return str(_value(node.args[0], env))
    return UNKNOWN


def _bind(target, value, env):
    if isinstance(target, ast.Name):
        env[target.id] = value
    elif isinstance(target, (ast.Tuple, ast.List)):
        for part, item in zip(target.elts, value if isinstance(value, list) else []):
            _bind(part, item, env)


def _target(command, paths, sources):
    if not isinstance(command, str) or UNKNOWN in command:
        # A dynamic source is allowed if the destination is fixed.
        if not isinstance(command, str) or not command.startswith('write '):
            raise ValueError('unresolved private walk debugfs command')
    words = command.split()
    if not words or words[0] not in ('write', 'symlink', 'mkdir'):
        return
    if len(words) != (2 if words[0] == 'mkdir' else 3):
        raise ValueError(f'unresolved private walk debugfs command: {command}')
    target = words[1] if words[0] in ('symlink', 'mkdir') else words[2]
    if not target.startswith('/') or UNKNOWN in target or '..' in Path(target).parts:
        raise ValueError(f'unresolved private walk target: {command}')
    # Common system directories may already exist in the shipped root. Their
    # presence is not evidence of a walk; every write and symlink still is.
    if words[0] != 'mkdir' or not target.startswith('/etc/'):
        paths.add(target.lstrip('/'))
    if words[0] == 'write' and words[1].startswith(str(ROOT / 'tests/')):
        source = Path(words[1])
        if source.name.startswith('PRIVATE'):
            raise ValueError('private walk source has a forbidden name')
        sources.add(source)


def walk_artifacts(source=None):
    """All destinations and test-tree source files in the walk's debugfs writes.

    The approved installers and their disk-writing call sites are pinned by
    the tool root's Python AST. An unfamiliar installation form fails before
    this bounded interpreter can miss its write.
    """
    text = WALK.read_text() if source is None else source
    syntax = ast.parse(text)
    _approved_walk(text)
    env = {'ROOT': str(ROOT)}
    for statement in syntax.body:
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name) and target.id == 'ROOT':
                    continue
                _bind(target, _value(statement.value, env), env)
    paths, sources = set(), set()

    def statements(body, local):
        for statement in body:
            if isinstance(statement, ast.Assign):
                value = _value(statement.value, local)
                for target in statement.targets:
                    _bind(target, value, local)
            elif isinstance(statement, ast.AugAssign) and isinstance(statement.op, ast.Add):
                old, added = _value(statement.target, local), _value(statement.value, local)
                _bind(statement.target, old + added if isinstance(old, list) and isinstance(added, list)
                      else UNKNOWN, local)
            elif isinstance(statement, ast.For):
                values = _value(statement.iter, local)
                for value in values if isinstance(values, list) else [UNKNOWN]:
                    branch = local.copy()
                    _bind(statement.target, value, branch)
                    statements(statement.body, branch)
                    # A loop may append to a command list used after the loop.
                    for name, item in branch.items():
                        if isinstance(item, list) and isinstance(local.get(name), list):
                            local[name] = list(dict.fromkeys(map(str, local[name] + item)))
                statements(statement.orelse, local.copy())
                continue
            elif isinstance(statement, (ast.If, ast.Try)):
                branches = ([statement.body, statement.orelse] if isinstance(statement, ast.If)
                            else [statement.body] + [handler.body for handler in statement.handlers]
                            + [statement.orelse, statement.finalbody])
                for branch in branches:
                    statements(branch, local.copy())
                continue
            elif isinstance(statement, (ast.With, ast.AsyncWith)):
                statements(statement.body, local.copy())
                continue
            elif isinstance(statement, ast.FunctionDef):
                continue
            # Calls occur inside assignments, expressions, assertions and returns.
            for call in (node for node in ast.walk(statement) if isinstance(node, ast.Call)):
                if isinstance(call.func, ast.Name) and call.func.id == 'install_dropin':
                    if len(call.args) != 5:
                        raise ValueError('unresolved private walk drop-in call')
                    source_file, folder, target = (_value(arg, local) for arg in call.args[2:])
                    if not isinstance(target, str) or UNKNOWN in target or not target.startswith('/'):
                        raise ValueError('unresolved private walk drop-in target')
                    _target(f'mkdir {folder}', paths, sources)
                    _target(f'write {source_file} {target}', paths, sources)
                if not (isinstance(call.func, ast.Attribute) and call.func.attr == 'run' and call.args):
                    continue
                args = call.args[0]
                if not isinstance(args, (ast.List, ast.Tuple)):
                    continue
                values = _value(args, local)
                if '-w' in values and '-R' in values:
                    position = values.index('-R')
                    if position + 1 >= len(values):
                        raise ValueError('unresolved private walk debugfs command')
                    _target(values[position + 1], paths, sources)

    for function in (node for node in syntax.body if isinstance(node, ast.FunctionDef)):
        if function.name == 'install_dropin':
            continue  # Its callers supply the write source and target.
        local = env.copy()
        for argument in function.args.args:
            local[argument.arg] = UNKNOWN
        statements(function.body, local)
    candidates = set()
    for name in _tracked_test_names():
        path = TEST_FILES / name
        if path.name.startswith('PRIVATE'):
            raise ValueError('unapproved private-named walk source: ' + name)
        if path.is_symlink():
            raise ValueError('tracked walk source is a symlink: ' + name)
        if not path.is_file():
            continue
        if path.suffix in ('.service', '.conf', '.rules', '.timer'):
            candidates.add(path.name)
        elif path.suffix in ('.sh', '.py'):
            with path.open('rb') as stream:
                if b'# Test-only' in stream.read(256):
                    candidates.add(path.name)
    referenced = {path.name for path in sources if path.parent == TEST_FILES}
    if candidates - referenced:
        raise ValueError(f'unclassified test-only walk source: {sorted(candidates - referenced)}')
    if not paths or not sources:
        raise ValueError('private walk writes could not be discovered')
    if paths & RESTART_DEMO:
        raise ValueError('the labelled restart demonstration became a private-walk write')
    product = (ROOT / 'image/debian/root.sh').read_text()
    if "cat > /usr/local/bin/way-restart-demo <<'WRAPPER'" not in product or \
            'exec systemctl start way-image-restart.service' not in product or \
            'exec systemctl start "way-seats-restart@$user.service"' not in product or \
            not all((ROOT / 'image/guest' / name).is_file()
                    for name in ('way-image-restart.service', 'way-seats-restart@.service')):
        raise ValueError('the labelled restart demonstration is no longer the product source')
    # Verify the exact sources installed by both profiles before inspecting the finished disk.
    # The ordinary launcher template escapes literal dollars in its unquoted heredoc.
    # Compare that template to the runtime bytes judged independently by the image check.
    template = action_route.QUESTION_WRAPPER.decode('ascii').replace('$', r'\$').replace(
        '/opt/way-ask/bin/ai ', '/opt/way-ask/bin/$name ')
    wrapper = ('    for name in wayllm-broker way-askd ai; do\n'
               '        cat > "/usr/local/bin/$name" <<WRAPPER\n' + template +
               'WRAPPER\n        chmod 755 "/usr/local/bin/$name"\n    done\n')
    if (product.count(wrapper) != 1 or
            product.count('    if [ ! -d agentic ]; then\n'
                          '        install -m 755 guest/way-action /usr/lib/way-image/way-action\n'
                          '    fi\n') != 1 or not action_route.BASE_ACTION_SOURCE.is_file()):
        raise ValueError('the question wrapper or explicit base action client changed')
    return frozenset(paths), frozenset(sources)


def private_walk_paths(source=None):
    return walk_artifacts(source)[0]


def private_key_names(source=None):
    """Names of scratch keys from the source that requires them."""
    text = KEYS.read_text() if source is None else source
    function = re.search(r'^secureboot_keys_complete\(\) \{(.*?)^\}', text, re.M | re.S)
    if not function:
        raise ValueError('Secure Boot test key source missing')
    names = {name for name in re.findall(r'keys/([a-z0-9.-]+)', function.group(1))
             if name.endswith(('.key', '.pem'))}
    names.update(re.findall(r'\b[a-z0-9.-]+\.config\b', function.group(1)))
    if not names:
        raise ValueError('Secure Boot test key names missing')
    return frozenset(names)


def _lookup(system, path):
    number, kind = 2, stat.S_IFDIR
    for part in path.split('/'):
        if not part:
            continue
        if kind != stat.S_IFDIR:
            return None
        entry = next(((child, child_kind) for child, child_kind, name
                      in system.entries(system.inode(number)) if name == part), None)
        if entry is None:
            return None
        number, kind = entry
    return number, kind


def _resolve(system, path):
    """Follow image links with image-root semantics; reject escapes and cycles."""
    remaining = path.strip('/').split('/')
    resolved, links = [], 0
    while remaining:
        part = remaining.pop(0)
        if part in ('', '.'):
            continue
        if part == '..':
            if not resolved:
                raise ValueError(f'image symlink escapes root: {path}')
            resolved.pop()
            continue
        candidate = '/'.join(resolved + [part])
        entry = _lookup(system, candidate)
        if entry is None:
            return None
        number, kind = entry
        if kind == stat.S_IFLNK:
            links += 1
            if links > 40:
                raise ValueError(f'image symlink cycle: {path}')
            inode = system.inode(number)
            if inode.size < 60 and not inode.flags & ext4.EXTENTS_FL:
                target = inode.block[:inode.size].decode('utf-8', 'surrogateescape')
            else:
                target = system.read(inode, 4096).decode('utf-8', 'surrogateescape')
            if target.startswith('/'):
                resolved = []
            remaining = target.split('/') + remaining
        else:
            resolved.append(part)
    return '/'.join(resolved), _lookup(system, '/'.join(resolved))


def _stream(system, inode):
    """Read all file bytes in bounded chunks, including holes and files over 1 MiB."""
    if inode.flags & (ext4.ENCRYPT_FL | ext4.INLINE_FL):
        yield system.read(inode)
        return
    size, block = inode.size, system.block_size
    needed = -(-size // block)
    runs = (system.extents if inode.flags & ext4.EXTENTS_FL else system.mapped)(inode.block, needed)
    position = 0
    for first, count, where in runs:
        start = first * block
        while position < min(start, size):
            length = min(1024 * 1024, start - position, size - position)
            yield bytes(length)
            position += length
        length = min(count * block, size - position)
        offset = 0
        while offset < length:
            take = min(1024 * 1024, length - offset)
            yield system.at(where * block + offset, take) if where is not None else bytes(take)
            offset += take
            position += take
    while position < size:
        take = min(1024 * 1024, size - position)
        yield bytes(take)
        position += take


def _entries(system):
    """Every entry name of the file system: files, folders, links and the rest."""
    stack = [(2, '')]
    while stack:
        number, folder = stack.pop()
        for child, kind, name in system.entries(system.inode(number)):
            path = f'{folder}/{name}'.lstrip('/')
            yield path
            if kind == stat.S_IFDIR:
                stack.append((child, path))


def _old_dialog(window, path, whole_start, whole_end):
    """The retired dialog's names and socket in one scan window. A match touching a window
    edge that is not the file's own is left to the overlapping window, which sees its
    neighbours. Any file, a package's or not."""
    kinds = (('name', OLD_DIALOG_NAME), ('socket', OLD_DIALOG_SOCKET))
    if EXTENSION.search(path):
        kinds += (('modal', MODAL_DIALOG),)
    return {kind for kind, pattern in kinds for match in pattern.finditer(window)
            if (whole_start or match.start() > 0) and (whole_end or match.end() < len(window))}


def _systemd_lines(data):
    """Logical lines as systemd's configuration parser reads a unit or drop-in: a line whose
    first non-blank character is # or ; is a comment and is skipped even inside a continuation;
    a line ending in an unescaped backslash continues on the next, the backslash read as a space."""
    lines, current = [], None
    for raw in data.split(b'\n'):
        raw = raw.removesuffix(b'\r')
        if raw.lstrip()[:1] in (b'#', b';'):
            continue
        trailing = len(raw) - len(raw.rstrip(b'\\'))
        if trailing % 2:
            current = (current or b'') + raw[:-1] + b' '
            continue
        line = ((current or b'') + raw).strip()
        current = None
        if line:
            lines.append(line)
    if current is not None and current.strip():
        lines.append(current.strip())
    return lines


def _words(value):
    """Whitespace-separated words, quotes removed, backslash escapes kept for _unescape."""
    words, word, quote, index = [], None, None, 0
    while index < len(value):
        char = value[index:index + 1]
        if char == b'\\' and index + 1 < len(value):
            word = (word or b'') + value[index:index + 2]
            index += 2
            continue
        if quote:
            if char == quote:
                quote = None
            else:
                word = (word or b'') + char
        elif char in (b'"', b"'"):
            quote, word = char, word or b''
        elif char.isspace():
            if word is not None:
                words.append(word)
            word = None
        else:
            word = (word or b'') + char
        index += 1
    if word is not None:
        words.append(word)
    return words


_ESCAPES = {b'a': b'\a', b'b': b'\b', b'f': b'\f', b'n': b'\n', b'r': b'\r', b't': b'\t', b'v': b'\v',
            b'\\': b'\\', b'"': b'"', b"'": b"'", b's': b' ', b':': b':'}


def _unescape(word):
    """C escapes as systemd's cunescape reads them; an invalid escape is kept as it is."""
    out, index = b'', 0
    while index < len(word):
        if word[index:index + 1] != b'\\' or index + 1 >= len(word):
            out += word[index:index + 1]
            index += 1
            continue
        kind = word[index + 1:index + 2]
        for name, width, base in ((b'x', 2, 16), (b'u', 4, 16), (b'U', 8, 16)):
            digits = word[index + 2:index + 2 + width]
            if kind == name and len(digits) == width and re.fullmatch(rb'[0-9a-fA-F]+', digits):
                out += chr(int(digits, base)).encode('utf-8', 'surrogatepass')
                index += 2 + width
                break
        else:
            digits = word[index + 1:index + 4]
            if re.fullmatch(rb'[0-7]{3}', digits):
                out += bytes([int(digits, 8) & 0xff])
                index += 4
            elif kind in _ESCAPES:
                out += _ESCAPES[kind]
                index += 2
            else:
                out += word[index:index + 2]
                index += 2
    return out


def _unit_unescape(text):
    """systemd's unit-name unescaping (%P, %I, %J): \\xHH is a byte, - is /."""
    return re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m[1], 16)), text.replace('-', '/'))


def _specifiers(text, unit=None):
    """Expand the specifiers systemd expands in these settings, for a system unit of this name
    (unit None: a tmpfiles line). An unknown specifier is kept."""
    table = {'t': '/run', 'S': '/var/lib', 'C': '/var/cache', 'L': '/var/log', 'E': '/etc', 'T': '/tmp',
             'V': '/var/tmp', 'h': '/root', 'u': 'root', 'U': '0', 'g': 'root', 'G': '0', '%': '%'}
    if unit:
        stem = unit.rsplit('.', 1)[0] if unit.endswith(UNIT_SUFFIXES) else unit
        prefix, at, instance = stem.partition('@')
        table.update(n=unit, N=stem, p=prefix, P=_unit_unescape(prefix), i=instance if at else '',
                     I=_unit_unescape(instance) if at else '', j=prefix.rsplit('-', 1)[-1],
                     J=_unit_unescape(prefix.rsplit('-', 1)[-1]))
    return re.sub(r'%(.)', lambda m: table.get(m[1], m[0]), text)


def _folder_named(path, base):
    """Whether a folder setting's path names the retired dialog's folder below base."""
    if not path:
        return False
    path = posixpath.normpath(path)
    for root in (base, '/var' + base) if base == '/run' else (base,):
        if path == root or path.startswith(root + '/'):
            path = path[len(root):]
            break
    return path.lstrip('/').split('/', 1)[0] == OLD_DIALOG_FOLDER


def _unit_name(logical):
    """The unit a file in a unit folder configures: its name, or for a drop-in its folder's."""
    parent, _, name = logical.rpartition('/')
    folder = parent.rsplit('/', 1)[-1]
    return folder[:-2] if folder.endswith('.d') else name


def _unit_kinds(unit, data):
    """The retired dialog in one unit or drop-in: its name, or a folder setting that makes
    way-desktop (each entry, before and after its ':', unescaped and expanded)."""
    kinds = set()
    if unit.startswith('way-desktop'):
        kinds.add('unit')
    for line in _systemd_lines(data):
        key, equal, value = line.partition(b'=')
        base = DIRECTORY_KEYS.get(key.strip())
        if not equal or base is None:
            continue
        for word in _words(value.strip()):
            parts = re.split(rb'(?<!\\):', word)
            for part in parts:
                path = _specifiers(_unescape(part).decode('utf-8', 'surrogateescape'), unit)
                if _folder_named(path, base):
                    kinds.add('runtime' if base == '/run' else 'directory')
    return kinds


def _tmpfiles_kinds(data):
    """The retired dialog's runtime folder in a tmpfiles file's path fields."""
    kinds = set()
    for raw in data.split(b'\n'):
        line = raw.removesuffix(b'\r').strip()
        if not line or line.startswith(b'#'):
            continue
        words = _words(line)
        if len(words) < 2:
            continue
        path = posixpath.normpath(_specifiers(_unescape(words[1]).decode('utf-8', 'surrogateescape')))
        if any(path == folder or path.startswith(folder + '/') for folder in OLD_DIALOG_RUNTIME_PATHS):
            kinds.add('tmpfiles')
    return kinds


def _inventory(system, logical, found, seen=None, depth=0):
    """(path as read, path in the image) of every regular file below a folder, every link
    followed inside the image root; a link that leaves it is refused."""
    seen = set() if seen is None else seen
    try:
        resolved = _resolve(system, logical)
    except ValueError as error:
        found.append(f'{error} (in a settings or extension folder)')
        return []
    if resolved is None or resolved[1] is None or depth > 16:
        return []
    real, (number, kind) = resolved
    if kind == stat.S_IFREG:
        return [(logical, real)]
    if kind != stat.S_IFDIR or real in seen:
        return []
    seen.add(real)
    files = []
    for _, _, name in system.entries(system.inode(number)):
        files += _inventory(system, f'{logical}/{name}', found, seen, depth + 1)
    return files


def _homes(system):
    """The account folders an image can carry: home/<name>, root and etc/skel."""
    homes = ['root', 'etc/skel']
    entry = _lookup(system, 'home')
    if entry and entry[1] == stat.S_IFDIR:
        homes += [f'home/{name}' for _, kind, name in system.entries(system.inode(entry[0]))
                  if kind in (stat.S_IFDIR, stat.S_IFLNK)]
    return homes


def _md5s(tree):
    """dpkg's recorded MD5 of each package file and conffile, by path."""
    merged = {'bin': 'usr/bin', 'sbin': 'usr/sbin', 'lib': 'usr/lib', 'lib64': 'usr/lib64'}

    def canonical(path):
        head, _, rest = path.strip('/').partition('/')
        return merged.get(head, head) + ('/' + rest if rest else '')

    sums = {}
    for path in tree.files:
        if path.startswith('var/lib/dpkg/info/') and path.endswith('.md5sums'):
            for line in tree.text(path).splitlines():
                digest, separator, name = line.partition('  ')
                if separator:
                    sums[canonical(name)] = digest.strip()
    for block in tree.text('var/lib/dpkg/status').split('\n\n'):
        conffiles = re.search(r'^Conffiles:\n((?: .*\n?)*)', block, re.M)
        for line in conffiles[1].splitlines() if conffiles else ():
            fields = line.split()
            if len(fields) >= 2 and fields[0].startswith('/'):
                sums[canonical(fields[0])] = fields[1]
    return sums


def _settings_findings(tree, system):
    """Units, drop-ins, tmpfiles, generators and extensions, inventoried from their folders."""
    found = []
    homes = _homes(system)
    units = [entry for folder in UNIT_FOLDERS + tuple(f'{home}/{sub}' for home in homes for sub in HOME_UNITS)
             for entry in _inventory(system, folder, found)]
    tmpfiles = [entry for folder in TMPFILES_FOLDERS + tuple(f'{home}/{sub}' for home in homes for sub in HOME_TMPFILES)
                for entry in _inventory(system, folder, found)]
    unit_entries = set(units)
    for logical, real in sorted(unit_entries) + sorted(set(tmpfiles)):
        inode = tree.files.get(real)
        if inode is None:
            continue
        if inode.size > UNIT_MAX:
            found.append(f'unit or temporary-files file too large to judge ({inode.size} bytes): {logical}')
            continue
        data = b''.join(_stream(system, inode))
        if (logical, real) in unit_entries:
            kinds = _unit_kinds(_unit_name(logical), data)
            target = real.rsplit('/', 1)[-1]
            if target.startswith(OLD_DIALOG_FOLDER) and target.endswith(UNIT_SUFFIXES):
                kinds.add('unit')
        else:
            kinds = _tmpfiles_kinds(data)
        found.extend(_old_dialog_findings(logical, kinds, False))
    sums = _md5s(tree)
    for folder in GENERATOR_FOLDERS:
        for logical, real in _inventory(system, folder, found):
            data = b''.join(_stream(system, tree.files[real])) if real in tree.files else b''
            if real not in sums or hashlib.md5(data).hexdigest() != sums[real]:
                found.append(f'generator not a package\'s file as dpkg recorded it: {logical}')
    # A root-only rule is present on disk but polkitd cannot load it. The image
    # owner's restart request then fails before the trusted consent screen.
    image_rule = 'etc/polkit-1/rules.d/50-way-image.rules'
    if image_rule in tree.files and tree.files[image_rule].mode & 0o004 == 0:
        found.append(f'Way image polkit rule is not readable by polkitd: {image_rule}')
    extensions = {}
    for folder in EXTENSION_FOLDERS + tuple(f'{home}/{sub}' for home in homes for sub in HOME_EXTENSIONS):
        for logical, real in _inventory(system, folder, found):
            uuid, _, member = logical[len(folder) + 1:].partition('/')
            extensions.setdefault((folder + '/', uuid), {})[member] = real
    for path in tree.files:
        match = EXTENSION.search(path)
        if match:
            extensions.setdefault((path[:match.start(1)], match[1]), {})[match[2]] = path
    tracked = None
    for (base, uuid), members in sorted(extensions.items()):
        if uuid != OUR_EXTENSION:
            found.append(f'GNOME Shell extension that is not ours: {base}{uuid}')
            continue
        tracked = tracked or _extension_files()
        extension_root = base + uuid
        directories = {extension_root}
        for member in members:
            parts = member.split('/')[:-1]
            directories.update(extension_root + '/' + '/'.join(parts[:index])
                               for index in range(1, len(parts) + 1))
        for directory in sorted(directories):
            entry = _lookup(system, directory)
            if entry is None or entry[1] != stat.S_IFDIR:
                continue
            if system.inode(entry[0]).mode & 0o005 != 0o005:
                found.append(f'our extension directory is not readable by desktop users: {directory}')
        for member in sorted(set(tracked) - set(members)):
            found.append(f'our extension lacks its tracked file {member}: {base}{uuid}')
        for member, path in sorted(members.items()):
            if tree.files[path].mode & 0o004 == 0:
                found.append(f'our extension file is not readable by desktop users: {path}')
            if member in EXTENSION_BUILT:
                continue
            if member not in tracked:
                found.append(f'our extension holds a file it does not track: {base}{uuid}/{member}')
            elif b''.join(_stream(system, tree.files[path])) != tracked[member]:
                found.append(f'our extension file differs from its tracked bytes: {base}{uuid}/{member}')
    return found


def _extension_files():
    """The tracked files of our extension, by path within it, with their bytes."""
    listed = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z', '--', EXTENSION_SOURCE],
                            capture_output=True, check=True).stdout.split(b'\0')
    files = {name.decode()[len(EXTENSION_SOURCE) + 1:]: (ROOT / name.decode()).read_bytes()
             for name in listed if name}
    if not files:
        raise ValueError(f'no tracked files of {EXTENSION_SOURCE}')
    return files


def _old_dialog_findings(path, kinds, program):
    found = []
    if 'name' in kinds:
        if path.startswith('var/lib/dpkg/info/') and path.endswith('.list'):
            found.append(f'package lists old desktop approval dialog: {path}')
        elif program:
            found.append(f'old desktop approval interface in a program: {path}')
        else:
            found.append(f'old desktop approval dialog is named in {path}')
    for kind, what in (('socket', 'socket'), ('runtime', 'runtime directory'),
                       ('directory', 'state, cache, log or configuration directory'),
                       ('tmpfiles', 'temporary-files path'), ('modal', 'modal dialog'),
                       ('unit', 'unit name')):
        if kind in kinds:
            found.append(f'old desktop approval {what} is claimed in {path}')
    return found


def _symlinks(system):
    """Names of image links, including those outside the provider directories."""
    stack = [(2, '')]
    while stack:
        number, folder = stack.pop()
        for child, kind, name in system.entries(system.inode(number)):
            path = f'{folder}/{name}'.lstrip('/')
            if kind == stat.S_IFDIR:
                stack.append((child, path))
            elif kind == stat.S_IFLNK:
                yield path


def _owned(tree):
    """Regular file paths recorded by dpkg on the image, including conffiles."""
    merged = {'bin': 'usr/bin', 'sbin': 'usr/sbin', 'lib': 'usr/lib', 'lib64': 'usr/lib64'}

    def canonical(path):
        head, _, rest = path.strip('/').partition('/')
        return merged.get(head, head) + ('/' + rest if rest else '')

    owned = set()
    for path in tree.files:
        if path.startswith('var/lib/dpkg/info/') and path.endswith('.md5sums'):
            for line in tree.text(path).splitlines():
                _, separator, name = line.partition('  ')
                if separator:
                    owned.add(canonical(name))
    for block in tree.text('var/lib/dpkg/status').split('\n\n'):
        conffiles = re.search(r'^Conffiles:\n((?: .*\n?)*)', block, re.M)
        for line in conffiles[1].splitlines() if conffiles else ():
            fields = line.split()
            if len(fields) >= 2 and fields[0].startswith('/'):
                owned.add(canonical(fields[0]))
    return owned


def findings(tree, source=None, key_source=None, owned=None, route_kind=None):
    """route_kind: (agentic, the agentic client's expected bytes or None), the image check's
    word for the image (image/packages/check.py, Judge.route_kind); without it the root's route
    is a finding, never judged from the wrapper on the disk."""
    """Return every non-cryptographic test artifact in an ext4 image root."""
    targets, sources = walk_artifacts(source)
    keys = private_key_names(key_source)
    digests = {}
    if source is None:
        for path in sources:
            if not path.is_file() or path.name.startswith('PRIVATE'):
                raise ValueError(f'private walk source is unavailable: {path.name}')
            digests[hashlib.sha256(path.read_bytes()).hexdigest()] = path.name
    owned = _owned(tree) if owned is None else owned
    found = []
    system = tree.system
    gdm = 'etc/gdm3/daemon.conf'
    if gdm in owned:
        if gdm not in tree.files:
            found.append(f'edited Debian conffile missing: {gdm}')
        elif tree.read(gdm) != gdm_edit_bytes():
            found.append(f'edited Debian conffile differs from builder: {gdm}')
    for path in sorted(targets | {'etc/way/setup'}):
        direct = _lookup(system, path)
        try:
            resolved = _resolve(system, path)
        except ValueError as error:
            found.append(str(error))
            continue
        if direct is not None or resolved is not None:
            found.append(f'private walk artifact {path}' if path in targets else 'pre-recorded owner setup etc/way/setup')
    for folder in ('etc/wayllm', 'etc/wayllm/keys', 'etc/wayllm/providers.d'):
        for index in range(1, len(folder.split('/')) + 1):
            prefix = '/'.join(folder.split('/')[:index])
            direct = _lookup(system, prefix)
            if direct and direct[1] != stat.S_IFDIR:
                found.append(f'provider configuration path is not a real directory: {prefix}')
        try:
            resolved = _resolve(system, folder)
        except ValueError as error:
            found.append(str(error))
            continue
        if resolved is not None and folder.endswith(('keys', 'providers.d')):
            name, entry = resolved
            if entry and entry[1] == stat.S_IFDIR:
                for _, _, member in system.entries(system.inode(entry[0])):
                    found.append(f'preloaded provider configuration or credential {folder}/{member}')
            elif entry:
                found.append(f'provider configuration path is not a directory: {folder}')
    for path in _entries(system):
        name = path.encode('utf-8', 'surrogateescape')
        if OLD_DIALOG_NAME.search(name) or OLD_DIALOG_SOCKET.search(name):
            found.append(f'old desktop approval dialog is installed: {path}')
    for path in _symlinks(system):
        if path.rsplit('/', 1)[-1].startswith('PRIVATE'):
            found.append(f'forbidden private-named link {path}')
        if FAULT_NAME.search(path):
            found.append(f'test or fault-injection link {path}')
        try:
            _resolve(system, path)
        except ValueError as error:
            found.append(str(error))
    found.extend(_settings_findings(tree, system))
    # The root file system (a boot partition holds no usr/): the question and explicit action clients have their
    # image's one route (action_route.py), by the kind and agentic client bytes the image check
    # gives; never by the wrapper being judged.
    if _lookup(system, 'usr') is not None:
        entry = action_route.tree_entry(system, _lookup)
        agentic, client = route_kind if route_kind is not None else (None, None)
        found.extend(f'question and action clients: {problem}' for problem in action_route.findings(
            entry, lambda path: system.read(system.inode(_lookup(system, path)[0])), agentic, client))
    for path in sorted(tree.files):
        mine = path not in owned
        if mine and path.rsplit('/', 1)[-1].startswith('PRIVATE'):
            found.append(f'forbidden private-named file {path}')
            continue
        if mine and path.rsplit('/', 1)[-1] in keys:
            found.append(f'private test key {path}')
        if mine and FAULT_NAME.search(path):
            found.append(f'test or fault-injection file {path}')
        digest = hashlib.sha256()
        tail = b''
        hits = set()
        manifest = bytearray() if path == 'etc/way/image-manifest' else None
        old, first, program = set(), True, False
        for chunk in _stream(system, tree.files[path]):
            digest.update(chunk)
            if manifest is not None and len(manifest) <= 1024 * 1024:
                manifest.extend(chunk)
            window = tail + chunk
            if first:
                program = window.startswith(b'\x7fELF')
            if OLD_DIALOG_HINT in window or (b'ModalDialog' in window and EXTENSION.search(path)):
                old |= _old_dialog(window, path, first, False)
            whole_tail = first and len(window) <= OVERLAP
            first = False
            tail = window[-OVERLAP:]
            if not mine:
                continue
            hits.update(marker for marker in MARKERS if marker in window)
            if PRIVATE_PEM.search(window):
                hits.add(b'private PEM key')
            if MOCK_SETTING.search(window):
                hits.add(b'mock setting')
        if OLD_DIALOG_HINT in tail or (b'ModalDialog' in tail and EXTENSION.search(path)):
            old |= _old_dialog(tail, path, first or whole_tail, True)
        found.extend(_old_dialog_findings(path, old, program))
        if not mine:
            continue
        fingerprint = digest.hexdigest()
        if fingerprint in digests:
            found.append(f'private walk source bytes in {path} ({digests[fingerprint]})')
        exception = PRODUCT_MARKERS.get(path)
        if exception and fingerprint == exception[1]:
            hits.difference_update(exception[2])
        if manifest is not None and len(manifest) <= 1024 * 1024:
            prefix = re.escape(staged_source_prefix().encode())
            current_line = re.compile(rb'(?m)^[0-9a-f]{64}  ' + prefix
                                      + rb'/services/broker/provider_mock\.c$')
            matched = current_line.findall(manifest)
            if len(matched) == 1 and manifest.count(b'provider_mock') == 1:
                hits.discard(b'provider_mock')
        for hit in sorted(hits):
            found.append(f'test credential, mock marker, or private key in {path}: {hit.decode("ascii", "replace")}')
    return list(dict.fromkeys(found))


def repin():
    """Print reviewable pin replacements; never silently change the rule."""
    pinned = _pin_data(WALK.read_text())
    for label, old, new in (
            ('INSTALLER_AST_SHA256', INSTALLER_AST_SHA256, pinned['installers']),
            ('WALK_CALLS_SHA256', WALK_CALLS_SHA256, pinned['calls'])):
        print(f'{label} = {json.dumps(new, indent=4, sort_keys=True)}')
        print(f'# {label} changes: added={sorted(new.keys() - old.keys())}, '
              f'removed={sorted(old.keys() - new.keys())}, '
              f'changed={sorted(name for name in new.keys() & old.keys() if new[name] != old[name])}')
    names = _tracked_test_names()
    split = (('hang-' + 'probe.conf', "'hang-' + 'probe.conf'"),
             ('shutdown-' + 'status.conf', "'shutdown-' + 'status.conf'"))
    split_names = {name for name, _ in split}
    suffix = ', '.join(expression for name, expression in split if name in names)
    print('TEST_FILES_TRACKED = frozenset(' + repr(sorted(names - split_names)) + ')' +
          (' | {' + suffix + '}' if suffix else ''))
    def display(changed):
        return '[' + ', '.join(next((expression for split_name, expression in split
                                     if name == split_name), repr(name))
                               for name in sorted(changed)) + ']'
    print('# TEST_FILES_TRACKED changes: '
          f'added={display(names - TEST_FILES_TRACKED)}, '
          f'removed={display(TEST_FILES_TRACKED - names)}')


if __name__ == '__main__':
    if sys.argv[1:] != ['--repin']:
        raise SystemExit('usage: python3 -I -B image/packages/shipguard.py --repin')
    repin()
