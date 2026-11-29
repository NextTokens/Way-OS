#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline refusal of private-walk and other non-product files in an image root.

The walk's debugfs writes are the source of its private-disk paths. The key
names come from secureboot_keys_complete, and the AI markers from the existing
payload rule. No private disk or key material is read here.
"""
import ast
from pathlib import Path
import re

from product_ai_check import CREDENTIAL, TEST_DOUBLE


ROOT = Path(__file__).resolve().parents[2]
WALK = ROOT / 'tests/way-image/walk.py'
KEYS = ROOT / 'image/secureboot/keys.sh'
TEST_FILES = ROOT / 'tests/way-image'
PATH = re.compile(r'/(?:boot|etc|opt|usr|var)/[A-Za-z0-9_./@-]+')
SOURCE = re.compile(r'tests/way-image/([A-Za-z0-9_.-]+)')
# The product root script deliberately installs this labelled consent example.
# It is not a private-walk write, even though the unit's name contains "image".
RESTART_DEMO = frozenset({'usr/local/bin/way-restart-demo',
                          'etc/systemd/system/way-image-restart.service',
                          'etc/systemd/system/way-seats-restart@.service'})


def private_walk_paths(source=None):
    """Paths written by the two debugfs installers, including their optional drop-ins.

    Refuse unfamiliar changes to the source grammar instead of silently shrinking the rule.
    """
    source = WALK.read_text() if source is None else source
    tree = ast.parse(source)
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    names = ('install_kiosk_probe', 'install_flush_at_stop')
    if not all(name in functions for name in names):
        raise ValueError('private walk installer missing')
    paths, references = set(), set()
    for name in names:
        body = ast.get_source_segment(source, functions[name])
        if 'debugfs' not in body or 'write ' not in body:
            raise ValueError(f'{name} no longer has the expected debugfs writes')
        for node in ast.walk(functions[name]):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                paths.update(path.lstrip('/') for path in PATH.findall(node.value))
                references.update(SOURCE.findall(node.value))
    assignments = {node.targets[0].id: node.value for node in tree.body
                   if isinstance(node, ast.Assign) and len(node.targets) == 1
                   and isinstance(node.targets[0], ast.Name)}
    for prefix in ('SHUTDOWN_STATUS', 'HANG_PROBE'):
        name = prefix + '_DROPIN'
        value = assignments.get(name)
        if not isinstance(value, ast.BinOp) or not isinstance(value.left, ast.Name) or \
                not isinstance(value.op, ast.Add) or not isinstance(value.right, ast.Constant):
            raise ValueError(f'{name} no longer has a literal installed path')
        folder = assignments.get(value.left.id)
        if not isinstance(folder, ast.Constant) or not isinstance(folder.value, str):
            raise ValueError(f'{name} folder is not literal')
        paths.add((folder.value + value.right.value).lstrip('/'))
        source_name = assignments.get(prefix + '_SOURCE')
        if not isinstance(source_name, ast.BinOp) or not isinstance(source_name.right, ast.Constant):
            raise ValueError(f'{prefix} source is not literal')
        references.update(SOURCE.findall(source_name.right.value))
    # A new test-only unit or drop-in must be staged by the private walk and
    # hence discovered above; leaving it unclassified fails the image check.
    candidates = set()
    for path in TEST_FILES.iterdir():
        if path.name.startswith('PRIVATE') or path.is_symlink() or not path.is_file():
            continue
        if path.suffix in ('.service', '.conf'):
            candidates.add(path.name)
        elif path.suffix in ('.sh', '.py'):
            with path.open('rb') as stream:
                if b'# Test-only' in stream.read(256):
                    candidates.add(path.name)
    if candidates - references:
        raise ValueError(f'unclassified test-only walk source: {sorted(candidates - references)}')
    if not paths or not references:
        raise ValueError('private walk paths could not be discovered')
    if paths & RESTART_DEMO:
        raise ValueError('the labelled restart demonstration became a private-walk write')
    product = (ROOT / 'image/debian/root.sh').read_text()
    if "cat > /usr/local/bin/way-restart-demo <<'WRAPPER'" not in product or \
            'exec systemctl start way-image-restart.service' not in product or \
            'exec systemctl start "way-seats-restart@$user.service"' not in product or \
            not all((ROOT / 'image/guest' / name).is_file()
                    for name in ('way-image-restart.service', 'way-seats-restart@.service')):
        raise ValueError('the labelled restart demonstration is no longer the product source')
    return frozenset(paths)


def private_key_names(source=None):
    """Names of private keys that the Secure Boot scratch requires, from keys.sh."""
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


def members(system, folder):
    """Immediate children of an ext4 directory, including links and special files."""
    number, kind = 2, 0o040000
    for part in folder.strip('/').split('/'):
        if kind != 0o040000:
            return ()
        found = next(((child, child_kind) for child, child_kind, name
                      in system.entries(system.inode(number)) if name == part), None)
        if found is None:
            return ()
        number, kind = found
    if kind != 0o040000:
        return (folder,)
    return tuple(f'{folder}/{name}' for _, _, name in system.entries(system.inode(number))
                 if name not in ('.', '..'))


def exists(system, path):
    number, kind = 2, 0o040000
    for part in path.strip('/').split('/'):
        if kind != 0o040000:
            return False
        found = next(((child, child_kind) for child, child_kind, name
                      in system.entries(system.inode(number)) if name == part), None)
        if found is None:
            return False
        number, kind = found
    return True


def findings(tree, source=None, key_source=None):
    """Forbidden root paths; a returned finding makes image/packages/check.py fail."""
    targets = private_walk_paths(source)
    keys = private_key_names(key_source)
    found = []
    for path in sorted(targets):
        if exists(tree.system, path):
            found.append(f'private walk artifact {path}')
    for folder in ('etc/wayllm/keys', 'etc/wayllm/providers.d'):
        for path in members(tree.system, folder):
            found.append(f'preloaded provider configuration or credential {path}')
    for path in sorted(tree.files):
        if path.rsplit('/', 1)[-1] in keys:
            found.append(f'private test key {path}')
        if path.startswith(('boot/', 'etc/way/', 'etc/wayllm/', 'usr/lib/way-image/',
                            'usr/lib/way-prompt/', 'usr/local/bin/')) and \
                re.search(r'(?:fault|failure)[-_]?inject|mock[-_]?provider', path, re.I):
            found.append(f'test or fault-injection file {path}')
        if path.startswith(('etc/wayllm/', 'usr/lib/way-image/',
                            'usr/lib/way-prompt/', 'usr/local/bin/')) and \
                tree.files[path].size <= 1024 * 1024 and \
                (any(marker in tree.read(path) for marker in CREDENTIAL + TEST_DOUBLE) or
                 (path.startswith('etc/wayllm/') and b'mock' in tree.read(path).lower())):
            found.append(f'test credential or mock marker in {path}')
    return found
