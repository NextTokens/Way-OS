#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline refusal of private-walk and other test content in a shipped root.

Walk write targets and source bytes are derived from the walk itself. Every
unowned image file is inspected; no private disk, key, or network is needed.
"""
import ast
import hashlib
from pathlib import Path
import re
import stat

import ext4
from product_ai_check import CREDENTIAL, TEST_DOUBLE


ROOT = Path(__file__).resolve().parents[2]
WALK = ROOT / 'tests/way-image/walk.py'
KEYS = ROOT / 'image/secureboot/keys.sh'
TEST_FILES = ROOT / 'tests/way-image'
UNKNOWN = '<dynamic>'
# The only walk entry points authorized to install onto its private disk.
# Their AST and the complete walk AST are pinned: a new helper, call form,
# import, or installer must be reviewed before an image can pass this rule.
WALK_AST_SHA256 = '838368e9d489b6903085a4750287d9ff7ea5349bf9cb1af71020bba81d8a133f'
INSTALLER_AST_SHA256 = {
    'walk.install_kiosk_probe': 'aea1e54c774a49af07bbdfe48406875b5d153863fd150ee58bde3f508ecce253',
    'walk.install': '3a33351d67ca37dfa8469faf6ef4d577b4609805d98644cfa94e12f7fce70098',
    'walk.install_dropin': '92d4bba4fba6200d281461e05894337481d1e234716ddce2e4fc7ca8ce4aaf1a',
    'walk.install_flush_at_stop': '8f225c263f730ac73face390e74e08c8481a825cba9d3ea2314f814c9b2aa1f0',
    'walk.install_with_kiosk_probe': '06142bf1f5bfa6769767a7afd871ceb22841f3809d40973b57073b3eaa950f0e',
}
# Direct in-repo Python imports of walk.py. A changed import statement changes
# WALK_AST_SHA256; a changed imported module changes its own AST pin here.
WALK_IMPORT_AST_SHA256 = {
    'tools/toolroot_path.py': '5d0d52bdca4c0705c5dbc7d6293978be29324e3b1f879f6c534318e70de98b45',
    'tests/way-desktop/drive.py': '655f9ff52cece6f1817bb1fa0d8a5044ed09e1e6b0adbfd2b4540dd10b4e5755',
    'tests/way-sak/phrase_image.py': '8d5d3c190319737a0e189388211a12b07aaedcc86f319ab44fa4aaad7d17b0f9',
    'image/reproducible.py': 'ff04a0e7117adfc208bc0ea3ad102ff1711721625d85ff56fe56b1318842d5fa',
    'tools/readback.py': 'cbd44d9f3f9db07867d4feda59b8b82e2e4e339fcdfa46603ee0c7abbe8e8c22',
    'tests/way-image/screens.py': '39c9c41f632efacd2d81d5178ba688027486ccb7827ccf0816868c16dcd80ad2',
}
# Every file below tests/way-image is inventoried, regardless of its suffix.
# This catches a new unmarked .sh, .path or other walk source before classification.
TEST_FILES_SHA256 = '656269f38fd8499db9228dbe9ef444b84e988630e1522a4e696cb2de2937c82b'
# The root script installs this labelled consent example. It is not a walk write.
RESTART_DEMO = frozenset({'usr/local/bin/way-restart-demo',
                          'etc/systemd/system/way-image-restart.service',
                          'etc/systemd/system/way-seats-restart@.service'})
FAULT_NAME = re.compile(r'(?:fault|failure)[-_]?inject|inject[-_]?fault|fail[-_]?inject|'
                        r'fault[-_]?inj|mock[-_]?provider|provider[-_]?mock', re.I)
PRIVATE_PEM = re.compile(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
MOCK_SETTING = re.compile(rb'(?i)\b(?:name|provider)\s*=\s*mock\b')
MARKERS = CREDENTIAL + TEST_DOUBLE
OVERLAP = 256
# These four product artifacts contain a marker as data. The three immutable
# payloads are pinned to the built preview's bytes; the manifest exception is
# confined to its source-list line, whose digest changes with each build.
PRODUCT_MARKERS = {
    'usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js':
        ('AI MOCK UI provenance styling', '7e8c79dc755adc9378bcff40d29fdf32e60642750cbe684919c2d909aa553ff6',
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


def _ast_digest(node):
    return hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()


def _approved_walk(syntax):
    """Refuse changed private-disk call structure before deriving its known writes."""
    installers = {'walk.' + node.name: node for node in syntax.body
                  if isinstance(node, ast.FunctionDef) and node.name.startswith('install')}
    if installers.keys() != INSTALLER_AST_SHA256.keys():
        raise ValueError(f'unapproved walk installer entry points: {sorted(installers)}')
    for name, node in installers.items():
        if _ast_digest(node) != INSTALLER_AST_SHA256[name]:
            raise ValueError(f'unapproved walk installer structure: {name}')
    if _ast_digest(syntax) != WALK_AST_SHA256:
        raise ValueError('unapproved walk structure: an import, helper, or call site changed')
    for name, digest in WALK_IMPORT_AST_SHA256.items():
        path = ROOT / name
        if path.name.startswith('PRIVATE') or path.is_symlink() or not path.is_file() or \
                _ast_digest(ast.parse(path.read_text())) != digest:
            raise ValueError(f'unapproved walk imported module: {name}')
    names = []
    for path in TEST_FILES.rglob('*'):
        if path.name.startswith('PRIVATE'):
            raise ValueError('unapproved private-named walk source')
        if path.is_symlink() or path.is_file():
            names.append(str(path.relative_to(TEST_FILES)))
    if hashlib.sha256('\n'.join(sorted(names)).encode()).hexdigest() != TEST_FILES_SHA256:
        raise ValueError('unapproved walk test source inventory')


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
    return bytes(matches[0], 'utf-8').decode('unicode_escape').encode('utf-8')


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

    The approved walk and its local imports are pinned by AST. An unfamiliar
    installation form fails before this bounded interpreter can miss its write.
    """
    text = WALK.read_text() if source is None else source
    syntax = ast.parse(text)
    _approved_walk(syntax)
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
    for path in TEST_FILES.iterdir():
        if path.name.startswith('PRIVATE') or path.is_symlink() or not path.is_file():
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


def findings(tree, source=None, key_source=None, owned=None):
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
    for path in _symlinks(system):
        if path.rsplit('/', 1)[-1].startswith('PRIVATE'):
            found.append(f'forbidden private-named link {path}')
        if FAULT_NAME.search(path):
            found.append(f'test or fault-injection link {path}')
        try:
            _resolve(system, path)
        except ValueError as error:
            found.append(str(error))
    for path in sorted(tree.files):
        if path in owned:
            continue
        if path.rsplit('/', 1)[-1].startswith('PRIVATE'):
            found.append(f'forbidden private-named file {path}')
            continue
        if path.rsplit('/', 1)[-1] in keys:
            found.append(f'private test key {path}')
        if FAULT_NAME.search(path):
            found.append(f'test or fault-injection file {path}')
        digest = hashlib.sha256()
        tail = b''
        hits = set()
        manifest = bytearray() if path == 'etc/way/image-manifest' else None
        for chunk in _stream(system, tree.files[path]):
            digest.update(chunk)
            if manifest is not None and len(manifest) <= 1024 * 1024:
                manifest.extend(chunk)
            window = tail + chunk
            hits.update(marker for marker in MARKERS if marker in window)
            if PRIVATE_PEM.search(window):
                hits.add(b'private PEM key')
            if MOCK_SETTING.search(window):
                hits.add(b'mock setting')
            tail = window[-OVERLAP:]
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
