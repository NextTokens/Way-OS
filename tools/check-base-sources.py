#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Count fetch vocabulary in tracked build and test inputs.

This guard makes the list of fetches from the earlier base's vendor and through
the build machine's package configuration unable to grow by an ordinary edit;
its exact counts also show the list shrink. It does not defend against an author
who deliberately assembles a tool name or encodes a program. Builder and test
guests need a recording relay limited to approved hosts for that purpose.
The sorted tracked vocabulary, word baseline, helper list and configuration
class file carry the review seals as visible lines. Counts can shrink freely;
a rise needs a reviewed baseline line. The reader keeps comment words as rows
because shell here-documents make broad comment subtraction uncertain.
Declared helpers, including shapes beyond derivation, count by name. A newly
derived helper is reported until declared. Dynamically computed source paths
remain a limit; the relay must check actual destinations.
"""

import argparse
import ast
from collections import Counter, defaultdict
import hashlib
import posixpath
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import time
from urllib.parse import unquote, urlsplit

LIMIT = 4 * 1024 * 1024
CLASSES = {'vendor', 'host-config', 'guest-pin', 'pinned-source', 'computed', 'mention'}
CONFIG_CLASSES = CLASSES | {'config-local'}
STRICT = {'vendor', 'host-config'}
MENTION_REASONS = {'comment', 'fixture', 'no-network', 'runtime-client', 'guard-text',
                   'local-data', 'diagnostic', 'local-operand', 'no-source'}

# The four reviewed vocabulary kinds live in one small tracked file. It is
# excluded from its own lexical count, as the baseline is.
VOCAB_NAME = Path('tools/base-source-vocabulary.tsv')
FETCH_CALL = re.compile(r'(?<![A-Za-z0-9_])fetch\s*\(')
GIT_COMMAND = re.compile(r'(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)git(?![A-Za-z0-9_-])')
GIT_REMOTE = re.compile(
    r'(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)(?:clone|fetch|pull|ls-remote|'
    r'submodule[ \t]+(?:add|update)|lfs[ \t]+(?:fetch|pull|clone)|remote[ \t]+update)'
    r'(?![A-Za-z0-9_-])')
SNAP_COMMAND = re.compile(r'(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)snap(?![A-Za-z0-9_-])')
SNAP_FETCH = re.compile(r'(?<![A-Za-z0-9_])(?:install|refresh|download|switch)(?![A-Za-z0-9_-])')

BASELINE_NAME = Path('tools/base-sources-baseline.tsv')
CONFIG_NAME = Path('tools/base-source-configs.tsv')
CONFIG_CLASSES_NAME = Path('tools/base-source-config-classes.tsv')
HELPERS_NAME = Path('tools/base-source-helpers.tsv')
INVENTORY_FILES = {BASELINE_NAME, CONFIG_NAME, CONFIG_CLASSES_NAME,
                   HELPERS_NAME, VOCAB_NAME}

# Selection is intentionally broader than the licence check: it adds data
# configuration (.env, .conf, .json, .list, .in, .lock, .txt and extensionless
# text). Prose cannot execute; licence texts are inputs to human review.
# Pictures, including SVG templates, and known binary formats cannot be
# tokenized as executable input. Patch additions are scanned as build input.
# An unknown binary format is selected and refused cleanly.
PROSE_SUFFIXES = {'.md', '.rst', '.adoc', '.tsv'}
KERNEL_PATCH = '.patch'
BINARY_SUFFIXES = {'.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.pdf',
                   '.waym', '.wayv', '.woff', '.woff2', '.ttf', '.otf',
                   '.qcow2', '.img', '.gz', '.xz', '.zst', '.deb', '.sig'}


class GuardError(Exception):
    pass


def tracked(root):
    result = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'], capture_output=True)
    if result.returncode:
        raise GuardError('git ls-files failed')
    try:
        return sorted(Path(item.decode('utf-8')) for item in result.stdout.split(b'\0') if item)
    except UnicodeDecodeError as error:
        raise GuardError('tracked path has invalid UTF-8') from error


def selected(path):
    name = path.name
    if path in INVENTORY_FILES or path.parts[:1] == ('LICENSES',):
        return False
    if path.suffix in PROSE_SUFFIXES | BINARY_SUFFIXES:
        return False
    if name.endswith('.svg.in'):
        return False
    if name.startswith(('README', 'LICENSE', 'COPYING')):
        return False
    return True


def config_kind(path, text):
    """Kinds that can change a fetch through configuration without a command edit.

    Workflow, cloud-init, container, submodule, APT source/preference, image
    environment, and package/toolchain/registry manifests are recognized by
    tracked path or cloud-init marker. A .list outside image/packages is treated
    as a possible APT source.
    """
    name = path.name
    if path.parts[:2] == ('.github', 'workflows') and path.suffix in {'.yml', '.yaml'}:
        return 'workflow'
    if path.parts[:2] == ('.github', 'actions') and name in {'action.yml', 'action.yaml'}:
        return 'workflow'
    if name.startswith(('Dockerfile', 'Containerfile')) or name.lower().endswith('.dockerfile'):
        return 'container'
    if name in {'compose.yml', 'compose.yaml', 'docker-compose.yml', 'docker-compose.yaml'}:
        return 'container'
    if name == '.gitmodules':
        return 'submodules'
    if (name == 'user-data' and 'seed' in path.parts) or text.lstrip().startswith('#cloud-config'):
        return 'cloud-init'
    if path.parts[:2] == ('image', 'packages') and path.suffix == '.list':
        return 'package-selection'
    if (name == 'sources.list' or path.suffix in {'.sources', '.pref', '.list'} or
            name == 'preferences' or 'apt.conf.d' in path.parts):
        return 'apt-sources'
    if (path.suffix == '.env' or name in {'Cargo.toml', 'Cargo.lock', 'rust-toolchain',
            'rust-toolchain.toml', 'pyproject.toml', 'package.json', 'package-lock.json',
            'pnpm-lock.yaml', 'yarn.lock', '.npmrc', '.yarnrc', 'pip.conf', 'poetry.lock',
            'setup.py', 'setup.cfg'} or
            path.parts[-2:] in {('.cargo', 'config'), ('.cargo', 'config.toml')} or
            name.startswith(('requirements', 'constraints')) and path.suffix == '.txt' or
            path.parts[:1] == ('debian',) and name == 'control'):
        return 'package-config'
    return None


def display_path(path, root):
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        try:
            return path.resolve().relative_to(root).as_posix()
        except (ValueError, OSError, RuntimeError):
            return path.name


def read_bounded(path, root):
    try:
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            destination = path.resolve(strict=True)
            if not destination.is_relative_to(root):
                raise GuardError(f'{display_path(path, root)}: link leaves repository')
            raise GuardError(f'{display_path(path, root)}: selected file is a link')
        if not stat.S_ISREG(mode):
            raise GuardError(f'{display_path(path, root)}: not a regular file')
        if not mode & 0o444:
            raise GuardError(f'{display_path(path, root)}: unreadable file')
        if path.stat().st_size > LIMIT:
            raise GuardError(f'{display_path(path, root)}: file exceeds scan limit')
        with path.open('rb') as stream:
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise GuardError(f'{display_path(path, root)}: file exceeds scan limit')
        if b'\0' in data:
            raise GuardError(f'{display_path(path, root)}: binary input')
        return data.decode('utf-8')
    except OSError as error:
        detail = error.strerror or type(error).__name__
        raise GuardError(f'{display_path(path, root)}: unreadable or invalid encoding: {detail}') from error
    except (UnicodeDecodeError, RuntimeError) as error:
        raise GuardError(f'{display_path(path, root)}: unreadable or invalid encoding: {error}') from error


def pin_values(text):
    values = defaultdict(set)
    for line in text.splitlines():
        match = re.fullmatch(r'\s*(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)=(?:"([^"]*)"|\'([^\']*)\'|([^#\s]+))\s*', line)
        if match:
            values[match.group(1)].add(next(part for part in match.groups()[1:] if part is not None))
    return values


def approved_sources(root, paths, vocabulary):
    names = ('tools/instance/debian/image.env', 'tools/instance/debian/archive-pins',
             'kernel/base.env', 'tools/fetch-kernel.sh')
    contents = {}
    for name in names:
        if Path(name) not in paths:
            raise GuardError(f'approved pin is not tracked: {name}')
        contents[name] = read_bounded(root / name, root)
    image = pin_values(contents[names[0]])
    kernel = pin_values(contents[names[2]])
    fetcher = pin_values(contents[names[3]])

    def one(values, key):
        options = values.get(key, set())
        if len(options) != 1:
            raise GuardError(f'approved pin {key} is absent or ambiguous')
        return next(iter(options))

    snapshot = re.findall(r'^snapshot\s+(\S+)\s*$', contents[names[1]], re.M)
    if len(snapshot) != 1 or not re.fullmatch(r'\d{8}T\d{6}Z', snapshot[0]):
        raise GuardError('snapshot pin is absent or malformed')
    version = one(kernel, 'WL_KERNEL_VERSION')
    if not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', version) or not re.fullmatch(r'[0-9a-f]{64}', one(kernel, 'WL_KERNEL_SHA256')):
        raise GuardError('kernel pin is malformed')
    site = one(fetcher, 'SITE')
    if site != 'https://cdn.kernel.org/pub/linux/kernel/v${VERSION%%.*}.x':
        raise GuardError('kernel fetch site differs from its pin')
    exact = {
        one(image, 'WL_INSTANCE_SITE').rstrip('/') + '/SHA512SUMS',
        one(image, 'WL_INSTANCE_SITE').rstrip('/') + '/' + one(image, 'WL_INSTANCE_IMAGE'),
        f'https://cdn.kernel.org/pub/linux/kernel/v{version.split(".")[0]}.x/linux-{version}.tar.xz',
        f'https://cdn.kernel.org/pub/linux/kernel/v{version.split(".")[0]}.x/sha256sums.asc',
    }
    prefixes = {one(image, 'WL_ARCHIVE_URL').rstrip('/') + '/' + snapshot[0],
                one(image, 'WL_ARCHIVE_SECURITY_URL').rstrip('/') + '/' + snapshot[0]}
    for value in exact | prefixes:
        try:
            parsed = urlsplit(value)
            host = parsed.hostname or ''
        except ValueError as error:
            raise GuardError('approved pin has an invalid URL') from error
        if (parsed.scheme != 'https' or parsed.port is not None or not host or
                vendor_host(host, vocabulary) or any(part in {'.', '..'} for part in unquote(parsed.path).split('/'))):
            raise GuardError('approved pin is not a non-vendor HTTPS path')
    return exact, prefixes


def vendor_host(host, vocabulary):
    host = host.lower()
    return any(host == suffix or host.endswith('.' + suffix) for suffix in vocabulary['vendor'])


def is_approved(value, approved):
    try:
        parsed = urlsplit(value)
        if parsed.scheme != 'https' or parsed.port is not None or not parsed.hostname:
            return False
        if any(part in {'.', '..'} for part in unquote(parsed.path).split('/')):
            return False
    except ValueError:
        return False
    exact, prefixes = approved
    return value in exact or any(value == prefix or value.startswith(prefix + '/') for prefix in prefixes)


def physical_lines(text):
    """Split only at LF; other Unicode separators remain part of a command."""
    return re.findall(r'[^\n]*\n|[^\n]+$', text)


def occurrences(text, path, vocabulary, helper_names=()):
    found = defaultdict(list)
    for word, pattern in vocabulary['patterns'].items():
        if word not in text:
            continue
        found[word].extend((match.start(), match.end()) for match in pattern.finditer(text))
    found['vendor-name'].extend((match.start(), match.end())
                                for match in vocabulary['vendor_pattern'].finditer(text))
    if path.suffix in {'.js', '.jsx', '.ts', '.tsx'}:
        found['fetch()'].extend((match.start(), match.end())
                                for match in FETCH_CALL.finditer(text))
    # Keep offsets while joining shell's backslash-newline logical lines.
    logical = re.sub(r'\\\r?\n[ \t]*', lambda match: ' ' * len(match.group()), text)
    for match in GIT_COMMAND.finditer(logical):
        start = logical.rfind('\n', 0, match.start()) + 1
        end = logical.find('\n', match.end())
        if GIT_REMOTE.search(logical[start:end if end >= 0 else len(logical)]):
            found['git-remote'].append((match.start(), match.end()))
    for match in SNAP_COMMAND.finditer(logical):
        start = logical.rfind('\n', 0, match.start()) + 1
        end = logical.find('\n', match.end())
        if SNAP_FETCH.search(logical[start:end if end >= 0 else len(logical)]):
            found['snap'].append((match.start(), match.end()))
    for name in helper_names:
        pattern = re.compile(r'(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)' +
                             re.escape(name) + r'(?![A-Za-z0-9_-])')
        found['helper:' + name].extend((match.start(), match.end())
                                       for match in pattern.finditer(text))
    return found


def accounted(text, found, approved, path):
    """Account only complete, simple calls whose local or pinned behavior is certain.

    The reader accepts only the specific spans proven by its local rules.
    It never authorizes a whole file.
    """
    accepted = defaultdict(set)
    # The exact APT configuration directory segment is a path, not a command.
    for match in re.finditer(r'(?<![A-Za-z0-9_.-])(?:etc|usr/lib|var/lib|var/cache)/(apt)/', text):
        accepted['apt'].add((match.start(1), match.end(1)))
    for match in re.finditer(r'/(apt)(?=\.(?:conf|list|sources|pref))', text):
        accepted['apt'].add((match.start(1), match.end(1)))
    for match in re.finditer(r'\.(rustup)(?=/|\s|[\'\"]|$)', text):
        accepted['rustup'].add((match.start(1), match.end(1)))
    for word in found:
        if word.startswith('helper:'):
            name = word.split(':', 1)[1]
            if path.suffix == '.py':
                declarations = (
                    re.compile(r'(?m)^[ \t]*(' + re.escape(name) + r')[ \t]*='),
                    re.compile(r'(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+(' +
                               re.escape(name) + r')[ \t]*\('))
            else:
                declarations = (re.compile(r'(?m)^[ \t]*(' + re.escape(name) +
                                           r')\s*\(\s*\)\s*\{'),)
            for declaration in declarations:
                accepted[word].update((match.start(1), match.end(1))
                                      for match in declaration.finditer(text))
    offset = 0
    for line in physical_lines(text):
        body = line.rstrip('\r\n')
        if body.lstrip().startswith('RestrictAddressFamilies='):
            for word in ('AF_INET', 'AF_INET6', 'PF_INET', 'PF_INET6'):
                accepted[word].update(span for span in found[word]
                                      if offset <= span[0] and span[1] <= offset + len(body))
        if path.suffix in {'.sh', '.bash'}:
            local_apt = re.compile(
                r'(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)(apt-get|apt|aptitude)\s+'
                r'(?:(?:-s|--simulate|--dry-run)\s+'
                r'(?:install|purge|upgrade|dist-upgrade)|'
                r'(?:-y\s+)?(?:purge|clean|autoclean|check))\b')
            for match in local_apt.finditer(body):
                accepted[match.group(1)].add((offset + match.start(1), offset + match.end(1)))
        # A direct package command with its own no-network switch is local.
        # The option must precede the argument separator; a shell wrapper,
        # substitution or compound statement remains unaccounted.
        if not re.search(r'[;|&`]|\$\(', body) and not body.lstrip().startswith('#'):
            try:
                parts = shlex.split(body, comments=True)
            except ValueError:
                parts = []
            if parts:
                first = Path(parts[0]).name
                args = parts[1:parts.index('--') if '--' in parts else len(parts)]
                if (first == 'cargo' and any(flag in args for flag in {'--offline', '--frozen'}) and
                        not any(arg.startswith('+') for arg in args)):
                    hit = re.search(r'\bcargo\b', body)
                    if hit:
                        accepted['cargo'].add((offset + hit.start(), offset + hit.end()))
                apt_args = parts[1:]
                apt_prefix = []
                while apt_args and apt_args[0] in {'-y', '-s', '--simulate', '--dry-run'}:
                    apt_prefix.append(apt_args[0])
                    apt_args = apt_args[1:]
                subcommand = apt_args[0] if apt_args else None
                simulated = any(flag in apt_prefix for flag in {'-s', '--simulate', '--dry-run'})
                if (first in {'apt', 'apt-get', 'aptitude'} and
                        (subcommand in {'clean', 'autoclean', 'check'} or
                         simulated and subcommand in {'install', 'purge', 'upgrade', 'dist-upgrade'})):
                    hit = re.search(r'(?<![\w-])' + re.escape(first) + r'(?![\w-])', body)
                    if hit:
                        accepted[first].add((offset + hit.start(), offset + hit.end()))
        match = re.fullmatch(r'\s*command\s+-[vV]\s+([A-Za-z][\w-]*)\s*', body)
        if match:
            word = match.group(1)
            if word in found:
                accepted[word].add((offset + match.start(1), offset + match.end(1)))
        match = re.fullmatch(r'\s*(?:/usr/bin/)?(curl|wget)\s+(https://\S+)\s*', body)
        if match and is_approved(match.group(2), approved):
            command = match.group(1)
            accepted[command].add((offset + match.start(1), offset + match.end(1)))
        offset += len(line)
    if path.suffix == '.py':
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            tree = None
        if tree is not None:
            lines = physical_lines(text)
            starts = [0]
            for line in lines:
                starts.append(starts[-1] + len(line))
            def ast_span(node):
                first = lines[node.lineno - 1]
                before = first.encode()[:node.col_offset].decode()
                start = starts[node.lineno - 1] + len(before)
                last = lines[node.end_lineno - 1]
                end = starts[node.end_lineno - 1] + len(last.encode()[:node.end_col_offset].decode())
                return start, end

            for node in ast.walk(tree):
                if isinstance(node, (ast.List, ast.Tuple)):
                    for index, element in enumerate(node.elts):
                        if (index > 0 and isinstance(element, ast.Constant) and element.value == 'apt' and
                                isinstance(node.elts[index - 1], ast.Constant) and node.elts[index - 1].value in {'etc', 'cache'}):
                            start, end = ast_span(element)
                            accepted['apt'].update(span for span in found['apt']
                                                   if start <= span[0] and span[1] <= end)
                if not isinstance(node, (ast.List, ast.Tuple)) or len(node.elts) < 2:
                    continue
                first, second = node.elts[:2]
                if (isinstance(first, ast.Constant) and first.value == '/usr/lib/apt/apt-helper' and
                        isinstance(second, ast.Constant) and second.value == 'cat-file'):
                    start, end = ast_span(first)
                    accepted['apt-helper'].update(span for span in found['apt-helper']
                                                  if start <= span[0] and span[1] <= end)
                if (not isinstance(first, ast.Constant) or first.value not in {'apt', 'apt-get', 'aptitude'} or
                        not isinstance(second, ast.Constant) or second.value not in
                        {'-s', '--simulate', '--dry-run', 'clean', 'autoclean', 'check'}):
                    continue
                if (second.value in {'-s', '--simulate', '--dry-run'} and
                        (len(node.elts) < 3 or not isinstance(node.elts[2], ast.Constant) or
                         node.elts[2].value not in {'install', 'purge', 'upgrade', 'dist-upgrade'})):
                    continue
                word = first.value
                line = lines[first.lineno - 1]
                start = starts[first.lineno - 1] + first.col_offset
                hit = re.search(re.escape(word), line[first.col_offset:])
                if hit:
                    accepted[word].add((start + hit.start(), start + hit.end()))
    if path.suffix == '.rs':
        # Cargo's build-script directives and this fixed diagnostic string
        # only write local metadata or an error message.
        for match in re.finditer(r'\bcargo:(?:rerun-if-changed|rerun-if-env-changed|rustc-env)=', text):
            accepted['cargo'].add((match.start(), match.start() + len('cargo')))
        for match in re.finditer(r'\.expect\("(cargo) sets this"\)', text):
            accepted['cargo'].add((match.start(1), match.end(1)))
    return accepted


def residual(text, approved, path, vocabulary, helper_names=()):
    found = occurrences(text, path, vocabulary, helper_names)
    safe = accounted(text, found, approved, path)
    return {word: len(set(spans) - safe[word]) for word, spans in found.items()
            if set(spans) - safe[word]}


def safe_name(name):
    path = Path(name)
    return bool(name and not path.is_absolute() and '..' not in path.parts and
                name == path.as_posix() and not any(char in name for char in '\t\r\n'))


def inventory_error(path, line, row, reason, root):
    shown = display_path(path, root)
    return GuardError(f'{shown}:{line}: {reason}; row={row!r}')


def tsv_lines(path, root, width, comments=False):
    try:
        raw = read_bounded(path, root)
    except GuardError as error:
        raise inventory_error(path, 0, '', str(error).replace(root.as_posix() + '/', ''), root) from error
    if not raw:
        return []
    lines = raw.split('\n')
    if lines[-1]:
        raise inventory_error(path, len(lines), lines[-1], 'TSV needs an LF-terminated line', root)
    rows = []
    previous = None
    for number, line in enumerate(lines[:-1], 1):
        encoded = line.encode('utf-8')
        if previous is not None and encoded <= previous:
            raise inventory_error(path, number, line, 'invalid, duplicate or unsorted row', root)
        previous = encoded
        if comments and line.startswith('#'):
            continue
        fields = line.split('\t')
        if '\r' in line or len(fields) != width or not all(fields):
            raise inventory_error(path, number, line, 'malformed TSV row', root)
        rows.append((number, line, fields))
    return rows


def load_vocabulary(root):
    path = root / VOCAB_NAME
    categories = defaultdict(list)
    previous = None
    for number, raw, (kind, word) in tsv_lines(path, root, 2, comments=True):
        if (kind not in {'vendor', 'command', 'download', 'api'} or
                previous is not None and raw <= previous or
                not re.fullmatch(r'[A-Za-z0-9_.:()\-]+', word)):
            raise inventory_error(path, number, raw, 'invalid, duplicate or unsorted row', root)
        categories[kind].append(word)
        previous = raw
    if (not all(categories[kind] for kind in ('vendor', 'command', 'download', 'api')) or
            'git-remote' not in categories['download'] or 'fetch()' not in categories['api'] or
            any(not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', word) for word in categories['vendor'])):
        raise inventory_error(path, 0, '', 'fetch vocabulary is incomplete', root)
    ordinary = categories['command'] + categories['download'] + categories['api']
    patterns = {word: re.compile(r'(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)' +
                                 re.escape(word) + r'(?![A-Za-z0-9_-])')
                for word in ordinary if word not in {'git-remote', 'fetch()', 'snap'}}
    vendor_pattern = re.compile(
        r'(?<![A-Za-z0-9_.])(?<![A-Za-z0-9_]-)(?:[A-Za-z0-9-]+\.)*(?:' +
        '|'.join(re.escape(word) for word in categories['vendor']) +
        r')(?![A-Za-z0-9_.-])', re.I)
    categories['patterns'] = patterns
    categories['vendor_pattern'] = vendor_pattern
    categories['words'] = set(ordinary) | {'vendor-name'}
    return categories


def parse_word_rows(path, root, allowed):
    rows = []
    seen = set()
    previous = None
    for number, raw, (file, word, count, kind, owner, reason) in tsv_lines(path, root, 6):
        key = (file, word, kind, owner, reason)
        if (not safe_name(file) or
                word not in allowed and not re.fullmatch(r'helper:[A-Za-z_][A-Za-z_0-9]*', word) or
                not re.fullmatch(r'[1-9][0-9]*', count) or
                kind not in CLASSES or kind == 'mention' and reason not in MENTION_REASONS or
                key in seen or previous is not None and raw <= previous):
            raise inventory_error(path, number, raw, 'invalid, duplicate or unsorted row', root)
        seen.add(key)
        previous = raw
        rows.append((file, word, int(count), kind, owner, reason))
    return rows


def load_baseline(path, root, allowed):
    return parse_word_rows(path, root, allowed)


def load_configs(root):
    path = root / CONFIG_NAME
    rows = {}
    previous = None
    for number, raw, (file, digest, kind, owner, reason) in tsv_lines(path, root, 5):
        if (not safe_name(file) or not re.fullmatch(r'[0-9a-f]{64}', digest) or
                kind not in CONFIG_CLASSES or kind == 'mention' and reason not in MENTION_REASONS or
                file in rows or previous is not None and raw <= previous):
            raise inventory_error(path, number, raw, 'invalid, duplicate or unsorted row', root)
        prefix = 'sha256=' + digest[:12] + ' '
        if kind != 'mention' and (not reason.startswith(prefix) or not reason[len(prefix):].strip()):
            raise inventory_error(path, number, raw, 'config reason must be reviewed with its digest', root)
        rows[file] = (digest, kind, owner, reason)
        previous = raw
    return rows


def load_config_classes(root):
    path = root / CONFIG_CLASSES_NAME
    classes = {}
    previous = None
    for number, raw, (file, kind) in tsv_lines(path, root, 2):
        if (not safe_name(file) or kind not in CONFIG_CLASSES or
                file in classes or previous is not None and raw <= previous):
            raise inventory_error(path, number, raw, 'invalid, duplicate or unsorted row', root)
        classes[file] = kind
        previous = raw
    return classes


def derived_forwarders(texts, vocabulary):
    """Find bindings that pass arguments to a counted fetch tool."""
    candidates = set()
    commands = [word for word in vocabulary['command'] + vocabulary['download']
                if word != 'git-remote']
    command_word = r'(?:' + '|'.join(re.escape(word) for word in sorted(commands, key=len, reverse=True)) + r')'
    command_head = re.compile(
        r'^[ \t]*(?:(?:[A-Za-z_][A-Za-z_0-9]*=[^ \t]+[ \t]+)*'
        r'(?:exec[ \t]+)?(?:command[ \t]+)?(?:/usr/bin/)?)'
        + command_word + r'(?=[ \t]|$)')
    command_nested = re.compile(
        r'(?:\b(?:if|then|sudo)[ \t]+|\$\(|[;&|][ \t]*)'
        r'(?:/usr/bin/)?' + command_word + r'(?=[ \t]|$)')
    api_patterns = [vocabulary['patterns'][word] for word in vocabulary['api']
                    if word in vocabulary['patterns']]
    python_apis = {word.rstrip('()') for word in vocabulary['api']
                   if word not in {'fetch()', 'socket.socket' + '()'}}
    for file, value in texts.items():
        if (file.endswith(('.sh', '.bash')) or
                re.match(r'#!(?:/bin/(?:ba)?sh|/usr/bin/env[ \t]+(?:ba)?sh)(?:[ \t\r\n]|$)', value)):
            for match in re.finditer(r'(?m)^[ \t]*([A-Za-z_][A-Za-z_0-9]*)\s*\(\s*\)\s*\{', value):
                rest = value[match.end():]
                close = re.search(r'(?m)^[ \t]*\}|[; \t]\}(?:[;\n]|$)', rest)
                body = rest[:close.start()] if close else rest
                logical = re.sub(r'\\\r?\n[ \t]*', ' ', body)
                direct = any((command_head.search(line) or command_nested.search(line)) and
                             re.search(r'\$(?:[@*1-9]|\{[1-9]\})', line)
                             for line in physical_lines(logical) if not line.lstrip().startswith('#'))
                embedded = ('python3 -I -c' in body and
                            re.search(r'\$(?:[@*1-9]|\{[1-9]\})', body) and
                            any(pattern.search(body) for pattern in api_patterns))
                if direct or embedded:
                    candidates.add((file, match.group(1)))
        if file.endswith('.py'):
            try:
                tree = ast.parse(value)
            except (SyntaxError, ValueError):
                continue
            openers = set()
            for node in ast.walk(tree):
                if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and
                        isinstance(node.value.func, ast.Attribute) and
                        node.value.func.attr == 'build_opener'):
                    openers.update(target.id for target in node.targets if isinstance(target, ast.Name))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    parameters = {arg.arg for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs}
                    parameters.update(arg.arg for arg in (node.args.vararg, node.args.kwarg) if arg)
                    uses_argument = any(isinstance(child, ast.Name) and child.id in parameters
                                        for child in ast.walk(node))
                    calls_network = any(
                        isinstance(child, ast.Call) and (
                            (name := ast.unparse(child.func)) in python_apis or
                            any(name.endswith('.' + word) for word in python_apis) or
                            isinstance(child.func, ast.Attribute) and
                            child.func.attr == 'open' and isinstance(child.func.value, ast.Name) and
                            child.func.value.id in openers)
                        for child in ast.walk(node))
                    argv_network = any(
                        isinstance(child, (ast.List, ast.Tuple)) and child.elts and
                        isinstance(child.elts[0], ast.Constant) and isinstance(child.elts[0].value, str) and
                        Path(child.elts[0].value).name in commands and
                        any(isinstance(part, ast.Name) and part.id in parameters
                            for part in ast.walk(child))
                        for child in ast.walk(node))
                    if uses_argument and (calls_network or argv_network):
                        candidates.add((file, node.name))
                if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                item = node.value
                if (isinstance(item, (ast.List, ast.Tuple)) and item.elts and
                        isinstance(item.elts[0], ast.Constant) and
                        isinstance(item.elts[0].value, str) and
                        Path(item.elts[0].value).name in vocabulary['command'] + vocabulary['download']):
                    candidates.update((file, target.id) for target in targets if isinstance(target, ast.Name))
    return candidates


def load_helpers(root, texts, vocabulary):
    path = root / HELPERS_NAME
    declarations = []
    previous = None
    for number, raw, (file, name) in tsv_lines(path, root, 2, comments=True):
        if (not safe_name(file) or
                not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name) or
                previous is not None and raw <= previous):
            raise inventory_error(path, number, raw, 'invalid, duplicate or unsorted row', root)
        declarations.append((file, name))
        previous = raw
    derived = derived_forwarders(texts, vocabulary)
    listed = set(declarations)
    missing = sorted(derived - listed)
    stale = sorted((file, name) for file, name in listed
                   if file not in texts or not re.search(
                       r'(?m)^[ \t]*(?:def[ \t]+)?' + re.escape(name) + r'(?:[ \t]*\(|[ \t]*=)',
                       texts[file]))
    return sorted(listed | derived), missing, stale


def helper_scopes(texts, declarations):
    """Include a defining file and transitive shell source users.

    A dynamically computed source path is outside this static reachability
    bound and must be checked by the recording relay.
    """
    reverse = defaultdict(set)
    source_line = re.compile(r'''(?m)^[ \t]*(?:\.|source)[ \t]+(?:"([^"\n]+)"|'([^'\n]+)'|([^\s;]+))''')
    for file, text in texts.items():
        for match in source_line.finditer(text):
            literal = next(part for part in match.groups() if part is not None)
            literal = re.sub(r'^\$(?:WL|\{WL\})/', '', literal)
            for candidate in (literal, posixpath.normpath(posixpath.join(posixpath.dirname(file), literal))):
                if candidate in texts:
                    reverse[candidate].add(file)
    scopes = defaultdict(set)
    for definition, name in declarations:
        pending = [definition]
        seen = set()
        while pending:
            file = pending.pop()
            if file in seen:
                continue
            seen.add(file)
            scopes[file].add(name)
            pending.extend(reverse[file])
    return scopes


def suggest_inventory(root, baseline, actual, configs, configs_actual,
                      config_classes, helpers_new, helpers_stale):
    """Print review placeholders and exact counted values; never edit inventories."""
    expected = Counter()
    by_word = defaultdict(list)
    for row in baseline:
        expected[row[0], row[1]] += row[2]
        by_word[row[0], row[1]].append(row)
    word_rows = []
    for (file, word), actual_count in sorted(actual.items()):
        prior = expected.get((file, word), 0)
        if actual_count > prior and len(by_word[file, word]) == 1:
            _, _, _, kind, owner, reason = by_word[file, word][0]
            word_rows.append(f'# review raised {file} {word}: prior class {kind}; set the class after checking the new occurrences')
            word_rows.append(f'{file}\t{word}\t{actual_count}\t?\t{owner}\t{reason}')
        elif actual_count > prior:
            word_rows.append(f'{file}\t{word}\t{actual_count - prior}\t?\t?\t')
        elif actual_count < prior and len(by_word[file, word]) == 1:
            _, _, _, kind, owner, reason = by_word[file, word][0]
            word_rows.append(f'{file}\t{word}\t{actual_count}\t{kind}\t{owner}\t{reason}' if actual_count
                             else f'# delete {file}\t{word}')
        elif actual_count < prior:
            word_rows.append(f'# review {file}\t{word}\t{actual_count}\t?\t?\t')
    for file, word in sorted(set(expected) - set(actual)):
        word_rows.append(f'# delete {file}\t{word}')
    config_rows = []
    class_rows = []
    for file in sorted(set(configs_actual) | set(configs) | set(config_classes)):
        if file not in configs_actual:
            if file in configs:
                config_rows.append(f'# delete {file}')
            if file in config_classes:
                class_rows.append(f'# delete {file}')
            continue
        digest = configs_actual[file]
        if file not in configs:
            config_rows.append(f'{file}\t{digest}\t?\t?\t')
        elif digest != configs[file][0]:
            _, kind, owner, _ = configs[file]
            config_rows.append(f'{file}\t{digest}\t{kind}\t{owner}\tsha256={digest[:12]} ')
        if file not in config_classes or file in configs and config_classes[file] != configs[file][1]:
            class_rows.append(f'{file}\t?')
    helper_rows = [f'{file}\t{name}' for file, name in helpers_new]
    helper_rows.extend(f'# review or delete {file}\t{name}' for file, name in helpers_stale)
    for name, rows in ((BASELINE_NAME, word_rows), (CONFIG_NAME, config_rows),
                       (CONFIG_CLASSES_NAME, class_rows), (HELPERS_NAME, helper_rows)):
        if rows:
            print(f'# {name}')
            for row in sorted(rows):
                print(row)
    if not any((word_rows, config_rows, class_rows, helper_rows)):
        print('# no inventory rows to suggest')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--approved', action='store_true')
    parser.add_argument('--suggest', action='store_true')
    args = parser.parse_args()
    started = time.monotonic()
    try:
        root = args.repo.resolve()
        paths = tracked(root)
        if not INVENTORY_FILES.issubset(set(paths)):
            missing = sorted(INVENTORY_FILES - set(paths))[0]
            raise inventory_error(root / missing, 0, '', 'guard inventory is not tracked', root)
        baseline_path = args.baseline or root / BASELINE_NAME
        if not baseline_path.resolve().is_relative_to(root):
            raise inventory_error(baseline_path, 0, '', 'baseline must be inside the repository', root)
        vocabulary = load_vocabulary(root)
        approved = approved_sources(root, paths, vocabulary)
        if args.approved:
            for value in sorted(approved[0] | approved[1]):
                print('approved ' + value)
        texts = {}
        configs_actual = {}
        for path in paths:
            if not selected(path):
                continue
            if not safe_name(path.as_posix()):
                raise GuardError('tracked path cannot be represented in TSV')
            value = read_bounded(root / path, root)
            if path.suffix == KERNEL_PATCH:
                value = ''.join(line[1:] if line.startswith('+') and not line.startswith('+++')
                                else '\n' for line in physical_lines(value))
            texts[path.as_posix()] = value
            if config_kind(path, value):
                configs_actual[path.as_posix()] = hashlib.sha256(value.encode()).hexdigest()
        declarations, helper_new, helper_stale = load_helpers(root, texts, vocabulary)
        scopes = helper_scopes(texts, declarations)
        allowed_words = vocabulary['words'] | {'helper:' + name for _, name in declarations}
        baseline = load_baseline(baseline_path, root, allowed_words)
        configs = load_configs(root)
        config_classes = load_config_classes(root)
        actual = {}
        for file, value in texts.items():
            if file in configs_actual:
                continue
            for word, count in residual(value, approved, Path(file), vocabulary, scopes[file]).items():
                actual[file, word] = count
    except (GuardError, OSError, ValueError, TypeError, RecursionError) as error:
        print(f'source-guard: invalid input: {error}', file=sys.stderr)
        return 2
    expected = Counter()
    for file, word, count, _, _, _ in baseline:
        expected[file, word] += count
    new = {key: count for key, count in actual.items() if count > expected.get(key, 0)}
    stale = {key: count for key, count in expected.items() if actual.get(key, 0) < count}
    for (file, word), count in sorted(new.items()):
        print(f'source-guard: NEW {file} {word} {count} (baseline {expected.get((file, word), 0)})', file=sys.stderr)
    for (file, word), count in sorted(stale.items()):
        print(f'source-guard: STALE {file} {word} {actual.get((file, word), 0)} (baseline {count})', file=sys.stderr)
    config_new = sorted(set(configs_actual) - set(configs))
    config_stale = sorted(set(configs) - set(configs_actual))
    config_changed = sorted(file for file in configs_actual.keys() & configs.keys()
                            if configs_actual[file] != configs[file][0])
    for file in config_new:
        print(f'source-guard: NEW CONFIG {file}', file=sys.stderr)
    for file in config_stale:
        print(f'source-guard: STALE CONFIG {file}', file=sys.stderr)
    for file in config_changed:
        print(f'source-guard: CHANGED CONFIG {file}', file=sys.stderr)
    class_new = sorted(set(configs) - set(config_classes))
    class_stale = sorted(set(config_classes) - set(configs))
    class_changed = sorted(file for file in configs.keys() & config_classes.keys()
                           if configs[file][1] != config_classes[file])
    for file in class_new:
        print(f'source-guard: NEW CONFIG CLASS {file}', file=sys.stderr)
    for file in class_stale:
        print(f'source-guard: STALE CONFIG CLASS {file}', file=sys.stderr)
    for file in class_changed:
        print(f'source-guard: CHANGED CONFIG CLASS {file}', file=sys.stderr)
    for file, name in helper_new:
        print(f'source-guard: NEW HELPER {file} {name}', file=sys.stderr)
    for file, name in helper_stale:
        print(f'source-guard: STALE HELPER {file} {name}', file=sys.stderr)
    classes = Counter()
    for _, _, count, kind, _, _ in baseline:
        classes[kind] += count
    for _, kind, _, _ in configs.values():
        classes[kind] += 1
    strict_rows = sum(1 for row in baseline if row[3] in STRICT) + sum(
        1 for row in configs.values() if row[1] in STRICT)
    strict_count = sum(row[2] for row in baseline if row[3] in STRICT) + sum(
        1 for row in configs.values() if row[1] in STRICT)
    if args.strict and strict_count:
        print(f'source-guard: strict mode: {strict_rows} rows, {strict_count} occurrences in vendor and host-config classes', file=sys.stderr)
    good = not any((new, stale, config_new, config_stale, config_changed, class_new,
                    class_stale, class_changed, helper_new, helper_stale)) and not (args.strict and strict_count)
    detail = ', '.join(f'{name}={classes[name]}' for name in sorted(CONFIG_CLASSES))
    print(f'source-guard: {"PASS" if good else "FAIL"}: {len(texts)} files, {len(baseline)} word rows, '
          f'{len(configs)} config rows, {len(new) + len(config_new) + len(class_new) + len(helper_new)} new, '
          f'{len(stale) + len(config_stale) + len(class_stale) + len(helper_stale)} stale, '
          f'{len(config_changed) + len(class_changed)} changed; '
          f'{detail}; {time.monotonic() - started:.3f}s')
    if args.suggest:
        suggest_inventory(root, baseline, actual, configs, configs_actual,
                          config_classes, helper_new, helper_stale)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
