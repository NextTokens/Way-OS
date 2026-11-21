#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline source-bundle checks. All archive input is bounded and never extracted."""
import argparse
import contextlib
import hashlib
import io
import lzma
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import resource
import time

GATE = 2040109465
HEX = re.compile(r'^[0-9a-f]{64}$')
ATOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9+._:~\-]*$')
MAX_TEXT = 128 * 1024 * 1024
MAX_INDEX = 80 * 1024 * 1024
MAX_ENTRIES = 200000
MAX_ARCHIVE = 16 * 1024 ** 3
MAX_MEMBER = 2 * 1024 ** 3
MAX_COPYRIGHT = 2 * 1024 * 1024


class Refusal(Exception):
    """An input did not meet the bundle contract."""


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


def name(value):
    require(bool(value) and len(value.encode('utf-8')) <= 1024 and not value.startswith('/') and
            all(part not in ('', '.', '..') for part in value.split('/')) and
            all(c.isprintable() and c not in '\\\x7f' for c in value), 'invalid name')
    return value


def regular(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'file kind or size')
    return info.st_size


def small(path, limit):
    size = regular(path, limit)
    with path.open('rb') as stream:
        result = stream.read(size + 1)
    require(len(result) == size, 'file changed while reading')
    return result


def digest(path, limit):
    size = regular(path, limit)
    h = hashlib.sha256()
    got = 0
    with path.open('rb') as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            got += len(block)
            require(got <= size, 'file changed while reading')
            h.update(block)
    require(got == size, 'file changed while reading')
    return size, h.hexdigest()


@contextlib.contextmanager
def tar_reader(path, expanded=128 * 1024 * 1024):
    """Read a tar; zstd input and output are each bounded to ``expanded`` bytes."""
    if path.name.endswith('.tar.zst'):
        regular(path, expanded)
        with tempfile.TemporaryFile(dir=path.parent) as temporary, path.open('rb') as source:
            def limits():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
                resource.setrlimit(resource.RLIMIT_FSIZE, (expanded, expanded))
            result = subprocess.run(['zstd', '-d', '-q', '-c'], stdin=source, stdout=temporary,
                                    stderr=subprocess.DEVNULL, timeout=180, check=False,
                                    preexec_fn=limits)
            require(result.returncode == 0 and temporary.tell() <= expanded,
                    'compressed tar bounds')
            temporary.seek(0)
            with tarfile.open(fileobj=temporary, mode='r:') as archive:
                yield archive
    else:
        with tarfile.open(path, 'r:') as archive:
            yield archive


def stanzas(data, limit=MAX_ENTRIES):
    require(len(data) <= MAX_TEXT, 'index size')
    try:
        lines = data.decode('utf-8').splitlines()
    except UnicodeError as error:
        raise Refusal('index encoding') from error
    out, item, key = [], {}, None
    for line in lines + ['']:
        require(len(line) <= 65536, 'index line size')
        if not line:
            if item:
                out.append(item)
                require(len(out) <= limit, 'index entry count')
                item, key = {}, None
        elif line[0] in ' \t':
            require(key is not None, 'index continuation')
            item[key] += '\n' + line[1:]
        else:
            require(':' in line, 'index field')
            key, value = line.split(':', 1)
            require(not value or value.startswith(' '), 'index field')
            value = value.lstrip(' ')
            require(re.fullmatch(r'[A-Za-z][A-Za-z0-9-]*', key) and key not in item,
                    'index field')
            item[key] = value
    return out


def xz(path, compressed=MAX_INDEX, expanded=MAX_INDEX):
    regular(path, compressed)
    out = bytearray()
    dec = lzma.LZMADecompressor()
    with path.open('rb') as stream:
        while block := stream.read(1024 * 1024):
            try:
                part = dec.decompress(block, max_length=expanded + 1 - len(out))
            except lzma.LZMAError as error:
                raise Refusal('compressed index') from error
            out.extend(part)
            require(len(out) <= expanded and not dec.unused_data, 'expanded index size')
    require(dec.eof, 'compressed index end')
    return bytes(out)


def pins(path):
    rows, snapshot = {}, None
    for line in small(path, 8192).decode('ascii').splitlines():
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if parts[0] == 'snapshot':
            require(len(parts) == 2 and snapshot is None, 'pins snapshot')
            snapshot = parts[1]
        else:
            require(len(parts) == 4 and parts[0] == 'index' and HEX.fullmatch(parts[3]) and
                    parts[1] not in rows, 'pins index')
            rows[parts[1]] = (parts[2], parts[3])
    require(snapshot and len(rows) == 3, 'pins completeness')
    return snapshot, rows


def inrelease(data):
    require(len(data) <= 300000 and data.startswith(b'-----BEGIN PGP SIGNED MESSAGE-----\n'),
            'signed index format')
    text = data.decode('utf-8')
    require('\nOrigin: Debian\n' in text and '\nSHA256:\n' in text, 'signed index fields')
    rows = {}
    for line in text.split('\nSHA256:\n', 1)[1].splitlines():
        if not line.startswith(' '):
            break
        parts = line.split()
        require(len(parts) == 3 and HEX.fullmatch(parts[0]) and parts[1].isdigit() and
                parts[2] not in rows, 'signed index digest')
        rows[parts[2]] = (int(parts[1]), parts[0])
    return rows


def archive_indexes(bundle, pin_file, source_only=False):
    snapshot, entries = pins(pin_file)
    expected = set()
    sources, binaries = {}, {}
    for key, (_, sha) in sorted(entries.items()):
        label = key.replace('/', '_')
        index_file = bundle / 'indexes' / (label + '-InRelease')
        expected.add('indexes/' + index_file.name)
        require(digest(index_file, 300000)[1] == sha, 'R1 pinned index digest')
        checks = inrelease(small(index_file, 300000))
        kinds = ('source/Sources.xz',) if source_only else (
            'source/Sources.xz', 'binary-amd64/Packages.xz', 'binary-all/Packages.xz')
        for kind in kinds:
            index = 'main/' + kind
            require(index in checks, 'R1 index reference')
            file = bundle / 'indexes' / (label + '-' + kind.replace('/', '-'))
            expected.add('indexes/' + file.name)
            require(digest(file, MAX_INDEX) == checks[index], 'R1 index digest')
            records = stanzas(xz(file), MAX_ENTRIES)
            if kind.startswith('source/'):
                for item in records:
                    pair = (item.get('Package'), item.get('Version'))
                    require(all(pair) and all(ATOM.fullmatch(x) for x in pair), 'R1 source key')
                    if pair in sources:
                        old = {path.rsplit('/', 1)[1]: proof for path, proof in
                               source_files(sources[pair]).items()}
                        new = {path.rsplit('/', 1)[1]: proof for path, proof in
                               source_files(item).items()}
                        require(old == new, 'R1 duplicate source')
                    else:
                        sources[pair] = item
            else:
                for item in records:
                    pair = (item.get('Package'), item.get('Version'), item.get('Architecture'))
                    require(all(pair), 'R1 binary key')
                    require(pair not in binaries or binaries[pair] == item, 'R1 duplicate binary')
                    binaries[pair] = item
    return snapshot, sources, binaries, expected


def image_tar(path):
    regular(path, 2 * 1024 ** 3)
    selected, links, count, total, selected_total = {}, {}, 0, 0, 0
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            count += 1
            require(count <= MAX_ENTRIES, 'image entry count')
            value = member.name.removeprefix('./').rstrip('/')
            if value in ('', '.'):
                continue
            name(value)
            require(member.size <= MAX_MEMBER, 'image member size')
            total += member.size
            require(total <= MAX_ARCHIVE, 'image expanded size')
            if member.issym():
                require(len(member.linkname) <= 1024, 'image link length')
                links[value] = member.linkname
            elif member.isfile() and (value == 'var/lib/dpkg/status' or
                    value == 'etc/way/guest-built' or value.startswith('usr/share/doc/') and
                    (value.endswith('/copyright') or value.startswith('usr/share/doc/waylinux/')) or
                    value.startswith('usr/share/common-licenses/') or
                    value.startswith('boot/config-')):
                bound = 8 * 1024 * 1024 if value == 'var/lib/dpkg/status' else MAX_COPYRIGHT
                require(member.size <= bound and value not in selected, 'image metadata size')
                selected_total += member.size
                require(selected_total <= 128 * 1024 * 1024, 'image metadata total')
                stream = archive.extractfile(member)
                selected[value] = stream.read(bound + 1)
                require(len(selected[value]) == member.size, 'image metadata read')
    return selected, links


def copyright_for(pkg, selected, links):
    path = 'usr/share/doc/' + pkg + '/copyright'
    seen = set()
    for _ in range(8):
        if path in selected:
            require(selected[path], 'R4 empty copyright')
            return selected[path]
        parent = path.rsplit('/', 1)[0]
        link = parent if parent in links else path
        target = links.get(link)
        require(target and parent not in seen, 'R4 copyright absent')
        seen.add(parent)
        if target.startswith('/'):
            new = target.lstrip('/')
        else:
            new = os.path.normpath(link.rsplit('/', 1)[0] + '/' + target)
        name(new)
        require(new.startswith('usr/share/doc/'), 'R4 copyright path')
        path = new if new.endswith('/copyright') else new + '/copyright'
    raise Refusal('R4 copyright link depth')


def common_licences(selected, links):
    result = {}
    prefix = 'usr/share/common-licenses/'
    for path, data in selected.items():
        if path.startswith(prefix):
            result[path.removeprefix(prefix)] = data
    for path, target in links.items():
        if not path.startswith(prefix):
            continue
        value = target.lstrip('/') if target.startswith('/') else os.path.normpath(
            path.rsplit('/', 1)[0] + '/' + target)
        require(value.startswith(prefix) and value in selected, 'R4 common licence link')
        result[path.removeprefix(prefix)] = selected[value]
    return result


def source_of(item):
    binary = item['Package']
    version = item['Version']
    field = item.get('Source', binary)
    match = re.fullmatch(r'([A-Za-z0-9+._-]+)(?: \(([^() ]+)\))?', field)
    require(match is not None, 'R3 Source field')
    source = match.group(1)
    source_version = match.group(2) or re.sub(r'\+b[0-9]+$', '', version)
    return source, source_version


def using(value):
    pairs = []
    if not value:
        return pairs
    for part in value.replace('\n', ' ').split(','):
        match = re.fullmatch(r'\s*([A-Za-z0-9+._-]+) \(= ([^() ]+)\)\s*', part)
        require(match is not None, 'R3 built using field')
        pairs.append(match.groups())
    return pairs


def closure(status, binaries, sources, guest=b'', vars_present=False, own=frozenset()):
    installed, needed = {}, {}
    for item in stanzas(status, 10000):
        if item.get('Status') != 'install ok installed':
            continue
        pkg, ver, arch = (item.get(k) for k in ('Package', 'Version', 'Architecture'))
        require(all((pkg, ver, arch)) and ATOM.fullmatch(pkg), 'R2 installed entry')
        require(pkg not in installed, 'R2 duplicate package')
        installed[pkg] = item
        require(not any(x in item.get('Section', '') for x in ('contrib', 'non-free')),
                'R2 package section')
        if pkg in own:
            continue
        if binaries is not None:
            record = binaries.get((pkg, ver, arch)) or binaries.get((pkg, ver, 'all'))
            require(record and record.get('Filename', '').startswith(('pool/main/', 'pool/updates/main/')),
                    'R2 pinned main package')
        pair = source_of(item)
        needed.setdefault(pair, set()).add('installed')
        for field in ('Built-Using', 'Static-Built-Using'):
            for extra in using(item.get(field, '')):
                needed.setdefault(extra, set()).add(field)
    for line in guest.decode('utf-8').splitlines():
        if line.startswith('# tool '):
            parts = line.split()
            require(len(parts) == 4 and ATOM.fullmatch(parts[2]) and ATOM.fullmatch(parts[3]),
                    'R3 guest tool')
            if parts[2] in ('rustc', 'libc6-dev'):
                tool = {'libc6-dev': 'glibc'}.get(parts[2], parts[2])
                needed.setdefault((tool, parts[3]), set()).add('guest-built')
    if vars_present:
        needed.setdefault(('edk2', '2025.02-8+deb13u1'), set()).add('companion')
    for pair in needed:
        require(pair in sources, 'R3 source stanza absent')
    return installed, needed


def source_files(record):
    directory = name(record.get('Directory', ''))
    require(directory.startswith(('pool/main/', 'pool/updates/main/')), 'R3 source directory')
    lines = [line for line in record.get('Checksums-Sha256', '').splitlines() if line.strip()]
    require(0 < len(lines) <= 1000, 'R3 source file count')
    result = {}
    for line in lines:
        parts = line.split()
        require(len(parts) == 3 and HEX.fullmatch(parts[0]) and parts[1].isdigit(),
                'R3 source digest field')
        filename = name(parts[2])
        require('/' not in filename and filename not in result, 'R3 source filename')
        size = int(parts[1])
        require(size <= 12 * 1024 ** 3, 'R3 source file size')
        result[directory + '/' + filename] = (size, parts[0])
    require(any(path.endswith('.dsc') for path in result), 'R3 source descriptor')
    return result


def index_rows(installed, needed, sources, shard_for):
    header = 'kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\tshard\tpath\tbytes\tsha256\n'
    rows = [header]
    binary_for = {}
    for pkg, item in installed.items():
        binary_for.setdefault(source_of(item), []).append((pkg, item['Version']))
    for pair, reasons in sorted(needed.items()):
        for path, (size, sha) in sorted(source_files(sources[pair]).items()):
            require(path in shard_for, 'R3 index shard')
            for pkg, version in sorted(binary_for.get(pair, [])):
                rows.append('\t'.join(('installed', pkg, version, pair[0], pair[1],
                                       shard_for[path], path, str(size), sha)) + '\n')
            for reason in sorted(reasons - {'installed'}):
                rows.append('\t'.join((reason, '-', '-', pair[0], pair[1],
                                       shard_for[path], path, str(size), sha)) + '\n')
    return ''.join(rows).encode('utf-8')


def manifest(bundle, github_limit=False):
    rows = small(bundle / 'SOURCES-MANIFEST', 1024 * 1024).decode('ascii').splitlines()
    require(rows and rows[0] == 'WAYSOURCES01', 'R7 manifest format')
    fields, assets = {}, {}
    for line in rows[1:]:
        parts = line.split(' ')
        if parts[0] == 'asset':
            require(len(parts) == 4 and HEX.fullmatch(parts[3]) and parts[2].isdigit(),
                    'R7 asset row')
            value = name(parts[1])
            require('/' not in value and value not in assets, 'R7 asset name')
            size = int(parts[2])
            require(not github_limit or size <= GATE, 'R7 asset size')
            assets[value] = (size, parts[3])
        else:
            require(len(parts) == 2 and parts[0] not in fields, 'R7 manifest row')
            fields[parts[0]] = parts[1]
    require('SOURCES-INDEX.tsv' in assets and any(x.endswith('.tar') for x in assets), 'R7 assets')
    actual = {p.name for p in bundle.iterdir() if p.name != 'indexes'}
    require(actual == set(assets) | {'SOURCES-MANIFEST'}, 'R7 asset set')
    for asset, proof in assets.items():
        require(digest(bundle / asset, GATE if github_limit else MAX_ARCHIVE) == proof,
                'R7 asset digest')
    return fields, assets


def members(path, epoch=None):
    regular(path, GATE)
    names, values, total = [], {}, 0
    with tar_reader(path) as archive:
        for member in archive:
            require(len(names) < MAX_ENTRIES and member.isfile() and member.size <= MAX_MEMBER,
                    'R7 tar member')
            value = name(member.name)
            require(value not in values and member.uid == 0 and member.gid == 0 and
                    member.uname == '' and member.gname == '' and
                    (epoch is None or member.mtime == epoch), 'R7 tar metadata')
            total += member.size
            require(total <= MAX_ARCHIVE, 'R7 tar expanded size')
            names.append(value)
            stream = archive.extractfile(member)
            h = hashlib.sha256()
            read = 0
            while block := stream.read(1024 * 1024):
                read += len(block)
                require(read <= member.size, 'R7 tar member size')
                h.update(block)
            require(read == member.size, 'R7 tar member size')
            values[value] = (member.size, h.hexdigest(), member.mtime)
    require(names == sorted(names), 'R7 tar order')
    return values


def notice_bytes(path):
    regular(path, 128 * 1024 * 1024)
    values, total = {}, 0
    with tar_reader(path) as archive:
        for member in archive:
            require(member.isfile() and member.size <= MAX_COPYRIGHT and len(values) < 20000,
                    'R4 notice member')
            key = name(member.name)
            require(key not in values, 'R4 duplicate notice')
            total += member.size
            require(total <= 128 * 1024 * 1024, 'R4 notice size')
            data = archive.extractfile(member).read(member.size + 1)
            require(len(data) == member.size, 'R4 notice read')
            values[key] = data
    return values


def notice_index(data, installed, needed, selected, links, notice_data):
    try:
        lines = data.decode('utf-8').splitlines()
    except UnicodeError as error:
        raise Refusal('R4 notice index encoding') from error
    header = ('kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\t'
              'copyright_path\tcopyright_sha256')
    require(lines and lines[0] == header and len(lines) <= 20000,
            'R4 notice index format')
    actual_installed, actual_extra = set(), set()
    for line in lines[1:]:
        fields = line.split('\t')
        require(len(fields) == 7 and HEX.fullmatch(fields[6]), 'R4 notice index row')
        kind, pkg, version, source, source_ver, path, sha = fields
        name(path.lstrip('/'))
        if kind == 'installed':
            require(pkg in installed and version == installed[pkg]['Version'] and
                    (source, source_ver) == source_of(installed[pkg]) and
                    path == '/usr/share/doc/' + pkg + '/copyright' and
                    sha == hashlib.sha256(copyright_for(pkg, selected, links)).hexdigest() and
                    pkg not in actual_installed, 'R4 installed notice index')
            actual_installed.add(pkg)
        elif kind == 'source':
            pair = (source, source_ver)
            key = 'extra-notices/' + source + '_' + source_ver + '/copyright'
            require(pair in needed and 'installed' not in needed[pair] and
                    pkg == '-' and version == '-' and path == key and
                    key in notice_data and sha == hashlib.sha256(notice_data[key]).hexdigest() and
                    pair not in actual_extra, 'R4 source notice index')
            actual_extra.add(pair)
        else:
            raise Refusal('R4 notice index kind')
    require(actual_installed == set(installed) and
            actual_extra == {pair for pair, reasons in needed.items() if 'installed' not in reasons},
            'R4 notice index set')


def project_archive(path, epoch, release=False):
    """Check a source export with the tree's trusted licence and publish checkers."""
    regular(path, 128 * 1024 * 1024)
    here = Path(__file__).resolve().parents[1]
    proofs, anchors, patches_data = {}, {}, {}
    with tempfile.TemporaryDirectory(prefix='source-check-', dir=path.parent) as temporary:
        root = Path(temporary)
        with tar_reader(path) as archive:
            count, total, previous = 0, 0, ''
            for member in archive:
                if member.isdir():
                    continue
                count += 1
                require(count <= 20000 and member.isfile() and member.size <= 8 * 1024 * 1024,
                        'R5 project member')
                rel = name(member.name)
                require(rel.startswith('project/') and rel > previous and member.uid == 0 and
                        member.gid == 0 and member.mtime == epoch, 'R5 project archive')
                previous = rel
                total += member.size
                require(total <= 128 * 1024 * 1024, 'R5 project size')
                data = archive.extractfile(member).read(member.size + 1)
                require(len(data) == member.size, 'R5 project member size')
                proofs[rel] = (member.size, hashlib.sha256(data).hexdigest())
                if rel in ('project/kernel/base.env', 'project/kernel/series.tree'):
                    anchors[rel] = data
                if rel.startswith('project/kernel/series/') and rel.endswith('.patch'):
                    patches_data[rel] = data
                target = root / rel.removeprefix('project/')
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
        require('project/COPYING' in proofs and 'project/tools/publish-check.sh' in proofs,
                'R5 project contents')
        if release:
            for target in root.rglob('*'):
                if target.is_file() and target.stat().st_size <= 8 * 1024 * 1024:
                    require(b'LicenseRef-waylinux-brand-proposed' not in target.read_bytes(),
                            'R5 release licence')

        def run(command):
            def limit_core():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            result = subprocess.run(command, cwd=root, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=180, check=False,
                                    preexec_fn=limit_core,
                                    env={**os.environ, 'GIT_CONFIG_GLOBAL': '/dev/null',
                                         'GIT_CONFIG_NOSYSTEM': '1'})
            require(result.returncode == 0, 'R5 project check')

        run(['git', 'init', '-q'])
        run(['git', 'add', '-f', '--all'])
        run(['git', '-c', 'user.name=bundle', '-c', 'user.email=bundle@invalid',
             'commit', '-q', '-m', 'Bundle check'])
        run(['python3', '-B', str(here / 'tests/way-tools/spdx_check.py'), '--repo', str(root)])
        run(['python3', '-B', str(here / 'tools/publish-check.py'), '--repo', str(root),
             '--allow', str(root / 'tools/publish-allow.txt')])
    return proofs, anchors, patches_data


def kernel_inputs(project, anchors, tar_values, fields, selected, kernel_sha):
    require('project/kernel/series.tree' in project and 'project/kernel/base.env' in project,
            'R6 kernel export')
    patches = [path for path in project if path.startswith('project/kernel/series/') and
               path.endswith('.patch')]
    require(len(patches) == 54, 'R6 kernel series count')
    for path, proof in project.items():
        if path.startswith(('project/kernel/series/', 'project/kernel/configs/')) or \
                path in ('project/kernel/series.tree', 'project/kernel/base.env',
                         'project/image/kernel.config', 'project/image/secureboot/kernel.config'):
            require(tar_values.get(path.removeprefix('project/')) == proof,
                    'R6 kernel series or config')
    base_env = anchors['project/kernel/base.env']
    for path in ('project/kernel/base.env', 'project/kernel/series.tree'):
        data = anchors[path]
        require((len(data), hashlib.sha256(data).hexdigest()) == project[path],
                'R6 anchor digest')
    require(('WL_KERNEL_SHA256="' + kernel_sha + '"').encode() in base_env,
            'R6 kernel pin')
    require(anchors['project/kernel/series.tree'].strip().decode('ascii') == fields.get('series_tree'),
            'R6 series tree')
    require(fields.get('kernel_tarball_sha256') == kernel_sha and
            tar_values.get('kernel/linux.tar.xz', (None, None))[1] == kernel_sha,
            'R6 kernel tarball')
    require('kernel/.config' in tar_values and tar_values['kernel/.config'][0] > 0,
            'R6 kernel config')
    boot_configs = [value for key, value in selected.items() if key.startswith('boot/config-')]
    require(len(boot_configs) == 1 and
            (len(boot_configs[0]), hashlib.sha256(boot_configs[0]).hexdigest()) ==
            tar_values['kernel/.config'], 'R6 image kernel config')


def replay_kernel(kernel_tar, kernel_sha, version, patches, expected_tree, scratch_parent):
    """Replay the series in a bounded private tree, without mounting or running source code."""
    require(digest(kernel_tar, 256 * 1024 * 1024)[1] == kernel_sha, 'R6 replay tarball')
    require(re.fullmatch(r'[0-9]+(?:\.[0-9]+){2}', version) and
            re.fullmatch(r'[0-9a-f]{40}', expected_tree), 'R6 replay inputs')
    with tempfile.TemporaryDirectory(prefix='series-check-', dir=scratch_parent) as temporary:
        tree = Path(temporary) / 'linux'
        tree.mkdir()
        seen, symlinks, count, total = set(), {}, 0, 0
        deadline = time.monotonic() + 900
        prefix = 'linux-' + version
        with tarfile.open(kernel_tar, 'r|xz') as archive:
            for member in archive:
                require(time.monotonic() <= deadline, 'R6 replay time')
                count += 1
                require(count <= 250000 and member.size <= 256 * 1024 * 1024,
                        'R6 replay bounds')
                raw = member.name.rstrip('/')
                if raw == prefix:
                    require(member.isdir(), 'R6 replay root')
                    continue
                require(raw.startswith(prefix + '/'), 'R6 replay member root')
                relative = name(raw[len(prefix) + 1:])
                require('.git' not in relative.split('/') and relative not in seen,
                        'R6 replay member name')
                seen.add(relative)
                destination = tree / relative
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True)
                elif member.issym():
                    target = member.linkname
                    require(bool(target) and len(target.encode('utf-8')) <= 1024 and
                            target.isprintable() and not target.startswith('/') and
                            '\\' not in target,
                            'R6 replay link')
                    resolved = os.path.normpath(os.path.dirname(relative) + '/' + target)
                    require(resolved not in ('', '.', '..') and not resolved.startswith('../'),
                            'R6 replay link root')
                    symlinks[relative] = target
                else:
                    require(member.isfile(), 'R6 replay member kind')
                    total += member.size
                    require(total <= 4 * 1024 ** 3, 'R6 replay expanded size')
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with destination.open('xb') as output:
                        source = archive.extractfile(member)
                        left = member.size
                        while left:
                            block = source.read(min(left, 1024 * 1024))
                            require(block, 'R6 replay member read')
                            output.write(block)
                            left -= len(block)
                    destination.chmod(0o755 if member.mode & 0o111 else 0o644)
        for relative in sorted(symlinks):
            parts = relative.split('/')
            require(not any('/'.join(parts[:i]) in symlinks for i in range(1, len(parts))),
                    'R6 replay link parent')
            os.symlink(symlinks[relative], tree / relative)

        def run(command):
            def limit_core():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            result = subprocess.run(command, cwd=tree, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=600, check=False,
                                    preexec_fn=limit_core,
                                    env={**os.environ, 'GIT_CONFIG_GLOBAL': '/dev/null',
                                         'GIT_CONFIG_NOSYSTEM': '1'})
            require(result.returncode == 0, 'R6 series replay')
            return result.stdout.strip().decode('ascii')

        run(['git', '-c', 'core.hooksPath=/dev/null', 'init', '-q', '-b', 'main'])
        run(['git', '-c', 'core.hooksPath=/dev/null', 'add', '-A'])
        run(['git', '-c', 'core.hooksPath=/dev/null', '-c', 'user.name=source-check',
             '-c', 'user.email=source-check@invalid', 'commit', '-q', '-m', 'Base import'])
        patch_paths = []
        for relative, data in sorted(patches.items()):
            path = Path(temporary) / Path(relative).name
            path.write_bytes(data)
            patch_paths.append(str(path))
        run(['git', '-c', 'core.hooksPath=/dev/null', '-c', 'user.name=source-check',
             '-c', 'user.email=source-check@invalid', 'am', '-q', '--keep-cr',
             *patch_paths])
        require(run(['git', 'rev-parse', 'HEAD^{tree}']) == expected_tree,
                'R6 series tree replay')


def verify(args):
    bundle = Path(args.bundle)
    fields, assets = manifest(bundle, args.github_limit)
    snapshot, sources, binaries, expected_indexes = archive_indexes(
        bundle, Path(args.pins), args.source_only)
    require(fields.get('archive_snapshot') == snapshot, 'R1 snapshot')
    actual_indexes = {p.relative_to(bundle).as_posix() for p in (bundle / 'indexes').iterdir()}
    require(actual_indexes == expected_indexes, 'R1 index set')
    selected, links = image_tar(Path(args.root_tar))
    require('var/lib/dpkg/status' in selected, 'R2 status absent')
    own = frozenset(small(Path(args.own), 65536).decode().split()) if args.own else frozenset()
    installed, needed = closure(selected['var/lib/dpkg/status'], binaries if not args.source_only else None,
                                sources,
                                selected.get('etc/way/guest-built', b''), args.vars, own)
    for text in args.extra_source:
        require('=' in text, 'R3 extra source')
        pair = tuple(text.split('=', 1))
        require(pair in sources, 'R3 extra source')
        needed.setdefault(pair, set()).add('explicit')
    require(fields.get('epoch', '').isdigit(), 'R7 epoch')
    epoch = int(fields['epoch'])
    tar_values, shard_for = {}, {}
    for asset in assets:
        if asset.endswith(('.tar', '.tar.zst')):
            values = members(bundle / asset, epoch)
            if asset == fields.get('notices'):
                continue
            for path, proof in values.items():
                require(path not in tar_values, 'R7 duplicate member')
                tar_values[path] = proof[:2]
                shard_for[path] = asset
    for pair in needed:
        for path, proof in source_files(sources[pair]).items():
            require(tar_values.get(path) == proof, 'R3 source file proof')
    index = small(bundle / 'SOURCES-INDEX.tsv', 16 * 1024 * 1024)
    require(index == index_rows(installed, needed, sources, shard_for),
            'R3 source closure index')
    if args.source_only:
        return len(installed), len(needed)
    for pkg in installed:
        copyright_for(pkg, selected, links)
    notice_asset = fields.get('notices')
    require(notice_asset in assets, 'R4 notices asset')
    notices = members(bundle / notice_asset)
    notice_data = notice_bytes(bundle / notice_asset)
    for pkg in installed:
        proof = (lambda data: (len(data), hashlib.sha256(data).hexdigest()))(copyright_for(pkg, selected, links))
        require(notices.get('copyright/' + pkg) == proof, 'R4 copyright notice')
    for pair, reasons in needed.items():
        if 'installed' not in reasons:
            require(any(key.startswith('extra-notices/' + pair[0] + '_' + pair[1] + '/') and
                        value[0] > 0 for key, value in notices.items()), 'R4 extra notice')
    common = common_licences(selected, links)
    for key, value in common.items():
        proof = (len(value), hashlib.sha256(value).hexdigest())
        require(notices.get('common-licenses/' + key) == proof,
                'R4 common licence')
    for pkg in installed:
        for identifier in re.findall(rb'/usr/share/common-licenses/([A-Za-z0-9.+_-]+)',
                                     copyright_for(pkg, selected, links)):
            require(identifier.decode('ascii') in common, 'R4 referenced licence')
    for path, data in notice_data.items():
        if path.startswith('extra-notices/') and path.endswith('/copyright'):
            for identifier in re.findall(rb'/usr/share/common-licenses/([A-Za-z0-9.+_-]+)', data):
                require(identifier.decode('ascii') in common, 'R4 referenced licence')
    require('usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv' in selected,
            'R4 in-image index')
    notice_index(selected['usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv'], installed,
                 needed, selected, links, notice_data)
    project, anchors, patches = project_archive(bundle / fields.get('project', ''), epoch,
                                                 args.release)
    kernel_inputs(project, anchors, tar_values, fields, selected, args.kernel_sha)
    require(args.kernel_tar is not None, 'R6 replay tarball input')
    version = re.search(rb'^WL_KERNEL_VERSION="([0-9.]+)"$',
                        anchors['project/kernel/base.env'], re.M)
    require(version is not None, 'R6 kernel version')
    replay_kernel(Path(args.kernel_tar), args.kernel_sha, version.group(1).decode('ascii'),
                  patches, fields['series_tree'], bundle.parent)
    return len(installed), len(needed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True)
    parser.add_argument('--root-tar', required=True)
    parser.add_argument('--pins', default='tools/instance/debian/archive-pins')
    parser.add_argument('--own')
    parser.add_argument('--kernel-sha', required=True)
    parser.add_argument('--kernel-tar')
    parser.add_argument('--vars', action='store_true')
    parser.add_argument('--extra-source', action='append', default=[])
    parser.add_argument('--source-only', action='store_true')
    parser.add_argument('--github-limit', action='store_true')
    parser.add_argument('--release', action='store_true')
    args = parser.parse_args()
    try:
        packages, sources = verify(args)
    except (Refusal, OSError, UnicodeError, tarfile.TarError, lzma.LZMAError,
            ValueError, EOFError, AttributeError, KeyError, TypeError) as error:
        print(f'check-sources: refused: {error}', file=sys.stderr)
        return 1
    if args.source_only:
        print(f'check-sources: source-only passed: {packages} installed packages, {sources} source pairs; '
              'R1 Sources chain, R3 and R7 checked; R1 binary indexes, R2, R4, R5 and R6 not applicable')
    else:
        print(f'check-sources: passed: {packages} installed packages, {sources} source pairs')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
