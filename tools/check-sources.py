#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline source-bundle checks; selected members use bounded private scratch."""
import argparse
import bz2
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import zlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import resource
import signal
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import toolroot_path  # noqa: E402,F401  select the pinned qemu-img before reading an image

GATE = 2040109465
HEX = re.compile(r'^[0-9a-f]{64}$')
ATOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9+._:~\-]*$')
PREVIEW_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]*$', re.ASCII)
PREVIEW_DIGITS = re.compile(r'^(?:0|[1-9][0-9]{0,17})$', re.ASCII)
MAX_PREVIEW_PARTS = 999
MAX_TEXT = 128 * 1024 * 1024
MAX_INDEX = 80 * 1024 * 1024
MAX_LINE = 262144
# At 1,024 UTF-8 bytes per name, each retained name collection has at most
# 200,000 * 1,024 = 204,800,000 name bytes; image link targets can add the same
# bound. Python container overhead and separately capped captures add to this.
MAX_ENTRIES = 200000
MAX_ARCHIVE = 16 * 1024 ** 3
MAX_MEMBER = 2 * 1024 ** 3
MAX_COPYRIGHT = 2 * 1024 * 1024
MAX_TAR_READ = 8 * 1024 * 1024 + 512
SOURCE_CHECK_TIME = 180
DEFAULT_SCRATCH = Path(__file__).resolve().parents[1] / 'local/tmp'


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


def trusted_module(path, module_name):
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def scratch(parent, bundle=None):
    """Use a caller-selected directory outside the bundle and clean up on termination."""
    parent = Path(parent)
    require(not parent.is_symlink(), 'scratch directory')
    if parent == DEFAULT_SCRATCH:
        private_directory(parent.parent)
        private_directory(parent)
    require(not parent.is_symlink(), 'scratch directory')
    parent = parent.resolve()
    require(parent.is_dir(), 'scratch directory')
    if bundle is not None:
        root = Path(bundle).resolve()
        require(parent != root and root not in parent.parents, 'scratch inside bundle')
    with tempfile.TemporaryDirectory(prefix='source-check-', dir=parent) as temporary:
        def interrupted(signum, _frame):
            raise Refusal('verification interrupted')
        old = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        try:
            for sig in old:
                signal.signal(sig, interrupted)
            yield Path(temporary)
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)


def private_directory(path):
    """Create one trusted scratch component privately, without following a link."""
    path = Path(path)
    require(not path.is_symlink() and path.parent.is_dir() and
            not path.parent.is_symlink(), 'scratch directory')
    if not path.exists():
        path.mkdir(mode=0o700)
    require(stat.S_ISDIR(path.lstat().st_mode), 'scratch directory')


class BoundedReader:
    def __init__(self, source, limit, deadline, reason):
        self.source, self.limit, self.deadline, self.reason = source, limit, deadline, reason
        self.total = 0

    def read(self, amount=-1):
        require(time.monotonic() <= self.deadline, self.reason)
        if amount < 0:
            amount = min(1024 * 1024, self.limit + 1 - self.total)
        else:
            # tarfile's stream asks for small records; SafeTarInfo bounds the
            # extension payload that tarfile assembles from those records.
            amount = min(amount, self.limit + 1 - self.total)
        require(amount > 0, self.reason)
        data = self.source.read(amount)
        self.total += len(data)
        require(self.total <= self.limit and time.monotonic() <= self.deadline, self.reason)
        return data


class SafeTarInfo(tarfile.TarInfo):
    def _extension(self, archive):
        count = getattr(archive, '_source_extension_count', 0) + 1
        total = (getattr(archive, '_source_extension_bytes', 0) +
                 512 + self._block(self.size))
        # Four headers cover pax plus GNU long path/link metadata. The payload
        # budget also covers the longest metadata emitted by our archivers.
        require(count <= 4 and total <= MAX_TAR_READ + 4 * 512,
                'tar extension bounds')
        archive._source_extension_count = count
        archive._source_extension_bytes = total

    def _proc_pax(self, archive):
        require(self.type != tarfile.XGLTYPE, 'tar global header')
        require(0 <= self.size <= MAX_TAR_READ, 'tar read size')
        self._extension(archive)
        member = super()._proc_pax(archive)
        # The fields have been applied. Do not retain input-sized PAX values
        # on the member returned to callers.
        member.pax_headers = {}
        return member

    def _proc_gnulong(self, archive):
        require(0 <= self.size <= MAX_TAR_READ, 'tar read size')
        self._extension(archive)
        return super()._proc_gnulong(archive)

    def _proc_builtin(self, archive):
        archive._source_extension_count = 0
        archive._source_extension_bytes = 0
        return super()._proc_builtin(archive)

    def _proc_sparse(self, _archive):
        raise Refusal('tar sparse member')

    def _proc_gnusparse_00(self, *_args):
        raise Refusal('tar sparse member')

    def _proc_gnusparse_01(self, *_args):
        raise Refusal('tar sparse member')

    def _proc_gnusparse_10(self, *_args):
        raise Refusal('tar sparse member')


class PinnedKernelTarInfo(SafeTarInfo):
    """The digest-verified upstream tar has one small global commit comment."""
    def _proc_pax(self, archive):
        if self.type != tarfile.XGLTYPE:
            return super()._proc_pax(archive)
        require(0 <= self.size <= 4096 and
                not getattr(archive, '_source_global_seen', False),
                'R6 pinned global header')
        archive._source_global_seen = True
        self._extension(archive)
        member = tarfile.TarInfo._proc_pax(self, archive)
        require(set(archive.pax_headers) == {'comment'} and
                len(archive.pax_headers['comment']) <= 128,
                'R6 pinned global header')
        member.pax_headers = {}
        return member


@contextlib.contextmanager
def compressed_tar(path, kind, compressed_limit, expanded_limit, seconds, reason,
                   tarinfo=SafeTarInfo):
    regular(path, compressed_limit)
    deadline = time.monotonic() + seconds
    with path.open('rb') as raw:
        decoder = gzip.GzipFile(fileobj=raw) if kind == 'gz' else (
            lzma.LZMAFile(raw) if kind == 'xz' else bz2.BZ2File(raw))
        with decoder as decoded:
            bounded = BoundedReader(decoded, expanded_limit, deadline, reason)
            # stream=True prevents TarFile from retaining each returned member.
            with tarfile.open(fileobj=bounded, mode='r|', tarinfo=tarinfo,
                              stream=True) as archive:
                yield archive


@contextlib.contextmanager
def tar_reader(path, expanded=128 * 1024 * 1024, scratch_dir=None):
    """Read a tar; zstd input and output are each bounded to ``expanded`` bytes."""
    if path.name.endswith('.tar.zst'):
        regular(path, expanded)
        with tempfile.TemporaryFile(dir=scratch_dir or DEFAULT_SCRATCH) as temporary, path.open('rb') as source:
            def limits():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
                resource.setrlimit(resource.RLIMIT_FSIZE, (expanded, expanded))
            result = subprocess.run(['zstd', '-d', '-q', '-c'], stdin=source, stdout=temporary,
                                    stderr=subprocess.DEVNULL, timeout=180, check=False,
                                    preexec_fn=limits,
                                    env={key: os.environ[key] for key in ('PATH', 'LANG', 'LC_ALL')
                                         if key in os.environ})
            require(result.returncode == 0 and temporary.tell() <= expanded,
                    'compressed tar bounds')
            temporary.seek(0)
            bounded = BoundedReader(temporary, expanded, time.monotonic() + 180,
                                    'compressed tar bounds')
            with tarfile.open(fileobj=bounded, mode='r|', tarinfo=SafeTarInfo,
                              stream=True) as archive:
                yield archive
    else:
        regular(path, MAX_ARCHIVE)
        with path.open('rb') as raw:
            bounded = BoundedReader(raw, MAX_ARCHIVE, time.monotonic() + 900,
                                    'tar expanded bounds')
            with tarfile.open(fileobj=bounded, mode='r|', tarinfo=SafeTarInfo,
                              stream=True) as archive:
                yield archive


def stanzas(data, limit=MAX_ENTRIES):
    require(len(data) <= MAX_TEXT, 'index size')
    try:
        lines = data.decode('utf-8').splitlines()
    except UnicodeError as error:
        raise Refusal('index encoding') from error
    out, item, key = [], {}, None
    for line in lines + ['']:
        require(len(line) <= MAX_LINE, 'index line size')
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
    deadline = time.monotonic() + SOURCE_CHECK_TIME
    with path.open('rb') as stream:
        while block := stream.read(1024 * 1024):
            require(time.monotonic() <= deadline, 'compressed index time')
            try:
                part = dec.decompress(block, max_length=expanded + 1 - len(out))
            except lzma.LZMAError as error:
                raise Refusal('compressed index') from error
            out.extend(part)
            require(len(out) <= expanded and not dec.unused_data, 'expanded index size')
    require(dec.eof and time.monotonic() <= deadline, 'compressed index end')
    return bytes(out)


def pins(path):
    rows, snapshot = {}, None
    for line in small(path, 8192).decode('ascii').splitlines():
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if parts[0] == 'snapshot':
            require(len(parts) == 2 and snapshot is None, 'pins snapshot')
            require(re.fullmatch(r'20[0-9]{6}T[0-9]{6}Z', parts[1]), 'pins snapshot time')
            snapshot = parts[1]
        else:
            require(len(parts) == 4 and parts[0] == 'index' and HEX.fullmatch(parts[3]) and
                    parts[1] not in rows, 'pins index')
            require(parts[1] in ('debian/trixie', 'debian/trixie-updates',
                                  'debian-security/trixie-security') and
                    re.fullmatch(r'20[0-9]{6}T[0-9]{6}Z', parts[2]), 'pins index address')
            rows[parts[1]] = (parts[2], parts[3])
    require(snapshot and set(rows) == {'debian/trixie', 'debian/trixie-updates',
                                       'debian-security/trixie-security'}, 'pins completeness')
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
        require(index_file.is_file() and not index_file.is_symlink(), 'R1 pinned index absent')
        signed = small(index_file, 300000)
        require(hashlib.sha256(signed).hexdigest() == sha, 'R1 pinned index digest')
        checks = inrelease(signed)
        kinds = ('source/Sources.xz',) if source_only else (
            'source/Sources.xz', 'binary-amd64/Packages.xz', 'binary-all/Packages.xz')
        for kind in kinds:
            index = 'main/' + kind
            require(index in checks, 'R1 index reference')
            file = bundle / 'indexes' / (label + '-' + kind.replace('/', '-'))
            expected.add('indexes/' + file.name)
            require(file.is_file() and not file.is_symlink(), 'R1 index absent')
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
                    if pair in binaries:
                        old = binaries[pair]
                        comparable = lambda row: (row.get('Filename', '').rsplit('/', 1)[-1],
                                                  row.get('SHA256'), row.get('Size'))
                        require(comparable(old) == comparable(item), 'R1 duplicate binary')
                    binaries[pair] = item
    return snapshot, sources, binaries, expected


def image_tar(path):
    regular(path, 2 * 1024 ** 3)
    selected, links, seen, regular_seen, count, total, selected_total = {}, {}, set(), set(), 0, 0, 0
    with compressed_tar(path, 'gz', 2 * 1024 ** 3, MAX_ARCHIVE, 900,
                        'image compressed bounds') as archive:
        for member in archive:
            count += 1
            require(count <= MAX_ENTRIES and 0 <= member.size <= MAX_MEMBER,
                    'image entry count or size')
            require(not member.issparse(), 'image sparse member')
            value = member.name.removeprefix('./').rstrip('/')
            if value in ('', '.'):
                require(member.isdir() and member.size == 0, 'image root member')
                continue
            name(value)
            require('.git' not in value.split('/') and value not in seen,
                    'image member name or duplicate')
            seen.add(value)
            total += member.size
            require(total <= MAX_ARCHIVE, 'image expanded size')
            require(member.isdir() or member.issym() or member.isfile() or member.islnk(),
                    'image member kind')
            if member.issym():
                require(bool(member.linkname) and len(member.linkname.encode('utf-8')) <= 1024 and
                        all(c.isprintable() and c not in '\\\x7f' for c in member.linkname),
                        'image link name')
                links[value] = member.linkname
            elif member.islnk():
                target = member.linkname.removeprefix('./')
                name(target)
                require(target in regular_seen and member.size == 0 and
                        not value.startswith(('var/lib/dpkg/', 'etc/way/', 'usr/share/doc/',
                                              'usr/share/common-licenses/', 'boot/config-')),
                        'image hard link')
            elif member.isfile():
                regular_seen.add(value)
            if member.isfile() and (value == 'var/lib/dpkg/status' or
                    value in IMAGE_RECORDS or value.startswith('usr/share/doc/') and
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


IMAGE_RECORDS = ('etc/way/guest-built', 'etc/way/image-manifest',
                 'etc/way/distribution-packages', 'etc/way/archive-snapshot')


def image_records(selected, fields, pin_entries, installed, own=frozenset()):
    """Cross-check the image's seal against its package database and the bundle pins."""
    require(all(key in selected for key in IMAGE_RECORDS[1:]), 'R2 image records absent')
    build = selected['etc/way/image-manifest'].decode('utf-8')
    require(re.findall(r'^outer_commit=([0-9a-f]{40})$', build, re.M) ==
            [fields['outer_commit']] and
            re.findall(r'^archive_snapshot=(\S+)$', build, re.M) ==
            [fields['archive_snapshot']] and
            re.findall(r'^dist=(\S+)$', build, re.M) == ['debian'],
            'R2 image build manifest')
    expected_packages = ''.join(f'{pkg}\t{row["Version"]}\n'
                                for pkg, row in sorted(installed.items()))
    require(selected['etc/way/distribution-packages'] == expected_packages.encode(),
            'R2 image package versions')
    seal = selected['etc/way/archive-snapshot'].decode('utf-8')
    require(re.findall(r'^snapshot=(\S+)$', seal, re.M) == [fields['archive_snapshot']] and
            re.findall(r'^packages=([0-9]+)$', seal, re.M) == [str(len(installed))],
            'R2 image snapshot')
    recorded = re.findall(r'^([0-9a-f]{64})  (\S+_InRelease)$', seal, re.M)
    expected = [(sha, 'snapshot.debian.org_archive_' + key.split('/', 1)[0] + '_' +
                 fields['archive_snapshot'] + '_dists_' + key.split('/', 1)[1] + '_InRelease')
                for key, (_, sha) in pin_entries.items()]
    require(sorted(recorded) == sorted(expected), 'R1 image pinned indexes')
    own_rows = re.findall(r'^own=([A-Za-z0-9+._:~-]+)=([^\n]+)$', seal, re.M)
    require(sorted(own_rows) == sorted((pkg, installed[pkg]['Version'])
                                     for pkg in installed if pkg in own),
            'R2 own package versions')


def parse_preview_manifest(manifest, bound):
    """Read and strictly validate a WAYPREVIEW01 manifest against its bound SHA-256."""
    data = small(Path(manifest), 1024 * 1024)
    require(hashlib.sha256(data).hexdigest() == bound, 'R7 another image manifest')
    require(bool(re.fullmatch(rb'[\n -~]+\n', data)), 'R7 preview manifest')
    rows = data.decode('ascii').split('\n')[:-1]

    def fields_of(index):
        require(index < len(rows), 'R7 preview manifest')
        row = rows[index]
        parts = row.split(' ')
        require(bool(row) and all(parts) and ' '.join(parts) == row, 'R7 preview manifest')
        return parts

    def preview_name(value):
        require(len(value) <= 1024 and bool(PREVIEW_NAME.fullmatch(value)),
                'R7 preview manifest')
        return value

    def preview_size(value):
        require(bool(PREVIEW_DIGITS.fullmatch(value)), 'R7 preview manifest')
        return int(value)

    def preview_sha(value):
        require(bool(HEX.fullmatch(value)), 'R7 preview manifest')
        return value

    require(fields_of(0) == ['WAYPREVIEW01'], 'R7 preview manifest')
    version_row = fields_of(1)
    require(len(version_row) == 2 and version_row[0] == 'version', 'R7 preview manifest')
    preview_name(version_row[1])
    form_row = fields_of(2)
    require(len(form_row) == 2 and form_row[0] == 'form' and
            form_row[1] in ('qcow2', 'split'), 'R7 preview manifest')
    form = form_row[1]
    image_row = fields_of(3)
    require(len(image_row) == 4 and image_row[0] == 'image', 'R7 preview manifest')
    image_record = (preview_name(image_row[1]), preview_size(image_row[2]),
                    preview_sha(image_row[3]))
    groups_row = fields_of(4)
    require(len(groups_row) == 2 and groups_row[0] == 'groups', 'R7 preview manifest')
    groups = preview_size(groups_row[1])
    require(1 <= groups <= len(rows), 'R7 preview manifest')
    index = 5
    seen_groups, seen_assets, image_assets = set(), set(), []
    for group_number in range(groups):
        group_row = fields_of(index)
        index += 1
        require(len(group_row) == 2 and group_row[0] == 'group', 'R7 preview manifest')
        gname = preview_name(group_row[1])
        require(gname not in seen_groups, 'R7 preview manifest')
        if group_number == 0:
            require(gname == 'image', 'R7 preview manifest')
        seen_groups.add(gname)
        assets_row = fields_of(index)
        index += 1
        require(len(assets_row) == 2 and assets_row[0] == 'assets', 'R7 preview manifest')
        want = preview_size(assets_row[1])
        require(want <= len(rows) - index, 'R7 preview manifest')
        if gname == 'image':
            require(want >= 1, 'R7 preview manifest')
        for _ in range(want):
            asset_row = fields_of(index)
            index += 1
            require(len(asset_row) == 4 and asset_row[0] == 'asset', 'R7 preview manifest')
            aname = preview_name(asset_row[1])
            require(aname not in seen_assets, 'R7 preview manifest')
            seen_assets.add(aname)
            record = (aname, preview_size(asset_row[2]), preview_sha(asset_row[3]))
            if gname == 'image':
                image_assets.append(record)
    require(index == len(rows), 'R7 preview manifest')
    return form, image_record, image_assets


def _verify_split_preview(manifest_dir, image_record, image_assets):
    """Verify every split part in exact order and stream-check the reconstructed disk."""
    image_name, image_size, image_sha = image_record
    require(1 <= len(image_assets) <= MAX_PREVIEW_PARTS and
            0 < image_size <= MAX_ARCHIVE, 'R7 preview image asset')
    expected_parts = [f'{image_name}.zst.part{number:03d}'
                      for number in range(1, len(image_assets) + 1)]
    require([aname for aname, _, _ in image_assets] == expected_parts,
            'R7 preview image asset')
    require(all(0 < asize <= GATE for _, asize, _ in image_assets) and
            sum(asize for _, asize, _ in image_assets) <= MAX_ARCHIVE,
            'R7 preview image asset')
    bounded = trusted_module(Path(__file__).with_name('bounded.py'), 'way_source_bounded')
    try:
        dir_fd = os.open(manifest_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as error:
        raise Refusal('R7 preview image asset') from error
    verified_parts = 0

    def stream_parts():
        nonlocal verified_parts
        for part_name, part_size, part_sha in image_assets:
            try:
                before = os.lstat(part_name, dir_fd=dir_fd)
            except OSError as error:
                raise Refusal('R7 preview image asset') from error
            require(stat.S_ISREG(before.st_mode) and
                    0 < before.st_size <= GATE and before.st_size == part_size,
                    'R7 preview image asset')
            try:
                descriptor = os.open(
                    part_name,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=dir_fd,
                )
            except OSError as error:
                raise Refusal('R7 preview image asset') from error
            part_hash = hashlib.sha256()
            with os.fdopen(descriptor, 'rb') as source:
                try:
                    opened = os.fstat(source.fileno())
                except OSError as error:
                    raise Refusal('R7 preview image asset') from error
                require(stat.S_ISREG(opened.st_mode) and
                        (opened.st_dev, opened.st_ino, opened.st_size) ==
                        (before.st_dev, before.st_ino, before.st_size),
                        'R7 preview image asset')
                remaining = part_size
                while remaining:
                    try:
                        block = source.read(min(1024 * 1024, remaining))
                    except OSError as error:
                        raise Refusal('R7 preview image changed while reading') from error
                    require(bool(block), 'R7 preview image changed while reading')
                    part_hash.update(block)
                    remaining -= len(block)
                    yield block
                try:
                    extra = source.read(1)
                    after = os.fstat(source.fileno())
                except OSError as error:
                    raise Refusal('R7 preview image changed while reading') from error
                require(not extra and
                        (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns) ==
                        (opened.st_dev, opened.st_ino, opened.st_size, opened.st_ctime_ns),
                        'R7 preview image changed while reading')
            require(part_hash.hexdigest() == part_sha, 'R7 preview image asset')
            verified_parts += 1

    clean_env = {key: os.environ[key] for key in ('PATH', 'LANG', 'LC_ALL')
                 if key in os.environ}
    reconstructed_size = 0
    reconstructed_hash = hashlib.sha256()
    process = None
    try:
        try:
            with bounded.start(['zstd', '-d', '-q', '-c'], seconds=900, file_size=0,
                               memory=1024 ** 3, stdout=bounded.PIPE, env=clean_env,
                               feed=stream_parts()) as process:
                while chunk := process.stdout.read(1024 * 1024):
                    reconstructed_size += len(chunk)
                    if reconstructed_size > image_size:
                        process.kill()
                        raise Refusal('R7 preview image asset')
                    reconstructed_hash.update(chunk)
                process.finish()
        except bounded.Refused as error:
            if process is not None and isinstance(process.state.get('feed'), Refusal):
                raise process.state['feed'] from None
            raise Refusal('R7 preview image asset') from error
    finally:
        os.close(dir_fd)
    require(verified_parts == len(image_assets) and
            reconstructed_size == image_size and
            reconstructed_hash.hexdigest() == image_sha,
            'R7 preview image asset')


def preview_image(manifest, disk, disk_proof, bound):
    """Bind the named, packaged qcow2 and the source bundle to one preview MANIFEST."""
    manifest_path = Path(manifest)
    form, image_record, image_assets = parse_preview_manifest(manifest_path, bound)
    image_name, image_size, image_sha = image_record
    require(image_name == Path(disk).name and disk_proof == (image_size, image_sha),
            'R7 preview image asset')
    if form == 'qcow2':
        require(len(image_assets) == 1 and image_assets[0] == image_record and
                0 < image_size <= GATE, 'R7 preview image asset')
        return
    _verify_split_preview(manifest_path.parent, image_record, image_assets)


def stage_image_disk(path, workspace, limit=GATE):
    """Hash one bounded read into private scratch; qemu-img reads those same bytes."""
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit,
            'R7 preview image asset')
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    staged = workspace / 'preview-image.qcow2'
    hashed = hashlib.sha256()
    with os.fdopen(descriptor, 'rb') as source:
        opened = os.fstat(source.fileno())
        require(stat.S_ISREG(opened.st_mode) and
                (opened.st_dev, opened.st_ino, opened.st_size) ==
                (before.st_dev, before.st_ino, before.st_size), 'R7 preview image asset')
        remaining = opened.st_size
        with staged.open('xb') as target:
            while remaining:
                block = source.read(min(1024 * 1024, remaining))
                require(block, 'R7 preview image changed while reading')
                target.write(block)
                hashed.update(block)
                remaining -= len(block)
            require(not source.read(1), 'R7 preview image changed while reading')
        after = os.fstat(source.fileno())
        require((after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns) ==
                (opened.st_dev, opened.st_ino, opened.st_size, opened.st_ctime_ns),
                'R7 preview image changed while reading')
    return staged, (opened.st_size, hashed.hexdigest())


def bound_image_disk(manifest, disk, bound, workspace):
    form, image_record, _ = parse_preview_manifest(manifest, bound)
    limit = GATE if form == 'qcow2' else MAX_ARCHIVE
    require(image_record[0] == Path(disk).name and 0 < image_record[1] <= limit,
            'R7 preview image asset')
    staged, proof = stage_image_disk(disk, workspace, limit=image_record[1])
    preview_image(manifest, disk, proof, bound)
    return image_disk(staged, workspace)


def image_disk(path, workspace):
    """Read selected metadata from the qcow2 itself, without a mount or a boot."""
    reader = trusted_module(Path(__file__).with_name('readback.py'), 'way_source_readback')
    try:
        return _image_disk(reader, path, workspace)
    except (reader.Refused, reader.ext4.Unsupported) as error:
        raise Refusal(f'R2 image reader: {error}') from None


def _image_disk(reader, path, workspace):
    info = json.loads(subprocess.run(['qemu-img', 'info', '-f', 'qcow2', '--output=json', str(path)],
                                     capture_output=True, check=True, timeout=60).stdout)
    format_specific = info.get('format-specific') or {}
    format_data = format_specific.get('data') if isinstance(format_specific, dict) else None
    require(info.get('format') == 'qcow2' and not info.get('backing-filename') and
            isinstance(format_data, dict) and not format_data.get('data-file') and
            0 < info.get('virtual-size', 0) <= 64 * 1024 ** 3,
            'R2 standalone qcow2')
    raw = workspace / 'image.raw'
    subprocess.run(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw', '-S', '4k',
                    str(path), str(raw)], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=900)
    partitions = reader.gpt(raw)
    root_type = '4f68bce3-e8cd-4db1-96e7-fbcaf984b709'
    boot_type = 'bc13c2ff-59e6-4262-a352-b275fd6f7172'
    roots = [offset for kind, _, offset, _ in partitions if str(kind) == root_type]
    boots = [offset for kind, _, offset, _ in partitions if str(kind) == boot_type]
    require(len(roots) == len(boots) == 1, 'R2 image partitions')
    selected, links, count, total = {}, {}, 0, 0
    bounds = reader.Bounds(entries=MAX_ENTRIES, depth=32, file_bytes=8 * 1024 * 1024,
                           total_bytes=128 * 1024 * 1024, seconds=900)

    def collect(system, node, path, depth=0):
        nonlocal count, total
        require(depth <= 32 and count < MAX_ENTRIES, 'R2 image metadata bounds')
        count += 1
        if stat.S_ISDIR(node.mode):
            for raw_name, child in system.children(node):
                relative = name(path + '/' + raw_name.decode('utf-8'))
                collect(system, child, relative, depth + 1)
        elif stat.S_ISLNK(node.mode):
            require(node.size <= 1024, 'R2 image link')
            if node.size < 60 and not node.flags & 0x80000:
                target = node.block[:node.size]
            else:
                target = reader.ext4.Ext4.read(system, node, 1025)
            links[path] = target.decode('utf-8')
        elif stat.S_ISREG(node.mode):
            if (path == 'var/lib/dpkg/status' or path in IMAGE_RECORDS or
                    path.startswith('usr/share/doc/') and
                    (path.endswith('/copyright') or path.startswith('usr/share/doc/waylinux/')) or
                    path.startswith('usr/share/common-licenses/') or
                    path.startswith('boot/config-')):
                limit = 8 * 1024 * 1024 if path == 'var/lib/dpkg/status' else MAX_COPYRIGHT
                require(node.size <= limit, 'R2 image metadata size')
                data = system.read(node, limit)
                total += len(data)
                require(total <= 128 * 1024 * 1024, 'R2 image metadata total')
                selected[path] = data
        else:
            require(False, 'R2 image metadata kind')

    with contextlib.closing(reader.Image(raw, roots[0], bounds)) as root:
        for path in ('/var/lib/dpkg/status',) + tuple('/' + key for key in IMAGE_RECORDS):
            try:
                collect(root, root.lookup(path), path.lstrip('/'))
            except reader.Absent:
                if path != '/etc/way/guest-built':
                    raise Refusal('R2 image metadata absent') from None
        for path in ('/usr/share/doc', '/usr/share/common-licenses'):
            collect(root, root.lookup(path), path.lstrip('/'))
    with contextlib.closing(reader.Image(raw, boots[0], bounds)) as boot:
        for raw_name, child in boot.children(boot.lookup('/')):
            part = raw_name.decode('utf-8')
            if part.startswith('config-'):
                collect(boot, child, 'boot/' + part)
    require(any(key.startswith('boot/config-') for key in selected), 'R6 image config')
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
        require(target and link not in seen, 'R4 copyright absent')
        seen.add(link)
        if target.startswith('/'):
            new = target.lstrip('/')
        else:
            new = os.path.normpath(link.rsplit('/', 1)[0] + '/' + target)
        name(new)
        require(new.startswith('usr/share/doc/'), 'R4 copyright path')
        path = new + '/copyright' if link == parent else new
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


def referenced_common_licence(identifier, common, package=None, notice=b''):
    """Resolve Debian copyright prose to a shipped common-licence file."""
    value = identifier.rstrip(b'.').decode('ascii')
    # Debian's copyright prose sometimes uses SPDX-style version numbers where
    # its installed common-licences files use the short GNU names.
    if value in ('GPL-2.0', 'GPL-3.0'):
        value = value[:-2]
    # gzip's notice has a bad GFDL-3 path, but explicitly names version 1.3.
    # Accept that one reference only when the matching full text is shipped.
    if (value == 'GFDL-3' and package == 'gzip' and
            b'GNU Free Documentation License, Version 1.3' in notice):
        value = 'GFDL-1.3'
    require(value in common, 'R4 referenced licence')
    return value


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


def closure(status, binaries, sources, guest=b'', vars_present=False, own=frozenset(),
            companion=None):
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
                binary = binaries.get((parts[2], parts[3], 'amd64')) if binaries else None
                if binary:
                    pair = source_of(binary)
                else:
                    tool = {'libc6-dev': 'glibc'}.get(parts[2], parts[2])
                    pair = (tool, re.sub(r'\+b[0-9]+$', '', parts[3]))
                needed.setdefault(pair, set()).add('guest-built')
    if vars_present:
        if companion:
            pair = companion
        else:
            record = installed.get('ovmf')
            require(record is not None and binaries is not None, 'R3 companion source')
            binary = binaries.get(('ovmf', record['Version'], record['Architecture'])) or \
                binaries.get(('ovmf', record['Version'], 'all'))
            require(binary is not None, 'R3 companion source')
            pair = source_of(binary)
        needed.setdefault(pair, set()).add('companion')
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


def manifest(bundle, github_limit=False, expected_pins=None, expected_sha256=None):
    data = small(bundle / 'SOURCES-MANIFEST', 1024 * 1024)
    if expected_sha256 is not None:
        require(HEX.fullmatch(expected_sha256) and
                hashlib.sha256(data).hexdigest() == expected_sha256,
                'R7 signed source manifest')
    rows = data.decode('ascii').splitlines()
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
    if expected_pins is not None:
        snapshot, pin_entries = expected_pins
        fixed = {'epoch', 'archive_snapshot', 'image_manifest_sha256', 'outer_commit',
                 'project', 'notices', 'kernel_tarball_sha256', 'series_tree'}
        pin_fields = {'inrelease-' + key.replace('/', '-') for key in pin_entries}
        require(set(fields) == fixed | pin_fields and fields['epoch'].isdigit() and
                1 <= len(fields['epoch']) <= 12 and
                fields['archive_snapshot'] == snapshot and
                HEX.fullmatch(fields['image_manifest_sha256']) and
                HEX.fullmatch(fields['kernel_tarball_sha256']) and
                re.fullmatch(r'[0-9a-f]{40}', fields['outer_commit']) and
                re.fullmatch(r'[0-9a-f]{40}', fields['series_tree']) and
                fields['project'] == 'sources-project.tar.zst' and
                fields['notices'] == 'notices.tar.zst', 'R7 manifest field')
        require(all(fields['inrelease-' + key.replace('/', '-')] == proof[1]
                    for key, proof in pin_entries.items()), 'R1 manifest pin')
        shards = sorted(asset for asset in assets if asset.startswith('sources-debian-part'))
        require(shards and shards == [f'sources-debian-part{number:03d}.tar'
                                       for number in range(1, len(shards) + 1)],
                'R7 shard set')
        require(set(assets) == {'SOURCES-INDEX.tsv', fields['project'], fields['notices'],
                                'sources-kernel.tar', *shards}, 'R7 asset set')
    loose = bundle / 'indexes'
    require(not loose.is_symlink() and (not loose.exists() or loose.is_dir()),
            'R1 loose index directory')
    actual = {p.name for p in bundle.iterdir() if p.name != 'indexes'}
    require(actual in (set(assets) | {'SOURCES-MANIFEST'},
                       set(assets) | {'SOURCES-MANIFEST', 'SOURCES-MANIFEST.sig'}),
            'R7 asset set')
    for asset, proof in assets.items():
        require(digest(bundle / asset, GATE if github_limit else MAX_ARCHIVE) == proof,
                'R7 asset digest')
    return fields, assets


def members(path, epoch=None, limit=MAX_ARCHIVE, capture=None, scratch_dir=None,
            extract=None, capture_all=False, expected_indexes=None,
            capture_limit=256 * 1024 * 1024, total_limit=MAX_ARCHIVE,
            extract_limit=256 * 1024 * 1024):
    regular(path, limit)
    names, values, total, captured_total, extracted_total = [], {}, 0, 0, 0
    with tar_reader(path, scratch_dir=scratch_dir) as archive:
        for member in archive:
            require(len(names) < MAX_ENTRIES and member.isfile() and
                    not member.issparse() and 0 <= member.size <= MAX_MEMBER,
                    'R7 tar member')
            value = name(member.name)
            require('.git' not in value.split('/'), 'R7 repository metadata')
            require(value not in values and member.uid == 0 and member.gid == 0 and
                    member.uname == '' and member.gname == '' and
                    (epoch is None or member.mtime == epoch), 'R7 tar metadata')
            total += member.size
            require(total <= total_limit, 'R7 tar expanded size')
            names.append(value)
            stream = archive.extractfile(member)
            h = hashlib.sha256()
            read = 0
            captured = bytearray() if capture is not None and (capture_all or
                                    value.startswith('indexes/')) else None
            if captured is not None:
                if not capture_all and expected_indexes is not None:
                    require(value in expected_indexes, 'R1 unexpected embedded index')
                require(member.size <= (MAX_COPYRIGHT if capture_all else MAX_INDEX) and
                        (not capture_all or len(capture) < 20000),
                        'R4 notice bounds' if capture_all else 'R1 embedded index size')
                require(captured_total + member.size <= capture_limit and
                        (capture_all or expected_indexes is None or len(capture) < len(expected_indexes)),
                        'R4 notice bounds' if capture_all else 'R1 embedded index bounds')
                captured_total += member.size
            destination = extract.get(value) if extract else None
            if destination is not None:
                extracted_total += member.size
                require(extracted_total <= extract_limit, 'R6 kernel extraction size')
            with destination.open('xb') if destination else contextlib.nullcontext() as output:
                while block := stream.read(1024 * 1024):
                    read += len(block)
                    require(read <= member.size, 'R7 tar member size')
                    h.update(block)
                    if captured is not None:
                        captured.extend(block)
                    if output is not None:
                        output.write(block)
            require(read == member.size, 'R7 tar member size')
            values[value] = (member.size, h.hexdigest(), member.mtime)
            if captured is not None:
                capture[value] = bytes(captured)
    require(names == sorted(names), 'R7 tar order')
    return values


def notice_bytes(path):
    regular(path, 128 * 1024 * 1024)
    values, total = {}, 0
    with tar_reader(path) as archive:
        for member in archive:
            require(member.isfile() and 0 <= member.size <= MAX_COPYRIGHT and len(values) < 20000,
                    'R4 notice member')
            require(not member.issparse(), 'R4 notice member')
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


def project_archive(path, epoch, release=False, scratch_dir=None):
    """Run trusted file-list rules over a bounded export; no archive code is executed."""
    regular(path, 128 * 1024 * 1024)
    here = Path(__file__).resolve().parents[1]
    spdx = trusted_module(here / 'tests/way-tools/spdx_check.py', 'way_source_spdx')
    publish = trusted_module(here / 'tools/publish-check.py', 'way_source_publish')
    proofs, anchors, patches_data = {}, {}, {}
    with scratch(scratch_dir or DEFAULT_SCRATCH) as root:
        with tar_reader(path, scratch_dir=root) as archive:
            count, total, previous = 0, 0, ''
            for member in archive:
                count += 1
                require(count <= 20000 and member.isfile() and
                        not member.issparse() and
                        0 <= member.size <= 8 * 1024 * 1024, 'R5 project member')
                rel = name(member.name)
                require(rel.startswith('project/') and '.git' not in rel.split('/') and
                        rel > previous and member.uid == 0 and member.gid == 0 and
                        member.mtime == epoch, 'R5 project archive')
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
        paths = sorted(rel.removeprefix('project/') for rel in proofs)
        exceptions = {key: reason for key, reason in spdx.EXCEPTIONS.items() if key in paths}
        include_exceptions = {key: reason for key, reason in spdx.INCLUDE_EXCEPTIONS.items()
                              if key[0] in paths}
        failures = [key for key in paths if spdx.is_source(root, key) and
                    key not in exceptions and not spdx.labelled(root, key)]
        failures += spdx.licence_rules(root, paths, include_exceptions)
        if release:
            placeholder = 'LicenseRef-waylinux-brand-proposed'
            have, have_exceptions = spdx.known_texts(root, paths)
            require(placeholder not in have and placeholder not in have_exceptions,
                    'R5 release licence')
            for key in paths:
                if key.startswith('LICENSES/'):
                    continue
                data = (root / key).read_text(errors='replace')
                if key.endswith('.patch'):
                    expressions = (expr for added in spdx.patch_files(data).values()
                                   for expr in spdx.patch_licence_lines(added))
                else:
                    expr = spdx.licence_line(data)
                    expressions = () if expr is None else (expr,)
                # Release additionally forbids the proposed brand identifier.
                for expr in expressions:
                    parsed = spdx.parse(expr)
                    require(parsed is not None and placeholder not in parsed[0] and
                            placeholder not in parsed[1],
                            'R5 release licence')
        require(not failures, 'R5 licence lines')
        allow = publish.Allow(here / 'tools/publish-allow.txt', 'tools/publish-allow.txt')
        require(not allow.errors, 'R5 trusted publish allow')
        # The publish check's own refusal: a machine named as the project names its own guests
        # cannot be judged for its names (tools/machine-names.py).
        require(publish.machine_refusal() is None, 'R5 machine named as one of the project guests')
        machine = publish.Machine(root)
        for key in paths:
            data = (root / key).read_bytes()
            require(len(data) <= publish.SCAN_LIMIT, 'R5 publish scan size')
            count = 0
            # What the publish check admits (its SIGN-OFF rule for kernel/series/), from the
            # publish module itself.
            for cls, _line, found in publish.path_findings(key, data, machine):
                count += 1
                require(count <= publish.OBJECT_FINDINGS, 'R5 publish finding count')
                require(cls not in publish.NEVER_ALLOWED and allow.covers(cls, key, found),
                        'R5 publish finding')
        require(all(e['used'] or e['path'] not in paths for e in allow.entries),
                'R5 stale publish allow')
    return proofs, anchors, patches_data


def kernel_inputs(project, anchors, tar_values, fields, selected, kernel_sha, shard_for=None):
    require('project/kernel/series.tree' in project and 'project/kernel/base.env' in project,
            'R6 kernel export')
    patches = [path for path in project if path.startswith('project/kernel/series/') and
               path.endswith('.patch')]
    require(patches and set(path.removeprefix('project/') for path in patches) ==
            {path for path in tar_values if path.startswith('kernel/series/') and
             path.endswith('.patch')}, 'R6 kernel series set')
    if shard_for is not None:
        require(all(asset == 'sources-kernel.tar' for path, asset in shard_for.items()
                    if path.startswith(('kernel/series/', 'kernel/configs/')) or
                    path in ('kernel/.config', 'kernel/series.tree', 'kernel/base.env',
                             'kernel/linux.tar.xz', 'image/kernel.config',
                             'image/secureboot/kernel.config')), 'R6 kernel asset')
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
    pin = re.search(rb'^WL_KERNEL_SHA256="([0-9a-f]{64})"$', base_env, re.M)
    require(pin is not None and pin.group(1).decode() == kernel_sha,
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


MAX_REPLAY_BYTES = 256 * 1024 * 1024
MAX_REPLAY_FILES = 20000


def replay_kernel(kernel_tar, kernel_sha, version, patches, expected_tree, scratch_parent):
    """Replay the series in a bounded private tree, without mounting or running source code."""
    require(digest(kernel_tar, 256 * 1024 * 1024)[1] == kernel_sha, 'R6 replay tarball')
    require(re.fullmatch(r'[0-9]+(?:\.[0-9]+){2}', version) and
            re.fullmatch(r'[0-9a-f]{40}', expected_tree), 'R6 replay inputs')
    with scratch(scratch_parent) as temporary:
        tree = temporary / 'linux'
        tree.mkdir()
        seen, symlinks, count, total = set(), {}, 0, 0
        deadline = time.monotonic() + 900
        prefix = 'linux-' + version
        with compressed_tar(kernel_tar, 'xz', 256 * 1024 * 1024, 4 * 1024 ** 3,
                            900, 'R6 replay compressed bounds',
                            tarinfo=PinnedKernelTarInfo) as archive:
            for member in archive:
                require(time.monotonic() <= deadline, 'R6 replay time')
                count += 1
                require(count <= 250000 and 0 <= member.size <= 256 * 1024 * 1024,
                        'R6 replay bounds')
                require(not member.issparse(), 'R6 replay member kind')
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
                    base = os.path.dirname(relative)
                    resolved = os.path.normpath((base + '/' if base else '') + target)
                    require(resolved not in ('', '.', '..') and not resolved.startswith(('../', '/')),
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
        for relative in symlinks:
            resolved = Path(os.path.realpath(tree / relative))
            require(resolved == tree or tree in resolved.parents, 'R6 replay link root')

        def run(command):
            def limit_core():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
                resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024,) * 2)
                resource.setrlimit(resource.RLIMIT_AS, (3 * 1024 ** 3,) * 2)
            clean_env = {key: os.environ[key] for key in ('PATH', 'LANG', 'LC_ALL') if key in os.environ}
            clean_env.update({'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_SYSTEM': '/dev/null',
                              'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_COUNT': '0',
                              'GIT_ATTR_NOSYSTEM': '1'})
            result = subprocess.run(command, cwd=tree, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=600, check=False,
                                    preexec_fn=limit_core,
                                    env=clean_env)
            require(result.returncode == 0, 'R6 series replay')
            return result.stdout

        # The verified upstream tar has no .git member. This fresh scratch repository has
        # no inherited configuration; hooks, filters and the filesystem monitor are off.
        safe = ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
                '-c', 'core.attributesFile=/dev/null']
        run([*safe, 'init', '-q', '-b', 'main'])
        run([*safe, 'add', '-A'])
        run([*safe, '-c', 'user.name=source-check',
             '-c', 'user.email=source-check@invalid', 'commit', '-q', '-m', 'Base import'])
        written_bytes, written_files = 0, 0
        for number, (relative, data) in enumerate(sorted(patches.items())):
            require(not any(line.strip() == b'GIT binary patch' for line in data.splitlines()),
                    'R6 binary patch')
            require(any(line.startswith(b'diff --git ') for line in data.splitlines()),
                    'R6 raw patch')
            for line in data.splitlines():
                candidate = None
                if line.startswith(b'diff --git '):
                    candidate = line.rsplit(b' b/', 1)[-1]
                elif line.startswith((b'+++ b/', b'--- a/')):
                    candidate = line[6:]
                elif line.startswith((b'rename from ', b'rename to ',
                                      b'copy from ', b'copy to ')):
                    candidate = line.split(b' ', 2)[-1]
                if candidate is not None:
                    require(b'.git' not in candidate.split(b'/'), 'R6 patch repository metadata')
            path = temporary / f'patch-{number:05d}.patch'
            path.write_bytes(data)
            # Ask git to parse the same raw bytes it will apply. With -z, a
            # rename/copy entry has an empty path followed by old and new names.
            stats = run([*safe, 'apply', '--numstat', '-z', str(path)])
            touched = []
            fields = stats.split(b'\0')
            i = 0
            while i < len(fields) and fields[i]:
                row = fields[i]
                require(row.count(b'\t') >= 2, 'R6 patch paths')
                path_bytes = row.split(b'\t', 2)[2]
                if not path_bytes:
                    require(i + 2 < len(fields), 'R6 patch paths')
                    touched.append(name(fields[i + 1].decode('utf-8')))
                    path_bytes = fields[i + 2]
                    i += 2
                touched.append(name(path_bytes.decode('utf-8')))
                i += 1
            require(bool(touched), 'R6 patch paths')
            written_files += len(touched)
            # A text patch can add no more payload bytes than it carries.
            # Existing touched files may be rewritten by git apply.
            estimate = len(data)
            for relative_path in touched:
                target = tree / relative_path
                require(target.resolve(strict=False) == tree or
                        tree in target.resolve(strict=False).parents,
                        'R6 patch path root')
                if target.is_symlink():
                    estimate += len(os.readlink(target).encode('utf-8'))
                elif target.exists():
                    estimate += target.stat().st_size
            require(written_files <= MAX_REPLAY_FILES and
                    written_bytes + estimate <= MAX_REPLAY_BYTES,
                    'R6 replay output bounds')
            run([*safe, 'apply', '--index', str(path)])
            changed = [item for item in run([*safe, 'diff', '--cached',
                                               '--name-only', '-z', 'HEAD']).split(b'\0')
                       if item]
            require(bool(changed) and len(changed) <= len(touched), 'R6 patch paths')
            actual = 0
            for raw in changed:
                relative_path = name(raw.decode('utf-8'))
                target = tree / relative_path
                require(target.resolve(strict=False) == tree or
                        tree in target.resolve(strict=False).parents,
                        'R6 patch path root')
                if target.is_symlink():
                    actual += len(os.readlink(target).encode('utf-8'))
                elif target.exists():
                    actual += target.stat().st_size
            written_bytes += actual
            require(written_bytes <= MAX_REPLAY_BYTES, 'R6 replay output bounds')
            run([*safe, '-c', 'user.name=source-check',
                 '-c', 'user.email=source-check@invalid', 'commit', '-q',
                 '-m', f'Patch {number + 1}'])
        require(run([*safe, 'rev-parse', 'HEAD^{tree}']).decode('ascii').strip() == expected_tree,
                'R6 series tree replay')


def verify(args):
    scratch_dir = getattr(args, 'scratch', None) or DEFAULT_SCRATCH
    with scratch(scratch_dir, args.bundle) as workspace:
        return verify_in_scratch(args, workspace)


def own_packages(path):
    if path is None:
        return frozenset()
    packages = set()
    for line in small(Path(path), 65536).decode('utf-8').splitlines():
        value = line.strip()
        if not value or value.startswith('#'):
            continue
        require(ATOM.fullmatch(value) and value not in packages, 'R2 own package line')
        packages.add(value)
    return frozenset(packages)


def verify_in_scratch(args, workspace):
    bundle = Path(args.bundle)
    pin_snapshot, pin_entries = pins(Path(args.pins))
    fields, assets = manifest(bundle, args.github_limit, (pin_snapshot, pin_entries),
                              getattr(args, 'manifest_sha256', None))
    image_manifest = getattr(args, 'image_manifest', None)
    image_path = getattr(args, 'image_disk', None)
    if image_manifest and not image_path:
        require(digest(Path(image_manifest), 1024 * 1024)[1] ==
                fields['image_manifest_sha256'], 'R7 another image manifest')
    require(fields.get('project') in assets and fields.get('notices') in assets and
            fields['project'] != fields['notices'] and
            all(fields[key].endswith(('.tar', '.tar.zst')) for key in ('project', 'notices')) and
            'sources-kernel.tar' in assets, 'R7 referenced asset')
    expected_indexes = set()
    for key in pin_entries:
        label = key.replace('/', '_')
        expected_indexes.add('indexes/' + label + '-InRelease')
        kinds = ('source-Sources.xz',) if args.source_only else (
            'source-Sources.xz', 'binary-amd64-Packages.xz', 'binary-all-Packages.xz')
        expected_indexes.update('indexes/' + label + '-' + kind for kind in kinds)
    epoch_text = fields.get('epoch', '')
    require(epoch_text.isdigit(), 'R7 epoch')
    epoch = int(epoch_text)
    limit = GATE if args.github_limit else MAX_ARCHIVE
    tar_values, shard_for, embedded, notices = {}, {}, {}, {}
    kernel_tar = workspace / 'linux.tar.xz'
    for asset in assets:
        if asset.endswith(('.tar', '.tar.zst')):
            capture = embedded if asset == 'sources-debian-part001.tar' else (
                notices if asset == fields['notices'] else None)
            bounded = asset in (fields['project'], fields['notices'])
            values = members(bundle / asset, epoch, min(limit, 128 * 1024 * 1024) if bounded else limit,
                             capture, workspace,
                             {'kernel/linux.tar.xz': kernel_tar} if asset == 'sources-kernel.tar'
                             and not args.source_only else None,
                             asset == fields['notices'],
                             expected_indexes if asset == 'sources-debian-part001.tar' else None,
                             128 * 1024 * 1024 if asset == fields['notices'] else 256 * 1024 * 1024,
                             128 * 1024 * 1024 if bounded else MAX_ARCHIVE)
            if asset == fields['notices']:
                continue
            for path, proof in values.items():
                require(path not in tar_values, 'R7 duplicate member')
                tar_values[path] = proof[:2]
                shard_for[path] = asset
    require(embedded and {path for path in tar_values if path.startswith('indexes/')} ==
            set(embedded), 'R1 embedded index set')
    index_root = workspace / 'index-root'
    index_dir = index_root / 'indexes'
    index_dir.mkdir(parents=True)
    for path, data in embedded.items():
        require(path.startswith('indexes/') and '/' not in path.removeprefix('indexes/'),
                'R1 embedded index name')
        (index_dir / path.removeprefix('indexes/')).write_bytes(data)
    snapshot, sources, binaries, expected_indexes = archive_indexes(
        index_root, Path(args.pins), args.source_only)
    require(fields.get('archive_snapshot') == snapshot and set(embedded) == expected_indexes,
            'R1 index set or snapshot')
    loose = bundle / 'indexes'
    if loose.exists():
        require({p.relative_to(bundle).as_posix() for p in loose.iterdir()} == expected_indexes,
                'R1 loose index set')
        for path, data in embedded.items():
            require(small(bundle / path, MAX_INDEX) == data, 'R1 loose index mismatch')
    if image_path:
        if image_manifest:
            selected, links = bound_image_disk(image_manifest, image_path,
                                               fields['image_manifest_sha256'], workspace)
        else:
            staged, _ = stage_image_disk(image_path, workspace)
            selected, links = image_disk(staged, workspace)
        if args.root_tar:
            from_tar = image_tar(Path(args.root_tar))
            require(from_tar == (selected, links), 'R2 root tar differs from image')
    else:
        selected, links = image_tar(Path(args.root_tar))
    require('var/lib/dpkg/status' in selected, 'R2 status absent')
    own = own_packages(args.own)
    companion_text = getattr(args, 'companion', None)
    companion = None
    if args.vars and not companion_text and image_path:
        rows = small(bundle / 'SOURCES-INDEX.tsv', 16 * 1024 * 1024).decode('utf-8').splitlines()
        pairs = {tuple(row.split('\t')[3:5]) for row in rows[1:]
                 if row.startswith('companion\t')}
        require(len(pairs) == 1, 'R3 companion source index')
        companion_text = '='.join(next(iter(pairs)))
    if companion_text:
        require('=' in companion_text, 'R3 companion source')
        companion = tuple(companion_text.split('=', 1))
        require(all(ATOM.fullmatch(x) for x in companion), 'R3 companion source')
    installed, needed = closure(selected['var/lib/dpkg/status'], binaries if not args.source_only else None,
                                sources,
                                selected.get('etc/way/guest-built', b''), args.vars, own, companion)
    if not args.source_only and image_path:
        image_records(selected, fields, pin_entries, installed, own)
    for text in args.extra_source:
        require('=' in text, 'R3 extra source')
        pair = tuple(text.split('=', 1))
        require(pair in sources, 'R3 extra source')
        needed.setdefault(pair, set()).add('explicit')
    source_paths = {path for pair in needed for path in source_files(sources[pair])}
    actual_source_paths = {path for path, asset in shard_for.items()
                           if asset.startswith('sources-debian-part')}
    require(actual_source_paths == source_paths | expected_indexes and
            all(shard_for[path] == 'sources-debian-part001.tar' for path in expected_indexes),
            'R3 source member set')
    for pair in needed:
        for path, proof in source_files(sources[pair]).items():
            require(tar_values.get(path) == proof, 'R3 source file proof')
    index = small(bundle / 'SOURCES-INDEX.tsv', 16 * 1024 * 1024)
    require(index == index_rows(installed, needed, sources, shard_for),
            'R3 source closure index')
    if args.source_only:
        return len(installed), len(needed)
    project, anchors, patches = project_archive(bundle / fields['project'], epoch,
                                                 args.release, workspace)
    expected_kernel = {'kernel/linux.tar.xz', 'kernel/.config'} | {
        path.removeprefix('project/') for path in project
        if path.startswith(('project/kernel/series/', 'project/kernel/configs/')) or
        path in ('project/kernel/series.tree', 'project/kernel/base.env',
                 'project/image/kernel.config', 'project/image/secureboot/kernel.config')}
    require({path for path, asset in shard_for.items() if asset == 'sources-kernel.tar'} ==
            expected_kernel, 'R6 kernel member set')
    for pkg in installed:
        copyright_for(pkg, selected, links)
    notice_asset = fields.get('notices')
    require(notice_asset in assets, 'R4 notices asset')
    notice_data = notices
    notices = {key: (len(data), hashlib.sha256(data).hexdigest()) for key, data in notices.items()}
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
        copyright = copyright_for(pkg, selected, links)
        for identifier in re.findall(rb'/usr/share/common-licenses/([A-Za-z0-9.+_-]+)',
                                     copyright):
            referenced_common_licence(identifier, common, pkg, copyright)
    for path, data in notice_data.items():
        if path.startswith('extra-notices/') and path.endswith('/copyright'):
            for identifier in re.findall(rb'/usr/share/common-licenses/([A-Za-z0-9.+_-]+)', data):
                referenced_common_licence(identifier, common)
    project_notice_paths = {path.removeprefix('project/') for path in project
                            if path.removeprefix('project/') in
                            ('COPYING', 'NOTICE', 'docs/LICENSING.md', 'docs/TRADEMARKS.md') or
                            path.startswith('project/LICENSES/')}
    expected_notices = ({'copyright/' + pkg for pkg in installed} |
                        {'common-licenses/' + key for key in common} |
                        {'extra-notices/' + pair[0] + '_' + pair[1] + '/copyright'
                         for pair, reasons in needed.items() if 'installed' not in reasons} |
                        {'project/' + path for path in project_notice_paths} |
                        {'project/' + path.removeprefix('usr/share/doc/waylinux/')
                         for path in selected if path.startswith('usr/share/doc/waylinux/')})
    require(set(notice_data) == expected_notices, 'R4 notice member set')
    require('usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv' in selected,
            'R4 in-image index')
    shipped_index = selected['usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv']
    tracked_index = project.get('project/image/debian/THIRD-PARTY-NOTICES.tsv')
    require(tracked_index == (len(shipped_index), hashlib.sha256(shipped_index).hexdigest()),
            'R4 tracked in-image index')
    require(notices.get('project/THIRD-PARTY-NOTICES.tsv') == tracked_index,
            'R4 bundled in-image index')
    notice_index(shipped_index, installed,
                 needed, selected, links, notice_data)
    kernel_inputs(project, anchors, tar_values, fields, selected, args.kernel_sha, shard_for)
    require(shard_for.get('kernel/linux.tar.xz') == 'sources-kernel.tar',
            'R6 kernel asset')
    version = re.search(rb'^WL_KERNEL_VERSION="([0-9.]+)"$',
                        anchors['project/kernel/base.env'], re.M)
    require(version is not None, 'R6 kernel version')
    replay_kernel(kernel_tar, args.kernel_sha, version.group(1).decode('ascii'),
                  patches, fields['series_tree'], workspace)
    return len(installed), len(needed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True)
    parser.add_argument('--root-tar')
    parser.add_argument('--image-manifest', type=Path)
    parser.add_argument('--image-disk', type=Path)
    parser.add_argument('--manifest-sha256')
    parser.add_argument('--pins', default=Path(__file__).resolve().parents[1] /
                        'tools/instance/debian/archive-pins')
    parser.add_argument('--own', default=Path(__file__).resolve().parents[1] /
                        'image/packages/debian/own.list')
    parser.add_argument('--kernel-sha')
    parser.add_argument('--scratch', type=Path)
    parser.add_argument('--companion')
    parser.add_argument('--vars', action='store_true')
    parser.add_argument('--extra-source', action='append', default=[])
    parser.add_argument('--source-only', action='store_true')
    parser.add_argument('--github-limit', action='store_true')
    parser.add_argument('--release', action='store_true')
    args = parser.parse_args()
    try:
        require(args.root_tar or args.image_disk, 'R2 image root required')
        require(args.source_only or args.image_disk and args.image_manifest,
                'R7 complete mode needs the packaged image and its manifest')
        require(args.source_only or args.kernel_sha is not None, 'R6 kernel sha required')
        packages, sources = verify(args)
    except (Refusal, OSError, UnicodeError, tarfile.TarError, lzma.LZMAError, zlib.error,
            MemoryError, RecursionError,
            subprocess.TimeoutExpired, subprocess.CalledProcessError,
            ValueError, EOFError, AttributeError, KeyError, TypeError) as error:
        print(f'check-sources: refused: {error}', file=sys.stderr)
        return 1
    if args.source_only:
        print(f'check-sources: source-only passed: {packages} installed packages, {sources} source pairs; '
              'R1 Sources chain, R3 and R7 checked; R1 binary indexes, R2, R4, R5 and R6 '
              'not checked; '
              'kernel, project and notices assets checked by digest only')
    else:
        print(f'check-sources: passed: {packages} installed packages, {sources} source pairs')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
