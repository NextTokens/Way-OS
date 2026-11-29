#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pack verified source files into deterministic size-bounded tar assets."""
import argparse
import hashlib
import importlib.util
import io
import lzma
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load('check_sources', 'check-sources.py')
fetcher = load('fetch_sources', 'fetch-debian-sources.py')


def rounded(size, path=''):
    longname = (512 + (len(path.encode('utf-8')) + 1 + 511) // 512 * 512
                if len(path.encode('utf-8')) > 100 else 0)
    return 512 + (size + 511) // 512 * 512 + longname


def tar_asset(output, members, epoch):
    with tarfile.open(output, 'w', format=tarfile.GNU_FORMAT) as archive:
        for name, path, proof in sorted(members):
            check.name(name)
            size, sha = proof
            check.require(check.digest(path, size) == proof, 'cached source digest')
            info = tarfile.TarInfo(name)
            info.size = size
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            info.mtime = epoch
            with path.open('rb') as stream:
                archive.addfile(info, stream)
    output.chmod(0o644)
    check.require(check.regular(output, check.GATE) <= check.GATE, 'shard size')


def compress_tar(source, destination):
    """Use the installed zstd tool on a verified, at-most-128-MiB tar input."""
    check.regular(source, 128 * 1024 * 1024)
    with source.open('rb') as stream, tempfile.NamedTemporaryFile(dir=destination.parent) as output:
        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            resource.setrlimit(resource.RLIMIT_FSIZE,
                               (128 * 1024 * 1024, 128 * 1024 * 1024))
        result = subprocess.run(['zstd', '-19', '-T1', '-q', '-c'], stdin=stream,
                                stdout=output, stderr=subprocess.DEVNULL,
                                timeout=180, check=False, preexec_fn=limits,
                                env={key: os.environ[key] for key in ('PATH', 'LANG', 'LC_ALL')
                                     if key in os.environ})
        check.require(result.returncode == 0 and output.tell() <= 128 * 1024 * 1024,
                      'compressed asset bounds')
        output.flush()
        os.chmod(output.name, 0o644)
        os.link(output.name, destination)


def grouped_sources(needed, sources):
    """Keep packages sharing a source file in one shard."""
    pairs = sorted(needed)
    parents = {pair: pair for pair in pairs}

    def root(pair):
        while parents[pair] != pair:
            pair = parents[pair]
        return pair

    owner = {}
    for pair in pairs:
        for path in check.source_files(sources[pair]):
            if path in owner:
                first, second = root(pair), root(owner[path])
                parents[max(first, second)] = min(first, second)
            else:
                owner[path] = pair
    groups = {}
    for pair in pairs:
        group = groups.setdefault(root(pair), set())
        group.update(check.source_files(sources[pair]))
    return [sorted(paths) for _, paths in sorted(groups.items())]


def project_kernel_files(project_tar):
    selected = {}
    with check.tar_reader(project_tar) as archive:
        count, total = 0, 0
        for member in archive:
            count += 1
            check.require(count <= 20000, 'project entry count')
            check.require(member.isfile() and not member.issparse() and
                          0 <= member.size <= 8 * 1024 * 1024,
                          'project file size')
            name = check.name(member.name)
            if name.startswith(('project/kernel/series/', 'project/kernel/configs/')) or name in (
                    'project/kernel/base.env', 'project/kernel/series.tree',
                    'project/image/kernel.config', 'project/image/secureboot/kernel.config'):
                data = archive.extractfile(member).read(member.size + 1)
                check.require(len(data) == member.size, 'project file size')
                total += len(data)
                check.require(total <= 8 * 1024 * 1024, 'kernel inputs size')
                selected[name.removeprefix('project/')] = data
    check.require('kernel/base.env' in selected and 'kernel/series.tree' in selected,
                  'kernel inputs absent')
    return selected


def make_kernel(output, project_tar, upstream, root_tar, epoch):
    selected = project_kernel_files(project_tar)
    root_files, _ = check.image_tar(root_tar)
    configs = [data for key, data in root_files.items() if key.startswith('boot/config-')]
    check.require(len(configs) == 1, 'image kernel config')
    selected['kernel/.config'] = configs[0]
    pin = re.search(rb'^WL_KERNEL_SHA256="([0-9a-f]{64})"$', selected['kernel/base.env'], re.M)
    check.require(pin is not None, 'kernel tarball pin')
    check.require(check.digest(upstream, 256 * 1024 * 1024)[1] == pin.group(1).decode(),
                  'kernel tarball digest')
    with tarfile.open(output, 'w', format=tarfile.GNU_FORMAT) as archive:
        for name in sorted([*selected, 'kernel/linux.tar.xz']):
            if name == 'kernel/linux.tar.xz':
                size = check.regular(upstream, 256 * 1024 * 1024)
                stream = upstream.open('rb')
            else:
                data = selected[name]
                size = len(data)
                stream = io.BytesIO(data)
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = size, 0o644, epoch
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            with stream:
                archive.addfile(info, stream)
    output.chmod(0o644)
    check.require(check.regular(output, check.GATE) <= check.GATE, 'kernel asset size')
    return pin.group(1).decode(), selected['kernel/series.tree'].strip().decode('ascii')


def bundle(args):
    check.require(args.epoch >= 0 and re.fullmatch(r'[0-9a-f]{40}', args.outer_commit),
                  'bundle metadata')
    output = args.output
    check.require(not output.is_symlink() and
                  (not output.exists() or output.is_dir() and not any(output.iterdir())),
                  'output directory')
    output.mkdir(parents=True, exist_ok=True)
    companion_text = getattr(args, 'companion', None)
    companion = tuple(companion_text.split('=', 1)) if companion_text and '=' in companion_text else None
    check.require(not companion_text or companion and
                  all(check.ATOM.fullmatch(x) for x in companion), 'companion source')
    image_disk = getattr(args, 'image_disk', None)
    full = bool(image_disk) or getattr(args, 'full', False)
    if image_disk:
        with check.scratch(check.DEFAULT_SCRATCH) as workspace:
            check.preview_image(args.image_manifest, image_disk,
                                check.digest(args.image_manifest, 1024 * 1024)[1])
            selected, links = check.image_disk(image_disk, workspace)
            from_tar = check.image_tar(args.root_tar)
            check.require(from_tar[0] == selected and
                          all(from_tar[1].get(path) == target for path, target in links.items()),
                          'image root differs from packaged disk')
    check.require(not full or image_disk, 'complete bundle needs the packaged image')
    own = check.own_packages(getattr(args, 'own', None))
    source = fetcher.plan(args.root_tar, args.inrelease_dir, args.cache, args.pins,
                          args.extra_source, args.vars, True, offline=True,
                          companion=companion, own=own)
    check.require(source['fetched'] == 0, 'offline source cache')
    for path, (proof, _, _) in source['files'].items():
        check.require(check.digest(args.cache / path, proof[0]) == proof,
                      'cached source digest')
    index_dir = output / 'indexes'
    index_dir.mkdir()
    for key, (signed, cached) in sorted(source['indexes'].items()):
        label = key.replace('/', '_')
        shutil.copyfile(signed, index_dir / (label + '-InRelease'))
        shutil.copyfile(cached, index_dir / (label + '-source-Sources.xz'))
        (index_dir / (label + '-InRelease')).chmod(0o644)
        (index_dir / (label + '-source-Sources.xz')).chmod(0o644)
        if full:
            references = check.inrelease(check.small(signed, 300000))
            for kind in ('binary-amd64-Packages.xz', 'binary-all-Packages.xz'):
                reference = 'main/' + kind.replace('-Packages.xz', '/Packages.xz')
                check.require(reference in references, 'pinned binary index reference')
                path = args.cache / 'indexes' / (label + '-' + kind)
                if not path.exists():
                    binary_dir = getattr(args, 'binary_index_dir', None) or (
                        HERE.parent / 'local/downloads/debian-toolroot/indexes')
                    path = binary_dir / (label + '-' + references[reference][1][:16] +
                                         '-main-' + kind)
                check.require(check.digest(path, check.MAX_INDEX) == references[reference],
                              'pinned binary index')
                destination = index_dir / (label + '-' + kind)
                shutil.copyfile(path, destination)
                destination.chmod(0o644)
    if full:
        _, _, binaries, _ = check.archive_indexes(output, args.pins, False)
        selected, _ = check.image_tar(args.root_tar)
        installed, needed = check.closure(selected['var/lib/dpkg/status'], binaries,
                                          source['sources'],
                                          selected.get('etc/way/guest-built', b''),
                                          args.vars, own, companion)
        for text in args.extra_source:
            pair = tuple(text.split('=', 1))
            needed.setdefault(pair, set()).add('explicit')
        check.require(installed == source['installed'] and needed == source['needed'],
                      'pinned binary package closure')
    grouped = grouped_sources(source['needed'], source['sources'])
    shards, current, amount = [], [], 10240
    index_members = []
    for file in sorted(index_dir.iterdir()):
        index_members.append(('indexes/' + file.name, file,
                              check.digest(file, check.MAX_INDEX)))
    amount += sum(rounded(proof[0], name) for name, _, proof in index_members)
    path_to_shard = {}
    for group in grouped:
        group_size = sum(rounded(source['files'][path][0][0], path) for path in group)
        check.require(group_size + 10240 <= check.GATE, 'source package shard size')
        if not current:
            check.require(amount + group_size <= check.GATE,
                          'source package shard size')
        if current and amount + group_size > check.GATE:
            shards.append(current)
            current, amount = [], 10240
        current.extend(group)
        amount += group_size
    if current:
        shards.append(current)
    assets = []
    for number, paths in enumerate(shards, 1):
        filename = f'sources-debian-part{number:03d}.tar'
        members = []
        if number == 1:
            members.extend(index_members)
        for path in paths:
            proof = source['files'][path][0]
            members.append((path, args.cache / path, proof))
            path_to_shard[path] = filename
        tar_asset(output / filename, members, args.epoch)
        assets.append(filename)
    index = check.index_rows(source['installed'], source['needed'], source['sources'],
                             path_to_shard)
    (output / 'SOURCES-INDEX.tsv').write_bytes(index)
    (output / 'SOURCES-INDEX.tsv').chmod(0o644)
    assets.append('SOURCES-INDEX.tsv')
    check.require(check.regular(args.project_archive, 128 * 1024 * 1024) <= 128 * 1024 * 1024,
                  'project archive size')
    compress_tar(args.project_archive, output / 'sources-project.tar.zst')
    assets.append('sources-project.tar.zst')
    kernel_sha, series_tree = make_kernel(output / 'sources-kernel.tar', args.project_archive,
                                          args.kernel_tar, args.root_tar, args.epoch)
    check.require(re.fullmatch(r'[0-9a-f]{40}', series_tree), 'bundle series tree')
    assets.append('sources-kernel.tar')
    check.regular(args.notices_tar, 128 * 1024 * 1024)
    compress_tar(args.notices_tar, output / 'notices.tar.zst')
    assets.append('notices.tar.zst')
    snapshot, pins = check.pins(args.pins)
    manifest = ['WAYSOURCES01', f'epoch {args.epoch}', f'archive_snapshot {snapshot}',
                f'image_manifest_sha256 {check.digest(args.image_manifest, 1024 * 1024)[1]}',
                f'outer_commit {args.outer_commit}', 'project sources-project.tar.zst',
                'notices notices.tar.zst', f'kernel_tarball_sha256 {kernel_sha}',
                f'series_tree {series_tree}']
    for key, (_, sha) in sorted(pins.items()):
        manifest.append('inrelease-' + key.replace('/', '-') + ' ' + sha)
    for asset in sorted(assets):
        size, digest = check.digest(output / asset, check.GATE)
        manifest.append(f'asset {asset} {size} {digest}')
    (output / 'SOURCES-MANIFEST').write_text('\n'.join(manifest) + '\n', encoding='ascii')
    (output / 'SOURCES-MANIFEST').chmod(0o644)
    return len(source['installed']), len(source['needed']), len(source['files']), len(shards)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-tar', type=Path, required=True)
    parser.add_argument('--inrelease-dir', type=Path, required=True)
    parser.add_argument('--cache', type=Path, default=Path('local/downloads/debian-sources'))
    parser.add_argument('--pins', type=Path, default=Path('tools/instance/debian/archive-pins'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--project-archive', type=Path, required=True)
    parser.add_argument('--kernel-tar', type=Path, required=True)
    parser.add_argument('--notices-tar', type=Path, required=True)
    parser.add_argument('--image-manifest', type=Path, required=True)
    parser.add_argument('--outer-commit', required=True)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--extra-source', action='append', default=[])
    parser.add_argument('--vars', action='store_true')
    parser.add_argument('--companion')
    parser.add_argument('--own', type=Path, default=HERE.parent / 'image/packages/debian/own.list')
    parser.add_argument('--image-disk', type=Path)
    parser.add_argument('--full', action='store_true',
                        help='include and check pinned binary indexes against the packaged image')
    parser.add_argument('--binary-index-dir', type=Path,
                        help='offline pinned binary index cache when absent from the source cache')
    args = parser.parse_args()
    try:
        installed, sources, files, shards = bundle(args)
    except (check.Refusal, OSError, UnicodeError, ValueError, tarfile.TarError,
            MemoryError, RecursionError,
            lzma.LZMAError, zlib.error, subprocess.TimeoutExpired,
            EOFError, AttributeError, KeyError, TypeError) as failure:
        print(f'bundle-sources: refused: {failure}', file=sys.stderr)
        return 1
    print(f'bundle-sources: installed={installed} source_pairs={sources} '
          f'files={files} debian_shards={shards}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
