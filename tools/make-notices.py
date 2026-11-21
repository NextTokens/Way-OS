#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic standalone notices tar from bounded image metadata."""
import argparse
import importlib.util
import io
import lzma
from pathlib import Path
import subprocess
import sys
import tarfile
import zlib

spec = importlib.util.spec_from_file_location('check_sources', Path(__file__).with_name('check-sources.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
fetch_spec = importlib.util.spec_from_file_location('fetch_sources',
                                                     Path(__file__).with_name('fetch-debian-sources.py'))
fetcher = importlib.util.module_from_spec(fetch_spec)
fetch_spec.loader.exec_module(fetcher)


def source_copyright(record, cache):
    """Read only a bounded copyright member from a verified source package archive."""
    choices = [(path, proof) for path, proof in check.source_files(record).items()
               if path.endswith(('.tar.xz', '.tar.gz', '.tar.bz2'))]
    choices.sort(key=lambda row: ('.debian.tar.' not in row[0], row[0]))
    for path, proof in choices:
        archive_path = cache / path
        check.require(check.digest(archive_path, proof[0]) == proof, 'source notice digest')
        count, total, found, seen = 0, 0, None, set()
        kind = 'xz' if path.endswith('.xz') else 'gz' if path.endswith('.gz') else 'bz2'
        with check.compressed_tar(archive_path, kind, proof[0], 2 * 1024 ** 3, 180,
                                  'source notice compressed bounds') as archive:
            for member in archive:
                count += 1
                check.require(count <= 100000 and 0 <= member.size <= 256 * 1024 * 1024,
                              'source notice bounds')
                check.require(not member.issparse(), 'source notice bounds')
                total += member.size
                check.require(total <= 2 * 1024 ** 3, 'source notice expanded size')
                relative = member.name.removeprefix('./').rstrip('/')
                if relative in ('', '.'):
                    continue
                check.name(relative)
                check.require('.git' not in relative.split('/'), 'source notice repository metadata')
                check.require(relative not in seen and (member.isfile() or member.isdir()),
                              'source notice member')
                seen.add(relative)
                if not member.isfile() or relative not in ('debian/copyright',
                        relative.split('/')[0] + '/debian/copyright') or relative.count('/') > 2:
                    continue
                check.require(member.size <= check.MAX_COPYRIGHT and found is None,
                              'source copyright size')
                found = archive.extractfile(member).read(member.size + 1)
                check.require(len(found) == member.size, 'source copyright read')
        if found:
            return found
    raise check.Refusal('source copyright absent')


def project_notices(path):
    check.regular(path, 128 * 1024 * 1024)
    result, count, total = {}, 0, 0
    with check.tar_reader(path) as archive:
        for member in archive:
            count += 1
            check.require(count <= 20000, 'project notice entry count')
            check.require(member.isfile() and not member.issparse() and
                          0 <= member.size <= 8 * 1024 * 1024,
                          'project notice member')
            relative = check.name(member.name)
            if not relative.startswith('project/'):
                continue
            key = relative.removeprefix('project/')
            if key not in ('COPYING', 'NOTICE', 'docs/LICENSING.md', 'docs/TRADEMARKS.md') and \
                    not key.startswith('LICENSES/'):
                continue
            check.require(member.isfile() and member.size <= check.MAX_COPYRIGHT and
                          key not in result, 'project notice member')
            total += member.size
            check.require(total <= 16 * 1024 * 1024, 'project notice size')
            data = archive.extractfile(member).read(member.size + 1)
            check.require(len(data) == member.size, 'project notice read')
            result['project/' + key] = data
    check.require(all(key in result for key in ('project/COPYING', 'project/NOTICE',
                                                'project/docs/LICENSING.md',
                                                'project/docs/TRADEMARKS.md')),
                  'project notice set')
    return result


def build(root_tar, destination, epoch, extra=None, source_plan=None, cache=None,
          project_archive=None):
    check.require(not destination.exists() and not destination.is_symlink() and
                  destination.parent.is_dir(), 'notices output')
    selected, links = check.image_tar(root_tar)
    check.require('var/lib/dpkg/status' in selected, 'status absent')
    packages = {}
    for item in check.stanzas(selected['var/lib/dpkg/status'], 10000):
        if item.get('Status') == 'install ok installed':
            package = item.get('Package')
            check.require(package and check.ATOM.fullmatch(package) and package not in packages,
                          'installed package entry')
            packages[package] = item
    files = {}
    for package in sorted(packages):
        files['copyright/' + package] = check.copyright_for(package, selected, links)
    for key, data in check.common_licences(selected, links).items():
        files['common-licenses/' + key] = data
    for path, data in selected.items():
        if path.startswith('usr/share/doc/waylinux/'):
            files['project/' + path.removeprefix('usr/share/doc/waylinux/')] = data
    if project_archive:
        for key, data in project_notices(project_archive).items():
            if key in files:
                check.require(files[key] == data, 'project notice image match')
            else:
                files[key] = data
    if extra:
        check.require(extra.is_dir() and not extra.is_symlink(), 'extra notice directory')
        paths = []
        for path in extra.rglob('*'):
            check.require(len(paths) < 20000, 'extra notice entry count')
            paths.append(path)
        for path in sorted(paths):
            check.require(not path.is_symlink(), 'extra notice link')
            if path.is_dir():
                continue
            check.require(path.is_file(), 'extra notice kind')
            relative = path.relative_to(extra).as_posix()
            check.name(relative)
            files['extra-notices/' + relative] = check.small(path, check.MAX_COPYRIGHT)
    if source_plan:
        for pair, reasons in sorted(source_plan['needed'].items()):
            if 'installed' not in reasons:
                key = 'extra-notices/' + pair[0] + '_' + pair[1] + '/copyright'
                check.require(key not in files, 'duplicate extra notice')
                files[key] = source_copyright(source_plan['sources'][pair], cache)
    check.require(all(data for data in files.values()), 'empty notice')
    check.require(len(files) <= 20000 and sum(map(len, files.values())) <= 128 * 1024 * 1024,
                  'notice size')
    with tarfile.open(destination, 'w', format=tarfile.GNU_FORMAT) as archive:
        for path, data in sorted(files.items()):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            info.mtime = epoch
            archive.addfile(info, io.BytesIO(data))
    destination.chmod(0o644)
    return len(packages), len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-tar', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--extra', type=Path)
    parser.add_argument('--project-archive', type=Path)
    parser.add_argument('--inrelease-dir', type=Path)
    parser.add_argument('--cache', type=Path, default=Path('local/downloads/debian-sources'))
    parser.add_argument('--pins', type=Path, default=Path('tools/instance/debian/archive-pins'))
    parser.add_argument('--extra-source', action='append', default=[])
    parser.add_argument('--vars', action='store_true')
    parser.add_argument('--companion')
    args = parser.parse_args()
    try:
        source_plan = None
        if args.inrelease_dir:
            companion = tuple(args.companion.split('=', 1)) if args.companion and '=' in args.companion else None
            check.require(not args.companion or companion and
                          all(check.ATOM.fullmatch(x) for x in companion), 'companion source')
            source_plan = fetcher.plan(args.root_tar, args.inrelease_dir, args.cache, args.pins,
                                       args.extra_source, args.vars, True, offline=True,
                                       companion=companion)
        packages, files = build(args.root_tar, args.output, args.epoch, args.extra,
                                source_plan, args.cache, args.project_archive)
    except (check.Refusal, OSError, UnicodeError, ValueError, tarfile.TarError,
            MemoryError, RecursionError,
            lzma.LZMAError, zlib.error, subprocess.TimeoutExpired,
            EOFError, AttributeError, KeyError, TypeError) as error:
        print(f'make-notices: refused: {error}', file=sys.stderr)
        return 1
    print(f'make-notices: {packages} packages, {files} notices')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
