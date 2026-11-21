#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic standalone notices tar from bounded image metadata."""
import argparse
import importlib.util
import io
from pathlib import Path
import sys
import tarfile

spec = importlib.util.spec_from_file_location('check_sources', Path(__file__).with_name('check-sources.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def build(root_tar, destination, epoch, extra=None):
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
    if extra:
        for path in sorted(extra.rglob('*')):
            if path.is_dir():
                continue
            relative = path.relative_to(extra).as_posix()
            check.name(relative)
            files['extra-notices/' + relative] = check.small(path, check.MAX_COPYRIGHT)
    check.require(all(data for data in files.values()), 'empty notice')
    check.require(len(files) <= 20000 and sum(map(len, files.values())) <= 128 * 1024 * 1024,
                  'notice size')
    with tarfile.open(destination, 'w', format=tarfile.USTAR_FORMAT) as archive:
        for path, data in sorted(files.items()):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            info.mtime = epoch
            archive.addfile(info, io.BytesIO(data))
    return len(packages), len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-tar', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--extra', type=Path)
    args = parser.parse_args()
    try:
        packages, files = build(args.root_tar, args.output, args.epoch, args.extra)
    except (check.Refusal, OSError, UnicodeError, ValueError, tarfile.TarError) as error:
        print(f'make-notices: refused: {error}', file=sys.stderr)
        return 1
    print(f'make-notices: {packages} packages, {files} notices')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
