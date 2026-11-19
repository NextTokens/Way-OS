#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the installed packages of two built images, read from the images themselves.

    python3 tests/way-reprobuild/packages.py FIRST.qcow2 SECOND.qcow2

Two builds on different days take every package from the one archive snapshot of
tools/instance/image.env, so they must install the same packages at the same versions
and record the same snapshot. The package database (var/lib/dpkg/status) and the
snapshot record (etc/way/archive-snapshot) are read from each image's root file system
with the project's unprivileged readers (image/packages/check.py); nothing is mounted.
Exit 0 when both agree, 1 with the differences otherwise.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'image/packages'))
import check  # noqa: E402  pylint: disable=wrong-import-position


def read(image, reader, scratch):
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)]))
    partitions, _ = check.gpt(reader, image, scratch, info['virtual-size'])
    with tempfile.TemporaryDirectory(prefix='packages-', dir=scratch) as temporary:
        for kind, _, _, start, length in partitions:
            if kind != check.reproducible.ROOT_TYPE:
                continue
            partition = Path(temporary) / 'root'
            reader.ext4_partition(image, scratch, start, length, partition, [0])
            tree = check.Tree(partition)
            try:
                status = check.dpkg_status(tree.text('var/lib/dpkg/status'))
                record = tree.text('etc/way/archive-snapshot')
            finally:
                tree.system.close()
            snapshot = [line for line in record.splitlines() if line.startswith('snapshot=')]
            return {name: version for name, (_, version) in status.items()}, snapshot
    raise SystemExit(f'packages: no root file system in {image}')


def main():
    if len(sys.argv) != 3:
        raise SystemExit('usage: packages.py FIRST.qcow2 SECOND.qcow2')
    reader = check.load_reader()
    scratch = reader.scratch_dir()
    reader.check_disk_space(scratch)
    first, second = (Path(name).resolve() for name in sys.argv[1:])
    (left, left_snapshot), (right, right_snapshot) = read(first, reader, scratch), read(second, reader, scratch)
    differences = [f'{name}: {left.get(name)} / {right.get(name)}'
                   for name in sorted(set(left) | set(right)) if left.get(name) != right.get(name)]
    if left_snapshot != right_snapshot:
        differences.insert(0, f'snapshot: {left_snapshot} / {right_snapshot}')
    if not left_snapshot:
        differences.insert(0, 'no snapshot recorded')
    if differences:
        for line in differences[:40]:
            print(f'packages: differ {line}')
        print(f'packages: FAIL {len(differences)} differences between {first.name} and {second.name}')
        sys.exit(1)
    print(f'packages: PASS {len(left)} packages at the same versions, '
          f'{left_snapshot[0]}, in {first} and {second}')


if __name__ == '__main__':
    main()
