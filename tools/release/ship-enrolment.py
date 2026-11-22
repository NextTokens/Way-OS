#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Put an approved enrolment in a private qcow2 image, without host mounts."""
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import uuid
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
SOURCE, ENROLMENT, TARGET, SCRATCH = map(lambda s: Path(s).resolve(), sys.argv[1:])
for path in (SOURCE, ENROLMENT, TARGET, SCRATCH):
    if not path.is_relative_to(ROOT / 'local'):
        raise SystemExit('all paths must be under local/')
if SOURCE == TARGET or TARGET.exists() or not SCRATCH.is_dir() or not SOURCE.is_file():
    raise SystemExit('source, target and private scratch must be distinct')
usage = shutil.disk_usage(ROOT)
if usage.used * 100 > usage.total * 85:
    raise SystemExit('drive above 85%; stopping')
if ENROLMENT.stat().st_size > 8192:
    raise SystemExit('boot enrolment too large')
lines = ENROLMENT.read_text().splitlines()
if (not lines or lines[0] != 'WAYBOOT01' or not 1 <= len(lines[1:]) <= 64 or
        len(lines) != len(set(lines)) or
        any(not re.fullmatch(r'[0-9a-f]{64}', line) for line in lines[1:])):
    raise SystemExit('invalid approved boot enrolment')
raw, root = SCRATCH / 'shipping.raw', SCRATCH / 'shipping-root.ext4'
readback = SCRATCH / 'shipping-readback.enrolment'


def command(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


try:
    command('python3', ROOT / 'image/reproducible.py', 'convert-raw', SOURCE, raw)
    with raw.open('rb') as f:
        f.seek(512)
        header = f.read(512)
        if header[:8] != b'EFI PART':
            raise ValueError('image is not GPT')
        table, count, size = struct.unpack_from('<QII', header, 72)
        if count > 4096 or size < 128 or size > 4096:
            raise ValueError('invalid GPT partition table')
        f.seek(table * 512)
        extent = None
        for _ in range(count):
            entry = f.read(size)
            if uuid.UUID(bytes_le=entry[:16]) == uuid.UUID('4f68bce3-e8cd-4db1-96e7-fbcaf984b709'):
                first, last = struct.unpack_from('<QQ', entry, 32)
                if extent is not None or first < 34 or last < first or (last+1)*512 > raw.stat().st_size:
                    raise ValueError('ambiguous root partition')
                extent = first * 512, (last - first + 1) * 512
        if extent is None:
            raise ValueError('root partition missing')
    offset, length = extent
    with raw.open('rb') as partition_src, root.open('wb') as partition_dst:
        partition_src.seek(offset)
        remaining = length
        while remaining:
            chunk = partition_src.read(min(4 * 1024 * 1024, remaining))
            if not chunk:
                raise ValueError('short root partition')
            partition_dst.write(chunk)
            remaining -= len(chunk)
    listing = subprocess.check_output(['debugfs', '-R', 'ls /etc/way', str(root)],
                                      text=True, stderr=subprocess.STDOUT)
    if 'boot.enrolment' in listing:
        raise ValueError('image already has a boot enrolment')
    command('debugfs', '-w', '-R', f'write {ENROLMENT} /etc/way/boot.enrolment', root)
    command('debugfs', '-w', '-R', 'set_inode_field /etc/way/boot.enrolment mode 0100600', root)
    stat = subprocess.check_output(['debugfs', '-R', 'stat /etc/way/boot.enrolment', str(root)],
                                   text=True, stderr=subprocess.STDOUT)
    if 'Mode:  0600' not in stat or 'User:     0' not in stat:
        raise ValueError('enrolment ownership or mode is wrong')
    command('debugfs', '-R', f'dump /etc/way/boot.enrolment {readback}', root)
    if readback.read_bytes() != ENROLMENT.read_bytes():
        raise ValueError('enrolment readback does not match approved bytes')
    command('e2fsck', '-fn', root, stdout=subprocess.DEVNULL)
    with raw.open('r+b') as image_dst, root.open('rb') as partition_src2:
        image_dst.seek(offset)
        while True:
            chunk = partition_src2.read(4 * 1024 * 1024)
            if not chunk:
                break
            image_dst.write(chunk)
    command('qemu-img', 'convert', '-O', 'qcow2', raw, TARGET)
    command('qemu-img', 'check', TARGET)
    print('approved boot enrolment shipped in private image', TARGET)
finally:
    raw.unlink(missing_ok=True)
    root.unlink(missing_ok=True)
    readback.unlink(missing_ok=True)
