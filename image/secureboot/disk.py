#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read GPT and operate on the ESP of a private raw regular file, without mounts."""
from pathlib import Path
import stat
import struct
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[2]


def private(path):
    path = Path(path).absolute()
    if path != path.resolve(strict=True) or not path.is_relative_to(ROOT / 'local'):
        raise ValueError('only real paths under local/ are accepted')
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_nlink != 1:
        raise ValueError('only private regular files are accepted')
    return path


def esp(raw):
    raw = private(raw)
    with raw.open('rb') as file:
        file.seek(512)
        header = file.read(512)
        if header[:8] != b'EFI PART':
            raise ValueError('disk must be GPT')
        table, count, size = struct.unpack_from('<QII', header, 72)
        if count > 4096 or size < 128 or size > 4096:
            raise ValueError('invalid GPT table')
        file.seek(table * 512)
        for _ in range(count):
            entry = file.read(size)
            if uuid.UUID(bytes_le=entry[:16]) == uuid.UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b'):
                first, last = struct.unpack_from('<QQ', entry, 32)
                if first < 34 or last < first or (last + 1) * 512 > raw.stat().st_size:
                    raise ValueError('invalid ESP extent')
                return f'{raw}@@{first * 512}'
    raise ValueError('no EFI system partition')


def copy_out(raw, source, target):
    subprocess.run(['mcopy', '-o', '-i', esp(raw), '::' + source, str(target)], check=True)


def copy_in(raw, source, target):
    private(source)
    subprocess.run(['mcopy', '-o', '-i', esp(raw), str(source), '::' + target], check=True)
