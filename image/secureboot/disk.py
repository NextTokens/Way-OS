#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read GPT and operate on the ESP of a private raw regular file, without mounts.

The ESP is read and written with the selected tool root's mcopy (mtools), by path, never the
machine's: the root as tools/toolroot_select.py selects it (WL_TOOLROOT; unset, the guest's own
system / in a Debian builder guest, else local/toolroot-debian). The builder guest's release steps
also name / with WL_TOOLROOT=/ (tests/way-release/host.py, tools/release/guest-release.sh). A root
without mcopy, or whose mcopy resolves outside it, stops the copy before it runs (ValueError, with
the fetcher's line).
"""
from pathlib import Path
import stat
import struct
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / 'tools') not in sys.path:
    sys.path.append(str(ROOT / 'tools'))
import toolroot_select  # noqa: E402


def mcopy():
    """The selected tool root's mcopy (see above)."""
    return toolroot_select.program('usr/bin/mcopy', 'mcopy (mtools)')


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
    subprocess.run([mcopy(), '-o', '-i', esp(raw), '::' + source, str(target)], check=True,
                   env=toolroot_select.host_env())


def copy_in(raw, source, target):
    private(source)
    subprocess.run([mcopy(), '-o', '-i', esp(raw), str(source), '::' + target], check=True,
                   env=toolroot_select.host_env())
