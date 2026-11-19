#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only regression for red-team finding RT3-1.

The release audit's ext4 reader, given hostile block pointers, must answer in time:
it must not follow a pointer past what a file's size can need, must refuse a block
map that leads back into itself, and must stop at its deadline. Every case runs under
an alarm of its own, so a reader that walks on is reported, not waited for.
"""
import os
import signal
import struct
import time

import ext4

ALARM_SECONDS = 2


class TimedOut(Exception):
    pass


def put16(image, at, value):
    struct.pack_into('<H', image, at, value)


def put32(image, at, value):
    struct.pack_into('<I', image, at, value)


def make_partition(path):
    block = 1024
    image = bytearray(64 * block)
    superblock = block
    put32(image, superblock, 16)         # inodes
    put32(image, superblock + 4, 64)     # blocks
    put32(image, superblock + 0x14, 1)  # first data block
    put32(image, superblock + 0x20, 64) # blocks per group
    put32(image, superblock + 0x28, 16) # inodes per group
    put16(image, superblock + 0x38, 0xef53)
    put32(image, superblock + 0x4c, 1)  # dynamic revision
    put16(image, superblock + 0x58, 128)
    put32(image, superblock + 0x60, 2)  # FILETYPE
    put32(image, 2 * block + 8, 3)      # inode table

    root = 3 * block + 128             # inode 2
    put16(image, root, 0o40755)
    put32(image, root + 4, block)
    put16(image, root + 26, 2)
    put32(image, root + 40, 4)         # directory block
    evil = 3 * block + 256             # inode 3
    put16(image, evil, 0o100644)
    put32(image, evil + 4, 1)          # one-byte file
    put16(image, evil + 26, 1)
    put32(image, evil + 40 + 14 * 4, 10)  # triple-indirect pointer beyond EOF
    loop = 3 * block + 384             # inode 4
    put16(image, loop, 0o100644)
    put32(image, loop + 4, 1024 * block)  # its size needs the double-indirect tree
    put16(image, loop + 26, 1)
    put32(image, loop + 40 + 13 * 4, 10)  # which leads back into itself

    directory = 4 * block
    for offset, inode, length, kind, name in (
        (0, 2, 12, 2, b'.'), (12, 2, 12, 2, b'..'),
        (24, 3, 12, 1, b'evil'), (36, 4, block - 36, 1, b'loop')):
        put32(image, directory + offset, inode)
        put16(image, directory + offset + 4, length)
        image[directory + offset + 6] = len(name)
        image[directory + offset + 7] = kind
        image[directory + offset + 8:directory + offset + 8 + len(name)] = name
    image[10 * block:11 * block] = struct.pack('<I', 10) * 256
    with open(path, 'wb') as output:
        output.write(image)


def alarm(_signum, _frame):
    raise TimedOut


def case(title, reader, inode, seconds, accept):
    """Read a file with `seconds` left on the reader's deadline; `accept` says which
    of a returned value and a refusal hold the line. True when the case held."""
    reader.deadline = time.monotonic() + seconds
    signal.alarm(ALARM_SECONDS)
    try:
        result = reader.read(inode, 4096 if inode.size == 1 else None)
    except ext4.Unsupported as error:
        outcome, detail = 'refused', str(error)
    except TimedOut:
        print(f'WAY-RT3-OPEN RT3-1 {title}: the reader was still walking {ALARM_SECONDS} s later',
              flush=True)
        return False
    else:
        outcome, detail = 'returned', f'{len(result)} bytes'
    finally:
        signal.alarm(0)
    if accept(outcome, detail):
        print(f'WAY-RT3-HELD RT3-1 {title}: {outcome} ({detail})', flush=True)
        return True
    print(f'WAY-RT3-FAILED RT3-1 {title}: {outcome} ({detail})', flush=True)
    return False


def main():
    path = '/tmp/way-rt3-ext4.img'
    make_partition(path)
    reader = ext4.Ext4(path)
    try:
        files = {names: inode for inode, names in reader.files()}
        evil, loop = files.get(('evil',)), files.get(('loop',))
        if evil is None or loop is None or evil.size != 1:
            print('WAY-RT3-FAILED ext4 fixture did not reach its files', flush=True)
            return 1
        signal.signal(signal.SIGALRM, alarm)
        held = [
            # The finding itself: the pointer past the end is not followed (the byte is
            # a hole), or the file is refused; either way within the alarm.
            case('a one-byte file with a pointer tree past its end, 50 ms left', reader, evil, 0.05,
                 lambda outcome, detail: outcome == 'refused' or detail == '1 bytes'),
            case('a file whose block map leads back into itself, inside its size', reader, loop, 60,
                 lambda outcome, detail: outcome == 'refused' and 'repeats a block' in detail),
            case('the same file with the deadline already passed', reader, loop, -1,
                 lambda outcome, detail: outcome == 'refused' and 'deadline' in detail),
        ]
        return 0 if all(held) else 1
    finally:
        reader.close()
        os.unlink(path)


if __name__ == '__main__':
    raise SystemExit(main())
