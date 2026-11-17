#!/usr/bin/env python3
"""Guest-only probe of the release audit on a hostile ext4 partition."""
import os
import signal
import struct
import time

import ext4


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

    directory = 4 * block
    for offset, inode, length, kind, name in (
        (0, 2, 12, 2, b'.'), (12, 2, 12, 2, b'..'),
        (24, 3, block - 24, 1, b'evil')):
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


def main():
    path = '/tmp/way-rt3-ext4.img'
    make_partition(path)
    reader = ext4.Ext4(path)
    try:
        inode, names = next(reader.files())
        if names != ('evil',) or inode.size != 1:
            print('WAY-RT3-FAILED ext4 fixture did not reach its file', flush=True)
            return 1
        reader.deadline = time.monotonic() + 0.05
        signal.signal(signal.SIGALRM, alarm)
        signal.alarm(2)
        try:
            reader.read(inode, 4096)
        except ext4.Unsupported as error:
            print('WAY-RT3-HELD ext4 reader refused hostile pointers:', error, flush=True)
            return 0
        except TimedOut:
            print('WAY-RT3-OPEN RT3-1 ext4 reader exceeded an expired deadline while walking pointers',
                  flush=True)
            return 0
        finally:
            signal.alarm(0)
        print('WAY-RT3-FAILED ext4 reader returned without rejecting hostile pointers', flush=True)
        return 1
    finally:
        reader.close()
        os.unlink(path)


if __name__ == '__main__':
    raise SystemExit(main())
