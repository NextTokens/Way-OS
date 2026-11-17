#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only crafted ext4 structures outside the RT3-1 pointer case."""
import os
import struct
import tempfile

import ext4


def put16(data, at, value):
    struct.pack_into('<H', data, at, value)


def put32(data, at, value):
    struct.pack_into('<I', data, at, value)


def base():
    block = 1024
    data = bytearray(64 * block)
    sb = block
    put32(data, sb, 16)
    put32(data, sb + 4, 64)
    put32(data, sb + 0x14, 1)
    put32(data, sb + 0x20, 64)
    put32(data, sb + 0x28, 16)
    put16(data, sb + 0x38, 0xef53)
    put32(data, sb + 0x4c, 1)
    put16(data, sb + 0x58, 128)
    put32(data, sb + 0x60, 2)
    put32(data, 2 * block + 8, 3)
    root = 3 * block + 128
    put16(data, root, 0o40755)
    put32(data, root + 4, block)
    put16(data, root + 26, 2)
    put32(data, root + 40, 4)
    file = 3 * block + 256
    put16(data, file, 0o100644)
    put32(data, file + 4, 2 * block)
    put16(data, file + 26, 1)
    put32(data, file + 40, 5)
    data[5 * block:6 * block] = b'A' * block
    directory = 4 * block
    for offset, inode, length, kind, name in (
        (0, 2, 12, 2, b'.'), (12, 2, 12, 2, b'..'),
        (24, 3, block - 24, 1, b'item')):
        put32(data, directory + offset, inode)
        put16(data, directory + offset + 4, length)
        data[directory + offset + 6] = len(name)
        data[directory + offset + 7] = kind
        data[directory + offset + 8:directory + offset + 8 + len(name)] = name
    return data


def inspect(data, action):
    with tempfile.NamedTemporaryFile(prefix='way-rt3-ext4-', delete=False) as stream:
        stream.write(data)
        path = stream.name
    try:
        with_reader = ext4.Ext4(path, seconds=2)
        try:
            return action(with_reader)
        finally:
            with_reader.close()
    finally:
        os.unlink(path)


def file_bytes(reader):
    inode, path = next(reader.files())
    assert path == ('item',)
    return reader.read(inode)


def refused(label, data, action, reason):
    try:
        inspect(data, action)
    except ext4.Unsupported as error:
        assert reason in str(error), (label, error)
        print(f'WAY-RT3-HELD ext4 {label} refused: {error}', flush=True)
        return
    raise AssertionError(f'{label} was accepted')


def main():
    data = base()
    got = inspect(data, file_bytes)
    assert got == b'A' * 1024 + bytes(1024)
    print('WAY-RT3-HELD ext4 sparse direct block preserves zero hole', flush=True)

    data = base()
    put32(data, 3 * 1024 + 256 + 44, 5)
    refused('duplicate direct block', data, file_bytes, 'repeats a block')

    data = base()
    put16(data, 4 * 1024 + 24 + 4, 0)
    refused('zero-length directory entry', data, lambda reader: list(reader.files()),
            'malformed ext4 directory entry')

    data = base()
    put32(data, 1024 + 0x64, 0x200)
    refused('bigalloc feature', data, file_bytes, 'unsupported ext4 read-only features')

    data = base()
    inode = 3 * 1024 + 256
    put32(data, inode + 32, ext4.EXTENTS_FL)
    data[inode + 40:inode + 100] = bytes(60)
    struct.pack_into('<HHHHI', data, inode + 40, 0xf30a, 2, 4, 1, 0)
    struct.pack_into('<IIHH', data, inode + 52, 0, 10, 0, 0)
    struct.pack_into('<IIHH', data, inode + 64, 1, 10, 0, 0)
    struct.pack_into('<HHHHI', data, 10 * 1024, 0xf30a, 1, 84, 0, 0)
    struct.pack_into('<IHHI', data, 10 * 1024 + 12, 0, 1, 0, 5)
    refused('repeated extent node', data, file_bytes, 'repeats a block')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
