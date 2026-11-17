#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read every regular file of an ext4 filesystem from a private copy of its partition.

The signature audit must see every file of the root, not a few known folders. The
readers of tests/way-reprobuild/check.py start one debugfs process per inode, which
is right for a few thousand files and too slow for a whole root; this reader parses
the on-disk structures itself. Like them it never mounts anything and no name from
the image becomes a host path. Anything it does not understand is an error, never a
file silently left out.
"""
import stat
import struct
import time

# Incompatible features whose layout this reader handles, or that change nothing it reads.
FILETYPE, RECOVER, JOURNAL_DEV, META_BG, EXTENTS, BITS64 = 0x2, 0x4, 0x8, 0x10, 0x40, 0x80
MMP, FLEX_BG, EA_INODE, CSUM_SEED, LARGEDIR, INLINE_DATA = 0x100, 0x200, 0x400, 0x2000, 0x4000, 0x8000
ENCRYPT, CASEFOLD = 0x10000, 0x20000
SUPPORTED = (FILETYPE | EXTENTS | BITS64 | MMP | FLEX_BG | EA_INODE | CSUM_SEED | LARGEDIR |
             INLINE_DATA | ENCRYPT | CASEFOLD)
# Read-only-compatible features are named for writers, but some change what a reader
# finds: bigalloc (0x200) counts extents in clusters, not blocks. Only these are read,
# none of which moves or re-measures what this reader looks at: sparse superblocks,
# large and huge files, group and metadata checksums, directory link counts, larger
# inodes, quota, the read-only mark, project quota and fs-verity (its tree lies past
# the file's size). Bigalloc, snapshots, replicas, shared blocks, a pending orphan file
# and any bit not known here are refused.
RO_SUPPORTED = 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40 | 0x100 | 0x400 | 0x1000 | 0x2000 | 0x8000
EXTENTS_FL, INLINE_FL, ENCRYPT_FL, CASEFOLD_FL = 0x80000, 0x10000000, 0x800, 0x40000000
DIRENT_TYPES = {1: stat.S_IFREG, 2: stat.S_IFDIR, 3: stat.S_IFCHR, 4: stat.S_IFBLK,
                5: stat.S_IFIFO, 6: stat.S_IFSOCK, 7: stat.S_IFLNK}
MAX_DIRECTORY = 64 * 1024 ** 2
MAX_FILES = 4_000_000


class Unsupported(RuntimeError):
    """The filesystem uses something this reader does not read."""


class Inode:
    def __init__(self, number, raw):
        self.number = number
        self.mode, uid, size, _, _, _, _, gid, self.links = struct.unpack_from('<HHIIIIIHH', raw, 0)
        self.flags, = struct.unpack_from('<I', raw, 32)
        self.block = raw[40:100]
        high, = struct.unpack_from('<I', raw, 108)
        uid_high, gid_high = struct.unpack_from('<HH', raw, 120)
        self.uid, self.gid = uid | uid_high << 16, gid | gid_high << 16
        self.size = size | high << 32


class Ext4:
    def __init__(self, partition, seconds=900, offset=0):
        self.stream = open(partition, 'rb')
        self.offset = offset
        self.deadline = time.monotonic() + seconds
        block = self.at(1024, 1024)
        if struct.unpack_from('<H', block, 0x38)[0] != 0xef53:
            raise Unsupported('not an ext4 filesystem')
        self.inodes, = struct.unpack_from('<I', block, 0)
        blocks_low, = struct.unpack_from('<I', block, 4)
        first_data, shift = struct.unpack_from('<II', block, 0x14)
        self.per_group, = struct.unpack_from('<I', block, 0x28)
        self.blocks_per_group, = struct.unpack_from('<I', block, 0x20)
        revision, = struct.unpack_from('<I', block, 0x4c)
        self.inode_size = struct.unpack_from('<H', block, 0x58)[0] if revision else 128
        incompatible, = struct.unpack_from('<I', block, 0x60)
        if incompatible & RECOVER:
            raise Unsupported('ext4 journal needs recovery')
        if incompatible & ~SUPPORTED or not incompatible & FILETYPE:
            raise Unsupported(f'unsupported ext4 features {incompatible & ~SUPPORTED:#x}')
        read_only, = struct.unpack_from('<I', block, 0x64)
        if read_only & ~RO_SUPPORTED:
            raise Unsupported(f'unsupported ext4 read-only features {read_only & ~RO_SUPPORTED:#x}')
        if shift > 6 or not self.per_group or not self.blocks_per_group or \
                self.inode_size < 128 or self.inode_size & (self.inode_size - 1):
            raise Unsupported('invalid ext4 superblock')
        if shift == 6:
            # A directory entry's length is stored in another form there (the kernel's
            # ext4_rec_len_from_disk); it is refused rather than decoded untested.
            raise Unsupported('ext4 block size of 64 KiB is not read')
        self.block_size = 1024 << shift
        wide = incompatible & BITS64
        size = struct.unpack_from('<H', block, 0xfe)[0] if wide else 32
        if size < 32 or size > 1024 or (wide and size < 64):
            raise Unsupported('invalid ext4 group descriptor size')
        blocks = blocks_low | (struct.unpack_from('<I', block, 0x150)[0] << 32 if wide else 0)
        self.blocks = blocks
        groups = -(-(blocks - first_data) // self.blocks_per_group)
        if not 1 <= groups <= 1 << 20:
            raise Unsupported('invalid ext4 group count')
        table = self.at((first_data + 1) * self.block_size, groups * size)
        self.tables = []
        for group in range(groups):
            low, = struct.unpack_from('<I', table, group * size + 8)
            high = struct.unpack_from('<I', table, group * size + 0x28)[0] if wide else 0
            self.tables.append(low | high << 32)

    def close(self):
        self.stream.close()

    def at(self, offset, size):
        self.stream.seek(self.offset + offset)
        data = self.stream.read(size)
        if len(data) != size:
            raise Unsupported('ext4 structure lies outside the partition')
        return data

    def block_at(self, number):
        if not 0 < number < self.blocks:
            raise Unsupported('ext4 block number outside the filesystem')
        return self.at(number * self.block_size, self.block_size)

    def inode(self, number):
        if not 1 <= number <= self.inodes:
            raise Unsupported(f'ext4 inode number {number} outside the filesystem')
        group, index = divmod(number - 1, self.per_group)
        return Inode(number, self.at(self.tables[group] * self.block_size + index * self.inode_size,
                                     self.inode_size))

    def extents(self, node, depth=0):
        """(first file block, block count, first disk block or None when unwritten)."""
        magic, count, _, level = struct.unpack_from('<HHHH', node, 0)
        if magic != 0xf30a or 12 + 12 * count > len(node) or level > 5 or depth > 5:
            raise Unsupported('invalid ext4 extent tree')
        for index in range(count):
            entry = node[12 + 12 * index:24 + 12 * index]
            if level:
                _, low, high = struct.unpack_from('<IIH', entry, 0)
                yield from self.extents(self.block_at(low | high << 32), depth + 1)
            else:
                first, length, high, low = struct.unpack_from('<IHHI', entry, 0)
                written = length <= 32768
                yield first, length if written else length - 32768, (low | high << 32) if written else None

    def mapped(self, inode):
        """The same triples for a file mapped by the older block pointers."""
        per = self.block_size // 4

        def pointers(number, level):
            if not number:
                yield from ((None, per ** level),)
            elif not level:
                yield number, 1
            else:
                for (entry,) in struct.iter_unpack('<I', self.block_at(number)):
                    yield from pointers(entry, level - 1)

        position = 0
        for index, (number,) in enumerate(struct.iter_unpack('<I', inode.block)):
            for where, count in pointers(number, max(0, index - 11)):
                if where is not None:
                    yield position, 1, where
                position += count

    def read(self, inode, limit=None):
        """The contents of a regular file or directory, or their first `limit` bytes."""
        size = inode.size if limit is None else min(inode.size, limit)
        if inode.flags & ENCRYPT_FL:
            raise Unsupported(f'ext4 inode {inode.number} is encrypted')
        if inode.flags & INLINE_FL:
            # The first 60 bytes live in the inode; the rest would be in an attribute.
            if inode.size > 60:
                raise Unsupported(f'ext4 inode {inode.number} keeps inline data in an attribute')
            return inode.block[:size]
        runs = self.extents(inode.block) if inode.flags & EXTENTS_FL else self.mapped(inode)
        data = bytearray(size)
        for first, count, where in runs:
            start = first * self.block_size
            if start >= size:
                continue
            if time.monotonic() > self.deadline:
                raise Unsupported('ext4 read deadline exceeded')
            if where is None:
                continue
            if where + count > self.blocks:
                raise Unsupported('ext4 extent outside the filesystem')
            length = min(count * self.block_size, size - start)
            data[start:start + length] = self.at(where * self.block_size, length)
        return bytes(data)

    def entries(self, inode):
        """(inode number, type, name) for each entry of a directory but . and .."""
        if not stat.S_ISDIR(inode.mode) or not inode.size or inode.size > MAX_DIRECTORY or \
                inode.size % self.block_size:
            raise Unsupported(f'invalid ext4 directory inode {inode.number}')
        if inode.flags & (INLINE_FL | ENCRYPT_FL | CASEFOLD_FL):
            raise Unsupported(f'unsupported ext4 directory flags in inode {inode.number}')
        data = self.read(inode)
        seen = set()
        offset = 0
        while offset < len(data):
            number, length, name_size, kind = struct.unpack_from('<IHBB', data, offset)
            if (length < 8 or length % 4 or name_size > length - 8 or
                    offset % self.block_size + length > self.block_size):
                raise Unsupported(f'malformed ext4 directory entry in inode {inode.number}')
            name = data[offset + 8:offset + 8 + name_size]
            offset += length
            # Inode zero marks an unused slot, an index block or the checksum at a block's end.
            if not number or name in (b'.', b'..'):
                continue
            if not name or b'/' in name or b'\0' in name or name in seen or kind not in DIRENT_TYPES:
                raise Unsupported(f'invalid or duplicate ext4 entry in inode {inode.number}')
            seen.add(name)
            yield number, DIRENT_TYPES[kind], name.decode('utf-8', 'surrogateescape')

    def files(self):
        """(inode, names from the root) for every regular file, once per inode.

        A file with several names is given under the first one met; every name is
        still walked, so its other names are in `names_of`.
        """
        self.names_of = {}
        stack, seen, count = [(2, ())], {2}, 0
        found = {}
        while stack:
            number, names = stack.pop()
            if time.monotonic() > self.deadline:
                raise Unsupported('ext4 walk deadline exceeded')
            for child, kind, name in self.entries(self.inode(number)):
                count += 1
                if count > MAX_FILES:
                    raise Unsupported('too many ext4 entries')
                path = names + (name,)
                if kind == stat.S_IFDIR:
                    if child in seen:
                        raise Unsupported(f'ext4 directory {child} has two names')
                    seen.add(child)
                    stack.append((child, path))
                elif kind == stat.S_IFREG:
                    self.names_of.setdefault(child, []).append(path)
                    if child not in found:
                        found[child] = path
        for number, path in found.items():
            inode = self.inode(number)
            if not stat.S_ISREG(inode.mode):
                raise Unsupported(f'ext4 entry type disagrees with inode {number}')
            yield inode, path
