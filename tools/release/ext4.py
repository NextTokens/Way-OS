#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read every regular file of an ext4 filesystem from a private copy of its partition.

The signature audit must see every file of the root, not a few known folders. The
readers of tests/way-reprobuild/check.py start one debugfs process per inode, which
is right for a few thousand files and too slow for a whole root; this reader parses
the on-disk structures itself. Like them it never mounts anything and no name from
the image becomes a host path. Anything it does not understand is an error, never a
file silently left out.

Everything it reads is the image's word, so no size, count or pointer of the image
decides how long it works. A walk is bounded before it starts by what the file's size
can need: a block map is followed only as far as the bytes asked for, a block that
appears twice in one file's map is an error, and an extent tree must be in the order of
a search tree with every node one level below its parent. Every read of the partition
tests the deadline first and is counted against what the filesystem can hold.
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
ORPHAN_PRESENT = 0x10000
EXTENTS_FL, INLINE_FL, ENCRYPT_FL, CASEFOLD_FL = 0x80000, 0x10000000, 0x800, 0x40000000
DIRENT_TYPES = {1: stat.S_IFREG, 2: stat.S_IFDIR, 3: stat.S_IFCHR, 4: stat.S_IFBLK,
                5: stat.S_IFIFO, 6: stat.S_IFSOCK, 7: stat.S_IFLNK}
MAX_DIRECTORY = 64 * 1024 ** 2
MAX_FILES = 4_000_000
# The largest file handed out, and the most the group descriptors may take.
MAX_FILE = 256 * 1024 ** 2
MAX_DESCRIPTORS = 16 * 1024 ** 2
# No block belongs to two files (shared blocks are refused above), so files that are
# each read a few times (the audit opens one at most three times) cannot ask for more
# than this many times the filesystem's size.
PASSES = 4
# A file block number has 32 bits.
FILE_BLOCKS = 1 << 32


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
    def __init__(self, partition, seconds=900, offset=0, recovering=False):
        # recovering: read the structures as they stand even when the journal has not been
        # replayed or an orphan file is pending (the host read-back of a guest's disk,
        # tools/readback.py); every other bound is the same.
        self.recovering = recovering
        self.stream = open(partition, 'rb')
        self.offset = offset
        self.deadline = time.monotonic() + seconds
        self.fetched, self.allowed = 0, float('inf')
        try:
            self.geometry(self.stream.seek(0, 2) - offset)
        except BaseException:
            self.stream.close()
            raise

    def geometry(self, available):
        """The superblock and the group descriptors, held to the partition they lie in."""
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
        if incompatible & RECOVER and not self.recovering:
            raise Unsupported('ext4 journal needs recovery')
        if incompatible & ~(SUPPORTED | (RECOVER if self.recovering else 0)) or not incompatible & FILETYPE:
            raise Unsupported(f'unsupported ext4 features {incompatible & ~SUPPORTED:#x}')
        read_only, = struct.unpack_from('<I', block, 0x64)
        if read_only & ~(RO_SUPPORTED | (ORPHAN_PRESENT if self.recovering else 0)):
            raise Unsupported(f'unsupported ext4 read-only features {read_only & ~RO_SUPPORTED:#x}')
        if shift > 6:
            raise Unsupported('invalid ext4 superblock')
        if shift == 6:
            # A directory entry's length is stored in another form there (the kernel's
            # ext4_rec_len_from_disk); it is refused rather than decoded untested.
            raise Unsupported('ext4 block size of 64 KiB is not read')
        self.block_size = 1024 << shift
        # The kernel's own limits: a group's bitmaps fit one block each, an inode one block.
        if not 0 < self.per_group <= 8 * self.block_size or \
                not 0 < self.blocks_per_group <= 8 * self.block_size or \
                not 128 <= self.inode_size <= self.block_size or \
                self.inode_size & (self.inode_size - 1):
            raise Unsupported('invalid ext4 superblock')
        wide = incompatible & BITS64
        size = struct.unpack_from('<H', block, 0xfe)[0] if wide else 32
        if size & (size - 1) or not (64 if wide else 32) <= size <= 1024:
            raise Unsupported('invalid ext4 group descriptor size')
        self.blocks = blocks_low | (struct.unpack_from('<I', block, 0x150)[0] << 32 if wide else 0)
        # What the superblock claims is held to the bytes that are there before anything
        # is sized by it.
        if self.blocks * self.block_size > available:
            raise Unsupported('ext4 filesystem is larger than its partition')
        self.allowed = PASSES * self.blocks * self.block_size
        groups = -(-(self.blocks - first_data) // self.blocks_per_group)
        if groups < 1 or groups * size > MAX_DESCRIPTORS:
            raise Unsupported('invalid ext4 group count')
        if groups * self.per_group != self.inodes:
            raise Unsupported('ext4 inode count does not match its groups')
        table = self.at((first_data + 1) * self.block_size, groups * size)
        span = -(-self.per_group * self.inode_size // self.block_size)
        self.tables = []
        for group in range(groups):
            low, = struct.unpack_from('<I', table, group * size + 8)
            high = struct.unpack_from('<I', table, group * size + 0x28)[0] if wide else 0
            if not 0 < (low | high << 32) <= self.blocks - span:
                raise Unsupported('ext4 inode table outside the filesystem')
            self.tables.append(low | high << 32)

    def close(self):
        self.stream.close()

    def check(self):
        if time.monotonic() > self.deadline:
            raise Unsupported('ext4 read deadline exceeded')

    def at(self, offset, size):
        """Bytes of the partition: the one place that reads it, so the one that is bounded."""
        self.check()
        self.fetched += size
        if self.fetched > self.allowed:
            raise Unsupported('ext4 files claim more than the filesystem can hold')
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

    def extents(self, root, needed):
        """(first file block, block count, first disk block or None when unwritten) for
        each extent that begins before file block `needed`, in file order.

        The tree is held to the kernel's checks (__ext4_ext_check: each node one level
        below its parent, no empty index, entries in rising order, a node's first entry
        where its parent says) and to the order of a search tree: what lies under one
        index entry ends before the next entry begins. Nodes of one level then begin at
        different file blocks, and none that begins at or after `needed` is opened: the
        walk reads at most `needed` nodes for each of at most five levels.
        """
        seen = set()

        def walk(node, level, lower, upper, top):
            magic, count, most, depth = struct.unpack_from('<HHHH', node, 0)
            if magic != 0xf30a or depth != level or not most or 12 + 12 * most > len(node) or \
                    count > most or (level and not count):
                raise Unsupported('invalid ext4 extent tree')
            position = lower
            for index in range(count):
                place = 12 + 12 * index
                first, = struct.unpack_from('<I', node, place)
                if first < position or first >= upper or (not index and not top and first != lower):
                    raise Unsupported('ext4 extent tree is out of order')
                if first >= needed:
                    return
                if level:
                    low, high = struct.unpack_from('<IH', node, place + 4)
                    child = low | high << 32
                    if child in seen:
                        raise Unsupported('ext4 extent tree repeats a block')
                    seen.add(child)
                    following = struct.unpack_from('<I', node, place + 12)[0] if index + 1 < count else upper
                    yield from walk(self.block_at(child), level - 1, first, min(following, upper), False)
                    position = first + 1
                else:
                    length, high, low = struct.unpack_from('<HHI', node, place + 4)
                    written = length <= 32768
                    length -= 0 if written else 32768
                    if not length or first + length > upper:
                        raise Unsupported('ext4 extent tree is out of order')
                    yield first, length, (low | high << 32) if written else None
                    position = first + length

        level, = struct.unpack_from('<H', root, 6)
        if level > 5:
            raise Unsupported('invalid ext4 extent tree')
        yield from walk(root, level, 0, FILE_BLOCKS, True)

    def mapped(self, pointers, needed):
        """The same triples for a file mapped by the older block pointers.

        Only what the first `needed` file blocks use is followed: a pointer that lies
        past them is not opened, whatever it says. No block may appear twice in one
        file's map, as data or as a block of pointers, so no map leads back into itself.
        """
        per = self.block_size // 4
        seen = set()

        def under(number, level, position):
            if not number:
                return
            if number in seen:
                raise Unsupported('ext4 block map repeats a block')
            seen.add(number)
            if not level:
                yield position, 1, number
                return
            span = per ** (level - 1)
            for index, (entry,) in enumerate(struct.iter_unpack('<I', self.block_at(number))):
                if position + index * span >= needed:
                    return
                yield from under(entry, level - 1, position + index * span)

        position = 0
        for index, (number,) in enumerate(struct.iter_unpack('<I', pointers)):
            if position >= needed:
                return
            level = max(0, index - 11)
            yield from under(number, level, position)
            position += per ** level

    def read(self, inode, limit=None):
        """The contents of a regular file or directory, or their first `limit` bytes."""
        self.check()
        size = inode.size if limit is None else min(inode.size, limit)
        if size > MAX_FILE:
            raise Unsupported(f'ext4 inode {inode.number} is larger than this reader hands out')
        if inode.flags & ENCRYPT_FL:
            raise Unsupported(f'ext4 inode {inode.number} is encrypted')
        if inode.flags & INLINE_FL:
            # The first 60 bytes live in the inode; the rest would be in an attribute.
            if inode.size > 60:
                raise Unsupported(f'ext4 inode {inode.number} keeps inline data in an attribute')
            return inode.block[:size]
        needed = -(-size // self.block_size)
        runs = (self.extents if inode.flags & EXTENTS_FL else self.mapped)(inode.block, needed)
        data = bytearray(size)
        for first, count, where in runs:
            if where is None:
                continue
            if not 0 < where <= self.blocks - count:
                raise Unsupported('ext4 extent outside the filesystem')
            start = first * self.block_size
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
            if not offset % self.block_size:
                self.check()
            number, length, name_size, kind = struct.unpack_from('<IHBB', data, offset)
            # The kernel's rules (__ext4_check_dir_entry): room for a name of one byte at
            # least and for this name, inside the block, and not so near its end that no
            # entry fits behind. They also keep the next entry's head inside the block.
            left = self.block_size - offset % self.block_size - length
            if length < 12 or length % 4 or length < (name_size + 11 & ~3) or left < 0 or \
                    0 < left < 12 or number > self.inodes:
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
