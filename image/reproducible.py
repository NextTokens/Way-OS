#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rebuild the builder's two ext4 filesystems without guest write history."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import resource
import struct
import sys
import tarfile
import tempfile
import time
import uuid
import zlib
# The modules beside this file (compare_ext4, disklayout) are found also when it runs isolated
# (-I leaves the script's folder off sys.path): image/build.sh runs its two staging commands
# (identities, features) so, as the tool root's pinned Python (docs/DECISIONS.md, decision 23).
# First, so the folders after it keep the order a plain start gives them.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.append(str(Path(__file__).resolve().parents[1] / 'tools'))
try:
    import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img
except ModuleNotFoundError:
    # The builder guest runs a copy of this file with no tools/ beside it (image/build.sh's
    # normalise/, image/debian/builder.sh): its programs there are the guest's own packages.
    if (Path(__file__).resolve().parents[1] / 'tools/toolroot-bin').is_dir():
        raise
# The one helper that starts programs on a guest's bytes is shared with the path scanner.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tools'))
import bounded  # noqa: E402  pylint: disable=wrong-import-position
from bounded import Refused  # noqa: E402  pylint: disable=wrong-import-position
from compare_ext4 import E2FSPROGS_DIR, compare as compare_ext4, entries as ext4_entries, load_excludes
# The partition types, names and derived identifiers are the layout module's (image/disklayout.py),
# which also writes the target disk's table from image/debian/layout.
from disklayout import (BIOS_TYPE, BOOT_TYPE, ESP_TYPE, PARTITION_NAMES, ROOT_TYPE,  # noqa: F401
                        extents as layout_extents, identity, load as load_layout, verify as verify_table,
                        volume_id, write as write_table)

ROOT = Path(__file__).resolve().parent.parent
FEATURES = ('has_journal,ext_attr,resize_inode,dir_index,orphan_file,filetype,'
            'extent,64bit,flex_bg,metadata_csum_seed,sparse_super,large_file,'
            'huge_file,dir_nlink,extra_isize,metadata_csum')
E2FSPROGS = E2FSPROGS_DIR
E2FSPROGS_CONFIG = ROOT / 'image/mke2fs.conf'
E2FSPROGS_VERSION = '1.47.2'
# Every program this module runs reads or writes bytes a builder guest wrote, and runs through
# image/bounded.py: a core limit of 1 byte, memory, output, the size of what it writes (the file
# system or disk it works on) and a deadline. QUICK: one value or one lookup (a version, a block's
# owner, a superblock field); WHOLE: a whole file system or disk (make, check, compare, copy).
# Set against the two-build runs' measurements (the longest whole run is recorded in RESULT.md
# of unit B3b, round 2, with the factor of margin these give).
QUICK_SECONDS = 120
WHOLE_SECONDS = 1800


# A call of this module is a transaction: it changes and removes none of its inputs (the disk,
# the archives, the layout), and on any failure it removes exactly the files it created itself,
# recorded at their exclusive creation by name, device and inode, and removed only while the name
# still denotes that very file. The callers remove a raw disk once a call has returned.
class Created:
    """The files this call made itself, and the only ones it may remove."""

    def __init__(self):
        self.files = []

    def add(self, path, fd):
        info = os.fstat(fd)
        self.files.append((Path(path), info.st_dev, info.st_ino))

    @staticmethod
    def _ours(path, device, inode):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False
        return stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) == (device, inode)

    def remove(self, path):
        for entry in [entry for entry in self.files if entry[0] == Path(path)]:
            self.files.remove(entry)
            if self._ours(*entry):
                entry[0].unlink()

    def keep(self, path):
        self.files = [entry for entry in self.files if entry[0] != Path(path)]

    def remove_all(self):
        while self.files:
            entry = self.files.pop()
            if self._ours(*entry):
                entry[0].unlink()


# Test hook (tests/way-reprobuild/selftest.py, transaction_test): every fallible step of a call,
# named in order in STEPS when it is a list; the step numbered FAIL_AT is refused, as a failure
# there would be. Unset, step() does nothing.
STEPS = None
FAIL_AT = None


class StepRefused(RuntimeError):
    """A step refused by the test hook."""


def step(name):
    if STEPS is None:
        return
    STEPS.append(name)
    if FAIL_AT == len(STEPS):
        raise StepRefused(f'step {len(STEPS)} ({name}) refused by the test hook')


def program(argv, **bounds):
    """A program on guest bytes: a step of the call, run by the one helper (tools/bounded.py)."""
    step('program ' + Path(str(argv[0])).name)
    return bounded.run(argv, **bounds)


def new_file(path, data, created):
    """A small file of this call's own: refused if the path exists."""
    step('create ' + Path(path).name)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    created.add(path, fd)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)


def require_e2fsprogs():
    step('require_e2fsprogs')
    for name in ('mke2fs', 'debugfs', 'e2fsck'):
        result = program([E2FSPROGS / name, '-V'], seconds=QUICK_SECONDS, file_size=0, check=False)
        if f'{name} {E2FSPROGS_VERSION} ' not in (result.stdout + result.stderr).decode(errors='replace'):
            raise RuntimeError(f'{name} must be e2fsprogs {E2FSPROGS_VERSION}')
    if not E2FSPROGS_CONFIG.is_file() or not (E2FSPROGS / 'tune2fs').is_file():
        raise RuntimeError('pinned e2fsprogs tools or configuration missing')


# The builder guest's own run of the normaliser (unit B3b: image/debian/builder.sh makes the final
# disk there, with Debian's tools): the disk it reads is the runner's target drive itself, read
# only, and its working files are sparse (the guest's ext4; the host's sequential zero fill below
# is for NTFS3). Only inside an instance (way.payload) and only for that one drive.
GUEST_TARGET = Path('/dev/disk/by-id/virtio-way-target')


def in_guest():
    try:
        return (os.environ.get('WL_NORMALISE_IN_GUEST') == '1' and
                'way.payload' in Path('/proc/cmdline').read_text())
    except OSError:
        return False


def private(path):
    step('private')
    if in_guest() and Path(path).resolve() == GUEST_TARGET.resolve() and stat.S_ISBLK(os.stat(path).st_mode):
        return Path(path)
    path = Path(path).absolute()
    if path != path.resolve(strict=True) or not path.is_relative_to(ROOT / 'local'):
        raise ValueError('image files must be real paths under local/')
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('image files must be private regular files')
    return path


def sized_file(path, size, created=None):
    """A new file of zeros; refused if the path exists. created records it as this call's."""
    if size <= 0:
        raise ValueError('invalid file size')
    # NTFS3 with prealloc intermittently rejects both a large seek/write and
    # ftruncate to the partition size. Grow the file with sequential writes.
    step('create ' + Path(path).name)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    if created is not None:
        created.add(path, fd)
    if in_guest():
        try:
            os.ftruncate(fd, size)
        finally:
            os.close(fd)
        return
    try:
        zero = b'\0' * (4 * 1024 * 1024)
        remaining = size
        while remaining:
            block = memoryview(zero)[:min(remaining, len(zero))]
            while block:
                written = os.write(fd, block)
                if written <= 0:
                    raise OSError('short zero-fill write')
                block = block[written:]
                remaining -= written
    finally:
        os.close(fd)


def convert_raw(qcow2, raw):
    qcow2 = private(qcow2)
    raw = Path(raw).absolute()
    if (raw != raw.parent.resolve(strict=True) / raw.name or
            not raw.is_relative_to(ROOT / 'local') or raw.exists()):
        raise ValueError('raw output must be a new path under local/')
    info = program(['qemu-img', 'info', '--output=json', qcow2], seconds=QUICK_SECONDS,
                       file_size=0, output=1024 * 1024)
    size = json.loads(info.text())['virtual-size']
    if not isinstance(size, int) or size <= 0 or size > 64 * 1024**3:
        raise ValueError('invalid builder virtual size')
    created = Created()
    try:
        sized_file(raw, size, created)
        # -n keeps qemu-img off NTFS3's intermittently unsupported resize path;
        # -S 0 writes every block without punch-hole or sparse seeks.
        program(['qemu-img', 'convert', '-n', '-O', 'raw', '-S', '0', qcow2, raw],
                    seconds=WHOLE_SECONDS, file_size=size)
        created.keep(raw)
    finally:
        created.remove_all()


def partitions(raw, boot=True):
    """The ext4 and EFI partitions of a builder disk: {'root', 'boot', 'esp'} on the default
    base's disk, {'root', 'esp'} with boot=False (the Debian base's disk keeps /boot in its root
    file system and has no boot partition, which must then be absent)."""
    step('partitions')
    result = {}
    with raw.open('rb') as stream:
        stream.seek(512)
        header = stream.read(512)
        if header[:8] != b'EFI PART':
            raise ValueError('builder disk has no GPT')
        table, count, size = struct.unpack_from('<QII', header, 72)
        if count > 4096 or size != 128:
            raise ValueError('unsupported GPT table')
        stream.seek(table * 512)
        for _ in range(count):
            entry = stream.read(size)
            kind = uuid.UUID(bytes_le=entry[:16])
            if kind not in (ROOT_TYPE, BOOT_TYPE, ESP_TYPE):
                continue
            first, last = struct.unpack_from('<QQ', entry, 32)
            if first < 34 or last < first or (last + 1) * 512 > raw.stat().st_size:
                raise ValueError('invalid ext4 partition extent')
            label = ('root' if kind == ROOT_TYPE else
                     'boot' if kind == BOOT_TYPE else 'esp')
            if label in result:
                raise ValueError('duplicate ext4 partition')
            result[label] = (first * 512, (last + 1 - first) * 512)
    if boot and set(result) != {'root', 'boot', 'esp'}:
        raise ValueError('builder disk lacks root, boot or EFI partition')
    if not boot and set(result) != {'root', 'esp'}:
        raise ValueError('builder disk must have a root and an EFI partition and no boot partition')
    return result


# PARTITION_NAMES (image/disklayout.py): this project's names for the four partitions of the
# image (the builder's base disk is the distribution's cloud image, whose names are not ours). The
# Debian base's in-place disk has no boot partition: its image carries the other three.


def layout_names(boot=True):
    """The partition names an image of the layout carries (PARTITION_NAMES without the boot
    partition's for the Debian base's layout)."""
    return {kind: name for kind, name in PARTITION_NAMES.items() if boot or kind != BOOT_TYPE}


def gpt_header(header, sectors, lba):
    if header[:8] != b'EFI PART' or struct.unpack_from('<I', header, 8)[0] != 0x10000:
        raise ValueError('invalid GPT header')
    size, crc = struct.unpack_from('<II', header, 12)
    if size != 92:
        raise ValueError('unsupported GPT header size')
    check = bytearray(header[:size])
    check[16:20] = b'\0' * 4
    if zlib.crc32(check) != crc:
        raise ValueError('invalid GPT header checksum')
    mine, other, first, last = struct.unpack_from('<QQQQ', header, 24)
    entries, count, entry_size, entries_crc = struct.unpack_from('<QIII', header, 72)
    if mine != lba or other not in (1, sectors - 1) or count > 4096 or entry_size != 128 or \
            not first <= last < sectors or entries + (count * entry_size + 511) // 512 > sectors:
        raise ValueError('invalid GPT geometry')
    return other, entries, count, entries_crc


def own_partition_table(raw, outer, kernel, boot=True):
    """Give the GPT this project's partition names, partition GUIDs and disk GUID.

    Both copies of the table and of the header are rewritten with their checksums; the
    partitions' extents and types stay. Nothing in the image refers to a partition GUID
    (the boot entries use file system UUIDs), and the identities derive from the commits
    like the file system UUIDs, so two builds of the same commits stay identical.
    """
    step('own_partition_table')
    sectors = raw.stat().st_size // 512
    with raw.open('r+b') as disk:
        disk.seek(512)
        primary = bytearray(disk.read(512))
        backup_lba, entries_lba, count, entries_crc = gpt_header(primary, sectors, 1)
        if backup_lba != sectors - 1:
            raise ValueError('GPT backup header is not at the end of the disk')
        disk.seek(backup_lba * 512)
        backup = bytearray(disk.read(512))
        _, backup_entries_lba, backup_count, backup_crc = gpt_header(backup, sectors, backup_lba)
        if backup_count != count or backup_crc != entries_crc:
            raise ValueError('GPT copies differ')
        disk.seek(entries_lba * 512)
        table = bytearray(disk.read(count * 128))
        if zlib.crc32(table) != entries_crc:
            raise ValueError('invalid GPT entry checksum')
        disk.seek(backup_entries_lba * 512)
        if disk.read(count * 128) != table:
            raise ValueError('GPT entry copies differ')
        named = set()
        for index in range(count):
            entry = memoryview(table)[index * 128:(index + 1) * 128]
            if bytes(entry[:16]) == b'\0' * 16:
                continue
            kind = uuid.UUID(bytes_le=bytes(entry[:16]))
            names = layout_names(boot)
            if kind not in names or kind in named:
                raise ValueError(f'unexpected GPT partition type {kind}')
            named.add(kind)
            name = names[kind]
            entry[16:32] = uuid.UUID(identity(outer, kernel, 'partition-' + name)).bytes_le
            entry[56:128] = name.encode('utf-16le').ljust(72, b'\0')
        if named != set(layout_names(boot)):
            raise ValueError('disk lacks one of the root, boot, BIOS boot and EFI partitions' if boot else
                             'disk lacks one of the root, BIOS boot and EFI partitions')
        disk_guid = uuid.UUID(identity(outer, kernel, 'disk-guid')).bytes_le
        for header, lba, table_lba in ((primary, 1, entries_lba),
                                       (backup, backup_lba, backup_entries_lba)):
            header[56:72] = disk_guid
            struct.pack_into('<I', header, 88, zlib.crc32(table))
            header[16:20] = b'\0' * 4
            struct.pack_into('<I', header, 16, zlib.crc32(header[:92]))
            disk.seek(table_lba * 512)
            disk.write(table)
            disk.seek(lba * 512)
            disk.write(header)
    print('way-image: partition table named ' + ', '.join(sorted(layout_names(boot).values())))


def crc32c(data):
    crc = 0xffffffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc


def clamp_superblock(image, epoch):
    step('clamp_superblock')
    with image.open('r+b') as stream:
        stream.seek(1024)
        primary = bytearray(stream.read(1024))
        if primary[56:58] != b'\x53\xef':
            raise ValueError('rebuilt partition has no ext4 superblock')
        blocks = (struct.unpack_from('<I', primary, 0x04)[0] |
                  struct.unpack_from('<I', primary, 0x150)[0] << 32)
        per_group = struct.unpack_from('<I', primary, 0x20)[0]
        block_size = 1024 << struct.unpack_from('<I', primary, 0x18)[0]
        if not per_group or block_size != 4096 or blocks * block_size > image.stat().st_size:
            raise ValueError('invalid rebuilt ext4 geometry')
        for group in range((blocks + per_group - 1) // per_group):
            location = 1024 if group == 0 else group * per_group * block_size
            if location + 1024 > image.stat().st_size:
                break
            stream.seek(location)
            block = bytearray(stream.read(1024))
            if block[56:58] != b'\x53\xef' or block[0x68:0x78] != primary[0x68:0x78]:
                if group == 0:
                    raise ValueError('rebuilt primary superblock changed')
                continue
            for offset in (0x2c, 0x30, 0x40, 0x108):
                struct.pack_into('<I', block, offset, epoch)
            struct.pack_into('<H', block, 0x34, 0)
            struct.pack_into('<Q', block, 0x168, 0)
            block[0xec:0xfc] = primary[0xec:0xfc]
            struct.pack_into('<I', block, 1020, crc32c(block[:1020]))
            stream.seek(location)
            stream.write(block)


def source_geometry(raw, extent):
    step('source_geometry')
    with raw.open('rb') as stream:
        stream.seek(extent[0] + 1024)
        block = stream.read(1024)
    if block[56:58] != b'\x53\xef' or struct.unpack_from('<I', block, 0x18)[0] != 2:
        raise ValueError('source is not 4 KiB ext4')
    inodes = struct.unpack_from('<I', block, 0)[0]
    reserved = struct.unpack_from('<I', block, 8)[0]
    blocks = struct.unpack_from('<I', block, 4)[0]
    # The guest's counts go on to mke2fs and tune2fs: each within what the partition allows first.
    if not blocks or blocks * 4096 > extent[1]:
        raise ValueError(f'source ext4 of {blocks} blocks does not fit its partition of {extent[1]} bytes')
    if reserved > blocks // 2:
        raise ValueError(f'source ext4 reserves {reserved} of {blocks} blocks, more than half')
    if not 16 <= inodes <= min(extent[1] // 1024, 2 ** 32 - 1):
        raise ValueError(f'source ext4 inode count {inodes} is not one its partition of {extent[1]} bytes allows')
    label = block[0x78:0x88].split(b'\0', 1)[0]
    if not re.fullmatch(rb'[A-Za-z0-9._-]{0,16}', label):
        raise ValueError('source ext4 label is not a plain name')
    return inodes, label.decode('ascii'), reserved, blocks


def source_uuid(raw, extent):
    step('source_uuid')
    with raw.open('rb') as stream:
        stream.seek(extent[0] + 1024 + 0x68)
        return str(uuid.UUID(bytes=stream.read(16)))


def reject_old_uuids(raw, old_uuids, new_uuids):
    step('reject_old_uuids')
    needles = set()
    for value in old_uuids:
        if value in new_uuids:
            continue
        needles.add(value.lower().encode('ascii'))
        needles.add(value.lower().encode('utf-16le'))
    with raw.open('rb') as stream:
        tail = b''
        while data := stream.read(1024 * 1024):
            block = tail + data
            if any(needle in block.lower() for needle in needles):
                raise ValueError('builder filesystem UUID remains in final disk')
            tail = block[-80:]


def uuid_matches(raw, pairs, chunk_size=1024 * 1024):
    """Yield complete UUID matches, including a match crossing a read boundary."""
    overlap = max(map(lambda pair: len(pair[0]), pairs)) - 1
    with raw.open('rb') as stream:
        tail = b''
        base = 0
        while data := stream.read(chunk_size):
            block = tail + data
            limit = max(0, len(block) - overlap)
            for old, new in pairs:
                cursor = 0
                while (at := block.find(old, cursor)) >= 0:
                    if at >= limit:
                        break
                    yield base - len(tail) + at, old, new
                    cursor = at + len(old)
            tail = block[limit:]
            base += len(data)
        for old, new in pairs:
            cursor = 0
            while (at := tail.find(old, cursor)) >= 0:
                yield base - len(tail) + at, old, new
                cursor = at + len(old)


def bios_extent(raw):
    with raw.open('rb') as stream:
        stream.seek(512)
        header = stream.read(512)
        if header[:8] != b'EFI PART':
            raise ValueError('builder disk has no GPT')
        table, count, size = struct.unpack_from('<QII', header, 72)
        if count > 4096 or size != 128:
            raise ValueError('unsupported GPT table')
        stream.seek(table * 512)
        found = []
        for _ in range(count):
            entry = stream.read(size)
            if uuid.UUID(bytes_le=entry[:16]) == BIOS_TYPE:
                first, last = struct.unpack_from('<QQ', entry, 32)
                if first < 34 or last < first or (last + 1) * 512 > raw.stat().st_size:
                    raise ValueError('invalid BIOS partition extent')
                found.append((first * 512, (last + 1 - first) * 512))
    if len(found) != 1:
        raise ValueError('disk must have one BIOS boot partition')
    return found[0]


def ext4_owner(part, block):
    icheck = program([E2FSPROGS / 'debugfs', '-R', f'icheck {block}', part],
                         seconds=QUICK_SECONDS, file_size=0)
    matches = re.findall(r'^' + str(block) + r'\s+(\d+)\s*$', icheck.text(), re.M)
    if len(matches) != 1:
        raise ValueError(f'UUID byte in unowned ext4 block {block}')
    inode = int(matches[0])
    ncheck = program([E2FSPROGS / 'debugfs', '-R', f'ncheck {inode}', part],
                         seconds=QUICK_SECONDS, file_size=0)
    names = [name.lstrip('/') for name in re.findall(r'^' + str(inode) + r'\s+(/\S+)\s*$',
                                                      ncheck.text(), re.M)]
    if not names:
        raise ValueError(f'UUID byte in unnamed ext4 inode {inode}')
    return inode, names


def fat_owners(esp, work):
    # Reuse the bounded FAT reader used by the independent image path scanner.
    sys.path.insert(0, str(ROOT / 'tests/way-reprobuild'))
    import check as scanner  # pylint: disable=import-outside-toplevel
    reader = scanner.VfatReader(esp, scanner.ExpansionBudget(work))
    owners = {}
    for first, size, names in reader.files():
        if not size:
            continue
        remaining = size
        for cluster in reader.chain(first, (size + reader.cluster_size - 1) // reader.cluster_size + 1):
            base = reader.data_start + (cluster - 2) * reader.cluster_size
            owners[cluster] = ('/'.join(names), min(reader.cluster_size, remaining))
            remaining -= min(reader.cluster_size, remaining)
        if remaining:
            raise ValueError('truncated EFI file chain')
    return reader, owners


def rewrite_uuid_references(raw, layout, parts, esp, old_uuids, new_uuids):
    step('rewrite_uuid_references')
    pairs = [(a.encode('ascii'), b.encode('ascii'))
             for old, new in zip(old_uuids, new_uuids) if old != new
             for a, b in ((old, new), (old.upper(), new.upper()))]
    if not pairs:
        return
    bios_start, bios_size = bios_extent(raw)
    reader, fat = fat_owners(esp, raw.parent)
    boot_files = {'grub/grub.cfg', 'grub/grubenv', 'grub/i386-pc/core.img',
                  'grub/x86_64-efi/core.efi', 'grub/x86_64-efi/grub.efi',
                  'grub/x86_64-efi/load.cfg'}
    allowed_ext4 = {
        'root': {'etc/fstab', 'etc/default/grub', 'etc/kernel/cmdline'},
        'boot': boot_files,
    }
    if 'boot' not in layout:
        # No boot partition (the Debian base's layout): GRUB's files are the root's boot/.
        allowed_ext4['root'] |= {'boot/' + name for name in boot_files}
    allowed_fat = {'efi/ubuntu/grub.cfg', 'efi/ubuntu/grubx64.efi',
                   'efi/boot/grub.cfg', 'efi/boot/grubx64.efi',
                   'efi/boot/bootx64.efi', 'efi/linux/way.efi'}
    owned = {}
    block_sizes = {}
    for name, part in parts.items():
        with part.open('rb') as stream:
            stream.seek(1024 + 0x18)
            block_sizes[name] = 1024 << struct.unpack('<I', stream.read(4))[0]

    def owner(offset, length):
        for name in [name for name in ('root', 'boot') if name in layout]:
            start, size = layout[name]
            if start <= offset and offset + length <= start + size:
                relative = offset - start
                block_size = block_sizes[name]
                if relative // block_size != (relative + length - 1) // block_size:
                    raise ValueError('UUID crosses an ext4 block boundary')
                block = relative // block_size
                if (name, block) not in owned:
                    owned[name, block] = ext4_owner(parts[name], block)
                inode, names = owned[name, block]
                if not any(path in allowed_ext4[name] for path in names):
                    raise ValueError(f'UUID in undeclared {name} inode {inode}: {names}')
                return f'{name}:inode={inode}:{names[0]}', name, relative
        start, size = layout['esp']
        if start <= offset and offset + length <= start + size:
            relative = offset - start
            cluster = (relative - reader.data_start) // reader.cluster_size + 2
            if relative < reader.data_start or cluster not in fat:
                raise ValueError('UUID in FAT metadata or unowned cluster')
            path, used = fat[cluster]
            within = (relative - reader.data_start) % reader.cluster_size
            if within + length > used or path.casefold() not in allowed_fat:
                raise ValueError(f'UUID in undeclared EFI file: {path}')
            return f'esp:{path}', 'esp', relative
        if bios_start <= offset and offset + length <= bios_start + bios_size:
            return 'bios:core.img', 'bios', offset - bios_start
        raise ValueError(f'UUID in undeclared disk sector at {offset}')

    edits = []
    for offset, old, new in uuid_matches(raw, pairs):
        label, partition, relative = owner(offset, len(old))
        edits.append((offset, old, new, label, partition, relative))
        if len(edits) > 10000:
            raise ValueError('too many UUID references')
    with raw.open('r+b') as disk:
        for offset, old, new, label, partition, relative in sorted(edits):
            disk.seek(offset)
            if disk.read(len(old)) != old:
                raise ValueError('overlapping UUID references')
            disk.seek(offset)
            disk.write(new)
            if partition in parts or partition == 'esp':
                target = parts[partition] if partition in parts else esp
                with target.open('r+b') as stream:
                    stream.seek(relative)
                    if stream.read(len(old)) != old:
                        raise ValueError('UUID reference differs from partition copy')
                    stream.seek(relative)
                    stream.write(new)
            print(f'way-image: UUID rewrite offset={offset} file={label}')


def same_extent(part, raw, extent):
    """Hash the checked copy and the bytes that will be published."""
    step('same_extent')
    digests = []
    for path, offset in ((part, 0), (raw, extent[0])):
        digest = hashlib.sha256()
        remaining = extent[1]
        with path.open('rb') as stream:
            stream.seek(offset)
            while remaining:
                data = stream.read(min(1024 * 1024, remaining))
                if not data:
                    raise RuntimeError('partition extent truncated during comparison')
                digest.update(data)
                remaining -= len(data)
        digests.append(digest.digest())
    if digests[0] != digests[1]:
        raise RuntimeError(f'{part.name} differs from canonical disk extent')


def fat_checker():
    """fsck.fat of the root the e2fsprogs programs come from (E2FSPROGS: the selected tool root's
    usr/sbin on the build machine, compare_ext4's rule; the guest's own /usr/sbin in the builder
    guest), by path: a clean Debian machine has no dosfstools of its own. It must resolve physically
    inside that root and be an executable regular file; otherwise the check stops with the line."""
    tool = Path(E2FSPROGS) / 'fsck.fat'
    root = os.path.realpath(Path(E2FSPROGS).parent.parent)
    real = os.path.realpath(tool)
    if not (os.path.isfile(real) and os.access(real, os.X_OK)):
        raise RuntimeError(f'fsck.fat: the tool root {root} has no fsck.fat (dosfstools) at {tool}: '
                           'run sh tools/fetch-toolroot.sh')
    if os.path.commonpath([root, real]) != root:
        raise RuntimeError(f'fsck.fat: {tool} resolves to {real}, outside the tool root {root}: refused')
    return tool


def check_rewritten_filesystems(parts, esp, raw, layout):
    step('check_rewritten_filesystems')
    for name, part in parts.items():
        checked = program([E2FSPROGS / 'e2fsck', '-fn', part], seconds=WHOLE_SECONDS,
                              file_size=part.stat().st_size, check=False)
        if checked.returncode:
            raise RuntimeError(f'e2fsck: the {name} file system failed its check: {bounded.fold(checked.stderr)}')
        same_extent(part, raw, layout[name])
        print(f'way-image: {name} ext4 post-UUID e2fsck PASS')
    checked = program([fat_checker(), '-n', esp], seconds=WHOLE_SECONDS, file_size=esp.stat().st_size,
                          check=False)
    if checked.returncode:
        raise RuntimeError(f'fsck.fat: the EFI partition failed its check: {bounded.fold(checked.stdout + checked.stderr)}')
    same_extent(esp, raw, layout['esp'])
    print('way-image: EFI FAT post-UUID fsck PASS')


def scan_expanded_uuids(qcow2, old_uuids):
    # The raw-sector gate cannot see references in compressed initrds, modules,
    # journals or UKI sections. Use the bounded image reader and expanders from
    # the independently run path-leak scanner on the final converted medium.
    sys.path.insert(0, str(ROOT / 'tests/way-reprobuild'))
    import check as scanner  # pylint: disable=import-outside-toplevel
    qcow2 = private(qcow2)
    scratch = scanner.scratch_dir()
    scanner.check_disk_space(scratch)
    # The image build scans every selected installed artifact on the shared
    # NTFS3 volume. Keep a finite deadline while allowing for concurrent disk
    # contention that exceeds the outside test's shorter reader deadline.
    scanner.SCAN_SECONDS = 600
    print('way-image: expanded old-UUID per-reader deadline=600s', flush=True)
    patterns = [(f'old UUID {index} {case} {encoding}', candidate.encode(encoding), encoding)
                for index, value in enumerate(old_uuids)
                for case, candidate in (('lower', value.lower()), ('upper', value.upper()))
                for encoding in ('utf-8', 'utf-16le')]
    failures = []
    budget = scanner.ExpansionBudget(scratch)
    count = 0
    started = time.monotonic()
    for path, kind, label, work in scanner.compressed_image_files(qcow2, scratch, budget):
        if kind == 'initrd':
            scanner.scan_expanded(path, label, patterns, work, failures, budget, archive=True)
        elif kind == 'kernel':
            scanner.scan_image_kernel(path, label, patterns, work, failures, budget)
        elif kind == 'module':
            scanner.scan_expanded(path, label, patterns, work, failures, budget)
        elif kind == 'journal':
            scanner.scan_journal(path, label, patterns, work, failures, budget)
        else:
            for found, offset in scanner.hits(scanner.file_chunks(path), patterns).items():
                failures.append(f'{label}: {found} at file byte {offset}')
        count += 1
    if failures:
        raise RuntimeError('builder filesystem UUID remains in expanded image: '
                           + '; '.join(failures[:5]))
    print(f'way-image: expanded old-UUID scan PASS files={count} '
          f'duration_s={time.monotonic() - started:.1f}', flush=True)


def canonicalize_fat(raw, extent, epoch, outer, kernel, key='efi-volume'):
    step('canonicalize_fat')
    with raw.open('r+b') as stream:
        stream.seek(extent[0])
        volume = bytearray(stream.read(extent[1]))
        if len(volume) != extent[1] or volume[510:512] != b'\x55\xaa':
            raise ValueError('invalid EFI FAT boot sector')
        sector, per_cluster, reserved, fats = (struct.unpack_from('<H', volume, 11)[0],
                                                volume[13],
                                                struct.unpack_from('<H', volume, 14)[0],
                                                volume[16])
        fat_sectors = struct.unpack_from('<I', volume, 36)[0]
        total_sectors = struct.unpack_from('<I', volume, 32)[0]
        root_cluster = struct.unpack_from('<I', volume, 44)[0]
        if (sector != 512 or per_cluster == 0 or per_cluster & (per_cluster - 1) or
                fats not in (1, 2) or total_sectors * sector > len(volume) or
                fat_sectors == 0):
            raise ValueError('unsupported EFI FAT32 geometry')
        data_sector = reserved + fats * fat_sectors
        cluster_count = (total_sectors - data_sector) // per_cluster
        fat_start = reserved * sector
        cluster_size = sector * per_cluster
        data_start = data_sector * sector
        stamp = time.gmtime(epoch)
        dos_date = ((max(1980, min(2107, stamp.tm_year)) - 1980) << 9 |
                    stamp.tm_mon << 5 | stamp.tm_mday)
        dos_time = stamp.tm_hour << 11 | stamp.tm_min << 5 | stamp.tm_sec // 2
        visited_dirs = set()
        stack = [root_cluster]
        while stack:
            directory = stack.pop()
            if directory in visited_dirs:
                raise ValueError('EFI FAT directory cycle')
            visited_dirs.add(directory)
            chain = set()
            cluster = directory
            end = False
            while True:
                if cluster < 2 or cluster >= cluster_count + 2 or cluster in chain:
                    raise ValueError('invalid EFI FAT cluster chain')
                chain.add(cluster)
                base = data_start + (cluster - 2) * cluster_size
                if base + cluster_size > len(volume):
                    raise ValueError('EFI FAT cluster exceeds partition')
                for pos in range(base, base + cluster_size, 32):
                    first = volume[pos]
                    if first == 0:
                        end = True
                        break
                    attr = volume[pos + 11]
                    if attr == 0x0f or attr & 0x08:
                        continue
                    volume[pos + 13] = 0
                    struct.pack_into('<HHH', volume, pos + 14,
                                     dos_time, dos_date, dos_date)
                    struct.pack_into('<HH', volume, pos + 22, dos_time, dos_date)
                    if first != 0xe5 and attr & 0x10 and volume[pos:pos + 11] not in (
                            b'.          ', b'..         '):
                        child = (struct.unpack_from('<H', volume, pos + 20)[0] << 16 |
                                 struct.unpack_from('<H', volume, pos + 26)[0])
                        stack.append(child)
                if end:
                    break
                next_cluster = struct.unpack_from('<I', volume, fat_start + cluster * 4)[0] & 0x0fffffff
                if next_cluster >= 0x0ffffff8:
                    break
                cluster = next_cluster
        fat_id = volume_id(outer, kernel, key)
        backup = struct.unpack_from('<H', volume, 50)[0]
        fsinfo = struct.unpack_from('<H', volume, 48)[0]
        for boot_sector in (0, backup):
            if boot_sector < reserved:
                volume[boot_sector * sector + 67:boot_sector * sector + 71] = fat_id
        for info_sector in (fsinfo, backup + fsinfo):
            offset = info_sector * sector
            if info_sector < reserved and volume[offset:offset + 4] == b'RRaA':
                struct.pack_into('<II', volume, offset + 488, 0xffffffff, 0xffffffff)
        for cluster in range(2, cluster_count + 2):
            if struct.unpack_from('<I', volume, fat_start + cluster * 4)[0] & 0x0fffffff == 0:
                base = data_start + (cluster - 2) * cluster_size
                volume[base:base + cluster_size] = b'\0' * cluster_size
        stream.seek(extent[0])
        stream.write(volume)


def archive_chunks(archive, limit, deadline):
    """The decompressed bytes of a guest's gzip archive, as image/debian/archive.sh writes it
    (one member): never more than limit bytes, never past the deadline
    (time.monotonic()), nothing after the member's end."""
    expander = zlib.decompressobj(16 + zlib.MAX_WBITS)
    total = 0
    with Path(archive).open('rb') as stream:
        while not expander.eof:
            data = stream.read(1024 * 1024)
            if not data:
                raise Refused(f'archive {Path(archive).name}', 'it ends before its compressed stream')
            while data and not expander.eof:
                if time.monotonic() > deadline:
                    raise Refused(f'archive {Path(archive).name}', 'expansion went past its deadline')
                try:
                    chunk = expander.decompress(data, 1024 * 1024)
                except zlib.error as error:
                    raise Refused(f'archive {Path(archive).name}', f'not a gzip stream: {error}') from error
                data = expander.unconsumed_tail
                total += len(chunk)
                if total > limit:
                    raise Refused(f'archive {Path(archive).name}', f'it expands beyond its bound of {limit} bytes')
                yield chunk
        if expander.unused_data or stream.read(1):
            raise Refused(f'archive {Path(archive).name}', 'bytes after its compressed stream')


class ExpandedReader:
    """A file-like read() over archive_chunks, for tarfile's stream mode."""

    def __init__(self, chunks):
        self.chunks, self.chunk, self.at = chunks, b'', 0

    def read(self, size=-1):
        parts = []
        while size != 0:
            if self.at >= len(self.chunk):
                self.chunk, self.at = next(self.chunks, None), 0
                if self.chunk is None:
                    self.chunk = b''
                    break
                continue
            take = len(self.chunk) - self.at if size < 0 else min(size, len(self.chunk) - self.at)
            parts.append(self.chunk[self.at:self.at + take])
            self.at += take
            if size > 0:
                size -= take
        return b''.join(parts)


def expansion_limit(extent, inodes):
    """The most a partition's archive may expand to: the partition's bytes, and 4 KiB of tar
    headers (its own and the extended one) for each inode the file system may hold."""
    return extent[1] + 4096 * inodes


# The tar member kinds (type flags) an image root's archive holds, as the archives of the two
# good builds of both bases hold them (RESULT.md of unit B3b, round 3): regular files, folders,
# symbolic links, hard links, and character devices, these only under dev/ and only the nodes a
# root's /dev holds beneath the devices mount (the present base's cloud image ships these nine).
# Anything else (a block device, a fifo, a contiguous file, GNU's long names, a global header,
# another device) is refused.
MEMBER_KINDS = {b'0': 'file', b'\0': 'file', b'5': 'folder', b'2': 'symlink', b'1': 'hardlink', b'3': 'device'}
DEVICE_NODES = {b'dev/console': (5, 1), b'dev/full': (1, 7), b'dev/mapper/control': (10, 236),
                b'dev/null': (1, 3), b'dev/ptmx': (5, 2), b'dev/random': (1, 8), b'dev/tty': (5, 0),
                b'dev/urandom': (1, 9), b'dev/zero': (1, 5)}
# Linux's own bounds on a name: a component of 255 bytes, a path of 4095 bytes. A path deeper
# than 48 components is refused: four times the deepest path of the good builds' roots (12).
NAME_COMPONENT = 255
NAME_BYTES = 4095
NAME_DEPTH = 48
EXTENDED_HEADER = 1024 * 1024


def _tar_number(field):
    if field[:1] and field[0] & 0x80:
        if field[0] != 0x80:
            return -1
        return int.from_bytes(field[1:], 'big')
    text = field.split(b'\0', 1)[0].strip()
    if not text:
        return 0
    if not re.fullmatch(rb'[0-7]+', text):
        raise ValueError(f'a tar header number is not octal: {text[:20]!r}')
    return int(text, 8)


def _pax_records(data):
    records, at = {}, 0
    while at < len(data):
        space = data.find(b' ', at)
        if space < 0 or not data[at:space].isdigit():
            raise ValueError('an extended tar header record is malformed')
        length = int(data[at:space])
        record = data[at:at + length]
        if length < 5 or len(record) != length or not record.endswith(b'\n') or b'=' not in record:
            raise ValueError('an extended tar header record is malformed')
        key, _, value = record[space - at + 1:-1].partition(b'=')
        records[key.decode('ascii', 'replace')] = value
        at += length
    return records


def archive_members(archive, limit, deadline):
    """Each member of a guest's tar archive (POSIX pax, as archive.sh writes it), from its
    headers alone: (type flag, name, link name, size, device major, device minor). The data is read past, never kept; an
    extended header is held only up to EXTENDED_HEADER bytes; the stream is archive_chunks()'s."""
    reader = ExpandedReader(archive_chunks(archive, limit, deadline))

    def block(size=512):
        data = reader.read(size)
        if len(data) != size:
            raise ValueError('the archive ends inside a member')
        return data

    pending = {}
    while True:
        if time.monotonic() > deadline:
            raise Refused(f'archive {Path(archive).name}', 'its check went past its deadline')
        header = block()
        if header == b'\0' * 512:
            if block() != b'\0' * 512:
                raise ValueError('the archive has one end block, not two')
            while chunk := reader.read(1024 * 1024):
                if chunk.count(0) != len(chunk):
                    raise ValueError('the archive has data after its end')
            return
        if _tar_number(header[148:156]) != sum(header[:148]) + 8 * 32 + sum(header[156:]):
            raise ValueError('a tar header checksum is wrong')
        if header[257:263] != b'ustar\0':
            raise ValueError('a tar header is not a POSIX ustar header')
        kind = header[156:157]
        size = _tar_number(header[124:136])
        if size < 0:
            raise ValueError('a tar member size is negative')
        if kind == b'x':
            if size > EXTENDED_HEADER:
                raise ValueError(f'an extended tar header of {size} bytes is beyond its bound')
            pending = _pax_records(block((size + 511) // 512 * 512)[:size])
            continue
        name = pending.get('path')
        if name is None:
            prefix = header[345:500].split(b'\0', 1)[0]
            name = header[:100].split(b'\0', 1)[0]
            name = prefix + b'/' + name if prefix else name
        link = pending.get('linkpath', header[157:257].split(b'\0', 1)[0])
        if 'size' in pending:
            if not pending['size'].isdigit():
                raise ValueError('an extended tar header size is not a number')
            size = int(pending['size'])
        pending = {}
        yield kind, name, link, size, _tar_number(header[329:337]), _tar_number(header[337:345])
        skip = (size + 511) // 512 * 512 if kind in (b'0', b'\0', b'7') else 0
        while skip:
            data = reader.read(min(skip, 1024 * 1024))
            if not data:
                raise ValueError('the archive ends inside a member')
            skip -= len(data)


def _member_path(name):
    """A member's name as the path it makes in the root, and the reason it is refused, if it is."""
    if not name or b'\0' in name:
        return None, 'an empty name, or a name with a NUL byte'
    if any(byte < 0x20 or byte == 0x7f for byte in name):
        return None, 'a name with a control character'
    if name.startswith(b'/'):
        return None, 'an absolute name'
    parts = [part for part in name.split(b'/') if part not in (b'', b'.')]
    if b'..' in parts:
        return None, 'a name that climbs out of the root'
    if len(name) > NAME_BYTES or any(len(part) > NAME_COMPONENT for part in parts):
        return None, f'a name longer than {NAME_BYTES} bytes or with a component longer than {NAME_COMPONENT}'
    if len(parts) > NAME_DEPTH:
        return None, f'a name deeper than {NAME_DEPTH} components'
    return b'/'.join(parts), None


def _climbs_above(path, target):
    """Whether a relative link target, read from the link's own folder, climbs above the root
    at any point (no link of the good builds' roots does: their lowest point is the root)."""
    level = path.count(b'/')
    for part in target.split(b'/'):
        if part == b'..':
            level -= 1
            if level < 0:
                return True
        elif part not in (b'', b'.'):
            level += 1
    return False


def preflight_archive(archive, limit, deadline, inodes):
    """Every member of a guest's archive, checked from its headers BEFORE any program parses it:
    its name makes a path inside the root (not absolute, no '..', at most NAME_DEPTH components,
    NAME_COMPONENT and NAME_BYTES bytes, no control character); its kind is one MEMBER_KINDS
    names (a character device only as one of DEVICE_NODES); a symbolic link's target is 1 to 4095
    bytes without a control character and, if relative, does not climb above the root from the
    link's own folder (absolute targets and targets that climb but stay inside are what a root
    holds: inside the installed root they resolve within it, and no tool here follows them); a
    hard link names a regular file that is there when it comes (below folders that are still
    the folders it was made in); there are at most as many members as the file system has inodes (and as many
    hard links again); all of it within the archive's byte bound and the deadline. Returns what
    it saw: the counts by kind, the deepest and the longest path."""
    step('preflight_archive')
    # Every path the archive has made so far, as (kind, serial, the serials of the folders above
    # it when it was made): a later member of the same name replaces it (tar's own order). A path
    # is there NOW only while each folder above it is still the folder it was made in: a folder
    # replaced by anything else (or made again after that) has a new serial, so every path below
    # the old one is gone at once (the class, not one sequence), checked in the path's depth.
    # A member may only lie under folders that are there now; a hard link only names a regular
    # file that is there now.
    made = {b'': ('folder', 0, ())}
    serials = [0]

    def now(path):
        record = made.get(path)
        if record is None:
            return None
        parts = path.split(b'/') if path else []
        for depth in range(1, len(parts)):
            above = made.get(b'/'.join(parts[:depth]))
            if above is None or above[0] != 'folder' or above[1] != record[2][depth - 1]:
                return None
        return record[0]

    def new_serial():
        serials[0] += 1
        return serials[0]
    seen = {}
    count, links, deepest, longest = 0, 0, 0, 0
    for kind, name, link, _, major, minor in archive_members(archive, limit, deadline):
        what = MEMBER_KINDS.get(kind)
        printable = bounded.fold(name, 80)
        if what is None:
            raise ValueError(f'archive member {printable}: a kind (type {kind!r}) an image root does not hold')
        path, reason = _member_path(name)
        if reason:
            raise ValueError(f'archive member {printable}: {reason}')
        parts = path.split(b'/') if path else []
        ancestry = []
        for depth in range(1, len(parts)):
            folder = b'/'.join(parts[:depth])
            above = now(folder)
            if above is None and folder not in made or above is None and made[folder][0] == 'folder':
                # A folder tar makes on the way (never named, or named and gone with its own
                # parent): a new one, its old contents gone.
                made[folder] = ('folder', new_serial(), tuple(ancestry))
                above = 'folder'
            if above != 'folder':
                raise ValueError(f'archive member {printable}: it lies below a {above or "path that is not there"}, '
                                 'not a folder')
            ancestry.append(made[folder][1])
        if what == 'hardlink':
            target, reason = _member_path(link)
            if reason or now(target) != 'file':
                raise ValueError(f'archive member {printable}: a hard link to no regular file there now')
            links += 1
        else:
            count += 1
        if what == 'symlink' and (not link or len(link) > NAME_BYTES or
                                  any(byte < 0x20 or byte == 0x7f for byte in link)):
            raise ValueError(f'archive member {printable}: a symbolic link target that is empty, longer than '
                             f'{NAME_BYTES} bytes, or with a control character')
        if what == 'symlink' and not link.startswith(b'/') and _climbs_above(path, link):
            raise ValueError(f'archive member {printable}: a symbolic link whose target climbs above the root')
        kind_now = 'file' if what == 'hardlink' else what
        if not (kind_now == 'folder' and now(path) == 'folder'):
            # A folder named again keeps what it holds; anything else is a new path.
            made[path] = (kind_now, new_serial(), tuple(ancestry))
        if what == 'device' and DEVICE_NODES.get(path) != (major, minor):
            raise ValueError(f'archive member {printable}: a device ({major}:{minor}) that is not one of the nodes '
                             'a root holds under dev/')
        if count > inodes or links > inodes:
            raise ValueError(f'the archive holds more members than its file system has inodes ({inodes})')
        seen[what] = seen.get(what, 0) + 1
        deepest = max(deepest, path.count(b'/') + 1 if path else 0)
        longest = max(longest, len(path))
    return {'kinds': seen, 'deepest': deepest, 'longest': longest, 'members': count + links}


def restore_attributes(archive, image, created, limit, deadline):
    step('restore_attributes')
    value_file = image.with_name(image.name + '.attribute')
    modes = []
    fractional_mtimes = {}
    size = image.stat().st_size
    with tarfile.open(fileobj=ExpandedReader(archive_chunks(archive, limit, deadline)), mode='r|') as source:
        for member in source:
            name = member.name.removeprefix('./')
            stamped = member.pax_headers.get('mtime', '')
            match = re.fullmatch(r'([0-9]+)\.([0-9]{1,9})', stamped)
            if match and int(match[2]):
                path = '' if name in ('', '.') else name
                fractional_mtimes[path] = (int(match[1]),
                                           int(match[2].ljust(9, '0')) << 2)
            if member.mode & 0o7000:
                kind = (stat.S_IFDIR if member.isdir() else
                        stat.S_IFREG if member.isfile() or member.islnk() else
                        stat.S_IFLNK if member.issym() else 0)
                if not kind or not re.fullmatch(r'[A-Za-z0-9_./+@-]+', name):
                    raise ValueError('unsupported special-mode archive entry')
                modes.append(f'set_inode_field /{name} mode 0x{kind | member.mode:x}')
            for key, value in member.pax_headers.items():
                if not key.startswith('SCHILY.xattr.') or key.startswith('SCHILY.xattr.$LX'):
                    continue
                if not re.fullmatch(r'[A-Za-z0-9_./+@-]+', name) or '..' in name.split('/'):
                    raise ValueError('unsafe archive attribute path')
                attribute = key.removeprefix('SCHILY.xattr.')
                if not re.fullmatch(r'[A-Za-z0-9_.-]+', attribute):
                    raise ValueError('unsafe archive attribute')
                new_file(value_file, value.encode('utf-8', 'surrogateescape'), created)
                try:
                    done = program([E2FSPROGS / 'debugfs', '-w', '-R',
                                        f'ea_set -f {value_file} /{name} {attribute}', image],
                                       seconds=QUICK_SECONDS, file_size=size, check=False)
                finally:
                    created.remove(value_file)
                if done.returncode or b'error' in done.stderr.lower():
                    raise RuntimeError(f'debugfs: cannot restore an extended attribute: {bounded.fold(done.stderr)}')
    if modes:
        commands = image.with_name(image.name + '.modes')
        new_file(commands, ('\n'.join(modes) + '\n').encode(), created)
        try:
            program([E2FSPROGS / 'debugfs', '-w', '-f', commands, image],
                        seconds=WHOLE_SECONDS, file_size=size)
        finally:
            created.remove(commands)
    return fractional_mtimes


def restore_fractional_mtimes(image, times):
    step('restore_fractional_mtimes')
    if not times:
        return
    with tempfile.TemporaryDirectory(prefix='way-mtimes-', dir=image.parent) as temporary:
        work = Path(temporary)
        records = ext4_entries(image, work)
        by_inode = {}
        for name, timestamp in times.items():
            if name not in records:
                raise RuntimeError(f'archive mtime path missing from ext4: {name}')
            inode = records[name][0]
            if inode in by_inode and by_inode[inode] != timestamp:
                raise RuntimeError(f'conflicting hardlink mtimes at {name}')
            by_inode[inode] = timestamp
        commands = work / 'set-mtimes'
        commands.write_text(''.join(
            f'set_inode_field <{inode}> mtime_extra {extra}\n'
            for inode, (_, extra) in sorted(by_inode.items())))
        done = program([E2FSPROGS / 'debugfs', '-w', '-f', commands, image], seconds=WHOLE_SECONDS,
                           file_size=image.stat().st_size, check=False)
        if done.returncode or b'error' in done.stderr.lower():
            raise RuntimeError(f'debugfs: cannot restore the fractional times: {bounded.fold(done.stderr)}')


def rebuild(raw, extent, archive, image, epoch, fs_uuid, hash_seed, created):
    step('rebuild')
    inodes, label, reserved, blocks = source_geometry(raw, extent)
    # Every member of the guest's archive is checked from its headers before any program parses
    # the archive, within the same byte bound and a deadline of its own.
    limit = expansion_limit(extent, inodes)
    preflight_archive(archive, limit, time.monotonic() + WHOLE_SECONDS, inodes)
    sized_file(image, extent[1], created)
    size = extent[1]
    env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(epoch), SOURCE_DATE_EPOCH=str(epoch),
               TZ='UTC', LC_ALL='C.UTF-8', MKE2FS_CONFIG=str(E2FSPROGS_CONFIG))
    command = [E2FSPROGS / 'mke2fs', '-q', '-F', '-t', 'ext4', '-b', '4096', '-I', '256',
               '-N', str(inodes), '-m', str(round(100 * reserved / blocks)), '-L', label, '-U', fs_uuid,
               '-O', FEATURES,
               '-E', 'lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0',
               '-d', '-', image]
    # The archive is expanded here, within the partition's bounds, and fed to mke2fs.
    program(command, seconds=WHOLE_SECONDS, file_size=size, env=env,
                feed=archive_chunks(archive, limit, time.monotonic() + WHOLE_SECONDS))
    program([E2FSPROGS / 'tune2fs', '-r', str(reserved), image], seconds=QUICK_SECONDS,
                file_size=size, env=env)
    fractional_mtimes = restore_attributes(archive, image, created, limit, time.monotonic() + WHOLE_SECONDS)
    program([E2FSPROGS / 'debugfs', '-w', '-R', f'set_super_value hash_seed {hash_seed}', image],
                seconds=QUICK_SECONDS, file_size=size)
    checked = program([E2FSPROGS / 'e2fsck', '-fyD', image], seconds=WHOLE_SECONDS, file_size=size,
                          env=env, check=False)
    if checked.returncode not in (0, 1):
        raise RuntimeError(f'e2fsck: the rebuilt file system was not repaired: {bounded.fold(checked.stderr)}')
    restore_fractional_mtimes(image, fractional_mtimes)
    clamp_superblock(image, epoch)
    verified = program([E2FSPROGS / 'e2fsck', '-fn', image], seconds=WHOLE_SECONDS, file_size=size,
                           env=env, check=False)
    if verified.returncode != 0:
        raise RuntimeError(f'e2fsck: the rebuilt file system is not clean: {bounded.fold(verified.stderr)}')


def copy_sparse(source, target, start, length, destination=None):
    step('copy_sparse')
    if destination is None:
        destination = start
    with source.open('rb') as src, target.open('r+b') as dst:
        src.seek(start)
        for position in range(0, length, 1024 * 1024):
            data = src.read(min(1024 * 1024, length - position))
            if len(data) != min(1024 * 1024, length - position):
                raise ValueError('short raw disk read')
            if data.count(0) != len(data):
                dst.seek(destination + position)
                dst.write(data)


def normalize(raw, root_archive, boot_archive, output, epoch, outer, kernel, exclusions):
    """boot_archive '-': the disk has no boot partition (the Debian base's layout) and must not."""
    require_e2fsprogs()
    boot = boot_archive != '-'
    raw, root_archive = private(raw), private(root_archive)
    boot_archive = private(boot_archive) if boot else None
    patterns = load_excludes(private(exclusions))
    output = Path(output).absolute()
    if (output != output.parent.resolve(strict=True) / output.name or
            not output.is_relative_to(ROOT / 'local') or output.exists()):
        raise ValueError('output must be a new path under local/')
    layout = partitions(raw, boot)
    filesystems = ('root', 'boot') if boot else ('root',)
    parts = {name: output.with_name(output.name + '.' + name)
             for name in filesystems}
    esp = output.with_name(output.name + '.esp')
    created = Created()
    try:
        old_uuids = tuple(source_uuid(raw, layout[name]) for name in filesystems)
        for name, archive in (('root', root_archive), ('boot', boot_archive))[:len(filesystems)]:
            rebuild(raw, layout[name], archive, parts[name], epoch,
                    identity(outer, kernel, name + '-uuid'),
                    identity(outer, kernel, name + '-hash'), created)
            source_part = output.with_name(output.name + '.source-' + name)
            try:
                sized_file(source_part, layout[name][1], created)
                copy_sparse(raw, source_part, layout[name][0], layout[name][1], 0)
                step('compare_ext4')
                compare_ext4(source_part, parts[name], name, output.parent, patterns, epoch)
            finally:
                created.remove(source_part)
        sized_file(output, raw.stat().st_size, created)
        boundaries = sorted((start, start + length) for name, (start, length)
                            in layout.items() if name != 'esp')
        cursor = 0
        for start, end in boundaries:
            copy_sparse(raw, output, cursor, start - cursor)
            cursor = end
        copy_sparse(raw, output, cursor, raw.stat().st_size - cursor)
        for name, part in parts.items():
            copy_sparse(part, output, 0, layout[name][1], layout[name][0])
        new_uuids = tuple(identity(outer, kernel, name + '-uuid') for name in filesystems)
        canonicalize_fat(output, layout['esp'], epoch, outer, kernel)
        sized_file(esp, layout['esp'][1], created)
        copy_sparse(output, esp, layout['esp'][0], layout['esp'][1], 0)
        rewrite_uuid_references(output, layout, parts, esp, old_uuids, new_uuids)
        check_rewritten_filesystems(parts, esp, output, layout)
        # These checked partition copies are no longer needed for the final
        # whole-disk scan. Release their allocated blocks before conversion.
        for path in (*parts.values(), esp):
            created.remove(path)
        own_partition_table(output, outer, kernel, boot)
        reject_old_uuids(output, old_uuids, new_uuids)
        created.keep(output)
    finally:
        # What this call made and does not hand on; never a file that was there before it.
        created.remove_all()


def target_filesystems(raw, layout, outer, kernel):
    """A target disk (unit B3b: the root installed fresh onto an empty disk of the tracked layout)
    must carry this project's identifiers already: its table is the layout's, byte for byte, and
    its file systems were made with their final UUIDs and labels, so nothing is renamed or
    rewritten after the guest. Returns the layout's partitions by type."""
    step('target_filesystems')
    step('verify_table')
    verify_table(raw, layout, outer, kernel)
    places = layout_extents(layout)
    by_type = {part['type']: part for part in layout['partitions']}
    for name in ('root', 'boot'):
        found = source_uuid(raw, places[name]), source_geometry(raw, places[name])[1]
        wanted = identity(outer, kernel, by_type[name]['uuid']), by_type[name]['label']
        if found != wanted:
            raise ValueError(f'the target\'s {name} file system is {found[1]} {found[0]}, not {wanted[1]} '
                             f'{wanted[0]}: it was not made with its final identifier')
    with raw.open('rb') as stream:
        stream.seek(places['esp'][0])
        boot = stream.read(512)
    if boot[510:512] != b'\x55\xaa' or boot[82:90] != b'FAT32   ' or \
            boot[71:82] != by_type['esp']['label'].encode('ascii').ljust(11):
        raise ValueError(f'the target\'s EFI partition is not FAT32 labelled {by_type["esp"]["label"]}')
    return by_type


def normalize_target(raw, layout_file, root_archive, boot_archive, output, epoch, outer, kernel,
                     exclusions):
    """normalize for a target disk: the two ext4 file systems rebuilt from their archives and
    compared with the guest's, as normalize does; the loader's MBR code, the BIOS boot partition
    and the canonicalised EFI partition taken from the target; the table written by this project's
    writer (image/disklayout.py); every other byte zero. No identifier is rewritten: a target whose
    root does not already carry its final one is refused (target_filesystems)."""
    require_e2fsprogs()
    raw, root_archive, boot_archive = private(raw), private(root_archive), private(boot_archive)
    patterns = load_excludes(private(exclusions))
    output = Path(output).absolute()
    if (output != output.parent.resolve(strict=True) / output.name or
            not output.is_relative_to(ROOT / 'local') or output.exists()):
        raise ValueError('output must be a new path under local/')
    step('load_layout')
    layout = load_layout(layout_file)
    by_type = target_filesystems(raw, layout, outer, kernel)
    places = layout_extents(layout)
    parts = {name: output.with_name(output.name + '.' + name) for name in ('root', 'boot')}
    esp = output.with_name(output.name + '.esp')
    created = Created()
    try:
        for name, archive in (('root', root_archive), ('boot', boot_archive)):
            rebuild(raw, places[name], archive, parts[name], epoch,
                    identity(outer, kernel, by_type[name]['uuid']),
                    identity(outer, kernel, by_type[name]['seed']), created)
            source_part = output.with_name(output.name + '.source-' + name)
            try:
                sized_file(source_part, places[name][1], created)
                copy_sparse(raw, source_part, places[name][0], places[name][1], 0)
                step('compare_ext4')
                compare_ext4(source_part, parts[name], name, output.parent, patterns, epoch)
            finally:
                created.remove(source_part)
        sized_file(output, layout['disk'], created)
        # Of the target itself only the loader's MBR code (bytes 0-439), the BIOS boot partition
        # (GRUB's core) and the EFI partition: no gap and no table byte of the guest's.
        with raw.open('rb') as source, output.open('r+b') as target:
            target.write(source.read(440))
        for name in ('bios', 'esp'):
            copy_sparse(raw, output, *places[name])
        for name, part in parts.items():
            copy_sparse(part, output, 0, places[name][1], places[name][0])
        step('write_table')
        write_table(output, layout, outer, kernel)
        canonicalize_fat(output, places['esp'], epoch, outer, kernel, by_type['esp']['uuid'])
        sized_file(esp, places['esp'][1], created)
        copy_sparse(output, esp, places['esp'][0], places['esp'][1], 0)
        check_rewritten_filesystems(parts, esp, output, places)
        for path in (*parts.values(), esp):
            created.remove(path)
        target_filesystems(output, layout, outer, kernel)
        print(f'way-image: target disk normalised to the layout {layout_file}')
        created.keep(output)
    finally:
        # What this call made and does not hand on; never a file that was there before it.
        created.remove_all()


def scan_target(raw, layout_file, outer, kernel, old_uuids):
    """The raw-sector scan of a target disk: its table and identifiers are the layout's, and none
    of the builder's identifiers (its file systems' UUIDs, its root partition's id) is in it."""
    step('load_layout')
    layout = load_layout(layout_file)
    by_type = target_filesystems(raw, layout, outer, kernel)
    reject_old_uuids(raw, old_uuids, tuple(identity(outer, kernel, by_type[name]['uuid'])
                                           for name in ('root', 'boot')))
    print(f'way-image: target scan PASS old_identifiers={len(old_uuids)}')


def guest_disk(raw, record):
    """The finished disk is, byte for byte, the one the builder guest left (its record, made
    before it powered off: 'sha256 <64 hex> size <bytes>'): nothing of it, its partition table or
    its file systems' identifiers among it, was written on the build machine after that."""
    raw = private(raw)
    text = Path(record).read_bytes()[:200].decode('ascii', 'replace')
    match = re.fullmatch(r'sha256 ([0-9a-f]{64}) size ([0-9]{1,15})\n', text)
    if not match:
        raise ValueError('the guest\'s record of its disk is not one line "sha256 <hex> size <bytes>"')
    if raw.stat().st_size != int(match[2]):
        raise ValueError(f'the disk is {raw.stat().st_size} bytes, the guest left {match[2]}')
    digest = hashlib.sha256()
    with raw.open('rb') as stream:
        while block := stream.read(4 * 1024 * 1024):
            digest.update(block)
    if digest.hexdigest() != match[1]:
        raise ValueError('the disk is not the one the guest left: its bytes were changed after the guest powered off')
    print(f'way-image: the disk is the one the builder guest left (sha256 {match[1][:16]}...)')


def read_small(path, limit):
    """A small regular file's bytes, read on one descriptor that follows no link, at most limit."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f'{path} is not a regular file')
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ValueError(f'{path} is larger than {limit} bytes')
    return data


def console_qcow2(console, name):
    """The guest console's one line for the shipped qcow2 NAME (tools/guest-qemu-img.sh ship), as
    (sha256, qemu-utils version): the console reaches this machine apart from the results disk."""
    data = read_small(console, 256 * 1024 * 1024).decode('utf-8', 'replace').replace('\r', '')
    lines = [line for line in data.split('\n')
             if line.startswith(f'WAY-QCOW2 shipped qcow2 made in the guest: {name} ')]
    if len(lines) != 1:
        raise ValueError(f'the guest console has {len(lines)} lines for the shipped qcow2 {name}, not one')
    match = re.fullmatch(r'WAY-QCOW2 shipped qcow2 made in the guest: \S+ sha256 ([0-9a-f]{64}) '
                         r'qemu-utils ([0-9A-Za-z.+:~-]{1,80}) seconds=[0-9]{1,9}', lines[0])
    if not match:
        raise ValueError(f'the guest console\'s line for the shipped qcow2 {name} is malformed')
    return match[1], match[2]


def guest_qcow2(qcow2, record, pinned, target, console):
    """The shipped qcow2 is the builder guest's own (tools/guest-qemu-img.sh ship): its record
    ('sha256 <64 hex> size <bytes> qemu-utils <version>') names its bytes and the pinned qemu-utils
    (the staged version file) that wrote it, and the guest console (CONSOLE) said the same in its
    one line for it, so that a record and a qcow2 written here alone do not pass. It is put at TARGET (a new path under local/) without
    replacing anything there, and judged on one descriptor of its inode; nothing of it is written on
    the build machine. Refused, nothing is left at TARGET and the guest's file stays where it was."""
    qcow2 = private(qcow2)
    target = Path(target).absolute()
    if (target != target.parent.resolve(strict=True) / target.name or
            not target.is_relative_to(ROOT / 'local')):
        raise ValueError('the shipped qcow2 must go to a new path under local/')
    text = read_small(record, 300).decode('ascii', 'replace')
    match = re.fullmatch(r'sha256 ([0-9a-f]{64}) size ([0-9]{1,15}) qemu-utils ([0-9A-Za-z.+:~-]{1,80})\n', text)
    if not match:
        raise ValueError('the guest\'s record of its qcow2 is not one line "sha256 <hex> size <bytes> qemu-utils <version>"')
    want = read_small(pinned, 100).decode('ascii', 'replace').strip()
    if not re.fullmatch(r'[0-9A-Za-z.+:~-]{1,80}', want):
        raise ValueError('the pinned qemu-utils version is not a version')
    if match[3] != want:
        raise ValueError(f'the guest wrote the qcow2 with qemu-utils {match[3]}, not the pinned {want}')
    if console_qcow2(console, Path(qcow2).name) != (match[1], match[3]):
        raise ValueError('the guest console\'s line for the qcow2 does not name the record\'s digest and version')
    fd = os.open(qcow2, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    linked = False
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise ValueError('the guest\'s qcow2 is not a private regular file')
        same = lambda info: (info.st_dev, info.st_ino) == (opened.st_dev, opened.st_ino)  # noqa: E731
        try:
            os.link(qcow2, target, follow_symlinks=False)  # never replaces: an existing name is refused
        except FileExistsError:
            raise ValueError(f'{target} exists already')
        except OSError as error:
            raise ValueError(f'the guest\'s qcow2 could not be linked into place: {error.strerror}')
        linked = True
        if not same(os.lstat(target)) or not same(os.lstat(qcow2)):
            raise ValueError('the guest\'s qcow2 was replaced while it was moved')
        if opened.st_size != int(match[2]):
            raise ValueError(f'the qcow2 is {opened.st_size} bytes, the guest wrote {match[2]}')
        digest = hashlib.sha256()
        os.lseek(fd, 0, os.SEEK_SET)
        while block := os.read(fd, 4 * 1024 * 1024):
            digest.update(block)
        if digest.hexdigest() != match[1]:
            raise ValueError('the qcow2 is not the one the guest wrote: its bytes changed after the guest')
        os.unlink(qcow2)
        after = os.fstat(fd)
        if after.st_nlink != 1 or after.st_size != opened.st_size or not same(os.lstat(target)):
            raise ValueError('the shipped qcow2 has another name or another size after the move')
        linked = False
    finally:
        if linked:
            # Refused: the target goes if it is still this inode; the guest's file stays.
            try:
                if (lambda info: (info.st_dev, info.st_ino) == (opened.st_dev, opened.st_ino))(os.lstat(target)):
                    os.unlink(target)
            except OSError:
                pass
        os.close(fd)
    print(f'way-image: the shipped qcow2 is the one the builder guest wrote (sha256 {match[1][:16]}..., qemu-utils {want})')


class Usage(Exception):
    """A command line this tool does not take."""


def core_limit():
    """This process parses a guest's bytes itself, and every program it starts inherits its
    limits: a core limit of exactly 1 byte, or nothing runs."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, bounded.CORE_LIMIT)
    except (ValueError, OSError) as error:
        raise RuntimeError(f'the core limit of 1 byte cannot be set: {error}') from error
    if resource.getrlimit(resource.RLIMIT_CORE) != bounded.CORE_LIMIT:
        raise RuntimeError('the core limit of 1 byte did not hold')


def main(argv):
    core_limit()
    # WL_BOUNDED_USAGE=<file under local/>: one line per command, the time, peak memory and output
    # of each program it ran (how the bounds above are measured; nothing else reads it).
    usage_file = os.environ.get('WL_BOUNDED_USAGE')
    if usage_file:
        usage_file = Path(usage_file).absolute()
        if not usage_file.parent.resolve(strict=True).is_relative_to(ROOT / 'local'):
            raise RuntimeError('WL_BOUNDED_USAGE must name a file under local/')
        bounded.track()
    if len(argv) > 1 and argv[1] in ('normalize', 'normalize-target'):
        # Let normalize's finally remove what it made on TERM.
        signal.signal(signal.SIGTERM, lambda _sig, _frame: sys.exit(143))
    if len(argv) == 4 and argv[1] == 'identities':
        for key in ('root_uuid', 'boot_uuid'):
            print(f'{key}={identity(argv[2], argv[3], key.replace("_", "-"))}')
    elif len(argv) == 2 and argv[1] == 'features':
        # The ext4 features the builder guest's mke2fs is given (image/build.sh stages them as
        # mke2fs.features; image/debian/builder.sh reads them), the same this normaliser checks.
        print(FEATURES)
    elif len(argv) == 10 and argv[1] == 'normalize':
        normalize(*argv[2:6], int(argv[6]), argv[7], argv[8], argv[9])
    elif len(argv) == 11 and argv[1] == 'normalize-target':
        normalize_target(argv[2], argv[3], argv[4], argv[5], argv[6], int(argv[7]),
                         argv[8], argv[9], argv[10])
    elif len(argv) == 7 and argv[1] == 'guest-qcow2':
        guest_qcow2(argv[2], argv[3], argv[4], argv[5], argv[6])
    elif len(argv) == 4 and argv[1] == 'guest-disk':
        guest_disk(argv[2], argv[3])
    elif len(argv) >= 7 and argv[1] == 'scan-target':
        scan_target(private(argv[2]), argv[3], argv[4], argv[5], tuple(argv[6:]))
    elif len(argv) == 6 and argv[1] == 'fat':
        raw = private(argv[2])
        canonicalize_fat(raw, partitions(raw)['esp'], int(argv[3]),
                         argv[4], argv[5])
    elif len(argv) == 5 and argv[1] == 'name-partitions':
        own_partition_table(private(argv[2]), argv[3], argv[4])
    elif len(argv) == 3 and argv[1] == 'uuids':
        raw = private(argv[2])
        layout = partitions(raw)
        print(source_uuid(raw, layout['root']), source_uuid(raw, layout['boot']))
    elif len(argv) == 4 and argv[1] == 'uuids' and argv[3] == '--no-boot':
        # The Debian base's layout: the root file system's UUID, and '-' for the boot partition
        # it does not have (and must not: partitions refuses one).
        raw = private(argv[2])
        layout = partitions(raw, boot=False)
        print(source_uuid(raw, layout['root']), '-')
    elif len(argv) == 4 and argv[1] == 'convert-raw':
        convert_raw(argv[2], argv[3])
    elif len(argv) == 7 and argv[1] == 'scan':
        reject_old_uuids(private(argv[2]), (argv[3], argv[4]),
                         (identity(argv[5], argv[6], 'root-uuid'),
                          identity(argv[5], argv[6], 'boot-uuid')))
    elif len(argv) == 5 and argv[1] == 'scan-expanded':
        # '-' for the boot file system's: the Debian base's layout has none.
        scan_expanded_uuids(argv[2], tuple(value for value in argv[3:5] if value != '-'))
    else:
        raise Usage('usage: reproducible.py identities OUTER KERNEL | features | convert-raw QCOW2 RAW | guest-qcow2 QCOW2 RECORD PINNED TARGET CONSOLE | normalize RAW ROOT_TAR BOOT_TAR|- OUTPUT EPOCH OUTER KERNEL STAGED_EXCLUDES | normalize-target RAW LAYOUT ROOT_TAR BOOT_TAR OUTPUT EPOCH OUTER KERNEL STAGED_EXCLUDES | fat RAW EPOCH OUTER KERNEL | uuids RAW [--no-boot] | scan RAW OLD_ROOT OLD_BOOT OUTER KERNEL | scan-target RAW LAYOUT OUTER KERNEL OLD_ID... | scan-expanded QCOW2 OLD_ROOT OLD_BOOT|-')
    if usage_file:
        with usage_file.open('a') as record:
            record.write(json.dumps({'command': argv[1], 'programs': bounded.usage()}, sort_keys=True) + '\n')
    return 0


def cli(argv=None):
    """The one top-level handler of this tool: whatever fails inside it (a program the helper
    refused, a check of its own, an exception nobody foresaw) ends in exactly one line on the
    error stream, 'reproducible.py: refused: [<program>: ]<reason>', folded, cleaned of control
    bytes and bounded in length, and status 1 (2 for a command line it does not take)."""
    argv = sys.argv if argv is None else argv
    try:
        return main(argv)
    except Usage as error:
        print(f'reproducible.py: {bounded.fold(error, 1200)}', file=sys.stderr)
        return 2
    except Refused as error:
        print(f'reproducible.py: refused: {bounded.fold(error, 400)}', file=sys.stderr)
    except (OSError, RuntimeError, ValueError) as error:
        print(f'reproducible.py: refused: {bounded.fold(error, 400)}', file=sys.stderr)
    except Exception as error:  # pylint: disable=broad-except
        print(f'reproducible.py: refused: unexpected {type(error).__name__}: {bounded.fold(error, 300)}',
              file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(cli())
