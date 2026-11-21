#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The target disk's partition layout and this project's own GPT writer.

    python3 -I disklayout.py check <layout>
    python3 -I disklayout.py write <disk> <layout> <outer commit> <kernel commit>
    python3 -I disklayout.py verify <disk> <layout> <outer commit> <kernel commit>

A layout file (image/debian/layout) names the disk's size and every partition: its table entry,
type, place, size, file system, label and the keys its identifiers are derived from. It is read
strictly: an unknown line, field or value is an error, and so is a layout whose partitions
overlap, leave the disk, are not aligned, or are not exactly the four of this project's image
(root, boot, BIOS boot, EFI system partition).

The writer makes the protective MBR's partition record and both copies of the GPT from the
layout alone; every identifier is derived from the two commits being built (identity()), so two
builds of the same commits write the same bytes. It writes nothing else: the MBR's boot code
(bytes 0 to 439, the loader's) and the partitions' contents stay as they are. No external
partitioning tool takes part. verify compares a disk's table with what the writer would write,
byte for byte.

Standard library only: image/reproducible.py uses it on the build machine, and a builder guest
can run it on its target drive.
"""
import hashlib
import os
from pathlib import Path
import re
import struct
import sys
import uuid
import zlib

SECTOR = 512
MIB = 1024 * 1024
ENTRY_COUNT = 128
ENTRY_SIZE = 128
# The table's sectors at each end of the disk: header and entries (LBA 1-33; the last 33).
TABLE_SECTORS = 1 + ENTRY_COUNT * ENTRY_SIZE // SECTOR
ROOT_TYPE = uuid.UUID('4f68bce3-e8cd-4db1-96e7-fbcaf984b709')
BOOT_TYPE = uuid.UUID('bc13c2ff-59e6-4262-a352-b275fd6f7172')
ESP_TYPE = uuid.UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
BIOS_TYPE = uuid.UUID('21686148-6449-6e6f-744e-656564454649')
TYPES = {'root': ROOT_TYPE, 'boot': BOOT_TYPE, 'bios': BIOS_TYPE, 'esp': ESP_TYPE}
# This project's names for the four partitions of the image.
PARTITION_NAMES = {ROOT_TYPE: 'waylinux-root', BOOT_TYPE: 'waylinux-boot',
                   BIOS_TYPE: 'waylinux-bios', ESP_TYPE: 'waylinux-efi'}
FILE_SYSTEMS = {'root': 'ext4', 'boot': 'ext4', 'bios': 'none', 'esp': 'fat32'}
LAYOUT_FIELDS = ('version', 'disk', 'align', 'guid')
PARTITION_FIELDS = ('entry', 'type', 'start', 'size', 'fs', 'name', 'label', 'uuid', 'seed')
KEY = re.compile(r'[a-z][a-z0-9-]{0,62}')
SIZE = re.compile(r'([1-9][0-9]{0,6})(MiB|GiB)')


class LayoutError(ValueError):
    """A layout file, or a disk measured against one, that this project does not accept."""


def identity(outer, kernel, label):
    value = hashlib.sha256(f'waylinux-image-v1:{outer}:{kernel}:{label}'.encode()).digest()
    return str(uuid.UUID(bytes=value[:16], version=5))


def volume_id(outer, kernel, label):
    """A FAT volume id (four bytes), derived as the EFI partition's always was ('efi-volume')."""
    return hashlib.sha256(f'waylinux-image-v1:{outer}:{kernel}:{label}'.encode()).digest()[:4]


def _size(text, where):
    match = SIZE.fullmatch(text)
    if not match:
        raise LayoutError(f'{where}: {text!r} is not a size in MiB or GiB')
    return int(match[1]) * (MIB if match[2] == 'MiB' else 1024 * MIB)


def _fields(words, allowed, where):
    values = {}
    for word in words:
        key, sep, value = word.partition('=')
        if not sep or not value:
            raise LayoutError(f'{where}: {word!r} is not a field=value')
        if key not in allowed:
            raise LayoutError(f'{where}: unknown field {key!r}')
        if key in values:
            raise LayoutError(f'{where}: field {key!r} given twice')
        values[key] = value
    missing = [key for key in allowed if key not in values]
    if missing:
        raise LayoutError(f'{where}: missing field {missing[0]!r}')
    return values


def parse(text):
    """The layout of a layout file's text: {'disk', 'align', 'guid', 'partitions'}, each
    partition {'entry', 'type', 'first', 'last' (sectors), 'fs', 'name', 'label', 'uuid',
    'seed'}, in the order of their place on the disk."""
    head = None
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        words = line.split()
        if not words or words[0].startswith('#'):
            continue
        where = f'line {number}'
        if words[0] == 'layout':
            if head is not None or rows:
                raise LayoutError(f'{where}: the layout line must come first, once')
            head = _fields(words[1:], LAYOUT_FIELDS, where)
        elif words[0] == 'partition':
            if head is None:
                raise LayoutError(f'{where}: a partition before the layout line')
            rows.append((where, _fields(words[1:], PARTITION_FIELDS, where)))
        else:
            raise LayoutError(f'{where}: unknown line {words[0]!r}')
    if head is None:
        raise LayoutError('no layout line')
    if head['version'] != '1':
        raise LayoutError(f'layout version {head["version"]!r}, not 1')
    disk, align = _size(head['disk'], 'disk'), _size(head['align'], 'align')
    if disk % align or disk < 64 * MIB or disk > 2048 * 1024 * MIB:
        raise LayoutError('the disk size is not a whole number of alignments between 64 MiB and 2 TiB')
    if not KEY.fullmatch(head['guid']):
        raise LayoutError(f'invalid disk identity key {head["guid"]!r}')
    # The keys the writer derives the partitions' own identifiers from: no other key may be one
    # of them, or two identifiers of the disk would be the same.
    generated = {'partition-' + name for name in PARTITION_NAMES.values()}
    if head['guid'] in generated:
        raise LayoutError(f'the disk identity key {head["guid"]!r} is the key of a partition\'s identifier')
    sectors = disk // SECTOR
    # The first and last sectors a partition may use, on alignment boundaries.
    lowest, highest = align, (sectors - TABLE_SECTORS) * SECTOR // align * align
    parts, seen = [], {}
    rest = None
    for where, row in rows:
        kind = row['type']
        if kind not in TYPES:
            raise LayoutError(f'{where}: unknown type {kind!r}')
        if row['fs'] != FILE_SYSTEMS[kind]:
            raise LayoutError(f'{where}: a {kind} partition has the file system {FILE_SYSTEMS[kind]}, not {row["fs"]!r}')
        if row['name'] != PARTITION_NAMES[TYPES[kind]]:
            raise LayoutError(f'{where}: a {kind} partition is named {PARTITION_NAMES[TYPES[kind]]}, not {row["name"]!r}')
        if not row['entry'].isdigit() or not 1 <= int(row['entry']) <= ENTRY_COUNT or row['entry'] != str(int(row['entry'])):
            raise LayoutError(f'{where}: invalid table entry {row["entry"]!r}')
        label, fs = row['label'], row['fs']
        if fs == 'ext4' and not re.fullmatch(r'[a-z0-9-]{1,16}', label) or \
                fs == 'fat32' and not re.fullmatch(r'[A-Z0-9-]{1,11}', label) or \
                fs == 'none' and label != 'none':
            raise LayoutError(f'{where}: invalid {fs} label {label!r}')
        for field in ('uuid', 'seed'):
            needed = fs == 'ext4' or (field == 'uuid' and fs == 'fat32')
            if needed and not KEY.fullmatch(row[field]) or not needed and row[field] != 'none':
                raise LayoutError(f'{where}: invalid {field} key {row[field]!r} for a {fs} partition')
        for field in ('type', 'entry', 'name', 'label', 'uuid', 'seed'):
            value = row[field]
            if value == 'none':
                continue
            if (field, value) in seen or (field in ('uuid', 'seed') and value in (head['guid'], *generated)):
                raise LayoutError(f'{where}: {field} {value!r} is used twice')
            seen[field, value] = where
            if field in ('uuid', 'seed'):
                seen['uuid', value] = seen['seed', value] = where
        start = _size(row['start'], f'{where} start')
        if row['size'] == 'rest':
            if rest is not None:
                raise LayoutError(f'{where}: only one partition takes the rest of the disk')
            rest = where
            end = highest
        else:
            end = start + _size(row['size'], f'{where} size')
        if start % align or end % align:
            raise LayoutError(f'{where}: not aligned to {head["align"]}')
        if start < lowest or end > highest or end <= start:
            raise LayoutError(f'{where}: outside the disk\'s usable sectors')
        parts.append({'entry': int(row['entry']), 'type': kind, 'first': start // SECTOR,
                      'last': end // SECTOR - 1, 'fs': fs, 'name': row['name'], 'label': label,
                      'uuid': row['uuid'], 'seed': row['seed'], 'where': where})
    if sorted(part['type'] for part in parts) != sorted(TYPES):
        raise LayoutError('the layout must have exactly one root, boot, bios and esp partition')
    parts.sort(key=lambda part: part['first'])
    for left, right in zip(parts, parts[1:]):
        if right['first'] <= left['last']:
            raise LayoutError(f'{right["where"]}: overlaps the partition of {left["where"]}')
    for part in parts:
        del part['where']
    return {'disk': disk, 'align': align, 'guid': head['guid'], 'partitions': parts}


def load(path):
    return parse(Path(path).read_text())


def extents(layout):
    """Partition type -> (byte offset, byte length)."""
    return {part['type']: (part['first'] * SECTOR, (part['last'] + 1 - part['first']) * SECTOR)
            for part in layout['partitions']}


def table(layout, outer, kernel):
    """The bytes of the protective MBR's record area (446-511), the primary header and entries
    (LBA 1-33) and the backup entries and header (the last 33 sectors) the writer writes."""
    sectors = layout['disk'] // SECTOR
    entries = bytearray(ENTRY_COUNT * ENTRY_SIZE)
    for part in layout['partitions']:
        at = (part['entry'] - 1) * ENTRY_SIZE
        entries[at:at + 16] = TYPES[part['type']].bytes_le
        entries[at + 16:at + 32] = uuid.UUID(identity(outer, kernel, 'partition-' + part['name'])).bytes_le
        struct.pack_into('<QQQ', entries, at + 32, part['first'], part['last'], 0)
        entries[at + 56:at + 128] = part['name'].encode('utf-16le').ljust(72, b'\0')
    entries_crc = zlib.crc32(entries)
    disk_guid = uuid.UUID(identity(outer, kernel, layout['guid'])).bytes_le

    def header(mine, other, entries_lba):
        block = bytearray(SECTOR)
        block[:8] = b'EFI PART'
        struct.pack_into('<IIII', block, 8, 0x10000, 92, 0, 0)
        struct.pack_into('<QQQQ', block, 24, mine, other, TABLE_SECTORS + 1, sectors - TABLE_SECTORS - 1)
        block[56:72] = disk_guid
        struct.pack_into('<QIII', block, 72, entries_lba, ENTRY_COUNT, ENTRY_SIZE, entries_crc)
        struct.pack_into('<I', block, 16, zlib.crc32(block[:92]))
        return bytes(block)

    record = bytearray(66)
    # One protective record: from LBA 1 over the whole disk (or as much as 32 bits can say).
    record[0:16] = bytes((0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff)) + struct.pack('<II', 1, min(sectors - 1, 0xffffffff))
    record[64:66] = b'\x55\xaa'
    primary = header(1, sectors - 1, 2) + bytes(entries)
    backup = bytes(entries) + header(sectors - 1, 1, sectors - TABLE_SECTORS)
    return bytes(record), primary, backup


def _disk_size(stream):
    size = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    return size


def write(path, layout, outer, kernel):
    """Write the table of the layout onto a disk file or device of exactly its size."""
    record, primary, backup = table(layout, outer, kernel)
    with open(path, 'r+b') as disk:
        if _disk_size(disk) != layout['disk']:
            raise LayoutError(f'the disk is {_disk_size(disk)} bytes, the layout {layout["disk"]}')
        disk.seek(440)
        # The disk signature and its reserved bytes: none (the loader's code before them stays).
        disk.write(b'\0' * 6 + record)
        disk.seek(SECTOR)
        disk.write(primary)
        disk.seek(layout['disk'] - len(backup))
        disk.write(backup)
        disk.flush()
        os.fsync(disk.fileno())


def verify(path, layout, outer, kernel):
    """Fail unless the disk's table is byte for byte what write() makes of the layout."""
    record, primary, backup = table(layout, outer, kernel)
    with open(path, 'rb') as disk:
        if _disk_size(disk) != layout['disk']:
            raise LayoutError(f'the disk is {_disk_size(disk)} bytes, the layout {layout["disk"]}')
        disk.seek(440)
        if disk.read(72) != b'\0' * 6 + record:
            raise LayoutError('the protective MBR is not the layout\'s')
        if disk.read(len(primary)) != primary:
            raise LayoutError('the primary GPT is not the layout\'s')
        disk.seek(layout['disk'] - len(backup))
        if disk.read(len(backup)) != backup:
            raise LayoutError('the backup GPT is not the layout\'s')


def main(argv):
    try:
        if len(argv) == 2 and argv[0] == 'check':
            layout = load(argv[1])
            for part in layout['partitions']:
                print(f'{part["entry"]} {part["type"]} {part["name"]} first={part["first"]} '
                      f'last={part["last"]} mib={(part["last"] + 1 - part["first"]) * SECTOR // MIB} '
                      f'fs={part["fs"]} label={part["label"]}')
        elif len(argv) == 5 and argv[0] in ('write', 'verify'):
            layout = load(argv[2])
            (write if argv[0] == 'write' else verify)(argv[1], layout, argv[3], argv[4])
            print(f'disklayout: {argv[0]} PASS')
        else:
            print('usage: disklayout.py check LAYOUT | write|verify DISK LAYOUT OUTER KERNEL', file=sys.stderr)
            return 2
    except (LayoutError, OSError, ValueError) as error:
        print(f'disklayout: refused: {_line(error)}', file=sys.stderr)
        return 1
    except Exception as error:  # pylint: disable=broad-except
        # The one top-level handler: nothing but one line, whatever failed.
        print(f'disklayout: refused: unexpected {type(error).__name__}: {_line(error)}', file=sys.stderr)
        return 1
    return 0


def _line(error, limit=300):
    """An error's text as one line without control characters, at most limit characters."""
    text = ' '.join(''.join(char if char.isprintable() else ' ' for char in str(error)).split())
    return text if len(text) <= limit else text[:limit - 3] + '...'


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
