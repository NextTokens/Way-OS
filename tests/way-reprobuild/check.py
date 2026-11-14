#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject build-machine identifiers in deliverable binaries and disk contents."""
import getpass
import gzip
import io
import json
import mmap
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCRATCH = ROOT / 'local/tmp/way-reprobuild'
MAX_PARTITION_SIZE = 16 * 1024 ** 3
MAX_PARTITION_WRITTEN = 8 * 1024 ** 3
MAX_ARTIFACT_FILE = 256 * 1024 ** 2
MAX_DIRECTORY_OUTPUT = 2 * 1024 ** 2
MAX_INODE_STAT_OUTPUT = 1024 ** 2
MAX_EXPANDED_OBJECT = 256 * 1024 ** 2
MAX_EXPANDED_RUN = 2 * 1024 ** 3
ZERO_BLOCK = b'\0' * (64 * 1024)


def scratch_dir():
    path = Path(os.environ.get('TMPDIR', DEFAULT_SCRATCH)).resolve()
    if not path.is_relative_to((ROOT / 'local/tmp').resolve()):
        raise RuntimeError('TMPDIR must stay under local/tmp')
    path.mkdir(parents=True, exist_ok=True)
    return path


def check_disk_space(path):
    usage = shutil.disk_usage(path)
    if usage.used * 100 >= usage.total * 85:
        raise RuntimeError('drive is at or above 85% full')


def needles():
    script_root = Path(__file__).absolute().parents[2]
    kernel_source = Path(os.environ.get('WL_KERNEL_SRC',
                                        script_root / 'linux'))
    paths = {str(path) for base in (script_root, kernel_source)
             for path in (base.absolute(), base.resolve())}
    values = [('project path', path) for path in sorted(paths)]
    values += [('home path', str(Path.home())),
               ('user name', getpass.getuser()),
               ('host name', socket.gethostname())]
    return [(label, value.encode(encoding), encoding) for label, value in values
            for encoding in ('utf-8', 'utf-16le') if value]


def name_char(data, offset, encoding):
    # A package author whose longer name contains the builder's login is not
    # the builder's identity; require boundaries around the complete login.
    if encoding == 'utf-16le':
        if offset < 0 or offset + 1 >= len(data) or data[offset + 1] != 0:
            return False
    elif offset < 0 or offset >= len(data):
        return False
    byte = data[offset]
    return 48 <= byte <= 57 or 65 <= byte <= 90 or 97 <= byte <= 122 or byte in (45, 95)


def hits(chunks, patterns):
    longest = max(len(pattern) for _, pattern, _ in patterns)
    tail = b''
    found = {}
    base = 0

    def scan(data, data_start, eof):
        for label, pattern, encoding in patterns:
            if label in found:
                continue
            offset = data.find(pattern)
            while offset >= 0:
                end = offset + len(pattern)
                unit = 2 if encoding == 'utf-16le' else 1
                if label != 'user name' or (
                    not name_char(data, offset - unit, encoding)
                    and (eof or end + unit <= len(data))
                    and not name_char(data, end, encoding)
                ):
                    found[label] = data_start + offset
                    break
                offset = data.find(pattern, offset + 1)

    for chunk in chunks:
        data = tail + chunk
        scan(data, base - len(tail), False)
        tail = data[-longest - 2:]
        base += len(chunk)
    scan(tail, base - len(tail), True)
    return found


def file_chunks(path):
    with path.open('rb') as stream:
        while chunk := stream.read(4 * 1024 * 1024):
            yield chunk


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise RuntimeError('NBD server closed the connection')
        data.extend(part)
    return bytes(data)


def nbd_chunks(image, scratch, start=0, stop=None):
    """Read a qcow2 disk via an ordinary user process and private UNIX socket."""
    with tempfile.TemporaryDirectory(prefix='nbd-', dir=scratch) as temporary:
        endpoint = str(Path(temporary) / 'disk.sock')
        with (Path(temporary) / 'server.log').open('wb') as log:
            server = subprocess.Popen(
                ['qemu-nbd', '-f', 'qcow2', '-r', '-k', endpoint, str(image)],
                stdout=log, stderr=subprocess.STDOUT)
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    for _ in range(100):
                        try:
                            client.connect(endpoint)
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            if server.poll() is not None:
                                raise RuntimeError('NBD server failed to start')
                            time.sleep(0.05)
                    else:
                        raise RuntimeError('NBD server did not open its socket')
                    magic, option_magic, flags = struct.unpack('>QQH', receive(client, 18))
                    if magic != 0x4e42444d41474943 or option_magic != 0x49484156454f5054 or not flags & 1:
                        raise RuntimeError('unexpected NBD handshake')
                    client.sendall(struct.pack('>I', 1))  # Fixed newstyle, with padding.
                    client.sendall(struct.pack('>QII', option_magic, 1, 0))
                    size, _ = struct.unpack('>QH', receive(client, 10))
                    receive(client, 124)
                    end = size if stop is None else min(size, stop)
                    for offset in range(start, end, 4 * 1024 * 1024):
                        length = min(4 * 1024 * 1024, end - offset)
                        client.sendall(struct.pack('>IHHQQI', 0x25609513, 0, 0, offset, offset, length))
                        reply_magic, error, handle = struct.unpack('>IIQ', receive(client, 16))
                        if reply_magic != 0x67446698 or error or handle != offset:
                            raise RuntimeError(f'NBD read failed at sector {offset // 512}')
                        yield receive(client, length)
            finally:
                if server.poll() is None:
                    server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def required(path):
    if not path.is_file():
        raise RuntimeError(f'missing required artifact: {path}')
    return path


def embedded_config(vmlinux):
    """Read the compressed IKCONFIG payload, which a byte scan cannot see."""
    with vmlinux.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        start = data.find(b'IKCFG_ST\x1f\x8b')
        if start < 0:
            raise RuntimeError('uncompressed kernel has no embedded configuration')
        end = data.find(b'IKCFG_ED', start + 8)
        if end < 0:
            raise RuntimeError('embedded kernel configuration is truncated')
        if end - start > 4 * 1024 ** 2:
            raise RuntimeError('embedded kernel configuration exceeds size limit')
        with gzip.GzipFile(fileobj=io.BytesIO(data[start + 8:end])) as config:
            result = config.read(4 * 1024 ** 2 + 1)
        if len(result) > 4 * 1024 ** 2:
            raise RuntimeError('expanded kernel configuration exceeds size limit')
        return result


def decompressor(path, offset=0):
    with path.open('rb') as stream:
        stream.seek(offset)
        magic = stream.read(6)
    if magic.startswith(b'\x1f\x8b'):
        return ['gzip', '-dc']
    if magic.startswith(b'\xfd7zXZ\x00'):
        return ['xz', '-dc']
    if magic.startswith(b'\x28\xb5\x2f\xfd'):
        return ['zstd', '-dc']
    if magic.startswith(b'\x04\x22\x4d\x18'):
        return ['lz4', '-dc']
    raise RuntimeError(f'unknown compressed format: {path.name}')


class ExpansionBudget:
    def __init__(self, scratch, object_limit=MAX_EXPANDED_OBJECT, run_limit=MAX_EXPANDED_RUN):
        self.scratch = scratch
        self.object_limit = object_limit
        self.run_limit = run_limit
        self.used = 0

    def copy(self, source, target, object_limit=None):
        object_size = 0
        limit = self.object_limit if object_limit is None else min(self.object_limit, object_limit)
        deadline = time.monotonic() + 120
        with selectors.DefaultSelector() as selector:
            selector.register(source, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise RuntimeError('bounded stream timed out')
                block = os.read(source.fileno(), 1024 * 1024)
                if not block:
                    break
                object_size += len(block)
                if object_size > limit or self.used + len(block) > self.run_limit:
                    raise RuntimeError('bounded stream exceeds object or run size limit')
                check_disk_space(self.scratch)
                target.write(block)
                self.used += len(block)
        return object_size


def decompress(path, output, budget, offset=0):
    if path.stat().st_size > MAX_ARTIFACT_FILE:
        raise RuntimeError('compressed file exceeds size limit')
    command = decompressor(path, offset)
    toolroot = ROOT / 'local/toolroot/usr/bin' / command[0]
    if not toolroot.is_file():
        raise RuntimeError(f'missing {command[0]} in tool root; run tools/fetch-toolroot.sh')
    command[0] = str(toolroot)
    with path.open('rb') as source, output.open('wb') as target:
        source.seek(offset)
        process = subprocess.Popen(command, stdin=source, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
        try:
            budget.copy(process.stdout, target)
            status = process.wait(timeout=60)
            if status:
                raise subprocess.CalledProcessError(status, command)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


MODULE_SUFFIXES = ('.ko.zst', '.ko.xz', '.ko.gz', '.ko.lz4')


def cpio_modules(archive, work):
    """Yield compressed modules inside a newc initramfs without extracting paths."""
    yield from cpio_modules_until(archive, work, archive.stat().st_size)


def cpio_modules_until(archive, work, stop):
    with archive.open('rb') as stream:
        padding = 0
        while stream.tell() < stop:
            if stop - stream.tell() < 110:
                if any(stream.read(stop - stream.tell())):
                    raise RuntimeError('trailing nonzero initramfs data')
                break
            header = stream.read(110)
            if header[:6] not in (b'070701', b'070702'):
                if header[0] == 0:
                    padding += 1
                    if padding > 1024 * 1024:
                        raise RuntimeError('initramfs cpio padding exceeds limit')
                    stream.seek(-109, os.SEEK_CUR)
                    continue
                raise RuntimeError('invalid initramfs cpio header')
            padding = 0
            try:
                size = int(header[54:62], 16)
                name_size = int(header[94:102], 16)
            except ValueError as error:
                raise RuntimeError('invalid initramfs cpio field') from error
            if not 1 <= name_size <= 4096 or size > MAX_EXPANDED_OBJECT:
                raise RuntimeError('invalid initramfs cpio member size')
            name_end = stream.tell() + name_size
            data_start = name_end + (-110 - name_size) % 4
            data_end = data_start + size
            next_header = data_end + (-size) % 4
            if next_header > stop:
                raise RuntimeError('truncated initramfs cpio member')
            name = stream.read(name_size).rstrip(b'\0').decode('utf-8', 'replace')
            stream.seek(data_start)
            if name.endswith(MODULE_SUFFIXES):
                if size > MAX_ARTIFACT_FILE:
                    raise RuntimeError('compressed initramfs module exceeds size limit')
                target = work / 'module.compressed'
                with target.open('wb') as output:
                    remaining = size
                    while remaining:
                        block = stream.read(min(1024 * 1024, remaining))
                        if not block:
                            raise RuntimeError('truncated initramfs cpio member')
                        output.write(block)
                        remaining -= len(block)
                yield name, target
            stream.seek(next_header)


def early_cpio_offset(path):
    """Find the compressed payload after one or more uncompressed early archives."""
    with path.open('rb') as stream:
        while True:
            header = stream.read(110)
            if len(header) != 110 or header[:6] not in (b'070701', b'070702'):
                raise RuntimeError('invalid early initramfs cpio header')
            try:
                size = int(header[54:62], 16)
                name_size = int(header[94:102], 16)
            except ValueError as error:
                raise RuntimeError('invalid early initramfs cpio field') from error
            if not 1 <= name_size <= 4096 or size > MAX_EXPANDED_OBJECT:
                raise RuntimeError('invalid early initramfs member size')
            name = stream.read(name_size).rstrip(b'\0')
            stream.seek((-110 - name_size) % 4 + size + (-size) % 4, os.SEEK_CUR)
            if stream.tell() > path.stat().st_size:
                raise RuntimeError('truncated early initramfs')
            if name != b'TRAILER!!!':
                continue
            for _ in range(1024 * 1024):
                offset = stream.tell()
                marker = stream.read(6)
                if marker.startswith((b'\x1f\x8b', b'\xfd7zXZ\x00', b'\x28\xb5\x2f\xfd',
                                      b'\x04\x22\x4d\x18')):
                    return offset
                if marker.startswith((b'070701', b'070702')):
                    stream.seek(offset)
                    break
                if not marker or marker[0] != 0:
                    raise RuntimeError('unknown data after early initramfs')
                stream.seek(offset + 1)
            else:
                raise RuntimeError('early initramfs padding exceeds limit')


def scan_expanded(path, label, patterns, work, failures, budget=None, archive=False):
    budget = budget or ExpansionBudget(work)
    with tempfile.TemporaryDirectory(prefix='decompress-', dir=work) as temporary:
        output = Path(temporary) / 'expanded'
        offset = 0
        with path.open('rb') as stream:
            early = archive and stream.read(6) in (b'070701', b'070702')
        if early:
            offset = early_cpio_offset(path)
            for found, byte in sorted(hits(file_chunks(path), patterns).items()):
                failures.append(f'{label}: {found} at early cpio byte {byte}')
            for name, module in cpio_modules_until(path, Path(temporary), offset):
                scan_expanded(module, f'{label} early module {name}', patterns,
                              work, failures, budget)
        decompress(path, output, budget, offset)
        for found, offset in sorted(hits(file_chunks(output), patterns).items()):
            failures.append(f'{label}: {found} at decompressed byte {offset}')
        if archive:
            for name, module in cpio_modules(output, Path(temporary)):
                scan_expanded(module, f'{label} module {name}', patterns,
                              work, failures, budget)


def nbd_bytes(image, scratch, start, size):
    data = b''.join(nbd_chunks(image, scratch, start, start + size))
    if len(data) != size:
        raise RuntimeError('truncated image read')
    return data


def gpt_partitions(image, scratch, disk_size):
    """Read a checked GPT from NBD without materializing the whole disk."""
    header = nbd_bytes(image, scratch, 512, 512)
    if header[:8] != b'EFI PART':
        raise RuntimeError('image has no GPT')
    header_size, stored_crc = struct.unpack_from('<II', header, 12)
    if not 92 <= header_size <= 512:
        raise RuntimeError('invalid GPT header size')
    copy = bytearray(header[:header_size])
    copy[16:20] = b'\0' * 4
    if zlib.crc32(copy) != stored_crc:
        raise RuntimeError('invalid GPT header checksum')
    entries_lba = struct.unpack_from('<Q', header, 72)[0]
    count, entry_size, entries_crc = struct.unpack_from('<III', header, 80)
    if not 1 <= count <= 1024 or not 128 <= entry_size <= 4096 or count * entry_size > 1024 ** 2:
        raise RuntimeError('invalid GPT entry table size')
    table_start = entries_lba * 512
    table_size = count * entry_size
    if table_start + table_size > disk_size:
        raise RuntimeError('GPT entry table lies outside image')
    table = nbd_bytes(image, scratch, table_start, table_size)
    if zlib.crc32(table) != entries_crc:
        raise RuntimeError('invalid GPT entry checksum')
    partitions = []
    for index in range(count):
        entry = table[index * entry_size:(index + 1) * entry_size]
        if entry[:16] == b'\0' * 16:
            continue
        first, last = struct.unpack_from('<QQ', entry, 32)
        if last < first or (last + 1) * 512 > disk_size:
            raise RuntimeError('GPT partition lies outside image')
        partitions.append((index, first * 512, (last - first + 1) * 512))
    spans = sorted((start, start + size) for _, start, size in partitions)
    if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
        raise RuntimeError('GPT partitions overlap')
    return partitions


def ext4_partition(image, scratch, start, size, output, written):
    """Copy ext4 data through NBD, leaving zero runs as sparse holes."""
    if size > MAX_PARTITION_SIZE:
        raise RuntimeError('ext4 partition exceeds size limit')
    check_disk_space(scratch)
    with output.open('wb') as target:
        target.truncate(size)
        offset = 0
        for chunk in nbd_chunks(image, scratch, start, start + size):
            for place in range(0, len(chunk), len(ZERO_BLOCK)):
                block = chunk[place:place + len(ZERO_BLOCK)]
                if block != ZERO_BLOCK[:len(block)]:
                    written[0] += len(block)
                    if written[0] > MAX_PARTITION_WRITTEN:
                        raise RuntimeError('ext4 extraction exceeds disk budget')
                    check_disk_space(scratch)
                    target.seek(offset + place)
                    target.write(block)
            offset += len(chunk)
        if offset != size:
            raise RuntimeError('truncated ext4 partition')


STAT_HEADER = re.compile(r'Inode:\s+(\d+)\s+Type:\s+([A-Za-z ]+?)\s+Mode:\s+[0-7]+\s+Flags:\s+0x[0-9a-fA-F]+')
STAT_SIZE = re.compile(r'User:\s+\d+\s+Group:\s+\d+\s+Project:\s+\d+\s+Size:\s+(\d+)')
TYPE_MODES = {
    'regular': stat.S_IFREG, 'directory': stat.S_IFDIR, 'symlink': stat.S_IFLNK,
    'character': stat.S_IFCHR, 'block': stat.S_IFBLK, 'fifo': stat.S_IFIFO,
    'socket': stat.S_IFSOCK,
}
DIRENT_TYPES = {1: stat.S_IFREG, 2: stat.S_IFDIR, 3: stat.S_IFCHR,
                4: stat.S_IFBLK, 5: stat.S_IFIFO, 6: stat.S_IFSOCK,
                7: stat.S_IFLNK}


def debugfs_stream(reader, command, target, limit):
    process = subprocess.Popen(['debugfs', '-R', command, str(reader.partition)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        amount = reader.budget.copy(process.stdout, target, object_limit=limit)
        if process.wait(timeout=30):
            raise RuntimeError(f'debugfs failed for {command}')
        return amount
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()


class Ext4Reader:
    def __init__(self, partition, budget):
        self.partition = partition
        self.budget = budget
        self.inodes = {}
        with partition.open('rb') as stream:
            stream.seek(1024 + 24)
            data = stream.read(4)
        if len(data) != 4:
            raise RuntimeError('truncated ext4 superblock')
        block_shift = struct.unpack('<I', data)[0]
        if block_shift > 6:
            raise RuntimeError('invalid ext4 block size')
        self.block_size = 1024 << block_shift

    def inode_stat(self, inode):
        if inode not in self.inodes:
            output = io.BytesIO()
            debugfs_stream(self, f'stat <{inode}>', output, MAX_INODE_STAT_OUTPUT)
            lines = output.getvalue().decode('ascii', 'replace').splitlines()
            if len(lines) < 3:
                raise RuntimeError(f'cannot stat ext4 inode {inode}')
            header = STAT_HEADER.fullmatch(lines[0])
            size = STAT_SIZE.fullmatch(lines[2])
            if not header or not size or int(header[1]) != inode:
                raise RuntimeError(f'malformed ext4 inode stat {inode}')
            mode = TYPE_MODES.get(header[2].strip().lower())
            if mode is None:
                raise RuntimeError(f'unknown ext4 inode type {inode}')
            self.inodes[inode] = (mode, int(size[1]))
        return self.inodes[inode]


def directory_entries(reader, inode):
    """Parse length-delimited ext4 dirents; no guest name is a command or path."""
    mode, size = reader.inode_stat(inode)
    if not stat.S_ISDIR(mode) or not size or size > MAX_DIRECTORY_OUTPUT:
        raise RuntimeError(f'invalid ext4 directory inode {inode}')
    output = io.BytesIO()
    if debugfs_stream(reader, f'cat <{inode}>', output, size) != size:
        raise RuntimeError(f'truncated ext4 directory inode {inode}')
    data = output.getvalue()
    entries = []
    names = set()
    offset = 0
    while offset < size:
        if size - offset < 8:
            raise RuntimeError(f'truncated ext4 directory entry in inode {inode}')
        number, record_size, name_size, file_type = struct.unpack_from('<IHBB', data, offset)
        if record_size == 0 and reader.block_size == 65536:
            record_size = 65536
        if (record_size < 8 or record_size % 4 or name_size > 255 or
                name_size > record_size - 8 or offset + record_size > size or
                offset % reader.block_size + record_size > reader.block_size):
            raise RuntimeError(f'malformed ext4 directory entry in inode {inode}')
        if number:
            raw_name = data[offset + 8:offset + 8 + name_size]
            if (not raw_name or b'/' in raw_name or b'\0' in raw_name or
                    any(byte < 32 or byte == 127 for byte in raw_name) or
                    raw_name in names):
                raise RuntimeError(f'invalid or duplicate ext4 entry name in inode {inode}')
            names.add(raw_name)
            mode, file_size = reader.inode_stat(number)
            if DIRENT_TYPES.get(file_type) != mode:
                raise RuntimeError(f'ext4 entry type disagrees with inode {number}')
            entries.append((number, mode, raw_name.decode('utf-8', 'surrogateescape'), file_size))
        # Inode zero marks an unused slot, regardless of the old name bytes.
        offset += record_size
    if not entries:
        raise RuntimeError('empty or unreadable ext4 directory')
    return entries


def directory_inode(reader, components):
    inode = 2
    for component in components:
        matches = [(number, mode) for number, mode, name, _ in directory_entries(reader, inode)
                   if name == component]
        if len(matches) != 1 or not stat.S_ISDIR(matches[0][1]):
            raise RuntimeError(f'image is missing directory {component}')
        inode = matches[0][0]
    return inode


def artifact_entries(reader, root, kind):
    stack = [(directory_inode(reader, [part for part in root.split('/') if part]), ())]
    visited = set()
    while stack:
        inode, names = stack.pop()
        if inode in visited:
            continue
        visited.add(inode)
        if len(visited) > 20000:
            raise RuntimeError('too many ext4 directories')
        for number, mode, name, size in directory_entries(reader, inode):
            if name in ('.', '..'):
                continue
            next_names = names + (name,)
            if stat.S_ISDIR(mode):
                stack.append((number, next_names))
            elif stat.S_ISREG(mode) and (
                (kind == 'initrd' and name.startswith('initrd.img-')) or
                (kind == 'module' and name.endswith(MODULE_SUFFIXES)) or
                (kind == 'journal' and name.endswith(('.journal', '.journal~')))
            ):
                if size > MAX_ARTIFACT_FILE:
                    raise RuntimeError('compressed image file exceeds size limit')
                yield (number, kind, f'image {root} ' +
                       '/'.join(ascii(part) for part in next_names), size)


def dump_inode(reader, inode, destination, expected_size):
    mode, size = reader.inode_stat(inode)
    if not stat.S_ISREG(mode) or size != expected_size or size > MAX_ARTIFACT_FILE:
        raise RuntimeError(f'invalid or oversized ext4 file inode {inode}')
    try:
        with destination.open('xb') as target:
            amount = debugfs_stream(reader, f'cat <{inode}>', target, MAX_ARTIFACT_FILE)
        if amount != size:
            raise RuntimeError(f'truncated ext4 file inode {inode}')
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def compressed_image_files(image, scratch, budget=None):
    """Yield inode-selected compressed files; no guest name becomes a host path."""
    budget = budget or ExpansionBudget(scratch)
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)]))
    disk_size = info['virtual-size']
    partitions = gpt_partitions(image, scratch, disk_size)
    with tempfile.TemporaryDirectory(prefix='expanded-', dir=scratch) as temporary:
        work = Path(temporary)
        written = [0]
        count = 0
        ext4_count = 0
        for index, start, size in partitions:
            if nbd_bytes(image, scratch, start + 1080, 2) != b'\x53\xef':
                continue
            ext4_count += 1
            partition = work / 'partition.ext4'
            ext4_partition(image, scratch, start, size, partition, written)
            reader = Ext4Reader(partition, budget)
            root_names = {name for _, mode, name, _ in directory_entries(reader, 2)
                          if stat.S_ISDIR(mode)}
            roots = (('/boot', 'initrd'), ('/usr/lib/modules', 'module'),
                     ('/var/log/journal', 'journal')) if {'etc', 'usr'} <= root_names else (
                         ('/', 'initrd'),)
            for root, kind in roots:
                for inode, _, label, expected_size in artifact_entries(reader, root, kind):
                    target = work / f'artifact-{count}'
                    dump_inode(reader, inode, target, expected_size)
                    count += 1
                    yield target, kind, label, work
                    target.unlink()
            partition.unlink()
        if not ext4_count or not count:
            raise RuntimeError('image has no inspectable initramfs, compressed module or journal')


def scan_journal(path, label, patterns, work, failures, budget=None):
    budget = budget or ExpansionBudget(work)
    if path.stat().st_size > MAX_ARTIFACT_FILE:
        raise RuntimeError('journal file exceeds size limit')
    tool = ROOT / 'local/toolroot/usr/bin/journalctl'
    shared = ROOT / 'local/toolroot/usr/lib/x86_64-linux-gnu/systemd'
    if not tool.is_file() or not next(shared.glob('libsystemd-shared-*.so'), None):
        raise RuntimeError('missing journalctl or its shared library in tool root')
    env = dict(os.environ)
    multiarch = ROOT / 'local/toolroot/usr/lib/x86_64-linux-gnu'
    env['LD_LIBRARY_PATH'] = os.pathsep.join(
        part for part in (str(shared), str(multiarch), env.get('LD_LIBRARY_PATH')) if part)
    with tempfile.TemporaryDirectory(prefix='journal-', dir=work) as temporary:
        export = Path(temporary) / 'journal.export'
        command = [str(tool), f'--file={path}', '--output=export', '--no-pager']
        with export.open('wb') as stream:
            process = subprocess.Popen(command, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, env=env)
            try:
                budget.copy(process.stdout, stream)
                status = process.wait(timeout=60)
                if status:
                    raise subprocess.CalledProcessError(status, command)
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
        for found, offset in sorted(hits(file_chunks(export), patterns).items()):
            failures.append(f'{label}: {found} at exported byte {offset}')


def main():
    if len(sys.argv) != 4:
        raise RuntimeError('usage: check.py KERNEL_OUT STAGED_PAYLOAD QCOW2_IMAGE')
    kernel, stage, image = map(Path, sys.argv[1:])
    patterns = needles()
    root = required(kernel / 'arch/x86/boot/bzImage')
    vmlinux = required(kernel / 'vmlinux')
    order = required(kernel / 'modules.order')
    module_names = [name.removesuffix('.o') + '.ko'
                    for name in order.read_text().splitlines() if name]
    if not module_names:
        raise RuntimeError('modules.order is empty')
    files = [('kernel image', root), ('uncompressed kernel', vmlinux)]
    files += [(f'module {name}', required(kernel / name)) for name in module_names]
    required(stage / 'manifest')
    services = []
    for path in stage.rglob('*'):
        if path.is_file():
            with path.open('rb') as stream:
                if stream.read(4) == b'\x7fELF':
                    services.append(path)
    if not services:
        raise RuntimeError('no staged service binaries found')
    files += [(f'staged {path.relative_to(stage)}', path) for path in services]
    failures = []
    for label, path in files:
        for found, offset in sorted(hits(file_chunks(path), patterns).items()):
            failures.append(f'{label}: {found} at byte {offset}')
    for found, offset in sorted(hits([embedded_config(vmlinux)], patterns).items()):
        failures.append(f'embedded kernel configuration: {found} at byte {offset}')
    required(image)
    info = json.loads(subprocess.check_output(
        ['qemu-img', 'info', '--output=json', str(image)], text=True))
    if info.get('format') != 'qcow2' or info.get('backing-filename'):
        raise RuntimeError('image must be a standalone qcow2')
    scratch = scratch_dir()
    check_disk_space(scratch)
    # Scan every sector, including all partitions and filesystem data. Checking
    # free sectors too catches remnants from image assembly.
    for found, offset in sorted(hits(nbd_chunks(image, scratch), patterns).items()):
        failures.append(f'image disk: {found} at byte {offset}')
    expanded_count = 0
    budget = ExpansionBudget(scratch)
    for path, kind, label, work in compressed_image_files(image, scratch, budget):
        if kind == 'initrd':
            scan_expanded(path, label, patterns, work, failures, budget, archive=True)
        elif kind == 'module':
            scan_expanded(path, label, patterns, work, failures, budget)
        else:
            scan_journal(path, label, patterns, work, failures, budget)
        expanded_count += 1
    for failure in failures:
        print(f'way-reprobuild: FAIL {failure}', file=sys.stderr)
    if failures:
        return 1
    print(f'way-reprobuild: PASS kernel_images=2 modules={len(module_names)} '
          f'staged_elf={len(services)} image=1 expanded={expanded_count}')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as error:
        print(f'way-reprobuild: ERROR {error}', file=sys.stderr)
        sys.exit(2)
