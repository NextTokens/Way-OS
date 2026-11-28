#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject build-machine identifiers in deliverable binaries and disk contents."""
import getpass
import errno
import gzip
import hashlib
import io
import json
import mmap
import os
import pwd
from contextlib import contextmanager
from pathlib import Path
import re
import selectors
import shutil
import socket
import stat
import struct
import sys
import tempfile
import time
import uuid
import zlib
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
# Every program this scanner starts reads bytes a guest made (the image, its files): each starts
# through the one helper, tools/bounded.py (core limit of 1 byte, memory, file size, deadline,
# bounded error text). Its output, read here as a stream, is bounded by ExpansionBudget.
sys.path.insert(0, str(ROOT / 'tools'))
import bounded  # noqa: E402  pylint: disable=wrong-import-position
# The disk server lives as long as the whole disk is read; a decompressor, debugfs or journalctl
# as long as one stream (the copy's own deadline is shorter); a version or information query.
SERVER_SECONDS = 3600
STREAM_SECONDS = 600
QUERY_SECONDS = 120
SERVER_LOG = 1024 * 1024
DEFAULT_SCRATCH = ROOT / 'local/tmp/way-reprobuild'


def toolroot_dir():
    value = os.environ.get('WL_TOOLROOT')
    if not value:
        return ROOT / 'local/toolroot-debian'
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def toolroot_env():
    root = toolroot_dir()
    lib_dirs = [str(p) for p in (
        root / 'usr/lib/x86_64-linux-gnu/systemd',
        root / 'usr/lib/x86_64-linux-gnu',
    ) if p.is_dir()]
    env = dict(os.environ)
    if lib_dirs:
        existing = env.get('LD_LIBRARY_PATH')
        env['LD_LIBRARY_PATH'] = os.pathsep.join(lib_dirs + ([existing] if existing else []))
    return env
MAX_PARTITION_SIZE = 16 * 1024 ** 3
MAX_PARTITION_WRITTEN = 8 * 1024 ** 3
MAX_ARTIFACT_FILE = 256 * 1024 ** 2
MAX_DIRECTORY_OUTPUT = 2 * 1024 ** 2
MAX_INODE_STAT_OUTPUT = 1024 ** 2
MAX_METADATA = 32 * 1024 ** 2
MAX_ENTRIES = 100000
SCAN_SECONDS = 180
MAX_EXPANDED_OBJECT = 256 * 1024 ** 2
MAX_EXPANDED_RUN = 2 * 1024 ** 3
MAX_ZSTD_BLOCKS = 65536
ZERO_BLOCK = b'\0' * (64 * 1024)
EFI_PARTITION = uuid.UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b').bytes_le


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


def known_words(stage):
    """The words the image carries whoever builds it: the names of the bases its stage is built
    on (image/build.sh writes them to the stage's bases file before any guest runs), so the
    Debian base's `debian`."""
    path = Path(stage) / 'bases'
    return tuple(path.read_text(errors='replace').split()) if path.is_file() else ()


def account_refusal(stage):
    """Why the running account cannot be judged, or None. Its name is scanned as a whole word
    anywhere (needles), and a name that is a word of the image's base is in every image of that
    base (deb.debian.org, debian/patches, a maintainer's address): no scan can tell its leak from
    the base's own words, so the scan refuses to run rather than pass or fail on it. Run the
    build and the scan as an account of another name (the clean Debian VM's steps run as one that
    run A names, tools/debvm/provision.sh). Both the name the scan matches (getpass, from LOGNAME and USER) and
    the real user's own name are judged."""
    names = [getpass.getuser()]
    try:
        names.append(pwd.getpwuid(os.getuid()).pw_name)
    except KeyError:
        pass
    words = known_words(stage)
    for user in names:
        if user not in words:
            continue
        return (f'the account name {user} is a word of the image\'s base ({" ".join(words)}, the '
                'stage\'s bases file): its leak cannot be told from the base\'s own words, so it '
                'cannot be judged; build and scan as an account of another name')
    return None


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


UNIX_SOCKET_PATH = 107  # bytes a UNIX socket address holds, without its closing NUL


def socket_name(directory, name):
    """A path for the socket `name` in the open directory `directory`, whatever its own path.

    A UNIX socket address holds 107 bytes. The scratch of a deep checkout, with the two
    temporary directories below it, is longer: on 2026-11-17 the release audit and this scan
    ended in a worktree with "AF_UNIX path too long". /proc/self/fd/<n> is the directory
    itself to the kernel, in this process and in a child that inherits the descriptor under
    the same number, so the socket is still made in that private directory and nowhere else.
    """
    path = f'/proc/self/fd/{directory}/{name}'
    if len(os.fsencode(path)) > UNIX_SOCKET_PATH:
        raise RuntimeError(f'the socket path {path} is longer than the {UNIX_SOCKET_PATH} bytes '
                           'a UNIX socket address holds: use a shorter socket name')
    return path


@contextmanager
def open_directory(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield directory
    finally:
        os.close(directory)


def nbd_chunks(image, scratch, start=0, stop=None):
    """Read a qcow2 disk via an ordinary user process and private UNIX socket."""
    with tempfile.TemporaryDirectory(prefix='nbd-', dir=scratch) as temporary, \
            open_directory(temporary) as directory:
        endpoint = socket_name(directory, 'disk.sock')
        with (Path(temporary) / 'server.log').open('wb') as log:
            server = bounded.start(['qemu-nbd', '-f', 'qcow2', '-r', '-k', endpoint, str(image)],
                                   seconds=SERVER_SECONDS, file_size=SERVER_LOG, stdout=log,
                                   pass_fds=(directory,))
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    for _ in range(100):
                        try:
                            client.connect(endpoint)
                            break
                        except (FileNotFoundError, ConnectionRefusedError):
                            if server.child.poll() is not None:
                                raise RuntimeError('qemu-nbd: the disk server failed to start')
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
                server.finish(check=False, stop=True)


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


@contextmanager
def pause_reader(reader):
    start = time.monotonic()
    try:
        yield
    finally:
        reader.deadline += time.monotonic() - start


class ExpansionBudget:
    def __init__(self, scratch, object_limit=MAX_EXPANDED_OBJECT, run_limit=MAX_EXPANDED_RUN):
        self.scratch = scratch
        self.object_limit = object_limit
        self.run_limit = run_limit
        self.used = 0

    def copy(self, source, target, object_limit=None, deadline=None):
        object_size = 0
        limit = self.object_limit if object_limit is None else min(self.object_limit, object_limit)
        deadline = min(time.monotonic() + 120,
                       float('inf') if deadline is None else deadline)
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
    toolroot = toolroot_dir() / 'usr/bin' / command[0]
    if not toolroot.is_file():
        raise RuntimeError(f'missing {command[0]} in tool root; run tools/fetch-toolroot.sh')
    command[0] = str(toolroot)
    with path.open('rb') as source, output.open('wb') as target:
        source.seek(offset)
        with bounded.start(command, seconds=STREAM_SECONDS, file_size=0, stdin=source,
                           stdout=bounded.PIPE, env=toolroot_env()) as process:
            budget.copy(process.stdout, target)
            process.finish()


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
        partitions.append((index, first * 512, (last - first + 1) * 512, entry[:16]))
    spans = sorted((start, start + size) for _, start, size, _ in partitions)
    if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
        raise RuntimeError('GPT partitions overlap')
    return partitions


def ext4_partition(image, scratch, start, size, output, written):
    """Copy ext4 data through NBD, leaving zero runs as sparse holes."""
    if size > MAX_PARTITION_SIZE:
        raise RuntimeError('ext4 partition exceeds size limit')
    check_disk_space(scratch)
    with output.open('wb') as target:
        try:
            target.truncate(size)
        except OSError as error:
            if error.errno != errno.EINVAL:
                raise
            # NTFS3 can reject a large sparse resize; the image builder uses
            # sequential zero writes for the same filesystem limitation.
            zero = b'\0' * (4 * 1024 * 1024)
            remaining = size
            while remaining:
                check_disk_space(scratch)
                length = min(remaining, len(zero))
                target.write(zero[:length])
                remaining -= length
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
    tool = toolroot_dir() / 'usr/sbin/debugfs'
    if not tool.is_file():
        raise RuntimeError('missing debugfs in tool root; unpack e2fsprogs there')
    seconds = max(1, min(STREAM_SECONDS, int(reader.deadline - time.monotonic()) + 1))
    with bounded.start([tool, '-R', command, reader.partition], seconds=seconds, file_size=0,
                       stdout=bounded.PIPE, env=toolroot_env()) as process:
        amount = reader.budget.copy(process.stdout, target, object_limit=limit,
                                    deadline=reader.deadline)
        process.finish()
        return amount


class Ext4Reader:
    def __init__(self, partition, budget):
        self.partition = partition
        self.budget = budget
        self.inodes = {}
        self.metadata = 0
        self.entries = 0
        self.deadline = time.monotonic() + SCAN_SECONDS
        with partition.open('rb') as stream:
            stream.seek(1024)
            data = stream.read(104)
        if len(data) != 104:
            raise RuntimeError('truncated ext4 superblock')
        if struct.unpack_from('<I', data, 96)[0] & 0x4:
            raise RuntimeError('ext4 superblock needs recovery')
        block_shift = struct.unpack_from('<I', data, 24)[0]
        if block_shift > 6:
            raise RuntimeError('invalid ext4 block size')
        self.block_size = 1024 << block_shift

    def inode_stat(self, inode):
        self.check_limits()
        if inode not in self.inodes:
            output = io.BytesIO()
            debugfs_stream(self, f'stat <{inode}>', output, MAX_INODE_STAT_OUTPUT)
            self.charge(len(output.getbuffer()))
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
            flags = int(header[0].split('Flags: 0x', 1)[1], 16)
            self.inodes[inode] = (mode, int(size[1]), flags)
        return self.inodes[inode]

    def check_limits(self):
        if time.monotonic() > self.deadline:
            raise RuntimeError('ext4 metadata deadline exceeded')

    def charge(self, amount):
        self.metadata += amount
        if self.metadata > MAX_METADATA:
            raise RuntimeError('ext4 metadata budget exceeded')


def directory_entries(reader, inode):
    """Parse length-delimited ext4 dirents; no guest name is a command or path."""
    mode, size, flags = reader.inode_stat(inode)
    if not stat.S_ISDIR(mode) or not size or size > MAX_DIRECTORY_OUTPUT:
        raise RuntimeError(f'invalid ext4 directory inode {inode}')
    if flags & (0x10000000 | 0x800 | 0x40000000):
        raise RuntimeError(f'unsupported ext4 directory flags in inode {inode}')
    output = io.BytesIO()
    if debugfs_stream(reader, f'cat <{inode}>', output, size) != size:
        raise RuntimeError(f'truncated ext4 directory inode {inode}')
    data = output.getvalue()
    reader.charge(len(data))
    entries = []
    names = set()
    offset = 0
    while offset < size:
        reader.check_limits()
        if size - offset < 8:
            raise RuntimeError(f'truncated ext4 directory entry in inode {inode}')
        number, record_size, name_size, file_type = struct.unpack_from('<IHBB', data, offset)
        record_size = ext4_record_length(record_size, reader.block_size)
        if (record_size < 8 or record_size % 4 or name_size > 255 or
                name_size > record_size - 8 or offset + record_size > size or
                offset % reader.block_size + record_size > reader.block_size):
            raise RuntimeError(f'malformed ext4 directory entry in inode {inode}')
        if number:
            reader.entries += 1
            if reader.entries > MAX_ENTRIES:
                raise RuntimeError('too many ext4 entries')
            raw_name = data[offset + 8:offset + 8 + name_size]
            if (not raw_name or b'/' in raw_name or b'\0' in raw_name or
                    any(byte < 32 or byte == 127 for byte in raw_name) or
                    raw_name in names):
                raise RuntimeError(f'invalid or duplicate ext4 entry name in inode {inode}')
            names.add(raw_name)
            mode, file_size, _ = reader.inode_stat(number)
            if DIRENT_TYPES.get(file_type) != mode:
                raise RuntimeError(f'ext4 entry type disagrees with inode {number}')
            entries.append((number, mode, raw_name.decode('utf-8', 'surrogateescape'), file_size))
        # Inode zero marks an unused slot, regardless of the old name bytes.
        offset += record_size
    if not entries:
        raise RuntimeError('empty or unreadable ext4 directory')
    return entries


def ext4_record_length(raw, block_size):
    if block_size == 65536:
        return 65536 if raw in (0, 65535) else (raw & 0xfffc) | ((raw & 3) << 16)
    return raw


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
    queued = {stack[0][0]}
    visited = set()
    while stack:
        inode, names = stack.pop()
        reader.check_limits()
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
                if number not in visited and number not in queued:
                    stack.append((number, next_names))
                    queued.add(number)
            elif stat.S_ISREG(mode) and (
                (kind == 'initrd' and name.startswith('initrd.img-')) or
                (kind == 'kernel' and (name == 'vmlinuz' or name.startswith('vmlinuz-'))) or
                (kind == 'module' and name.endswith(MODULE_SUFFIXES)) or
                (kind == 'journal' and name.endswith(('.journal', '.journal~')))
            ):
                if size > MAX_ARTIFACT_FILE:
                    raise RuntimeError('compressed image file exceeds size limit')
                yield (number, kind, f'image {root} ' +
                       '/'.join(ascii(part) for part in next_names), size)


def dump_inode(reader, inode, destination, expected_size):
    mode, size, _ = reader.inode_stat(inode)
    if not stat.S_ISREG(mode) or size != expected_size or size > MAX_ARTIFACT_FILE:
        raise RuntimeError(f'invalid or oversized ext4 file inode {inode}')
    created = False
    try:
        with destination.open('xb') as target:
            created = True
            amount = debugfs_stream(reader, f'cat <{inode}>', target, size)
        if amount != size:
            raise RuntimeError(f'truncated ext4 file inode {inode}')
    except BaseException:
        if created:
            destination.unlink(missing_ok=True)
        raise


class VfatReader:
    """Read FAT32 by numeric clusters, never by a guest-supplied host path."""

    def __init__(self, partition, budget):
        self.partition = partition
        self.budget = budget
        self.deadline = time.monotonic() + SCAN_SECONDS
        self.entries = 0
        self.metadata = 0
        self.claimed = set()
        self.uki_directory = False
        with partition.open('rb') as stream:
            boot = stream.read(512)
        if len(boot) != 512 or boot[510:512] != b'\x55\xaa':
            raise RuntimeError('invalid FAT boot sector')
        sector = struct.unpack_from('<H', boot, 11)[0]
        per_cluster = boot[13]
        reserved = struct.unpack_from('<H', boot, 14)[0]
        fats = boot[16]
        total = struct.unpack_from('<I', boot, 32)[0]
        fat_sectors = struct.unpack_from('<I', boot, 36)[0]
        self.root = struct.unpack_from('<I', boot, 44)[0]
        if (sector not in (512, 1024, 2048, 4096) or not per_cluster or
                per_cluster & (per_cluster - 1) or per_cluster > 128 or
                not reserved or not 1 <= fats <= 2 or not fat_sectors or
                not total or total * sector > partition.stat().st_size):
            raise RuntimeError('invalid FAT32 geometry')
        self.cluster_size = sector * per_cluster
        self.data_start = (reserved + fats * fat_sectors) * sector
        self.clusters = (total * sector - self.data_start) // self.cluster_size
        fat_size = fat_sectors * sector
        if (self.data_start >= total * sector or self.clusters < 65525 or
                fat_size > 16 * 1024 ** 2 or (self.clusters + 2) * 4 > fat_size):
            raise RuntimeError('invalid FAT32 allocation table')
        with partition.open('rb') as stream:
            stream.seek(reserved * sector)
            self.fat = stream.read(fat_size)
        if len(self.fat) != fat_size:
            raise RuntimeError('truncated FAT32 allocation table')
        self.charge(fat_size)

    def charge(self, amount):
        self.metadata += amount
        if self.metadata > MAX_METADATA:
            raise RuntimeError('FAT metadata budget exceeded')
        if self.budget.used + amount > self.budget.run_limit:
            raise RuntimeError('FAT metadata exceeds run size limit')
        self.budget.used += amount

    def check_limits(self):
        if time.monotonic() > self.deadline:
            raise RuntimeError('FAT scan deadline exceeded')

    def chain(self, first, max_clusters):
        if not 2 <= first < self.clusters + 2:
            raise RuntimeError('invalid FAT cluster')
        seen = set()
        current = first
        while True:
            self.check_limits()
            if current in seen or len(seen) >= max_clusters:
                raise RuntimeError('FAT cluster chain exceeds limit or loops')
            seen.add(current)
            if current in self.claimed:
                raise RuntimeError('cross-linked FAT cluster')
            self.claimed.add(current)
            self.charge(64)
            yield current
            following = struct.unpack_from('<I', self.fat, current * 4)[0] & 0x0fffffff
            if following >= 0x0ffffff8:
                break
            if not 2 <= following < self.clusters + 2:
                raise RuntimeError('invalid FAT cluster chain')
            current = following

    def cluster(self, stream, number):
        stream.seek(self.data_start + (number - 2) * self.cluster_size)
        data = stream.read(self.cluster_size)
        if len(data) != self.cluster_size:
            raise RuntimeError('truncated FAT cluster')
        return data

    def directory(self, first, parent=None):
        long_parts = []
        names = set()
        slot = 0
        with self.partition.open('rb') as stream:
            for number in self.chain(first, MAX_METADATA // self.cluster_size + 1):
                data = self.cluster(stream, number)
                self.charge(len(data))
                for offset in range(0, len(data), 32):
                    entry = data[offset:offset + 32]
                    if parent is not None and slot < 2:
                        expected = (b'.          ', b'..         ')[slot]
                        cluster = (struct.unpack_from('<H', entry, 20)[0] << 16 |
                                   struct.unpack_from('<H', entry, 26)[0])
                        expected_cluster = first if slot == 0 else parent
                        if (entry[:11] != expected or not entry[11] & 0x10 or
                                cluster not in ((0, expected_cluster) if
                                                slot == 1 and parent == self.root else
                                                (expected_cluster,))):
                            raise RuntimeError('invalid FAT dot entry')
                        slot += 1
                        continue
                    slot += 1
                    if entry[0] == 0:
                        return
                    if entry[0] == 0xe5:
                        long_parts = []
                        continue
                    if entry[11] == 0x0f:
                        long_parts.append(entry)
                        if len(long_parts) > 20:
                            raise RuntimeError('FAT long name exceeds limit')
                        continue
                    if entry[11] & 0x08:
                        long_parts = []
                        continue
                    short = entry[:11]
                    if long_parts:
                        sequence = [part[0] & 0x1f for part in long_parts]
                        checksum = 0
                        for byte in short:
                            checksum = ((checksum & 1) << 7) + (checksum >> 1) + byte
                            checksum &= 255
                        if (sequence != list(range(len(sequence), 0, -1)) or
                                not long_parts[0][0] & 0x40 or
                                any(part[13] != checksum for part in long_parts)):
                            raise RuntimeError('invalid FAT long name')
                        encoded = b''.join(part[1:11] + part[14:26] + part[28:32]
                                           for part in reversed(long_parts))
                        try:
                            name = encoded.decode('utf-16le').split('\0', 1)[0]
                        except UnicodeError as error:
                            raise RuntimeError('invalid FAT long name') from error
                    else:
                        base = short[:8].decode('ascii', 'replace').rstrip()
                        ext = short[8:].decode('ascii', 'replace').rstrip()
                        name = base + ('.' + ext if ext else '')
                    long_parts = []
                    if (not name or name.casefold() in names or name in ('.', '..') or
                            any(ord(char) < 32 or ord(char) == 127 or char in '/\\' for char in name)):
                        raise RuntimeError('invalid or duplicate FAT entry name')
                    names.add(name.casefold())
                    self.entries += 1
                    if self.entries > MAX_ENTRIES:
                        raise RuntimeError('too many FAT entries')
                    cluster = (struct.unpack_from('<H', entry, 20)[0] << 16 |
                               struct.unpack_from('<H', entry, 26)[0])
                    size = struct.unpack_from('<I', entry, 28)[0]
                    is_dir = bool(entry[11] & 0x10)
                    if is_dir and (not cluster or size):
                        raise RuntimeError('invalid FAT directory entry')
                    if not is_dir and size and not cluster:
                        raise RuntimeError('invalid FAT file entry')
                    yield cluster, size, is_dir, name

    def files(self):
        stack = [(self.root, (), None)]
        visited = set()
        queued = {self.root}
        while stack:
            cluster, parents, parent = stack.pop()
            if cluster in visited:
                raise RuntimeError('FAT directory cycle or cross-link')
            visited.add(cluster)
            if len(visited) > 20000:
                raise RuntimeError('too many FAT directories')
            for first, size, is_dir, name in self.directory(cluster, parent):
                names = parents + (name,)
                if is_dir:
                    if tuple(part.casefold() for part in names) == ('efi', 'linux'):
                        self.uki_directory = True
                    if first in queued:
                        raise RuntimeError('FAT directory cycle or cross-link')
                    stack.append((first, names, cluster))
                    queued.add(first)
                else:
                    yield first, size, names

    def copy_file(self, first, size, destination):
        if size > min(MAX_ARTIFACT_FILE, self.budget.object_limit):
            raise RuntimeError('FAT file exceeds size limit')
        expected = (size + self.cluster_size - 1) // self.cluster_size
        created = False
        try:
            with destination.open('xb') as target:
                created = True
                source = self.partition.open('rb')
                with source:
                    self._write_file(source, target, first, size, expected)
        except BaseException:
            if created:
                destination.unlink(missing_ok=True)
            raise

    def _write_file(self, source, target, first, size, expected):
        if not size:
            if first:
                raise RuntimeError('empty FAT file has a cluster chain')
            return
        count = 0
        for number in self.chain(first, expected + 1):
            count += 1
            if count > expected:
                raise RuntimeError('FAT file chain exceeds file size')
            block = self.cluster(source, number)[:min(self.cluster_size, size - target.tell())]
            if self.budget.used + len(block) > self.budget.run_limit:
                raise RuntimeError('FAT extraction exceeds run size limit')
            check_disk_space(self.budget.scratch)
            target.write(block)
            self.budget.used += len(block)
        if count != expected:
            raise RuntimeError('FAT file chain is shorter than file size')


def pe_sections(path):
    """Return bounded on-disk PE sections; section names never become paths."""
    with path.open('rb') as stream:
        head = stream.read(min(path.stat().st_size, 1024 * 1024))
    if len(head) < 64 or head[:2] != b'MZ':
        return {}
    pe = struct.unpack_from('<I', head, 60)[0]
    if pe + 24 > len(head) or head[pe:pe + 4] != b'PE\0\0':
        raise RuntimeError('invalid PE header in EFI file')
    count = struct.unpack_from('<H', head, pe + 6)[0]
    optional = struct.unpack_from('<H', head, pe + 20)[0]
    first = pe + 24 + optional
    if not 1 <= count <= 96 or first + count * 40 > len(head):
        raise RuntimeError('invalid PE section table')
    sections = {}
    spans = []
    for index in range(count):
        offset = first + index * 40
        name = head[offset:offset + 8].rstrip(b'\0')
        virtual_size = struct.unpack_from('<I', head, offset + 8)[0]
        size, start = struct.unpack_from('<II', head, offset + 16)
        if size > MAX_ARTIFACT_FILE or start + size > path.stat().st_size:
            raise RuntimeError('PE section exceeds EFI file')
        if size:
            spans.append((start, start + size))
        if name in (b'.linux', b'.initrd', b'.cmdline', b'.osrel'):
            if name in sections:
                raise RuntimeError('duplicate UKI section')
            if not virtual_size or virtual_size > size:
                raise RuntimeError('invalid UKI section size')
            sections[name] = (start, virtual_size)
    spans.sort()
    if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
        raise RuntimeError('overlapping PE sections')
    # A UKI has all four. A boot loader (the project-signed systemd-boot on the EFI partition)
    # carries an .osrel of its own and nothing else of them: no UKI, but its .osrel is scanned
    # as data all the same. Any other part of the set is refused.
    if b'.linux' in sections or set(sections) - {b'.osrel'}:
        if set(sections) != {b'.linux', b'.initrd', b'.cmdline', b'.osrel'}:
            raise RuntimeError('incomplete UKI section set')
    return sections


def copy_range(path, start, size, destination, budget):
    if size > budget.object_limit or budget.used + size > budget.run_limit:
        raise RuntimeError('image range exceeds expansion limit')
    with path.open('rb') as source, destination.open('xb') as target:
        source.seek(start)
        remaining = size
        while remaining:
            block = source.read(min(1024 * 1024, remaining))
            if not block:
                raise RuntimeError('truncated UKI section')
            check_disk_space(budget.scratch)
            target.write(block)
            budget.used += len(block)
            remaining -= len(block)


def zstd_frame_length(path, start, limit):
    """Find the first zstd frame without treating bzImage relocation data as a frame."""
    with path.open('rb') as stream:
        stream.seek(start)
        if stream.read(4) != b'\x28\xb5\x2f\xfd':
            raise RuntimeError('invalid zstd frame magic')
        descriptor = stream.read(1)
        if not descriptor or descriptor[0] & 0x08:
            raise RuntimeError('invalid zstd frame header')
        descriptor = descriptor[0]
        single = bool(descriptor & 0x20)
        header_size = ((0 if single else 1) + (0, 1, 2, 4)[descriptor & 3] +
                       ((1 if single else 0), 2, 4, 8)[descriptor >> 6])
        if stream.tell() - start + header_size > limit or len(stream.read(header_size)) != header_size:
            raise RuntimeError('truncated zstd frame header')
        for _ in range(MAX_ZSTD_BLOCKS):
            if stream.tell() - start >= limit:
                raise RuntimeError('unterminated zstd frame in bzImage')
            block = stream.read(3)
            if len(block) != 3:
                raise RuntimeError('truncated zstd block header')
            value = int.from_bytes(block, 'little')
            kind = (value >> 1) & 3
            if kind == 3:
                raise RuntimeError('invalid zstd block type')
            payload_size = 1 if kind == 1 else value >> 3
            if stream.tell() - start + payload_size > limit:
                raise RuntimeError('zstd block exceeds bzImage payload')
            stream.seek(payload_size, os.SEEK_CUR)
            if value & 1:
                if descriptor & 4:
                    stream.seek(4, os.SEEK_CUR)
                length = stream.tell() - start
                if length > limit:
                    raise RuntimeError('zstd checksum exceeds bzImage payload')
                return length
    raise RuntimeError('zstd frame exceeds block-count limit')


def scan_bzimage(path, label, patterns, work, failures, budget):
    """Expand the kernel payload declared by the x86 boot header."""
    with path.open('rb') as source:
        header = source.read(0x250)
    if (len(header) != 0x250 or header[0x202:0x206] != b'HdrS' or
            header[0x1fe:0x200] != b'\x55\xaa'):
        raise RuntimeError(f'invalid bzImage header: {label}')
    setup = header[0x1f1] or 4
    offset = (setup + 1) * 512 + struct.unpack_from('<I', header, 0x248)[0]
    length = struct.unpack_from('<I', header, 0x24c)[0]
    if not length or length > MAX_ARTIFACT_FILE or offset + length > path.stat().st_size:
        raise RuntimeError(f'invalid bzImage payload range: {label}')
    with path.open('rb') as source:
        source.seek(offset)
        magic = source.read(4)
    if magic == b'\x28\xb5\x2f\xfd':
        length = zstd_frame_length(path, offset, length)
    elif not magic.startswith(b'\x1f\x8b'):
        raise RuntimeError(f'unsupported bzImage compression (gzip and zstd only): {label}')
    with tempfile.TemporaryDirectory(prefix='kernel-', dir=work) as temporary:
        payload = Path(temporary) / 'payload'
        expanded = Path(temporary) / 'expanded'
        copy_range(path, offset, length, payload, budget)
        decompress(payload, expanded, budget)
        for found, location in sorted(hits(file_chunks(expanded), patterns).items()):
            failures.append(f'{label}: {found} at expanded kernel byte {location}')


def scan_image_kernel(path, label, patterns, work, failures, budget):
    for found, location in sorted(hits(file_chunks(path), patterns).items()):
        failures.append(f'{label}: {found} at raw kernel byte {location}')
    scan_bzimage(path, label, patterns, work, failures, budget)


def expected_image_kernel(stage, image):
    # A Secure Boot stage: image/secureboot/build-debian.sh stages secureboot/, whose loader.sh
    # image/debian/builder.sh runs to make and sign the boot chain.
    secure_stage = (stage / 'secureboot/loader.sh').is_file()
    secure_output = (image.parent / 'public-key-fingerprints').is_file()
    if secure_stage != secure_output:
        raise RuntimeError('Secure Boot stage and image markers disagree')
    return 'uki' if secure_stage else 'installed'


def compressed_image_files(image, scratch, budget=None, metrics=None, require_kernel=None):
    """Yield inode-selected compressed files; no guest name becomes a host path."""
    budget = budget or ExpansionBudget(scratch)
    info = json.loads(bounded.run(['qemu-img', 'info', '--output=json', image], seconds=QUERY_SECONDS,
                                  file_size=0, output=1024 * 1024).text())
    disk_size = info['virtual-size']
    partitions = gpt_partitions(image, scratch, disk_size)
    with tempfile.TemporaryDirectory(prefix='expanded-', dir=scratch) as temporary:
        work = Path(temporary)
        written = [0]
        count = 0
        ext4_count = 0
        fat_count = 0
        installed_kernels = 0
        uki_kernels = 0
        uki_directory = False
        for index, start, size, partition_type in partitions:
            boot = nbd_bytes(image, scratch, start, 512)
            if partition_type == EFI_PARTITION and boot[82:90] != b'FAT32   ':
                raise RuntimeError('EFI partition is not supported FAT32')
            if boot[82:90] == b'FAT32   ':
                fat_count += 1
                partition = work / 'partition.fat'
                ext4_partition(image, scratch, start, size, partition, written)
                reader = VfatReader(partition, budget)
                for first, file_size, names in reader.files():
                    target = work / f'artifact-{count}'
                    reader.copy_file(first, file_size, target)
                    label = 'image EFI ' + '/'.join(ascii(part) for part in names)
                    count += 1
                    with pause_reader(reader):
                        yield target, 'vfat', label, work
                    with target.open('rb') as stream:
                        is_pe = stream.read(2) == b'MZ'
                    if is_pe:
                        for section, (section_start, section_size) in pe_sections(target).items():
                            section_target = work / f'artifact-{count}'
                            copy_range(target, section_start, section_size,
                                       section_target, budget)
                            count += 1
                            kind = ('initrd' if section == b'.initrd' else
                                    'kernel' if section == b'.linux' else 'raw')
                            if section == b'.linux':
                                uki_kernels += 1
                            with pause_reader(reader):
                                yield section_target, kind, f'{label} {section.decode()}', work
                            section_target.unlink()
                    target.unlink()
                uki_directory |= reader.uki_directory
                if metrics is not None:
                    metrics.setdefault('reader_margin_s', []).append(
                        reader.deadline - time.monotonic())
                partition.unlink()
                continue
            if nbd_bytes(image, scratch, start + 1080, 2) != b'\x53\xef':
                continue
            ext4_count += 1
            partition = work / 'partition.ext4'
            ext4_partition(image, scratch, start, size, partition, written)
            reader = Ext4Reader(partition, budget)
            root_names = {name for _, mode, name, _ in directory_entries(reader, 2)
                          if stat.S_ISDIR(mode)}
            roots = (('/boot', 'initrd'), ('/boot', 'kernel'),
                     ('/usr/lib/modules', 'module'),
                     ('/var/log/journal', 'journal')) if {'etc', 'usr'} <= root_names else (
                         ('/', 'initrd'), ('/', 'kernel'))
            for root, kind in roots:
                for inode, _, label, expected_size in artifact_entries(reader, root, kind):
                    target = work / f'artifact-{count}'
                    dump_inode(reader, inode, target, expected_size)
                    if kind == 'kernel':
                        installed_kernels += 1
                    count += 1
                    with pause_reader(reader):
                        yield target, kind, label, work
                    target.unlink()
            if metrics is not None:
                metrics.setdefault('reader_margin_s', []).append(
                    reader.deadline - time.monotonic())
            partition.unlink()
        if not (ext4_count or fat_count) or not count:
            raise RuntimeError('image has no inspectable initramfs, compressed module or journal')
        if metrics is not None:
            metrics['installed_kernels'] = installed_kernels
            metrics['uki_kernels'] = uki_kernels
        if (require_kernel == 'uki' or uki_directory) and not uki_kernels:
            raise RuntimeError('image has no UKI .linux kernel')
        if require_kernel == 'installed' and not (uki_directory or uki_kernels or installed_kernels):
            raise RuntimeError('image has no installed vmlinuz kernel')


def scan_journal(path, label, patterns, work, failures, budget=None):
    budget = budget or ExpansionBudget(work)
    if path.stat().st_size > MAX_ARTIFACT_FILE:
        raise RuntimeError('journal file exceeds size limit')
    root = toolroot_dir()
    tool = root / 'usr/bin/journalctl'
    shared = root / 'usr/lib/x86_64-linux-gnu/systemd'
    if not tool.is_file() or not next(shared.glob('libsystemd-shared-*.so'), None):
        raise RuntimeError('missing journalctl or its shared library in tool root')
    env = toolroot_env()
    with tempfile.TemporaryDirectory(prefix='journal-', dir=work) as temporary:
        export = Path(temporary) / 'journal.export'
        command = [str(tool), f'--file={path}', '--output=export', '--no-pager']
        with export.open('wb') as stream:
            with bounded.start(command, seconds=STREAM_SECONDS, file_size=0, stdout=bounded.PIPE,
                               env=env) as process:
                budget.copy(process.stdout, stream)
                process.finish()
        for found, offset in sorted(hits(file_chunks(export), patterns).items()):
            failures.append(f'{label}: {found} at exported byte {offset}')


def debian_guest_stage(stage):
    """Why a stage is not one of the Debian base's, whose programs the builder guest compiles
    (image/guest-build.sh), or None when it is: its manifest's one distribution line is dist=debian
    (exactly one dist= line, of that value) and its base file says debian; its guest build script is byte for byte image/guest-build.sh of the commit
    the manifest names, and listed in the manifest by that digest (exactly one outer_commit line,
    and exactly one line for guest-build.sh, with that digest); and it holds nothing of the
    earlier base's guest build (ask-build.sh, ask-src/)."""
    manifest = (stage / 'manifest').read_text(errors='replace').splitlines()
    if [line for line in manifest if line.startswith('dist=')] != ['dist=debian']:
        return 'its manifest does not declare dist=debian as its one distribution'
    if not (stage / 'bases').is_file() or (stage / 'bases').read_text().split() != ['debian']:
        return 'its base file does not say debian'
    if (stage / 'ask-build.sh').exists() or (stage / 'ask-src').exists():
        return "it holds the earlier base's guest build (ask-build.sh or ask-src)"
    script = stage / 'guest-build.sh'
    commits = [line[len('outer_commit='):] for line in manifest if line.startswith('outer_commit=')]
    if not script.is_file() or script.is_symlink() or len(commits) != 1 or \
            not re.fullmatch(r'[0-9a-f]{40}', commits[0]):
        return 'it has no guest build script, or its manifest names no one commit'
    # The tracked script at that commit: git, started within bounds as every program here is.
    shown = bounded.run(['git', '-C', str(ROOT), 'show', f'{commits[0]}:image/guest-build.sh'],
                        seconds=60, file_size=0, output=4 * 1024 * 1024, check=False)
    data = script.read_bytes()
    if shown.returncode != 0 or shown.stdout != data:
        return f'its guest-build.sh is not image/guest-build.sh of {commits[0][:12]}'
    digest = hashlib.sha256(data).hexdigest()
    if [line for line in manifest if line.endswith('  guest-build.sh')] != [f'{digest}  guest-build.sh']:
        return 'its manifest does not list its guest-build.sh once, by that digest'
    return None


def staged_programs(stage):
    """The staged ELF programs of a stage. None is required only of a stage of the Debian base
    (debian_guest_stage): there the builder guest compiles every program and the scan of the
    image reads them as installed; any other stage without one is refused."""
    required(stage / 'manifest')
    services = []
    for path in stage.rglob('*'):
        if path.is_file():
            with path.open('rb') as stream:
                if stream.read(4) == b'\x7fELF':
                    services.append(path)
    if not services:
        why = debian_guest_stage(stage)
        if why is not None:
            raise RuntimeError(f'no staged service binaries found, and the stage is not a Debian guest-build stage: {why}')
    return services


def main():
    if len(sys.argv) != 4:
        raise RuntimeError('usage: check.py KERNEL_OUT STAGED_PAYLOAD QCOW2_IMAGE')
    kernel, stage, image = map(Path, sys.argv[1:])
    # Before anything is read or scanned: an account named by the base cannot be judged.
    refusal = account_refusal(stage)
    if refusal:
        print(f'way-reprobuild: REFUSED {refusal}', file=sys.stderr)
        return 2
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
    services = staged_programs(stage)
    files += [(f'staged {path.relative_to(stage)}', path) for path in services]
    failures = []
    for label, path in files:
        for found, offset in sorted(hits(file_chunks(path), patterns).items()):
            failures.append(f'{label}: {found} at byte {offset}')
    for found, offset in sorted(hits([embedded_config(vmlinux)], patterns).items()):
        failures.append(f'embedded kernel configuration: {found} at byte {offset}')
    required(image)
    info = json.loads(bounded.run(['qemu-img', 'info', '--output=json', image], seconds=QUERY_SECONDS,
                                  file_size=0, output=1024 * 1024).text())
    if info.get('format') != 'qcow2' or info.get('backing-filename'):
        raise RuntimeError('image must be a standalone qcow2')
    required_kernel = expected_image_kernel(stage, image)
    scratch = scratch_dir()
    check_disk_space(scratch)
    # Scan every sector, including all partitions and filesystem data. Checking
    # free sectors too catches remnants from image assembly.
    for found, offset in sorted(hits(nbd_chunks(image, scratch), patterns).items()):
        failures.append(f'image disk: {found} at byte {offset}')
    expanded_count = 0
    budget = ExpansionBudget(scratch)
    metrics = {}
    for path, kind, label, work in compressed_image_files(
            image, scratch, budget, metrics, required_kernel):
        if kind == 'initrd':
            scan_expanded(path, label, patterns, work, failures, budget, archive=True)
        elif kind == 'kernel':
            scan_image_kernel(path, label, patterns, work, failures, budget)
        elif kind == 'module':
            scan_expanded(path, label, patterns, work, failures, budget)
        elif kind == 'journal':
            scan_journal(path, label, patterns, work, failures, budget)
        else:
            for found, offset in sorted(hits(file_chunks(path), patterns).items()):
                failures.append(f'{label}: {found} at file byte {offset}')
        expanded_count += 1
    for failure in failures:
        print(f'way-reprobuild: FAIL {failure}', file=sys.stderr)
    if failures:
        return 1
    margin = min(metrics['reader_margin_s'])
    print(f'way-reprobuild: PASS kernel_images=2 modules={len(module_names)} '
          f'staged_elf={len(services)} image=1 expanded={expanded_count} '
          f'installed_kernels={metrics["installed_kernels"]} '
          f'uki_kernels={metrics["uki_kernels"]} '
          f'reader_min_margin_s={margin:.1f}')
    return 0


def cli():
    """The one top-level handler: whatever fails inside (a program the helper refused, a check
    of the scanner's own, an exception nobody foresaw) ends in one line, 'way-reprobuild: ERROR
    <reason>', folded, cleaned of control bytes and bounded in length, and status 2."""
    try:
        return main()
    except (OSError, RuntimeError, ValueError) as error:
        print(f'way-reprobuild: ERROR {bounded.fold(error, 400)}', file=sys.stderr)
    except Exception as error:  # pylint: disable=broad-except
        print(f'way-reprobuild: ERROR unexpected {type(error).__name__}: {bounded.fold(error, 300)}',
              file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(cli())
