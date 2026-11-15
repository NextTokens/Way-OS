#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rebuild the builder's two ext4 filesystems without guest write history."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from compare_ext4 import compare as compare_ext4, entries as ext4_entries, load_excludes

ROOT = Path(__file__).resolve().parent.parent
ROOT_TYPE = uuid.UUID('4f68bce3-e8cd-4db1-96e7-fbcaf984b709')
BOOT_TYPE = uuid.UUID('bc13c2ff-59e6-4262-a352-b275fd6f7172')
ESP_TYPE = uuid.UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
FEATURES = ('has_journal,ext_attr,resize_inode,dir_index,orphan_file,filetype,'
            'extent,64bit,flex_bg,metadata_csum_seed,sparse_super,large_file,'
            'huge_file,dir_nlink,extra_isize,metadata_csum')
E2FSPROGS = ROOT / 'local/toolroot/usr/sbin'
E2FSPROGS_CONFIG = ROOT / 'image/mke2fs.conf'
E2FSPROGS_VERSION = '1.47.2'


def require_e2fsprogs():
    for name in ('mke2fs', 'debugfs', 'e2fsck'):
        result = subprocess.run([str(E2FSPROGS / name), '-V'],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, check=True)
        if f'{name} {E2FSPROGS_VERSION} ' not in result.stdout:
            raise RuntimeError(f'{name} must be e2fsprogs {E2FSPROGS_VERSION}')
    if not E2FSPROGS_CONFIG.is_file() or not (E2FSPROGS / 'tune2fs').is_file():
        raise RuntimeError('pinned e2fsprogs tools or configuration missing')


def identity(outer, kernel, label):
    value = hashlib.sha256(f'waylinux-image-v1:{outer}:{kernel}:{label}'.encode()).digest()
    return str(uuid.UUID(bytes=value[:16], version=5))


def private(path):
    path = Path(path).absolute()
    if path != path.resolve(strict=True) or not path.is_relative_to(ROOT / 'local'):
        raise ValueError('image files must be real paths under local/')
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('image files must be private regular files')
    return path


def sized_file(path, size):
    if size <= 0:
        raise ValueError('invalid file size')
    # NTFS3 with prealloc intermittently rejects both a large seek/write and
    # ftruncate to the partition size. Grow the file with sequential writes.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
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
    info = subprocess.run(['qemu-img', 'info', '--output=json', str(qcow2)],
                          capture_output=True, text=True, check=True)
    size = json.loads(info.stdout)['virtual-size']
    if not isinstance(size, int) or size <= 0 or size > 64 * 1024**3:
        raise ValueError('invalid builder virtual size')
    try:
        sized_file(raw, size)
        # -n keeps qemu-img off NTFS3's intermittently unsupported resize path;
        # -S 0 writes every block without punch-hole or sparse seeks.
        subprocess.run(['qemu-img', 'convert', '-n', '-O', 'raw', '-S', '0',
                        str(qcow2), str(raw)], check=True)
    except BaseException:
        raw.unlink(missing_ok=True)
        raise


def partitions(raw):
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
    if set(result) != {'root', 'boot', 'esp'}:
        raise ValueError('builder disk lacks root, boot or EFI partition')
    return result


def crc32c(data):
    crc = 0xffffffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc


def clamp_superblock(image, epoch):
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
    with raw.open('rb') as stream:
        stream.seek(extent[0] + 1024)
        block = stream.read(1024)
    if block[56:58] != b'\x53\xef' or struct.unpack_from('<I', block, 0x18)[0] != 2:
        raise ValueError('source is not 4 KiB ext4')
    inodes = struct.unpack_from('<I', block, 0)[0]
    reserved = struct.unpack_from('<I', block, 8)[0]
    blocks = struct.unpack_from('<I', block, 4)[0]
    if not blocks or reserved > blocks:
        raise ValueError('invalid source reserved block count')
    label = block[0x78:0x88].split(b'\0', 1)[0].decode('ascii')
    return inodes, label, reserved, blocks


def source_uuid(raw, extent):
    with raw.open('rb') as stream:
        stream.seek(extent[0] + 1024 + 0x68)
        return str(uuid.UUID(bytes=stream.read(16)))


def patch_esp_boot_uuid(raw, extent, old, new):
    if old == new:
        return
    with raw.open('r+b') as stream:
        stream.seek(extent[0])
        volume = bytearray(stream.read(extent[1]))
        sector = struct.unpack_from('<H', volume, 11)[0]
        per_cluster = volume[13]
        reserved = struct.unpack_from('<H', volume, 14)[0]
        fats = volume[16]
        fat_sectors = struct.unpack_from('<I', volume, 36)[0]
        total_sectors = struct.unpack_from('<I', volume, 32)[0]
        root_cluster = struct.unpack_from('<I', volume, 44)[0]
        if (sector != 512 or not per_cluster or per_cluster & (per_cluster - 1) or
                fats not in (1, 2) or total_sectors * sector > len(volume)):
            raise ValueError('unsupported EFI FAT32 geometry')
        cluster_size = sector * per_cluster
        data_start = (reserved + fats * fat_sectors) * sector
        count = (total_sectors - reserved - fats * fat_sectors) // per_cluster

        def chain(first):
            seen = set()
            cluster = first
            while True:
                if cluster < 2 or cluster >= count + 2 or cluster in seen:
                    raise ValueError('invalid EFI FAT file chain')
                seen.add(cluster)
                yield data_start + (cluster - 2) * cluster_size
                following = struct.unpack_from('<I', volume, reserved * sector + cluster * 4)[0] & 0x0fffffff
                if following >= 0x0ffffff8:
                    return
                cluster = following

        def find(directory, short_name):
            for base in chain(directory):
                for pos in range(base, base + cluster_size, 32):
                    first, attribute = volume[pos], volume[pos + 11]
                    if first == 0:
                        return None
                    if first == 0xe5 or attribute == 0x0f or attribute & 0x08:
                        continue
                    if volume[pos:pos + 11] == short_name:
                        first_cluster = (struct.unpack_from('<H', volume, pos + 20)[0] << 16 |
                                         struct.unpack_from('<H', volume, pos + 26)[0])
                        return first_cluster, struct.unpack_from('<I', volume, pos + 28)[0], attribute
            return None

        efi = find(root_cluster, b'EFI        ')
        if efi is None or not efi[2] & 0x10:
            raise ValueError('EFI FAT lacks EFI directory')
        changed = False
        for folder in (b'UBUNTU     ', b'BOOT       '):
            directory = find(efi[0], folder)
            if directory is None:
                continue
            if not directory[2] & 0x10:
                raise ValueError('EFI FAT boot folder is not a directory')
            config = find(directory[0], b'GRUB    CFG')
            if config is None:
                continue
            if config[2] & 0x10 or config[1] > 1024 * 1024:
                raise ValueError('invalid EFI GRUB config')
            locations = list(chain(config[0]))
            if len(locations) * cluster_size < config[1]:
                raise ValueError('truncated EFI GRUB config')
            data = bytearray().join(volume[base:base + cluster_size] for base in locations)[:config[1]]
            replaced = data.replace(old.encode('ascii'), new.encode('ascii'))
            if replaced != data:
                for index, base in enumerate(locations):
                    start = index * cluster_size
                    if start >= len(replaced):
                        break
                    length = min(cluster_size, len(replaced) - start)
                    volume[base:base + length] = replaced[start:start + length]
                changed = True
        if changed:
            stream.seek(extent[0])
            stream.write(volume)


def reject_old_uuids(raw, old_uuids, new_uuids):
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


def rewrite_uuid_references(raw, old_uuids, new_uuids):
    pairs = [(old.encode('ascii'), new.encode('ascii'))
             for old, new in zip(old_uuids, new_uuids) if old != new]
    if not pairs:
        return
    # GRUB's uncompressed BIOS core is present both in the BIOS boot partition
    # and in /boot/grub/i386-pc/core.img. Rewrite both copies, plus EFI loader
    # payloads, without depending on their ext4 or FAT directory locations.
    with raw.open('r+b') as stream:
        offset = 0
        tail = b''
        while data := stream.read(1024 * 1024):
            block = tail + data
            keep = 80 if len(data) == 1024 * 1024 else 0
            output = block[:-keep] if keep else block
            for old, new in pairs:
                output = output.replace(old, new)
            if output != block[:len(output)]:
                stream.seek(offset)
                stream.write(output)
                stream.seek(offset + len(output) + keep)
            offset += len(output)
            tail = block[-keep:] if keep else b''
        if tail:
            output = tail
            for old, new in pairs:
                output = output.replace(old, new)
            if output != tail:
                stream.seek(offset)
                stream.write(output)


def canonicalize_fat(raw, extent, epoch, outer, kernel):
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
        volume_id = hashlib.sha256(
            f'waylinux-image-v1:{outer}:{kernel}:efi-volume'.encode()).digest()[:4]
        backup = struct.unpack_from('<H', volume, 50)[0]
        fsinfo = struct.unpack_from('<H', volume, 48)[0]
        for boot_sector in (0, backup):
            if boot_sector < reserved:
                volume[boot_sector * sector + 67:boot_sector * sector + 71] = volume_id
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


def restore_attributes(archive, image):
    value_file = image.with_name(image.name + '.attribute')
    modes = []
    fractional_mtimes = {}
    try:
        with tarfile.open(archive, 'r|gz') as source:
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
                    value_file.write_bytes(value.encode('utf-8', 'surrogateescape'))
                    command = f'ea_set -f {value_file} /{name} {attribute}'
                    done = subprocess.run([str(E2FSPROGS / 'debugfs'), '-w', '-R', command, str(image)],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    if done.returncode or b'error' in done.stderr.lower():
                        raise RuntimeError(f'cannot restore ext4 attribute for {name}')
        if modes:
            commands = image.with_name(image.name + '.modes')
            try:
                commands.write_text('\n'.join(modes) + '\n')
                subprocess.run([str(E2FSPROGS / 'debugfs'), '-w', '-f', str(commands),
                                str(image)], stdout=subprocess.DEVNULL, check=True)
            finally:
                commands.unlink(missing_ok=True)
    finally:
        value_file.unlink(missing_ok=True)
    return fractional_mtimes


def restore_fractional_mtimes(image, times):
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
        done = subprocess.run([str(E2FSPROGS / 'debugfs'), '-w', '-f', str(commands), str(image)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if done.returncode or b'error' in done.stderr.lower():
            raise RuntimeError('cannot restore fractional ext4 mtimes')


def rebuild(raw, extent, archive, image, epoch, fs_uuid, hash_seed):
    inodes, label, reserved, blocks = source_geometry(raw, extent)
    sized_file(image, extent[1])
    env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(epoch), SOURCE_DATE_EPOCH=str(epoch),
               TZ='UTC', LC_ALL='C.UTF-8', MKE2FS_CONFIG=str(E2FSPROGS_CONFIG))
    command = [str(E2FSPROGS / 'mke2fs'), '-q', '-F', '-t', 'ext4', '-b', '4096', '-I', '256',
               '-N', str(inodes), '-m', str(round(100 * reserved / blocks)), '-L', label, '-U', fs_uuid,
               '-O', FEATURES,
               '-E', 'lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0',
               '-d', '-', str(image)]
    unzip = subprocess.Popen(['gzip', '-dc', str(archive)], stdout=subprocess.PIPE)
    try:
        subprocess.run(command, stdin=unzip.stdout, env=env, check=True)
    finally:
        unzip.stdout.close()
    if unzip.wait() != 0:
        raise RuntimeError('cannot decompress deterministic archive')
    subprocess.run([str(E2FSPROGS / 'tune2fs'), '-r', str(reserved), str(image)],
                   stdout=subprocess.DEVNULL, check=True, env=env)
    fractional_mtimes = restore_attributes(archive, image)
    subprocess.run([str(E2FSPROGS / 'debugfs'), '-w', '-R', f'set_super_value hash_seed {hash_seed}',
                    str(image)], stdout=subprocess.DEVNULL, check=True)
    checked = subprocess.run([str(E2FSPROGS / 'e2fsck'), '-fyD', str(image)], stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, env=env)
    if checked.returncode not in (0, 1):
        raise RuntimeError(f'e2fsck failed: {checked.stderr.decode(errors="replace")}')
    restore_fractional_mtimes(image, fractional_mtimes)
    clamp_superblock(image, epoch)
    verified = subprocess.run([str(E2FSPROGS / 'e2fsck'), '-fn', str(image)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, env=env)
    if verified.returncode != 0:
        raise RuntimeError(f'rebuilt ext4 is not clean: {verified.stderr.decode(errors="replace")}')


def copy_sparse(source, target, start, length, destination=None):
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
    require_e2fsprogs()
    raw, root_archive, boot_archive = map(private, (raw, root_archive, boot_archive))
    patterns = load_excludes(private(exclusions))
    output = Path(output).absolute()
    if (output != output.parent.resolve(strict=True) / output.name or
            not output.is_relative_to(ROOT / 'local') or output.exists()):
        raise ValueError('output must be a new path under local/')
    layout = partitions(raw)
    parts = {name: output.with_name(output.name + '.' + name)
             for name in ('root', 'boot')}
    complete = False
    try:
        for name, archive in (('root', root_archive), ('boot', boot_archive)):
            rebuild(raw, layout[name], archive, parts[name], epoch,
                    identity(outer, kernel, name + '-uuid'),
                    identity(outer, kernel, name + '-hash'))
            source_part = output.with_name(output.name + '.source-' + name)
            try:
                sized_file(source_part, layout[name][1])
                copy_sparse(raw, source_part, layout[name][0], layout[name][1], 0)
                compare_ext4(source_part, parts[name], name, output.parent, patterns, epoch)
            finally:
                source_part.unlink(missing_ok=True)
        sized_file(output, raw.stat().st_size)
        boundaries = sorted((start, start + length) for name, (start, length)
                            in layout.items() if name != 'esp')
        cursor = 0
        for start, end in boundaries:
            copy_sparse(raw, output, cursor, start - cursor)
            cursor = end
        copy_sparse(raw, output, cursor, raw.stat().st_size - cursor)
        for name, part in parts.items():
            copy_sparse(part, output, 0, layout[name][1], layout[name][0])
        old_uuids = (source_uuid(raw, layout['root']), source_uuid(raw, layout['boot']))
        new_uuids = (identity(outer, kernel, 'root-uuid'),
                     identity(outer, kernel, 'boot-uuid'))
        patch_esp_boot_uuid(output, layout['esp'], old_uuids[1],
                            identity(outer, kernel, 'boot-uuid'))
        canonicalize_fat(output, layout['esp'], epoch, outer, kernel)
        rewrite_uuid_references(output, old_uuids, new_uuids)
        reject_old_uuids(output, old_uuids, new_uuids)
        complete = True
    finally:
        for part in parts.values():
            part.unlink(missing_ok=True)
        if not complete:
            output.unlink(missing_ok=True)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == 'identities':
        for key in ('root_uuid', 'boot_uuid'):
            print(f'{key}={identity(sys.argv[2], sys.argv[3], key.replace("_", "-"))}')
    elif len(sys.argv) == 10 and sys.argv[1] == 'normalize':
        normalize(*sys.argv[2:6], int(sys.argv[6]), sys.argv[7], sys.argv[8], sys.argv[9])
    elif len(sys.argv) == 6 and sys.argv[1] == 'fat':
        raw = private(sys.argv[2])
        canonicalize_fat(raw, partitions(raw)['esp'], int(sys.argv[3]),
                         sys.argv[4], sys.argv[5])
    elif len(sys.argv) == 3 and sys.argv[1] == 'uuids':
        raw = private(sys.argv[2])
        layout = partitions(raw)
        print(source_uuid(raw, layout['root']), source_uuid(raw, layout['boot']))
    elif len(sys.argv) == 4 and sys.argv[1] == 'convert-raw':
        convert_raw(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 7 and sys.argv[1] == 'scan':
        reject_old_uuids(private(sys.argv[2]), (sys.argv[3], sys.argv[4]),
                         (identity(sys.argv[5], sys.argv[6], 'root-uuid'),
                          identity(sys.argv[5], sys.argv[6], 'boot-uuid')))
    else:
        raise SystemExit('usage: reproducible.py identities OUTER KERNEL | convert-raw QCOW2 RAW | normalize RAW ROOT_TAR BOOT_TAR OUTPUT EPOCH OUTER KERNEL STAGED_EXCLUDES | fat RAW EPOCH OUTER KERNEL | uuids RAW | scan RAW OLD_ROOT OLD_BOOT OUTER KERNEL')
