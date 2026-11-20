#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recover a preview VM's disk from outside the VM (docs/preview-recovery.md).

Needs nothing from inside the broken VM: only its disk file, the pristine preview image of the
same build, and qemu-img; save-home reads the root filesystem with this repository's own reader
(tools/readback.py, Python only). Runs as an ordinary user; mounts nothing; never opens a device;
writes only the new paths it is given. A disk that a running VM (or any
other program) has open is refused before anything is read: qemu-img reports the image lock
QEMU holds on it, and that lock stays honoured while the tool reads (no --force-share).

  boot-chain BROKEN PRISTINE OUTPUT
      OUTPUT is BROKEN with its whole boot chain taken from PRISTINE: the BIOS boot code in the
      first sector, the BIOS boot partition, the EFI system partition and the boot partition.
      The root filesystem (accounts, setup choices, home folders, everything installed) is
      BROKEN's, untouched. Refused unless both disks have the same partition table and the same
      root filesystem identity, i.e. PRISTINE is the image BROKEN was installed from.
  save-home BROKEN DIRECTORY
      Copies /home and /etc/way/setup out of BROKEN's root filesystem into a new DIRECTORY,
      before the disk is replaced by a fresh installation: regular files and folders only (links,
      pipes, sockets and devices are counted, not copied), within the bounds of SAVE_BOUNDS, and
      nothing at all if the filesystem is refused. It is read as it stands: a journal the broken
      VM did not finish is not replayed. Owners are not kept, nor set-id bits; the owner's read
      and write are added to every mode and group and world write removed.
"""
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import readback  # noqa: E402  pylint: disable=wrong-import-position

ESP = uuid.UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
XBOOTLDR = uuid.UUID('bc13c2ff-59e6-4262-a352-b275fd6f7172')
BIOS_BOOT = uuid.UUID('21686148-6449-6e6f-744e-656564454649')
ROOT_X86_64 = uuid.UUID('4f68bce3-e8cd-4db1-96e7-fbcaf984b709')
BOOT_CODE = 440
CHUNK = 4 * 1024 * 1024
# What save-home copies at most; the byte bounds are the root filesystem's size (a tester's own
# files, which nothing here reads: they are copied in pieces, holes kept). The recovery
# walk's /home holds 7 files in 6 folders; a walked disk's /home, /etc and /var/log together
# 1155 files and 398 folders, 10 deep. These leave room for a tester's long use of the preview.
SAVE_BOUNDS = readback.Bounds(entries=1_000_000, depth=64, directory=16 * 1024 ** 2,
                              metadata=2 * 1024 ** 3, seconds=3600, path=3072)


class Refused(Exception):
    pass


def regular(path, new=False):
    path = Path(path).absolute()
    if new:
        if path.exists() or path.is_symlink():
            raise Refused(f'{path} exists: give a new path')
        if not path.parent.is_dir():
            raise Refused(f'{path.parent} is not a directory')
        return path
    if path.is_symlink() or not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise Refused(f'{path} is not a regular file (devices and links are refused)')
    return path


def qemu_img(*args):
    """Run qemu-img with QEMU's image locking as it is (never --force-share). A disk that a
    running VM, qemu-nbd or another qemu-img holds is refused in one line."""
    result = subprocess.run(['qemu-img', *map(str, args)], capture_output=True, text=True)
    if result.returncode:
        text = result.stderr.strip()
        if 'lock' in text:
            raise Refused(f'{args[-1]} is open in a running VM or another program ({text.splitlines()[0]}): '
                          'shut the VM down first')
        raise Refused(f'qemu-img {args[0]}: {text[-300:]}')
    return result.stdout


def not_in_use(image):
    """The image's description, read with its lock honoured: refused while it is open."""
    info = json.loads(qemu_img('info', '--output=json', image))
    if info.get('backing-filename'):
        raise Refused(f'{image} has a backing file: convert it to a standalone image first')
    return info


def to_raw(image, raw):
    info = not_in_use(image)
    qemu_img('convert', '-O', 'raw', image, raw)
    return info


def gpt(raw):
    """[(type, unique id, first byte, length)] of a raw disk, checked."""
    with raw.open('rb') as disk:
        disk.seek(512)
        header = disk.read(512)
        if header[:8] != b'EFI PART':
            raise Refused(f'{raw.name}: no GPT')
        size, crc = struct.unpack_from('<II', header, 12)
        copy = bytearray(header[:size])
        copy[16:20] = bytes(4)
        if not 92 <= size <= 512 or zlib.crc32(copy) != crc:
            raise Refused(f'{raw.name}: damaged GPT header')
        table, count, entry, table_crc = struct.unpack_from('<QIII', header, 72)
        if not 1 <= count <= 1024 or not 128 <= entry <= 4096 or \
                not 2 <= table or table * 512 + count * entry > raw.stat().st_size:
            raise Refused(f'{raw.name}: invalid GPT table')
        disk.seek(table * 512)
        data = disk.read(count * entry)
        if zlib.crc32(data) != table_crc:
            raise Refused(f'{raw.name}: damaged GPT table')
    found = []
    for index in range(count):
        part = data[index * entry:(index + 1) * entry]
        if part[:16] == bytes(16):
            continue
        first, last = struct.unpack_from('<QQ', part, 32)
        found.append((uuid.UUID(bytes_le=part[:16]), uuid.UUID(bytes_le=part[16:32]),
                      first * 512, (last + 1 - first) * 512))
    return found


def read_at(raw, offset, size):
    with raw.open('rb') as disk:
        disk.seek(offset)
        return disk.read(size)


def ext4_uuid(raw, offset):
    block = read_at(raw, offset + 1024, 1024)
    if block[0x38:0x3a] != b'\x53\xef':
        return None
    return uuid.UUID(bytes=block[0x68:0x78])


def copy_range(source, target, offset, length):
    with source.open('rb') as reader, target.open('r+b') as writer:
        reader.seek(offset)
        writer.seek(offset)
        left = length
        while left:
            piece = reader.read(min(CHUNK, left))
            if not piece:
                raise Refused('short read from the pristine image')
            writer.write(piece)
            left -= len(piece)


def boot_chain(broken, pristine, output):
    broken, pristine, output = regular(broken), regular(pristine), regular(output, new=True)
    not_in_use(broken)
    not_in_use(pristine)
    with tempfile.TemporaryDirectory(prefix='.preview-recover-', dir=output.parent) as work:
        work = Path(work)
        mine, theirs = work / 'broken.raw', work / 'pristine.raw'
        to_raw(broken, mine)
        to_raw(pristine, theirs)
        layout = gpt(mine)
        if mine.stat().st_size != theirs.stat().st_size or gpt(theirs) != layout:
            raise Refused('the two disks have different partition tables: '
                          'use the pristine image this disk was installed from')
        roots = [part for part in layout if part[0] == ROOT_X86_64]
        if len(roots) != 1:
            raise Refused('no single root partition')
        _, _, offset, _ = roots[0]
        own, origin = ext4_uuid(mine, offset), ext4_uuid(theirs, offset)
        if own is None or own != origin:
            raise Refused(f'root filesystem {own} is not the pristine image\'s ({origin}): '
                          'use the pristine image of the same build')
        chain = [part for part in layout if part[0] in (ESP, XBOOTLDR, BIOS_BOOT)]
        if not any(part[0] == ESP for part in chain) or not any(part[0] == XBOOTLDR for part in chain):
            raise Refused('the disk has no EFI or no boot partition')
        copy_range(theirs, mine, 0, BOOT_CODE)
        for kind, _, start, length in chain:
            copy_range(theirs, mine, start, length)
            print(f'preview-recover: restored {kind} partition ({length >> 20} MiB) from the pristine image')
        theirs.unlink()
        qemu_img('convert', '-O', 'qcow2', mine, output)
    print(f'preview-recover: boot chain restored; root filesystem {own} kept as it was: {output}')


def save_home(broken, directory):
    broken, directory = regular(broken), regular(directory, new=True)
    not_in_use(broken)
    with tempfile.TemporaryDirectory(prefix='.preview-recover-', dir=directory.parent) as work:
        raw = Path(work) / 'broken.raw'
        to_raw(broken, raw)
        roots = [part for part in gpt(raw) if part[0] == ROOT_X86_64]
        if len(roots) != 1:
            raise Refused('no single root partition')
        try:
            with readback.Reader(raw, roots[0][2], SAVE_BOUNDS) as image:
                kinds = image.kind('/home'), image.kind('/etc/way/setup')
            if kinds != ('folder', 'file'):
                raise readback.Refused('/home is not a folder or /etc/way/setup not a regular file')
            done = readback.extract(raw, directory, [('/home', 'home'), ('/etc/way/setup', 'etc-way/setup')],
                                    strict=False, bounds=SAVE_BOUNDS, offset=roots[0][2])
        except readback.Refused as error:
            raise Refused(f'the root filesystem was not read, nothing was copied: {error}') from None
    # The setup record is one of the files.
    left = f'; {done["skipped"]} links and special files of /home not copied' if done['skipped'] else ''
    print(f'preview-recover: {done["files"] - 1} files of /home and the setup record copied to {directory}{left}')


def main():
    try:
        if len(sys.argv) == 5 and sys.argv[1] == 'boot-chain':
            boot_chain(*sys.argv[2:])
        elif len(sys.argv) == 4 and sys.argv[1] == 'save-home':
            save_home(*sys.argv[2:])
        else:
            print(__doc__.split('\n\n', 1)[1], file=sys.stderr)
            return 2
    except (Refused, OSError, subprocess.CalledProcessError) as error:
        print(f'preview-recover: refused: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    if not shutil.which('qemu-img'):
        sys.exit('preview-recover: qemu-img is required')
    sys.exit(main())
