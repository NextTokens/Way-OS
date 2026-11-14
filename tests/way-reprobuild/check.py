#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject build-machine identifiers in deliverable binaries and disk contents."""
import getpass
import gzip
import json
import mmap
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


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
        return gzip.decompress(data[start + 8:end])


def decompressor(path):
    with path.open('rb') as stream:
        magic = stream.read(6)
    if magic.startswith(b'\x1f\x8b'):
        return ['gzip', '-dc', str(path)]
    if magic.startswith(b'\xfd7zXZ\x00'):
        return ['xz', '-dc', str(path)]
    if magic.startswith(b'\x28\xb5\x2f\xfd'):
        return ['zstd', '-dc', str(path)]
    if magic.startswith(b'\x04\x22\x4d\x18'):
        return ['lz4', '-dc', str(path)]
    raise RuntimeError(f'unknown compressed format: {path.name}')


def decompress(path, output):
    command = decompressor(path)
    toolroot = ROOT / 'local/toolroot/usr/bin' / command[0]
    if not toolroot.is_file():
        raise RuntimeError(f'missing {command[0]} in tool root; run tools/fetch-toolroot.sh')
    command[0] = str(toolroot)
    with output.open('wb') as stream:
        subprocess.run(command, stdout=stream, stderr=subprocess.PIPE, check=True)


MODULE_SUFFIXES = ('.ko.zst', '.ko.xz', '.ko.gz', '.ko.lz4')


def cpio_modules(archive, work):
    """Yield compressed modules inside a newc initramfs without extracting paths."""
    with archive.open('rb') as stream:
        while header := stream.read(110):
            if len(header) != 110:
                break
            if header[:6] not in (b'070701', b'070702'):
                # Concatenated archives can have zero padding between members.
                stream.seek(-109, os.SEEK_CUR)
                continue
            size = int(header[54:62], 16)
            name_size = int(header[94:102], 16)
            if not 1 <= name_size <= 4096:
                raise RuntimeError('invalid initramfs cpio name')
            name = stream.read(name_size).rstrip(b'\0').decode('utf-8', 'replace')
            stream.seek((-110 - name_size) % 4, os.SEEK_CUR)
            if name.endswith(MODULE_SUFFIXES):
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
            else:
                stream.seek(size, os.SEEK_CUR)
            stream.seek((-size) % 4, os.SEEK_CUR)


def scan_expanded(path, label, patterns, work, failures, archive=False):
    with tempfile.TemporaryDirectory(prefix='decompress-', dir=work) as temporary:
        output = Path(temporary) / 'expanded'
        decompress(path, output)
        for found, offset in sorted(hits(file_chunks(output), patterns).items()):
            failures.append(f'{label}: {found} at decompressed byte {offset}')
        if archive:
            for name, module in cpio_modules(output, Path(temporary)):
                scan_expanded(module, f'{label} module {name}', patterns, work, failures)


def ext4_partition(raw, start, size, output):
    with raw.open('rb') as source, output.open('wb') as target:
        source.seek(start)
        remaining = size
        while remaining:
            block = source.read(min(4 * 1024 * 1024, remaining))
            if not block:
                raise RuntimeError('truncated image partition')
            target.write(block)
            remaining -= len(block)


def debugfs_dump(partition, source, destination):
    destination.mkdir()
    result = subprocess.run(['debugfs', '-R', f'rdump {source} {destination}',
                             str(partition)], capture_output=True, text=True)
    if result.returncode or 'File not found' in result.stderr:
        raise RuntimeError(f'cannot read {source} from image ext4 partition: {result.stderr.strip()}')


def compressed_image_files(image, scratch):
    """Copy only ext4 partitions to private files; debugfs never mounts the host."""
    with tempfile.TemporaryDirectory(prefix='expanded-', dir=scratch) as temporary:
        work = Path(temporary)
        raw = work / 'disk.raw'
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4096',
                        str(image), str(raw)], check=True)
        table = json.loads(subprocess.check_output(['sfdisk', '-J', str(raw)], text=True))
        sector = table['partitiontable']['sectorsize']
        count = 0
        for index, entry in enumerate(table['partitiontable']['partitions']):
            start, size = entry['start'] * sector, entry['size'] * sector
            with raw.open('rb') as stream:
                stream.seek(start + 1080)  # ext4 superblock magic
                if stream.read(2) != b'\x53\xef':
                    continue
            partition = work / 'partition.ext4'
            ext4_partition(raw, start, size, partition)
            listing = subprocess.check_output(
                ['debugfs', '-R', 'ls -p /', str(partition)], stderr=subprocess.DEVNULL,
                text=True)
            if '/etc/' in listing and '/usr/' in listing:
                roots = ('/boot', '/usr/lib/modules', '/var/log/journal')
            else:
                roots = ('/',)
            for number, root in enumerate(roots):
                target = work / f'files-{index}-{number}'
                debugfs_dump(partition, root, target)
                for path in target.rglob('*'):
                    if path.is_symlink() or not path.is_file():
                        continue
                    if path.name.startswith('initrd.img-') or path.name.endswith(MODULE_SUFFIXES) or path.name.endswith(('.journal', '.journal~')):
                        count += 1
                        yield path, f'image {root}/{path.relative_to(target)}', work
            partition.unlink()
        if count == 0:
            raise RuntimeError('image has no initramfs, compressed module or journal to inspect')


def scan_journal(path, label, patterns, work, failures):
    tool = ROOT / 'local/toolroot/usr/bin/journalctl'
    if not tool.is_file():
        raise RuntimeError('missing journalctl in tool root; run tools/fetch-toolroot.sh')
    export = work / 'journal.export'
    with export.open('wb') as stream:
        subprocess.run([str(tool), f'--file={path}', '--output=export',
                        '--no-pager'], stdout=stream, stderr=subprocess.PIPE, check=True)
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
    scratch = ROOT / 'local/tmp/way-repro2'
    scratch.mkdir(parents=True, exist_ok=True)
    # Scan every sector, including all partitions and filesystem data. Checking
    # free sectors too catches remnants from image assembly.
    for found, offset in sorted(hits(nbd_chunks(image, scratch), patterns).items()):
        failures.append(f'image disk: {found} at byte {offset}')
    expanded_count = 0
    for path, label, work in compressed_image_files(image, scratch):
        if path.name.startswith('initrd.img-'):
            scan_expanded(path, label, patterns, work, failures, archive=True)
        elif path.name.endswith(MODULE_SUFFIXES):
            scan_expanded(path, label, patterns, work, failures)
        else:
            scan_journal(path, label, patterns, work, failures)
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
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'way-reprobuild: ERROR {error}', file=sys.stderr)
        sys.exit(2)
