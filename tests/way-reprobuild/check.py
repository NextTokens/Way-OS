#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject build-machine identifiers in deliverable binaries and disk contents."""
import getpass
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def needles():
    values = {
        'project path': str(ROOT),
        'home path': str(Path.home()),
        'user name': getpass.getuser(),
        'host name': socket.gethostname(),
    }
    return [(label, value.encode(encoding)) for label, value in values.items()
            for encoding in ('utf-8', 'utf-16le') if value]


def hits(chunks, patterns):
    longest = max(map(lambda pair: len(pair[1]), patterns))
    tail = b''
    found = {}
    base = 0
    for chunk in chunks:
        data = tail + chunk
        for label, pattern in patterns:
            offset = data.find(pattern)
            if offset >= 0:
                found.setdefault(label, base - len(tail) + offset)
        tail = data[-longest + 1:] if longest > 1 else b''
        base += len(chunk)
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


def nbd_chunks(image, scratch):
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
                    for offset in range(0, size, 4 * 1024 * 1024):
                        length = min(4 * 1024 * 1024, size - offset)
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
    required(image)
    info = json.loads(subprocess.check_output(
        ['qemu-img', 'info', '--output=json', str(image)], text=True))
    if info.get('format') != 'qcow2' or info.get('backing-filename'):
        raise RuntimeError('image must be a standalone qcow2')
    scratch = ROOT / 'local/tmp/way-reprobuild'
    scratch.mkdir(parents=True, exist_ok=True)
    # Scan every sector, including all partitions and filesystem data. Checking
    # free sectors too catches remnants from image assembly.
    for found, offset in sorted(hits(nbd_chunks(image, scratch), patterns).items()):
        failures.append(f'image disk: {found} at byte {offset}')
    for failure in failures:
        print(f'way-reprobuild: FAIL {failure}', file=sys.stderr)
    if failures:
        return 1
    print(f'way-reprobuild: PASS kernel_images=2 modules={len(module_names)} '
          f'staged_elf={len(services)} image=1')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'way-reprobuild: ERROR {error}', file=sys.stderr)
        sys.exit(2)
