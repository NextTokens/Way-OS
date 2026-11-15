#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Replace and audit all project EFI signatures on a private release image."""
import os
from pathlib import Path
import filecmp
import shutil
import struct
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out, private  # noqa: E402
from release import check_manifest, sections  # noqa: E402

SCRATCH = Path(os.environ['TMPDIR'])
BOOT_TYPE = uuid.UUID('bc13c2ff-59e6-4262-a352-b275fd6f7172')


def command(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def boot_extent(raw):
    with raw.open('rb') as image:
        image.seek(512)
        header = image.read(512)
        if header[:8] != b'EFI PART':
            raise ValueError('release image is not GPT')
        table, count, size = struct.unpack_from('<QII', header, 72)
        if count > 4096 or size != 128:
            raise ValueError('invalid GPT partition table')
        image.seek(table * 512)
        found = None
        for _ in range(count):
            entry = image.read(size)
            if uuid.UUID(bytes_le=entry[:16]) != BOOT_TYPE:
                continue
            first, last = struct.unpack_from('<QQ', entry, 32)
            if found is not None or first < 34 or last < first or (last + 1) * 512 > raw.stat().st_size:
                raise ValueError('invalid boot partition')
            found = first * 512, (last + 1 - first) * 512
        if found is None:
            raise ValueError('boot partition missing')
        return found


def transfer_boot(raw, partition, into_image=False):
    offset, length = boot_extent(raw)
    source, target = (partition, raw) if into_image else (raw, partition)
    with source.open('rb') as reader, target.open('r+b' if into_image else 'wb') as writer:
        if into_image:
            if partition.stat().st_size != length:
                raise ValueError('boot partition changed size')
            writer.seek(offset)
        else:
            reader.seek(offset)
        remaining = length
        while remaining:
            chunk = reader.read(min(4 * 1024 * 1024, remaining))
            if not chunk:
                raise ValueError('short boot partition')
            writer.write(chunk)
            remaining -= len(chunk)


def boot_kernel(raw, partition, destination):
    transfer_boot(raw, partition)
    release = (ROOT / 'local/build/kernel-way-releasekeys/include/config/kernel.release').read_text().strip()
    guest = '/vmlinuz-' + release
    destination.unlink(missing_ok=True)
    command('debugfs', '-R', f'dump {guest} {destination}', partition)
    if not destination.is_file() or destination.stat().st_size < 1024:
        raise ValueError('standalone kernel missing from boot partition')
    return guest


def strip_signatures(path):
    for _ in range(8):
        listed = subprocess.check_output(['sbverify', '--list', str(path)],
                                         text=True, stderr=subprocess.STDOUT)
        if 'No signature table present' in listed:
            return
        command('sbattach', '--remove', path)
    raise ValueError('too many existing EFI signatures')


def artifact_paths(name):
    return (SCRATCH / (name + '.unsigned.efi'), SCRATCH / (name + '.signed.efi'),
            SCRATCH / (name + '.manifest'))


def sign_artifact(name, role, source, keys):
    unsigned, signed, manifest = artifact_paths(name)
    shutil.copyfile(source, unsigned)
    strip_signatures(unsigned)
    if name == 'kernel':
        command('python3', ROOT / 'tools/release/release.py', 'sbat-set',
                unsigned, unsigned, '--generation', '1')
    manifest.unlink(missing_ok=True)
    Path(str(manifest) + '.sig').unlink(missing_ok=True)
    command('python3', ROOT / 'tools/release/release.py', 'manifest-create',
            keys, manifest, unsigned)
    command('python3', ROOT / 'tools/release/release.py', 'sign-efi', keys,
            role, unsigned, signed, '--manifest', manifest)
    return signed


def replace_embedded_kernel(uki, signed_kernel):
    """Replace the staging-signed .linux payload without changing PE layout."""
    data = bytearray(uki.read_bytes())
    kernel = signed_kernel.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[:2] != b'MZ' or data[pe:pe+4] != b'PE\0\0':
        raise ValueError('UKI is not PE')
    count, optional = struct.unpack_from('<H', data, pe+6)[0], struct.unpack_from('<H', data, pe+20)[0]
    for i in range(count):
        header = pe + 24 + optional + 40*i
        if data[header:header+8].rstrip(b'\0') != b'.linux':
            continue
        _, _, capacity, start = struct.unpack_from('<IIII', data, header+8)
        if len(kernel) > capacity or start + capacity > len(data):
            raise ValueError('signed release kernel exceeds UKI .linux section capacity')
        data[start:start+capacity] = kernel.ljust(capacity, b'\0')
        struct.pack_into('<I', data, header+8, len(kernel))
        uki.write_bytes(data)
        if sections(uki)['.linux'] != kernel:
            raise ValueError('embedded release kernel mismatch')
        return
    raise ValueError('UKI lacks .linux section')


def sign_image(source, keys, target):
    raw = SCRATCH / 'release-sign.raw'
    partition = SCRATCH / 'release-boot.ext4'
    command('python3', ROOT / 'image/reproducible.py', 'convert-raw', private(source), raw)
    try:
        staged = SCRATCH / 'boot.staged.efi'
        copy_out(raw, '/EFI/BOOT/BOOTX64.EFI', staged)
        copy_in(raw, sign_artifact('boot', 'boot', staged, keys), '/EFI/BOOT/BOOTX64.EFI')
        staged = SCRATCH / 'vmlinuz.staged.efi'
        guest = boot_kernel(raw, partition, staged)
        signed = sign_artifact('vmlinuz', 'kernel', staged, keys)
        command('debugfs', '-w', '-R', f'rm {guest}', partition)
        command('debugfs', '-w', '-R', f'write {signed} {guest}', partition)
        command('debugfs', '-w', '-R', f'set_inode_field {guest} mode 0100644', partition)
        command('e2fsck', '-fn', partition, stdout=subprocess.DEVNULL)
        transfer_boot(raw, partition, into_image=True)
        staged = SCRATCH / 'kernel.staged.efi'
        copy_out(raw, '/EFI/Linux/way.efi', staged)
        unsigned, signed_uki, manifest = artifact_paths('kernel')
        shutil.copyfile(staged, unsigned)
        strip_signatures(unsigned)
        replace_embedded_kernel(unsigned, signed)
        command('python3', ROOT / 'tools/release/release.py', 'sbat-set',
                unsigned, unsigned, '--generation', '1')
        manifest.unlink(missing_ok=True)
        Path(str(manifest) + '.sig').unlink(missing_ok=True)
        command('python3', ROOT / 'tools/release/release.py', 'manifest-create',
                keys, manifest, unsigned)
        command('python3', ROOT / 'tools/release/release.py', 'sign-efi', keys,
                'kernel', unsigned, signed_uki, '--manifest', manifest)
        copy_in(raw, signed_uki, '/EFI/Linux/way.efi')
        command('qemu-img', 'convert', '-O', 'qcow2', raw, target)
        command('qemu-img', 'check', target)
    finally:
        raw.unlink(missing_ok=True)
        partition.unlink(missing_ok=True)


def verify_artifact(name, role, signed, keys, project_cert):
    unsigned, signed_by_gate, manifest = artifact_paths(name)
    cert = keys / (role + '.crt')
    if subprocess.run(['sbverify', '--cert', str(project_cert), str(signed)],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        raise ValueError('staging project signature ships on ' + name)
    command('sbverify', '--cert', cert, signed, stdout=subprocess.DEVNULL)
    if not filecmp.cmp(signed, signed_by_gate, shallow=False):
        raise ValueError('shipped artifact differs from manifest-gated signature: ' + name)
    copy = SCRATCH / (name + '.verify-unsigned.efi')
    shutil.copyfile(signed, copy)
    strip_signatures(copy)
    check_manifest(keys, manifest, copy, unsigned.name)
    copy.unlink()


def verify_image(image, keys, project_cert):
    raw = SCRATCH / 'release-verify.raw'
    partition = SCRATCH / 'release-verify-boot.ext4'
    command('python3', ROOT / 'image/reproducible.py', 'convert-raw', private(image), raw)
    try:
        for name, role, guest in (('boot', 'boot', '/EFI/BOOT/BOOTX64.EFI'),
                                  ('kernel', 'kernel', '/EFI/Linux/way.efi')):
            signed = SCRATCH / (name + '.verify-signed.efi')
            copy_out(raw, guest, signed)
            verify_artifact(name, role, signed, keys, project_cert)
        signed = SCRATCH / 'vmlinuz.verify-signed.efi'
        boot_kernel(raw, partition, signed)
        verify_artifact('vmlinuz', 'kernel', signed, keys, project_cert)
        embedded = SCRATCH / 'embedded-kernel.verify-signed.efi'
        embedded.write_bytes(sections(SCRATCH / 'kernel.verify-signed.efi')['.linux'])
        if embedded.read_bytes() != signed.read_bytes():
            raise ValueError('UKI embeds a different standalone kernel')
        command('sbverify', '--cert', keys / 'kernel.crt', embedded,
                stdout=subprocess.DEVNULL)
        if subprocess.run(['sbverify', '--cert', str(project_cert), str(embedded)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            raise ValueError('UKI embeds staging project signature')
    finally:
        raw.unlink(missing_ok=True)
        partition.unlink(missing_ok=True)
    print('release image signatures: PASS (shim, UKI and standalone kernel manifest-gated)')


def main():
    if len(sys.argv) == 4:
        source, keys, target = map(Path, sys.argv[1:])
        sign_image(source, keys, target)
    elif len(sys.argv) == 5 and sys.argv[1] == 'verify':
        image, keys, project_cert = map(Path, sys.argv[2:])
        verify_image(image, keys, project_cert)
    else:
        raise SystemExit('usage: resign-image.py [verify] IMAGE KEYS OUTPUT_OR_STAGING_CERT')


if __name__ == '__main__':
    main()
