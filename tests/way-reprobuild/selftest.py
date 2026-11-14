#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise identifier detection and the non-Git kernel build fallback."""
import datetime
import getpass
import gzip
import importlib.util
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('TMPDIR', ROOT / 'local/tmp/way-reprobuild')).resolve()
DEBUGFS = ROOT / 'local/toolroot/usr/sbin/debugfs'


def scanner_test(work):
    linked_root = work / 'linked-root'
    linked_root.symlink_to(ROOT, target_is_directory=True)
    linked_kernel = work / 'linked-kernel'
    linked_kernel.symlink_to(Path(os.environ.get('WL_KERNEL_SRC', ROOT / 'linux')).resolve(),
                             target_is_directory=True)
    spec = importlib.util.spec_from_file_location(
        'way_repro_check', linked_root / 'tests/way-reprobuild/check.py')
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)

    old_source = os.environ.get('WL_KERNEL_SRC')
    os.environ['WL_KERNEL_SRC'] = str(linked_kernel)
    try:
        patterns = check.needles()
    finally:
        if old_source is None:
            os.environ.pop('WL_KERNEL_SRC', None)
        else:
            os.environ['WL_KERNEL_SRC'] = old_source

    expected = {
        'resolved project': ('project path', ROOT),
        'unresolved project': ('project path', linked_root),
        'resolved worktree': ('project path', linked_kernel.resolve()),
        'unresolved worktree': ('project path', linked_kernel),
        'home': ('home path', Path.home()),
        'user': ('user name', getpass.getuser()),
        'host': ('host name', socket.gethostname()),
    }
    planted = work / 'needles'
    planted.mkdir()
    for case, (label, value) in expected.items():
        for encoding in ('utf-8', 'utf-16le'):
            needle = str(value).encode(encoding)
            pattern = (label, needle, encoding)
            if pattern not in patterns:
                raise AssertionError(f'missing scanner pattern: {case} ({encoding})')
            path = planted / f'{case.replace(" ", "-")}-{encoding}.bin'
            path.write_bytes(('(' + str(value) + ')').encode(encoding))
            if label not in check.hits(check.file_chunks(path), patterns):
                raise AssertionError(f'scanner missed {case} ({encoding})')
    print('way-reprobuild: scanner self-test PASS (7 needle kinds, 2 encodings)')
    return check


def cpio_entry(name, payload):
    encoded = name.encode() + b'\0'
    fields = (1, 0o100644, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(encoded), 0)
    header = b'070701' + b''.join(f'{field:08x}'.encode() for field in fields)
    name_padding = b'\0' * (-(len(header) + len(encoded)) % 4)
    data_padding = b'\0' * (-len(payload) % 4)
    return header + encoded + name_padding + payload + data_padding


def fixture_disk(partition, work, name):
    disk = work / f'{name}.raw'
    with disk.open('wb') as stream:
        stream.truncate(80 * 1024 * 1024)
    subprocess.run(['sfdisk', '-q', '--label', 'gpt', str(disk)],
                   input=b'start=2048,size=131072,type=linux\n', check=True,
                   stdout=subprocess.DEVNULL)
    with disk.open('r+b') as target, partition.open('rb') as source:
        target.seek(2048 * 512)
        shutil.copyfileobj(source, target)
    image = work / f'{name}.qcow2'
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(disk), str(image)], check=True)
    return image


def change_boot_name(partition, old, new):
    assert len(old) == len(new)
    block = int(subprocess.check_output(
        [str(DEBUGFS), '-R', 'bmap /boot 0', str(partition)],
        stderr=subprocess.DEVNULL, text=True).strip())
    with partition.open('r+b') as stream:
        stream.seek(1024 + 24)
        block_size = 1024 << struct.unpack('<I', stream.read(4))[0]
        stream.seek(block * block_size)
        data = stream.read(block_size)
        assert data.count(old.encode()) == 1
        stream.seek(block * block_size)
        stream.write(data.replace(old.encode(), new.encode(), 1))


def zero_boot_inode(partition, name):
    block = int(subprocess.check_output(
        [str(DEBUGFS), '-R', 'bmap /boot 0', str(partition)],
        stderr=subprocess.DEVNULL, text=True).strip())
    with partition.open('r+b') as stream:
        stream.seek(1024 + 24)
        block_size = 1024 << struct.unpack('<I', stream.read(4))[0]
        stream.seek(block * block_size)
        data = stream.read(block_size)
        assert data.count(name.encode()) == 1
        offset = data.index(name.encode()) - 8
        stream.seek(block * block_size + offset)
        stream.write(b'\0' * 4)


def crafted_image_test(check, work, initramfs):
    """Guest names and symlinks must never become host extraction paths."""
    sentinel = work / 'escape-sentinel'
    sentinel.write_text('unchanged\n')
    stage = work / 'attack-files'
    (stage / 'boot').mkdir(parents=True)
    (stage / 'boot/initrd.img-evil').symlink_to(sentinel)
    attacks = (
        ('duplicate', 'initrd.img-good', 'initrd.img-evil', 'duplicate'),
        ('traversal', 'x' * len('../../escape-sentinel'),
         '../../escape-sentinel', 'invalid'),
    )
    for label, old, new, reason in attacks:
        partition = work / f'attack-{label}.ext4'
        with partition.open('wb') as stream:
            stream.truncate(64 * 1024 * 1024)
        subprocess.run(['mkfs.ext4', '-q', '-F', '-O', '^metadata_csum',
                        '-d', str(stage), str(partition)], check=True)
        subprocess.run([str(DEBUGFS), '-w', '-R',
                        f'write {initramfs} /boot/{old}', str(partition)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        change_boot_name(partition, old, new)
        image = fixture_disk(partition, work, f'attack-{label}')
        try:
            list(check.compressed_image_files(image, work))
        except RuntimeError as error:
            assert reason in str(error), str(error)
        else:
            raise AssertionError(f'crafted {label} image was accepted')
        assert sentinel.read_text() == 'unchanged\n'
        assert not list(work.glob('expanded-*')), 'crafted extraction left temporary files'

    partition = work / 'reused-slot.ext4'
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.ext4', '-q', '-F', '-O', '^metadata_csum',
                    '-d', str(stage), str(partition)], check=True)
    subprocess.run([str(DEBUGFS), '-w', '-R',
                    f'write {initramfs} /boot/initrd.img-good', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    zero_boot_inode(partition, 'initrd.img-good')
    change_boot_name(partition, 'initrd.img-good', 'initrd.img-evil')
    reader = check.Ext4Reader(partition, check.ExpansionBudget(work))
    boot_inode = check.directory_inode(reader, ['boot'])
    assert all(not (name == 'initrd.img-evil' and check.stat.S_ISREG(mode))
               for _, mode, name, _ in
               check.directory_entries(reader, boot_inode))

    # The raw name would forge a second ls -p row for the sparse inode below.
    partition = work / 'attack-newline.ext4'
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.ext4', '-q', '-F', '-O', '^metadata_csum',
                    '-d', str(stage), str(partition)], check=True)
    subprocess.run([str(DEBUGFS), '-w', '-R',
                    f'write {initramfs} /boot/oversized', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    listing = subprocess.check_output([str(DEBUGFS), '-R', 'stat /boot/oversized', str(partition)],
                                      stderr=subprocess.DEVNULL, text=True)
    huge_inode = int(listing.splitlines()[0].split()[1])
    subprocess.run([str(DEBUGFS), '-w', '-R',
                    f'sif <{huge_inode}> size {512 * 1024 * 1024}', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    reader = check.Ext4Reader(partition, check.ExpansionBudget(work))
    huge_size = reader.inode_stat(huge_inode)[1]
    assert huge_size == 512 * 1024 * 1024
    target = work / 'oversized-extraction'
    try:
        check.dump_inode(reader, huge_inode, target, huge_size)
    except RuntimeError as error:
        assert 'oversized' in str(error)
    else:
        raise AssertionError('oversized inode was copied')
    assert not target.exists()
    existing = work / 'existing-extraction'
    existing.write_text('keep\n')
    try:
        check.dump_inode(reader, huge_inode, existing, huge_size)
    except RuntimeError:
        pass
    else:
        raise AssertionError('oversized ext4 inode was accepted')
    assert existing.read_text() == 'keep\n'
    forged = f'a/0/\n/{huge_inode}/100644/0/0/initrd.img-z'
    old = 'x' * len(forged)
    subprocess.run([str(DEBUGFS), '-w', '-R',
                    f'write {initramfs} /boot/{old}', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    change_boot_name(partition, old, forged)
    image = fixture_disk(partition, work, 'attack-newline')
    try:
        list(check.compressed_image_files(image, work))
    except RuntimeError as error:
        assert 'invalid or duplicate ext4 entry name' in str(error)
    else:
        raise AssertionError('newline-forged ext4 image was accepted')
    assert sentinel.read_text() == 'unchanged\n'
    assert not target.exists()
    assert not list(work.glob('expanded-*')), 'forged extraction left temporary files'
    # A plain initrd name on the huge inode must fail before debugfs writes.
    partition = work / 'attack-huge-name.ext4'
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.ext4', '-q', '-F', '-d', str(stage), str(partition)], check=True)
    subprocess.run([str(DEBUGFS), '-w', '-R',
                    f'write {initramfs} /boot/initrd.img-huge', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    listing = subprocess.check_output([str(DEBUGFS), '-R', 'stat /boot/initrd.img-huge',
                                       str(partition)], stderr=subprocess.DEVNULL, text=True)
    huge_inode = int(listing.splitlines()[0].split()[1])
    subprocess.run([str(DEBUGFS), '-w', '-R',
                    f'sif <{huge_inode}> size {512 * 1024 * 1024}', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        list(check.compressed_image_files(fixture_disk(partition, work, 'attack-huge-name'), work))
    except RuntimeError as error:
        assert 'size limit' in str(error), str(error)
    else:
        raise AssertionError('huge initrd.img-* inode was accepted')
    # A name containing only a newline cannot forge a debugfs listing row.
    partition = work / 'attack-newline-only.ext4'
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.ext4', '-q', '-F', '-d', str(stage), str(partition)], check=True)
    subprocess.run([str(DEBUGFS), '-w', '-R',
                    f'write {initramfs} /boot/x', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    change_boot_name(partition, 'x', '\n')
    try:
        list(check.compressed_image_files(fixture_disk(partition, work, 'attack-newline-only'), work))
    except RuntimeError as error:
        assert 'invalid or duplicate ext4 entry name' in str(error), str(error)
    else:
        raise AssertionError('newline-only ext4 name was accepted')
    print('way-reprobuild: crafted ext4 traversal, symlink and newline self-test PASS')


def crafted_fat_test(check, work):
    """Exercise FAT names, chain lengths and a bomb in a UKI section."""
    mtools = ROOT / 'local/toolroot/usr/bin'
    def volume(label):
        partition = work / f'{label}.fat'
        with partition.open('wb') as stream:
            stream.truncate(64 * 1024 * 1024)
        subprocess.run([str(ROOT / 'local/toolroot/usr/sbin/mkfs.vfat'), '-F', '32',
                        str(partition)], check=True,
                       stdout=subprocess.DEVNULL)
        return partition

    zstd = ROOT / 'local/toolroot/usr/bin/zstd'
    archive = cpio_entry('bomb', b'Z' * (1024 * 1024)) + cpio_entry('TRAILER!!!', b'')
    compressed = subprocess.check_output([str(zstd), '-q', '-c'], input=archive)
    sections = ((b'.osrel', b'ID=way\n'), (b'.cmdline', b'UKI_SECTION_NEEDLE'),
                (b'.linux', b'kernel'), (b'.initrd', compressed + b'\0' * 165))
    pe = bytearray(512)
    pe[:2] = b'MZ'
    struct.pack_into('<I', pe, 60, 128)
    pe[128:132] = b'PE\0\0'
    struct.pack_into('<H', pe, 134, len(sections))
    struct.pack_into('<H', pe, 148, 0)
    for index, (name, data) in enumerate(sections):
        start = len(pe)
        pe += data
        header = 152 + index * 40
        pe[header:header + len(name)] = name
        struct.pack_into('<I', pe, header + 8,
                         len(compressed) if name == b'.initrd' else len(data))
        struct.pack_into('<II', pe, header + 16, len(data), start)
    uki = work / 'fixture.efi'
    uki.write_bytes(pe)
    partition = volume('uki')
    subprocess.run([str(mtools / 'mmd'), '-i', str(partition), '::/EFI', '::/EFI/Linux'],
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(uki),
                    '::/EFI/Linux/WAY.EFI'], check=True, stdout=subprocess.DEVNULL)
    image = fixture_disk(partition, work, 'fat-uki')
    seen = []
    patterns = [('hidden', b'UKI_SECTION_NEEDLE', 'utf-8')]
    failures = []
    for path, kind, label, extracted_work in check.compressed_image_files(image, work):
        seen.append(kind)
        if kind == 'initrd':
            budget = check.ExpansionBudget(work, object_limit=64 * 1024)
            try:
                check.scan_expanded(path, label, patterns, extracted_work, failures, budget,
                                    archive=True)
            except RuntimeError as error:
                assert 'size limit' in str(error), str(error)
            else:
                raise AssertionError('UKI initrd bomb was accepted')
        else:
            assert check.hits(check.file_chunks(path), patterns) or kind != 'raw' or '.cmdline' not in label
    assert seen.count('vfat') == 1 and seen.count('raw') == 3 and seen.count('initrd') == 1

    partition = volume('traversal')
    source = work / 'small'
    source.write_bytes(b'x')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(source),
                    '::/TRAVEL.TXT'], check=True, stdout=subprocess.DEVNULL)
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    root_offset = reader.data_start + (reader.root - 2) * reader.cluster_size
    with partition.open('r+b') as stream:
        stream.seek(root_offset)
        data = stream.read(reader.cluster_size)
        assert b'TRAVEL  TXT' in data
        stream.seek(root_offset)
        stream.write(data.replace(b'TRAVEL  TXT', b'../BAD  TXT', 1))
    try:
        list(check.VfatReader(partition, check.ExpansionBudget(work)).files())
    except RuntimeError as error:
        assert 'invalid or duplicate FAT entry name' in str(error), str(error)
    else:
        raise AssertionError('traversal FAT name was accepted')

    partition = volume('long-chain')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(source),
                    '::/SMALL.TXT'], check=True, stdout=subprocess.DEVNULL)
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    first, size, _ = next(reader.files())
    free = next(number for number in range(2, reader.clusters + 2)
                if struct.unpack_from('<I', reader.fat, number * 4)[0] == 0)
    with partition.open('r+b') as stream:
        reserved = struct.unpack_from('<H', stream.read(512), 14)[0]
        stream.seek(reserved * 512 + first * 4)
        stream.write(struct.pack('<I', free))
        stream.seek(reserved * 512 + free * 4)
        stream.write(struct.pack('<I', 0x0fffffff))
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    target = work / 'fat-extraction'
    try:
        reader.copy_file(first, size, target)
    except RuntimeError as error:
        assert 'chain exceeds file size' in str(error), str(error)
    else:
        raise AssertionError('oversized FAT cluster chain was accepted')
    assert not target.exists()
    print('way-reprobuild: crafted FAT traversal, chain and UKI initrd bomb self-test PASS')


def ext4_limits_test(check, work, initramfs):
    partition = work / 'ext4-limits.ext4'
    stage = work / 'ext4-limits-stage'
    (stage / 'boot').mkdir(parents=True)
    shutil.copy2(initramfs, stage / 'boot/initrd.img-small')
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.ext4', '-q', '-F', '-d', str(stage), str(partition)], check=True)
    budget = check.ExpansionBudget(work)
    reader = check.Ext4Reader(partition, budget)
    boot = check.directory_inode(reader, ['boot'])
    inode, _, _, size = next(entry for entry in check.directory_entries(reader, boot)
                             if entry[2] == 'initrd.img-small')
    existing = work / 'existing-file'
    existing.write_text('keep\n')
    try:
        check.dump_inode(reader, inode, existing, size)
    except FileExistsError:
        pass
    else:
        raise AssertionError('existing extraction target was overwritten')
    assert existing.read_text() == 'keep\n'
    for flag in (0x10000000, 0x800, 0x40000000):
        subprocess.run([str(DEBUGFS), '-w', '-R', f'sif /boot flags {flag}', str(partition)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        reader = check.Ext4Reader(partition, budget)
        try:
            check.directory_entries(reader, boot)
        except RuntimeError as error:
            assert 'unsupported ext4 directory flags' in str(error), str(error)
        else:
            raise AssertionError(f'ext4 directory flag {flag:x} was accepted')
    subprocess.run([str(DEBUGFS), '-w', '-R', 'sif /boot flags 0', str(partition)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for field, value, message in (('deadline', 0, 'deadline'),
                                  ('entries', check.MAX_ENTRIES, 'too many ext4 entries'),
                                  ('metadata', check.MAX_METADATA, 'metadata budget')):
        reader = check.Ext4Reader(partition, budget)
        setattr(reader, field, value)
        try:
            check.directory_entries(reader, 2)
        except RuntimeError as error:
            assert message in str(error), str(error)
        else:
            raise AssertionError(f'ext4 {field} bound was not enforced')
    with partition.open('r+b') as stream:
        stream.seek(1024 + 96)
        incompat = struct.unpack('<I', stream.read(4))[0]
        stream.seek(1024 + 96)
        stream.write(struct.pack('<I', incompat | 4))
    try:
        check.Ext4Reader(partition, budget)
    except RuntimeError as error:
        assert 'needs recovery' in str(error), str(error)
    else:
        raise AssertionError('ext4 needs-recovery superblock was accepted')
    print('way-reprobuild: ext4 flags, recovery and existing target self-test PASS')


def compressed_test(check, work):
    pattern = b'A' * 128
    patterns = [('hidden', pattern, 'utf-8')]
    failures = []
    zstd = ROOT / 'local/toolroot/usr/bin/zstd'
    if not zstd.is_file():
        raise RuntimeError('missing zstd in tool root; run tools/fetch-toolroot.sh')
    config = work / 'vmlinux'
    config.write_bytes(b'ELF IKCFG_ST' + gzip.compress(b'CONFIG_NOTE=' + pattern + b'\n') + b'IKCFG_ED')
    assert check.hits([check.embedded_config(config)], patterns).get('hidden') is not None
    assert not check.hits(check.file_chunks(config), patterns)
    config_bomb = work / 'config-bomb'
    config_bomb.write_bytes(b'IKCFG_ST' + gzip.compress(b'X' * (4 * 1024 * 1024 + 1)) +
                            b'IKCFG_ED')
    try:
        check.embedded_config(config_bomb)
    except RuntimeError as error:
        assert 'size limit' in str(error)
    else:
        raise AssertionError('embedded config exceeded the expansion limit')

    compressed_module = work / 'fixture.ko.zst'
    subprocess.run([str(zstd), '-q', '-f', '-o', str(compressed_module)],
                   input=pattern + b'\n', check=True)
    assert not check.hits(check.file_chunks(compressed_module), patterns)
    check.scan_expanded(compressed_module, 'module', patterns, work, failures)
    assert any(item.startswith('module: hidden') for item in failures)

    archive = (cpio_entry('plain', pattern) +
               cpio_entry('lib/modules/fixture.ko.zst', compressed_module.read_bytes()) +
               cpio_entry('TRAILER!!!', b''))
    initramfs = work / 'initrd.img-fixture'
    subprocess.run([str(zstd), '-q', '-f', '-o', str(initramfs)], input=archive, check=True)
    assert not check.hits(check.file_chunks(initramfs), patterns)
    check.scan_expanded(initramfs, 'initramfs', patterns, work, failures, archive=True)
    assert any(item.startswith('initramfs: hidden') for item in failures)
    assert any(item.startswith('initramfs module lib/modules/fixture.ko.zst: hidden')
               for item in failures)
    early_archive = cpio_entry('early', pattern) + cpio_entry('TRAILER!!!', b'')
    early_initramfs = work / 'initrd.img-early'
    early_initramfs.write_bytes(early_archive + b'\0' * (-len(early_archive) % 512) +
                                initramfs.read_bytes())
    early_failures = []
    check.scan_expanded(early_initramfs, 'early initramfs', patterns, work,
                        early_failures, archive=True)
    assert any('early cpio byte' in item for item in early_failures)
    assert any('decompressed byte' in item for item in early_failures)

    remote = ROOT / 'local/toolroot/usr/lib/systemd/systemd-journal-remote'
    if not remote.is_file():
        raise RuntimeError('missing systemd-journal-remote in tool root; run tools/fetch-toolroot.sh')
    export = work / 'fixture.export'
    export.write_bytes(
        b'__REALTIME_TIMESTAMP=1763100000000000\n'
        b'__MONOTONIC_TIMESTAMP=1234567\n'
        b'_BOOT_ID=00000000000000000000000000000001\n'
        b'_MACHINE_ID=00000000000000000000000000000002\n'
        b'MESSAGE=' + b'A' * 4000 + b'B' * 4000 + b'\n\n')
    journal = work / 'fixture.journal'
    env = dict(os.environ)
    lib = ROOT / 'local/toolroot/usr/lib/x86_64-linux-gnu'
    env['LD_LIBRARY_PATH'] = str(lib)
    subprocess.run([str(remote), '--compress=yes', '-o', str(journal), str(export)],
                   env=env, check=True, stdout=subprocess.DEVNULL)
    assert not check.hits(check.file_chunks(journal), patterns)
    check.scan_journal(journal, 'journal', patterns, work, failures)
    assert any(item.startswith('journal: hidden') for item in failures)

    # Put the three files in a private GPT/ext4 image and exercise the same
    # offline extraction path used by the publishing check.
    stage = work / 'image-files'
    for folder in ('etc', 'boot', 'usr/lib/modules', 'var/log/journal'):
        (stage / folder).mkdir(parents=True)
    shutil.copy2(initramfs, stage / 'boot/initrd.img-fixture')
    shutil.copy2(compressed_module, stage / 'usr/lib/modules/fixture.ko.zst')
    shutil.copy2(journal, stage / 'var/log/journal/fixture.journal')
    partition = work / 'partition.ext4'
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.ext4', '-q', '-F', '-d', str(stage), str(partition)], check=True)
    image = fixture_disk(partition, work, 'fixture')
    image_failures = []
    for path, kind, label, extracted_work in check.compressed_image_files(image, work):
        if kind == 'initrd':
            check.scan_expanded(path, label, patterns, extracted_work, image_failures, archive=True)
        elif kind == 'module':
            check.scan_expanded(path, label, patterns, extracted_work, image_failures)
        else:
            check.scan_journal(path, label, patterns, extracted_work, image_failures)
    assert any('initrd.img-fixture' in item and 'hidden' in item for item in image_failures)
    assert any('fixture.ko.zst' in item and 'hidden' in item for item in image_failures)
    assert any('fixture.journal' in item and 'hidden' in item for item in image_failures)
    crafted_image_test(check, work, initramfs)
    broken = work / 'broken.ko.zst'
    broken.write_bytes(b'\x28\xb5\x2f\xfd\x00')
    try:
        check.scan_expanded(broken, 'broken module', patterns, work, [])
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError('truncated compressed module was accepted')
    assert not list(work.glob('decompress-*')), 'failed scan left temporary files'
    bomb = work / 'bomb.ko.zst'
    subprocess.run([str(zstd), '-q', '-f', '-o', str(bomb)],
                   input=b'Z' * (1024 * 1024), check=True)
    budget = check.ExpansionBudget(work, object_limit=64 * 1024, run_limit=128 * 1024)
    try:
        check.scan_expanded(bomb, 'bomb', patterns, work, [], budget)
    except RuntimeError as error:
        assert 'size limit' in str(error)
    else:
        raise AssertionError('compressed bomb exceeded the object limit')
    assert not list(work.glob('decompress-*')), 'bomb left temporary files'
    small = work / 'small.ko.zst'
    subprocess.run([str(zstd), '-q', '-f', '-o', str(small)],
                   input=b'Z' * (48 * 1024), check=True)
    budget = check.ExpansionBudget(work, object_limit=64 * 1024, run_limit=64 * 1024)
    check.scan_expanded(small, 'small', patterns, work, [], budget)
    try:
        check.scan_expanded(small, 'small again', patterns, work, [], budget)
    except RuntimeError as error:
        assert 'size limit' in str(error)
    else:
        raise AssertionError('two expansions exceeded the run limit')
    budget = check.ExpansionBudget(work, object_limit=1024, run_limit=2048)
    try:
        check.scan_journal(journal, 'journal bomb', patterns, work, [], budget)
    except RuntimeError as error:
        assert 'size limit' in str(error)
    else:
        raise AssertionError('journal export exceeded the object limit')
    assert not list(work.glob('journal-*')), 'journal failure left temporary files'
    print('way-reprobuild: compressed initramfs, module, journal and IKCONFIG self-test PASS')


def kernel_fallback_test(work):
    source = work / 'no-git-kernel'
    output = work / 'no-git-output'
    binary = work / 'bin'
    (source / 'scripts/kconfig').mkdir(parents=True)
    output.mkdir()
    binary.mkdir()
    (source / 'Makefile').write_text('all:\n\t@true\n')
    fake_make = binary / 'make'
    fake_make.write_text('''#!/bin/sh
set -eu
for arg do
    case $arg in O=*) out=${arg#O=};; esac
done
printf '%s\\n' "$*" >> "$out/calls"
printf 'epoch=%s\\ntimestamp=%s\\nKCFLAGS=%s\\nKRUSTFLAGS=%s\\n' \\
    "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP" "$KCFLAGS" "$KRUSTFLAGS" > "$out/build-env"
for arg do
    [ "$arg" != defconfig ] || : > "$out/.config"
done
''')
    fake_make.chmod(0o755)
    # The stub does no compilation, so it must not occupy a real kernel slot.
    fake_flock = binary / 'flock'
    fake_flock.write_text('#!/bin/sh\nexit 0\n')
    fake_flock.chmod(0o755)
    merge = source / 'scripts/kconfig/merge_config.sh'
    merge.write_text('''#!/bin/sh
set -eu
[ "$1" = -m ] && [ "$2" = -O ]
out=$3
shift 4
: > "$out/.config"
for fragment do cat "$fragment" >> "$out/.config"; done
''')
    merge.chmod(0o755)
    extra = work / 'extra.config'
    extra.write_text('CONFIG_WAY_REPRO_EXTRA=y\n')
    env = dict(os.environ, WL_KERNEL_SRC=str(source), WL_KERNEL_OUT=str(output),
               WL_KERNEL_FRAGMENTS=str(extra), SOURCE_DATE_EPOCH='123',
               HOME='/', LC_ALL='C',
               PATH=str(binary) + os.pathsep + os.environ['PATH'])

    def build():
        subprocess.run(['sh', 'tools/build-kernel.sh', 'dev', 'bzImage'],
                       cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
        fields = dict(line.split('=', 1) for line in
                      (output / 'build-env').read_text().splitlines())
        expected = datetime.datetime.fromtimestamp(
            int(env['SOURCE_DATE_EPOCH']), datetime.timezone.utc
        ).strftime('%a, %d %b %Y %H:%M:%S +0000')
        assert fields['epoch'] == env['SOURCE_DATE_EPOCH']
        assert fields['timestamp'] == expected
        for flags in (fields['KCFLAGS'], fields['KRUSTFLAGS']):
            assert '-prefix-map=/=' not in flags
            assert 'remap-path-prefix=/=' not in flags

    build()
    assert 'CONFIG_WAY_REPRO_EXTRA=y' in (output / '.config').read_text()
    first = (output / 'calls').read_text().count(' defconfig ')
    env['WL_KERNEL_FRAGMENTS'] = ''
    env['SOURCE_DATE_EPOCH'] = '456'
    env['HOME'] = ''
    build()
    assert 'CONFIG_WAY_REPRO_EXTRA=y' not in (output / '.config').read_text()
    assert (output / 'calls').read_text().count(' defconfig ') == first + 1
    print('way-reprobuild: non-Git timestamp and fragment-set self-test PASS')


def main():
    if not SCRATCH.is_relative_to((ROOT / 'local/tmp').resolve()):
        raise RuntimeError('TMPDIR must stay under local/tmp')
    original = os.environ.get('TMPDIR')
    os.environ['TMPDIR'] = str(ROOT.parent)
    try:
        try:
            import_check = importlib.util.spec_from_file_location(
                'way_repro_check_scratch', ROOT / 'tests/way-reprobuild/check.py')
            check = importlib.util.module_from_spec(import_check)
            import_check.loader.exec_module(check)
            check.scratch_dir()
        except RuntimeError as error:
            assert 'TMPDIR' in str(error)
        else:
            raise AssertionError('scratch outside the repository was accepted')
    finally:
        if original is None:
            os.environ.pop('TMPDIR', None)
        else:
            os.environ['TMPDIR'] = original
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='selftest-', dir=SCRATCH) as name:
        work = Path(name)
        check = scanner_test(work)
        compressed_test(check, work)
        crafted_fat_test(check, work)
        ext4_limits_test(check, work, work / 'initrd.img-fixture')
        kernel_fallback_test(work)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
