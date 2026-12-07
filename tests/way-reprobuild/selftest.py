#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise identifier detection and the non-Git kernel build fallback."""
import datetime
import getpass
import gzip
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('TMPDIR', ROOT / 'local/tmp/way-reprobuild')).resolve()
_raw_toolroot = os.environ.get('WL_TOOLROOT')
TOOLROOT = (Path(_raw_toolroot) if _raw_toolroot and Path(_raw_toolroot).is_absolute()
            else ROOT / (_raw_toolroot or 'local/toolroot-debian'))
DEBUGFS = TOOLROOT / 'usr/sbin/debugfs'
# The tool root's, as its debugfs: on Debian mkfs.ext4 and mkfs.vfat are in /usr/sbin, which an
# ordinary user's PATH does not hold. mkfs.ext4 through tools/toolroot-bin (the same selection of
# the root, WL_TOOLROOT), which gives it the tree's pinned configuration: never the machine's
# /etc/mke2fs.conf.
MKFS_EXT4 = ROOT / 'tools/toolroot-bin/mkfs.ext4'
MKFS_VFAT = TOOLROOT / 'usr/sbin/mkfs.vfat'


def toolroot_env():
    lib_dirs = [str(p) for p in (
        TOOLROOT / 'usr/lib/x86_64-linux-gnu/systemd',
        TOOLROOT / 'usr/lib/x86_64-linux-gnu',
    ) if p.is_dir()]
    env = dict(os.environ)
    if lib_dirs:
        existing = env.get('LD_LIBRARY_PATH')
        env['LD_LIBRARY_PATH'] = os.pathsep.join(lib_dirs + ([existing] if existing else []))
    # The root's character set modules (codepage 850, for its dosfstools and mtools).
    gconv = TOOLROOT / 'host-loader/usr/lib/x86_64-linux-gnu/gconv'
    if gconv.is_dir():
        env['GCONV_PATH'] = str(gconv)
    return env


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


def account_name_test(check, work):
    """The running account's name. A name that is a word of the image's base (the stage's bases
    file: `debian`, which every Debian image carries) cannot be judged, and the scan refuses to
    run, before it reads anything; any other name is matched whole, anywhere, as before, which
    catches each leak form below (the clean Debian VM's steps run as an account that run A names)."""
    stage = work / 'account-stage'
    stage.mkdir()
    assert check.known_words(stage) == ()
    (stage / 'bases').write_text('debian\n')
    assert check.known_words(stage) == ('debian',)
    # Refused through the real command: the account named in LOGNAME/USER is the base's word,
    # and nothing is read (the kernel output and the image named here do not exist).
    missing = work / 'account-missing'
    env = {'PATH': os.environ.get('PATH', os.defpath), 'LOGNAME': 'debian', 'USER': 'debian',
           'TMPDIR': os.environ.get('TMPDIR', str(work))}
    done = subprocess.run([sys.executable, '-B', str(ROOT / 'tests/way-reprobuild/check.py'),
                           str(missing / 'kernel'), str(stage), str(missing / 'image.qcow2')],
                          env=env, capture_output=True, text=True, timeout=120)
    if done.returncode != 2 or not done.stderr.startswith(
            'way-reprobuild: REFUSED the account name debian is a word of the image\'s base (debian') \
            or 'ERROR' in done.stderr:
        raise AssertionError(f'an account named by the base was not refused first: {done.returncode} {done.stderr[-300:]}')
    original_user, original_pwd = check.getpass.getuser, check.pwd.getpwuid
    try:
        # The real user's own name counts too, whatever LOGNAME says.
        name = 'wl' + secrets.token_hex(4)  # the form run A gives the clean VM's account
        check.getpass.getuser = lambda: name
        check.pwd.getpwuid = lambda uid: type('entry', (), {'pw_name': 'debian'})()
        assert 'debian' in (check.account_refusal(stage) or ''), 'the real account debian was not refused'
        check.pwd.getpwuid = lambda uid: type('entry', (), {'pw_name': name})()
        assert check.account_refusal(stage) is None, f'the account {name} was refused'
        assert check.account_refusal(work) is None, 'a stage without bases refused the account'
        patterns = check.needles()
    finally:
        check.getpass.getuser, check.pwd.getpwuid = original_user, original_pwd
    # Leak forms of an account's name (build attribution, quoted environment values, per-user
    # folders, owners as tar, chown and id print them, git identities, user@host), each caught
    # by the whole-name scan of a non-base account.
    leaks = [f'Built by {name}', f'built by {name}', f'USER="{name}"', f"USER='{name}'", f'LOGNAME="{name}"',
             f"LOGNAME='{name}'", f'USERNAME="{name}"', f'SUDO_USER="{name}"', f'KBUILD_BUILD_USER="{name}"',
             f'USER={name}', f'/var/lib/{name}', f'/var/mail/{name}', f'/var/spool/mail/{name}',
             f'-rw-r--r-- {name}/{name} 12 2026-11-27 x', f'{name}:root', f'{name}:users', f'{name}:staff',
             f'{name}:adm', f'{name}:sudo', f'{name}:{name}', f'uid=1000({name}) gid=1000({name})',
             f'gid=1000({name})', f'Author: {name} <{name}@localhost>', f'Committer: {name} <vm@example.invalid>',
             f'author {name} <vm@example.invalid> 1764201600 +0000',
             f'committer {name} <vm@example.invalid> 1764201600 +0000', f'{name}@waylinux',
             f'Linux version 6.12.117 ({name}@waylinux) (gcc 14)', f'cd ~{name}/src', f'/home/{name}/.cache/x']
    # Longer names are not the account (name_char), as before.
    others = [f'{name}ner', f'x{name}', f'{name}_x', f'{name}-x', f'{name}9']
    files = work / 'account-name'
    files.mkdir()
    for encoding in ('utf-8', 'utf-16le'):
        for number, text in enumerate(leaks):
            path = files / f'leak-{number}-{encoding}.bin'
            path.write_bytes(text.encode(encoding))
            if 'user name' not in check.hits(check.file_chunks(path), patterns):
                raise AssertionError(f'the account {name} leaked as {text!r} was missed ({encoding})')
        path = files / f'others-{encoding}.bin'
        path.write_bytes(' '.join(others).encode(encoding))
        if 'user name' in check.hits(check.file_chunks(path), patterns):
            raise AssertionError(f'a longer name read as the account {name} ({encoding})')
    # This machine's own login, matched whole as before (scanner_test plants it too).
    login = getpass.getuser()
    path = files / 'login.bin'
    path.write_bytes(f'built by {login} here'.encode())
    if 'user name' not in check.hits(check.file_chunks(path), check.needles()):
        raise AssertionError("this machine's login was not matched as a whole name")
    print(f'way-reprobuild: account-name self-test PASS (an account named by the base refused before '
          f'any read; {len(leaks)} leak forms of a non-base account caught, {len(others)} longer names '
          'not, 2 encodings; this machine\'s login matched whole)')


def cpio_entry(name, payload):
    encoded = name.encode() + b'\0'
    fields = (1, 0o100644, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(encoded), 0)
    header = b'070701' + b''.join(f'{field:08x}'.encode() for field in fields)
    name_padding = b'\0' * (-(len(header) + len(encoded)) % 4)
    data_padding = b'\0' * (-len(payload) % 4)
    return header + encoded + name_padding + payload + data_padding


def fixture_disk(partition, work, name, partition_type='linux'):
    disk = work / f'{name}.raw'
    with disk.open('wb') as stream:
        stream.truncate(80 * 1024 * 1024)
    subprocess.run(['sfdisk', '-q', '--label', 'gpt', str(disk)],
                   input=f'start=2048,size=131072,type={partition_type}\n'.encode(), check=True,
                   stdout=subprocess.DEVNULL)
    with disk.open('r+b') as target, partition.open('rb') as source:
        target.seek(2048 * 512)
        shutil.copyfileobj(source, target)
    image = work / f'{name}.qcow2'
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(disk), str(image)], check=True)
    return image


def fixture_bzimage(data):
    payload = gzip.compress(data)
    header = bytearray(5 * 512)
    header[0x1f1] = 4
    header[0x1fe:0x200] = b'\x55\xaa'
    header[0x202:0x206] = b'HdrS'
    struct.pack_into('<II', header, 0x248, 0, len(payload))
    return bytes(header) + payload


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
        matches = []
        offset = 0
        while offset < len(data):
            _, record, length = struct.unpack_from('<IHB', data, offset)
            assert 8 <= record <= block_size - offset
            if data[offset + 8:offset + 8 + length] == old.encode():
                matches.append(offset + 8)
            offset += record
        assert len(matches) == 1
        stream.seek(block * block_size + matches[0])
        stream.write(new.encode())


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
        subprocess.run([str(MKFS_EXT4), '-q', '-F', '-O', '^metadata_csum',
                        '-d', str(stage), str(partition)], env=toolroot_env(), check=True)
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
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-O', '^metadata_csum',
                    '-d', str(stage), str(partition)], env=toolroot_env(), check=True)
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
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-O', '^metadata_csum',
                    '-d', str(stage), str(partition)], env=toolroot_env(), check=True)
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
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-d', str(stage), str(partition)], env=toolroot_env(), check=True)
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
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-d', str(stage), str(partition)], env=toolroot_env(), check=True)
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
    mtools = TOOLROOT / 'usr/bin'
    tr_env = toolroot_env()
    def volume(label):
        partition = work / f'{label}.fat'
        with partition.open('wb') as stream:
            stream.truncate(64 * 1024 * 1024)
        subprocess.run([str(TOOLROOT / 'usr/sbin/mkfs.vfat'), '-F', '32',
                        str(partition)], check=True, env=tr_env,
                       stdout=subprocess.DEVNULL)
        return partition

    zstd = TOOLROOT / 'usr/bin/zstd'
    archive = cpio_entry('bomb', b'Z' * (1024 * 1024)) + cpio_entry('TRAILER!!!', b'')
    compressed = subprocess.check_output([str(zstd), '-q', '-c'], input=archive, env=tr_env)
    sections = ((b'.osrel', b'ID=way\n'), (b'.cmdline', b'UKI_SECTION_NEEDLE'),
                (b'.linux', fixture_bzimage(b'KERNEL_EXPANDED_NEEDLE')),
                (b'.initrd', compressed + b'\0' * 165))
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
                   check=True, stdout=subprocess.DEVNULL, env=tr_env)
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(uki),
                    '::/EFI/Linux/WAY.EFI'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    image = fixture_disk(partition, work, 'fat-uki')
    seen = []
    patterns = [('hidden', b'UKI_SECTION_NEEDLE', 'utf-8'),
                ('kernel hidden', b'KERNEL_EXPANDED_NEEDLE', 'utf-8')]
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
        elif kind == 'kernel':
            check.scan_bzimage(path, label, patterns, extracted_work, failures,
                               check.ExpansionBudget(work))
        else:
            assert check.hits(check.file_chunks(path), patterns) or kind != 'raw' or '.cmdline' not in label
    assert any('kernel hidden' in failure for failure in failures)
    assert seen.count('vfat') == 1 and seen.count('raw') == 2 and seen.count('initrd') == 1 and seen.count('kernel') == 1
    assert len(list(check.compressed_image_files(image, work, require_kernel='uki'))) == 5
    assert len(list(check.compressed_image_files(image, work, require_kernel='installed'))) == 5

    marker_stage = work / 'marker-stage'
    marker_output = work / 'marker-output'
    marker_stage.mkdir()
    marker_output.mkdir()
    marker_image = marker_output / 'image.qcow2'
    assert check.expected_image_kernel(marker_stage, marker_image) == 'installed'
    # The earlier base's stage marker (secureboot-builder.sh) has left the tree with that base:
    # it makes no Secure Boot stage, and an image marker beside it disagrees.
    (marker_stage / 'secureboot-builder.sh').write_bytes(b'')
    assert check.expected_image_kernel(marker_stage, marker_image) == 'installed'
    (marker_output / 'public-key-fingerprints').write_bytes(b'')
    try:
        check.expected_image_kernel(marker_stage, marker_image)
    except RuntimeError as error:
        assert 'markers disagree' in str(error), str(error)
    else:
        raise AssertionError('mismatched Secure Boot markers were accepted')
    # A Debian Secure Boot stage (secureboot/loader.sh, image/secureboot/build-debian.sh): the
    # same agreement with the image's marker, and the same UKI requirement.
    debian_stage = work / 'marker-stage-debian'
    debian_output = work / 'marker-output-debian'
    (debian_stage / 'secureboot').mkdir(parents=True)
    debian_output.mkdir()
    debian_image = debian_output / 'image.qcow2'
    assert check.expected_image_kernel(debian_stage, debian_image) == 'installed'
    (debian_stage / 'secureboot/loader.sh').write_bytes(b'')
    try:
        check.expected_image_kernel(debian_stage, debian_image)
    except RuntimeError as error:
        assert 'markers disagree' in str(error), str(error)
    else:
        raise AssertionError('a Debian Secure Boot stage without the image marker was accepted')
    (debian_output / 'public-key-fingerprints').write_bytes(b'')
    assert check.expected_image_kernel(debian_stage, debian_image) == 'uki'

    plain = work / 'plain-file'
    plain.write_bytes(b'ordinary file')
    partition = volume('no-uki')
    subprocess.run([str(mtools / 'mmd'), '-i', str(partition), '::/EFI', '::/EFI/Linux'],
                   check=True, stdout=subprocess.DEVNULL, env=tr_env)
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(plain),
                    '::/EFI/Linux/PLAIN.TXT'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    try:
        list(check.compressed_image_files(fixture_disk(partition, work, 'no-uki'), work,
                                          require_kernel='installed'))
    except RuntimeError as error:
        assert 'no UKI .linux kernel' in str(error), str(error)
    else:
        raise AssertionError('EFI image without a UKI kernel was accepted')

    zstd_kernel = subprocess.check_output([str(zstd), '-q', '-c'],
                                          input=b'ZSTD_KERNEL_NEEDLE')
    padded_header = bytearray(fixture_bzimage(b'x')[:5 * 512])
    struct.pack_into('<I', padded_header, 0x24c, len(zstd_kernel) + 4)
    padded = work / 'zstd-vmlinuz'
    padded.write_bytes(padded_header + zstd_kernel + b'RELO')
    found = []
    check.scan_bzimage(padded, 'zstd kernel',
                       [('hidden', b'ZSTD_KERNEL_NEEDLE', 'utf-8')], work, found,
                       check.ExpansionBudget(work))
    assert any('hidden' in item for item in found)
    for label, magic in (('xz', b'\xfd7zXZ\0'), ('lz4', b'\x04\x22\x4d\x18'),
                         ('lzma', b'\x5d\0\0\x80')):
        header = bytearray(fixture_bzimage(b'x')[:5 * 512])
        struct.pack_into('<I', header, 0x24c, len(magic))
        unsupported = work / f'unsupported-{label}'
        unsupported.write_bytes(header + magic)
        try:
            check.scan_bzimage(unsupported, label, patterns, work, [],
                               check.ExpansionBudget(work))
        except RuntimeError as error:
            assert 'unsupported bzImage compression' in str(error), str(error)
        else:
            raise AssertionError(f'{label} bzImage compression was accepted')

    many_blocks = work / 'many-zstd-blocks'
    many_blocks.write_bytes(b'\x28\xb5\x2f\xfd\x20\0' +
                            b'\x02\0\0\0' * (check.MAX_ZSTD_BLOCKS + 1))
    try:
        check.zstd_frame_length(many_blocks, 0, many_blocks.stat().st_size)
    except RuntimeError as error:
        assert 'block-count limit' in str(error), str(error)
    else:
        raise AssertionError('oversized zstd block walk was accepted')

    for label, field, value, reason in (
        ('overlap', 20, struct.unpack_from('<I', pe, 152 + 20)[0], 'overlapping'),
        ('outside', 20, len(pe) + 1, 'exceeds EFI file'),
        ('virtual', 8, struct.unpack_from('<I', pe, 192 + 16)[0] + 1,
         'invalid UKI section size'),
    ):
        broken = bytearray(pe)
        struct.pack_into('<I', broken, 192 + field, value)
        path = work / f'bad-pe-{label}'
        path.write_bytes(broken)
        try:
            check.pe_sections(path)
        except RuntimeError as error:
            assert reason in str(error), str(error)
        else:
            raise AssertionError(f'bad PE {label} was accepted')

    def pe_with(parts):
        built = bytearray(512)
        built[:2] = b'MZ'
        struct.pack_into('<I', built, 60, 128)
        built[128:132] = b'PE\0\0'
        struct.pack_into('<H', built, 134, len(parts))
        struct.pack_into('<H', built, 148, 0)
        for index, (name, data) in enumerate(parts):
            start = len(built)
            built += data
            header = 152 + index * 40
            built[header:header + len(name)] = name
            struct.pack_into('<I', built, header + 8, len(data))
            struct.pack_into('<II', built, header + 16, len(data), start)
        return bytes(built)

    # A boot loader's own .osrel (systemd-boot carries one) is no UKI; a part of a UKI is refused.
    loader = work / 'loader.efi'
    loader.write_bytes(pe_with(((b'.sdmagic', b'#### LoaderInfo ####'), (b'.osrel', b'ID=systemd-boot\n'),
                                (b'.sbat', b'sbat,1\n'))))
    assert set(check.pe_sections(loader)) == {b'.osrel'}, 'a boot loader\'s .osrel was refused'
    for label, parts in (('linux-alone', ((b'.osrel', b'ID=way\n'), (b'.linux', b'KERNEL'))),
                         ('initrd-alone', ((b'.initrd', b'INITRD'),)),
                         ('cmdline-alone', ((b'.cmdline', b'quiet'),))):
        path = work / f'partial-uki-{label}.efi'
        path.write_bytes(pe_with(parts))
        try:
            check.pe_sections(path)
        except RuntimeError as error:
            assert 'incomplete UKI section set' in str(error), str(error)
        else:
            raise AssertionError(f'a partial UKI ({label}) was accepted')

    partition = volume('renamed-pe')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(uki),
                    '::/BOOTDATA.BIN'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    kinds = [kind for _, kind, _, _ in
             check.compressed_image_files(fixture_disk(partition, work, 'renamed-pe'), work)]
    assert kinds.count('kernel') == 1 and kinds.count('initrd') == 1

    wrong_efi = work / 'wrong-efi.fat'
    with wrong_efi.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    image = fixture_disk(wrong_efi, work, 'wrong-efi',
                         'c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
    try:
        list(check.compressed_image_files(image, work))
    except RuntimeError as error:
        assert 'EFI partition is not supported FAT32' in str(error), str(error)
    else:
        raise AssertionError('non-FAT32 EFI partition was accepted')

    # The normal 256 MiB object cap, not a test override, stops this UKI initrd.
    bomb = work / 'normal-limit-bomb.gz'
    with gzip.open(bomb, 'wb') as stream:
        for _ in range(257):
            stream.write(b'Z' * (1024 * 1024))
    initrd_header = 152 + 3 * 40
    initrd_start = struct.unpack_from('<I', pe, initrd_header + 20)[0]
    bomb_data = bomb.read_bytes()
    bomb_pe = bytearray(pe[:initrd_start] + bomb_data)
    struct.pack_into('<I', bomb_pe, initrd_header + 8, len(bomb_data))
    struct.pack_into('<II', bomb_pe, initrd_header + 16, len(bomb_data), initrd_start)
    bomb_uki = work / 'bomb.efi'
    bomb_uki.write_bytes(bomb_pe)
    partition = volume('normal-limit-bomb')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(bomb_uki),
                    '::/BOMB.EFI'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    found_bomb = False
    image = fixture_disk(partition, work, 'normal-limit-bomb')
    for path, kind, label, extracted_work in check.compressed_image_files(image, work):
        if kind == 'initrd':
            found_bomb = True
            try:
                check.scan_expanded(path, label, patterns, extracted_work, [],
                                    check.ExpansionBudget(work), archive=True)
            except RuntimeError as error:
                assert 'size limit' in str(error), str(error)
            else:
                raise AssertionError('UKI initrd exceeded the normal object limit')
    assert found_bomb

    partition = volume('traversal')
    source = work / 'small'
    source.write_bytes(b'x')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(source),
                    '::/TRAVEL.TXT'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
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
                    '::/SMALL.TXT'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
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
    partition = volume('cyclic-chain')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(source),
                    '::/SMALL.TXT'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    first, size, _ = next(reader.files())
    with partition.open('r+b') as stream:
        reserved = struct.unpack_from('<H', stream.read(512), 14)[0]
        stream.seek(reserved * 512 + first * 4)
        stream.write(struct.pack('<I', first))
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    try:
        reader.copy_file(first, size, work / 'cyclic-target')
    except RuntimeError as error:
        assert 'loops' in str(error), str(error)
    else:
        raise AssertionError('cyclic FAT cluster chain was accepted')
    assert not (work / 'cyclic-target').exists()

    partition = volume('cross-link')
    for name in ('FIRST.TXT', 'SECOND.TXT'):
        subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(source),
                        f'::/{name}'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    files = {names[-1]: first for first, _, names in reader.files()}
    root_offset = reader.data_start + (reader.root - 2) * reader.cluster_size
    with partition.open('r+b') as stream:
        stream.seek(root_offset)
        data = stream.read(reader.cluster_size)
        entry = data.index(b'SECOND  TXT')
        stream.seek(root_offset + entry + 20)
        stream.write(struct.pack('<H', files['FIRST.TXT'] >> 16))
        stream.seek(root_offset + entry + 26)
        stream.write(struct.pack('<H', files['FIRST.TXT'] & 0xffff))
    image = fixture_disk(partition, work, 'cross-link')
    try:
        list(check.compressed_image_files(image, work))
    except RuntimeError as error:
        assert 'cross-linked FAT cluster' in str(error), str(error)
    else:
        raise AssertionError('cross-linked FAT files were accepted')

    partition = volume('directory-cycle')
    subprocess.run([str(mtools / 'mmd'), '-i', str(partition), '::/DIR1'],
                   check=True, stdout=subprocess.DEVNULL, env=tr_env)
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    root_offset = reader.data_start + (reader.root - 2) * reader.cluster_size
    with partition.open('r+b') as stream:
        stream.seek(root_offset)
        data = stream.read(reader.cluster_size)
        entry = data.index(b'DIR1       ')
        stream.seek(root_offset + entry + 20)
        stream.write(struct.pack('<H', reader.root >> 16))
        stream.seek(root_offset + entry + 26)
        stream.write(struct.pack('<H', reader.root & 0xffff))
    try:
        list(check.VfatReader(partition, check.ExpansionBudget(work)).files())
    except RuntimeError as error:
        assert 'directory cycle' in str(error), str(error)
    else:
        raise AssertionError('FAT directory cycle was accepted')

    partition = volume('bad-long-name')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(source),
                    '::/long-fixture-name.txt'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    root_offset = reader.data_start + (reader.root - 2) * reader.cluster_size
    with partition.open('r+b') as stream:
        stream.seek(root_offset)
        data = stream.read(reader.cluster_size)
        entry = next(offset for offset in range(0, len(data), 32)
                     if data[offset + 11] == 0x0f)
        stream.seek(root_offset + entry + 13)
        stream.write(bytes([data[entry + 13] ^ 1]))
    try:
        list(check.VfatReader(partition, check.ExpansionBudget(work)).files())
    except RuntimeError as error:
        assert 'invalid FAT long name' in str(error), str(error)
    else:
        raise AssertionError('bad FAT long-name checksum was accepted')

    partition = volume('stray-dot')
    subprocess.run([str(mtools / 'mcopy'), '-i', str(partition), str(source),
                    '::/SMALL.TXT'], check=True, stdout=subprocess.DEVNULL, env=tr_env)
    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    root_offset = reader.data_start + (reader.root - 2) * reader.cluster_size
    with partition.open('r+b') as stream:
        stream.seek(root_offset)
        data = stream.read(reader.cluster_size)
        entry = data.index(b'SMALL   TXT')
        stream.seek(root_offset + entry)
        stream.write(b'.          ')
    try:
        list(check.VfatReader(partition, check.ExpansionBudget(work)).files())
    except RuntimeError as error:
        assert 'invalid or duplicate FAT entry name' in str(error), str(error)
    else:
        raise AssertionError('stray FAT dot entry was accepted')

    reader = check.VfatReader(partition, check.ExpansionBudget(work))
    reader.partition = work / 'missing-partition.fat'
    target = work / 'empty-target'
    try:
        reader.copy_file(0, 0, target)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError('missing FAT source was accepted')
    assert not target.exists()
    print('way-reprobuild: FAT, PE, UKI and normal-limit bomb self-test PASS')


def ext4_limits_test(check, work, initramfs):
    assert check.ext4_record_length(0, 65536) == 65536
    assert check.ext4_record_length(65535, 65536) == 65536
    assert check.ext4_record_length(12, 4096) == 12
    class ReaderClock:
        deadline = 1.0
    clock = ReaderClock()
    with check.pause_reader(clock):
        time.sleep(0.04)
    assert clock.deadline >= 1.03
    partition = work / 'ext4-limits.ext4'
    stage = work / 'ext4-limits-stage'
    (stage / 'boot').mkdir(parents=True)
    shutil.copy2(initramfs, stage / 'boot/initrd.img-small')
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-d', str(stage), str(partition)], env=toolroot_env(), check=True)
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
    (stage / 'boot/sub').mkdir()
    loop_partition = work / 'ext4-loop.ext4'
    with loop_partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-d', str(stage), str(loop_partition)],
                   env=toolroot_env(), check=True)
    block = int(subprocess.check_output(
        [str(DEBUGFS), '-R', 'bmap /boot 0', str(loop_partition)],
        stderr=subprocess.DEVNULL, text=True).strip())
    reader = check.Ext4Reader(loop_partition, check.ExpansionBudget(work))
    boot_loop = check.directory_inode(reader, ['boot'])
    with loop_partition.open('r+b') as stream:
        stream.seek(block * reader.block_size)
        data = stream.read(reader.block_size)
        offset = 0
        found = False
        while offset < len(data):
            _, record, length = struct.unpack_from('<IHB', data, offset)
            assert 8 <= record <= reader.block_size - offset
            if data[offset + 8:offset + 8 + length] == b'sub':
                stream.seek(block * reader.block_size + offset)
                stream.write(struct.pack('<I', boot_loop))
                found = True
                break
            offset += record
    assert found
    found_files = list(check.artifact_entries(reader, '/boot', 'initrd'))
    assert len(found_files) == 1 and 'initrd.img-small' in found_files[0][2]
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
    print('way-reprobuild: ext4 flags, recovery, loop and limits self-test PASS')


def compressed_test(check, work):
    pattern = b'A' * 128
    patterns = [('hidden', pattern, 'utf-8')]
    failures = []
    zstd = TOOLROOT / 'usr/bin/zstd'
    if not zstd.is_file():
        raise RuntimeError('missing zstd in tool root; run tools/fetch-toolroot.sh')
    tr_env = toolroot_env()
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
                   input=pattern + b'\n', env=tr_env, check=True)
    assert not check.hits(check.file_chunks(compressed_module), patterns)
    check.scan_expanded(compressed_module, 'module', patterns, work, failures)
    assert any(item.startswith('module: hidden') for item in failures)

    archive = (cpio_entry('plain', pattern) +
               cpio_entry('lib/modules/fixture.ko.zst', compressed_module.read_bytes()) +
               cpio_entry('TRAILER!!!', b''))
    initramfs = work / 'initrd.img-fixture'
    subprocess.run([str(zstd), '-q', '-f', '-o', str(initramfs)], input=archive, env=tr_env, check=True)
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

    remote = TOOLROOT / 'usr/lib/systemd/systemd-journal-remote'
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
    subprocess.run([str(remote), '--compress=yes', '-o', str(journal), str(export)],
                   env=tr_env, check=True, stdout=subprocess.DEVNULL)
    assert not check.hits(check.file_chunks(journal), patterns)
    check.scan_journal(journal, 'journal', patterns, work, failures)
    assert any(item.startswith('journal: hidden') for item in failures)

    # Put the four files in a private GPT/ext4 image and exercise the same
    # offline extraction path used by the publishing check.
    stage = work / 'image-files'
    for folder in ('etc', 'boot', 'usr/lib/modules', 'var/log/journal'):
        (stage / folder).mkdir(parents=True)
    shutil.copy2(initramfs, stage / 'boot/initrd.img-fixture')
    kernel_fixture = bytearray(fixture_bzimage(pattern))
    kernel_fixture[128:128 + len(b'RAW_SETUP_NEEDLE')] = b'RAW_SETUP_NEEDLE'
    extent_needle = b'EXTENT_SPLIT_NEEDLE'
    kernel_fixture[1018:1018 + len(extent_needle)] = extent_needle
    kernel_fixture.extend(b'RAW_TRAILER_NEEDLE')
    (stage / 'boot/vmlinuz-fixture').write_bytes(kernel_fixture)
    shutil.copy2(compressed_module, stage / 'usr/lib/modules/fixture.ko.zst')
    shutil.copy2(journal, stage / 'var/log/journal/fixture.journal')
    partition = work / 'partition.ext4'
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-b', '1024', '-d', str(stage),
                    str(partition)], env=toolroot_env(), check=True)
    reader = check.Ext4Reader(partition, check.ExpansionBudget(work))
    boot = check.directory_inode(reader, ['boot'])
    inodes = [number for number, _, name, _ in check.directory_entries(reader, boot)
              if name == 'vmlinuz-fixture']
    assert len(inodes) == 1
    inode = inodes[0]

    def physical_block(logical, allocate=False):
        command = f'bmap {"-a " if allocate else ""}<{inode}> {logical}'
        args = [str(DEBUGFS)]
        if allocate:
            args.append('-w')
        args += ['-R', command, str(partition)]
        return int(subprocess.check_output(
            args, stderr=subprocess.DEVNULL, text=True).strip())

    first = physical_block(0)
    second = physical_block(1)
    if second == first + 1:
        # Move logical block 1 away from block 0; the disk scan must miss
        # the split needle while debugfs reassembles the file.
        with partition.open('rb') as stream:
            stream.seek(second * 1024)
            block_data = stream.read(1024)
        subprocess.run([str(DEBUGFS), '-w', '-R', f'punch <{inode}> 1 1',
                        str(partition)], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        filler = work / 'extent-filler'
        filler.write_bytes(b'F' * 3072)
        subprocess.run([str(DEBUGFS), '-w', '-R',
                        f'write {filler} /extent-filler', str(partition)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        second = physical_block(1, allocate=True)
        with partition.open('r+b') as stream:
            stream.seek(second * 1024)
            stream.write(block_data)
    assert second != first + 1
    assert subprocess.check_output([str(DEBUGFS), '-R', f'cat <{inode}>',
                                    str(partition)], stderr=subprocess.DEVNULL) == kernel_fixture
    assert 'extent split' not in check.hits(
        check.file_chunks(partition), [('extent split', extent_needle, 'utf-8')])
    image = fixture_disk(partition, work, 'fixture')
    image_failures = []
    image_patterns = patterns + [('raw setup', b'RAW_SETUP_NEEDLE', 'utf-8'),
                                 ('raw trailer', b'RAW_TRAILER_NEEDLE', 'utf-8'),
                                 ('extent split', extent_needle, 'utf-8')]
    for path, kind, label, extracted_work in check.compressed_image_files(
            image, work, require_kernel='installed'):
        if kind == 'initrd':
            check.scan_expanded(path, label, patterns, extracted_work, image_failures, archive=True)
        elif kind == 'kernel':
            check.scan_image_kernel(path, label, image_patterns, extracted_work,
                                    image_failures, check.ExpansionBudget(work))
        elif kind == 'module':
            check.scan_expanded(path, label, patterns, extracted_work, image_failures)
        else:
            check.scan_journal(path, label, patterns, extracted_work, image_failures)
    assert any('initrd.img-fixture' in item and 'hidden' in item for item in image_failures)
    assert any('vmlinuz-fixture' in item and 'expanded kernel' in item for item in image_failures)
    assert any('vmlinuz-fixture' in item and 'raw kernel' in item for item in image_failures)
    assert any('vmlinuz-fixture' in item and 'raw setup' in item for item in image_failures)
    assert any('vmlinuz-fixture' in item and 'raw trailer' in item for item in image_failures)
    assert any('vmlinuz-fixture' in item and 'extent split' in item and
               'raw kernel' in item for item in image_failures)
    assert any('fixture.ko.zst' in item and 'hidden' in item for item in image_failures)
    assert any('fixture.journal' in item and 'hidden' in item for item in image_failures)

    no_kernel_stage = work / 'no-kernel-files'
    (no_kernel_stage / 'boot').mkdir(parents=True)
    shutil.copy2(initramfs, no_kernel_stage / 'boot/initrd.img-fixture')
    no_kernel_partition = work / 'no-kernel.ext4'
    with no_kernel_partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run([str(MKFS_EXT4), '-q', '-F', '-d', str(no_kernel_stage),
                    str(no_kernel_partition)], env=toolroot_env(), check=True)
    try:
        list(check.compressed_image_files(
            fixture_disk(no_kernel_partition, work, 'no-kernel'), work,
            require_kernel='installed'))
    except RuntimeError as error:
        assert 'no installed vmlinuz kernel' in str(error), str(error)
    else:
        raise AssertionError('image without an installed kernel was accepted')
    crafted_image_test(check, work, initramfs)
    broken = work / 'broken.ko.zst'
    broken.write_bytes(b'\x28\xb5\x2f\xfd\x00')
    try:
        check.scan_expanded(broken, 'broken module', patterns, work, [])
    except RuntimeError as error:
        # The decompressor's failure, as the one helper refuses it: one line naming it.
        assert str(error).startswith('zstd: exited with status') and '\n' not in str(error), str(error)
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


def fake_kernel_build(work, name):
    """A kernel tree and an output for tools/build-kernel.sh, with a make that compiles nothing.

    The make records every call's arguments (calls) and, for its last call, the environment the
    script built (build-env). rustc is a stub of rustup's proxy (the real one, given a home
    without a toolchain, creates the home and downloads one): it logs each call (proxy-calls),
    and where the real proxy would create a home, read the password database or download a
    toolchain it logs that and fails; otherwise it runs the stub toolchain's rustc, which reports
    its sysroot (or what the file sysroot-answer in the toolchain says). The stub rustup home is
    <name>-rustup (stub_rustup). Returns the tree, the output and the directory to put first on
    PATH.
    """
    source = work / f'{name}-kernel'
    output = work / f'{name}-output'
    binary = work / f'{name}-bin'
    (source / 'scripts/kconfig').mkdir(parents=True)
    output.mkdir()
    binary.mkdir()
    (source / 'Makefile').write_text('all:\n\t@true\n')
    fake_make = binary / 'make'
    fake_make.write_text('''#!/bin/sh
set -eu
src=.
previous=
for arg do
    case $arg in O=*) out=${arg#O=};; esac
    [ "$previous" != -C ] || src=$arg
    previous=$arg
done
printf '%s\\n' "$*" >> "$out/calls"
printf 'epoch=%s\\ntimestamp=%s\\nKCFLAGS=%s\\nKCPPFLAGS=%s\\nKRUSTFLAGS=%s\\n' \\
    "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP" "$KCFLAGS" "$KCPPFLAGS" "$KRUSTFLAGS" > "$out/build-env"
printf 'home=%s\\nrustup_home=%s\\ncargo_home=%s\\n' "${HOME-(unset)}" "${RUSTUP_HOME-(unset)}" \\
    "${CARGO_HOME-(unset)}" >> "$out/build-env"
for arg do
    [ "$arg" != defconfig ] || : > "$out/.config"
done
''')
    fake_make.chmod(0o755)
    proxy = binary / 'rustc'
    proxy.write_text('''#!/bin/sh
log="$(dirname "$0")/proxy-calls"
echo "rustc $*" >> "$log"
if [ -n "${RUSTUP_HOME:-}" ]; then home=$RUSTUP_HOME
elif [ -n "${HOME:-}" ]; then home=${HOME%/}/.rustup
else echo "WOULD read the password database for a home" >> "$log"; exit 1; fi
[ -d "$home" ] || { echo "WOULD create $home" >> "$log"; exit 1; }
[ -f "$home/settings.toml" ] || { echo "WOULD write $home/settings.toml" >> "$log"; exit 1; }
host=$(tr "'" '"' < "$home/settings.toml" |
    sed -n '/^ *\\[/q; s/^ *default_host_triple *= *"\\([^"]*\\)".*/\\1/p')
[ -n "$host" ] || host=$(uname -m)-unknown-linux-gnu
case $RUSTUP_TOOLCHAIN in *-"$host") name=$RUSTUP_TOOLCHAIN ;; *) name=$RUSTUP_TOOLCHAIN-$host ;; esac
tc=$home/toolchains/$name
[ -x "$tc/bin/rustc" ] || { echo "WOULD download $name" >> "$log"; exit 1; }
for record in rust-installer-version components manifest-rustc-$host \
        multirust-channel-manifest.toml multirust-config.toml; do
    [ -s "$tc/lib/rustlib/$record" ] || { echo "WOULD install $name again" >> "$log"; exit 1; }
done
exec "$tc/bin/rustc" "$@"
''')
    proxy.chmod(0o755)
    stub_rustup_home(work / f'{name}-rustup')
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
# What Kconfig writes first; tools/build-kernel.sh refuses a configuration without it.
printf '#\\n# Automatically generated file; DO NOT EDIT.\\n# Linux/x86 fake Kernel Configuration\\n#\\n' > "$out/.config"
for fragment do cat "$fragment" >> "$out/.config"; done
''')
    merge.chmod(0o755)
    return source, output, binary


TOOLCHAIN_RECORDS = ('rust-installer-version', 'components', 'manifest-rustc-{host}',
                     'multirust-channel-manifest.toml', 'multirust-config.toml')


def stub_rustup_home(home, settings='version = "12"\n', host='x86_64-unknown-linux-gnu',
                     leave_out=None):
    """A rustup home holding the toolchain kernel/base.env names, with a stub rustc and the
    records rustup and its installer leave in an installed toolchain (but leave_out)."""
    toolchain = home / f'toolchains/{rust_toolchain()}-{host}'
    (toolchain / 'bin').mkdir(parents=True)
    (home / 'settings.toml').write_text(settings)
    rustlib = toolchain / 'lib/rustlib'
    rustlib.mkdir(parents=True)
    contents = {'rust-installer-version': '3\n',
                'components': f'rustc-{host}\nrust-std-{host}\nrust-src\n',
                f'manifest-rustc-{host}': 'file:bin/rustc\n',
                'multirust-channel-manifest.toml': 'manifest-version = "2"\n',
                'multirust-config.toml': 'config_version = "1"\n'}
    for record, text in contents.items():
        if record == leave_out:
            continue
        if leave_out == 'components without rustc' and record == 'components':
            text = f'rust-std-{host}\nrust-src\n'
        (rustlib / record).write_text(text)
    rustc = toolchain / 'bin/rustc'
    rustc.write_text('''#!/bin/sh
[ "$*" = "--print sysroot" ] || exit 1
here=$(cd -P "$(dirname "$0")/.." && pwd -P)
if [ -f "$here/sysroot-answer" ]; then cat "$here/sysroot-answer"; else echo "$here"; fi
''')
    rustc.chmod(0o755)
    return toolchain


def rust_toolchain():
    for line in (ROOT / 'kernel/base.env').read_text().splitlines():
        if line.startswith('WL_RUST_TOOLCHAIN='):
            return line.split('=', 1)[1].strip('"')
    raise RuntimeError('no WL_RUST_TOOLCHAIN in kernel/base.env')


def stub_env(binary, rustup, **values):
    """The environment of a stub build: the stubs first on PATH, the stub rustup home, no
    compiler flags, cargo home or kernel builder of the caller's: a stub build is a build on this
    machine, the development mode by name (WL_KERNEL_BUILDER=host-development,
    tools/kernel-builder.sh); the default builder, the guest, would not run it here."""
    env = dict(os.environ, LC_ALL='C', SOURCE_DATE_EPOCH='1', WL_KERNEL_FRAGMENTS='',
               PATH=str(binary) + os.pathsep + os.environ['PATH'], RUSTUP_HOME=str(rustup))
    for var in ('KCFLAGS', 'KCPPFLAGS', 'KRUSTFLAGS', 'CARGO_HOME', 'WL_KERNEL_BUILDER'):
        env.pop(var, None)
    env['WL_KERNEL_BUILDER'] = 'host-development'
    env.update(values)
    return env


def assert_stub_rustc(env):
    """Refuses to run a build unless the caller's first rustc is the stub. The host kernel
    builder retains this proxy before env.sh puts the tool-root wrappers first; a real rustup
    proxy with this test home would create the home and download a toolchain."""
    stub = env['PATH'].split(os.pathsep)[0] + '/rustc'
    found = subprocess.run(['sh', '-c', 'command -v rustc'],
                           env=env, capture_output=True, text=True).stdout.strip()
    if found != stub:
        raise RuntimeError(f'the build would run {found or "no rustc"}, not the stub {stub}')


def build_fields(output):
    return dict(line.split('=', 1) for line in (output / 'build-env').read_text().splitlines())


def kernel_fallback_test(work):
    source, output, binary = fake_kernel_build(work, 'no-git')
    extra = work / 'extra.config'
    extra.write_text('CONFIG_WAY_REPRO_EXTRA=y\n')
    env = stub_env(binary, work / 'no-git-rustup', WL_KERNEL_SRC=str(source),
                   WL_KERNEL_OUT=str(output), WL_KERNEL_FRAGMENTS=str(extra),
                   SOURCE_DATE_EPOCH='123', HOME='/')

    def build():
        assert_stub_rustc(env)
        subprocess.run(['sh', 'tools/build-kernel.sh', 'dev', 'bzImage'],
                       cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
        fields = build_fields(output)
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


def remapped(path, flags, compiler):
    """What a compiler records for an absolute path under the prefix maps in flags, by that
    compiler's own rule (checked against GCC 15.2 and rustc 1.93 in this unit's review round):
    both split FROM=TO at the last '=' and apply the last map that matches. GCC
    (-ffile-prefix-map, which it also hands the assembler) matches FROM as a plain string
    prefix: FROM /a/b turns /a/bc/x into TOc/x, and FROM /a/b/ eats the slash. rustc
    (--remap-path-prefix) matches whole path components, ignoring empty and '.' components."""
    option = {'gcc': '-ffile-prefix-map=', 'rustc': '--remap-path-prefix='}[compiler]
    result = path
    for flag in flags.split():
        if not flag.startswith(option):
            continue
        old, new = flag[len(option):].rsplit('=', 1)
        if compiler == 'gcc':
            if path.startswith(old):
                result = new + path[len(old):]
            continue
        parts = [part for part in path.split('/') if part not in ('', '.')]
        prefix = [part for part in old.split('/') if part not in ('', '.')]
        if old.startswith('/') and parts[:len(prefix)] == prefix:
            rest = parts[len(prefix):]
            result = new + ('/' + '/'.join(rest) if rest else '')
    return result


def remapped_rules_test():
    """The helper's rules, on the cases measured with the real compilers."""
    assert remapped('/a/bc/x', '-ffile-prefix-map=/a/b=/s', 'gcc') == '/sc/x'
    assert remapped('/a/bc/x', '--remap-path-prefix=/a/b=/s', 'rustc') == '/a/bc/x'
    assert remapped('/a/b/x', '-ffile-prefix-map=/a/b/=/s', 'gcc') == '/sx'
    assert remapped('/a/b/x', '--remap-path-prefix=/a/b/=/s', 'rustc') == '/s/x'
    assert remapped('/a/./b//x', '--remap-path-prefix=/a/b=/s', 'rustc') == '/s/x'
    assert remapped('/a/./b//x', '-ffile-prefix-map=/a/b=/s', 'gcc') == '/a/./b//x'
    assert remapped('/a/x', '-ffile-prefix-map=/a=/X=Y', 'gcc') == '/a/x'
    assert remapped('/a/b/x', '-ffile-prefix-map=/a=/w -ffile-prefix-map=/a/b=/s', 'gcc') == '/s/x'
    assert remapped('/a/b/x', '-ffile-prefix-map=/a/b=/s -ffile-prefix-map=/a=/w', 'gcc') == '/w/b/x'


def stub_build(env, cwd, script, args=('dev', 'bzImage')):
    assert_stub_rustc(env)
    return subprocess.run(['sh', str(script), *args], cwd=cwd, env=env,
                          capture_output=True, text=True)


def make_calls(output):
    """Each recorded make call as {'-C': dir, 'O': dir, 'M': dir or None}."""
    calls = []
    for line in (output / 'calls').read_text().splitlines():
        words = line.split()
        call = {'-C': words[words.index('-C') + 1] if '-C' in words else None, 'M': None}
        for word in words:
            if word.startswith('O='):
                call['O'] = word[2:]
            if word.startswith('M='):
                call['M'] = word[2:]
        calls.append(call)
    return calls


def maps_of(fields):
    return {name: fields[name] for name in ('KCFLAGS', 'KCPPFLAGS', 'KRUSTFLAGS')}


def assert_mapped(fields, cases):
    for name, compiler in (('KCFLAGS', 'gcc'), ('KCPPFLAGS', 'gcc'), ('KRUSTFLAGS', 'rustc')):
        for path, expected in cases:
            got = remapped(path, fields[name], compiler)
            assert got == expected, f'{name} leaves {path} as {got}, not {expected}'


def linked_paths_test(work):
    """A checkout, kernel tree, output, home and external module reached through symbolic
    links, and '..' after a link. Kbuild compiles under $(realpath) of what make is given, so
    make must be given the resolved directories, its HOME resolved, and every resolved
    directory must map to its neutral name in the C, assembler and Rust flags.

    What a stub cannot prove: that Kbuild hands the three flag sets to every compiler step
    (C, .S, Rust, the vDSO, the boot and EFI stubs), that GCC hands the map to the assembler,
    the compilers' own matching (remapped() models it as measured), or that two real builds are
    byte for byte the same; those take real builds (docs/interfaces/way-reprobuild.md)."""
    remapped_rules_test()
    source, output, binary = fake_kernel_build(work, 'spelled')
    home = work / 'spelled-home'
    module = work / 'spelled-module'
    home.mkdir()
    module.mkdir()
    links = {}
    rustup = work / 'spelled-rustup'
    cargo = work / 'spelled-cargo'
    cargo.mkdir()
    fragments = work / 'spelled-fragments'
    fragments.mkdir()
    (fragments / 'extra.config').write_text('CONFIG_WAY_SPELLED=y\n')
    for name, target in (('source', source), ('output', output), ('home', home),
                         ('checkout', ROOT), ('module', module), ('rustup', rustup),
                         ('cargo', cargo), ('fragments', fragments)):
        links[name] = work / f'link-to-{name}'
        links[name].symlink_to(target, target_is_directory=True)
    env = stub_env(binary, links['rustup'], WL_KERNEL_SRC=str(links['source']),
                   WL_KERNEL_OUT=str(links['output']), SOURCE_DATE_EPOCH='789',
                   HOME=str(links['home']), CARGO_HOME=str(links['cargo']),
                   WL_KERNEL_FRAGMENTS=str(links['fragments'] / 'extra.config'))
    script = links['checkout'] / 'tools/build-kernel.sh'
    result = stub_build(env, links['checkout'], script,
                        ('dev', f'M={links["module"]}', 'modules'))
    assert result.returncode == 0, result.stderr
    fields = build_fields(output)
    # What make was handed, as it was handed: the resolved directories, and nothing else.
    for call in make_calls(output):
        assert call['-C'] == str(source.resolve()), f'make -C {call["-C"]}'
        assert call['O'] == str(output.resolve()), f'make O={call["O"]}'
    assert make_calls(output)[-1]['M'] == str(module.resolve()), make_calls(output)[-1]
    recorded = (output / 'calls').read_text() + (output / 'build-env').read_text()
    assert fields['home'] == str(home.resolve()), f'make HOME={fields["home"]}'
    assert fields['rustup_home'] == str(rustup.resolve()), f'make RUSTUP_HOME={fields["rustup_home"]}'
    assert fields['cargo_home'] == str(cargo.resolve()), f'make CARGO_HOME={fields["cargo_home"]}'
    recorded_fragments = (output / '.way-fragments').read_text().split()
    assert str(fragments.resolve() / 'extra.config') in recorded_fragments, recorded_fragments
    recorded += (output / '.way-fragments').read_text()
    for name, link in links.items():
        assert str(link) not in recorded, f'the {name} link reached make'
    cases = [(f'{source.resolve()}/init/main.c', '/src/init/main.c'),
             (str(output.resolve()), '/build'),
             (f'{output.resolve()}/init/main.o', '/build/init/main.o'),
             (f'{ROOT}/kernel/configs/way-dev.config', '/waylinux/kernel/configs/way-dev.config'),
             (f'{home.resolve()}/.rustup/lib.rs', '/home/build/.rustup/lib.rs')]
    assert_mapped(fields, cases)
    print('way-reprobuild: linked source, output, checkout, home and module self-test PASS '
          f'({len(cases)} paths in the C, assembler and Rust flags; make given resolved paths)')


def dotdot_test(work):
    """'..' after a link: the kernel follows the link, then goes up from its target. A decoy
    sits where a logical change of directory would land."""
    source, output, binary = fake_kernel_build(work, 'dotdot-stub')
    env = stub_env(binary, work / 'dotdot-stub-rustup')
    base = work / 'dotdot'
    (base / 'far/inner').mkdir(parents=True)
    shutil.copytree(source, base / 'far/kernel', symlinks=True)
    shutil.copytree(source, base / 'kernel', symlinks=True)
    (base / 'far/out').mkdir()
    (base / 'out').mkdir()
    (base / 'near').symlink_to(base / 'far/inner', target_is_directory=True)
    env.update(WL_KERNEL_SRC=str(base / 'near/../kernel'), WL_KERNEL_OUT=str(base / 'near/../out'),
               HOME='/')
    result = stub_build(env, ROOT, ROOT / 'tools/build-kernel.sh')
    assert result.returncode == 0, result.stderr
    assert not (base / 'out/calls').exists(), '.. after a link: make built the decoy output'
    for call in make_calls(base / 'far/out'):
        assert call['-C'] == str((base / 'far/kernel').resolve()), f'.. after a link: make -C {call["-C"]}'
        assert call['O'] == str((base / 'far/out').resolve()), f'.. after a link: make O={call["O"]}'
    print("way-reprobuild: '..' after a link self-test PASS (make given the link target's parent)")


def home_forms_test(work):
    """HOME in every spelling: one canonical directory, or refused."""
    source, output, binary = fake_kernel_build(work, 'home')
    home = work / 'home-dir'
    home.mkdir()
    (work / 'home-link').symlink_to(home, target_is_directory=True)
    (work / 'relhome').mkdir()
    env = stub_env(binary, work / 'home-rustup', WL_KERNEL_SRC=str(source),
                   WL_KERNEL_OUT=str(output))
    reference = None
    failures = []
    spellings = [str(home), f'{home}/', f'{home}//', f'{home}/.', f'/{home}',
                 str(work / 'home-link'), f'{work}/home-link/']
    for spelling in spellings:
        env['HOME'] = spelling
        result = stub_build(env, work, ROOT / 'tools/build-kernel.sh')
        try:
            assert result.returncode == 0, f'HOME={spelling!r}: {result.stderr}'
            fields = build_fields(output)
            assert fields['home'] == str(home.resolve()), \
                f'HOME={spelling!r}: make HOME={fields["home"]}'
            assert_mapped(fields, [(f'{home.resolve()}/sub/x.c', '/home/build/sub/x.c')])
            if reference is None:
                reference = maps_of(fields)
            assert maps_of(fields) == reference, f'HOME={spelling!r} changes the maps'
        except AssertionError as error:
            failures.append(str(error))
    for spelling, why in (('relhome', 'not an absolute path'),
                          (str(work / 'missing-home'), 'not a directory')):
        env['HOME'] = spelling
        result = stub_build(env, work, ROOT / 'tools/build-kernel.sh')
        lines = result.stderr.strip().splitlines()
        if not (result.returncode != 0 and len(lines) == 1 and why in lines[0]):
            failures.append(f'HOME={spelling!r}: not refused ({result.returncode} {result.stderr!r})')
    assert not failures, f'{len(failures)} home cases fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: home spellings self-test PASS ({len(spellings)} spellings, one map; '
          'relative and missing refused)')


def rustup_forms_test(work):
    """What the toolchain checks accept: a host triple in the settings, in any TOML spelling, is
    the one used whatever the machine; with none, Linux on x86_64 is x86_64-unknown-linux-gnu. The
    stub proxy completes the name the way rustup does and logs WOULD where rustup would install."""
    source, output, binary = fake_kernel_build(work, 'forms')
    uname = binary / 'uname'
    failures = []
    forms = [('no host in the settings, x86_64', 'version = "12"\n', 'x86_64'),
             ('host spelled without blanks, aarch64 machine',
              'version="12"\ndefault_host_triple="x86_64-unknown-linux-gnu"\n', 'aarch64'),
             ('host in single quotes with a comment, aarch64 machine',
              "  default_host_triple =  'x86_64-unknown-linux-gnu'  # set by hand\n", 'aarch64'),
             ('a host under a table is not the default, x86_64',
              'version = "12"\n[overrides]\ndefault_host_triple = "aarch64-unknown-linux-gnu"\n', 'x86_64')]
    for n, (what, settings, machine) in enumerate(forms):
        rustup = work / f'forms-rustup-{n}'
        stub_rustup_home(rustup, settings=settings)
        uname.write_text(f'#!/bin/sh\ncase "$1" in -m) echo {machine} ;; *) echo Linux ;; esac\n')
        uname.chmod(0o755)
        calls = binary / 'proxy-calls'
        calls.unlink(missing_ok=True)
        env = stub_env(binary, rustup, WL_KERNEL_SRC=str(source), WL_KERNEL_OUT=str(output))
        result = stub_build(env, work, ROOT / 'tools/build-kernel.sh')
        if result.returncode != 0:
            failures.append(f'{what}: refused: {result.stderr.strip()[-200:]!r}')
        elif not calls.exists() or 'WOULD' in calls.read_text():
            failures.append(f'{what}: the proxy would not run the installed toolchain: '
                            f'{calls.read_text().strip() if calls.exists() else "not asked"!r}')
    uname.unlink(missing_ok=True)
    assert not failures, f'{len(failures)} toolchain forms fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: toolchain forms self-test PASS ({len(forms)} settings spellings, '
          'the installed toolchain run, nothing installed)')


def root_order_test():
    """A checkout or kernel tree at '/' cannot be made by a test, so this reads the script: the
    root-directory refusals of the checkout, the kernel tree and the output all come before the
    output is created (the output at '/' is a live case of refusal_test)."""
    lines = (ROOT / 'tools/build-kernel.sh').read_text().splitlines()
    made = [n for n, line in enumerate(lines) if line.strip() == 'mkdir -p -- "$out_path" || fail "the output $OUT: cannot be created"']
    assert len(made) == 1, 'the output is not created in one place'
    for what in ('the checkout', 'the kernel tree', 'the output'):
        found = [n for n, line in enumerate(lines) if line.strip().startswith(f'not_root "{what}"')]
        assert found, f'no root-directory refusal for {what}'
        assert max(found) < made[0], f'the root-directory refusal for {what} comes after the output is made'
    print('way-reprobuild: root-directory order self-test PASS (checkout, kernel tree and output '
          'refused at / before the output is made)')


def fragment_record_test(work):
    """An output whose record of fragments holds another spelling of the same fragment (written
    before fragments were recorded resolved) is configured afresh once, its record rewritten
    resolved; the next build does not configure it again."""
    source, output, binary = fake_kernel_build(work, 'record')
    link = work / 'record-checkout-link'
    link.symlink_to(ROOT, target_is_directory=True)
    env = stub_env(binary, work / 'record-rustup', WL_KERNEL_SRC=str(source),
                   WL_KERNEL_OUT=str(output))
    def build():
        (output / 'calls').unlink(missing_ok=True)
        result = stub_build(env, work, ROOT / 'tools/build-kernel.sh')
        assert result.returncode == 0, result.stderr
        return [line for line in (output / 'calls').read_text().splitlines() if 'defconfig' in line]
    build()
    resolved = (output / '.way-fragments').read_text()
    assert resolved == f'{ROOT.resolve()}/kernel/configs/way-dev.config\n', resolved
    config = (output / '.config').read_bytes()
    (output / '.way-fragments').write_text(f'{link}/kernel/configs/way-dev.config\n')
    assert build(), 'an output recorded with a linked spelling was not configured afresh'
    assert (output / '.way-fragments').read_text() == resolved, 'the record was not rewritten resolved'
    assert (output / '.config').read_bytes() == config, 'configuring afresh changed .config'
    assert not build(), 'the output was configured again on the build after'
    print('way-reprobuild: fragment record self-test PASS (an old spelling configures afresh once, '
          'the same .config, the record resolved; the next build does not configure)')


def _capture_kmake(base, tag, script):
    src, out, binary = fake_kernel_build(base, tag)
    fm = binary / 'make'
    fm.write_text(fm.read_text() + 'printf \'%s\\0\' "$@" > "$out/last-argv"\n')
    home = base / f'{tag}-tc-home'
    stub_rustup_home(home)
    env = stub_env(binary, home, WL_KERNEL_SRC=str(src), WL_KERNEL_OUT=str(out), HOME=str(base), TMPDIR=str(base))
    res = stub_build(env, ROOT, script, ('dev', 'bzImage'))
    assert res.returncode == 0, f'{script} failed: {res.stderr}'
    argv = [a for a in (out / 'last-argv').read_bytes().decode().split('\0') if a]
    extra, skip = [], False
    for a in argv:
        if skip:
            skip = False
            continue
        if a == '-C':
            skip = True
        elif a.startswith(('O=', 'RUSTC=', 'HOSTRUSTC=', 'RUST_LIB_SRC=', '-j')) or a in ('bzImage', 'modules'):
            continue
        else:
            extra.append(a)
    return src.resolve(), out.resolve(), extra, build_fields(out)['KRUSTFLAGS']


def _check_remap_flags(base, top_mk, sub_mk, src, out, krust, make_extra, extra_vars=()):
    def eval_flags(m_extra, **vars_):
        f_out = out / 'eff-flags'
        f_out.unlink(missing_ok=True)
        cmd = ['make', '--no-print-directory', '-C', str(base), '-f', str(top_mk),
               f'srcroot={src}', f'OUT_FLAGS={f_out}', *extra_vars,
               *[f'{k}={v}' for k, v in vars_.items()], *m_extra]
        r = subprocess.run(cmd, env={'PATH': '/usr/bin:/bin', 'KRUSTFLAGS': krust, 'TMPDIR': str(base)},
                           capture_output=True, text=True)
        assert r.returncode == 0, f'make failed ({cmd}): {r.stderr}'
        return f_out.read_text().strip().split()

    red_flags = eval_flags([])
    green_kern = eval_flags(make_extra)
    green_mod = eval_flags(make_extra, MOD='1')
    assert '--remap-path-scope=macro' in red_flags, 'RED control did not produce --remap-path-scope=macro'
    assert '--remap-path-scope=macro' not in green_kern, \
        f'tools/build-kernel.sh left --remap-path-scope=macro in kernel flags: {green_kern}'
    assert '-Zfunction-sections=y' in green_kern and '--cfg' not in green_kern
    assert '--remap-path-scope=macro' not in green_mod and 'MODULE' in green_mod
    assert f'--remap-path-prefix={src}=/src' in green_kern and f'--remap-path-prefix={out}=/build' in green_kern
    assert green_kern.index(f'--remap-path-prefix={src}/=') < green_kern.index(f'--remap-path-prefix={src}=/src')
    for name, body, expect in (
        ('rm-append', 'rustflags-remove-y += -Dwarnings\n',
         lambda fl: '-Dwarnings' not in fl and '--remap-path-scope=macro' not in fl),
        ('rm-assign', 'rustflags-remove-y := -Dwarnings\n',
         lambda fl: '-Dwarnings' not in fl and '--remap-path-scope=macro' not in fl),
        ('non-macro-scope', 'rustflags-y += --remap-path-scope=object\n',
         lambda fl: '--remap-path-scope=object' in fl and '--remap-path-scope=macro' not in fl),
    ):
        kb = base / f'{name}.mk'
        kb.write_text(body)
        got = eval_flags(make_extra, MOD='1', SUB_KBUILD=str(kb))
        assert expect(got), f'{name} broken by tools/build-kernel.sh make args {make_extra!r}: {got}'
    assert eval_flags(make_extra, NO_SCOPE='1') == eval_flags([], NO_SCOPE='1')
    return eval_flags, red_flags, green_kern, green_mod


def rust_debug_remap_flags_test(work, script=None):
    """Portable builder-argument and flag-preservation regression (no materialized kernel or
    scope-capable compiler required): verifies tools/build-kernel.sh strips only Kbuild's
    --remap-path-scope=macro in recursive sub-makes while preserving KRUSTFLAGS, kernel/module
    flags, Makefile rustflags-remove-y (+= and :=), non-macro scopes and older-compiler no-op."""
    script = Path(script) if script else ROOT / 'tools/build-kernel.sh'
    base = work / 'rust-remap-flags'
    base.mkdir()
    src, out, extra, krust = _capture_kmake(base, 'way-kbuild', script)
    top_mk, sub_mk = base / 'top.mk', base / 'sub.mk'
    top_mk.write_text(
        'KBUILD_RUSTFLAGS := --edition=2021 -Cdebuginfo=2 -Dwarnings\n'
        'KBUILD_RUSTFLAGS_KERNEL := -Zfunction-sections=y\n'
        'KBUILD_RUSTFLAGS_MODULE := --cfg MODULE\n'
        'ifndef NO_SCOPE\n'
        'KBUILD_RUSTFLAGS += --remap-path-prefix=$(srcroot)/= --remap-path-scope=macro\n'
        'endif\n'
        'KBUILD_RUSTFLAGS += $(KRUSTFLAGS)\n'
        'export KBUILD_RUSTFLAGS KBUILD_RUSTFLAGS_KERNEL KBUILD_RUSTFLAGS_MODULE\n'
        'all:\n\t@$(MAKE) --no-print-directory -f $(CURDIR)/sub.mk\n'
    )
    sub_mk.write_text(
        'ifdef SUB_KBUILD\ninclude $(SUB_KBUILD)\nendif\n'
        '_rf = $(filter-out $(rustflags-remove-y),$(KBUILD_RUSTFLAGS) $(rustflags-y))\n'
        'modkern = $(if $(MOD),$(KBUILD_RUSTFLAGS_MODULE),$(KBUILD_RUSTFLAGS_KERNEL))\n'
        'all:\n\t@printf \'%s\\n\' "$(_rf) $(modkern)" > "$(OUT_FLAGS)"\n'
    )
    _check_remap_flags(base, top_mk, sub_mk, src, out, krust, extra)
    print('way-reprobuild: rust debug remap flags self-test PASS '
          '(portable kmake check: strips --remap-path-scope=macro, preserves rustflags-remove-y, '
          'non-macro scopes, kernel/module flags and older-compiler no-op)')


def rust_debug_remap_compiler_test(work, script=None):
    """Explicit real-Kbuild-include + real-compiler RED/GREEN ELF check (--rust-debug-remap or
    WL_REPRO_RUST_REMAP=1). Fails clearly (RuntimeError) if materialized kernel Makefiles or a
    scope-capable compiler (>= 1.96) are unavailable; never reports PASS without running."""
    script = Path(script) if script else ROOT / 'tools/build-kernel.sh'
    ksrc = Path(os.environ.get('WL_KERNEL_SRC', ROOT / 'linux')).resolve()
    for rel in ('Makefile', 'scripts/Makefile.compiler', 'scripts/Makefile.lib'):
        if not (ksrc / rel).is_file():
            raise RuntimeError(
                f'UNAVAILABLE: rust_debug_remap_compiler_test requires materialized kernel source '
                f'at {ksrc} (missing {rel}; set WL_KERNEL_SRC)'
            )
    if '--remap-path-scope=macro' not in (ksrc / 'Makefile').read_text():
        raise RuntimeError(f'UNAVAILABLE: {ksrc}/Makefile does not reference --remap-path-scope=macro')

    explicit = os.environ.get('WL_REPRO_TEST_RUSTC')
    found_on_path = shutil.which('rustc')
    candidates = [Path(explicit)] if explicit is not None else [
        TOOLROOT / 'kernel-rust/usr/bin/rustc',
        *([Path(found_on_path)] if found_on_path else []),
    ]
    compiler = None
    for cand in candidates:
        if not cand.is_file() or not os.access(cand, os.X_OK):
            continue
        real = cand.resolve()
        if not real.name.startswith('rustc'):
            continue
        probe = subprocess.run(
            [str(real), '--sysroot=/dev/null', '--remap-path-scope=macro',
             '--crate-type=rlib', '--emit=obj=-', '-'],
            input=b'#![no_core] #![feature(no_core)]\n',
            env={'PATH': '/usr/bin:/bin', 'RUSTC_BOOTSTRAP': '1', 'TMPDIR': str(work)},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if probe.returncode == 0:
            compiler = real
            break
    if compiler is None:
        raise RuntimeError(
            'UNAVAILABLE: rust_debug_remap_compiler_test requires a direct scope-capable compiler '
            '(>= 1.96; checked toolroot kernel-rust and PATH; set WL_REPRO_TEST_RUSTC or run tools/fetch-toolroot.sh)'
        )
    readelf = TOOLROOT / 'usr/bin/readelf'
    readelf_bin = str(readelf) if readelf.is_file() else (shutil.which('readelf') or 'readelf')

    base = work / 'rust-remap-compiler'
    base.mkdir()
    top_mk, sub_mk = base / 'top.mk', base / 'sub.mk'
    top_mk.write_text(
        f'KSRC := {ksrc}\npound := \\#\ninclude $(KSRC)/scripts/Makefile.compiler\n'
        'KBUILD_RUSTFLAGS := --edition=2021 -Cdebuginfo=2 -Dwarnings\n'
        'KBUILD_RUSTFLAGS_KERNEL := -Zfunction-sections=y\n'
        'KBUILD_RUSTFLAGS_MODULE := --cfg MODULE\n'
        'ifndef NO_SCOPE\n'
        'ifeq ($(call rustc-option-yn, --remap-path-scope=macro),y)\n'
        'KBUILD_RUSTFLAGS += --remap-path-prefix=$(srcroot)/= --remap-path-scope=macro\n'
        'endif\nendif\nKBUILD_RUSTFLAGS += $(KRUSTFLAGS)\n'
        'export KBUILD_RUSTFLAGS KBUILD_RUSTFLAGS_KERNEL KBUILD_RUSTFLAGS_MODULE\n'
        'all:\n\t@$(MAKE) --no-print-directory -f $(CURDIR)/sub.mk\n'
    )
    sub_mk.write_text(
        f'KSRC := {ksrc}\nobj := .\nobjtree := .\n'
        'real-obj-y := $(if $(MOD),,probe.o)\nreal-obj-m := $(if $(MOD),probe.o,)\n'
        'ifdef SUB_KBUILD\ninclude $(SUB_KBUILD)\nendif\ninclude $(KSRC)/scripts/Makefile.lib\n'
        'probe.o:\n\t@printf \'%s\\n\' "$(_rust_flags) $(modkern_rustflags)" > "$(OUT_FLAGS)"\n'
    )
    src_a, out_a, extra_a, krust_a = _capture_kmake(base, 'way-kbuild-a', script)
    src_b, out_b, extra_b, krust_b = _capture_kmake(base, 'second-kbuild-b', script)
    _, red_flags, green_kern, green_mod = _check_remap_flags(
        base, top_mk, sub_mk, src_a, out_a, krust_a, extra_a, extra_vars=(f'RUSTC={compiler}',))
    eval_b, red_flags_b, _, green_mod_b = _check_remap_flags(
        base, top_mk, sub_mk, src_b, out_b, krust_b, extra_b, extra_vars=(f'RUSTC={compiler}',))
    del eval_b

    probe_src = (
        '#![no_core]\n#![feature(no_core, lang_items, rustc_attrs)]\n'
        '#![allow(missing_docs, internal_features)]\n'
        '#[lang = "pointee_sized"] pub trait PointeeSized {}\n'
        '#[lang = "meta_sized"] pub trait MetaSized: PointeeSized {}\n'
        '#[lang = "sized"] pub trait Sized: MetaSized {}\n'
        '#[lang = "copy"] pub trait Copy {}\n#[lang = "freeze"] pub trait Freeze {}\n'
        '#[rustc_builtin_macro] macro_rules! file { () => {} }\n'
        '#[inline(never)] #[no_mangle] pub fn way_probe() -> &\'static str { file!() }\n'
    )
    probe_a, probe_b = src_a / 'drivers/way/probe.rs', src_b / 'drivers/way/probe.rs'
    for p in (probe_a, probe_b):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(probe_src)
    rlib = base / 'usr/src/library-fixture/library'
    core_rs = rlib / 'core/src/lib.rs'
    core_rs.parent.mkdir(parents=True)
    core_rs.write_text(probe_src)
    rlib_map = f'--remap-path-prefix={rlib}=/rust/library'

    def compile_obj(cwd, flags, rs_file, obj):
        return subprocess.run(
            [str(compiler), '--sysroot=/dev/null', '--crate-type=rlib', *flags, '--emit=obj', '-o', str(obj), str(rs_file)],
            cwd=cwd, env={'PATH': '/usr/bin:/bin', 'RUSTC_BOOTSTRAP': '1', 'TMPDIR': str(base)},
            capture_output=True, text=True,
        )

    def rodata_bytes(obj):
        raw = obj.read_bytes()
        chunks = []
        for line in subprocess.check_output([readelf_bin, '-SW', str(obj)], text=True).splitlines():
            line = line.strip()
            if line.startswith('['):
                parts = line.split(']', 1)[1].split()
                if len(parts) >= 5 and parts[0].startswith('.rodata'):
                    off, sz = int(parts[3], 16), int(parts[4], 16)
                    chunks.append(raw[off:off + sz])
        return b''.join(chunks)

    red_obj_a, red_obj_b = out_a / 'probe-red.o', out_b / 'probe-red.o'
    assert compile_obj(out_a, red_flags, probe_a, red_obj_a).returncode == 0
    assert compile_obj(out_b, red_flags_b, probe_b, red_obj_b).returncode == 0
    red_info = subprocess.check_output([readelf_bin, '--debug-dump=info', '--dwarf-depth=1', str(red_obj_a)], text=True)
    red_line = subprocess.check_output([readelf_bin, '--debug-dump=rawline', str(red_obj_a)], text=True)
    red_ro = rodata_bytes(red_obj_a)
    assert 'way-kbuild-a' in red_info and 'way-kbuild-a' in red_line
    assert b'/src/drivers/way/probe.rs' in red_ro and b'way-kbuild-a' not in red_ro
    assert red_obj_a.read_bytes() != red_obj_b.read_bytes()
    dup = compile_obj(out_a, red_flags + ['--remap-path-scope=all'], probe_a, out_a / 'dup.o')
    assert dup.returncode != 0 and 'remap-path-scope' in dup.stderr

    green_obj_a, green_obj_b, core_obj = out_a / 'probe-green.o', out_b / 'probe-green.o', out_a / 'core-green.o'
    for cwd, fl, rs, obj in (
        (out_a, green_mod, probe_a, green_obj_a),
        (out_b, green_mod_b, probe_b, green_obj_b),
        (out_a, green_kern + [rlib_map], core_rs, core_obj),
    ):
        res = compile_obj(cwd, fl, rs, obj)
        assert res.returncode == 0, res.stderr
        raw = obj.read_bytes()
        assert str(base).encode() not in raw and b'way-kbuild' not in raw and b'library-fixture' not in raw
    g_info = subprocess.check_output([readelf_bin, '--debug-dump=info', '--dwarf-depth=1', str(green_obj_a)], text=True)
    g_line = subprocess.check_output([readelf_bin, '--debug-dump=rawline', str(green_obj_a)], text=True)
    g_ro = rodata_bytes(green_obj_a)
    c_info = subprocess.check_output([readelf_bin, '--debug-dump=info', '--dwarf-depth=1', str(core_obj)], text=True)
    assert '/src/drivers/way/probe.rs/' in g_info and 'DW_AT_comp_dir' in g_info and ': /build\n' in g_info
    assert '/src/drivers/way' in g_line and b'/src/drivers/way/probe.rs' in g_ro
    assert '/rust/library/core/src/lib.rs/' in c_info and ': /build\n' in c_info
    assert green_obj_a.read_bytes() == green_obj_b.read_bytes(), 'GREEN objects differ across folders'
    ver = subprocess.check_output([str(compiler), '--version'], text=True).strip()
    print(f'way-reprobuild: rust debug remap real-compiler self-test PASS ({ver}; real Makefile.compiler+Makefile.lib, '
          'RED leaks DWARF/differs, GREEN maps DWARF+.rodata to /src,/build,/rust/library and matches across folders)')


def refusal_test(work):
    """Every refused path, flag and sysroot: one line, nothing created, make never run."""
    source, output, binary = fake_kernel_build(work, 'refuse')
    module = work / 'refuse-module'
    module.mkdir()
    place = work / 'refusals'
    place.mkdir()
    rustup = work / 'refuse-rustup'
    toolchain = next((rustup / 'toolchains').iterdir())
    base = stub_env(binary, rustup, WL_KERNEL_SRC=str(source), HOME='/')
    # Fixtures that exist before a case runs, outside the directory that must stay empty.
    fixtures = work / 'refusal-fixtures'
    (fixtures / 'safe').mkdir(parents=True)
    (fixtures / "bad'dir").mkdir()
    (fixtures / 'link_bad').symlink_to(fixtures / "bad'dir", target_is_directory=True)
    (fixtures / 'a-file').write_text('')
    (fixtures / 'dangling').symlink_to(fixtures / 'nothing-here')
    (fixtures / 'home-without-rustup').mkdir()
    (fixtures / 'rustup-without-settings').mkdir()
    (fixtures / 'rustup-without-toolchain').mkdir()
    (fixtures / 'rustup-without-toolchain/settings.toml').write_text('version = "12"\n')
    (fixtures / 'with space').mkdir()
    (fixtures / 'with space/x.config').write_text('')
    (fixtures / 'toolchain-link').symlink_to(toolchain, target_is_directory=True)
    (fixtures / 'other-sysroot').mkdir()
    for record in TOOLCHAIN_RECORDS + ('components without rustc',):
        leave = record.format(host='x86_64-unknown-linux-gnu')
        stub_rustup_home(fixtures / f'rustup-no-{leave.replace(" ", "-")}', leave_out=leave)
    stub_rustup_home(fixtures / 'rustup-other-host',
                     settings='version="12"\ndefault_host_triple="aarch64-unknown-linux-gnu"\n')
    stub_rustup_home(fixtures / 'rustup-unquoted-host',
                     settings='default_host_triple = x86_64-unknown-linux-gnu\n')
    # An empty quoted host is not a triple: refused, not taken as no host named.
    stub_rustup_home(fixtures / 'rustup-empty-host-double', settings='default_host_triple = ""\n')
    stub_rustup_home(fixtures / 'rustup-empty-host-single', settings="default_host_triple = ''\n")
    # A '.' in the triple matches itself only: a components list naming a look-alike that only a
    # regular expression would take for rustc-<host> does not make the toolchain installed.
    lookalike = stub_rustup_home(fixtures / 'rustup-lookalike-component',
                                 settings='default_host_triple = "x86_64-unknown-linux.gnu"\n',
                                 host='x86_64-unknown-linux.gnu')
    (lookalike / 'lib/rustlib/components').write_text(
        'rustc-x86_64-unknown-linuxXgnu\nrust-std-x86_64-unknown-linux.gnu\nrust-src\n')
    chars = ["'", '"', '\\', '$', '`', '*', '?', '[', ']', ';', '&', '|', '<', '>', '(', ')',
             '{', '}', '#', '~', '!', '%', ':', '=', ' ', '\t', '\n', 'é']
    cases = []
    for n, char in enumerate(chars):
        cases.append((f'output with {char!r}', {'WL_KERNEL_OUT': f'{place}/out{n}{char}x'}, ()))
        cases.append((f'kernel tree with {char!r}', {'WL_KERNEL_SRC': f'{source}{char}x'}, ()))
    cases += [
        ('output with a trailing newline', {'WL_KERNEL_OUT': f'{place}/out-nl\n'}, ()),
        ('kernel tree with a trailing newline', {'WL_KERNEL_SRC': f'{source}\n'}, ()),
        ('output beginning with a dash', {'WL_KERNEL_OUT': '-out'}, ()),
        ('kernel tree beginning with a dash', {'WL_KERNEL_SRC': '-kernel'}, ()),
        ('HOME with a quote', {'HOME': f"{place}/h'x"}, ()),
        ('fragment with a glob', {'WL_KERNEL_FRAGMENTS': f'{place}/*.config'}, ()),
        ('module with a semicolon', {}, (f'M={module};x',)),
        ('relative module', {}, ('M=../refuse-module',)),
        ('module outside the mapped directories', {}, ('M=/usr',)),
        ('caller KCFLAGS', {'KCFLAGS': '-DCALLER'}, ()),
        ('caller KCPPFLAGS', {'KCPPFLAGS': '-DCALLER'}, ()),
        ('caller KRUSTFLAGS', {'KRUSTFLAGS': '--cfg caller'}, ()),
        ('Rust sysroot outside the mapped directories', {'sysroot': '/usr/lib/elsewhere'}, ()),
        ("'..' in the missing part of the output", {'WL_KERNEL_OUT': f'{place}/new/../out2'}, ()),
        ("'..' in the missing part, then a link to a refused name",
         {'WL_KERNEL_OUT': f'{fixtures}/safe/missing/../../link_bad/newout'}, ()),
        ('the output is an existing file', {'WL_KERNEL_OUT': f'{fixtures}/a-file'}, ()),
        ('the output is a link to nothing', {'WL_KERNEL_OUT': f'{fixtures}/dangling'}, ()),
        ('the output lies under a file', {'WL_KERNEL_OUT': f'{fixtures}/a-file/out'}, ()),
        ('a missing fragment', {'WL_KERNEL_FRAGMENTS': f'{fixtures}/missing.config'}, ()),
        ('a fragment path holding a blank', {'WL_KERNEL_FRAGMENTS': f'{fixtures}/with space/x.config'}, ()),
        ('no RUSTUP_HOME, a HOME without .rustup',
         {'RUSTUP_HOME': None, 'HOME': f'{fixtures}/home-without-rustup'}, ()),
        ('no RUSTUP_HOME, HOME /', {'RUSTUP_HOME': None, 'HOME': '/'}, ()),
        ('no RUSTUP_HOME, HOME unset', {'RUSTUP_HOME': None, 'HOME': None}, ()),
        ('no RUSTUP_HOME, HOME empty', {'RUSTUP_HOME': None, 'HOME': ''}, ()),
        ('RUSTUP_HOME missing', {'RUSTUP_HOME': f'{fixtures}/no-such-rustup'}, ()),
        ('RUSTUP_HOME without settings', {'RUSTUP_HOME': f'{fixtures}/rustup-without-settings'}, ()),
        ('RUSTUP_HOME without the toolchain', {'RUSTUP_HOME': f'{fixtures}/rustup-without-toolchain'}, ()),
        ('CARGO_HOME missing', {'CARGO_HOME': f'{fixtures}/no-such-cargo'}, ()),
        ('relative RUSTUP_HOME', {'RUSTUP_HOME': 'refuse-rustup'}, ()),
        ('Rust sysroot reported through a link', {'sysroot': f'{fixtures}/toolchain-link'}, ()),
        ("Rust sysroot reported with '..'", {'sysroot': f'{toolchain}/../{toolchain.name}'}, ()),
        ('Rust sysroot not the installed toolchain', {'sysroot': f'{fixtures}/other-sysroot'}, ()),
        ('the output is the root directory', {'WL_KERNEL_OUT': '/', 'root': True}, ()),
        ("settings that name another host, spelled without blanks",
         {'RUSTUP_HOME': f'{fixtures}/rustup-other-host'}, ()),
        ("settings whose host is not quoted", {'RUSTUP_HOME': f'{fixtures}/rustup-unquoted-host'}, ()),
        ('settings whose host is empty in double quotes',
         {'RUSTUP_HOME': f'{fixtures}/rustup-empty-host-double'}, ()),
        ('settings whose host is empty in single quotes',
         {'RUSTUP_HOME': f'{fixtures}/rustup-empty-host-single'}, ()),
        ('a components list naming only a look-alike of rustc-<host>',
         {'RUSTUP_HOME': f'{fixtures}/rustup-lookalike-component'}, ()),
        ('settings that name no host on a machine that is not x86_64', {'uname': 'aarch64'}, ()),
        ('settings that name no host on x86_64 that is not Linux', {'system': 'Darwin'}, ()),
    ]
    for record in TOOLCHAIN_RECORDS + ('components without rustc',):
        leave = record.format(host='x86_64-unknown-linux-gnu').replace(' ', '-')
        cases.append((f'a toolchain without {leave}', {'RUSTUP_HOME': f'{fixtures}/rustup-no-{leave}'}, ()))
    # Cases where asking rustc could write or download: the proxy must never be asked.
    never_ask = {what for what, change, _ in cases
                 if {'RUSTUP_HOME', 'CARGO_HOME', 'uname', 'system', 'root'} & set(change)}
    def tree(directory):
        return sorted(str(path.relative_to(directory)) for path in directory.rglob('*'))
    calls = binary / 'proxy-calls'
    before = tree(fixtures)
    failures = []
    for n, (what, change, extra) in enumerate(cases):
        env = dict(base, WL_KERNEL_OUT=str(place / f'refused-out-{n}'))
        answer = toolchain / 'sysroot-answer'
        if 'sysroot' in change:
            answer.write_text(change['sysroot'] + '\n')
        uname = binary / 'uname'
        if 'uname' in change or 'system' in change:
            machine, system = change.get('uname', 'x86_64'), change.get('system', 'Linux')
            uname.write_text(f'#!/bin/sh\ncase "$1" in -m) echo {machine} ;; *) echo {system} ;; esac\n')
            uname.chmod(0o755)
        for key, value in change.items():
            if key in ('sysroot', 'uname', 'system', 'root'):
                continue
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        calls.unlink(missing_ok=True)
        args = ('dev', *extra, 'modules') if extra else ('dev', 'bzImage')
        result = stub_build(env, place, ROOT / 'tools/build-kernel.sh', args)
        answer.unlink(missing_ok=True)
        uname.unlink(missing_ok=True)
        lines = result.stderr.strip('\n').split('\n')
        made = [path.name for path in place.iterdir()]
        for name in made:
            shutil.rmtree(place / name, ignore_errors=True)
        if result.returncode == 0:
            failures.append(f'{what}: accepted')
        elif not (len(lines) == 1 and lines[0].startswith('build-kernel: ') and 'refused' in lines[0]):
            failures.append(f'{what}: not one refusal line: {result.stderr[-160:]!r}')
        if made:
            failures.append(f'{what}: created {made}')
        if tree(fixtures) != before:
            failures.append(f'{what}: changed the fixtures: {sorted(set(tree(fixtures)) ^ set(before))}')
            for name in set(tree(fixtures)) - set(before):
                shutil.rmtree(fixtures / name, ignore_errors=True)
        if what in never_ask and calls.exists():
            failures.append(f'{what}: rustc was asked ({calls.read_text().strip()!r})')
        if calls.exists() and 'WOULD' in calls.read_text():
            failures.append(f'{what}: the proxy would have written or downloaded: {calls.read_text().strip()!r}')
    assert not failures, f'{len(failures)} refusal checks fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: refusal self-test PASS ({len(cases)} cases: one line each, '
          f'nothing created, make never run; rustc never asked in the {len(never_ask)} cases where '
          'asking could write or download)')


def builder_test(work):
    """The guest path (WL_KERNEL_BUILDER, WL_KERNEL_TOOLCHAIN): each refusal is one line, before
    make runs; a host build into an output the builder guest made is refused; a guest build
    goes to tools/build-kernel-guest.sh, which refuses a tree that is not the series' tree."""
    source, output, binary = fake_kernel_build(work, 'builder')
    env = stub_env(binary, work / 'builder-rustup', WL_KERNEL_SRC=str(source), WL_KERNEL_OUT=str(output),
                   HOME='/')

    def refused(values, why, args=('dev',)):
        case = dict(env, **values)
        result = stub_build(case, ROOT, ROOT / 'tools/build-kernel.sh', args)
        lines = result.stderr.strip().splitlines()
        assert result.returncode != 0 and lines and why in lines[-1], \
            f'{values} {args}: not refused for {why!r} ({result.returncode} {result.stderr!r})'
        assert not (output / 'calls').exists(), f'{values} {args}: make ran'

    refused({'WL_KERNEL_BUILDER': 'guest'}, 'make arguments (bzImage) need a host build', ('dev', 'bzImage'))
    refused({'WL_KERNEL_BUILDER': 'elsewhere'}, 'WL_KERNEL_BUILDER is guest (the default) or host-development, not elsewhere')
    refused({'WL_KERNEL_BUILDER': 'host'}, 'WL_KERNEL_BUILDER=host: refused: a kernel built on this machine')
    refused({'WL_KERNEL_BUILDER': 'guest', 'WL_KERNEL_TOOLCHAIN': 'debian'},
            'WL_KERNEL_TOOLCHAIN is set by the builder guest itself')
    refused({'WL_KERNEL_TOOLCHAIN': 'other'}, 'WL_KERNEL_TOOLCHAIN is rustup or debian, not other')
    os_id = subprocess.run(['sh', '-c', '. /etc/os-release && printf %s "$ID"'], capture_output=True,
                           text=True).stdout
    if os_id != 'debian':
        refused({'WL_KERNEL_TOOLCHAIN': 'debian', 'WL_KERNEL_BUILDER': ''},
                'WL_KERNEL_TOOLCHAIN=debian: refused: this system is not Debian')
    # The guest path itself: tools/build-kernel-guest.sh builds the series' tree only, and the stub
    # tree, committed in a repository of its own, is another tree.
    git = dict(env, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid', GIT_COMMITTER_NAME='t',
               GIT_COMMITTER_EMAIL='t@example.invalid')
    for command in (['init', '-q'], ['add', '-A'], ['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'stub']):
        subprocess.run(['git', '-C', str(source), *command], env=git, check=True)
    refused({'WL_KERNEL_BUILDER': 'guest'}, "not the one kernel/series.tree names")
    # Unset is the guest: the same refusal of the guest path, never a build here.
    refused({'WL_KERNEL_BUILDER': ''}, "not the one kernel/series.tree names")
    (output / '.way-guest-built').write_text('')
    refused({}, 'was built in the builder guest (WL_KERNEL_BUILDER=guest): a build on this machine into it is refused')
    (output / '.way-guest-built').unlink()
    result = stub_build(env, ROOT, ROOT / 'tools/build-kernel.sh')
    assert result.returncode == 0, f'the host build after the guest cases: {result.stderr}'
    print('way-reprobuild: builder self-test PASS (guest path and toolchain refusals, unset is the guest, '
          'host refused, guest output kept from builds here, the development build unchanged)')


def pinned_boot_line():
    """The boot-kernel line of a guest build booted from the pinned image's own kernel (its pins
    from tools/instance/debian/image.env), as tools/build-kernel-guest.sh writes it."""
    pins = dict(line.split('=', 1) for line in (ROOT / 'tools/instance/debian/image.env').read_text().splitlines()
                if line.startswith('WL_INSTANCE_'))
    get = lambda key: pins[key].strip('"')
    return (f"boot-kernel debian-image image={get('WL_INSTANCE_SHA256')} release={get('WL_INSTANCE_KERNEL_RELEASE')} "
            f"bzImage={get('WL_INSTANCE_KERNEL_SHA256')} initrd={get('WL_INSTANCE_INITRD_SHA256')}")


def guest_output_fixture(base, name, boot_line=None):
    """A guest build's output as tools/build-kernel-guest.sh imports it: files, manifest, record
    (fragments, builder disk, boot kernel, the manifest's digest), fragment list. Its boot kernel is
    a host-built bootstrap unless boot_line is given (pinned_boot_line(): the image's own kernel)."""
    out = base / name
    (out / 'arch/x86/boot').mkdir(parents=True)
    (out / 'drivers/way').mkdir(parents=True)
    files = {'arch/x86/boot/bzImage': b'kernel image', 'drivers/way/way_engine.ko': b'module',
             '.config': b'CONFIG_WAY=y\n', 'modules.order': b'drivers/way/way_engine.o\n'}
    for rel, data in files.items():
        (out / rel).write_bytes(data)
    manifest = ''.join(f'{hashlib.sha256(data).hexdigest()}  {rel}\n' for rel, data in sorted(files.items()))
    (out / '.way-guest-manifest').write_text(manifest)
    fragment = base / 'fragment.config'
    fragment.write_text('CONFIG_WAY=y\n')
    record = (f'fragment {hashlib.sha256(fragment.read_bytes()).hexdigest()}  {fragment}\n'
              f'builder-disk layer={"1" * 64} base={"2" * 64} image={"3" * 64}\n'
              f'{boot_line or "boot-kernel host-built-bootstrap bzImage=" + "4" * 64}\n'
              f'manifest {hashlib.sha256(manifest.encode()).hexdigest()}\n')
    (out / '.way-guest-built').write_text(record)
    (out / '.way-fragments').write_text(f'{fragment}\n')
    (out / '.way-stamp').write_text('stamp\n')
    return out


def guest_verify_test(work):
    """The shared check of a guest output (tools/kernel-guest-verify.sh): every file as listed and
    nothing else, the manifest the record names, the fragment list the record names, the record
    there; each case changes one thing of a passing output and is refused with one line."""
    base = work / 'guest-verify'
    base.mkdir()
    check = ROOT / 'tools/kernel-guest-verify.sh'
    env = dict(os.environ, TMPDIR=str(base))
    env.pop('WL_KERNEL_REQUIRE_GUEST_BOOT', None)

    def run(out, *flags, **extra):
        return subprocess.run(['sh', str(check), *flags, str(out)], env=dict(env, **extra),
                              capture_output=True, text=True)

    good = guest_output_fixture(base, 'good')
    result = run(good, '--guest')
    assert result.returncode == 0, f'a whole guest output is refused: {result.stderr}'
    cases = {
        'a module signed in place': (lambda o: (o / 'drivers/way/way_engine.ko').write_bytes(b'module~sig~'),
                                     'does not match its manifest'),
        'an extra file': (lambda o: (o / 'drivers/way/old.ko').write_bytes(b'old'), 'does not list'),
        'a missing file': (lambda o: (o / '.config').unlink(), 'does not match its manifest'),
        'a missing record': (lambda o: (o / '.way-guest-built').unlink(), 'without its record'),
        'a manifest other than the record names': (
            lambda o: (o / '.way-guest-manifest').write_text(
                (o / '.way-guest-manifest').read_text().replace('kernel image', '') + '\n'),
            'not the one its record names'),
        'another fragment list': (lambda o: (o / '.way-fragments').write_text('/elsewhere.config\n'),
                                  'fragment list is not'),
    }
    failures = []
    for case, (change, why) in cases.items():
        out = guest_output_fixture(base, case.replace(' ', '-'))
        change(out)
        result = run(out)
        lines = result.stderr.strip().splitlines()
        if not (result.returncode == 1 and len(lines) == 1 and why in lines[0]):
            failures.append(f'{case}: not refused for {why!r} ({result.returncode} {result.stderr!r})')
    named = base / 'no-record-guest'
    named.mkdir()
    (named / 'bzImage').write_bytes(b'x')
    result = run(named)
    if not (result.returncode == 1 and 'without its record' in result.stderr):
        failures.append(f'a -guest folder without a record: not refused ({result.stderr!r})')
    plain = base / 'host-output'
    plain.mkdir()
    if run(plain).returncode != 0:
        failures.append('a host output that is not expected to be a guest one is refused')
    refusals = len(cases) + 1
    if run(plain, '--guest').returncode == 0:
        failures.append('--guest accepts an output without a record')
    refusals += 1
    result = run(good, WL_KERNEL_REQUIRE_GUEST_BOOT='1')
    if not (result.returncode == 1 and 'booted a host-built kernel' in result.stderr):
        failures.append(f'a host-built boot kernel is not refused under WL_KERNEL_REQUIRE_GUEST_BOOT=1 ({result.stderr!r})')
    refusals += 1
    # The reviewer's alias: a link named otherwise to a guest folder without its record. The check
    # judges the resolved folder, and kernel_out (tools/kernel-out.sh) refuses it under its hold.
    stripped = guest_output_fixture(base, 'stripped-guest')
    (stripped / '.way-guest-built').unlink()
    alias = base / 'neutral-name'
    alias.symlink_to(stripped, target_is_directory=True)
    result = run(alias)
    if not (result.returncode == 1 and 'without its record' in result.stderr):
        failures.append(f'a link named otherwise to a guest folder without its record: not refused ({result.stderr!r})')
    refusals += 1
    # Both the record and the manifest removed: only the resolved name ends in -guest, and that
    # alone makes it a guest output, reached through a link named otherwise.
    bare = guest_output_fixture(base, 'bare-guest')
    (bare / '.way-guest-built').unlink()
    (bare / '.way-guest-manifest').unlink()
    bare_alias = base / 'plain-name'
    bare_alias.symlink_to(bare, target_is_directory=True)
    result = run(bare_alias)
    if not (result.returncode == 1 and 'without its record' in result.stderr):
        failures.append(f'a link to a -guest folder without record or manifest: not refused ({result.stderr!r})')
    refusals += 1
    held = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/tools/kernel-out.sh"; WL_KERNEL_OUT=$2; kernel_out instance',
                           'sh', str(ROOT), str(alias)], env=env, capture_output=True, text=True)
    if not (held.returncode != 0 and 'without its record' in held.stderr):
        failures.append(f'kernel_out accepts the alias ({held.returncode} {held.stderr!r})')
    refusals += 1
    assert not failures, f'{len(failures)} shared-check cases fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: guest output check self-test PASS ({refusals} refusals, a whole output passes)')


KERNEL_TMPDIR_ENTRIES = ('tools/kernel-out.sh', 'tools/kernel-variant.sh', 'tools/run-vm.sh',
                         'tools/mk-initramfs.sh', 'tools/instance/boot.sh',
                         'tools/instance/mk-modules.sh', 'tools/instance/prepare.sh')


def suite_tmpdir_test(work):
    """A suite that exports TMPDIR=$WL/local/tmp/<suite> before its kernel entry, in a clean
    checkout where that folder does not exist yet: the entries that reach the shared check on its
    behalf make that folder first (kernel_tmpdir), and only when it lies inside the checkout's
    local/tmp; the check itself is unchanged. Each entry holds the same kernel_tmpdir and calls it
    before its check."""
    base = work / 'suite-tmpdir'
    base.mkdir()
    env = dict(os.environ)
    env.pop('WL_KERNEL_REQUIRE_GUEST_BOOT', None)
    texts = {}
    for entry in KERNEL_TMPDIR_ENTRIES:
        text = (ROOT / entry).read_text()
        start = text.index('# kernel_tmpdir: ')
        texts[entry] = text[start:text.index('\n}\n', start)]
        call = text.index('kernel_tmpdir\n', text.index('\n}\n', start))
        check = text.index('tools/kernel-guest-verify.sh" ', start)
        assert call < check, f'{entry} calls kernel_tmpdir after its shared check'
    assert len(set(texts.values())) == 1, 'the entries hold different kernel_tmpdir functions'

    def kernel_out(out, tmpdir):
        return subprocess.run(['sh', '-c', 'WL=$1; . "$WL/tools/kernel-out.sh"; WL_KERNEL_OUT=$2; kernel_out instance',
                               'sh', str(ROOT), str(out)], env=dict(env, TMPDIR=str(tmpdir)),
                              capture_output=True, text=True)
    failures = []
    # kernel_out holds what it takes to the boot check: guest builds booted from the image's own kernel.
    good = guest_output_fixture(base, 'good', pinned_boot_line())
    extra = guest_output_fixture(base, 'extra', pinned_boot_line())
    (extra / 'drivers/way/old.ko').write_bytes(b'old')
    suite = base / 'local-tmp' / 'way-suite'
    result = kernel_out(good, suite)
    if result.returncode != 0 or not suite.is_dir():
        failures.append(f'a whole guest output under a missing suite TMPDIR: {result.returncode} {result.stderr!r}')
    suite = base / 'local-tmp' / 'way-other'
    result = kernel_out(extra, suite)
    if not (result.returncode != 0 and 'does not list' in result.stderr):
        failures.append(f'an extra file under a missing suite TMPDIR is not refused ({result.stderr!r})')
    # Outside the checkout's local/tmp (still inside the checkout): left alone, refused as before.
    outside = ROOT / 'local' / f'way-reprobuild-not-tmp-{os.getpid()}'
    assert not outside.exists()
    result = kernel_out(good, outside / 'suite')
    if result.returncode == 0 or outside.exists():
        failures.append(f'a missing TMPDIR outside local/tmp was made or passed ({result.stderr!r})')
    # Below local/tmp by spelling, but through a link that leads out of it: left alone.
    link = base / 'to-local'
    link.symlink_to(ROOT / 'local', target_is_directory=True)
    result = kernel_out(good, link / outside.name / 'suite')
    if result.returncode == 0 or outside.exists():
        failures.append(f'a missing TMPDIR reached through a link out of local/tmp was made or passed ({result.stderr!r})')
    # A checkout whose local/tmp itself is a link to a folder elsewhere: a TMPDIR below it by
    # spelling is not made (it would land in the link's target), and the check fails as before.
    checkout = base / 'linked-checkout'
    (checkout / 'tools').mkdir(parents=True)
    (checkout / 'local').mkdir()
    for name in ('kernel-out.sh', 'kernel-guest-verify.sh'):
        (checkout / 'tools' / name).write_bytes((ROOT / 'tools' / name).read_bytes())
    elsewhere = base / 'elsewhere'
    elsewhere.mkdir()
    (checkout / 'local/tmp').symlink_to(elsewhere, target_is_directory=True)
    result = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/tools/kernel-out.sh"; WL_KERNEL_OUT=$2; kernel_out instance',
                             'sh', str(checkout), str(good)],
                            env=dict(env, TMPDIR=str(checkout / 'local/tmp/new')), capture_output=True, text=True)
    if result.returncode == 0 or (elsewhere / 'new').exists():
        failures.append(f'a missing TMPDIR below a local/tmp that is a link was made or passed ({result.stderr!r})')
    assert not failures, f'{len(failures)} suite TMPDIR cases fail:\n' + '\n'.join(failures)
    print(f'way-reprobuild: suite TMPDIR self-test PASS ({len(KERNEL_TMPDIR_ENTRIES)} entries make a missing'
          ' suite TMPDIR inside local/tmp before the shared check, and no other)')


def boot_refusal_test(work):
    """tools/instance/boot.sh boots a guest build's output only when it passes the shared check: an
    altered one named by WL_KERNEL_OUT is refused before QEMU starts (and before /dev/kvm is asked)."""
    base = work / 'boot-refusal'
    base.mkdir()
    out = guest_output_fixture(base, 'altered-guest')
    (out / 'drivers/way/way_engine.ko').write_bytes(b'altered')
    env = dict(os.environ, TMPDIR=str(base), WL_KERNEL_OUT=str(out), WL_INSTANCE_DIST='debian')
    result = subprocess.run(['sh', str(ROOT / 'tools/instance/boot.sh'), 'refusal', str(base / 'no-disk.qcow2'),
                             str(base / 'serial.log')], env=env, capture_output=True, text=True)
    assert result.returncode != 0 and 'does not match its manifest' in result.stderr \
        and 'does not pass tools/kernel-guest-verify.sh --boot' in result.stderr, \
        f'boot.sh boots an altered guest output ({result.returncode} {result.stderr!r})'
    assert not (base / 'serial.log').exists(), 'boot.sh started a guest'
    print('way-reprobuild: boot refusal self-test PASS (boot.sh refuses an altered guest output before QEMU)')


def layer_record_test(work):
    """The builder's prepared disk is used only with the bytes its record names, on the base disk
    it names, from the pinned image (tools/build-kernel-guest.sh --check-layer)."""
    base = work / 'layer-record'
    base.mkdir()
    layer, disk = base / 'kbuild-test.qcow2', base / 'base.qcow2'
    layer.write_bytes(b'prepared layer bytes' * 100)
    disk.write_bytes(b'base disk bytes' * 100)
    pin = next(line.split('=', 1)[1].strip('"') for line in
               (ROOT / 'tools/instance/debian/image.env').read_text().splitlines()
               if line.startswith('WL_INSTANCE_SHA256='))

    def record(image=pin):
        Path(f'{disk}.record').write_text(f'base {hashlib.sha256(disk.read_bytes()).hexdigest()}\n'
                                          f'image {pin}\nmade prepare\n')
        Path(f'{layer}.record').write_text(f'layer {hashlib.sha256(layer.read_bytes()).hexdigest()}\n'
                                           f'base {hashlib.sha256(disk.read_bytes()).hexdigest()}\n'
                                           f'image {image}\n')

    def run():
        return subprocess.run(['sh', str(ROOT / 'tools/build-kernel-guest.sh'), '--check-layer', str(layer), str(disk)],
                              capture_output=True, text=True)

    record()
    result = run()
    assert result.returncode == 0 and result.stdout.startswith('builder-disk layer=') \
        and result.stdout.rstrip().endswith('base-record=at-creation'), \
        f'a prepared disk with its record is refused, or its base record is not named: {result.stdout!r} {result.stderr}'
    # A base recorded after the fact (prepare.sh --record) is named so.
    Path(f'{disk}.record').write_text(Path(f'{disk}.record').read_text().replace('made prepare', 'made before-record'))
    result = run()
    assert result.returncode == 0 and result.stdout.rstrip().endswith('base-record=after-the-fact'), \
        f'a base recorded after the fact is not named so: {result.stdout!r} {result.stderr}'
    failures = []

    def refused(case, why):
        result = run()
        if not (result.returncode == 1 and why in result.stderr):
            failures.append(f'{case}: not refused for {why!r} ({result.returncode} {result.stderr!r})')

    data = bytearray(layer.read_bytes())
    data[7] ^= 1
    layer.write_bytes(bytes(data))
    refused('one changed byte of the prepared disk', 'differs from its record')
    data[7] ^= 1
    layer.write_bytes(bytes(data))
    disk.write_bytes(disk.read_bytes() + b'!')
    refused('a changed base disk', 'differs from its record')
    disk.write_bytes(disk.read_bytes()[:-1])
    Path(f'{disk}.record').unlink()
    refused('a base disk without the record tools/instance/prepare.sh writes', 'has no record of its bytes')
    record()
    Path(f'{disk}.record').write_text(f'base {"5" * 64}\nimage {pin}\nmade prepare\n')
    refused('a base disk other than its record names', 'differs from its record')
    record()
    record(image='0' * 64)
    refused('another image pin', 'another Debian image than the pinned one')
    Path(f'{disk}.record').write_text(Path(f'{disk}.record').read_text().replace('made prepare\n', ''))
    refused('a base record that does not say when it was written', 'does not say when it was written')
    record()
    Path(f'{layer}.record').unlink()
    refused('a missing record', 'incomplete or being prepared')
    assert not failures, f'{len(failures)} prepared-disk cases fail:\n' + '\n'.join(failures)
    print('way-reprobuild: prepared builder disk self-test PASS (7 refusals: one changed byte of the disk, '
          'a changed base disk, a base without its record, a base other than its record names, another '
          'image pin, a base record without its origin, a disk without its record; base-record named '
          'at-creation and after-the-fact)')


def module_folder_test(work):
    """An external module folder is held to its commit, as the kernel tree is
    (tools/build-kernel-guest.sh --check-module), and named by git for the stamp
    (--module-identity): a modified source, a source replaced by a link out of the checkout, an
    untracked file and a committed link are refused; a changed committed source changes the tree id."""
    repo = work / 'module-repo'
    (repo / 'tools').mkdir(parents=True)
    (repo / 'mod').mkdir()
    shutil.copy(ROOT / 'tools/build-kernel-guest.sh', repo / 'tools/')
    (repo / 'mod/Kbuild').write_text('obj-m := a.o\n')
    (repo / 'mod/a.c').write_text('int a;\n')
    outside = work / 'outside.c'
    outside.write_text('int elsewhere;\n')
    env = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
               GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid')

    def git(*args):
        subprocess.run(['git', '-C', str(repo), '-c', 'commit.gpgsign=false', *args], env=env, check=True,
                       capture_output=True)

    def tool(mode):
        return subprocess.run(['sh', str(repo / 'tools/build-kernel-guest.sh'), mode, 'mod'],
                              capture_output=True, text=True)

    git('init', '-q')
    git('add', '-A')
    git('commit', '-q', '-m', 'module')
    result = tool('--check-module')
    assert result.returncode == 0 and result.stdout.startswith('tree=') and 'Kbuild a.c' in result.stdout, \
        f'a clean committed module folder is refused: {result.stdout!r} {result.stderr!r}'
    first = tool('--module-identity').stdout
    failures = []

    def refused(case, why):
        result = tool('--check-module')
        if not (result.returncode == 1 and why in result.stderr):
            failures.append(f'{case}: not refused for {why!r} ({result.returncode} {result.stderr!r})')

    (repo / 'mod/a.c').write_text('int a = 1;\n')
    refused('a modified tracked source', 'differs from the commit')
    if tool('--module-identity').stdout == first:
        failures.append('a modified tracked source leaves the identity the stamp takes unchanged')
    (repo / 'mod/a.c').unlink()
    (repo / 'mod/a.c').symlink_to(outside)
    refused('a tracked source replaced by a link out of the checkout', 'differs from the commit')
    (repo / 'mod/a.c').unlink()
    (repo / 'mod/a.c').write_text('int a;\n')
    (repo / 'mod/b.c').write_text('int b;\n')
    refused('an untracked file in the folder', 'differs from the commit')
    (repo / 'mod/b.c').unlink()
    if tool('--check-module').returncode != 0:
        failures.append('the folder restored to its commit is refused')
    (repo / 'mod/a.c').write_text('int a = 2;\n')
    git('commit', '-q', '-am', 'changed source')
    second = tool('--module-identity').stdout
    if second.split()[0] == first.split()[0]:
        failures.append('a changed committed source leaves the tree id the stamp takes unchanged')
    (repo / 'mod/l.c').symlink_to(outside)
    git('add', 'mod/l.c')
    git('commit', '-q', '-m', 'a link')
    refused('a link committed in the folder', 'holds a link in its commit')
    assert not failures, f'{len(failures)} module folder cases fail:\n' + '\n'.join(failures)
    print('way-reprobuild: module folder self-test PASS (4 refusals: a modified source, a source replaced by a link '
          'out of the checkout, an untracked file, a committed link; a modified and a changed committed source '
          'change the identity the stamp takes)')


def socket_path_test(check, work):
    """The disk reader's socket must not depend on how long the scratch path is."""
    raw = work / 'socket-path.raw'
    raw.write_bytes(bytes(range(256)) * 256)
    image = work / 'socket-path.qcow2'
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(raw), str(image)], check=True)
    # Add enough depth for the hypothetical socket name to exceed the limit by
    # 100 bytes even when the scratch itself has a short absolute path.
    socket_tail = Path('nbd-00000000/disk.sock')
    padding = max(1, check.UNIX_SOCKET_PATH + 100 -
                  len(os.fsencode(work / socket_tail)))
    assert padding <= os.pathconf(work, 'PC_NAME_MAX')
    deep = work / ('d' * padding)
    named = len(os.fsencode(deep / socket_tail))
    assert named < os.pathconf(work, 'PC_PATH_MAX')
    deep.mkdir(parents=True)
    assert named > check.UNIX_SOCKET_PATH + 100
    assert check.nbd_bytes(image, deep, 512, 1024) == raw.read_bytes()[512:1536]
    # A reader that stops early still ends its server and removes its directory.
    reader = check.nbd_chunks(image, deep)
    next(reader)
    reader.close()
    assert not list(deep.iterdir()), 'a disk reader left its directory or socket in the scratch'
    try:
        check.socket_name(0, 'n' * check.UNIX_SOCKET_PATH)
    except RuntimeError as error:
        assert 'UNIX socket address' in str(error)
    else:
        raise AssertionError('a socket name beyond the limit was accepted')
    print(f'way-reprobuild: disk reader socket self-test PASS (scratch path of {named} bytes '
          f'with the socket; an address holds {check.UNIX_SOCKET_PATH})')


def image_checksum_test(work):
    # Run the packaging recipe from its final rename, using a small ordinary file as the image.
    recipe = (ROOT / 'services/agentic/image.sh').read_text().splitlines()
    rename = 'mv "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$WL_IMAGE_OUT/way-agentic.qcow2"'
    finish = '\n'.join(recipe[recipe.index(rename):])
    content = b'checksum test disk\n'
    expected = hashlib.sha256(content).hexdigest().encode() + b'  way-agentic.qcow2\n'
    for name in ('first build', 'second build'):
        folder = work / name
        folder.mkdir()
        (folder / 'way-agentic.new.qcow2').write_bytes(content)
        subprocess.run(['sh', '-eu', '-c', finish], cwd=work, check=True, stdout=subprocess.PIPE,
                       env=dict(os.environ, WL_IMAGE_OUT=str(folder)))
        receipt = folder / 'SHA256SUMS'
        assert receipt.read_bytes() == expected, 'checksum receipt must contain the image basename'
        moved = folder.rename(work / (name + ' relocated'))
        subprocess.run(['sha256sum', '-c', 'SHA256SUMS'], cwd=moved, check=True, stdout=subprocess.PIPE)
        (moved / 'way-agentic.qcow2').write_bytes(content + b'changed')
        checked = subprocess.run(['sha256sum', '-c', 'SHA256SUMS'], cwd=moved, capture_output=True)
        assert checked.returncode == 1 and b'FAILED' in checked.stdout


def two_builds_test(work):
    """tests/way-reprobuild/two-builds.sh --compare refuses one file given twice, by any name
    (the same path, a symbolic link, a hard link), before it compares anything; its verdict is
    a comparison's, and only the two-build mode prints the two-build verdict."""
    folder = work / 'two-builds'
    stage = folder / 'stage'
    stage.mkdir(parents=True)
    image = folder / 'a.qcow2'
    image.write_bytes(b'image\n')
    (folder / 'link.qcow2').symlink_to(image)
    os.link(image, folder / 'hard.qcow2')
    script = ROOT / 'tests/way-reprobuild/two-builds.sh'
    for what, second in (('the same path', image), ('a symbolic link', folder / 'link.qcow2'),
                         ('a hard link', folder / 'hard.qcow2')):
        done = subprocess.run(['sh', str(script), '--compare', str(image), str(second), str(stage)],
                              capture_output=True, text=True, timeout=60)
        assert done.returncode == 2 and 'the same file given twice' in done.stderr and \
            'sha256' not in done.stdout, \
            f'two-builds.sh --compare with {what} given twice: {done.returncode} {done.stdout!r} {done.stderr!r}'
    # Run the two stock shell entry points with small stand-ins for the image tools. A
    # neighboring builder directory would pass an existence check but names the wrong stage.
    copy = folder / 'project'
    scripts = copy / 'tests/way-reprobuild'
    tools = copy / 'tools'
    scripts.mkdir(parents=True)
    tools.mkdir()
    for name in ('two-builds.sh', 'run.sh'):
        shutil.copyfile(script.with_name(name), scripts / name)
    (tools / 'toolroot-path.sh').write_text('export PATH="$WL/tools:$PATH"\n')
    (tools / 'kernel-out.sh').write_text('kernel_out() { WL_KERNEL_OUT=$WL; }\n')
    qemu = tools / 'qemu-img'
    qemu.write_text('#!/bin/sh\nexit 0\n')
    qemu.chmod(0o755)
    for name in ('packages.py', 'selftest.py'):
        (scripts / name).write_text('pass\n')
    (scripts / 'check.py').write_text(
        "import os, sys\nfrom pathlib import Path\n"
        "assert Path(sys.argv[2]).samefile(os.environ['EXPECTED_STAGE'])\n")
    payload = folder / 'payload with spaces'
    payload.mkdir()
    (folder / 'builder').mkdir()
    second_image = folder / 'b.qcow2'
    second_image.write_bytes(image.read_bytes())
    done = subprocess.run(['sh', scripts / 'two-builds.sh', '--compare', image, second_image, payload],
                          env=dict(os.environ, EXPECTED_STAGE=str(payload)),
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and 'two-builds: comparison PASS' in done.stdout, (done.stdout, done.stderr)
    text = script.read_text()
    start = text.index('compare() {')
    body = text[start:text.index('\n}\n', start)]
    assert 'two-builds: comparison PASS' in body and 'two-builds: PASS' not in body, \
        'the comparison prints a two-build verdict'
    assert 'echo "two-builds: PASS $sum' in text[text.index('for side in a b; do'):], \
        'the two-build mode prints no two-build verdict'
    print('way-reprobuild: two-builds self-test PASS (one file given twice refused by path, symbolic '
          'and hard link; --compare gives a comparison verdict, only two builds the two-build one)')
OUTER, KERNEL = 'a' * 40, 'b' * 40
# Each wrong layout: what is changed in image/debian/layout, and the words of its refusal.
LAYOUT_REFUSALS = (
    ('an unknown field', ('seed=root-hash', 'seed=root-hash colour=red'), "unknown field 'colour'"),
    ('an unknown line', ('layout version=1', 'disk 12GiB\nlayout version=1'), "unknown line 'disk'"),
    ('a missing field', ('label=none uuid=none seed=none', 'label=none uuid=none'), "missing field 'seed'"),
    ('a field given twice', ('entry=3 type=bios', 'entry=3 entry=3 type=bios'), "field 'entry' given twice"),
    ('a field without a value', ('entry=3 type=bios', 'entry=3 type= '), 'is not a field=value'),
    ('another version', ('version=1', 'version=2'), "layout version '2', not 1"),
    ('a partition before the layout line', ('layout version=1', 'partition entry=9\nlayout version=1'),
     'a partition before the layout line'),
    ('two layout lines', ('partition entry=3', 'layout version=1 disk=12GiB align=1MiB guid=disk-guid\npartition entry=3'),
     'the layout line must come first, once'),
    ('a disk too small', ('disk=12GiB', 'disk=32MiB'), 'between 64 MiB and 2 TiB'),
    ('a size that is no size', ('size=4MiB', 'size=4MB'), "'4MB' is not a size"),
    ('an unknown type', ('type=bios', 'type=swap'), "unknown type 'swap'"),
    ('the wrong file system for a type', ('fs=fat32', 'fs=vfat'), 'has the file system fat32'),
    ('another name than this project\'s', ('name=waylinux-root', 'name=root'), 'is named waylinux-root'),
    ('an invalid entry', ('entry=3', 'entry=129'), "invalid table entry '129'"),
    ('an entry used twice', ('entry=4', 'entry=3'), "entry '3' is used twice"),
    ('a label a FAT volume cannot hold', ('label=WAYLINUXEFI', 'label=waylinux-efi'), 'invalid fat32 label'),
    ('an identifier key used twice', ('uuid=boot-uuid', 'uuid=root-uuid'), "'root-uuid' is used twice"),
    ('an identifier for a partition without a file system', ('label=none uuid=none', 'label=none uuid=bios-uuid'),
     "invalid uuid key 'bios-uuid'"),
    ('overlapping partitions', ('start=517MiB', 'start=500MiB'), 'overlaps the partition'),
    ('a partition off its alignment', ('align=1MiB', 'align=2MiB'), 'not aligned to 2MiB'),
    ('a partition beyond the disk', ('size=1024MiB', 'size=12GiB'), "outside the disk's usable sectors"),
    ('two partitions that take the rest', ('size=1024MiB', 'size=rest'), 'only one partition takes the rest'),
    ('a partition missing', ('partition entry=3 type=bios', '# partition entry=3 type=bios'),
     'exactly one root, boot, bios and esp partition'),
    ('a disk key that is the key of a partition\'s identifier', ('guid=disk-guid', 'guid=partition-waylinux-root'),
     "is the key of a partition's identifier"),
    ('a file system key that is the key of a partition\'s identifier', ('uuid=root-uuid', 'uuid=partition-waylinux-boot'),
     "'partition-waylinux-boot' is used twice"),
)


def digest_file(path):
    import hashlib  # pylint: disable=import-outside-toplevel
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while block := stream.read(4 * 1024 * 1024):
            value.update(block)
    return value.hexdigest()


def raw_disk(path, size):
    """A sparse disk file of the size (the writer writes only the table's sectors)."""
    with path.open('wb') as stream:
        stream.truncate(size)
    return path


def table_bytes(path, size):
    with path.open('rb') as stream:
        head = stream.read(34 * 512)
        stream.seek(size - 33 * 512)
        return head + stream.read()


def target_layout_test(check, work):
    """The target disk's tracked layout (image/debian/layout) and this project's GPT writer
    (image/disklayout.py): written onto an empty disk, read back by the tree's own partition
    parsers, the same bytes for the same commits and the names and identifiers own_partition_table
    gives, the loader's MBR code kept, and every wrong layout and every wrong disk refused."""
    sys.path.insert(0, str(ROOT / 'image'))
    import disklayout  # pylint: disable=import-outside-toplevel
    import reproducible  # pylint: disable=import-outside-toplevel
    assert reproducible.E2FSPROGS == TOOLROOT / 'usr/sbin', \
        'the host normaliser must use the selected tool root for e2fsprogs'
    text = (ROOT / 'image/debian/layout').read_text()
    layout = disklayout.parse(text)
    size = layout['disk']
    raw = raw_disk(work / 'target-layout.raw', size)
    code = bytes((index * 7 + 3) % 256 for index in range(440))
    with raw.open('r+b') as stream:
        stream.write(code + b'\xff' * 72)
    disklayout.write(raw, layout, OUTER, KERNEL)
    disklayout.verify(raw, layout, OUTER, KERNEL)
    with raw.open('rb') as stream:
        assert stream.read(440) == code, 'the writer changed the loader\'s MBR code'
        assert stream.read(6) == b'\0' * 6
        assert stream.read(16)[4] == 0xee, 'no protective MBR record'
    # The tree's own parsers: the image scanner's (through qemu-nbd, as for a built image) and
    # the normaliser's own.
    image = work / 'target-layout.qcow2'
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(raw), str(image)], check=True)
    found = sorted(check.gpt_partitions(image, work, size))
    image.unlink()
    wanted = sorted((part['entry'] - 1, part['first'] * 512, (part['last'] + 1 - part['first']) * 512,
                     disklayout.TYPES[part['type']].bytes_le) for part in layout['partitions'])
    assert found == wanted, f'the scanner reads another table: {found} {wanted}'
    with raw.open('rb') as stream:
        stream.seek(512)
        primary = stream.read(512)
        stream.seek(size - 512)
        backup = stream.read(512)
    sectors = size // 512
    assert reproducible.gpt_header(primary, sectors, 1)[0] == sectors - 1
    assert reproducible.gpt_header(backup, sectors, sectors - 1)[0] == 1
    places = disklayout.extents(layout)
    assert reproducible.partitions(raw) == {name: places[name] for name in ('root', 'boot', 'esp')}
    assert reproducible.bios_extent(raw) == places['bios']
    # own_partition_table, which names a builder's disk today, finds nothing to change.
    renamed = raw_disk(work / 'target-renamed.raw', size)
    with raw.open('rb') as source, renamed.open('r+b') as target:
        target.write(source.read(34 * 512))
        source.seek(size - 33 * 512)
        target.seek(size - 33 * 512)
        target.write(source.read())
    reproducible.own_partition_table(renamed, OUTER, KERNEL)
    assert table_bytes(renamed, size) == table_bytes(raw, size), 'own_partition_table names the disk otherwise'
    # The same commits give the same bytes on a fresh disk; other commits other identifiers.
    again = raw_disk(work / 'target-again.raw', size)
    disklayout.write(again, layout, OUTER, KERNEL)
    assert table_bytes(again, size)[440:] == table_bytes(raw, size)[440:], 'two writes differ'
    disklayout.write(again, layout, OUTER, 'c' * 40)
    assert table_bytes(again, size)[440:] != table_bytes(raw, size)[440:], 'the identifiers ignore the commits'
    refusals = 0
    for name, offset in (('the primary table', 2 * 512 + 40), ('the backup header', size - 512 + 60),
                         ('the protective record', 450)):
        disklayout.write(again, layout, OUTER, KERNEL)
        with again.open('r+b') as stream:
            stream.seek(offset)
            byte = stream.read(1)
            stream.seek(offset)
            stream.write(bytes((byte[0] ^ 1,)))
        try:
            disklayout.verify(again, layout, OUTER, KERNEL)
        except disklayout.LayoutError:
            refusals += 1
        else:
            raise AssertionError(f'a disk with one byte of {name} changed was verified')
    for path in (renamed, again):
        path.unlink()
    small = raw_disk(work / 'target-small.raw', size - 1024 * 1024)
    for action in (disklayout.write, disklayout.verify):
        try:
            action(small, layout, OUTER, KERNEL)
        except disklayout.LayoutError as error:
            assert 'the disk is' in str(error)
            refusals += 1
        else:
            raise AssertionError(f'{action.__name__} took a disk of another size than the layout')
    small.unlink()
    for name, (old, new), words in LAYOUT_REFUSALS:
        assert old in text, name
        try:
            disklayout.parse(text.replace(old, new, 1))
        except disklayout.LayoutError as error:
            assert words in str(error), f'{name}: {error}'
            refusals += 1
        else:
            raise AssertionError(f'a layout with {name} was accepted')
    bad = work / 'target-bad-layout'
    bad.write_text(text.replace('seed=root-hash', 'seed=root-hash colour=red'))
    done = subprocess.run([sys.executable, '-B', '-I', str(ROOT / 'image/disklayout.py'), 'check', str(bad)],
                          capture_output=True, text=True)
    assert done.returncode == 1 and done.stderr.startswith('disklayout: refused: line '), done.stderr
    bad.unlink()
    raw.unlink()
    print(f'way-reprobuild: target layout and GPT writer self-test PASS '
          f'({len(layout["partitions"])} partitions, {refusals} refusals)')
    return disklayout, reproducible


# A small layout of the same form, for the normaliser's target cases.
SMALL_LAYOUT = '''layout version=1 disk=128MiB align=1MiB guid=disk-guid
partition entry=3 type=bios start=1MiB size=1MiB fs=none name=waylinux-bios label=none uuid=none seed=none
partition entry=4 type=esp start=2MiB size=40MiB fs=fat32 name=waylinux-efi label=WAYLINUXEFI uuid=efi-volume seed=none
partition entry=2 type=boot start=42MiB size=16MiB fs=ext4 name=waylinux-boot label=waylinux-boot uuid=boot-uuid seed=boot-hash
partition entry=1 type=root start=58MiB size=rest fs=ext4 name=waylinux-root label=waylinux-root uuid=root-uuid seed=root-hash
'''
EPOCH = 1700000000


def fixture_tree(path, files):
    for name, data in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_bytes(data)
    for item in sorted(path.rglob('*'), reverse=True) + [path]:
        os.utime(item, (1000000000, 1000000000), follow_symlinks=False)


def fixture_ext4(reproducible, tree, part, size, label, fs_uuid, archive):
    """The archive of a tree as image/debian/archive.sh writes one (owned by root), and an ext4 file
    system of it as a guest would make it (this project's mke2fs and configuration)."""
    subprocess.run(['tar', '--sort=name', '--numeric-owner', '--owner=0', '--group=0', '--format=posix',
                    '--pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime', '-C', str(tree),
                    '-czf', str(archive), '.'], check=True, env=dict(os.environ, GZIP='-n'))
    raw_disk(part, size)
    env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(EPOCH), MKE2FS_CONFIG=str(reproducible.E2FSPROGS_CONFIG),
               TZ='UTC', LC_ALL='C.UTF-8')
    unzip = subprocess.Popen(['gzip', '-dc', str(archive)], stdout=subprocess.PIPE)
    subprocess.run([str(reproducible.E2FSPROGS / 'mke2fs'), '-q', '-F', '-t', 'ext4', '-b', '4096', '-I', '256',
                    '-L', label, '-U', fs_uuid, '-O', reproducible.FEATURES,
                    '-E', 'lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0', '-d', '-', str(part)],
                   stdin=unzip.stdout, env=env, check=True)
    unzip.stdout.close()
    assert unzip.wait() == 0


def target_disk(disklayout, reproducible, work, layout, root_uuid=None, esp_label='WAYLINUXEFI'):
    """A target disk as a builder guest would leave it: the layout's table, the two ext4 file
    systems with their final identifiers, a FAT32 EFI partition, GRUB's MBR code and BIOS core."""
    raw = raw_disk(work / 'target.raw', layout['disk'])
    places = disklayout.extents(layout)
    disklayout.write(raw, layout, OUTER, KERNEL)
    archives = {}
    for name, files in (('root', {'etc/fstab': b'LABEL=waylinux-root / ext4 defaults 0 1\n',
                                  'var/log/journal/.keep': b''}),
                        ('boot', {'grub/grub.cfg': b'search --fs-uuid --set=root ' +
                                  reproducible.identity(OUTER, KERNEL, 'root-uuid').encode() + b'\n'})):
        tree = work / f'target-tree-{name}'
        tree.mkdir()
        fixture_tree(tree, files)
        part = work / f'target-{name}.part'
        archives[name] = work / f'target-{name}.tar.gz'
        fs_uuid = reproducible.identity(OUTER, KERNEL, name + '-uuid')
        if name == 'root' and root_uuid:
            fs_uuid = root_uuid
        fixture_ext4(reproducible, tree, part, places[name][1], 'waylinux-' + name, fs_uuid, archives[name])
        shutil.rmtree(tree)
        reproducible.copy_sparse(part, raw, 0, places[name][1], places[name][0])
        part.unlink()
    esp = raw_disk(work / 'target-esp.part', places['esp'][1])
    subprocess.run([str(MKFS_VFAT), '-F', '32', '-s', '1', '-n', esp_label, '-i', '12345678', str(esp)],
                   env=toolroot_env(), check=True, capture_output=True)
    reproducible.copy_sparse(esp, raw, 0, places['esp'][1], places['esp'][0])
    esp.unlink()
    with raw.open('r+b') as stream:
        stream.write(b'\xeb\x63GRUB' + b'\x90' * 434)
        stream.seek(places['bios'][0])
        stream.write(b'GRUB core' * 100)
    return raw, archives


def target_normalize_test(disklayout, reproducible, work):
    """normalize-target on a small disk of the layout's form: the file systems rebuilt and
    compared, the table the writer's, the loader's sectors kept, nothing else of the target; a
    target whose root does not carry its final identifier, a target with another table and an
    EFI partition with another label refused; scan-target finds a builder identifier."""
    layout_file = work / 'target-small-layout'
    layout_file.write_text(SMALL_LAYOUT)
    layout = disklayout.load(layout_file)
    places = disklayout.extents(layout)
    excludes = work / 'target-excludes'
    excludes.write_text('./var/log/*\n')
    raw, archives = target_disk(disklayout, reproducible, work, layout)
    # Data in a gap between partitions: never published.
    with raw.open('r+b') as stream:
        stream.seek(places['bios'][0] - 4096)
        stream.write(b'gap' * 100)
    output = work / 'target-out.raw'
    given = digest_file(raw)
    reproducible.normalize_target(raw, layout_file, archives['root'], archives['boot'], output, EPOCH,
                                  OUTER, KERNEL, excludes)
    assert raw.is_file() and digest_file(raw) == given, 'normalize-target changed or removed its input disk'
    disklayout.verify(output, layout, OUTER, KERNEL)
    reproducible.target_filesystems(output, layout, OUTER, KERNEL)
    with output.open('rb') as stream:
        assert stream.read(6) == b'\xeb\x63GRUB', 'the loader\'s MBR code was not kept'
        stream.seek(places['bios'][0])
        assert stream.read(9) == b'GRUB core', 'the BIOS core was not kept'
        stream.seek(places['bios'][0] - 4096)
        assert stream.read(300) == b'\0' * 300, 'a gap of the target was published'
        stream.seek(places['esp'][0] + 67)
        assert stream.read(4) == disklayout.volume_id(OUTER, KERNEL, 'efi-volume'), 'the EFI volume id is not ours'
    refusals = 0
    # A builder's identifier in the published disk is found by scan-target.
    stranger = 'c22cbf12-3ed0-418c-bdd9-35c3c3173b96'
    reproducible.scan_target(output, layout_file, OUTER, KERNEL, (stranger,))
    with output.open('r+b') as stream:
        stream.seek(places['bios'][0] + 2048)
        stream.write(stranger.encode())
    try:
        reproducible.scan_target(output, layout_file, OUTER, KERNEL, (stranger,))
    except ValueError as error:
        assert 'remains in final disk' in str(error)
        refusals += 1
    else:
        raise AssertionError('scan-target missed a builder identifier')
    output.unlink()
    cases = (('a root not made with its final identifier', {'root_uuid': '00000000-1111-5222-8333-444444444444'},
              'it was not made with its final identifier'),
             ('an EFI partition with another label', {'esp_label': 'NO NAME'}, 'is not FAT32 labelled WAYLINUXEFI'),
             ('another table', {}, "the primary GPT is not the layout's"))
    for name, changes, words in cases:
        raw, archives = target_disk(disklayout, reproducible, work, layout, **changes)
        if name == 'another table':
            disklayout.write(raw, layout, OUTER, 'c' * 40)
        try:
            reproducible.normalize_target(raw, layout_file, archives['root'], archives['boot'], output, EPOCH,
                                          OUTER, KERNEL, excludes)
        except ValueError as error:
            assert words in str(error), f'{name}: {error}'
            refusals += 1
        else:
            raise AssertionError(f'normalize-target took {name}')
        assert not output.exists(), f'normalize-target left an output for {name}'
        for path in (raw, *archives.values()):
            path.unlink()
    for path in (layout_file, excludes):
        path.unlink()
    print(f'way-reprobuild: normalize-target self-test PASS ({refusals} refusals)')


def guest_stage_test(check, work):
    """No staged program is accepted only of a Debian guest-build stage: its manifest says
    dist=debian, its base file debian, its guest-build.sh is the tracked script of the commit it
    names and listed by digest; an earlier-base stage or a mixed one with a file of that name is
    refused."""
    commit = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True,
                            text=True, check=True).stdout.strip()
    script = subprocess.run(['git', '-C', str(ROOT), 'show', f'{commit}:image/guest-build.sh'],
                            capture_output=True, check=True).stdout

    def stage(name, dist=True, base='debian', body=script, listed=True, earlier=False, extra=()):
        folder = work / f'stage-{name}'
        shutil.rmtree(folder, ignore_errors=True)
        (folder / 'src').mkdir(parents=True)
        (folder / 'src/a.c').write_text('int a;\n')
        (folder / 'guest-build.sh').write_bytes(body)
        (folder / 'bases').write_text(base + '\n')
        if earlier:
            (folder / 'ask-build.sh').write_text('#!/bin/sh\n')
        lines = ['format=1', f'outer_commit={commit}'] + (['dist=debian'] if dist else [])
        if listed:
            lines.append(f'{hashlib.sha256(body).hexdigest()}  guest-build.sh')
        lines += list(extra)
        (folder / 'manifest').write_text('\n'.join(lines) + '\n')
        return folder

    def refused(folder, reason):
        try:
            check.staged_programs(folder)
        except RuntimeError as error:
            assert 'no staged service binaries found' in str(error) and reason in str(error), error
        else:
            raise AssertionError(f'{folder.name}: a stage with no staged program was accepted')
    assert check.staged_programs(stage('debian')) == []
    refused(stage('earlier', dist=False, base='ubuntu', body=b''), 'does not declare dist=debian')
    refused(stage('mixed-empty', body=b''), 'is not image/guest-build.sh')
    refused(stage('mixed-ask', earlier=True), "the earlier base's guest build")
    refused(stage('mixed-base', base='ubuntu'), 'base file does not say debian')
    refused(stage('unlisted', listed=False), 'does not list its guest-build.sh')
    refused(stage('contradictory', extra=['dist=ubuntu']), 'does not declare dist=debian as its one distribution')
    refused(stage('dist-twice', extra=['dist=debian']), 'does not declare dist=debian as its one distribution')
    refused(stage('commit-twice', extra=[f'outer_commit={commit}']), 'names no one commit')
    refused(stage('digest-twice', extra=[f'{hashlib.sha256(script).hexdigest()}  guest-build.sh']),
            'does not list its guest-build.sh once')
    refused(stage('digest-other', extra=[f'{"0" * 64}  guest-build.sh']), 'does not list its guest-build.sh once')
    print('way-reprobuild: guest-build stage self-test PASS (a Debian stage without staged '
          'programs accepted; an earlier-base stage, four mixed stages and five manifests with a field not exactly once refused)')
def created_files_test(disklayout, reproducible, work):
    """Both normalisers (normalize-target and the older normalize) remove only what they made
    themselves: a file that was there before at the output's name or at any of their side names
    is refused and left as it was, whether the refusal is about that file or about something else
    (a broken archive); and nothing a refused call made is left behind."""
    layout_file = work / 'created-layout'
    layout_file.write_text(SMALL_LAYOUT)
    layout = disklayout.load(layout_file)
    excludes = work / 'created-excludes'
    excludes.write_text('./var/log/*\n')
    output = work / 'created-out.raw'
    calls = {
        'normalize-target': lambda raw, archives: reproducible.normalize_target(
            raw, layout_file, archives['root'], archives['boot'], output, EPOCH, OUTER, KERNEL, excludes),
        'normalize': lambda raw, archives: reproducible.normalize(
            raw, archives['root'], archives['boot'], output, EPOCH, OUTER, KERNEL, excludes),
    }
    refusals = 0
    for call_name, call in calls.items():
        for side in ('', '.root', '.boot', '.esp', '.source-root', '.source-boot'):
            for cause in ('the file itself', 'a broken boot archive'):
                raw, archives = target_disk(disklayout, reproducible, work, layout)
                if cause == 'a broken boot archive':
                    archives['boot'].write_bytes(b'not a gzip stream')
                theirs = output.with_name(output.name + side)
                theirs.write_bytes(b"another call's file\n")
                before = set(work.iterdir())
                try:
                    call(raw, archives)
                except (ValueError, RuntimeError, OSError):
                    refusals += 1
                else:
                    raise AssertionError(f'{call_name} took a disk whose {side or "output"} name was taken')
                assert theirs.is_file() and theirs.read_bytes() == b"another call's file\n", \
                    f'{call_name} removed or changed a file it did not make ({side or "the output"}, {cause})'
                left = sorted(path.name for path in set(work.iterdir()) - before)
                assert not left, f'{call_name} left what it made after a refusal ({side or "the output"}, {cause}): {left}'
                for path in (raw, theirs, *archives.values()):
                    path.unlink(missing_ok=True)
    for path in (layout_file, excludes):
        path.unlink()
    print(f'way-reprobuild: created-files self-test PASS (both normalisers, {refusals} refusals, '
          'every file that was there before left as it was)')


def bounds_test(reproducible, work):
    """Every program image/reproducible.py and image/compare_ext4.py start runs through
    image/bounded.py: a core limit of exactly 1 byte (no run without it), memory, the size of what
    it writes, a deadline and a bound on its output, each refused with the program's name; the
    archive a guest wrote is expanded within a bound and a deadline; and a guest file system's
    counts are checked before a program is given them."""
    import bounded  # pylint: disable=import-outside-toplevel
    refusals = 0

    def refused(words, call):
        nonlocal refusals
        try:
            call()
        except bounded.Refused as error:
            assert words in str(error), f'{words!r} not in {error}'
            refusals += 1
        else:
            raise AssertionError(f'not refused: {words}')

    limits = bounded.run(['cat', '/proc/self/limits'], seconds=10, file_size=0).text()
    for pattern in (r'Max core file size\s+1\s+1\s+bytes', rf'Max address space\s+{bounded.MEMORY}\s+{bounded.MEMORY}\s',
                    r'Max file size\s+0\s+0\s'):
        assert re.search(pattern, limits), f'{pattern} not in the program\'s limits:\n{limits}'
    refused('sleep: ended at its deadline of 1 s', lambda: bounded.run(['sleep', '30'], seconds=1, file_size=0))
    refused('head: printed more than its bound of 65536 bytes',
            lambda: bounded.run(['head', '-c', '70000', '/dev/zero'], seconds=10, file_size=0, output=65536))
    big = work / 'bounds-big'
    refused('dd: wrote a file beyond its bound of 4096 bytes',
            lambda: bounded.run(['dd', 'if=/dev/zero', f'of={big}', 'bs=8192', 'count=1'], seconds=10, file_size=4096))
    big.unlink(missing_ok=True)
    refused('false: exited with status 1', lambda: bounded.run(['false'], seconds=10, file_size=0))
    refused('missing-program: not started', lambda: bounded.run([work / 'missing-program'], seconds=10, file_size=0))
    fed = bounded.run(['cat'], seconds=10, file_size=0, feed=iter([b'a' * 70000, b'b']))
    assert fed.stdout == b'a' * 70000 + b'b'
    # Without a core limit of 1 byte nothing runs: neither a bounded program nor the module itself.
    def no_core():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    done = subprocess.run([sys.executable, '-B', '-c',
                           'import sys; sys.path.insert(0, sys.argv[1]); import bounded\n'
                           'try:\n    bounded.run(["true"], seconds=5, file_size=0)\n'
                           'except bounded.Refused as error:\n    print("refused:", error)',
                           str(ROOT / 'tools')], capture_output=True, text=True, preexec_fn=no_core)
    assert done.stdout.startswith('refused: true: not started within its bounds (core limit of 1 byte'), done.stdout + done.stderr
    # A core limit that reads back as anything but exactly 1 (a shell's `ulimit -c 1` gives 512 or
    # 1024 bytes, at which the crash collector still runs): the program is not run either.
    real = bounded.resource.getrlimit
    bounded.resource.getrlimit = lambda which: (1024, 1024) if which == resource.RLIMIT_CORE else real(which)
    try:
        refused('true: not started within its bounds (core limit of 1 byte',
                lambda: bounded.run(['true'], seconds=5, file_size=0))
    finally:
        bounded.resource.getrlimit = real
    done = subprocess.run([sys.executable, '-B', str(ROOT / 'image/reproducible.py'), 'identities', 'a', 'b'],
                          capture_output=True, text=True, preexec_fn=no_core)
    assert done.returncode and 'the core limit of 1 byte cannot be set' in done.stderr, done.stdout + done.stderr
    refusals += 2
    done = subprocess.run([sys.executable, '-B', str(ROOT / 'image/reproducible.py'), 'identities', 'a', 'b'],
                          capture_output=True, text=True, check=True)
    assert done.stdout.startswith('root_uuid='), done.stdout
    # The guest's archive: expanded whole within its bound, refused beyond it, past the deadline,
    # with bytes after its stream, cut short, or not gzip at all.
    archive = work / 'bounds.tar.gz'
    later = time.monotonic() + 60
    archive.write_bytes(gzip.compress(b'a' * 100000))
    assert b''.join(reproducible.archive_chunks(archive, 100000, later)) == b'a' * 100000
    for words, data, limit, deadline in (
            ('expands beyond its bound of 99999 bytes', gzip.compress(b'a' * 100000), 99999, later),
            ('expansion went past its deadline', gzip.compress(b'a' * 100000), 100000, time.monotonic() - 1),
            ('bytes after its compressed stream', gzip.compress(b'a' * 1000) + b'more', 100000, later),
            ('it ends before its compressed stream', gzip.compress(b'a' * 1000)[:-12], 100000, later),
            ('not a gzip stream', b'not a gzip stream', 100000, later)):
        archive.write_bytes(data)
        refused(words, lambda: b''.join(reproducible.archive_chunks(archive, limit, deadline)))
    reader = reproducible.ExpandedReader(iter([b'abc', b'', b'defgh']))
    assert (reader.read(2), reader.read(4), reader.read(), reader.read(5)) == (b'ab', b'cdef', b'gh', b'')
    archive.unlink()
    # A guest file system's counts, checked before mke2fs and tune2fs are given them.
    tree = work / 'bounds-tree'
    tree.mkdir()
    fixture_tree(tree, {'etc/hostname': b'image\n'})
    part, tar = work / 'bounds.part', work / 'bounds-part.tar.gz'
    fixture_ext4(reproducible, tree, part, 16 * 1024 * 1024, 'waylinux-root', reproducible.identity(OUTER, KERNEL, 'x'), tar)
    shutil.rmtree(tree)
    extent = (0, part.stat().st_size)
    inodes, label, reserved, blocks = reproducible.source_geometry(part, extent)
    assert label == 'waylinux-root' and 16 <= inodes and blocks * 4096 == extent[1]
    assert reproducible.expansion_limit(extent, inodes) == extent[1] + 4096 * inodes
    original = part.read_bytes()[1024:2048]
    for words, offset, value in (('inode count 4294967295 is not one its partition', 0, struct.pack('<I', 0xffffffff)),
                                 ('does not fit its partition', 4, struct.pack('<I', blocks + 1)),
                                 ('more than half', 8, struct.pack('<I', blocks // 2 + 1)),
                                 ('label is not a plain name', 0x78, b'bad label\n\0\0\0\0\0\0\0')):
        with part.open('r+b') as stream:
            stream.seek(1024)
            stream.write(original)
            stream.seek(1024 + offset)
            stream.write(value)
        try:
            reproducible.source_geometry(part, extent)
        except ValueError as error:
            assert words in str(error), f'{words!r} not in {error}'
            refusals += 1
        else:
            raise AssertionError(f'a guest file system with {words} was taken')
    for path in (part, tar):
        path.unlink()
    # No program of these two modules starts outside image/bounded.py.
    for module in ('image/reproducible.py', 'image/compare_ext4.py'):
        text = (ROOT / module).read_text()
        for word in ('subprocess', 'os.system', 'os.popen', 'os.exec', 'os.spawn'):
            assert word not in text, f'{module} starts a program outside image/bounded.py ({word})'
    print(f'way-reprobuild: bounds self-test PASS ({refusals} refusals: core limit, memory, file size, deadline, '
          'output, archive expansion, guest counts)')


def transaction_test(disklayout, reproducible, work):
    """Rule 1: a call is a transaction. For each of the two normalisers, the table of its
    fallible steps is taken from the code (one successful call, every step named by
    reproducible.step()), and then a refusal is forced at EVERY step in turn: after each, the
    inputs (the disk, both archives, the layout, the exclusions) are byte-identical to before, no
    file of the call is left, and nothing that was there before is gone. Then two calls at once
    on the same input: both succeed, their outputs are byte-identical, the input is unchanged."""
    layout_file = work / 'tx-layout'
    layout_file.write_text(SMALL_LAYOUT)
    layout = disklayout.load(layout_file)
    excludes = work / 'tx-excludes'
    excludes.write_text('./var/log/*\n')
    first_raw, first_archives = target_disk(disklayout, reproducible, work, layout)
    master = {'raw': work / 'tx-master.raw', 'root': work / 'tx-master-root.tar.gz', 'boot': work / 'tx-master-boot.tar.gz'}
    for key, source in (('raw', first_raw), ('root', first_archives['root']), ('boot', first_archives['boot'])):
        shutil.copyfile(source, master[key])
        source.unlink()

    def given():
        inputs = {'raw': work / 'tx.raw', 'root': work / 'tx-root.tar.gz', 'boot': work / 'tx-boot.tar.gz'}
        for key, path in inputs.items():
            path.unlink(missing_ok=True)
            shutil.copyfile(master[key], path)
        return inputs

    def call_target(inputs, output):
        reproducible.normalize_target(inputs['raw'], layout_file, inputs['root'], inputs['boot'], output, EPOCH,
                                      OUTER, KERNEL, excludes)

    def call_older(inputs, output):
        reproducible.normalize(inputs['raw'], inputs['root'], inputs['boot'], output, EPOCH, OUTER, KERNEL, excludes)

    output = work / 'tx-out.raw'
    counts = {}
    try:
        for name, call in (('normalize-target', call_target), ('normalize', call_older)):
            inputs = given()
            reproducible.STEPS, reproducible.FAIL_AT = [], None
            call(inputs, output)
            steps = list(reproducible.STEPS)
            output.unlink()
            assert len(steps) >= 20, f'{name}: only {len(steps)} steps named'
            for number, expected in enumerate(steps, 1):
                inputs = given()
                digests = {key: digest_file(path) for key, path in (*inputs.items(), ('layout', layout_file),
                                                                   ('excludes', excludes))}
                before = sorted(path.name for path in work.iterdir())
                reproducible.STEPS, reproducible.FAIL_AT = [], number
                try:
                    call(inputs, output)
                except Exception:  # pylint: disable=broad-except
                    pass
                else:
                    raise AssertionError(f'{name}: step {number} ({expected}) refused and the call passed')
                assert reproducible.STEPS[-1] == expected and len(reproducible.STEPS) == number, \
                    f'{name}: step {number} is {reproducible.STEPS[-1:]} now, {expected} in the table'
                after = {key: digest_file(path) if path.is_file() else None for key, path in
                         (*inputs.items(), ('layout', layout_file), ('excludes', excludes))}
                assert after == digests, f'{name}: a refusal at step {number} ({expected}) changed or removed an input'
                left = sorted(path.name for path in work.iterdir())
                assert left == before, f'{name}: a refusal at step {number} ({expected}) left or removed files: ' \
                    f'{sorted(set(left) ^ set(before))}'
            counts[name] = len(steps)
    finally:
        reproducible.STEPS, reproducible.FAIL_AT = None, None
    # Two calls at once on the same input, in two processes.
    inputs = given()
    digest = digest_file(inputs['raw'])
    program = ('import sys; sys.path.insert(0, sys.argv[1]); import reproducible as r\n'
               'r.normalize_target(*sys.argv[2:7], int(sys.argv[7]), sys.argv[8], sys.argv[9], sys.argv[10])')
    outputs = [work / 'tx-one.raw', work / 'tx-two.raw']
    calls = [subprocess.Popen([sys.executable, '-B', '-c', program, str(ROOT / 'image'), str(inputs['raw']),
                               str(layout_file), str(inputs['root']), str(inputs['boot']), str(out), str(EPOCH),
                               OUTER, KERNEL, str(excludes)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
             for out in outputs]
    for one in calls:
        _, err = one.communicate(timeout=600)
        assert one.returncode == 0, f'one of two calls at once failed: {err[-400:]!r}'
    assert digest_file(outputs[0]) == digest_file(outputs[1]), 'two calls at once made different disks'
    assert digest_file(inputs['raw']) == digest, 'two calls at once changed their input'
    stray = sorted(path.name for path in work.iterdir() if path.name.startswith(('tx-one.raw.', 'tx-two.raw.')))
    assert not stray, f'two calls at once left {stray}'
    for path in (*outputs, *inputs.values(), *master.values(), layout_file, excludes):
        path.unlink()
    print(f'way-reprobuild: transaction self-test PASS (a refusal forced at each of {counts["normalize-target"]} '
          f'steps of normalize-target and {counts["normalize"]} of normalize: inputs unchanged, nothing left, '
          'nothing removed; two calls at once on one input)')
    return counts


# The programs a covered file may start outside tools/bounded.py, each with its reason: none.
PROCESS_EXCEPTIONS = {}
PROCESS_MODULES = ('subprocess', 'pty', 'multiprocessing', 'asyncio', 'concurrent.futures')
PROCESS_CALLS = re.compile(r'^(system|popen|fork|forkpty|exec\w*|spawn\w*|posix_spawn\w*|startfile)$')


def covered_files(start):
    """The files that the image tools run on a guest's bytes: start, and every module it imports
    from this tree, found where its own sys.path.insert() calls point (and beside it), again for
    those, to the end. Derived from the source, not listed."""
    import ast  # pylint: disable=import-outside-toplevel
    found, todo = [], [Path(start)]
    while todo:
        path = todo.pop()
        if path in found:
            continue
        found.append(path)
        tree = ast.parse(path.read_text())
        places = [path.parent]
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'insert' \
                    and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == 'path':
                for constant in ast.walk(node):
                    if isinstance(constant, ast.Constant) and isinstance(constant.value, str) and \
                            (ROOT / constant.value).is_dir():
                        places.append(ROOT / constant.value)
        for node in ast.walk(tree):
            names = ([alias.name for alias in node.names] if isinstance(node, ast.Import) else
                     [node.module] if isinstance(node, ast.ImportFrom) and node.module and not node.level else [])
            for name in names:
                for place in places:
                    candidate = place / (name.split('.')[0] + '.py')
                    if candidate.is_file() and candidate.resolve().is_relative_to(ROOT):
                        todo.append(candidate.resolve())
                        break
    return found


def process_starts(path):
    """Every way the file could start a program: an import of a process module, a call of an os
    function that starts one, or the name of a process module in a string (a dynamic import)."""
    import ast  # pylint: disable=import-outside-toplevel
    starts = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.name for alias in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and
                                                            node.module else [])
            for name in names:
                if name.split('.')[0] in PROCESS_MODULES or name in PROCESS_MODULES:
                    starts.append((node.lineno, f'import {name}'))
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 'os' \
                and PROCESS_CALLS.match(node.attr):
            starts.append((node.lineno, f'os.{node.attr}'))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in PROCESS_MODULES:
            starts.append((node.lineno, f'the string {node.value!r}'))
    return starts


def process_rule_test(work):
    """Rule 2: the only place a program is started on a guest's bytes is tools/bounded.py, in the
    image tools and in every module they run. The files are derived from the imports of
    image/reproducible.py; a file of them that could start a program in any other way fails,
    unless PROCESS_EXCEPTIONS names it with a reason."""
    files = covered_files(ROOT / 'image/reproducible.py')
    names = sorted(str(path.relative_to(ROOT)) for path in files)
    for needed in ('image/reproducible.py', 'image/compare_ext4.py', 'image/disklayout.py', 'tools/bounded.py',
                   'tests/way-reprobuild/check.py'):
        assert needed in names, f'{needed} is not among the files the image tools run: {names}'
    found = []
    for path in files:
        relative = str(path.relative_to(ROOT))
        if relative == 'tools/bounded.py':
            continue
        for line, what in process_starts(path):
            if (relative, what) not in PROCESS_EXCEPTIONS:
                found.append(f'{relative}:{line}: {what}')
    assert not found, 'a program started outside tools/bounded.py: ' + '; '.join(found)
    # The rule's own check finds each form it looks for.
    probe = work / 'process-probe.py'
    probe.write_text('import os\nimport subprocess as s\nfrom asyncio import subprocess\nos.system("x")\n'
                     'os.execv("x", [])\nos.posix_spawnp\n__import__("subprocess")\n')
    kinds = sorted(what for _, what in process_starts(probe))
    probe.unlink()
    assert kinds == sorted(['import subprocess', 'import subprocess', 'import asyncio', 'os.system', 'os.execv',
                            'os.posix_spawnp', "the string 'subprocess'"]), kinds
    print(f'way-reprobuild: process rule self-test PASS ({len(files)} files derived from image/reproducible.py, '
          f'{len(PROCESS_EXCEPTIONS)} exceptions; the check finds {len(kinds)} forms in a probe)')
    return len(files)


def one_line(text, prefix):
    lines = text.splitlines()
    assert len(lines) == 1 and text.endswith('\n') and text.count('\n') == 1, f'not one line: {text[:300]!r}'
    line = lines[0]
    assert line.startswith(prefix), f'{prefix!r} does not begin {line[:200]!r}'
    assert all(char.isprintable() for char in line) and len(line) <= 1600, f'not a clean bounded line: {line[:200]!r}'
    return line


def one_line_test(reproducible, work):
    """Rule 3: a refusal is one line naming the program, whatever the program printed and whatever
    failed. A stand-in prints many lines, control bytes and a megabyte on its error stream and
    fails, for each kind of call: a program run to its end and judged by the helper (mke2fs), one
    judged by the module itself (e2fsck), one whose output is read as a stream (the scanner's
    decompressor); and an exception nobody foresaw, in each tool's top-level handler."""
    import bounded  # pylint: disable=import-outside-toplevel
    noisy = work / 'noisy'
    noisy.mkdir()
    junk = ('printf "line one\\nline two\\r\\033[31m\\007\\001x\\n"; '
            'head -c 1048576 /dev/zero | tr "\\000" "z"; echo; echo last line')
    for name in ('mke2fs', 'debugfs', 'e2fsck', 'tune2fs'):
        real = reproducible.E2FSPROGS / name
        (noisy / name).write_text(f'#!/bin/sh\n[ "$1" = -V ] && exec {real} "$@"\n'
                                  f'if [ "$WL_NOISY" = {name} ]; then {{ {junk}; }} >&2; exit 3; fi\nexec {real} "$@"\n')
        (noisy / name).chmod(0o755)
    count = 0
    # In the helper itself: run (judged by it) and start (a stream).
    for kind in ('run', 'stream'):
        try:
            if kind == 'run':
                bounded.run(['sh', '-c', f'{{ {junk}; }} >&2; exit 3'], seconds=30, file_size=0)
            else:
                with bounded.start(['sh', '-c', f'{{ {junk}; }} >&2; echo out; exit 3'], seconds=30, file_size=0,
                                   stdout=bounded.PIPE) as process:
                    process.stdout.read()
                    process.finish()
        except bounded.Refused as error:
            one_line(str(error) + '\n', 'sh: exited with status 3')
            count += 1
        else:
            raise AssertionError(f'the noisy {kind} was not refused')
    layout_file = work / 'line-layout'
    layout_file.write_text(SMALL_LAYOUT)
    excludes = work / 'line-excludes'
    excludes.write_text('./var/log/*\n')
    import disklayout  # pylint: disable=import-outside-toplevel
    raw, archives = target_disk(disklayout, reproducible, work, disklayout.load(layout_file))
    tool = ('import sys; sys.path.insert(0, sys.argv[1]); import reproducible as r\n'
            'from pathlib import Path\n'
            'r.E2FSPROGS = Path(sys.argv[2])\n'
            'if sys.argv[3] == "unforeseen":\n'
            '    r.normalize_target = lambda *a: {}["a key\\nwith\\x01a line end"]\n'
            'sys.exit(r.cli(["reproducible.py", "normalize-target"] + sys.argv[4:]))')
    for case, fails in (('mke2fs', 'mke2fs: exited with status 3: line one line two'),
                        ('e2fsck', 'e2fsck: the rebuilt file system was not repaired: line one'),
                        ('debugfs', 'debugfs'),
                        ('unforeseen', 'unexpected KeyError')):
        output = work / f'line-{case}.raw'
        done = subprocess.run([sys.executable, '-B', '-c', tool, str(ROOT / 'image'), str(noisy), case, str(raw),
                               str(layout_file), str(archives['root']), str(archives['boot']), str(output),
                               str(EPOCH), OUTER, KERNEL, str(excludes)], capture_output=True, text=True,
                              env=dict(os.environ, WL_NOISY=case), timeout=600)
        line = one_line(done.stderr, 'reproducible.py: refused: ')
        assert done.returncode == 1 and fails in line, f'{case}: {done.returncode} {line[:300]}'
        assert not output.exists()
        count += 1
    # The scanner's and the layout tool's top-level handlers, with an exception nobody foresaw.
    for code, prefix in (('import sys; sys.path.insert(0, sys.argv[1]); import check\n'
                          'check.main = lambda: [][1]\nsys.exit(check.cli())', 'way-reprobuild: ERROR unexpected IndexError'),
                         ('import sys; sys.path.insert(0, sys.argv[2]); import disklayout\n'
                          'disklayout.load = lambda path: {}["x\\ny"]\nsys.exit(disklayout.main(["check", "x"]))',
                          'disklayout: refused: unexpected KeyError')):
        done = subprocess.run([sys.executable, '-B', '-c', code, str(ROOT / 'tests/way-reprobuild'), str(ROOT / 'image')],
                              capture_output=True, text=True, timeout=60)
        one_line(done.stderr, prefix)
        assert done.returncode != 0
        count += 1
    for path in (raw, *archives.values(), layout_file, excludes):
        path.unlink()
    shutil.rmtree(noisy)
    print(f'way-reprobuild: one-line refusal self-test PASS ({count} refusals, each one clean line naming its program)')
    return count


def tar_member(name, kind=b'0', link=b'', data=b'', major=0, minor=0, pax=None):
    """One POSIX tar member: an extended header when given, then the ustar header and the data."""
    def header(member_name, member_kind, size, member_link=b''):
        block = bytearray(512)
        block[0:len(member_name[:100])] = member_name[:100]
        block[100:108] = b'0000644\0'
        block[108:116] = block[116:124] = b'0000000\0'
        block[124:136] = b'%011o\0' % size
        block[136:148] = b'%011o\0' % EPOCH
        block[156:157] = member_kind
        block[157:157 + len(member_link[:100])] = member_link[:100]
        block[257:265] = b'ustar\x0000'
        block[329:337] = b'%07o\0' % major
        block[337:345] = b'%07o\0' % minor
        block[148:156] = b' ' * 8
        block[148:156] = b'%06o\0 ' % sum(block)
        return bytes(block)
    out = b''
    if pax is not None:
        records = b''.join(fix_pax_record(key, value) for key, value in pax)
        out += header(b'./PaxHeaders/x', b'x', len(records)) + records + b'\0' * (-len(records) % 512)
    return out + header(name, kind, len(data), link) + data + b'\0' * (-len(data) % 512)


def fix_pax_record(key, value):
    body = b' ' + key + b'=' + value + b'\n'
    length = len(body) + 1
    while len(str(length)) + len(body) != length:
        length = len(str(length)) + len(body)
    return str(length).encode() + body


def archive_preflight_test(reproducible, work):
    """Rule 4: the guest's archive is checked member by member, from its headers, before any
    program parses it. The reviewer's four archives (a climbing name, a link climbing above the
    root, a character device that is no root node, a path of 100 components), more members than
    inodes, and every other refusal are each refused with one line; what a real root holds
    passes (an absolute link, a link that climbs and stays inside, a hard link to a file before
    it, /dev/null, a folder named twice)."""
    archive = work / 'preflight.tar.gz'
    later = time.monotonic() + 60
    good = (tar_member(b'./', b'5') + tar_member(b'./etc/', b'5') + tar_member(b'./etc/hostname', data=b'x\n') +
            tar_member(b'./etc/alias', b'2', b'/usr/share/x') + tar_member(b'./usr/lib/link', b'2', b'../../etc/hostname') +
            tar_member(b'./etc/hard', b'1', b'./etc/hostname') + tar_member(b'./dev/null', b'3', major=1, minor=3) +
            tar_member(b'./etc/', b'5') + tar_member(b'./etc/hard-again', b'1', b'./etc/hostname') +
            tar_member(b'./opt/' + b'x' * 120 + b'/name', pax=[(b'path', b'./opt/' + b'x' * 120 + b'/name')]))
    end = b'\0' * 1024
    archive.write_bytes(gzip.compress(good + end))
    seen = reproducible.preflight_archive(archive, 10 ** 7, later, 100)
    assert seen['kinds'] == {'folder': 3, 'file': 2, 'symlink': 2, 'hardlink': 2, 'device': 1}, seen
    cases = (('a name that climbs out of the root', tar_member(b'../escape', data=b'x')),
             ('a symbolic link whose target climbs above the root', tar_member(b'./link', b'2', b'../../outside')),
             ('a device (1:1) that is not one of the nodes', tar_member(b'./dev/mem', b'3', major=1, minor=1)),
             ('a device (8:0) that is not one of the nodes', tar_member(b'./dev/null', b'3', major=8, minor=0)),
             (f'a name deeper than {reproducible.NAME_DEPTH} components',
              tar_member(b'./' + b'/'.join([b'd'] * 100), b'5', pax=[(b'path', b'./' + b'/'.join([b'd'] * 100))])),
             ('an absolute name', tar_member(b'/etc/passwd', data=b'x')),
             ('a name with a control character', tar_member(b'./etc/a\nb', data=b'x')),
             ("a kind (type b'4') an image root does not hold", tar_member(b'./dev/sda', b'4', major=8, minor=0)),
             ("a kind (type b'6') an image root does not hold", tar_member(b'./run/fifo', b'6')),
             ("a kind (type b'L') an image root does not hold", tar_member(b'./long', b'L', data=b'x')),
             ("a kind (type b'g') an image root does not hold", tar_member(b'./global', b'g', data=b'0 \n')),
             ('a hard link to no regular file there now', tar_member(b'./etc/hard', b'1', b'./etc/later')),
             # A member below a link, below a regular file, and a hard link to a path that was a
             # regular file and is a link now (the review of round 3).
             ('it lies below a symlink, not a folder', tar_member(b'./a', b'2', b'/tmp') + tar_member(b'./a/child', data=b'x')),
             ('it lies below a file, not a folder', tar_member(b'./b', data=b'x') + tar_member(b'./b/child', data=b'x')),
             ('a hard link to no regular file there now', tar_member(b'./c', data=b'x') + tar_member(b'./c', b'2', b'/etc') +
              tar_member(b'./d', b'1', b'./c')),
             # A hard link to a file below a folder that is gone (the review of round 4): the
             # folder replaced by a link (its old children went with it), the mirror (a file
             # replaced by a folder of its name), and a folder made again after its link.
             ('a hard link to no regular file there now', tar_member(b'./a/', b'5') + tar_member(b'./a/file', data=b'x') +
              tar_member(b'./a', b'2', b'/tmp') + tar_member(b'./h', b'1', b'./a/file')),
             ('a hard link to no regular file there now', tar_member(b'./f', data=b'x') + tar_member(b'./f/', b'5') +
              tar_member(b'./h', b'1', b'./f')),
             ('a hard link to no regular file there now', tar_member(b'./g/', b'5') + tar_member(b'./g/file', data=b'x') +
              tar_member(b'./g', b'2', b'/tmp') + tar_member(b'./g/', b'5') + tar_member(b'./h', b'1', b'./g/file')),
             ('a symbolic link target that is empty', tar_member(b'./etc/empty', b'2', b'')),
             (f'with a component longer than {reproducible.NAME_COMPONENT}',
              tar_member(b'./' + b'n' * 300, pax=[(b'path', b'./' + b'n' * 300)])),
             ('an extended tar header of', tar_member(b'./big', pax=[(b'comment', b'c' * (reproducible.EXTENDED_HEADER + 10))])),
             ('a tar header checksum is wrong', tar_member(b'./etc/x', data=b'x')[:148] + b'0000001\0' +
              tar_member(b'./etc/x', data=b'x')[156:]),
             ('the archive has data after its end', None),
             ('more members than its file system has inodes', None),
             ('its check went past its deadline', None))
    count = 0
    for words, member in cases:
        inodes, deadline, body = 100, later, good + (member or b'') + end
        if words == 'the archive has data after its end':
            body = good + end + b'more'
        elif words == 'more members than its file system has inodes':
            body = good + b''.join(tar_member(b'./many/%d' % number, data=b'') for number in range(120)) + end
        elif words == 'its check went past its deadline':
            deadline = time.monotonic() - 1
        archive.write_bytes(gzip.compress(body))
        try:
            reproducible.preflight_archive(archive, 10 ** 8, deadline, inodes)
        except (ValueError, RuntimeError) as error:
            assert words in str(error), f'{words!r} not in {error}'
            assert '\n' not in str(error) and len(str(error)) <= 400, f'not one line: {error!r}'
            count += 1
        else:
            raise AssertionError(f'an archive with {words} passed its check')
    archive.unlink()
    print(f'way-reprobuild: archive preflight self-test PASS ({count} refusals; a real root\'s kinds pass)')
    return count


def guest_disk_test(disklayout, reproducible, work):
    """The finished disk must be byte for byte the one the builder guest left (its record): a disk
    whose partition table was written again afterwards (here: for other commits), whose file
    system identifier or any other byte was changed after the guest, of another size, or with a
    malformed record, is refused."""
    import hashlib  # pylint: disable=import-outside-toplevel
    layout = disklayout.parse(SMALL_LAYOUT)
    raw = raw_disk(work / 'guest-disk.raw', layout['disk'])
    disklayout.write(raw, layout, OUTER, KERNEL)
    record = work / 'guest-disk.sha256'

    def note():
        record.write_text(f'sha256 {hashlib.sha256(raw.read_bytes()).hexdigest()} size {raw.stat().st_size}\n')
    note()
    reproducible.guest_disk(raw, record)
    refusals = 0
    places = disklayout.extents(layout)
    for name, change in (('a table written again after the guest', lambda: disklayout.write(raw, layout, OUTER, 'c' * 40)),
                         ('a file system identifier changed after the guest',
                          lambda: _poke(raw, places['root'][0] + 1024 + 0x68)),
                         ('one byte anywhere', lambda: _poke(raw, layout['disk'] // 2))):
        note()
        change()
        try:
            reproducible.guest_disk(raw, record)
        except ValueError as error:
            assert 'not the one the guest left' in str(error), str(error)
            refusals += 1
        else:
            raise AssertionError(f'{name}: taken')
    note()
    with raw.open('r+b') as stream:
        stream.truncate(layout['disk'] + 512)
    for words, text in (('bytes, the guest left', None), ('is not one line', 'sha256 xyz size 1\n')):
        if text:
            record.write_text(text)
        try:
            reproducible.guest_disk(raw, record)
        except ValueError as error:
            assert words in str(error), str(error)
            refusals += 1
        else:
            raise AssertionError(f'{words}: taken')
    raw.unlink()
    record.unlink()
    print(f'way-reprobuild: guest-disk self-test PASS ({refusals} refusals: the disk is the one the guest left)')


def _poke(path, offset):
    with path.open('r+b') as stream:
        stream.seek(offset)
        byte = stream.read(1)
        stream.seek(offset)
        stream.write(bytes(((byte[0] if byte else 0) ^ 1,)))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ['--rust-debug-remap']:
        if not SCRATCH.is_relative_to((ROOT / 'local/tmp').resolve()):
            raise RuntimeError('TMPDIR must stay under local/tmp')
        SCRATCH.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='selftest-rust-remap-', dir=SCRATCH) as name:
            work = Path(name)
            rust_debug_remap_flags_test(work)
            rust_debug_remap_compiler_test(work)
        return
    if argv:
        raise SystemExit(f'usage: {sys.argv[0]} [--rust-debug-remap]')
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
        socket_path_test(check, work)
        account_name_test(check, work)
        disklayout, reproducible = target_layout_test(check, work)
        target_normalize_test(disklayout, reproducible, work)
        created_files_test(disklayout, reproducible, work)
        bounds_test(reproducible, work)
        process_rule_test(work)
        one_line_test(reproducible, work)
        archive_preflight_test(reproducible, work)
        transaction_test(disklayout, reproducible, work)
        guest_disk_test(disklayout, reproducible, work)
        compressed_test(check, work)
        crafted_fat_test(check, work)
        ext4_limits_test(check, work, work / 'initrd.img-fixture')
        kernel_fallback_test(work)
        rustup_forms_test(work)
        root_order_test()
        fragment_record_test(work)
        linked_paths_test(work)
        dotdot_test(work)
        home_forms_test(work)
        rust_debug_remap_flags_test(work)
        if os.environ.get('WL_REPRO_RUST_REMAP') == '1':
            rust_debug_remap_compiler_test(work)
        refusal_test(work)
        image_checksum_test(work)
        two_builds_test(work)
        guest_stage_test(check, work)
        builder_test(work)
        guest_verify_test(work)
        suite_tmpdir_test(work)
        layer_record_test(work)
        boot_refusal_test(work)
        module_folder_test(work)
        # A stamp or identity query cannot prepare a missing builder layer; preparation holds
        # one of the two build slots. All possible guest commands are recording stubs.
        spec = importlib.util.spec_from_file_location('way_kernel_layer', ROOT / 'tests/way-reprobuild/kernel_layer_test.py')
        kernel_layer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kernel_layer)
        kernel_layer.main()
        # The bootstrap kernel: the pinned Debian image's own (tests/way-reprobuild/image_kernel.py).
        spec = importlib.util.spec_from_file_location('way_image_kernel', ROOT / 'tests/way-reprobuild/image_kernel.py')
        image_kernel = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(image_kernel)
        image_kernel.main(work)
        # The kernel builder's default (tests/way-reprobuild/kernel_builder_test.py).
        spec = importlib.util.spec_from_file_location('way_kernel_builder', ROOT / 'tests/way-reprobuild/kernel_builder_test.py')
        kernel_builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kernel_builder)
        kernel_builder.main(work)
        # The boot check where a kernel is booted or packed (tests/way-reprobuild/kernel_boot_test.py).
        spec = importlib.util.spec_from_file_location('way_kernel_boot', ROOT / 'tests/way-reprobuild/kernel_boot_test.py')
        kernel_boot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kernel_boot)
        kernel_boot.main(work)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
