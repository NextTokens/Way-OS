#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-only negative fixtures for the offline ext4 product comparison."""
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time
import uuid
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
_raw_toolroot = os.environ.get('WL_TOOLROOT')
TOOLROOT = (Path(_raw_toolroot) if _raw_toolroot and Path(_raw_toolroot).is_absolute()
            else ROOT / (_raw_toolroot or 'local/toolroot-debian'))
_tr_lib = TOOLROOT / 'usr/lib/x86_64-linux-gnu'
if _tr_lib.is_dir():
    _existing = os.environ.get('LD_LIBRARY_PATH')
    os.environ['LD_LIBRARY_PATH'] = (
        f'{_tr_lib}{os.pathsep}{_existing}' if _existing else str(_tr_lib))
sys.path.insert(0, str(ROOT / 'image'))
import compare_ext4  # noqa: E402
import reproducible  # noqa: E402
from compare_ext4 import compare, load_excludes  # noqa: E402
from reproducible import (restore_fractional_mtimes, rewrite_uuid_references,
                          same_extent, sized_file, uuid_matches, fat_owners)  # noqa: E402
import disk_peak  # noqa: E402
sys.path.insert(0, str(ROOT / 'tools'))
import toolroot_select  # noqa: E402

DEBUGFS = TOOLROOT / 'usr/sbin/debugfs'
MKE2FS = TOOLROOT / 'usr/sbin/mke2fs'
TUNE2FS = TOOLROOT / 'usr/sbin/tune2fs'
compare_ext4.DEBUGFS = DEBUGFS
reproducible.E2FSPROGS = TOOLROOT / 'usr/sbin'
WORK = ROOT / 'local/tmp/way-qcow2repro/compare-selftest'
EPOCH = 2_000_000_000
FIXED_MTIME = 1_700_000_000
ACL_VALUE = bytes.fromhex(
    '0200000001000700ffffffff04000500ffffffff0800050004000000'
    '10000500ffffffff20000500ffffffff')
ACL_CHANGED = ACL_VALUE[:22] + b'\x04' + ACL_VALUE[23:]


def debugfs(image, command):
    done = subprocess.run([str(DEBUGFS), '-w', '-R', command, str(image)],
                          text=True, capture_output=True)
    if done.returncode or 'Invalid argument' in done.stdout + done.stderr:
        raise RuntimeError(done.stderr + done.stdout)
    return done.stdout


def set_attribute(image, path, name, value):
    source = WORK / 'attribute-value'
    source.write_bytes(value)
    debugfs(image, f'ea_set -f {source} {path} {name}')


def patch_super(image, offset, replacement):
    with image.open('r+b') as stream:
        stream.seek(1024 + offset)
        stream.write(replacement)


def patch_regular(image, data, name='/regular'):
    done = subprocess.run([str(DEBUGFS), '-R', f'blocks {name}', str(image)],
                          text=True, capture_output=True, check=True)
    blocks = re.findall(r'\b\d+\b', done.stdout)
    if len(blocks) != 1:
        raise RuntimeError(f'fixture regular file blocks: {done.stdout!r}')
    with image.open('r+b') as stream:
        stream.seek(int(blocks[0]) * 4096)
        stream.write(data)


def fixture():
    WORK.mkdir(parents=True, exist_ok=True)
    base = WORK / 'base.img'
    base.unlink(missing_ok=True)
    sized_file(base, 32 * 1024 * 1024)
    env = dict(os.environ, MKE2FS_CONFIG=str(ROOT / 'image/mke2fs.conf'))
    subprocess.run([str(MKE2FS), '-q', '-F', '-t', 'ext4', '-b', '4096',
                    '-I', '256', '-N', '256', '-m', '5', '-L', 'fixture', str(base)],
                   env=env, check=True)
    payload = WORK / 'payload'
    payload.write_bytes(b'hello world\n')
    journal = WORK / 'journal.conf'
    journal.write_bytes(b'[Journal]\nStorage=persistent\n')
    for command in (
        'mkdir /var', 'mkdir /var/log', 'mkdir /var/log/journal',
        'mkdir /etc', 'mkdir /etc/systemd',
        f'write {payload} /regular', f'write {payload} /ignored', 'link /regular /hard',
        'symlink /link targeta', 'mknod device c 1 3',
        f'write {journal} /etc/systemd/journald.conf',
    ):
        debugfs(base, command)
    for name in ('/regular', '/link', '/device', '/etc/systemd/journald.conf'):
        debugfs(base, f'set_inode_field {name} mtime {FIXED_MTIME}')
    set_attribute(base, '/regular', 'user.test', b'abc')
    set_attribute(base, '/regular', 'user.empty', b'')
    set_attribute(base, '/regular', 'security.capability', b'\x01' * 20)
    set_attribute(base, '/regular', 'system.posix_acl_access', ACL_VALUE)
    set_attribute(base, '/var/log/journal', 'system.posix_acl_default', ACL_VALUE)
    compare(base, base, 'root', WORK, (), EPOCH)
    return base


def expect_failure(base, name, change, message, label='root', excludes=()):
    changed = WORK / 'changed.img'
    shutil.copyfile(base, changed)
    try:
        change(changed)
        try:
            compare(base, changed, label, WORK, excludes, EPOCH)
        except RuntimeError as error:
            if message not in str(error):
                raise AssertionError(f'{name}: wrong rejection: {error}') from error
        else:
            raise AssertionError(f'{name}: changed image accepted')
        print(f'compare_ext4 self-test {name}: PASS')
    finally:
        changed.unlink(missing_ok=True)


def main():
    base = fixture()
    try:
        cases = (
            ('path', lambda p: debugfs(p, 'write /dev/null /extra'), 'path mismatch'),
            ('type', lambda p: (debugfs(p, 'rm /regular'), debugfs(p, 'symlink /regular targeta')),
             'metadata differs'),
            ('mode', lambda p: debugfs(p, 'set_inode_field /regular mode 0x81ed'), 'metadata differs'),
            ('owner', lambda p: debugfs(p, 'set_inode_field /regular uid 42'), 'metadata differs'),
            ('group', lambda p: debugfs(p, 'set_inode_field /regular gid 42'), 'metadata differs'),
            ('size', lambda p: debugfs(p, 'set_inode_field /regular size 11'), 'metadata differs'),
            ('content', lambda p: patch_regular(p, b'HELLO WORLD\n'), 'file content'),
            ('user xattr', lambda p: set_attribute(p, '/regular', 'user.test', b'xyz'), 'xattrs or ACL'),
            ('empty xattr', lambda p: set_attribute(p, '/regular', 'user.empty', b'x'), 'xattrs or ACL'),
            ('capability xattr', lambda p: set_attribute(p, '/regular', 'security.capability', b'\x02' * 20),
             'xattrs or ACL'),
            ('access ACL', lambda p: set_attribute(p, '/regular', 'system.posix_acl_access',
                                                   ACL_CHANGED), 'xattrs or ACL'),
            ('default ACL', lambda p: set_attribute(p, '/var/log/journal', 'system.posix_acl_default',
                                                    ACL_CHANGED), 'xattrs or ACL'),
            ('hardlink group', lambda p: (debugfs(p, 'unlink /hard'),
                                          debugfs(p, f'write {WORK / "payload"} /hard'),
                                          debugfs(p, f'set_inode_field /hard mtime {FIXED_MTIME}')),
             'hardlinks differ'),
            ('symlink target', lambda p: (debugfs(p, 'unlink /link'),
                                           debugfs(p, 'symlink /link targetb'),
                                           debugfs(p, f'set_inode_field /link mtime {FIXED_MTIME}')),
             'symlink target'),
            ('device number', lambda p: (debugfs(p, 'unlink /device'),
                                          debugfs(p, 'mknod device c 1 5'),
                                          debugfs(p, f'set_inode_field /device mtime {FIXED_MTIME}')),
             'device number'),
            ('reserved blocks', lambda p: subprocess.run([str(TUNE2FS), '-r', '0', str(p)],
                                                          capture_output=True, check=True), 'reserved'),
            ('mtime', lambda p: debugfs(p, 'set_inode_field /regular mtime 1700000001'), 'mtime'),
            ('mtime nanoseconds', lambda p: debugfs(p, 'set_inode_field /regular mtime_extra 4'), 'mtime'),
            ('inode flags', lambda p: debugfs(p, 'set_inode_field /regular flags 0x80010'), 'inode flags'),
            ('compression inode flag', lambda p: debugfs(p, 'set_inode_field /regular flags 0x80004'),
             'inode flags'),
            ('project ID', lambda p: debugfs(p, 'set_inode_field /regular projid 7'), 'project ID'),
            ('features', lambda p: patch_super(p, 0x5c, b'\x00\x00\x00\x00'), 'filesystem features'),
            ('inode size', lambda p: patch_super(p, 0x58, struct.pack('<H', 128)), 'filesystem inode_size'),
            ('label', lambda p: patch_super(p, 0x78, b'changed\0'), 'filesystem label'),
            ('mount options', lambda p: patch_super(p, 0x100, struct.pack('<I', 1)),
             'filesystem mount_options'),
        )
        for name, change, message in cases:
            expect_failure(base, name, change, message)
        expect_failure(base, 'boot label', lambda p: patch_super(p, 0x78, b'boot-new\0'),
                       'boot ext4 filesystem label differs', label='boot')
        expect_failure(base, 'rebuilt NTFS xattr',
                       lambda p: set_attribute(p, '/regular', '$LXUID', b'1234'),
                       'rebuilt ext4 has NTFS attribute')
        expect_failure(base, 'var/log package directory',
                       lambda p: debugfs(p, 'set_inode_field /var/log/journal mode 0x41c0'),
                       'metadata differs', excludes=('./var/log/*',))
        changed = WORK / 'changed.img'
        shutil.copyfile(base, changed)
        try:
            debugfs(changed, f'write {WORK / "payload"} /var/log/journal/runtime.log')
            compare(base, changed, 'root', WORK, ('./var/log/*',), EPOCH)
        finally:
            changed.unlink(missing_ok=True)
        print('compare_ext4 self-test var/log nested runtime exclusion: PASS')
        boundary = WORK / 'boundary.raw'
        sized_file(boundary, 2 * 1024 * 1024)
        try:
            old = b'12345678-1234-1234-1234-123456789abc'
            new = b'abcdefab-1234-1234-1234-123456789abc'
            with boundary.open('r+b') as stream:
                stream.seek(1024 * 1024 - 17)
                stream.write(old)
            assert list(uuid_matches(boundary, [(old, new)])) == [
                (1024 * 1024 - 17, old, new)]
        finally:
            boundary.unlink(missing_ok=True)
        print('compare_ext4 self-test split UUID boundary: PASS')
        disk = WORK / 'rewrite.raw'
        root_part = WORK / 'rewrite-root.img'
        boot_part = WORK / 'rewrite-boot.img'
        esp_part = WORK / 'rewrite-esp.img'
        layout = {'root': (4096, 8192), 'boot': (12288, 8192),
                  'esp': (20480, 8192)}
        parts = {'root': root_part, 'boot': boot_part}
        for path, size in ((disk, 32768), (root_part, 8192),
                           (boot_part, 8192), (esp_part, 8192)):
            sized_file(path, size)
        try:
            offset = layout['root'][0] + 4096 + 100
            with disk.open('r+b') as stream:
                stream.seek(offset)
                stream.write(old)
            with root_part.open('r+b') as stream:
                stream.seek(4096 + 100)
                stream.write(old)
            mapper = (mock.patch('reproducible.bios_extent', return_value=(28672, 4096)),
                      mock.patch('reproducible.fat_owners',
                                 return_value=(SimpleNamespace(data_start=0, cluster_size=4096), {})))
            with mapper[0], mapper[1], mock.patch('reproducible.ext4_owner',
                                                   return_value=(13, ['unlisted/file'])):
                try:
                    rewrite_uuid_references(disk, layout, parts, esp_part,
                                            (old.decode(),), (new.decode(),))
                except ValueError as error:
                    assert 'undeclared root inode' in str(error)
                else:
                    raise AssertionError('undeclared UUID file accepted')
            with disk.open('rb') as stream:
                stream.seek(offset)
                assert stream.read(len(old)) == old
            with mapper[0], mapper[1], mock.patch('reproducible.ext4_owner',
                                                   return_value=(13, ['etc/fstab'])):
                rewrite_uuid_references(disk, layout, parts, esp_part,
                                        (old.decode(),), (new.decode(),))
            with disk.open('rb') as stream:
                stream.seek(offset)
                assert stream.read(len(new)) == new
            with root_part.open('rb') as stream:
                stream.seek(4096 + 100)
                assert stream.read(len(new)) == new
        finally:
            for path in (disk, root_part, boot_part, esp_part):
                path.unlink(missing_ok=True)
        print('compare_ext4 self-test UUID rewrite allowlist: PASS')
        # Use real ext4 directory and EA bytes and a real FAT32 root directory.
        # These bytes are outside file data and must never be rewritten.
        old_text = old.decode()
        root_real = WORK / 'uuid-root.img'
        boot_real = WORK / 'uuid-boot.img'
        fat_real = WORK / 'uuid-fat.img'
        raw_real = WORK / 'uuid-disk.raw'
        mib = 1024 * 1024
        real_layout = {'root': (4 * mib, 32 * mib), 'boot': (36 * mib, 32 * mib),
                       'esp': (68 * mib, 64 * mib)}
        real_parts = {'root': root_real, 'boot': boot_real}
        try:
            shutil.copyfile(base, root_real)
            shutil.copyfile(base, boot_real)
            sized_file(fat_real, 64 * mib)
            # The selected tool root's mkfs.fat, by path: a clean Debian machine has no dosfstools.
            # With the root's character set modules (codepage 850), never the machine's.
            subprocess.run([toolroot_select.program('usr/sbin/mkfs.fat', 'mkfs.fat (dosfstools)'),
                            '-F', '32', '-s', '1', str(fat_real)], check=True, capture_output=True,
                           env=toolroot_select.host_env())
            sized_file(raw_real, 133 * mib)
            with raw_real.open('r+b') as stream:
                header = bytearray(512)
                header[:8] = b'EFI PART'
                struct.pack_into('<QII', header, 72, 2, 1, 128)
                stream.seek(512)
                stream.write(header)
                entry = bytearray(128)
                entry[:16] = uuid.UUID('21686148-6449-6e6f-744e-656564454649').bytes_le
                first = 132 * mib // 512
                struct.pack_into('<QQ', entry, 32, first, first + mib // 512 - 1)
                stream.seek(1024)
                stream.write(entry)

            def place_parts():
                with raw_real.open('r+b') as disk_stream:
                    for name, part in (*real_parts.items(), ('esp', fat_real)):
                        disk_stream.seek(real_layout[name][0])
                        with part.open('rb') as part_stream:
                            shutil.copyfileobj(part_stream, disk_stream)

            for label, change, expected in (
                    ('directory-entry name',
                     lambda: debugfs(root_real, f'write {WORK / "payload"} /{old_text}'),
                     'UUID byte in unnamed ext4 inode 2'),
                    ('xattr value',
                     lambda: set_attribute(root_real, '/regular', 'user.uuid', old),
                     "UUID in undeclared root inode 18: ['regular']")):
                shutil.copyfile(base, root_real)
                change()
                place_parts()
                try:
                    rewrite_uuid_references(raw_real, real_layout, real_parts, fat_real,
                                            (old_text,), (new.decode(),))
                except ValueError as error:
                    assert str(error) == expected, error
                else:
                    raise AssertionError(f'UUID in {label} accepted')
                print(f'compare_ext4 self-test real UUID {label} refusal: PASS')
            shutil.copyfile(base, root_real)
            reader, _ = fat_owners(fat_real, WORK)
            with fat_real.open('r+b') as stream:
                stream.seek(reader.data_start + 128)
                stream.write(old)
            place_parts()
            try:
                rewrite_uuid_references(raw_real, real_layout, real_parts, fat_real,
                                        (old_text,), (new.decode(),))
            except ValueError as error:
                assert 'FAT metadata or unowned cluster' in str(error), error
            else:
                raise AssertionError('UUID in FAT directory cluster accepted')
            print('compare_ext4 self-test real UUID FAT directory cluster refusal: PASS')
            same_extent(root_real, raw_real, real_layout['root'])
            with root_real.open('r+b') as stream:
                stream.seek(8192)
                stream.write(b'changed')
            with raw_real.open('r+b') as stream:
                offset = real_layout['root'][0] + 8192
                stream.seek(offset)
                stream.write(b'changed')
            same_extent(root_real, raw_real, real_layout['root'])
            with raw_real.open('r+b') as stream:
                stream.seek(offset)
                original = stream.read(1)
                assert original
                stream.seek(offset)
                stream.write(bytes([original[0] ^ 1]))
            try:
                same_extent(root_real, raw_real, real_layout['root'])
            except RuntimeError as error:
                assert 'differs from canonical disk extent' in str(error)
            else:
                raise AssertionError('partition copy mismatch accepted')
            print('compare_ext4 self-test partition extent hash: PASS')
        finally:
            for path in (root_real, boot_real, fat_real, raw_real):
                path.unlink(missing_ok=True)
        monitor_work = WORK / 'disk-peak-real'
        monitor_work.mkdir(exist_ok=True)
        monitor_log = monitor_work / 'disk-peak-test.log'
        shell_pid = monitor_work / 'shell.pid'
        instance_root = ROOT / 'local/build/instance-debian'
        instance_root.mkdir(parents=True, exist_ok=True)
        stamp = f'{time.strftime("%Y%m%d-%H%M%S")}-{os.getpid()}'
        overlay = instance_root / f'run-{stamp}'
        overlay.mkdir(exist_ok=True)
        (overlay / 'results.img').write_bytes(b'scratch')
        builder_disk = instance_root / f'way-image-builder-{stamp}.qcow2'
        builder_disk.write_bytes(b'scratch')
        (monitor_work / 'active-instance-disks').write_text(str(overlay))
        (monitor_work / 'active-builder-disk').write_text(str(builder_disk))
        output_root = ROOT / 'local/build/way-qcow2repro-selftest'
        output_root.mkdir(exist_ok=True)
        partial_output = output_root / 'way-test.new.qcow2'
        partial_output.write_bytes(b'scratch')
        preexisting_expansion = monitor_work / 'expanded-existing'
        preexisting_expansion.mkdir(exist_ok=True)
        preexisting_nbd = monitor_work / 'nbd-existing'
        preexisting_nbd.mkdir(exist_ok=True)
        started = time.monotonic()

        def usage(_root):
            if shell_pid.exists():
                session = int(shell_pid.read_text())
                for pid in disk_peak.session_processes(session):
                    try:
                        if Path(f'/proc/{pid}/comm').read_text().strip() == 'sleep':
                            return SimpleNamespace(total=100, used=85)
                    except FileNotFoundError:
                        pass
            if time.monotonic() - started > 10:
                raise AssertionError('real timeout/sleep process did not start')
            return SimpleNamespace(total=100, used=0)

        command = ('printf %s "$$" > "$1/shell.pid"; touch "$1/image.raw"; '
                   'mkdir "$1/expanded-child"; touch "$1/expanded-child/partition.ext4"; '
                   'mkdir "$1/nbd-child"; touch "$1/nbd-child/disk.sock"; '
                   'timeout 60 sleep 60')
        argv = ['disk_peak.py', str(monitor_log), '--', 'sh', '-c', command,
                'sh', str(monitor_work)]
        with (mock.patch.object(disk_peak.shutil, 'disk_usage', side_effect=usage),
              mock.patch.object(sys, 'argv', argv),
              mock.patch.dict(os.environ, {'TMPDIR': str(monitor_work),
                                           'WL_IMAGE_SCRATCH': str(monitor_work),
                                           'WL_IMAGE_OUT': str(output_root)})):
            try:
                disk_peak.main()
            except SystemExit as error:
                assert error.code == 1
            else:
                raise AssertionError('disk monitor accepted 85%')
        session = int(shell_pid.read_text())
        assert not disk_peak.session_processes(session), 'timeout/sleep survived disk stop'
        assert not (monitor_work / 'image.raw').exists(), 'build scratch survived disk stop'
        assert not (monitor_work / 'expanded-child').exists(), 'expanded scan scratch survived stop'
        assert not (monitor_work / 'nbd-child').exists(), 'NBD scan scratch survived stop'
        assert preexisting_expansion.is_dir(), 'older scan scratch was removed'
        assert preexisting_nbd.is_dir(), 'older NBD scratch was removed'
        assert not overlay.exists() and not builder_disk.exists(), 'instance scratch survived disk stop'
        assert not partial_output.exists(), 'partial output survived disk stop'
        assert 'peak_percent=85.0' in monitor_log.read_text()
        shell_pid.unlink()
        preexisting_expansion.rmdir()
        preexisting_nbd.rmdir()
        output_root.rmdir()
        print('compare_ext4 self-test real timeout/sleep 85% stop and scratch cleanup: PASS')
        marker = monitor_work / 'marker-shape-test'
        for prefix in ('way-image-builder', 'way-secureboot-builder', 'way-agentic-image'):
            expected = instance_root / f'{prefix}-{stamp}.qcow2'
            marker.write_text(str(expected))
            assert disk_peak.marker_target('active-builder-disk', marker) == expected
        marker.write_text(str(instance_root / f'way-qcow2repro-selftest-{stamp}'))
        try:
            disk_peak.marker_target('active-instance-disks', marker)
        except ValueError as error:
            assert str(error) == ('active-instance-disks must name a '
                                  'run-YYYYmmdd-HHMMSS-PID folder')
        else:
            raise AssertionError('invented overlay folder name accepted')
        marker.write_text(str(ROOT / 'local/build/instance' / f'run-{stamp}'))
        try:
            disk_peak.marker_target('active-instance-disks', marker)
        except ValueError as error:
            assert str(error) == 'active-instance-disks must resolve inside the instance disk directory'
        else:
            raise AssertionError('an earlier instance folder was accepted for cleanup')
        alias = ROOT / f'local/build/way-qcow2repro-instance-alias-{os.getpid()}'
        alias.symlink_to(instance_root, target_is_directory=True)
        try:
            marker.write_text(str(alias / f'run-{stamp}'))
            assert (disk_peak.marker_target('active-instance-disks', marker)
                    == instance_root / f'run-{stamp}')
        finally:
            alias.unlink()
        marker.unlink()
        print('compare_ext4 self-test exact instance marker names: PASS')

        safe_env = {'TMPDIR': str(monitor_work), 'WL_IMAGE_SCRATCH': str(monitor_work),
                    'WL_IMAGE_OUT': str(ROOT / 'local/build/way-qcow2repro-selftest')}

        def expect_path_refusal(report_path, env, expected):
            with (mock.patch.dict(os.environ, env, clear=True),
                  mock.patch.object(sys, 'argv', ['disk_peak.py', str(report_path), '--', 'true']),
                  mock.patch.object(disk_peak.subprocess, 'Popen') as popen):
                try:
                    disk_peak.main()
                except ValueError as error:
                    assert str(error) == expected, error
                else:
                    raise AssertionError(f'unsafe disk monitor path accepted: {report_path}')
                popen.assert_not_called()

        expect_path_refusal(ROOT / 'docs/disk-peak-test.log',
                            dict(safe_env, TMPDIR=str(ROOT / 'docs')),
                            'build scratch must resolve under local/tmp/ in a private directory')
        expect_path_refusal(monitor_log, dict(safe_env, TMPDIR=str(ROOT / 'docs')),
                            'TMPDIR must resolve under local/tmp/ in a private directory')
        expect_path_refusal(monitor_log, dict(safe_env, WL_IMAGE_SCRATCH=str(ROOT / 'docs')),
                            'WL_IMAGE_SCRATCH must resolve under local/tmp/ in a private directory')
        expect_path_refusal(monitor_log, dict(safe_env, WL_IMAGE_OUT=str(ROOT / 'docs')),
                            'WL_IMAGE_OUT must resolve under local/build/ in a private directory')
        output_link = ROOT / f'local/build/way-qcow2repro-link-{os.getpid()}'
        output_link.symlink_to(ROOT / 'docs', target_is_directory=True)
        try:
            expect_path_refusal(monitor_log, dict(safe_env, WL_IMAGE_OUT=str(output_link)),
                                'WL_IMAGE_OUT must resolve under local/build/ in a private directory')
        finally:
            output_link.unlink()
        scratch_link = ROOT / f'local/tmp/way-qcow2repro-scratch-link-{os.getpid()}'
        scratch_link.symlink_to(ROOT / 'docs', target_is_directory=True)
        try:
            expect_path_refusal(scratch_link / 'disk-peak-test.log',
                                dict(safe_env, TMPDIR=str(scratch_link),
                                     WL_IMAGE_SCRATCH=str(scratch_link)),
                                'build scratch must resolve under local/tmp/ in a private directory')
        finally:
            scratch_link.unlink()
        fake_root = WORK / 'symlinked-project'
        outside = WORK / 'outside-project'
        fake_root.mkdir(exist_ok=True)
        (outside / 'tmp/work').mkdir(parents=True, exist_ok=True)
        (fake_root / 'local').symlink_to(outside, target_is_directory=True)
        try:
            with mock.patch.object(disk_peak, 'ROOT', fake_root):
                try:
                    disk_peak.private_directory(fake_root / 'local/tmp/work', 'tmp', 'build scratch')
                except ValueError as error:
                    assert str(error) == ('build scratch must resolve under local/tmp/ '
                                          'in a private directory')
                else:
                    raise AssertionError('symlinked project local directory accepted')
        finally:
            (fake_root / 'local').unlink()
            fake_root.rmdir()
            shutil.rmtree(outside)
        print('compare_ext4 self-test scratch and output path bounds: PASS')

        bad_work = WORK / f'disk-peak-bad-entry-{os.getpid()}'
        bad_work.mkdir(exist_ok=True)
        bad_output = ROOT / f'local/build/way-qcow2repro-bad-entry-{os.getpid()}'
        bad_output.mkdir(exist_ok=True)
        untouched = WORK / f'untouched-builder-{os.getpid()}'
        untouched.mkdir(exist_ok=True)
        (untouched / 'sentinel').write_bytes(b'keep')
        bad_report = bad_work / 'disk-peak.log'
        try:
            marker_source = bad_work / 'marker-source'
            marker_source.write_text(str(builder_disk))
            (bad_work / 'active-builder-disk').symlink_to(marker_source)
            (bad_work / 'active-instance-disks').write_text('malformed marker')
            (bad_work / 'builder').symlink_to(untouched, target_is_directory=True)
            raw_names = ('image.raw', 'canonical.raw', 'canonical.raw.root',
                         'canonical.raw.boot', 'canonical.raw.esp',
                         'canonical.raw.source-root', 'canonical.raw.source-boot')
            for name in raw_names:
                if name == 'canonical.raw.boot':
                    (bad_work / name).mkdir()
                else:
                    (bad_work / name).write_bytes(b'large scratch')
            for name in ('way-test.new.qcow2', 'way-agentic.new.qcow2'):
                (bad_output / name).write_bytes(b'partial image')
            (bad_work / 'nbd-existing').mkdir()

            def start_scanner(*_args, **_kwargs):
                (bad_work / 'nbd-child').mkdir()
                (bad_work / 'expanded-child').mkdir()
                (bad_work / 'nbd-link').symlink_to(untouched, target_is_directory=True)
                return mock.Mock()

            error_output = io.StringIO()
            bad_env = {'TMPDIR': str(bad_work), 'WL_IMAGE_SCRATCH': str(bad_work),
                       'WL_IMAGE_OUT': str(bad_output)}
            with (mock.patch.dict(os.environ, bad_env),
                  mock.patch.object(sys, 'argv', ['disk_peak.py', str(bad_report), '--', 'true']),
                  mock.patch.object(disk_peak.shutil, 'disk_usage',
                                    side_effect=[SimpleNamespace(total=100, used=0),
                                                 SimpleNamespace(total=100, used=85),
                                                 SimpleNamespace(total=100, used=85)]),
                  mock.patch.object(disk_peak.subprocess, 'Popen', side_effect=start_scanner),
                  mock.patch.object(disk_peak, 'stop_job', return_value=True),
                  mock.patch.object(sys, 'stderr', error_output)):
                try:
                    disk_peak.main()
                except SystemExit as error:
                    assert error.code == 1
                else:
                    raise AssertionError('bad-entry cleanup accepted 85%')
            assert 'status=1' in bad_report.read_text()
            detail = error_output.getvalue()
            for failure in ('active-builder-disk: marker is not a regular file',
                            'active-instance-disks: active-instance-disks must name a private instance disk',
                            'canonical.raw.boot:', 'builder: builder is a symlink',
                            'nbd-link: scanner scratch is a symlink'):
                assert failure in detail, detail
            assert all(not (bad_work / name).exists() for name in raw_names
                       if name != 'canonical.raw.boot')
            assert (bad_work / 'canonical.raw.boot').is_dir()
            assert all(not (bad_output / name).exists()
                       for name in ('way-test.new.qcow2', 'way-agentic.new.qcow2'))
            assert not (bad_work / 'nbd-child').exists()
            assert not (bad_work / 'expanded-child').exists()
            assert (bad_work / 'nbd-existing').is_dir()
            assert (untouched / 'sentinel').read_bytes() == b'keep'
        finally:
            shutil.rmtree(bad_work)
            shutil.rmtree(bad_output)
            shutil.rmtree(untouched)
        print('compare_ext4 self-test bad entries do not block large-file cleanup: PASS')

        incomplete_log = monitor_work / 'incomplete-stop.log'
        usage_sequence = [SimpleNamespace(total=100, used=used) for used in (0, 85, 85)]
        with (mock.patch.dict(os.environ, safe_env),
              mock.patch.object(sys, 'argv', ['disk_peak.py', str(incomplete_log), '--', 'true']),
              mock.patch.object(disk_peak.shutil, 'disk_usage', side_effect=usage_sequence),
              mock.patch.object(disk_peak.subprocess, 'Popen') as popen,
              mock.patch.object(disk_peak, 'session_processes', return_value={}),
              mock.patch.object(disk_peak, 'signal_session') as signalled,
              mock.patch.object(disk_peak, 'cleanup_scratch') as cleaned):
            popen.return_value.pid = 12345
            popen.return_value.poll.return_value = None
            popen.return_value.wait.side_effect = [
                subprocess.TimeoutExpired('true', 2), subprocess.TimeoutExpired('true', 2)]
            try:
                disk_peak.main()
            except SystemExit as error:
                assert error.code == 1
            else:
                raise AssertionError('incomplete disk stop accepted')
            assert popen.return_value.wait.call_count == 2
            assert [call.args[1] for call in signalled.call_args_list] == [
                disk_peak.signal.SIGTERM, disk_peak.signal.SIGTERM, disk_peak.signal.SIGKILL]
            cleaned.assert_not_called()
        assert 'status=1' in incomplete_log.read_text()
        print('compare_ext4 self-test incomplete stop reports status 1 without cleanup: PASS')
        if subprocess.run(['systemd-run', '--user', '--scope', '--quiet', 'true'],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            scoped = subprocess.Popen(['sh', '-c',
                                       'systemd-run --user --scope --quiet timeout 60 sleep 60; :'],
                                      start_new_session=True)
            try:
                deadline = time.monotonic() + 5
                while not any(Path(f'/proc/{pid}/comm').read_text().strip() == 'sleep'
                              for pid in disk_peak.session_processes(scoped.pid)):
                    if time.monotonic() > deadline:
                        raise AssertionError('scoped timeout/sleep did not start')
                    time.sleep(.05)
            finally:
                assert disk_peak.stop_job(scoped)
            assert not disk_peak.session_processes(scoped.pid)
            print('compare_ext4 self-test systemd user scope timeout/sleep stop: PASS')
        fractional = WORK / 'fractional.img'
        shutil.copyfile(base, fractional)
        try:
            restore_fractional_mtimes(fractional, {'regular': (FIXED_MTIME, 4)})
            detail = subprocess.run([str(DEBUGFS), '-R', 'stat /regular', str(fractional)],
                                    capture_output=True, text=True, check=True).stdout
            assert f'mtime: 0x{FIXED_MTIME:x}:00000004' in detail
            compare(fractional, fractional, 'root', WORK, (), EPOCH)
        finally:
            fractional.unlink(missing_ok=True)
        print('compare_ext4 self-test fractional mtime restoration: PASS')
        volatile = WORK / 'volatile.img'
        shutil.copyfile(base, volatile)
        try:
            patch = WORK / 'journal.conf'
            patch.write_bytes(b'[Journal]\nStorage=volatile  \n')
            debugfs(volatile, 'rm /etc/systemd/journald.conf')
            debugfs(volatile, f'write {patch} /etc/systemd/journald.conf')
            compare(volatile, volatile, 'root', WORK, (), EPOCH)
        except RuntimeError as error:
            if 'journal is not persistent' not in str(error):
                raise
            print('compare_ext4 self-test volatile journal: PASS')
        else:
            raise AssertionError('volatile journal accepted')
        finally:
            volatile.unlink(missing_ok=True)
        excludes = WORK / 'archive-excludes'
        excludes.write_text('./ignored\n')
        assert load_excludes(excludes) == ('./ignored',)
        changed = WORK / 'changed.img'
        shutil.copyfile(base, changed)
        try:
            patch_regular(changed, b'HELLO WORLD\n', '/ignored')
            compare(base, changed, 'root', WORK, load_excludes(excludes), EPOCH)
            try:
                compare(base, changed, 'root', WORK, (), EPOCH)
            except RuntimeError as error:
                assert 'file content' in str(error)
            else:
                raise AssertionError('unstaged exclusion accepted')
        finally:
            changed.unlink(missing_ok=True)
        print('compare_ext4 self-test staged exclusions: PASS')
        source = WORK / 'source-time.img'
        rebuilt = WORK / 'rebuilt-time.img'
        shutil.copyfile(base, source)
        shutil.copyfile(base, rebuilt)
        try:
            debugfs(source, f'set_inode_field /regular mtime {EPOCH + 10}')
            debugfs(rebuilt, f'set_inode_field /regular mtime {EPOCH}')
            compare(source, rebuilt, 'root', WORK, (), EPOCH)
        finally:
            source.unlink(missing_ok=True)
            rebuilt.unlink(missing_ok=True)
        print('compare_ext4 self-test clamped mtime: PASS')
        for name, parents in (
            ('var/lib/NetworkManager/secret_key', ('/var/lib', '/var/lib/NetworkManager')),
            ('var/lib/systemd/credential.secret', ('/var/lib', '/var/lib/systemd')),
            ('etc/ssl/private/ssl-cert-snakeoil.key', ('/etc/ssl', '/etc/ssl/private')),
        ):
            changed = WORK / 'changed.img'
            shutil.copyfile(base, changed)
            try:
                for parent in parents:
                    debugfs(changed, f'mkdir {parent}')
                debugfs(changed, f'write {WORK / "payload"} /{name}')
                try:
                    compare(changed, changed, 'root', WORK, (), EPOCH)
                except RuntimeError as error:
                    assert 'builder identity secret remains' in str(error), str(error)
                else:
                    raise AssertionError(f'clone secret accepted: {name}')
            finally:
                changed.unlink(missing_ok=True)
        print('compare_ext4 self-test clone secret gate: PASS')
    finally:
        base.unlink(missing_ok=True)
    print('compare_ext4 self-test: PASS')


if __name__ == '__main__':
    main()
