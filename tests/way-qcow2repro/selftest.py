#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-only negative fixtures for the offline ext4 product comparison."""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'image'))
from compare_ext4 import compare, load_excludes  # noqa: E402
from reproducible import (restore_fractional_mtimes, rewrite_uuid_references,
                          sized_file, uuid_matches)  # noqa: E402
import disk_peak  # noqa: E402

DEBUGFS = ROOT / 'local/toolroot/usr/sbin/debugfs'
MKE2FS = ROOT / 'local/toolroot/usr/sbin/mke2fs'
TUNE2FS = ROOT / 'local/toolroot/usr/sbin/tune2fs'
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
        usage = [SimpleNamespace(total=100, used=value) for value in (0, 85, 85)]
        monitor_log = WORK / 'disk-peak-test.log'
        with (mock.patch.object(disk_peak.shutil, 'disk_usage', side_effect=usage),
              mock.patch.object(disk_peak.subprocess, 'Popen') as popen,
              mock.patch.object(disk_peak.os, 'killpg') as killpg,
              mock.patch.object(sys, 'argv', ['disk_peak.py', str(monitor_log), '--', 'true'])):
            popen.return_value.pid = 12345
            popen.return_value.poll.return_value = None
            popen.return_value.wait.return_value = -15
            try:
                disk_peak.main()
            except SystemExit as error:
                assert error.code == 1
            else:
                raise AssertionError('disk monitor accepted 85%')
            killpg.assert_called_once_with(12345, disk_peak.signal.SIGTERM)
            assert popen.call_args.kwargs['start_new_session'] is True
        assert 'peak_percent=85.0' in monitor_log.read_text()
        print('compare_ext4 self-test disk 85% stop: PASS')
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
