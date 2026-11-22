#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the builder and rebuilt ext4 trees without mounting either disk."""
import fnmatch
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
# The one helper that starts programs on a guest's bytes (tools/bounded.py).
sys.path.insert(0, str(ROOT / 'tools'))
import bounded  # noqa: E402  pylint: disable=wrong-import-position


def _in_guest():
    """In the Debian builder guest (image/debian/builder.sh finalise_target, which sets
    WL_NORMALISE_IN_GUEST=1 and is booted with way.payload): there the guest's own e2fsprogs."""
    try:
        return (os.environ.get('WL_NORMALISE_IN_GUEST') == '1' and
                'way.payload' in Path('/proc/cmdline').read_text())
    except OSError:
        return False


# The e2fsprogs programs: the selected tool root's on the build machine, the guest's own
# in the builder guest (no link to them is made: the results disk holds no link).
def _host_e2fsprogs_dir():
    value = os.environ.get('WL_TOOLROOT')
    root = Path(value) if value else ROOT / 'local/toolroot-debian'
    if not root.is_absolute():
        root = ROOT / root
    return root / 'usr/sbin'


E2FSPROGS_DIR = Path('/usr/sbin') if _in_guest() else _host_e2fsprogs_dir()
DEBUGFS = E2FSPROGS_DIR / 'debugfs'
# One debugfs batch over a whole file system: a deadline and a bound on what it prints (its
# listings of every folder, inode and attribute); measured in unit B3b's two-build runs.
DEBUGFS_SECONDS = 1800
DEBUGFS_OUTPUT = 1024 ** 3
ENTRY = re.compile(r'^/(\d+)/([0-7]{6})/(\d+)/(\d+)/(.*)/(\d*)/$')
ATTRIBUTE = re.compile(r'^  (\S+) \((\d+)\)(?: = (.*))?$')
COMMAND = re.compile(r'^debugfs: (ls -p|ea_list|ea_get|stat) <(\d+)>(?: (.*))?$')
STAT_FLAGS = re.compile(r'^Inode: \d+\s+Type: .*Flags: 0x([0-9a-fA-F]+)$')
STAT_PROJECT = re.compile(r'^User:\s+\d+\s+Group:\s+\d+\s+Project:\s+(\d+)\s+Size:')
STAT_MTIME = re.compile(r'^ mtime: 0x([0-9a-fA-F]+):([0-9a-fA-F]+) --')
# Index, huge-file, extent, external-xattr-inode and end-of-file block flags
# describe ext4 allocation/layout. Every other flag, including all chattr
# policy flags, belongs to the installed file and must survive the rebuild.
LAYOUT_FLAGS = (0x00001000 | 0x00040000 | 0x00080000 |
                0x00200000 | 0x00400000)
PRODUCT_FLAGS = 0xffffffff & ~LAYOUT_FLAGS


def load_excludes(path):
    value = Path(path).read_text().splitlines()
    patterns = tuple(line.strip() for line in value if line.strip())
    if not patterns or any(not pattern.startswith('./') or '\0' in pattern
                           for pattern in patterns):
        raise ValueError('invalid staged archive exclusions')
    return patterns


def debugfs(image, lines, work):
    script = work / 'commands'
    script.write_text(''.join(line + '\n' for line in lines))
    # The image is a guest's file system (or one rebuilt from its archive): debugfs runs within
    # image/bounded.py's bounds; what it dumps is never larger than the file system.
    result = bounded.run([DEBUGFS, '-f', script, image], seconds=DEBUGFS_SECONDS,
                         file_size=image.stat().st_size, output=DEBUGFS_OUTPUT, check=False)
    if result.returncode:
        raise RuntimeError(f'debugfs: failed on the {image.name} file system: {bounded.fold(result.stderr)}')
    return result.stdout.decode('utf-8', 'surrogateescape').splitlines()


def entries(image, work):
    found = {}
    queue = [('', 2)]
    seen = set()
    while queue:
        commands = [f'ls -p <{inode}>' for _, inode in queue]
        lines = debugfs(image, commands, work)
        pending = {inode: path for path, inode in queue}
        next_queue = []
        current = None
        for line in lines:
            if line.startswith('debugfs: '):
                match = COMMAND.fullmatch(line)
                if not match or match[1] != 'ls -p' or int(match[2]) not in pending:
                    raise RuntimeError(f'unexpected ext4 listing command: {line[:160]}')
                current = (pending.pop(int(match[2])), int(match[2]))
                continue
            if not line:
                continue
            match = ENTRY.fullmatch(line)
            if not match or current is None:
                raise RuntimeError(f'malformed ext4 listing: {line[:160]}')
            inode, mode, uid, gid, name, size = match.groups()
            if inode == '0':
                continue
            if name == '..':
                continue
            if name != '.' and (not name or '/' in name or any(ord(c) < 32 for c in name)):
                raise RuntimeError(f'unsafe ext4 filename: {name!r}')
            path = current[0] if name == '.' else '/'.join(filter(None, (current[0], name)))
            if path in found and name != '.':
                raise RuntimeError(f'duplicate ext4 path: {path}')
            item = (int(inode), int(mode, 8), int(uid), int(gid), int(size or 0))
            if name == '.':
                if path and path in found and found[path] != item:
                    raise RuntimeError(f'inconsistent ext4 directory: {path}')
                found[path] = item
                continue
            found[path] = item
            if stat.S_ISDIR(item[1]):
                if item[0] in seen or any(item[0] == value for _, value in next_queue):
                    raise RuntimeError('ext4 directory cycle or duplicate')
                next_queue.append((path, item[0]))
        if pending:
            raise RuntimeError('missing ext4 listing response')
        seen.update(inode for _, inode in queue)
        if len(found) > 250000:
            raise RuntimeError('ext4 comparison entry limit exceeded')
        queue = next_queue
    return found


def excluded(path, mode, excludes):
    if './var/log/*' in excludes and path.startswith('var/log/'):
        # Empty immediate package-owned directories are part of the product.
        return not (path.count('/') == 2 and stat.S_ISDIR(mode))
    name = './' + path
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in excludes)


def attributes(image, records, work, reject_internal=False):
    inodes = sorted({item[0] for item in records.values()})
    result = {}
    internal_count = 0
    # Keep each debugfs transcript bounded while avoiding one process per inode.
    for start in range(0, len(inodes), 4000):
        batch = inodes[start:start + 4000]
        lines = debugfs(image, [f'ea_list <{inode}>' for inode in batch], work)
        current = None
        pending = set(batch)
        for line in lines:
            if line.startswith('debugfs: '):
                match = COMMAND.fullmatch(line)
                if not match or match[1] != 'ea_list' or int(match[2]) not in pending:
                    raise RuntimeError(f'unexpected ext4 attribute command: {line[:160]}')
                current = int(match[2])
                pending.remove(current)
                result[current] = {}
            elif line.startswith('  '):
                match = ATTRIBUTE.fullmatch(line)
                if not match or current is None:
                    raise RuntimeError(f'malformed ext4 attribute: {line[:160]}')
                if match[1].startswith('$LX'):
                    # NTFS3 compatibility attributes can appear when mke2fs
                    # imports a staged tree. They do not belong to the guest.
                    if reject_internal:
                        raise RuntimeError(f'rebuilt ext4 has NTFS attribute {match[1]} '
                                           f'on inode {current}')
                    internal_count += 1
                else:
                    result[current][match[1]] = (int(match[2]), None)
            elif line and line != 'Extended attributes:':
                raise RuntimeError(f'unexpected ext4 attribute output: {line[:160]}')
        if pending:
            raise RuntimeError('missing ext4 attribute response')
    # ea_list truncates binary values and prints no value at all for an empty
    # attribute. ea_get -f returns the exact bytes for both cases.
    for inode, attrs in result.items():
        for index, (name, (size, _)) in enumerate(attrs.items()):
            target = work / f'attribute-{inode}-{index}'
            debugfs(image, [f'ea_get -f {target} <{inode}> {name}'], work)
            if (not target.is_file() or
                    (not name.startswith('system.posix_acl_') and target.stat().st_size != size)):
                raise RuntimeError(f'cannot read ext4 attribute {name} on inode {inode}')
            attrs[name] = target.read_bytes()
            target.unlink()
    return result, internal_count


def device_numbers(image, records, work):
    special = sorted({item[0] for item in records.values()
                      if stat.S_ISCHR(item[1]) or stat.S_ISBLK(item[1])})
    result = {}
    for inode in special:
        lines = debugfs(image, [f'stat <{inode}>'], work)
        numbers = [line for line in lines if 'Device major/minor number:' in line]
        if len(numbers) != 1:
            raise RuntimeError(f'cannot read ext4 device {inode}')
        result[inode] = numbers[0].split('Device major/minor number:', 1)[1].strip()
    return result


def file_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.digest()


def inode_details(image, records, work):
    result = {}
    inodes = sorted({item[0] for item in records.values()})
    for start in range(0, len(inodes), 2000):
        batch = inodes[start:start + 2000]
        lines = debugfs(image, [f'stat <{inode}>' for inode in batch], work)
        pending = set(batch)
        current = None
        for line in lines:
            if line.startswith('debugfs: '):
                match = COMMAND.fullmatch(line)
                if not match or match[1] != 'stat' or int(match[2]) not in pending:
                    raise RuntimeError(f'unexpected ext4 stat command: {line[:160]}')
                current = int(match[2])
                pending.remove(current)
                result[current] = {'flags': None, 'project': None,
                                   'mtime': None, 'fast_link': None}
                continue
            if current is None:
                continue
            flags = STAT_FLAGS.match(line)
            project = STAT_PROJECT.match(line)
            mtime = STAT_MTIME.match(line)
            if flags:
                result[current]['flags'] = int(flags[1], 16)
            elif project:
                result[current]['project'] = int(project[1])
            elif mtime:
                result[current]['mtime'] = (int(mtime[1], 16), int(mtime[2], 16))
            elif line.startswith('Fast link dest: '):
                result[current]['fast_link'] = line.removeprefix('Fast link dest: ')
        if pending or any(result[inode][key] is None for inode in batch
                          for key in ('flags', 'project', 'mtime')):
            raise RuntimeError('incomplete ext4 inode stat')
    return result


def contents(image, records, details, work):
    by_inode = {}
    for name, (inode, mode, _, _, size) in records.items():
        if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
            by_inode.setdefault(inode, (mode, size))
    result = {}
    items = list(by_inode.items())
    for start in range(0, len(items), 500):
        batch = items[start:start + 500]
        targets = {}
        commands = []
        for inode, (mode, size) in batch:
            if stat.S_ISLNK(mode) and details[inode]['fast_link'] is not None:
                result[inode] = details[inode]['fast_link']
                continue
            target = work / f'content-{inode}'
            targets[inode] = (target, size)
            commands.append(f'dump <{inode}> {target}')
        if commands:
            debugfs(image, commands, work)
        for inode, (target, size) in targets.items():
            if not target.is_file() or target.is_symlink() or target.stat().st_size != size:
                raise RuntimeError(f'ext4 dump omitted inode {inode}')
            result[inode] = file_digest(target)
            target.unlink()
    return {name: result[inode] for name, (inode, mode, _, _, _) in records.items()
            if stat.S_ISREG(mode) or stat.S_ISLNK(mode)}


def hardlinks(records):
    groups = {}
    for path, (inode, mode, _, _, _) in records.items():
        if path and not stat.S_ISDIR(mode):
            groups.setdefault(inode, set()).add(path)
    return {frozenset(paths) for paths in groups.values() if len(paths) > 1}


def filesystem_metadata(image):
    with image.open('rb') as stream:
        stream.seek(1024)
        block = stream.read(1024)
    if len(block) != 1024 or block[56:58] != b'\x53\xef':
        raise RuntimeError('comparison input is not ext4')
    return {
        'reserved': (struct.unpack_from('<I', block, 8)[0] |
                     struct.unpack_from('<I', block, 0x154)[0] << 32),
        'features': struct.unpack_from('<III', block, 0x5c),
        'inode_size': struct.unpack_from('<H', block, 0x58)[0],
        'label': block[0x78:0x88],
        'mount_options': struct.unpack_from('<I', block, 0x100)[0],
    }


CLONE_SECRETS = ('var/lib/NetworkManager/secret_key',
                 'var/lib/systemd/credential.secret',
                 'etc/ssl/private/ssl-cert-snakeoil.key')


def assert_no_clone_secrets(records):
    for name in CLONE_SECRETS:
        if name in records:
            raise RuntimeError(f'builder identity secret remains at {name}')


def assert_persistent_journal(image, records, work):
    journal = records.get('var/log/journal')
    if journal is None or not stat.S_ISDIR(journal[1]):
        raise RuntimeError('installed journal directory is missing')
    for name, (inode, mode, _, _, size) in records.items():
        if not stat.S_ISREG(mode) or not (
                name == 'etc/systemd/journald.conf' or
                name.startswith(('etc/systemd/journald.conf.d/',
                                 'usr/lib/systemd/journald.conf.d/'))):
            continue
        if size > 1024 * 1024:
            raise RuntimeError(f'oversized journald configuration: {name}')
        target = work / f'journal-config-{inode}'
        debugfs(image, [f'dump <{inode}> {target}'], work)
        if not target.is_file() or target.stat().st_size != size:
            raise RuntimeError(f'cannot inspect journald configuration: {name}')
        data = target.read_bytes()
        target.unlink()
        if re.search(rb'(?im)^\s*Storage\s*=\s*(?:volatile|none)\s*(?:#.*)?$', data):
            raise RuntimeError(f'installed journal is not persistent: {name}')


def _shown(value):
    """A superblock value for a refusal: numbers in hexadecimal, a label as its printable bytes."""
    if isinstance(value, tuple):
        return '/'.join(f'{part:#x}' for part in value)
    if isinstance(value, int):
        return f'{value:#x}'
    return repr(bytes(value).rstrip(b'\0'))[:40]


def compare(source, rebuilt, label, work, excludes, epoch):
    with tempfile.TemporaryDirectory(prefix=f'compare-{label}-', dir=work) as temporary:
        scratch = Path(temporary)
        before_fs, after_fs = filesystem_metadata(source), filesystem_metadata(rebuilt)
        for key in before_fs:
            if before_fs[key] != after_fs[key]:
                raise RuntimeError(f'{label} ext4 filesystem {key} differs: '
                                   f'{_shown(before_fs[key])} in the source, {_shown(after_fs[key])} rebuilt')
        before, after = entries(source, scratch), entries(rebuilt, scratch)
        if label == 'root':
            assert_no_clone_secrets(before)
            assert_no_clone_secrets(after)
        # Inspect every rebuilt inode, including files excluded as runtime
        # state, so no NTFS compatibility attribute can ship in the image.
        after_x, ignored_after = attributes(rebuilt, after, scratch, reject_internal=True)
        before = {name: value for name, value in before.items()
                  if not excluded(name, value[1], excludes)}
        after = {name: value for name, value in after.items()
                 if not excluded(name, value[1], excludes)}
        if before.keys() != after.keys():
            missing = sorted(before.keys() - after.keys())[:5]
            extra = sorted(after.keys() - before.keys())[:5]
            raise RuntimeError(f'{label} ext4 path mismatch: missing={missing} extra={extra}')
        for name in before:
            left, right = before[name], after[name]
            if left[1:] != right[1:]:
                raise RuntimeError(f'{label} ext4 metadata differs at {name}')
        if hardlinks(before) != hardlinks(after):
            raise RuntimeError(f'{label} ext4 hardlinks differ')
        before_meta, after_meta = inode_details(source, before, scratch), inode_details(rebuilt, after, scratch)
        for name in before:
            left, right = before_meta[before[name][0]], after_meta[after[name][0]]
            if (left['flags'] & PRODUCT_FLAGS) != (right['flags'] & PRODUCT_FLAGS):
                raise RuntimeError(f'{label} ext4 inode flags differ at {name}')
            if left['project'] != right['project']:
                raise RuntimeError(f'{label} ext4 project ID differs at {name}')
            expected_time = min(left['mtime'], (epoch, 0))
            if right['mtime'] != expected_time:
                raise RuntimeError(f'{label} ext4 mtime differs at {name}: '
                                   f'source={left["mtime"]} rebuilt={right["mtime"]} epoch={epoch}')
        before_x, ignored_before = attributes(source, before, scratch)
        for name in before:
            if before_x[before[name][0]] != after_x[after[name][0]]:
                raise RuntimeError(f'{label} ext4 xattrs or ACL differ at {name}')
        before_d, after_d = device_numbers(source, before, scratch), device_numbers(rebuilt, after, scratch)
        for name in before:
            if before[name][0] in before_d and before_d[before[name][0]] != after_d.get(after[name][0]):
                raise RuntimeError(f'{label} ext4 device number differs at {name}')
        if contents(source, before, before_meta, scratch) != contents(rebuilt, after, after_meta, scratch):
            raise RuntimeError(f'{label} ext4 file content or symlink target differs')
        if label == 'root':
            assert_persistent_journal(rebuilt, after, scratch)
        print(f'way-image: {label} ext4 source comparison PASS paths={len(before)} '
              f'internal_ntfs_xattrs_ignored={ignored_before + ignored_after}')
