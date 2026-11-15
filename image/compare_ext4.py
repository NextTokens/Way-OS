#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the builder and rebuilt ext4 trees without mounting either disk."""
import fnmatch
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
DEBUGFS = ROOT / 'local/toolroot/usr/sbin/debugfs'
EXCLUDES = tuple(line.strip() for line in
                 (ROOT / 'image/archive-excludes').read_text().splitlines() if line.strip())
ENTRY = re.compile(r'^/(\d+)/([0-7]{6})/(\d+)/(\d+)/(.*)/(\d*)/$')
ATTRIBUTE = re.compile(r'^  (\S+) \((\d+)\)(?: = (.*))?$')
COMMAND = re.compile(r'^debugfs: (ls -p|ea_list|ea_get|stat) <(\d+)>(?: (.*))?$')


def debugfs(image, lines, work):
    script = work / 'commands'
    script.write_text(''.join(line + '\n' for line in lines))
    result = subprocess.run([str(DEBUGFS), '-f', str(script), str(image)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(f'debugfs failed: {result.stderr.decode(errors="replace")[:400]}')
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


def excluded(path, mode):
    if path.startswith('var/log/'):
        # Empty immediate package-owned directories are part of the product.
        return not (path.count('/') == 2 and stat.S_ISDIR(mode))
    name = './' + path
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in EXCLUDES)


def attributes(image, records, work):
    inodes = sorted({item[0] for item in records.values()})
    result = {}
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
                if not match[1].startswith('$LX'):
                    result[current][match[1]] = (int(match[2]), match[3])
            elif line and line != 'Extended attributes:':
                raise RuntimeError(f'unexpected ext4 attribute output: {line[:160]}')
        if pending:
            raise RuntimeError('missing ext4 attribute response')
    # debugfs abbreviates long values in ea_list; ask for their full value.
    for inode, attrs in result.items():
        for name, (size, value) in list(attrs.items()):
            if value is None:
                lines = debugfs(image, [f'ea_get <{inode}> {name}'], work)
                complete = [line for line in lines if line.startswith(name + ' (')]
                if len(complete) != 1 or ' = ' not in complete[0]:
                    raise RuntimeError(f'cannot read ext4 attribute {name}')
                attrs[name] = (size, complete[0].split(' = ', 1)[1])
    return result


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


def make_writable(root):
    root.chmod(root.stat().st_mode | stat.S_IRWXU)
    for directory, names, _ in os.walk(root, topdown=True, followlinks=False):
        for name in names:
            path = Path(directory) / name
            if path.is_dir() and not path.is_symlink():
                path.chmod(path.stat().st_mode | stat.S_IRWXU)


def contents(image, records, work):
    target = work / 'tree'
    target.mkdir()
    try:
        command = f'rdump / {target}'
        done = subprocess.run([str(DEBUGFS), '-R', command, str(image)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if done.returncode:
            raise RuntimeError('cannot extract ext4 comparison tree')
        make_writable(target)
        result = {}
        for name, (_, mode, _, _, size) in records.items():
            if not name or excluded(name, mode):
                continue
            path = target / name
            if stat.S_ISREG(mode):
                if not path.is_file() or path.is_symlink() or path.stat().st_size != size:
                    raise RuntimeError(f'ext4 extraction omitted file {name}')
                result[name] = file_digest(path)
            elif stat.S_ISLNK(mode):
                if not path.is_symlink():
                    raise RuntimeError(f'ext4 extraction omitted symlink {name}')
                result[name] = path.readlink().as_posix()
        return result
    finally:
        make_writable(target)
        shutil.rmtree(target)


def hardlinks(records):
    groups = {}
    for path, (inode, mode, _, _, _) in records.items():
        if path and not excluded(path, mode) and not stat.S_ISDIR(mode):
            groups.setdefault(inode, set()).add(path)
    return {frozenset(paths) for paths in groups.values() if len(paths) > 1}


def reserved_blocks(image):
    with image.open('rb') as stream:
        stream.seek(1024)
        block = stream.read(1024)
    if len(block) != 1024 or block[56:58] != b'\x53\xef':
        raise RuntimeError('comparison input is not ext4')
    return (struct.unpack_from('<I', block, 8)[0] |
            struct.unpack_from('<I', block, 0x154)[0] << 32)


def compare(source, rebuilt, label, work):
    with tempfile.TemporaryDirectory(prefix=f'compare-{label}-', dir=work) as temporary:
        scratch = Path(temporary)
        if reserved_blocks(source) != reserved_blocks(rebuilt):
            raise RuntimeError(f'{label} ext4 reserved blocks differ')
        before, after = entries(source, scratch), entries(rebuilt, scratch)
        before = {name: value for name, value in before.items()
                  if not excluded(name, value[1])}
        after = {name: value for name, value in after.items()
                 if not excluded(name, value[1])}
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
        before_x, after_x = attributes(source, before, scratch), attributes(rebuilt, after, scratch)
        for name in before:
            if before_x[before[name][0]] != after_x[after[name][0]]:
                raise RuntimeError(f'{label} ext4 xattrs or ACL differ at {name}')
        before_d, after_d = device_numbers(source, before, scratch), device_numbers(rebuilt, after, scratch)
        for name in before:
            if before[name][0] in before_d and before_d[before[name][0]] != after_d.get(after[name][0]):
                raise RuntimeError(f'{label} ext4 device number differs at {name}')
        if contents(source, before, scratch) != contents(rebuilt, after, scratch):
            raise RuntimeError(f'{label} ext4 file content or symlink target differs')
        print(f'way-image: {label} ext4 source comparison PASS paths={len(before)}')
