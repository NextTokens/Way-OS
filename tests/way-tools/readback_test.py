#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tools/readback.py, the bounded read-back of a guest-written ext4 file system.

Every case is a made-up image: a folder packed with mkfs.ext4 -d, then changed byte by byte where
a tool would never write it so, or a hand-made file system (tests/way-release/fixtures.py,
Crafted). No guest. Each case checks the read's exit status, that a refusal is one line of the
reader's own words, and that nothing of a refused read is left: no destination, no staging
folder beside it.

  1. names: a slash, a NUL, a control character, a name that is not UTF-8, a C1 control, two
     alike in one folder, an empty name; `.` and `..` are never made; a refusal after files were
     written leaves nothing; a destination that exists, is not empty, or is a link is refused.
  2. kinds from the inode: an entry whose type disagrees with its inode; --strict refuses a link
     and a pipe; --skip-special makes none of a link, a pipe, a socket and a device and counts
     them.
  0. the images are the same file system whatever mke2fs configuration the machine has
     (Debian's 1 KiB blocks for a small one, this machine's, none): tools/toolroot-bin/mkfs.ext4
     with the tree's pinned file, and 4 KiB blocks given.
  3. bounds: entries, depth, bytes of one file, bytes in all, one folder (the root's, by its
     inode), metadata, seconds, path length; a file larger than the file system; a file with holes keeps them; a file
     larger than one piece comes back whole.
  4. a block map that leads back into itself, an extent tree that names one block twice, a
     folder that claims more than the folder bound, one folder under two names, a folder that
     leads back to the root, the same file under many names (each name counts).
  5. the refusal line holds nothing of a name that carries a line break and words of its own.
  6. honest images: every file, byte and folder of a made-up tree comes back (names with spaces
     and UTF-8, hard links, holes, an empty file, folders), with --offset inside a larger file.
  7. exit statuses (usage 2, nothing to read 3), digits-only bounds, a relative image path, an
     image that is a link; a journal not replayed is read as it stands, and ext4.py's default
     still refuses it.
  8. tools/boot-journal.sh on a made-up disk: a journal folder the reader refuses fails the read
     with the reader's line; a disk without one, or with only a folder named like a journal file,
     says so.
  9. inodes: an entry naming a freed inode (no links, or a deletion time), a reserved one (the
     journal's), the root or a folder on the way down from a sub-folder's read, or an inode
     flagged as compressed, is refused.
 10. memory: a file read through the lookups is held to its bounds before anything is allocated;
     search() and small() read a copied file in pieces whatever its size (a file of holes larger
     than the memory the process may use); the callers that look into copied files use them, and
     no caller reads a copied file whole.
 11. stops and modes: a termination, hang-up, quit or interrupt signal during a read, and during
     a save of one file, leaves no staging folder or file and no destination, in one refusal
     line; a saved file is never written in place; nothing is made group- or world-writable,
     whatever the image's modes and the process's umask; the root of the host is no destination.
 12. the lookups' read of a folder is refused, and a folder past the folder bound is never read
     whole; a first signal during the clean-up of another refusal leaves that refusal's line and
     no staging; a signal once the final move has begun leaves the copy in place and says so;
     search() and small() do not wait on a pipe; a save never removes a file it did not make; an
     unfinished journal is said in the summary line; the walk passes the key's length in bytes;
     the recovery page says what a tester sees of an unfinished journal and of holes.
 13. tools/boot-journal.sh: partitions from the GUID partition table only (a disk without one
     fails in one line; no other partition tool runs); its two journal queries within bounds of
     time, output and memory, a bound that is hit failing the read with a line that names it.

Usage: python3 tests/way-tools/readback_test.py   (WL_TOOLS_TEST_SCRATCH for the scratch)
"""
import contextlib
import os
from pathlib import Path
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools/readback.py'
# The images' mkfs: tools/toolroot-bin's, by path (the tool root's e2fsprogs with the tree's pinned
# image/mke2fs.conf, never the machine's /etc/mke2fs.conf), with the block size the cases are
# written for given too: a 16 MiB file system is 'small', which Debian's configuration gives 1 KiB
# blocks, and the folder and metadata bounds below are counted for 4 KiB blocks.
MKFS = [str(ROOT / 'tools/toolroot-bin/mkfs.ext4'), '-q', '-F', '-b', '4096']
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'readback'
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'tests/way-release'))
import readback  # noqa: E402
import ext4  # noqa: E402
import fixtures  # noqa: E402
sys.path.insert(0, str(ROOT / 'tests/way-tools'))
import mke2fs_configs  # noqa: E402

MIB = 1024 * 1024
cases = 0
wrong = 0


def expect(name, ok, detail=''):
    global cases, wrong
    cases += 1
    if ok:
        print(f'readback-test: ok {name}')
    else:
        wrong += 1
        print(f'readback-test: WRONG {name}: {detail}'[:2000])


def tree(folder, spec):
    """Make `spec` under `folder`: {path: bytes | int (a file of holes that long) | 'dir' |
    ('link', target) | 'pipe' | ('hard', other path)}."""
    folder.mkdir(parents=True)
    for path, what in spec.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if what == 'dir':
            target.mkdir(exist_ok=True)
        elif what == 'pipe':
            os.mkfifo(target)
        elif isinstance(what, tuple) and what[0] == 'link':
            target.symlink_to(what[1])
        elif isinstance(what, tuple) and what[0] == 'hard':
            os.link(folder / what[1], target)
        elif isinstance(what, int):
            with target.open('wb') as stream:
                stream.truncate(what)
        else:
            target.write_bytes(what)
    return folder


def image(name, spec, size=16 * MIB, offset=0):
    source = tree(SCRATCH / f'{name}.src', spec)
    path = SCRATCH / f'{name}.img'
    partition = SCRATCH / f'{name}.part' if offset else path
    with open(partition, 'wb') as stream:
        stream.truncate(size)
    subprocess.run([*MKFS, '-E', 'root_owner=0:0', '-d', str(source), str(partition)],
                   check=True, capture_output=True)
    if offset:
        with open(path, 'wb') as stream:
            stream.truncate(offset)
            stream.seek(offset)
            stream.write(partition.read_bytes())
            stream.write(bytes(MIB))
        partition.unlink()
    return path


def dirent(path, name):
    """Byte offset of the folder entry that carries the unique `name`."""
    data = path.read_bytes()
    place = data.find(name)
    while place >= 0:
        if data[place - 2] == len(name):
            return place - 8
        place = data.find(name, place + 1)
    raise AssertionError(f'no entry {name!r}')


def put(path, offset, data):
    with open(path, 'r+b') as stream:
        stream.seek(offset)
        stream.write(data)


def rename(path, old, new, kind=None, length=None, number=None):
    """Give the entry `old` the name bytes `new` (no longer than `old`), and if asked a type, a
    name length or an inode number."""
    head = dirent(path, old)
    put(path, head + 8, new.ljust(len(old), b'\0'))
    put(path, head + 6, bytes([len(new) if length is None else length]))
    if kind is not None:
        put(path, head + 7, bytes([kind]))
    if number is not None:
        put(path, head, struct.pack('<I', number))


def inode_place(path, number, offset=0):
    system = ext4.Ext4(path, offset=offset)
    try:
        group, index = divmod(number - 1, system.per_group)
        return offset + system.tables[group] * system.block_size + index * system.inode_size
    finally:
        system.close()


def number_of(path, source):
    with readback.Reader(path) as reader:
        return reader.image.lookup(source).number


def run(*args):
    return subprocess.run([sys.executable, '-I', str(TOOL), *map(str, args)], capture_output=True, text=True)


def left(destination):
    """What a refused read left: the destination, and any staging folder beside it."""
    found = [p.name for p in destination.parent.iterdir() if p.name.startswith('.readback-')]
    if destination.exists() or destination.is_symlink():
        found.append(destination.name)
    return found


def refused(name, path, *options, reason='', takes=('/', '.'), destination=None, status=1, before=None):
    """A read that must be refused: one line, its reason, and nothing left."""
    destination = destination or SCRATCH / f'{name}.out'
    result = run(*options, path, destination, *takes)
    lines = result.stderr.splitlines()
    word = 'refused' if status == 1 else 'nothing to read'
    good = (result.returncode == status and len(lines) == 1 and lines[0].startswith(f'readback: {word}: ')
            and reason in lines[0] and not result.stdout)
    after = left(destination) if before is None else sorted(os.listdir(destination))
    good = good and after == ([] if before is None else before)
    expect(name, good, f'status {result.returncode}, {result.stderr!r}, left {after}')
    return result


def passes(name, path, *options, takes=('/', '.'), destination=None):
    destination = destination or SCRATCH / f'{name}.out'
    result = run(*options, path, destination, *takes)
    ok = result.returncode == 0 and not result.stderr and result.stdout.startswith('readback: ')
    expect(name, ok, f'status {result.returncode}, {result.stderr!r}')
    return destination


def same_tree(one, two):
    """[(relative path, kind, bytes)] of two host trees are equal."""
    def walk(top):
        found = []
        for path in sorted(top.rglob('*')):
            if path.name == 'lost+found':
                continue
            kind = 'link' if path.is_symlink() else 'dir' if path.is_dir() else 'file'
            found.append((str(path.relative_to(top)), kind, path.read_bytes() if kind == 'file' else b''))
        return found
    return walk(one) == walk(two)


def names():
    base = {'good-1': b'one\n', 'good-2': b'two\n'}
    for case, old, new, reason in (
            ('a name holding a slash is refused', b'slashAxB', b'slash/xB', 'inode 2'),
            ('a name holding a NUL is refused', b'nullAAAA', b'null\0AAA', 'inode 2'),
            ('a name holding a control character is refused', b'ctrlAAAA', b'ctrl\x07AA', 'single component'),
            ('a name that is not UTF-8 is refused', b'utfAAAAA', b'utf\xff\xfeAA', 'not UTF-8'),
            ('a name holding a C1 control is refused', b'cOneAAAA', b'cOne\xc2\x85AA', 'single component')):
        path = image(f'name-{old.decode()}', {**base, old.decode(): b'x'})
        rename(path, old, new)
        refused(case, path, '--strict', reason=reason)
    path = image('name-dup', {**base, 'dupA': b'a', 'dupB': b'b'})
    rename(path, b'dupB', b'dupA')
    refused('two entries of one name in a folder are refused', path, '--strict', reason='duplicate')
    path = image('name-empty', {**base, 'emptyAAA': b'e'})
    rename(path, b'emptyAAA', b'', length=0)
    refused('an empty name is refused', path, '--strict', reason='entry')
    path = image('name-dots', {**base, 'dotsAAAA': b'd', 'onedotAA': b'o'})
    rename(path, b'dotsAAAA', b'..')
    rename(path, b'onedotAA', b'.')
    out = passes('entries named . and .. are not made', path, '--strict')
    expect('entries named . and .. are not made: the rest is there',
           sorted(p.name for p in out.iterdir()) == ['good-1', 'good-2', 'lost+found'], sorted(os.listdir(out)))
    # A refusal after files were written: the files of the first folder fit, the next does not.
    path = image('late', {'a/one': b'1' * 4096, 'a/two': b'2' * 4096, 'b/three': b'3' * 8192})
    refused('a refusal after files were written leaves nothing', path, '--strict', '--bytes', '12288',
            reason='bound of 12288 bytes in all')
    ok = image('dest', {'f': b'f'})
    exists = SCRATCH / 'dest-exists'
    exists.mkdir()
    refused('a destination that exists is refused', ok, '--strict', destination=exists, before=[],
            reason='destination exists')
    full = SCRATCH / 'dest-full'
    full.mkdir()
    (full / 'keep').write_bytes(b'keep')
    refused('--into-empty: a destination that is not empty is refused and kept', ok, '--strict', '--into-empty',
            destination=full, before=['keep'], reason='not empty')
    expect('--into-empty: its file is unchanged', (full / 'keep').read_bytes() == b'keep')
    target = SCRATCH / 'dest-target'
    target.mkdir()
    linked = SCRATCH / 'dest-link'
    linked.symlink_to(target)
    result = run('--strict', '--into-empty', ok, linked, '/', '.')
    expect('--into-empty: a destination that is a link is refused', result.returncode == 1 and
           not os.listdir(target) and linked.is_symlink(), result.stderr)
    empty = SCRATCH / 'dest-empty'
    empty.mkdir()
    passes('--into-empty: an empty folder is filled', ok, '--strict', '--into-empty', destination=empty)
    expect('--into-empty: its file is there', (empty / 'f').read_bytes() == b'f')


def kinds():
    spec = {'file': b'f', 'link': ('link', '/nowhere'), 'pipe': 'pipe', 'sockAAAA': b's', 'devAAAAA': b'd'}
    path = image('kinds', spec)
    socket, device = number_of(path, '/sockAAAA'), number_of(path, '/devAAAAA')
    rename(path, b'sockAAAA', b'sockAAAA', kind=6)
    rename(path, b'devAAAAA', b'devAAAAA', kind=3)
    put(path, inode_place(path, socket), struct.pack('<H', stat.S_IFSOCK | 0o644))
    put(path, inode_place(path, device), struct.pack('<H', stat.S_IFCHR | 0o644))
    out = SCRATCH / 'kinds-skip.out'
    result = run('--skip-special', path, out, '/', '.')
    expect('--skip-special: a link, a pipe, a socket and a device are counted, not made',
           result.returncode == 0 and '4 links and special files not copied' in result.stdout and
           sorted(os.listdir(out)) == ['file', 'lost+found'], result.stdout + result.stderr)
    plain = image('kinds-link', {'file': b'f', 'link': ('link', '/nowhere')})
    refused('--strict: a link is refused', plain, '--strict', reason='is a link')
    plain = image('kinds-pipe', {'file': b'f', 'pipe': 'pipe'})
    refused('--strict: a pipe is refused', plain, '--strict', reason='is a pipe')
    liar = image('kinds-liar', {'liarAAAA': b'l', 'linkAAAA': ('link', '/nowhere')})
    rename(liar, b'liarAAAA', b'liarAAAA', kind=2)
    refused('an entry that says folder for a regular file is refused', liar, '--skip-special', reason='disagrees')
    liar = image('kinds-liar2', {'linkAAAA': ('link', '/nowhere')})
    rename(liar, b'linkAAAA', b'linkAAAA', kind=1)
    refused('an entry that says regular file for a link is refused', liar, '--skip-special', reason='disagrees')


def bounds():
    many = image('bound-entries', {f'f{n}': b'x' for n in range(20)})
    # Twenty files and lost+found: 21 names.
    refused('one entry more than --entries is refused', many, '--strict', '--entries', '20', reason='20 entries')
    passes('as many entries as --entries pass', many, '--strict', '--entries', '21')
    deep = image('bound-depth', {'1/2/3/4/5/f': b'x'})
    refused('one folder deeper than --depth is refused', deep, '--strict', '--depth', '4', reason='4 deep')
    passes('as deep as --depth passes', deep, '--strict', '--depth', '5')
    sized = image('bound-file', {'f': b'x' * 1000})
    refused('one byte more than --file-bytes is refused', sized, '--strict', '--file-bytes', '999', reason='999')
    passes('as many bytes as --file-bytes pass', sized, '--strict', '--file-bytes', '1000')
    two = image('bound-total', {'a': b'x' * 1000, 'b': b'y' * 1000})
    refused('one byte more than --bytes is refused', two, '--strict', '--bytes', '1999', reason='1999')
    passes('as many bytes as --bytes pass', two, '--strict', '--bytes', '2000')
    # The root folder is one 4 KiB block, read first: it is the folder refused, by its inode
    # (with 1 KiB blocks it would pass, and lost+found would be refused in its place).
    refused('a folder larger than --directory is refused', two, '--strict', '--directory', '4095',
            reason='folder inode 2 passes the folder bound of 4095 bytes')
    refused('more metadata than --metadata is refused', two, '--strict', '--metadata', '20000', reason='metadata')
    refused('a read past --seconds is refused', two, '--strict', '--seconds', '0', reason='deadline')
    long = image('bound-path', {'abcdefgh/ijklmnop': b'x'})
    refused('a path longer than --path is refused', long, '--strict', '--path', '16', reason='16 bytes')
    passes('a path as long as --path passes', long, '--strict', '--path', '17')
    # A file whose size passes the file system's: refused with the default bounds, nothing made.
    holes = image('bound-holes', {'hole': 8 * MIB, 'big': b'z' * 3 * MIB + b'end'})
    number = number_of(holes, '/hole')
    put(holes, inode_place(holes, number) + 4, struct.pack('<I', 0))
    put(holes, inode_place(holes, number) + 108, struct.pack('<I', 1))
    refused('a file larger than the file system is refused', holes, '--strict', reason='file bound')
    kept = image('holes-kept', {'hole': 8 * MIB + 5, 'big': b'z' * 3 * MIB + b'end'})
    out = passes('a file with holes within the bounds is read', kept, '--strict')
    info = (out / 'hole').stat()
    expect('its holes stay holes', info.st_size == 8 * MIB + 5 and info.st_blocks * 512 < MIB,
           f'{info.st_size} bytes, {info.st_blocks} blocks')
    expect('its bytes are zeros', (out / 'hole').read_bytes() == bytes(8 * MIB + 5))
    expect('a file of more than one piece comes back whole', (out / 'big').read_bytes() == b'z' * 3 * MIB + b'end')


def crafted():
    block = 4096
    made = fixtures.Crafted()
    loop = made.block()
    made.image[loop * block:(loop + 1) * block] = struct.pack('<I', loop) * (block // 4)
    made.file('cycle', 8 * MIB, made.pointers(*[0] * 13, loop))
    cycle = made.write(SCRATCH / 'crafted-cycle.img')
    started = time.monotonic()
    refused('a block map that leads back into itself is refused', cycle, '--strict', '--bytes', str(16 * MIB),
            '--file-bytes', str(16 * MIB), reason='repeats a block')
    expect('  and in time', time.monotonic() - started < 10)
    made = fixtures.Crafted()
    leaf = made.block(made.node(0, [made.extent(0, 1, made.block(b'a' * block))]))
    made.file('twice', 2 * block, made.node(1, [made.index(0, leaf), made.index(1, leaf)], most=4), extents=True)
    refused('an extent tree that names one block twice is refused', made.write(SCRATCH / 'crafted-twice.img'),
            '--strict', reason='repeats a block')
    wide = image('wide-folder', {'d/f': b'x'})
    put(wide, inode_place(wide, number_of(wide, '/d')) + 4, struct.pack('<I', 64 * MIB))
    refused('a folder that claims more than the folder bound is refused before it is read', wide, '--strict',
            reason='folder bound')
    alias = image('alias', {'one/f': b'1', 'twoAAAAA/g': b'2'})
    rename(alias, b'twoAAAAA', b'twoAAAAA', number=number_of(alias, '/one'))
    refused('one folder under two names is refused', alias, '--strict', reason='second name')
    back = image('back', {'down/f': b'1', 'down/upAAAAA/g': b'2'})
    rename(back, b'upAAAAA', b'upAAAAA', number=2)
    refused('a folder that leads back to the root is refused', back, '--strict', reason='reserved inode 2')
    links = {'f': b'h' * 10000, **{f'name{n}': ('hard', 'f') for n in range(30)}}
    hard = image('hard', links)
    refused('the same file under many names counts once per name', hard, '--strict', '--bytes', '300000',
            reason='bytes in all')
    out = passes('  and within the bound each name is a file', hard, '--strict', '--bytes', '310000')
    expect('  of the same bytes', all((out / f'name{n}').read_bytes() == b'h' * 10000 for n in range(30)))


def line():
    path = image('line', {'f': b'x', 'n' * 40: b'y'})
    rename(path, b'n' * 40, b'a\nreadback: PASS forged\rmore')
    result = refused('a name with a line break and words of its own: one line, none of them', path,
                     '--strict', reason='single component')
    expect('  the line holds no word of the name', 'forged' not in result.stderr and 'PASS' not in result.stderr,
           result.stderr)
    path = image('line2', {'f': b'x', 'linkname': ('link', '/nowhere')})
    result = run('--strict', path, SCRATCH / 'line2.out', '/', '.')
    expect('  a refusal for a kind holds no name either', result.returncode == 1 and
           len(result.stderr.splitlines()) == 1 and 'is a link' in result.stderr and 'linkname' not in result.stderr,
           result.stderr)


def honest():
    spec = {'with space/ü é.txt': 'héllo\n'.encode(), 'empty': b'', 'deep/a/b/c/d': b'd' * 5000,
            'random': os.urandom(MIB + 17), 'holes': 3 * MIB, 'hard': ('hard', 'random'), 'folder': 'dir'}
    path = image('honest', spec, offset=MIB)
    out = SCRATCH / 'honest.out'
    result = run('--strict', '--offset', str(MIB), path, out, '/', '.')
    expect('an honest tree is read at its offset', result.returncode == 0 and
           result.stdout.startswith('readback: 6 files, ') and not result.stderr, result.stdout + result.stderr)
    expect('  every file, byte and folder of it', same_tree(SCRATCH / 'honest.src', out))
    expect('  a file keeps its permission bits, without group and world write',
           stat.S_IMODE((out / 'deep/a/b/c/d').stat().st_mode) ==
           stat.S_IMODE((SCRATCH / 'honest.src/deep/a/b/c/d').stat().st_mode) & 0o755 | 0o600)
    two = SCRATCH / 'honest-two.out'
    result = run('--strict', '--offset', str(MIB), path, two, '/deep/a', 'x/y', '/empty', 'z')
    expect('sources into targets below the destination',
           result.returncode == 0 and (two / 'x/y/b/c/d').read_bytes() == b'd' * 5000 and
           (two / 'z').read_bytes() == b'', result.stderr)
    with readback.Reader(path, offset=MIB) as reader:
        expect('the reader lists a folder in its order on the disk', sorted(reader.listing('/deep/a')) == ['b'])
        expect('the reader says what a path is', (reader.kind('/deep'), reader.kind('/empty'), reader.kind('/no'))
               == ('folder', 'file', None))
        expect('the reader reads a file', reader.read('/deep/a/b/c/d', 5000) == b'd' * 5000)
        try:
            reader.read('/deep/a/b/c/d', 4999)
            expect('the reader refuses a file past its bound', False)
        except readback.Refused:
            expect('the reader refuses a file past its bound', True)


def usage():
    path = image('usage', {'f': b'x'})
    for bad in ('1_0', '+5', ' 5', '0x10', ''):
        result = run('--strict', '--entries', bad, path, SCRATCH / 'usage.out', '/', '.')
        expect(f'a bound of {bad!r} is not a decimal number (usage, 2)', result.returncode == 2 and
               not left(SCRATCH / 'usage.out'), result.stderr)
    result = run('--strict', path, SCRATCH / 'usage.out', '/')
    expect('a source without a target (usage, 2)', result.returncode == 2)
    result = run(path, SCRATCH / 'usage.out', '/', '.')
    expect('a read without a mode (usage, 2)', result.returncode == 2)
    zeros = SCRATCH / 'zeros.img'
    zeros.write_bytes(bytes(4 * MIB))
    refused('no ext4 file system: nothing to read (3)', zeros, '--strict', status=3, reason='no ext4')
    refused('an absent source: nothing to read (3)', path, '--strict', takes=('/var/log/journal', 'journal'),
            status=3, reason='not in the file system')
    link = SCRATCH / 'usage-link.img'
    link.symlink_to(path)
    refused('an image that is a link is refused', link, '--strict', reason='not a regular file')
    result = subprocess.run([sys.executable, '-I', str(TOOL), '--strict', path.name, 'usage-rel.out', '/', '.'],
                            capture_output=True, text=True, cwd=SCRATCH)
    expect('a relative image path is read as the file it names', result.returncode == 0 and
           (SCRATCH / 'usage-rel.out/f').read_bytes() == b'x', result.stderr)
    replay = image('replay', {'f': b'x'})
    put(replay, 1024 + 0x60, struct.pack('<I', struct.unpack_from('<I', replay.read_bytes(), 1024 + 0x60)[0] | 0x4))
    passes('a journal that was not replayed: the file system is read as it stands', replay, '--strict')
    try:
        ext4.Ext4(replay).close()
        expect('  and tools/release/ext4.py still refuses it by default', False)
    except ext4.Unsupported as error:
        expect('  and tools/release/ext4.py still refuses it by default', 'needs recovery' in str(error))


def journal():
    machine = '0123456789abcdef0123456789abcdef'
    for name, spec, want in (
            ('journal-link', {f'var/log/journal/{machine}/system.journal': b'LPKSHHRH',
                              f'var/log/journal/{machine}/pointer': ('link', '/nowhere')},
             'boot-journal: the journal of {disk} was not read back: refused: inode '),
            ('journal-none', {'etc/hostname': b'none\n'}, 'boot-journal: no journal on {disk} '),
            ('journal-folder', {f'var/log/journal/{machine}/system.journal/inner': b'x'},
             'boot-journal: no journal on {disk} ')):
        partition = image(name, spec)
        disk = fixtures.disk(SCRATCH / f'{name}.qcow2', [('esp', fixtures.fat_image(SCRATCH / f'{name}.esp', {
            'EFI/BOOT/BOOTX64.EFI': b'x'})), ('root', partition)])
        result = subprocess.run(['sh', str(ROOT / 'tools/boot-journal.sh'), str(disk), str(SCRATCH / f'{name}.export')],
                                capture_output=True, text=True)
        lines = result.stderr.splitlines()
        what = {'journal-link': 'a journal folder holding a link', 'journal-none': 'a disk without a journal',
                'journal-folder': 'a disk whose only journal is a folder named like a journal file'}[name]
        expect(f'boot-journal: {what}'
               ' fails the read, in one line', result.returncode == 1 and len(lines) == 1 and
               lines[0].startswith(want.format(disk=disk)) and not (SCRATCH / f'{name}.export').exists() and
               not list(SCRATCH.glob('boot-journal.*')), result.stderr)


def inodes():
    spec = {'keep': b'k', 'goneAAAA': b'g', 'deadAAAA': b'd'}
    path = image('freed-links', spec)
    put(path, inode_place(path, number_of(path, '/goneAAAA')) + 26, struct.pack('<H', 0))
    refused('an entry naming an inode without links is refused', path, '--strict', reason='freed inode')
    path = image('freed-dtime', spec)
    put(path, inode_place(path, number_of(path, '/deadAAAA')) + 20, struct.pack('<I', 1700000000))
    refused('an entry naming an inode with a deletion time is refused', path, '--strict', reason='freed inode')
    path = image('reserved', {'keep': b'k', 'jrnlAAAA': b'j'})
    rename(path, b'jrnlAAAA', b'jrnlAAAA', number=8)
    refused('an entry naming a reserved inode (the journal\'s) is refused', path, '--strict',
            reason='reserved inode 8')
    path = image('to-root', {'a/f': b'1', 'a/upAAAAAA/g': b'2'})
    rename(path, b'upAAAAAA', b'upAAAAAA', number=2)
    refused('on a read of a sub-folder, an entry naming the root is refused', path, '--strict',
            takes=('/a', 'a'), reason='reserved inode 2')
    path = image('to-ancestor', {'a/b/f': b'1', 'a/b/upAAAAAA/g': b'2'})
    ancestor = number_of(path, '/a')
    rename(path, b'upAAAAAA', b'upAAAAAA', number=ancestor)
    refused('on a read of a sub-folder, an entry naming a folder on the way down is refused', path, '--strict',
            takes=('/a/b', 'b'), reason=f'folder inode {ancestor} is met under a second name')
    path = image('compressed', {'keep': b'k', 'packed': b'p' * 5000})
    place = inode_place(path, number_of(path, '/packed')) + 32
    flags, = struct.unpack_from('<I', path.read_bytes(), place)
    put(path, place, struct.pack('<I', flags | 0x4))
    refused('an inode flagged as compressed is refused', path, '--strict', reason='compressed')


LIMITED = """
import resource, sys
resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024 ** 2, 1536 * 1024 ** 2))
sys.path.insert(0, sys.argv[1])
import readback
"""


def limited(code, *args):
    """Run `code` in a child whose address space is held to 1.5 GiB."""
    return subprocess.run([sys.executable, '-I', '-c', LIMITED + code, str(ROOT / 'tools'), *map(str, args)],
                          capture_output=True, text=True, timeout=300)


def memory():
    path = image('read-huge', {'keep': b'k', 'huge': 4 * MIB})
    number = number_of(path, '/huge')
    put(path, inode_place(path, number) + 4, struct.pack('<I', 0))
    put(path, inode_place(path, number) + 108, struct.pack('<I', 16))
    result = limited("""
try:
    with readback.Reader(sys.argv[2]) as image:
        image.read('/huge', None)
    print('read')
except readback.Refused as error:
    print('refused:', error)
""", path)
    expect('a file read through the lookups is held to its bounds before anything is allocated',
           'refused:' in result.stdout and 'MemoryError' not in result.stdout + result.stderr,
           result.stdout + result.stderr)
    big = SCRATCH / 'copied-huge'
    with big.open('wb') as stream:
        stream.truncate(4 * 1024 ** 3)
        stream.seek(3 * 1024 ** 3 - 3)
        stream.write(b'needle')
    result = limited("""
print(readback.search(sys.argv[2], rb'needle', 6, piece=1024 * 1024))
try:
    open(sys.argv[2], 'rb').read()
    print('whole: read')
except MemoryError:
    print('whole: MemoryError')
""", big)
    expect('search() finds a word in a copied file of holes larger than the memory the process may use',
           result.stdout.split('\n')[:2] == ["b'needle'", 'whole: MemoryError'], result.stdout + result.stderr)
    big.unlink()
    across = SCRATCH / 'across'
    across.write_bytes(b'x' * 1021 + b'a-key-1' + b'y' * 3000)
    expect('search() finds a match across two pieces', readback.search(across, rb'a-key-\d', 7, piece=1024) == b'a-key-1')
    expect('search() says when there is none', readback.search(across, rb'b-key', 5, piece=1024) is None)
    sparse = SCRATCH / 'small-huge'
    with sparse.open('wb') as stream:
        stream.truncate(4 * 1024 ** 3)
    result = limited("""
try:
    readback.small(sys.argv[2], 4096)
    print('read')
except readback.Refused as error:
    print('refused:', error)
""", sparse)
    expect('small() refuses a copied file past its bound without reading it whole',
           'refused: a copied file passes the bound of 4096 bytes' in result.stdout, result.stdout + result.stderr)
    sparse.unlink()
    (SCRATCH / 'small-one').write_bytes(b'token')
    (SCRATCH / 'small-link').symlink_to(SCRATCH / 'small-one')
    expect('small() reads a small file', readback.small(SCRATCH / 'small-one', 4096) == b'token')
    try:
        readback.small(SCRATCH / 'small-link', 4096)
        expect('small() follows no link', False)
    except OSError:
        expect('small() follows no link', True)
    # The callers that look into what the reader copied: in pieces or with a bound, never whole.
    import ast  # pylint: disable=import-outside-toplevel
    for source, function, uses in (('tests/way-image/walk.py', 'ai_configuration_on_disk', 'readback.search('),
                                   ('tests/way-tools/image-flush.py', 'burst_marker', 'readback.search('),
                                   ('tests/way-recovery/walk.py', 'main', 'readback.small(')):
        text = (ROOT / source).read_text()
        body = next(ast.get_source_segment(text, node) for node in ast.walk(ast.parse(text))
                    if isinstance(node, ast.FunctionDef) and node.name == function)
        expect(f'{source} {function}() looks into copied files with {uses[:-1]}, never whole',
               uses in body and '.read_bytes()' not in body and '.read_text()' not in body)
    text = (ROOT / 'tests/way-image/walk.py').read_text()
    expect('tests/way-image/walk.py: the key scan copies at most 256 MiB a file',
           'DISK_COPY = readback.Bounds(entries=200_000, depth=32, file_bytes=256 * 1024 ** 2' in text)


SLOW = """
import os, sys, time
sys.path.insert(0, sys.argv[1])
import readback
marker = sys.argv[2]
write = readback.write_all
def slow(fd, data, offset):
    write(fd, data, offset)
    open(marker, 'a').close()
    time.sleep(0.2)
readback.write_all = slow
if sys.argv[3] == 'save':
    with readback.Reader(sys.argv[4]) as image:
        try:
            image.save('/big', sys.argv[5])
        except readback.Refused as error:
            print('readback: refused:', error, file=sys.stderr)
            sys.exit(1)
else:
    sys.exit(readback.main(sys.argv[3:]))
"""


def stops():
    path = image('stops', {f'f{n}': os.urandom(64 * 1024) for n in range(40)} | {'big': os.urandom(8 * MIB)})
    for number, name in ((signal.SIGTERM, 'termination'), (signal.SIGHUP, 'hang-up'), (signal.SIGQUIT, 'quit'),
                         (signal.SIGINT, 'interrupt')):
        marker, out = SCRATCH / f'stop-{name}.marker', SCRATCH / f'stop-{name}.out'
        child = subprocess.Popen([sys.executable, '-I', '-c', SLOW, str(ROOT / 'tools'), str(marker),
                                  '--strict', str(path), str(out), '/', '.'],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(600):
            if marker.exists() or child.poll() is not None:
                break
            time.sleep(0.05)
        child.send_signal(number)
        _, errors = child.communicate(timeout=120)
        expect(f'{"an" if name[0] in "aeiou" else "a"} {name} signal during a read: one refusal line, no staging folder, no destination',
               child.returncode == 1 and errors.splitlines() == [f'readback: refused: stopped by signal {int(number)}']
               and left(out) == [], f'status {child.returncode}, {errors!r}, left {left(out)}')
    marker, target = SCRATCH / 'stop-save.marker', SCRATCH / 'stop-save.file'
    child = subprocess.Popen([sys.executable, '-I', '-c', SLOW, str(ROOT / 'tools'), str(marker), 'save',
                              str(path), str(target)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(600):
        if marker.exists() or child.poll() is not None:
            break
        time.sleep(0.05)
    seen = target.exists()
    child.send_signal(signal.SIGTERM)
    _, errors = child.communicate(timeout=120)
    expect('a save of one file is never written in place; a signal during it leaves nothing',
           not seen and child.returncode == 1 and 'stopped by signal' in errors and left(target) == [],
           f'in place {seen}, status {child.returncode}, {errors!r}, left {left(target)}')
    target.write_bytes(b'mine')
    with readback.Reader(path) as reader:
        try:
            reader.save('/big', target)
            expect('a save onto an existing file is refused and the file kept', False)
        except readback.Refused:
            expect('a save onto an existing file is refused and the file kept', target.read_bytes() == b'mine')
        whole = SCRATCH / 'saved-whole'
        reader.save('/big', whole)
        expect('a save of one file comes out whole, its staging gone', whole.stat().st_size == 8 * MIB and
               left(whole) == ['saved-whole'])


def modes():
    source = SCRATCH / 'open.src'
    path = image('open', {'d/f': b'f', 'd/e/g': b'g', 'x': b'x'})
    path.unlink()
    for item in (source / 'd', source / 'd/e', source / 'd/f', source / 'd/e/g', source / 'x'):
        os.chmod(item, 0o777)
    with open(path, 'wb') as stream:
        stream.truncate(16 * MIB)
    subprocess.run([*MKFS, '-d', str(source), str(path)], check=True, capture_output=True)
    out = SCRATCH / 'open.out'
    result = subprocess.run(['sh', '-c', 'umask 0; exec "$@"', 'sh', sys.executable, '-I', str(TOOL), '--strict',
                             str(path), str(out), '/d', 'one/two/d', '/x', 'x'], capture_output=True, text=True)
    writable = [str(item.relative_to(out)) for item in (out, *out.rglob('*')) if item.stat().st_mode & 0o022]
    expect('nothing is made group- or world-writable, whatever the image\'s modes and the umask',
           result.returncode == 0 and not writable and stat.S_IMODE((out / 'one/two/d/f').stat().st_mode) == 0o755,
           f'{result.stderr!r}, writable {writable}')
    result = run('--strict', path, '/', '/', '.')
    expect('the root of the host is no destination', result.returncode == 1 and
           result.stderr == 'readback: refused: the destination is the root of the host\n', result.stderr)


LATE = """
import os, sys, time
sys.path.insert(0, sys.argv[1])
import readback
marker, mode = sys.argv[2], sys.argv[3]
def slow(real):
    def call(*args, **kwargs):
        if mode == 'clean-up':
            open(marker, 'a').close()
            time.sleep(1)
            return real(*args, **kwargs)
        done = real(*args, **kwargs)
        open(marker, 'a').close()
        time.sleep(1)
        return done
    return call
if mode == 'clean-up':
    readback.remove = slow(readback.remove)
elif mode == 'move':
    os.rename = slow(os.rename)
else:
    os.link = slow(os.link)
if mode == 'save':
    with readback.Reader(sys.argv[4]) as image:
        image.save('/big', sys.argv[5])
    print('saved')
else:
    sys.exit(readback.main(sys.argv[4:]))
"""


def notes():
    path = image('notes', {'folder/f': b'x', 'big': os.urandom(2 * MIB), 'small': b's',
                           **{f'wide/{"n" * 60}{i}': b'' for i in range(200)}})
    with readback.Reader(path) as reader:
        try:
            reader.read('/folder', None)
            expect('the lookups\' read of a folder is refused', False)
        except readback.Refused as error:
            expect('the lookups\' read of a folder is refused', 'not a regular file' in str(error), str(error))
    with readback.Reader(path, 0, readback.Bounds(directory=4096)) as reader:
        node = reader.image.lookup('/wide')
        try:
            reader.image.read(node)
            expect('a folder past the folder bound is never read whole', False)
        except readback.Refused as error:
            expect('a folder past the folder bound is never read whole', 'folder bound' in str(error), str(error))

    def signalled(mode, *args):
        marker = SCRATCH / f'late-{mode}.marker'
        child = subprocess.Popen([sys.executable, '-I', '-c', LATE, str(ROOT / 'tools'), str(marker), mode, *map(str, args)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(600):
            if marker.exists() or child.poll() is not None:
                break
            time.sleep(0.05)
        child.send_signal(signal.SIGTERM)
        out, errors = child.communicate(timeout=120)
        return child.returncode, out, errors
    out = SCRATCH / 'late-clean-up.out'
    status, _, errors = signalled('clean-up', '--strict', '--bytes', str(MIB), path, out, '/', '.')
    expect('a first signal during the clean-up of another refusal: that refusal\'s line, no staging',
           status == 1 and errors.splitlines() == [f'readback: refused: the files pass the bound of {MIB} bytes in all']
           and left(out) == [], f'status {status}, {errors!r}, left {left(out)}')
    out = SCRATCH / 'late-move.out'
    status, said, errors = signalled('move', '--strict', path, out, '/', '.')
    expect('a signal once the final move has begun: the copy in place, said so, no staging',
           status == 0 and 'signal 15 came when the copy was being put in place' in said and not errors and
           (out / 'big').stat().st_size == 2 * MIB and left(out) == [out.name], f'status {status}, {said!r}, {errors!r}')
    target = SCRATCH / 'late-save.file'
    status, said, errors = signalled('save', path, target)
    expect('a signal once a save\'s link has begun: the file in place, no staging',
           status == 0 and said.strip() == 'saved' and target.stat().st_size == 2 * MIB and left(target) == [target.name],
           f'status {status}, {said!r}, {errors!r}, left {left(target)}')
    pipe = SCRATCH / 'a-pipe'
    os.mkfifo(pipe)
    for name, call in (('search', 'readback.search(sys.argv[2], rb"x", 1)'), ('small', 'readback.small(sys.argv[2], 10)')):
        try:
            result = subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); import readback\n'
                                     f'try:\n    {call}\nexcept readback.Refused as error:\n    print(error)',
                                     str(ROOT / 'tools'), str(pipe)], capture_output=True, text=True, timeout=20)
            expect(f'{name}() does not wait on a pipe', 'not a regular file' in result.stdout, result.stdout + result.stderr)
        except subprocess.TimeoutExpired:
            expect(f'{name}() does not wait on a pipe', False, 'it waited')
    # A save never removes a file it did not make: the staging name taken beforehand.
    taken = SCRATCH / '.readback-000000000000'
    taken.write_bytes(b'not the reader\'s')
    result = subprocess.run([sys.executable, '-I', '-c', 'import secrets, sys; sys.path.insert(0, sys.argv[1]); import readback\n'
                             'secrets.token_hex = lambda n: "0" * (2 * n)\n'
                             'with readback.Reader(sys.argv[2]) as image:\n'
                             '    try:\n        image.save("/small", sys.argv[3])\n'
                             '    except readback.Refused as error:\n        print(error)',
                             str(ROOT / 'tools'), str(path), str(SCRATCH / 'taken-save')], capture_output=True, text=True)
    expect('a save never removes a file it did not make', 'File exists' in result.stdout and
           taken.read_bytes() == b'not the reader\'s' and not (SCRATCH / 'taken-save').exists(), result.stdout + result.stderr)
    taken.unlink()
    # A save: a signal at any point of the staging file's making leaves no staging file (each
    # window as a stop raised where the handler would run).
    for window, patch in (
            ('as the staging file is opened', 'real = os.open\n'
             'def opened(*a, **k):\n    fd = real(*a, **k)\n'
             '    if str(a[0]).startswith(".readback-"): raise readback.Refused("stopped by signal 15")\n    return fd\n'
             'os.open = opened\n'),
            ('as the whole staging file is closed', 'real = os.close\nstate = []\n'
             'real_utime = os.utime\n'
             'def utime(*a, **k):\n    state.append(1)\n    return real_utime(*a, **k)\n'
             'def closed(fd):\n    real(fd)\n    if state and len(state) == 1:\n'
             '        state.append(2)\n        raise readback.Refused("stopped by signal 15")\n'
             'os.utime = utime\nos.close = closed\n'),
            ('during the clean-up of another refusal of the save', 'readback.write_all = lambda *a: '
             '(_ for _ in ()).throw(readback.Refused("a refusal of its own"))\nreal = os.unlink\nstate = []\n'
             'def unlinked(*a, **k):\n    if not state:\n        state.append(1)\n'
             '        raise readback.Refused("stopped by signal 15")\n    return real(*a, **k)\n'
             'os.unlink = unlinked\n')):
        target = SCRATCH / f'save-window-{len(window)}'
        code = ('import os, sys\nsys.path.insert(0, sys.argv[1])\nimport readback\n' + patch +
                'with readback.Reader(sys.argv[2]) as image:\n    try:\n        image.save("/big", sys.argv[3])\n'
                '    except readback.Refused as error:\n        print(error)\n')
        result = subprocess.run([sys.executable, '-I', '-c', code, str(ROOT / 'tools'), str(path), str(target)],
                                capture_output=True, text=True)
        expect(f'a save stopped {window}: no staging file left', not [x for x in left(target) if x.startswith('.readback-')]
               and result.returncode == 0, result.stdout + result.stderr + str(left(target)))
    # The disarm calls themselves: a stop handled as the clean-up's disarm starts.
    patch = ('real = readback.Stop.disarm\n'
             'def disarm(self):\n    if self.armed:\n        self.signalled(15, None)\n    real(self)\n'
             'readback.Stop.disarm = disarm\n')
    out = SCRATCH / 'disarm.out'
    code = ('import signal, sys\nsys.path.insert(0, sys.argv[1])\nimport readback\n' + patch +
            'status = readback.main(sys.argv[2:])\n'
            'print("handlers", signal.getsignal(signal.SIGTERM) is signal.SIG_DFL)\nsys.exit(status)\n')
    result = subprocess.run([sys.executable, '-I', '-c', code, str(ROOT / 'tools'), '--strict', '--bytes', str(MIB),
                             str(path), str(out), '/', '.'], capture_output=True, text=True)
    expect('a stop handled as the clean-up\'s disarm starts: the refusal\'s own line, no staging',
           result.returncode == 1 and result.stderr == f'readback: refused: the files pass the bound of {MIB} bytes in all\n'
           and left(out) == [], result.stdout + result.stderr + str(left(out)))
    result = subprocess.run([sys.executable, '-I', '-c', code, str(ROOT / 'tools'), '--strict', str(path), '/', '/', '.'],
                            capture_output=True, text=True)
    expect('a stop handled as the handlers are put back: they are put back',
           result.returncode == 1 and 'handlers True' in result.stdout, result.stdout + result.stderr)
    torn = image('torn', {'f': b'x', 'pointer': ('link', '/nowhere')})
    put(torn, 1024 + 0x60, struct.pack('<I', struct.unpack_from('<I', torn.read_bytes(), 1024 + 0x60)[0] | 0x4))
    refused('a refusal of a disk whose journal was not finished says so', torn, '--strict',
            reason='is a link, not a regular file or a folder; the journal was not finished')
    replay = image('unfinished', {'f': b'x'})
    put(replay, 1024 + 0x60, struct.pack('<I', struct.unpack_from('<I', replay.read_bytes(), 1024 + 0x60)[0] | 0x4))
    result = run('--strict', replay, SCRATCH / 'unfinished.out', '/', '.')
    expect('an unfinished journal is said in the summary line', result.returncode == 0 and
           'the journal was not finished: read as it stands, without replay' in result.stdout, result.stdout + result.stderr)
    clean = run('--strict', path, SCRATCH / 'finished.out', '/', '.')
    expect('  and a finished one is not', clean.returncode == 0 and 'journal' not in clean.stdout, clean.stdout)
    expect('the walk passes the key\'s length in bytes',
           'readback.search(path, needle, len(key.encode()))' in (ROOT / 'tests/way-image/walk.py').read_text())
    page = ' '.join((ROOT / 'docs/preview-recovery.md').read_text().split())
    for words, what in (('an entry names the freed inode', 'what a tester sees when an unfinished journal refuses the copy'),
                        ('keeps them: it takes on the host only what was written', 'that holes are kept'),
                        ('Owners, set-id and sticky bits are not kept', 'that sticky bits are not kept')):
        expect(f'the recovery page says {what}', words in page)


STAND_IN = """#!/usr/bin/env python3
import os, sys, time
how = os.environ['WL_TEST_JOURNAL']
args = sys.argv[1:]
if how == 'slow':
    time.sleep(600)
if how == 'flood' and '_TRANSPORT=kernel' in args:
    while True:
        sys.stdout.write('x' * 65536)
if how == 'memory':
    hold = bytearray(1024 ** 3)
if how == 'flood-then-0' and '_TRANSPORT=kernel' in args:
    # Writes whole lines until a write fails, then ends with status 0.
    try:
        while True:
            sys.stdout.write('{"PRIORITY":"6","MESSAGE":"x","_SOURCE_MONOTONIC_TIMESTAMP":"0"}\\n' * 512)
            sys.stdout.flush()
    except OSError:
        os._exit(0)
if how == 'killed':
    os.kill(os.getpid(), 9)
if os.environ.get('WL_TEST_LIMITS'):
    with open('/proc/self/limits') as limits, open(os.environ['WL_TEST_LIMITS'], 'a') as out:
        out.write(''.join(line for line in limits if line.startswith('Max core file size')))
if '_TRANSPORT=driver' in args:
    print('Journal started')
    print('Journal stopped')
else:
    print('{"PRIORITY":"6","MESSAGE":"Linux version 7.3.4-way+","_SOURCE_MONOTONIC_TIMESTAMP":"0"}')
"""


def journal_tools():
    machine = '0123456789abcdef0123456789abcdef'
    partition = image('journal-tools', {f'var/log/journal/{machine}/system.journal': b'LPKSHHRH'})
    disk = fixtures.disk(SCRATCH / 'journal-tools.qcow2', [('esp', fixtures.fat_image(SCRATCH / 'journal-tools.esp', {
        'EFI/BOOT/BOOTX64.EFI': b'x'})), ('root', partition)])
    bin_dir = SCRATCH / 'stand-ins'
    bin_dir.mkdir()
    (bin_dir / 'journalctl').write_text(STAND_IN)
    (bin_dir / 'sfdisk').write_text('#!/bin/sh\necho called >> "$WL_TEST_CALLS"\nexit 1\n')
    for name in ('journalctl', 'sfdisk'):
        (bin_dir / name).chmod(0o755)
    calls = SCRATCH / 'partition-tool-calls'

    def read(how, target, **bounds):
        env = {**os.environ, 'PATH': f'{bin_dir}:{os.environ["PATH"]}', 'WL_TEST_JOURNAL': how,
               'WL_TEST_CALLS': str(calls), **bounds}
        return subprocess.run(['sh', str(ROOT / 'tools/boot-journal.sh'), str(target), str(SCRATCH / f'jt-{how}.export')],
                              capture_output=True, text=True, env=env, timeout=120)
    result = read('plain', disk)
    export = SCRATCH / 'jt-plain.export'
    expect('boot-journal: the records of a journal within its bounds are read', result.returncode == 0 and
           export.read_text().splitlines()[-1] == 'WAY-JOURNAL-END status=0 missed=0 total=1 stopped=1' and
           not calls.exists(), result.stderr)
    started = time.monotonic()
    result = read('slow', disk, WL_BOOT_JOURNAL_SECONDS='3')
    expect('boot-journal: a query past its time bound fails the read in one line',
           result.returncode == 1 and time.monotonic() - started < 60 and result.stderr.splitlines() == [
               f'boot-journal: the kernel\'s records of {disk} were not read: it passed its time bound of 3 seconds'],
           result.stderr)
    result = read('flood', disk, WL_BOOT_JOURNAL_OUTPUT_BLOCKS='64')
    expect('boot-journal: a query past its output bound fails the read in one line, nothing past the bound kept',
           result.returncode == 1 and result.stderr.splitlines()[-1:] == [
               f'boot-journal: the kernel\'s records of {disk} were not read: it passed its output bound of 32768 bytes']
           and len(result.stderr.splitlines()) == 1, result.stderr)
    result = read('memory', disk, WL_BOOT_JOURNAL_MEMORY_KIB='262144')
    expect('boot-journal: a query past its memory bound fails the read in one line that names the bound',
           result.returncode == 1 and len(result.stderr.splitlines()) == 1 and
           'were not read: it ran out of memory within its bound of 262144 KiB' in result.stderr, result.stderr)
    result = read('flood-then-0', disk, WL_BOOT_JOURNAL_OUTPUT_BLOCKS='64')
    expect('boot-journal: a query that reaches its output bound and ends with status 0 still fails the read',
           result.returncode == 1 and result.stderr.splitlines() == [
               f'boot-journal: the kernel\'s records of {disk} were not read: it passed its output bound of 32768 bytes'],
           result.stderr)
    result = read('killed', disk)
    expect('boot-journal: a query killed before its time bound is not said to have passed it',
           result.returncode == 1 and 'were not read: it ended with status 137' in result.stderr and
           'time bound' not in result.stderr, result.stderr)
    limits = SCRATCH / 'jt-limits'
    result = read('plain', disk, WL_TEST_LIMITS=str(limits))
    found = limits.read_text().split() if limits.exists() else []
    expect('boot-journal: its journal queries run with a core limit of exactly 1 byte, soft and hard',
           result.returncode == 0 and found[:2] == ['Max', 'core'] and found[4:7] == ['1', '1', 'bytes']
           and len(limits.read_text().splitlines()) == 2, limits.read_text() if limits.exists() else result.stderr)
    (bin_dir / 'prlimit').write_text('#!/bin/sh\nexit 1\n')
    (bin_dir / 'prlimit').chmod(0o755)
    result = read('plain', disk)
    expect('boot-journal: when the core limit cannot be set, nothing is read',
           result.returncode == 1 and result.stderr.splitlines() == [
               'boot-journal: the core limit of 1 byte could not be set: nothing is read'], result.stderr)
    (bin_dir / 'prlimit').unlink()
    started = time.monotonic()
    result = read('slow', disk, WL_BOOT_JOURNAL_SECONDS='60', WL_BOOT_JOURNAL_WHOLE_SECONDS='3')
    expect('boot-journal: the whole read is held to its own time bound, in one line, its folder removed',
           result.returncode == 1 and time.monotonic() - started < 30 and result.stderr.splitlines() == [
               f'boot-journal: the read of {disk} passed its time bound of 3 seconds'] and
           not list(SCRATCH.glob('boot-journal.*')), result.stderr)
    # ... and the same under GNU's timeout, which ends the run's whole process group (the shell
    # inside then says "Terminated"; uutils' timeout does not): this machine's own when it is
    # GNU's, else its gnu-prefixed copy.
    machine = subprocess.run(['timeout', '--version'], capture_output=True, text=True).stdout
    gnu = shutil.which('gnutimeout') or (shutil.which('timeout') if 'GNU coreutils' in machine else None)
    if gnu:
        gnu_dir = SCRATCH / 'gnu-timeout'
        gnu_dir.mkdir()
        (gnu_dir / 'timeout').symlink_to(gnu)
        started = time.monotonic()
        result = read('slow', disk, WL_BOOT_JOURNAL_SECONDS='60', WL_BOOT_JOURNAL_WHOLE_SECONDS='3',
                      PATH=f'{gnu_dir}:{bin_dir}:{os.environ["PATH"]}')
        expect("boot-journal: under GNU's timeout the whole read's bound is the same one line, its folder removed",
               result.returncode == 1 and time.monotonic() - started < 30 and result.stderr.splitlines() == [
                   f'boot-journal: the read of {disk} passed its time bound of 3 seconds'] and
               not list(SCRATCH.glob('boot-journal.*')), result.stderr)
    else:
        print("readback-test: note: no GNU timeout on this machine; the bound's case under it is not run")
    # Within the bound, the run's own error lines reach the caller as before.
    result = read('killed', disk)
    expect('boot-journal: within the whole bound a failing query still says why, in its own line',
           result.returncode == 1 and 'were not read: it ended with status 137' in result.stderr and
           not list(SCRATCH.glob('boot-journal.*')), result.stderr)
    # Partitions: at most 16 tried; the first that holds /var/log/journal is the one.
    empty = image('jt-empty', {'var/log/journal': 'dir', 'etc/x': b'x'})
    first = fixtures.disk(SCRATCH / 'jt-first.qcow2', [('root', empty), ('root', partition)])
    result = read('plain', first)
    expect('boot-journal: the first partition that holds /var/log/journal is the one',
           result.returncode == 1 and result.stderr.splitlines() == [
               f'boot-journal: no journal on {first} (its /var/log/journal holds no journal file)'], result.stderr)
    fillers = []
    for n in range(17):
        filler = SCRATCH / f'jt-filler-{n}'
        filler.write_bytes(bytes(fixtures.MIB))
        fillers.append(('other', filler))
    many = fixtures.disk(SCRATCH / 'jt-many.qcow2', fillers + [('root', partition)])
    result = read('plain', many)
    expect('boot-journal: at most 16 partitions are tried',
           result.returncode == 1 and result.stderr.splitlines() == [
               f'boot-journal: no journal on {many} (/var/log/journal on none of its first 16 partitions)'], result.stderr)
    plain = SCRATCH / 'no-table.raw'
    shutil.copyfile(partition, plain)
    subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(plain), str(SCRATCH / 'no-table.qcow2')], check=True)
    result = read('plain', SCRATCH / 'no-table.qcow2')
    expect('boot-journal: a disk without a GUID partition table fails in one line, no other partition tool runs',
           result.returncode == 1 and result.stderr.splitlines() == [
               f'boot-journal: the partitions of {SCRATCH / "no-table.qcow2"} were not read: refused: disk.raw: no GPT']
           and not calls.exists(), result.stderr)
    listed = subprocess.run([sys.executable, '-I', str(TOOL), '--partitions', str(plain)], capture_output=True, text=True)
    expect('readback.py --partitions refuses a disk without a GUID partition table, in one line',
           listed.returncode == 1 and listed.stderr == 'readback: refused: no-table.raw: no GPT\n', listed.stderr)


def configurations():
    """image() makes the same file system whatever mke2fs configuration the machine has: Debian's
    /etc/mke2fs.conf (1 KiB blocks for a file system this small), this machine's, none at all."""
    work = SCRATCH / 'configurations'
    work.mkdir()
    made = {}
    for what, conf in mke2fs_configs.hostile_configs(work):
        with environment(MKE2FS_CONFIG=str(conf)):
            made[what] = mke2fs_configs.geometry(image(f'conf-{len(made)}', {'a': b'x' * 1000, 'b': b'y' * 1000}))
    first = next(iter(made.values()))
    expect('image() makes the same file system under every mke2fs configuration',
           all(one == first for one in made.values()), repr(made))
    expect('image() makes 4 KiB blocks, as the bounds are written for', first['block size'] == 4096, repr(first))


@contextlib.contextmanager
def environment(**values):
    """os.environ with the given values for a with block."""
    saved = {name: os.environ.get(name) for name in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    SCRATCH.mkdir(parents=True)
    for part in (configurations, names, kinds, bounds, crafted, line, honest, usage, journal, inodes, memory, stops, modes, notes,
                 journal_tools):
        try:
            part()
        except Exception as error:  # pylint: disable=broad-except
            expect(f'{part.__name__}: ran to its end', False, f'{type(error).__name__}: {error}')
    shutil.rmtree(SCRATCH, ignore_errors=True)
    print(f'readback-test: {"PASS" if not wrong else "FAIL"} ({cases} cases, {wrong} wrong)')
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
