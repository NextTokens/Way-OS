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
  3. bounds: entries, depth, bytes of one file, bytes in all, one folder, metadata, seconds,
     path length; a file larger than the file system; a file with holes keeps them; a file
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
     with the reader's line; a disk without one says so.

Usage: python3 tests/way-tools/readback_test.py   (WL_TOOLS_TEST_SCRATCH for the scratch)
"""
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools/readback.py'
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'readback'
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'tests/way-release'))
import readback  # noqa: E402
import ext4  # noqa: E402
import fixtures  # noqa: E402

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
    subprocess.run(['mkfs.ext4', '-q', '-F', '-E', 'root_owner=0:0', '-d', str(source), str(partition)],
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
    refused('a folder larger than --directory is refused', two, '--strict', '--directory', '4095', reason='4095')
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
    refused('a folder that leads back to the root is refused', back, '--strict', reason='second name')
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
    path = image('line2', {'f': b'x', 'linkAAAA': ('link', '/nowhere')})
    rename(path, b'linkAAAA', b'x\ny\tz')
    result = run('--strict', path, SCRATCH / 'line2.out', '/', '.')
    expect('  a refusal for a kind holds no name either', result.returncode == 1 and
           len(result.stderr.splitlines()) == 1 and 'x' not in result.stderr.split(': ', 2)[2].replace('regular', ''),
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
    expect('  a file keeps its permission bits', stat.S_IMODE((out / 'deep/a/b/c/d').stat().st_mode) ==
           stat.S_IMODE((SCRATCH / 'honest.src/deep/a/b/c/d').stat().st_mode))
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
            ('journal-none', {'etc/hostname': b'none\n'}, 'boot-journal: no journal on {disk} ')):
        partition = image(name, spec)
        disk = fixtures.disk(SCRATCH / f'{name}.qcow2', [('esp', fixtures.fat_image(SCRATCH / f'{name}.esp', {
            'EFI/BOOT/BOOTX64.EFI': b'x'})), ('root', partition)])
        result = subprocess.run(['sh', str(ROOT / 'tools/boot-journal.sh'), str(disk), str(SCRATCH / f'{name}.export')],
                                capture_output=True, text=True)
        lines = result.stderr.splitlines()
        expect(f'boot-journal: {"a journal folder holding a link" if "link" in name else "a disk without a journal"}'
               ' fails the read, in one line', result.returncode == 1 and len(lines) == 1 and
               lines[0].startswith(want.format(disk=disk)) and not (SCRATCH / f'{name}.export').exists() and
               not list(SCRATCH.glob('boot-journal.*')), result.stderr)


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    SCRATCH.mkdir(parents=True)
    for part in (names, kinds, bounds, crafted, line, honest, usage, journal):
        try:
            part()
        except Exception as error:  # pylint: disable=broad-except
            expect(f'{part.__name__}: ran to its end', False, f'{type(error).__name__}: {error}')
    shutil.rmtree(SCRATCH, ignore_errors=True)
    print(f'readback-test: {"PASS" if not wrong else "FAIL"} ({cases} cases, {wrong} wrong)')
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())
