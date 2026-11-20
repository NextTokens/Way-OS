#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copy folders and files out of an ext4 file system that a guest wrote, within fixed bounds.

The host reads back disks that guests wrote: the instance runner's results disk, the journal of
an installed system after its power-off, a preview machine's /home. What such a file system says
is the guest's word, so it is read by this program alone, with tools/release/ext4.py (nothing is
mounted and no file-system tool is run on it), and what is copied is held to this:

- Names: one component each, never empty, `.` or `..`, no `/`, no NUL, valid UTF-8 without a
  control character, no two alike in one folder; the path below the destination at most
  --path bytes.
- Inodes: an entry must name an inode in use (with links and no deletion time) past the
  reserved ones (the root among them), never one flagged as compressed, and never a folder met
  before: not the root, not a folder on the way down to a source, not one under a second name.
- Kinds and sizes come from the inode, and the folder entry's type must agree with it.
  --strict refuses anything but regular files and folders; --skip-special neither creates nor
  follows links, pipes, sockets and devices, and says how many it left out. A folder met under a
  second name is refused.
- Bounds, checked while reading and before a byte is written: entries (every name met), depth,
  bytes of one file, bytes in all, bytes of one folder, metadata read, seconds, path length. A
  file's size counts whole against the byte bounds before any of it is written; then its written
  parts are copied in pieces of at most 1 MiB, each checked again, and its holes stay holes. The
  same inode under several names is copied once per name, and each name counts its whole size.
- Everything is made in a new staging folder beside the destination, relative to open folder
  descriptors, with exclusive creation that follows no link; only a tree read to its end is moved
  into place. On a refusal nothing of it is left, and one line says why, made of this program's
  words and numbers only (never a name from the image).
- Memory: one folder's bytes at a time (a folder is read to its end before a folder in it is
  entered), the names of the folders still to enter, and one piece of a file.
- Modes: the inode's permission bits with the owner's read and write (and search, for a folder)
  added and group and world write removed: nothing is made group- or world-writable on the host,
  whatever the image says. Set-id and sticky bits and owners are not kept. Access and
  modification times (seconds) are kept.
- A termination, hang-up, quit or interrupt signal ends the read as a refusal, and the staging
  folder is removed; a signal that comes during that clean-up, or once the final move has begun,
  is noted and the clean-up finishes: a copy that was put in place is reported as done, with the
  signal named. On the command line the program then ends; a caller that runs the reader
  in-process gets the signal only as extract()'s `late` (Reader.save() returns it) and must stop
  on it itself. A stop that no handler sees (SIGKILL, a power loss) can leave the staging folder
  behind, beside the destination and named .readback-<hex>, never in the destination.
- A journal that was not written out is not replayed: the file system is read as it stands, and
  the summary line says so.
- Files that were copied are read back by callers in pieces (search(), small()), never whole.

  readback.py [--offset BYTES] (--strict | --skip-special) [--into-empty] [bounds]
              IMAGE DESTINATION SOURCE TARGET [SOURCE TARGET ...]

  readback.py --partitions IMAGE
              the byte offset of each partition of IMAGE's GUID partition table, one a line

SOURCE is an absolute path in the file system; TARGET a relative path below DESTINATION, or `.`
for DESTINATION itself (one folder alone). DESTINATION must not exist, or with --into-empty be an
empty folder (not a link). The byte bounds default to the file system's size. Exit status: 0
copied (one line on standard output says what), 1 refused, 2 usage, 3 nothing to read (no ext4
file system at the offset, or a SOURCE that is not there).
"""
import argparse
import contextlib
import os
import re
import secrets
import signal
import stat
import threading
import uuid
import zlib
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'release'))
import ext4  # noqa: E402  pylint: disable=wrong-import-position

PIECE = 1024 * 1024
FOLDER = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
NEW_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
KINDS = {stat.S_IFREG: 'file', stat.S_IFDIR: 'folder', stat.S_IFLNK: 'link', stat.S_IFIFO: 'pipe',
         stat.S_IFSOCK: 'socket', stat.S_IFCHR: 'device', stat.S_IFBLK: 'device'}


class Refused(Exception):
    """The read is refused; the text is this program's own words and numbers."""


class Absent(Refused):
    """Nothing to read: no ext4 file system there, or the path asked for is not in it."""


COMPRESSED_FL = 0x4
FIRST_INODE = 11
STOPPING = (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGINT)


class Stop:
    """Whether a stop signal still ends the read. Disarmed at the start of every clean-up and
    right before the final move: a signal that comes then is noted (`late`), not raised, so the
    clean-up runs to its end and a completed move is reported as done."""

    def __init__(self):
        self.armed, self.late = True, None

    def disarm(self):
        self.armed = False

    def signalled(self, number, _):
        if not self.armed:
            if self.late is None:
                self.late = number
            return
        self.armed = False
        raise Refused(f'stopped by signal {number}')


@contextlib.contextmanager
def stoppable():
    """While a read runs, a termination, hang-up, quit or interrupt signal raises Refused, so that
    every finally clause (the staging folder's removal among them) runs; a signal after the first,
    or during a clean-up, or after the final move has begun, is only noted. Only in the main
    thread, where Python delivers signals; elsewhere the Stop is never armed."""
    stop = Stop()
    if threading.current_thread() is not threading.main_thread():
        stop.disarm()
        yield stop
        return
    before = {number: signal.signal(number, stop.signalled) for number in STOPPING}
    try:
        yield stop
    finally:
        # A signal handled at the very start of the call raises once; it is caught here, inline (a
        # helper function would let it out at its own start), and Stop is disarmed by then.
        try:
            stop.disarm()
        except Refused:
            pass
        for number, handler in before.items():
            signal.signal(number, handler)


class Bounds:
    """What one read may take. None for a byte bound: the file system's size."""
    def __init__(self, entries=100_000, depth=32, file_bytes=None, total_bytes=None,
                 directory=4 * 1024 ** 2, metadata=256 * 1024 ** 2, seconds=600, path=1024):
        self.entries, self.depth, self.file_bytes, self.total_bytes = entries, depth, file_bytes, total_bytes
        self.directory, self.metadata, self.seconds, self.path = directory, metadata, seconds, path


class Image(ext4.Ext4):
    """tools/release/ext4.py with every read of a structure counted against the metadata bound,
    the data of files read apart (counted against the byte bounds), and the inode's times kept."""

    def __init__(self, path, offset, bounds):
        self.bounds, self.metadata = bounds, 0
        try:
            super().__init__(path, seconds=bounds.seconds, offset=offset, recovering=True)
        except ext4.Unsupported as error:
            if str(error) == 'not an ext4 filesystem':
                raise Absent('no ext4 file system at the offset') from None
            raise
        size = self.blocks * self.block_size
        self.file_bytes = size if bounds.file_bytes is None else bounds.file_bytes
        self.total_bytes = size if bounds.total_bytes is None else bounds.total_bytes
        # ext4.py's own budget, as a second wall: no more than both bounds together.
        self.allowed = self.fetched + bounds.metadata + self.total_bytes
        self.charged = 0
        self.entries_met = 0
        # The first inode that is not reserved (the superblock's, never below ext4's own 11).
        block = self.at(1024, 1024)
        # A journal that was not written out (the file system was not unmounted or frozen): the
        # structures are read as they stand, without replay, and the read says so.
        self.unfinished = bool(struct.unpack_from('<I', block, 0x60)[0] & ext4.RECOVER)
        revision, = struct.unpack_from('<I', block, 0x4c)
        self.first_inode = max(FIRST_INODE, struct.unpack_from('<I', block, 0x54)[0] if revision else 0)
        self.ancestors = set()

    def at(self, offset, size):
        self.metadata += size
        if self.metadata > self.bounds.metadata:
            raise Refused(f'the metadata read passes its bound of {self.bounds.metadata} bytes')
        return super().at(offset, size)

    def data(self, offset, size):
        return ext4.Ext4.at(self, offset, size)

    def inode(self, number):
        if not 1 <= number <= self.inodes:
            raise Refused(f'inode number {number} lies outside the file system')
        group, index = divmod(number - 1, self.per_group)
        raw = self.at(self.tables[group] * self.block_size + index * self.inode_size, self.inode_size)
        node = ext4.Inode(number, raw)
        node.atime, = struct.unpack_from('<I', raw, 8)
        node.mtime, = struct.unpack_from('<I', raw, 16)
        node.dtime, = struct.unpack_from('<I', raw, 20)
        return node

    def entry_inode(self, number, kind):
        """The inode a folder entry names, held to what an entry may name."""
        if number < self.first_inode:
            raise Refused(f'an entry names the reserved inode {number}')
        node = self.inode(number)
        if not node.links or node.dtime:
            raise Refused(f'an entry names the freed inode {number}')
        if stat.S_IFMT(node.mode) != kind:
            raise Refused(f'the entry type of inode {number} disagrees with the inode')
        if node.flags & COMPRESSED_FL:
            raise Refused(f'inode {number} is flagged as compressed')
        return node

    def tick(self):
        if time.monotonic() > self.deadline:
            raise Refused(f'the read passes its bound of {self.bounds.seconds} seconds')

    def folder_entries(self, node):
        """ext4.py's entries of a folder, once its size is held to the folder bound."""
        if not stat.S_ISDIR(node.mode):
            raise Refused(f'inode {node.number} is not a folder')
        if node.size > self.bounds.directory:
            raise Refused(f'folder inode {node.number} passes the folder bound of {self.bounds.directory} bytes')
        if node.flags & COMPRESSED_FL:
            raise Refused(f'inode {node.number} is flagged as compressed')
        return self.entries(node)

    def children(self, node):
        """(name bytes, inode) of each entry of a folder, checked; . and .. are left out."""
        for number, kind, name in self.folder_entries(node):
            self.tick()
            self.entries_met += 1
            if self.entries_met > self.bounds.entries:
                raise Refused(f'the read passes its bound of {self.bounds.entries} entries')
            raw = name.encode('utf-8', 'surrogateescape')
            try:
                text = raw.decode('utf-8')
            except UnicodeDecodeError:
                raise Refused(f'a name in folder inode {node.number} is not UTF-8') from None
            if not raw or raw in (b'.', b'..') or '/' in text or \
                    any(ord(c) < 32 or 127 <= ord(c) < 160 for c in text):
                raise Refused(f'a name in folder inode {node.number} is not a plain single component')
            yield raw, self.entry_inode(number, kind)

    def lookup(self, path):
        """The inode at an absolute path; no link is followed. Only the entry named is read."""
        parts = path.split('/')
        if parts[0] or any(part in ('.', '..') for part in parts):
            raise Refused('a source is not an absolute path of plain components')
        node = self.inode(2)
        on_the_way = []
        for part in filter(None, parts):
            if not stat.S_ISDIR(node.mode):
                raise Absent('a source is not in the file system')
            on_the_way.append(node.number)
            for number, kind, name in self.folder_entries(node):
                self.tick()
                if name == part:
                    node = self.entry_inode(number, kind)
                    if node.number in on_the_way:
                        raise Refused(f'folder inode {number} is met under a second name')
                    break
            else:
                raise Absent('a source is not in the file system')
        # The folders on the way down: a copy below them must never enter them again.
        self.ancestors.update(on_the_way)
        return node

    def charge(self, node, limit=None):
        """Hold a regular file to every bound before anything of it is read, allocated or
        written; its size is then charged whole."""
        size = node.size
        if not stat.S_ISREG(node.mode):
            raise Refused(f'inode {node.number} is not a regular file')
        if limit is not None and size > limit:
            raise Refused(f'file inode {node.number} passes the bound of {limit} bytes')
        if size > self.file_bytes:
            raise Refused(f'file inode {node.number} passes the file bound of {self.file_bytes} bytes')
        if self.charged + size > self.total_bytes:
            raise Refused(f'the files pass the bound of {self.total_bytes} bytes in all')
        if node.flags & ext4.ENCRYPT_FL:
            raise Refused(f'file inode {node.number} is encrypted')
        if node.flags & COMPRESSED_FL:
            raise Refused(f'inode {node.number} is flagged as compressed')
        if node.flags & ext4.INLINE_FL and size > 60:
            raise Refused(f'file inode {node.number} keeps inline data in an attribute')
        self.charged += size

    def runs(self, node, limit=None):
        """(offset in the file, bytes) pieces of a regular file's written parts, in order; the
        file is charged (charge()) when this is called, before the first piece is asked for."""
        self.charge(node, limit)
        return self.pieces(node)

    def pieces(self, node):
        size = node.size
        if node.flags & ext4.INLINE_FL:
            if size:
                yield 0, node.block[:size]
            return
        needed = -(-size // self.block_size)
        walk = self.extents if node.flags & ext4.EXTENTS_FL else self.mapped
        written = 0
        for first, count, where in walk(node.block, needed):
            self.tick()
            if where is None:
                continue
            if not 0 < where <= self.blocks - count:
                raise Refused(f'an extent of inode {node.number} lies outside the file system')
            start = first * self.block_size
            length = min(count * self.block_size, size - start)
            done = 0
            while done < length:
                piece = min(PIECE, length - done)
                written += piece
                if written > size:
                    raise Refused(f'file inode {node.number} maps more than its size')
                yield start + done, self.data(where * self.block_size + done, piece)
                done += piece

    def read(self, node, limit=None):
        """The bytes of a regular file, refused past `limit`; a folder (ext4.py's own reads of
        entries) is held to the folder bound and refused when flagged as compressed first."""
        if stat.S_ISDIR(node.mode):
            if node.size > self.bounds.directory:
                raise Refused(f'folder inode {node.number} passes the folder bound of {self.bounds.directory} bytes')
            if node.flags & COMPRESSED_FL:
                raise Refused(f'inode {node.number} is flagged as compressed')
            return super().read(node, limit)
        pieces = self.runs(node, limit)
        data = bytearray(node.size)
        for offset, piece in pieces:
            data[offset:offset + len(piece)] = piece
        return bytes(data)


class guarded:
    """Errors of the reader and of the host as Refused, in words that hold no name from the image."""

    def __enter__(self):
        return self

    def __exit__(self, kind, error, _):
        if kind is None or issubclass(kind, Refused) or not issubclass(kind, Exception):
            return False
        if issubclass(kind, ext4.Unsupported):
            raise Refused(one_line(error)) from None
        if issubclass(kind, OSError):
            # Never the file name: it may be one from the image.
            raise Refused('host error: ' + (os.strerror(error.errno) if error.errno else 'unknown')) from None
        raise Refused(f'internal error ({kind.__name__})') from None


def one_line(text):
    return ' '.join(str(text).split())[:300]


def write_all(fd, data, offset):
    view = memoryview(data)
    while view:
        done = os.pwrite(fd, view, offset)
        view, offset = view[done:], offset + done


def remove(fd, name):
    """Remove what this program made under a folder descriptor; no link is followed."""
    try:
        mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(mode):
        os.unlink(name, dir_fd=fd)
        return
    inner = os.open(name, FOLDER, dir_fd=fd)
    try:
        for child in os.listdir(inner):
            remove(inner, child)
    finally:
        os.close(inner)
    os.rmdir(name, dir_fd=fd)


class Copy:
    """One read: sources of one image into one new destination."""

    def __init__(self, image, strict):
        self.image, self.strict = image, strict
        self.files = self.folders = self.skipped = 0
        self.seen = set()

    def file(self, node, folder, name):
        pieces = self.image.runs(node)
        fd = os.open(name, NEW_FILE, 0o600, dir_fd=folder)
        try:
            for offset, piece in pieces:
                write_all(fd, piece, offset)
            os.ftruncate(fd, node.size)
            if os.fstat(fd).st_size != node.size:
                raise Refused(f'file inode {node.number} did not come out at its size')
            os.fchmod(fd, node.mode & 0o755 | 0o600)
            os.utime(fd, (node.atime, node.mtime))
        except BaseException:
            os.close(fd)
            fd = None
            os.unlink(name, dir_fd=folder)
            raise
        finally:
            if fd is not None:
                os.close(fd)
        self.files += 1

    def enter(self, node):
        if node.number in self.seen:
            raise Refused(f'folder inode {node.number} is met under a second name')
        self.seen.add(node.number)

    def folder(self, node, fd, length, depth):
        """Copy a folder's entries into the open host folder `fd`; `length` is the path's length
        below the destination so far, `depth` the folders above. The folder is read to its end
        before any folder in it is entered, so one folder's bytes are held at a time."""
        inside = []
        for raw, child in self.image.children(node):
            name = os.fsdecode(raw)
            below = length + bool(length) + len(raw)
            if below > self.image.bounds.path:
                raise Refused(f'a path passes the bound of {self.image.bounds.path} bytes')
            if stat.S_ISREG(child.mode):
                self.file(child, fd, name)
            elif stat.S_ISDIR(child.mode):
                if depth + 1 > self.image.bounds.depth:
                    raise Refused(f'the folders pass the bound of {self.image.bounds.depth} deep')
                self.enter(child)
                os.mkdir(name, 0o700, dir_fd=fd)
                inside.append((name, child.number, below))
            elif self.strict:
                raise Refused(f'inode {child.number} is a {KINDS.get(stat.S_IFMT(child.mode), "special file")}, '
                              'not a regular file or a folder')
            else:
                self.skipped += 1
        for name, number, below in inside:
            child = self.image.inode(number)
            inner = os.open(name, FOLDER, dir_fd=fd)
            try:
                self.folder(child, inner, below, depth + 1)
                self.finish(child, inner)
            finally:
                os.close(inner)
            self.folders += 1

    @staticmethod
    def finish(node, fd):
        os.fchmod(fd, node.mode & 0o755 | 0o700)
        os.utime(fd, (node.atime, node.mtime))


def plain_target(target):
    parts = target.split('/')
    if target == '.':
        return []
    if target.startswith('/') or any(part in ('', '.', '..') for part in parts):
        raise Refused('a target is not a relative path of plain components')
    return parts


def extract(image_path, destination, takes, strict, bounds=None, offset=0, into_empty=False):
    """Copy each (source, target) of `takes` into the new folder `destination`; a summary dict.
    Raises Refused (or Absent) with nothing left in `destination` (its line ends with "; the
    journal was not finished" when the file system's journal was not written out). In the
    summary, `unfinished` says the same of a read that succeeded, and `late` is the number of a
    stop signal that came once the final move had begun (the copy is then in place): a caller
    that runs in-process gets the signal only there and must act on it (stop)."""
    notes = {}
    try:
        with guarded(), stoppable() as stop:
            return extracted(image_path, destination, takes, strict, bounds or Bounds(), offset, into_empty,
                             stop, notes)
    except Refused as error:
        if notes.get('unfinished'):
            raise type(error)(f'{error}; the journal was not finished') from None
        raise


def extracted(image_path, destination, takes, strict, bounds, offset, into_empty, stop, notes):
    image_path = os.path.abspath(image_path)
    if not stat.S_ISREG(os.stat(image_path, follow_symlinks=False).st_mode):
        raise Refused('the image is not a regular file')
    destination = os.path.abspath(destination)
    parent_path, leaf = os.path.split(destination)
    if not leaf:
        raise Refused('the destination is the root of the host')
    targets = [plain_target(target) for _, target in takes]
    if not takes or ([] in targets and len(takes) > 1):
        raise Refused('`.` as a target stands alone')
    image = Image(image_path, offset, bounds)
    notes['unfinished'] = image.unfinished
    try:
        parent = os.open(parent_path, FOLDER)
    except BaseException:
        image.close()
        raise
    staging = '.readback-' + secrets.token_hex(6)
    made = False
    try:
        try:
            present = os.stat(leaf, dir_fd=parent, follow_symlinks=False).st_mode
        except FileNotFoundError:
            present = None
        if present is not None:
            if not into_empty or not stat.S_ISDIR(present):
                raise Refused('the destination exists')
            held = os.open(leaf, FOLDER, dir_fd=parent)
            try:
                if os.listdir(held):
                    raise Refused('the destination is not empty')
            finally:
                os.close(held)
        # Marked before it is made, so that a signal right after the mkdir still removes it; never
        # when the name was already taken.
        made = True
        try:
            os.mkdir(staging, 0o700, dir_fd=parent)
        except FileExistsError:
            made = False
            raise
        place = os.open(staging, FOLDER, dir_fd=parent)
        try:
            nodes = [image.lookup(source) for source, _ in takes]
            copy = Copy(image, strict)
            copy.seen.update(image.ancestors)
            os.mkdir('tree', 0o755, dir_fd=place)
            tree = os.open('tree', FOLDER, dir_fd=place)
            try:
                for node, parts in zip(nodes, targets):
                    copy_one(copy, node, tree, parts)
            finally:
                os.close(tree)
            stop.disarm()
            os.rename('tree', leaf, src_dir_fd=place, dst_dir_fd=parent)
        finally:
            os.close(place)
    finally:
        try:
            stop.disarm()
        except Refused:
            pass
        try:
            if made:
                remove(parent, staging)
        finally:
            os.close(parent)
            image.close()
    return {'files': copy.files, 'folders': copy.folders, 'bytes': image.charged, 'skipped': copy.skipped,
            'unfinished': image.unfinished, 'late': stop.late}


def copy_one(copy, node, tree, parts):
    """One source into the staging tree at the host path `parts` (none: the tree itself)."""
    if not parts:
        if not stat.S_ISDIR(node.mode):
            raise Refused('`.` as a target takes a folder')
        copy.enter(node)
        copy.folder(node, tree, 0, 0)
        copy.finish(node, tree)
        return
    if not (stat.S_ISDIR(node.mode) or stat.S_ISREG(node.mode)):
        raise Refused(f'source inode {node.number} is not a regular file or a folder')
    fd, opened = tree, []
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            fd = os.open(part, FOLDER, dir_fd=fd)
            opened.append(fd)
        length = len('/'.join(parts).encode())
        if stat.S_ISREG(node.mode):
            copy.file(node, fd, parts[-1])
            return
        copy.enter(node)
        os.mkdir(parts[-1], 0o700, dir_fd=fd)
        inner = os.open(parts[-1], FOLDER, dir_fd=fd)
        try:
            copy.folder(node, inner, length, 0)
            copy.finish(node, inner)
        finally:
            os.close(inner)
    finally:
        for held in opened:
            os.close(held)


class Reader:
    """Bounded lookups in one image for callers that read a few files: listing, kind, read, save."""

    def __init__(self, image_path, offset=0, bounds=None):
        with guarded():
            image_path = os.path.abspath(image_path)
            if not stat.S_ISREG(os.stat(image_path, follow_symlinks=False).st_mode):
                raise Refused('the image is not a regular file')
            self.image = Image(image_path, offset, bounds or Bounds())

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.image.close()

    def kind(self, path):
        """'file', 'folder', 'link', 'pipe', 'socket' or 'device'; None when absent."""
        with guarded():
            try:
                node = self.image.lookup(path)
            except Absent:
                return None
            return KINDS.get(stat.S_IFMT(node.mode), 'unknown')

    def listing(self, path):
        """The names of a folder's entries, in their order on the disk."""
        with guarded():
            return [os.fsdecode(raw) for raw, _ in self.image.children(self.image.lookup(path))]

    def read(self, path, limit):
        """The bytes of one regular file, refused past `limit`; anything else is refused."""
        with guarded():
            node = self.image.lookup(path)
            if not stat.S_ISREG(node.mode):
                raise Refused(f'inode {node.number} is not a regular file')
            return self.image.read(node, limit)

    def save(self, path, target):
        """Stream one regular file into the new host file `target`: written under a staging name
        beside it and linked into place only when whole; nothing is left on a refusal. Returns the
        number of a stop signal that came once the link had begun (the file is then in place), or
        None: a caller that runs in-process must act on it (stop), as on extract()'s `late`."""
        with guarded(), stoppable() as stop:
            self.saved(path, target, stop)
        return stop.late

    def saved(self, path, target, stop):
        node = self.image.lookup(path)
        if not stat.S_ISREG(node.mode):
            raise Refused(f'inode {node.number} is not a regular file')
        target = os.path.abspath(target)
        name = os.path.basename(target)
        if not name:
            raise Refused('the destination is the root of the host')
        parent = os.open(os.path.dirname(target), FOLDER)
        staging = '.readback-' + secrets.token_hex(6)
        # Marked before the staging file is made, so that a signal at any point of its making
        # still removes it; never when the name was already taken (it is then not this call's).
        made = False
        try:
            try:
                os.stat(name, dir_fd=parent, follow_symlinks=False)
                raise Refused('the destination exists')
            except FileNotFoundError:
                pass
            made = True
            try:
                Copy(self.image, True).file(node, parent, staging)
            except FileExistsError:
                made = False
                raise
            stop.disarm()
            # A link, not a rename: it never replaces what appeared at the name meanwhile.
            os.link(staging, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        finally:
            try:
                stop.disarm()
            except Refused:
                pass
            try:
                if made:
                    remove(parent, staging)
            finally:
                os.close(parent)


def search(path, pattern, longest, piece=PIECE):
    """The first match of the bytes regular expression `pattern` in a regular file the reader
    copied, read in pieces with an overlap of `longest` bytes (a match is found whole when it is
    at most that long); None when there is none. Memory is a piece and the overlap, whatever the
    file's size; the file is opened without following a link."""
    pattern = re.compile(pattern) if isinstance(pattern, bytes) else pattern
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refused('a copied file to search is not a regular file')
        tail = b''
        while True:
            data = stream.read(piece)
            window = tail + data
            found = pattern.search(window)
            if found and (found.end() < len(window) or not data):
                return found.group(0)
            if not data:
                return None
            tail = window[-longest:] if longest else b''


def small(path, limit):
    """The bytes of a regular file the reader copied, refused when it is larger than `limit`
    (read through one descriptor, no link followed, never more than `limit` + 1 bytes)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refused('a copied file to read is not a regular file')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Refused(f'a copied file passes the bound of {limit} bytes')
    return data


def gpt(path):
    """[(type, unique id, first byte, length)] of a raw disk's GUID partition table, checked: a
    header with its CRC, at most 1024 entries of at most 4096 bytes, the table inside the disk and
    with its CRC; the empty entries left out, the others in the table's order."""
    path = Path(path)
    with path.open('rb') as disk:
        disk.seek(512)
        header = disk.read(512)
        if header[:8] != b'EFI PART':
            raise Refused(f'{path.name}: no GPT')
        size, crc = struct.unpack_from('<II', header, 12)
        copy = bytearray(header[:size])
        copy[16:20] = bytes(4)
        if not 92 <= size <= 512 or zlib.crc32(copy) != crc:
            raise Refused(f'{path.name}: damaged GPT header')
        table, count, entry, table_crc = struct.unpack_from('<QIII', header, 72)
        if not 1 <= count <= 1024 or not 128 <= entry <= 4096 or \
                not 2 <= table or table * 512 + count * entry > path.stat().st_size:
            raise Refused(f'{path.name}: invalid GPT table')
        disk.seek(table * 512)
        data = disk.read(count * entry)
        if zlib.crc32(data) != table_crc:
            raise Refused(f'{path.name}: damaged GPT table')
    found = []
    for index in range(count):
        part = data[index * entry:(index + 1) * entry]
        if part[:16] == bytes(16):
            continue
        first, last = struct.unpack_from('<QQ', part, 32)
        found.append((uuid.UUID(bytes_le=part[:16]), uuid.UUID(bytes_le=part[16:32]),
                      first * 512, (last + 1 - first) * 512))
    return found


def decimal(text):
    if not re.fullmatch(r'[0-9]+', text):
        raise argparse.ArgumentTypeError('a decimal number of digits only')
    return int(text)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ['--partitions']:
        # The byte offset of each partition of a raw disk, one a line, in the table's order.
        if len(argv) != 2:
            print('usage: readback.py --partitions IMAGE', file=sys.stderr)
            return 2
        try:
            with guarded():
                for _, _, first, _ in gpt(argv[1]):
                    print(first)
        except Refused as error:
            print(f'readback: refused: {one_line(error)}', file=sys.stderr)
            return 1
        return 0
    parser = argparse.ArgumentParser(prog='readback.py', description=__doc__.split('\n\n')[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--strict', action='store_true')
    mode.add_argument('--skip-special', action='store_true')
    parser.add_argument('--offset', type=decimal, default=0)
    parser.add_argument('--into-empty', action='store_true')
    default = Bounds()
    for name in ('entries', 'depth', 'file-bytes', 'bytes', 'directory', 'metadata', 'seconds', 'path'):
        key = {'bytes': 'total_bytes'}.get(name, name.replace('-', '_'))
        parser.add_argument('--' + name, dest=key, type=decimal, default=getattr(default, key))
    parser.add_argument('image')
    parser.add_argument('destination')
    parser.add_argument('takes', nargs='+', metavar='SOURCE TARGET')
    args = parser.parse_args(argv)
    if len(args.takes) % 2:
        parser.error('each SOURCE needs a TARGET')
    takes = list(zip(args.takes[::2], args.takes[1::2]))
    bounds = Bounds(args.entries, args.depth, args.file_bytes, args.total_bytes, args.directory,
                    args.metadata, args.seconds, args.path)
    try:
        done = extract(args.image, args.destination, takes, args.strict, bounds, args.offset, args.into_empty)
    except Absent as error:
        print(f'readback: nothing to read: {one_line(error)}', file=sys.stderr)
        return 3
    except Refused as error:
        print(f'readback: refused: {one_line(error)}', file=sys.stderr)
        return 1
    skipped = f', {done["skipped"]} links and special files not copied' if done['skipped'] else ''
    unfinished = '; the journal was not finished: read as it stands, without replay' if done['unfinished'] else ''
    late = f'; signal {done["late"]} came when the copy was being put in place' if done['late'] else ''
    print(f'readback: {done["files"]} files, {done["folders"]} folders, {done["bytes"]} bytes{skipped}{unfinished}{late}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
