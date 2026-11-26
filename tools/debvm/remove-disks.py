#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Remove the disk folder of a run B whose runner did not finish its own cleanup.

    python3 -I tools/debvm/remove-disks.py <marker> <instance folder> <log>

tools/instance/run-instance.sh writes its disk folder (<instance folder>/run-<date>-<time>-<pid>)
into the marker it is given (WL_PEAK_OVERLAY_MARKER) and removes the marker after the folder. A
marker still there names a folder left behind. tools/debvm/demonstrate.sh then runs this, on the
tool root's Python (tools/debvm/common.sh, debvm_remove_disks), and it removes that folder only:

- every folder used (the instance folder, the marker's folder) is opened by walking its physical
  path from / one component at a time, each opened O_DIRECTORY|O_NOFOLLOW relative to the one
  before: a link at any component, not only the last, is refused, and /proc/self/fd must give the
  path back; everything after goes through those descriptors, the marker's unlink too;
- the marker is a regular file (opened O_NOFOLLOW|O_NONBLOCK) of one line, the folder's path;
- the path is, character for character, the physical path of the instance folder, a slash and a
  name of the exact form run-<8 digits>-<6 digits>-<digits>: a relative path, a . or .. part, a
  doubled or trailing slash, a parent named through a link, a root-level name and any other name
  are refused; so is an instance folder that is / itself, by any name ('/', '/.', a link to /);
- the run folder is opened relative to the instance folder's descriptor with O_NOFOLLOW, and must
  be a real directory on the instance folder's device;
- it is moved aside to a random name beside it (secrets.token_hex), by renameat2 with
  RENAME_NOREPLACE relative to the instance folder's descriptor: an entry already at that name is
  never replaced. When renameat2 or RENAME_NOREPLACE is not there, nothing is renamed: refused.
  The moved entry must be the folder that was opened (device and inode); if it is not, it is
  moved back the same way (never over an entry) and the removal is refused;
- its tree is removed through descriptors (unlink and rmdir relative to an open folder, links
  unlinked, never followed), and a folder on another device stops the removal; the moved-aside
  folder is removed only while it is still the folder that was opened and emptied;
- a folder that is not there is refused, with the marker kept (nothing is taken to be done).

Each outcome is one line "debvm: ..." on standard output and appended to <log>. Exit status 0 when
the folder was removed (or there is no marker), 1 when anything was refused or left.
"""
import errno
import os
import re
import secrets
import stat
import sys

NAME = re.compile(r'run-[0-9]{8}-[0-9]{6}-[0-9]+')
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
RENAME_NOREPLACE = 1


class Refused(Exception):
    pass


def say(log, line):
    data = (line + '\n').encode('utf-8', 'backslashreplace')
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except (OSError, ValueError):
        pass
    try:
        with open(log, 'ab') as out:
            out.write(data)
    except OSError:
        pass


def same(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def open_folder(path):
    """The folder at the physical path <path>, opened from / one component at a time, never
    through a link; refused when the path is not physical or the folder is not there."""
    if not path.startswith('/') or os.path.normpath(path) != path or path.startswith('//'):
        raise Refused(f'{path!r} is not a physical absolute path')
    fd = os.open('/', DIR_FLAGS)
    try:
        for part in [p for p in path.split('/') if p]:
            try:
                nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Refused(f'{path!r}: {part!r} is a link or not a folder')
                raise Refused(f'{path!r}: {part!r} cannot be opened ({error.strerror})')
            os.close(fd)
            fd = nxt
        here_now(fd, path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def here_now(fd, path):
    """The open folder fd is still at <path>."""
    try:
        now = os.readlink(f'/proc/self/fd/{fd}')
    except OSError as error:
        raise Refused(f'where {path!r} is cannot be read back ({error.strerror})')
    if now != path:
        raise Refused(f'{path!r} moved while it was opened (now {now!r})')


def rename_noreplace(dirfd, old, new):
    """renameat2(dirfd, old, dirfd, new, RENAME_NOREPLACE); refused when it is not there."""
    try:
        import ctypes
        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        call = libc.renameat2
    except (ImportError, OSError, AttributeError) as error:
        raise Refused(f'renameat2 is not available ({error}): nothing renamed')
    call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    call.restype = ctypes.c_int
    if call(dirfd, os.fsencode(old), dirfd, os.fsencode(new), RENAME_NOREPLACE) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), old)


def read_marker(marker):
    """(text of the marker's one line, its folder's descriptor, its name, its stat), or None
    when there is no marker."""
    if not marker.startswith('/'):
        raise Refused(f'the marker {marker!r} is not an absolute path')
    folder, name = os.path.split(marker)
    if not name:
        raise Refused(f'the marker {marker!r} names no file')
    dirfd = open_folder(os.path.realpath(folder))
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
        except FileNotFoundError:
            os.close(dirfd)
            return None
        except OSError as error:
            raise Refused(f'the marker {marker!r} cannot be read ({error.strerror})')
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise Refused(f'the marker {marker!r} is not a regular file')
            data = os.read(fd, 4097)
        finally:
            os.close(fd)
        if len(data) > 4096 or data.count(b'\n') > 1 or (data and not data.endswith(b'\n')) or not data.strip():
            raise Refused(f'the marker {marker!r} is not one line naming a folder')
        return data[:-1].decode('utf-8', 'surrogateescape'), dirfd, name, st
    except BaseException:
        os.close(dirfd)
        raise


def remove_tree(dirfd, device):
    """Empty the open folder dirfd: links and files unlinked, folders emptied and removed, all
    relative to an open descriptor; a folder on another device is refused."""
    for name in os.listdir(dirfd):
        st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            if st.st_dev != device:
                raise Refused(f'a folder of another file system inside the run folder ({name!r})')
            sub = os.open(name, DIR_FLAGS, dir_fd=dirfd)
            try:
                if not same(os.fstat(sub), st):
                    raise Refused(f'a folder inside the run folder changed while it was removed ({name!r})')
                remove_tree(sub, device)
            finally:
                os.close(sub)
            os.rmdir(name, dir_fd=dirfd)
        else:
            os.unlink(name, dir_fd=dirfd)


def remove_run(topfd, top, name, path):
    try:
        st = os.stat(name, dir_fd=topfd, follow_symlinks=False)
    except FileNotFoundError:
        raise Refused(f'the run folder {path!r} is not there: nothing removed, the marker kept')
    if not stat.S_ISDIR(st.st_mode):
        raise Refused(f'{path!r} is not a folder (a link or another kind of file)')
    topst = os.fstat(topfd)
    if st.st_dev != topst.st_dev:
        raise Refused(f'{path!r} is on another file system than the instance folder')
    runfd = os.open(name, DIR_FLAGS, dir_fd=topfd)
    try:
        run = os.fstat(runfd)
        if not same(run, st):
            raise Refused(f'{path!r} changed while it was opened')
        here_now(topfd, top)
        quarantine = '.debvm-removing-' + secrets.token_hex(8)
        try:
            rename_noreplace(topfd, name, quarantine)
        except OSError as error:
            raise Refused(f'{path!r} could not be moved aside ({error.strerror}): nothing renamed or removed')
        moved = os.stat(quarantine, dir_fd=topfd, follow_symlinks=False)
        if not same(moved, run):
            try:
                rename_noreplace(topfd, quarantine, name)
            except OSError as error:
                raise Refused(f'{path!r} changed before it was moved aside; what was moved is left at '
                              f'{quarantine!r} ({error.strerror}); nothing removed')
            raise Refused(f'{path!r} changed before it was moved aside; moved back, nothing removed')
        remove_tree(runfd, run.st_dev)
        if not same(os.stat(quarantine, dir_fd=topfd, follow_symlinks=False), run):
            raise Refused(f'the emptied run folder {quarantine!r} changed: it is left')
        os.rmdir(quarantine, dir_fd=topfd)
    finally:
        os.close(runfd)


def remove(marker, instance):
    found = read_marker(marker)
    if found is None:
        return 'nothing to do: no marker (the runner finished its cleanup)'
    path, markerfd, markername, markerst = found
    try:
        if not instance.startswith('/'):
            raise Refused(f'the instance folder {instance!r} is not an absolute path')
        top = os.path.realpath(instance)
        # '/' (by any name): top + '/' would be '//', which a marker of '//run-...' matches.
        if top == '/':
            raise Refused(f'the instance folder {instance!r} is / itself: no run folder is removed from /')
        name = path[len(top) + 1:] if path.startswith(top + '/') else ''
        if not NAME.fullmatch(name) or path != top + '/' + name:
            raise Refused(f'{path!r} is not a run folder directly in the instance folder {top!r}')
        topfd = open_folder(top)
        try:
            remove_run(topfd, top, name, path)
        finally:
            os.close(topfd)
        now = os.stat(markername, dir_fd=markerfd, follow_symlinks=False)
        if not same(now, markerst):
            raise Refused(f'the disks {path!r} were removed, but the marker changed: it is kept')
        os.unlink(markername, dir_fd=markerfd)
    finally:
        os.close(markerfd)
    return f"the runner's cleanup did not finish: its disks {path} were removed here"


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__.split('\n\n')[1])
    marker, instance, log = sys.argv[1:4]
    try:
        say(log, 'debvm: ' + remove(marker, instance))
        return 0
    except Refused as why:
        say(log, f'debvm: the disks named in {marker} are left, refused: {why}')
    except OSError as error:
        say(log, f'debvm: the disks named in {marker} could not all be removed: {error}')
    return 1


if __name__ == '__main__':
    sys.exit(main())
