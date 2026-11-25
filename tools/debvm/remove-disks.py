#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Remove the disk folder of a run B whose runner did not finish its own cleanup.

    python3 -I tools/debvm/remove-disks.py <marker> <instance folder> <log>

tools/instance/run-instance.sh writes its disk folder (<instance folder>/run-<date>-<time>-<pid>)
into the marker it is given (WL_PEAK_OVERLAY_MARKER) and removes the marker after the folder. A
marker still there names a folder left behind. tools/debvm/demonstrate.sh then runs this, on the
tool root's Python (tools/debvm/common.sh, debvm_remove_disks), and it removes that folder only:

- the marker is a regular file (no link) of one line, the folder's path;
- the path is, character for character, the physical path of the instance folder, a slash and a
  name of the exact form run-<8 digits>-<6 digits>-<digits>: a relative path, a . or .. part, a
  doubled or trailing slash, a parent named through a link, a root-level name and any other name
  are refused;
- the instance folder is opened once (O_DIRECTORY, O_NOFOLLOW) and everything after goes through
  that descriptor; the run folder is opened relative to it with O_NOFOLLOW, and must be a real
  directory on the instance folder's device;
- the folder is renamed, relative to the instance folder's descriptor, to a quarantine name
  beside it, and the renamed entry must still be the folder that was opened (device and inode);
- its tree is removed through descriptors (unlink and rmdir relative to an open folder, links
  unlinked, never followed), and a folder on another device stops the removal;
- a folder that is not there is refused, with the marker kept (nothing is taken to be done).

Each outcome is one line "debvm: ..." on standard output and appended to <log>. Exit status 0 when
the folder was removed (or there is no marker), 1 when anything was refused or left.
"""
import os
import re
import stat
import sys

NAME = re.compile(r'run-[0-9]{8}-[0-9]{6}-[0-9]+')
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    pass


def say(log, line):
    print(line, flush=True)
    try:
        with open(log, 'a', encoding='utf-8') as out:
            out.write(line + '\n')
    except OSError:
        pass


def read_marker(marker):
    try:
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise Refused(f'the marker {marker} cannot be read ({error.strerror})')
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused(f'the marker {marker} is not a regular file')
        data = os.read(fd, 4097)
    finally:
        os.close(fd)
    if len(data) > 4096 or data.count(b'\n') > 1 or (data and not data.endswith(b'\n')) or not data.strip():
        raise Refused(f'the marker {marker} is not one line naming a folder')
    return data[:-1].decode('utf-8', 'surrogateescape')


def same(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def remove_tree(dirfd, device):
    """Empty the open folder dirfd: links and files unlinked, folders emptied and removed, all
    relative to an open descriptor; a folder on another device is refused."""
    for name in os.listdir(dirfd):
        st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            if st.st_dev != device:
                raise Refused(f'a folder of another file system inside the run folder ({name})')
            sub = os.open(name, DIR_FLAGS, dir_fd=dirfd)
            try:
                if not same(os.fstat(sub), st):
                    raise Refused(f'a folder inside the run folder changed while it was removed ({name})')
                remove_tree(sub, device)
            finally:
                os.close(sub)
            os.rmdir(name, dir_fd=dirfd)
        else:
            os.unlink(name, dir_fd=dirfd)


def remove(marker, instance, log):
    path = read_marker(marker)
    if path is None:
        return 'nothing to do: no marker (the runner finished its cleanup)'
    top = os.path.realpath(instance)
    if not os.path.isabs(instance) or not os.path.isdir(top):
        raise Refused(f'the instance folder {instance} is not an absolute path to a folder')
    name = path[len(top) + 1:] if path.startswith(top + '/') else ''
    if not NAME.fullmatch(name) or path != top + '/' + name:
        raise Refused(f'{path!r} is not a run folder directly in the instance folder {top}')
    topfd = os.open(top, DIR_FLAGS)
    try:
        topst = os.fstat(topfd)
        if not same(topst, os.stat(top, follow_symlinks=False)):
            raise Refused(f'the instance folder {top} changed while it was opened')
        try:
            st = os.stat(name, dir_fd=topfd, follow_symlinks=False)
        except FileNotFoundError:
            raise Refused(f'the run folder {path} is not there: nothing removed, the marker kept')
        if not stat.S_ISDIR(st.st_mode):
            raise Refused(f'{path} is not a folder (a link or another kind of file)')
        if st.st_dev != topst.st_dev:
            raise Refused(f'{path} is on another file system than the instance folder')
        runfd = os.open(name, DIR_FLAGS, dir_fd=topfd)
        try:
            if not same(os.fstat(runfd), st):
                raise Refused(f'{path} changed while it was opened')
            quarantine = f'.debvm-removing-{name}-{os.getpid()}'
            os.rename(name, quarantine, src_dir_fd=topfd, dst_dir_fd=topfd)
            moved = os.stat(quarantine, dir_fd=topfd, follow_symlinks=False)
            if not same(moved, st):
                os.rename(quarantine, name, src_dir_fd=topfd, dst_dir_fd=topfd)
                raise Refused(f'{path} changed before it was moved aside')
            remove_tree(runfd, st.st_dev)
        finally:
            os.close(runfd)
        os.rmdir(quarantine, dir_fd=topfd)
    finally:
        os.close(topfd)
    os.unlink(marker)
    return f"the runner's cleanup did not finish: its disks {path} were removed here"


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__.split('\n\n')[1])
    marker, instance, log = sys.argv[1:4]
    try:
        say(log, 'debvm: ' + remove(marker, instance, log))
        return 0
    except Refused as why:
        say(log, f'debvm: the disks named in {marker} are left, refused: {why}')
    except OSError as error:
        say(log, f'debvm: the disks named in {marker} could not all be removed: {error}')
    return 1


if __name__ == '__main__':
    sys.exit(main())
