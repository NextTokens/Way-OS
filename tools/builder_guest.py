# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether this process runs in a Debian builder guest, and the shipped qcow2 written there.

The threat this answers: accidental use (a script that writes a shipped qcow2, or stands the tool
root's selection aside, run on the build machine or on a clean Debian machine), and a DELIBERATE
namespace an ordinary user makes there (unshare -Ur, -m, -p: open to every user on Debian 13) with
crafted mounts. Both are refused. A deliberate root on the host is out of scope: root can make the
machine anything this reads.

inside() takes no argument and reads only fixed paths. Every file it reads under /proc is opened
from one descriptor of /proc itself (a real procfs, opened without following a link) by openat2
with RESOLVE_NO_XDEV, RESOLVE_NO_SYMLINKS and RESOLVE_BENEATH: a mount anywhere on the way, a bind
of any file over the one asked for (procfs over procfs too), or a link, makes the open fail with
EXDEV or ELOOP, so what is read is the kernel's own answer for this process. It reads the process's
own /proc/<pid> (never /proc/self, a link), and requires /proc/self to name this process, so that
the procfs is its own pid namespace's. It is true when, and only when:
  - the machine is x86_64 (the openat2 call is that ABI's), and the process is root (real and
    effective uid 0);
  - its user namespace is the initial one: /proc/<pid>/uid_map is exactly "0 0 4294967295" (as
    tests/way-hook/compare-off.py requires) and /proc/<pid>/ns/user is user:[4026531837]
    (USER_NS_INIT_INO, include/uapi/linux/nsfs.h); its pid namespace is the initial one:
    /proc/<pid>/ns/pid is pid:[4026531836] (PID_NS_INIT_INO); and its mount namespace is pid 1's;
  - /proc is one procfs mounted at its own root, and the mounts strictly inside it are exactly the
    two a builder guest has there, once each and in this order: systemd's automount (autofs, source
    systemd-1) on /proc, then the binfmt_misc file system (source binfmt_misc) that the automount
    mounted on it, both at /proc/sys/fs/binfmt_misc and at their own roots. The order is the
    kernel's: a mount table lists a namespace's mounts by the unique id each got when it was made
    (fs/namespace.c, m_start and m_next over mnt_id_unique), and a mount on another is made after
    it. systemd-binfmt.service, run at boot for the python3 rule the image ships in
    /usr/lib/binfmt.d, is what mounts binfmt_misc; a guest where it has not is refused;
  - the kernel command line holds the payload's exact token (way.payload or way.payload=<seconds>,
    tools/instance/run-instance.sh);
  - the root file system is mounted at its own root from the block device /dev/vda1, by device
    number (the mount table may name it /dev/root);
  - the payload is mounted at /way/payload at its own root, read-only both by the mount's options
    and by its superblock's (an ordinary user can make a bind read-only, never a superblock), from a
    real block device other than the root's, named by its mount and equal by device number; and it
    holds the .way-base record run-instance.sh stages, a regular file on that same device.

tools/builder-guest.sh, the shell's form, runs this file (no shell reader opens a file without
following a mount). Host tests reach the rules only through the private _judge(facts) (facts as
_facts() reads them) and _inside_tree(proc, root_device, payload), which runs the same readers over
a tree a test makes. Neither is exported, and no caller takes either: inside() alone is the test.

ship(raw, target, *options) writes a shipped qcow2 from raw in the guest, through
tools/guest-qemu-img.sh (the pinned qemu-utils named by WL_GUEST_QEMU_UTILS, the staged version
file), with its record next to it (<target>.sha256). Refused outside a builder guest: a shipped
qcow2 is never written on the build machine.

    python3 -I -S -B tools/builder_guest.py --inside     exit 0 in a builder guest, 1 elsewhere
"""
import ctypes
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

__all__ = ['inside', 'ship']

ROOT = Path(__file__).resolve().parents[1]
PROC_SUPER_MAGIC = 0x9fa0
USER_NS_INIT_INO = 0xEFFFFFFD   # include/uapi/linux/nsfs.h
PID_NS_INIT_INO = 0xEFFFFFFC
IDENTITY_MAP = ['0', '0', '4294967295']
TOKEN = re.compile(r'way\.payload(=[0-9]+)?')
ROOT_DEVICE = '/dev/vda1'
PAYLOAD = '/way/payload'
# The mounts strictly inside /proc a builder guest has, in its mount table's order, as (mount
# point, file system type, source): its mount table, as guest steps read it.
PROC_MOUNTS = (('/proc/sys/fs/binfmt_misc', 'autofs', 'systemd-1'),
               ('/proc/sys/fs/binfmt_misc', 'binfmt_misc', 'binfmt_misc'))
SYS_OPENAT2 = 437               # x86_64
RESOLVE = 0x01 | 0x04 | 0x08    # RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH
O_PATH = getattr(os, 'O_PATH', 0o10000000)

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


class _OpenHow(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64), ('resolve', ctypes.c_uint64)]


class _StatFs(ctypes.Structure):
    _fields_ = [('f_type', ctypes.c_long), ('rest', ctypes.c_byte * 112)]


def _fs_type(fd):
    """The file system magic of an open descriptor (fstatfs), or None."""
    buf = _StatFs()
    return buf.f_type if _libc.fstatfs(fd, ctypes.byref(buf)) == 0 else None


def _openat2(dirfd, path, flags):
    """openat2 beneath dirfd, crossing no mount and following no link; OSError when it fails."""
    how = _OpenHow(flags | os.O_CLOEXEC, 0, RESOLVE)
    fd = _libc.syscall(ctypes.c_long(SYS_OPENAT2), ctypes.c_int(dirfd), ctypes.c_char_p(os.fsencode(path)),
                       ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    if fd < 0:
        raise OSError(ctypes.get_errno(), f'openat2 {path}')
    return fd


def _read(proc_fd, path, limit=4 * 1024 * 1024):
    """A procfs file's text, by _openat2 from the /proc descriptor; None when it cannot be."""
    try:
        fd = _openat2(proc_fd, path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if _fs_type(fd) != PROC_SUPER_MAGIC:
            return None
        data = b''
        while len(data) <= limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                return data.decode('ascii', 'replace')
            data += chunk
        return None
    except OSError:
        return None
    finally:
        os.close(fd)


def _link(proc_fd, path):
    """A procfs link's text (readlinkat on an O_PATH descriptor of the link itself), or None."""
    try:
        fd = _openat2(proc_fd, path, O_PATH | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if _fs_type(fd) != PROC_SUPER_MAGIC:
            return None
        buf = ctypes.create_string_buffer(256)
        size = _libc.readlinkat(fd, b'', buf, ctypes.c_size_t(256))
        return buf.raw[:size].decode('ascii', 'replace') if 0 < size < 256 else None
    finally:
        os.close(fd)


def _ns_inode(text, kind):
    match = re.fullmatch(kind + r':\[([0-9]{1,20})\]', text or '')
    return int(match[1]) if match else None


def _mount(mountinfo, point):
    """The last mount at point in a mountinfo text, as (major, minor, mount root, mount options,
    source, superblock options, file system type), or None."""
    found = None
    for fields in _entries(mountinfo):
        if fields[4] == point:
            dash = fields.index('-', 6)
            major, minor = fields[2].split(':', 1)
            found = (int(major), int(minor), fields[3], fields[5].split(','), fields[dash + 2],
                     fields[dash + 3].split(','), fields[dash + 1])
    return found


def _entries(mountinfo):
    """The well-formed lines of a mountinfo text, split into fields."""
    for line in (mountinfo or '').splitlines():
        fields = line.split()
        if '-' not in fields[6:]:
            continue
        dash = fields.index('-', 6)
        major, _, minor = fields[2].partition(':')
        if len(fields) >= dash + 4 and major.isdigit() and minor.isdigit():
            yield fields


def _stat(path, follow=True):
    try:
        return os.stat(path) if follow else os.lstat(path)
    except OSError:
        return None


def _facts(proc='/proc', root_device=ROOT_DEVICE, payload=PAYLOAD):
    """What the rules judge, read from this system (the paths are fixed for inside())."""
    pid = os.getpid()
    facts = {'machine': os.uname().machine, 'uid': os.getuid(), 'euid': os.geteuid()}
    try:
        proc_fd = os.open(proc, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        proc_fd = None
    try:
        usable = proc_fd is not None and _fs_type(proc_fd) == PROC_SUPER_MAGIC and facts['machine'] == 'x86_64'
        read = (lambda rel: _read(proc_fd, rel)) if usable else (lambda rel: None)
        link = (lambda rel: _link(proc_fd, rel)) if usable else (lambda rel: None)
        facts.update(cmdline=read('cmdline'), uid_map=read(f'{pid}/uid_map'), mountinfo=read(f'{pid}/mountinfo'),
                     self_pid=link('self') == str(pid), user_ns=_ns_inode(link(f'{pid}/ns/user'), 'user'),
                     pid_ns=_ns_inode(link(f'{pid}/ns/pid'), 'pid'),
                     mnt_ns=(link(f'{pid}/ns/mnt'), link('1/ns/mnt')))
    finally:
        if proc_fd is not None:
            os.close(proc_fd)
    device = _stat(root_device)
    facts['root_device'] = (stat.S_ISBLK(device.st_mode), os.major(device.st_rdev), os.minor(device.st_rdev)) if device else None
    root, way = _stat('/'), _stat(payload)
    facts['root_dev'] = (os.major(root.st_dev), os.minor(root.st_dev)) if root else None
    facts['payload_dev'] = (os.major(way.st_dev), os.minor(way.st_dev)) if way else None
    facts['root_mount'] = _mount(facts['mountinfo'], '/')
    facts['payload_mount'] = _mount(facts['mountinfo'], str(payload))
    source = _stat(facts['payload_mount'][4]) if facts['payload_mount'] else None
    facts['payload_source'] = (stat.S_ISBLK(source.st_mode), os.major(source.st_rdev), os.minor(source.st_rdev)) if source else None
    record = _stat(f'{payload}/.way-base', follow=False)
    facts['way_base'] = (stat.S_ISREG(record.st_mode), os.major(record.st_dev), os.minor(record.st_dev)) if record else None
    return facts


def _proc_mounts(mountinfo):
    """The mounts at /proc and strictly inside it as (mount point, type, source) in the table's
    order, and whether they are exactly a builder guest's: one procfs at /proc at its own root, then
    PROC_MOUNTS, once each and in order, each at its own root, the automount on that /proc mount and
    binfmt_misc on the automount (each one's parent mount id)."""
    entries = [fields for fields in _entries(mountinfo) if fields[4] == '/proc' or fields[4].startswith('/proc/')]
    named = [(fields[4], fields[fields.index('-', 6) + 1], fields[fields.index('-', 6) + 2]) for fields in entries]
    exact = (named == [('/proc', 'proc', 'proc'), *PROC_MOUNTS]
             and all(fields[3] == '/' for fields in entries)
             and entries[1][1] == entries[0][0] and entries[2][1] == entries[1][0])
    return named[1:], exact


def _judge(facts):
    """(True, '') when the facts are a builder guest's, else (False, the first rule that fails)."""
    under_proc, proc_exact = _proc_mounts(facts['mountinfo'])
    rules = (
        ('not x86_64', facts['machine'] == 'x86_64'),
        ('not root', facts['uid'] == 0 and facts['euid'] == 0),
        ('a /proc file cannot be read on its own procfs (a mount, a bind or a link on the way)',
         None not in (facts['cmdline'], facts['uid_map'], facts['mountinfo'])),
        ("/proc is not this process's own pid namespace's (/proc/self names another)", facts['self_pid']),
        ('not the initial user namespace', (facts['uid_map'] or '').split() == IDENTITY_MAP
         and facts['user_ns'] == USER_NS_INIT_INO),
        ('not the initial pid namespace', facts['pid_ns'] == PID_NS_INIT_INO),
        ('not the initial mount namespace', None not in facts['mnt_ns'] and facts['mnt_ns'][0] == facts['mnt_ns'][1]),
        ("the mounts at and inside /proc are not exactly a builder guest's (one procfs; systemd's automount "
         f'on it, then binfmt_misc on that): {under_proc[:4]}', proc_exact),
        ('no exact payload token on the kernel command line',
         any(TOKEN.fullmatch(word) for word in (facts['cmdline'] or '').split())),
    )
    for reason, ok in rules:
        if not ok:
            return False, reason
    device, root_mount, way = facts['root_device'], facts['root_mount'], facts['payload_mount']
    source, record = facts['payload_source'], facts['way_base']
    rules = (
        ('the root is not mounted at its own root from the block device /dev/vda1',
         bool(device and device[0] and root_mount and root_mount[2] == '/'
              and root_mount[:2] == device[1:] == facts['root_dev'])),
        ('the payload is not mounted at its own root',
         bool(way and way[2] == '/' and facts['payload_dev'] == way[:2])),
        ('the payload is not read-only (its mount and its superblock)', bool(way and 'ro' in way[3] and 'ro' in way[5])),
        ('the payload is not on a block device of its own',
         bool(way and way[0] != 0 and root_mount and way[:2] != root_mount[:2]
              and source and source[0] and source[1:] == way[:2])),
        ('the payload holds no .way-base record (a regular file on its device)',
         bool(record and record[0] and way and record[1:] == way[:2])),
    )
    for reason, ok in rules:
        if not ok:
            return False, reason
    return True, ''


def _inside_tree(proc, root_device=ROOT_DEVICE, payload=PAYLOAD):
    """Host tests only: the readers and rules over a tree the test made, (True|False, reason)."""
    return _judge(_facts(proc, root_device, payload))


def inside():
    """True only in a Debian builder guest (the module's docstring has the rules)."""
    return _judge(_facts())[0]


def ship(raw, target, *options):
    if not inside():
        raise SystemExit('a shipped qcow2 is written in the builder guest only (owner decision), not here')
    pinned = os.environ.get('WL_GUEST_QEMU_UTILS')
    if not pinned or not Path(pinned).is_file():
        raise SystemExit('no pinned qemu-utils version file (WL_GUEST_QEMU_UTILS)')
    subprocess.run(['sh', str(ROOT / 'tools/guest-qemu-img.sh'), 'ship', f'{target}.sha256', pinned,
                    *map(str, options), str(raw), str(target)], check=True)


if __name__ == '__main__':
    sys.exit((0 if inside() else 1) if sys.argv[1:] == ['--inside'] else 2)
