# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether this process runs in a Debian builder guest, and the shipped qcow2 written there.

inside() takes no argument and reads only fixed paths. It is true when, and only when:
  - the process is root (real and effective uid 0) in the INITIAL user namespace: /proc/self/uid_map
    is exactly the identity map "0 0 4294967295" (a user namespace an ordinary user makes, unshare
    -Ur, open to every user on Debian 13, shows that user as uid 0 with another map; the rule is the
    one tests/way-hook/compare-off.py applies), and in the initial mount namespace: /proc/self/ns/mnt
    is /proc/1/ns/mnt (an ordinary user cannot read pid 1's link outside a namespace of their own);
  - /proc/cmdline, /proc/self/uid_map and /proc/self/mountinfo are each read from one descriptor,
    opened without following a link, whose file system (fstatfs) is a real procfs: a file of another
    file system bound over one of them is refused, not read;
  - the kernel command line holds the payload's exact token (way.payload or way.payload=<seconds>,
    tools/instance/run-instance.sh);
  - the root file system is mounted at its own root ("/" in mountinfo) from the block device
    /dev/vda1, by device number (the mount table names it /dev/root);
  - the payload is mounted read-only (its mount's own options) at /way/payload, at its own root, from
    a real block device other than the root's, named by its mount and equal by device number, and
    holds the .way-base record run-instance.sh stages, a regular file.
tools/builder-guest.sh applies the same rules in shell. The build machine runs nothing as root, so
no setting of the environment there makes it true; a deliberate root on the build machine is out of
scope (it can be anything this reads).

Host tests reach the rules only through the private _judge(facts) (facts as _facts() reads them)
and _inside_tree(proc, root_device, payload), which runs the same readers over a tree a test makes.
Neither is exported, and no caller of this module takes either: inside() alone is the test.

ship(raw, target, *options) writes a shipped qcow2 from raw in the guest, through
tools/guest-qemu-img.sh (the pinned qemu-utils named by WL_GUEST_QEMU_UTILS, the staged version
file), with its record next to it (<target>.sha256). Refused outside a builder guest: a shipped
qcow2 is never written on the build machine.
"""
import ctypes
import os
from pathlib import Path
import re
import stat
import subprocess

__all__ = ['inside', 'ship']

ROOT = Path(__file__).resolve().parents[1]
PROC_SUPER_MAGIC = 0x9fa0
IDENTITY_MAP = ['0', '0', '4294967295']
TOKEN = re.compile(r'way\.payload(=[0-9]+)?')
ROOT_DEVICE = '/dev/vda1'
PAYLOAD = '/way/payload'


def _fs_type(fd):
    """The file system magic of an open descriptor (fstatfs), or None."""
    class StatFs(ctypes.Structure):
        _fields_ = [('f_type', ctypes.c_long), ('rest', ctypes.c_byte * 112)]
    buf = StatFs()
    try:
        return buf.f_type if ctypes.CDLL(None, use_errno=True).fstatfs(fd, ctypes.byref(buf)) == 0 else None
    except (OSError, AttributeError):
        return None


def _read_proc(path, limit=4 * 1024 * 1024):
    """The text of a procfs file, read from one descriptor that follows no link and lies on a real
    procfs; None for any other file, or when it cannot be read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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


def _mount(mountinfo, point):
    """The last mount at point in a mountinfo text, as (major, minor, mount root, mount options,
    source), or None."""
    found = None
    for line in (mountinfo or '').splitlines():
        fields = line.split()
        if '-' not in fields[6:]:
            continue
        dash = fields.index('-', 6)
        if len(fields) < dash + 3 or fields[4] != point or ':' not in fields[2]:
            continue
        major, minor = fields[2].split(':', 1)
        if major.isdigit() and minor.isdigit():
            found = (int(major), int(minor), fields[3], fields[5].split(','), fields[dash + 2])
    return found


def _stat(path, follow=True):
    try:
        return os.stat(path) if follow else os.lstat(path)
    except OSError:
        return None


def _facts(proc='/proc', root_device=ROOT_DEVICE, payload=PAYLOAD):
    """What the rules judge, read from this system (the paths are fixed for inside())."""
    facts = {'uid': os.getuid(), 'euid': os.geteuid(),
             'cmdline': _read_proc(f'{proc}/cmdline'), 'uid_map': _read_proc(f'{proc}/self/uid_map'),
             'mountinfo': _read_proc(f'{proc}/self/mountinfo')}
    try:
        facts['mnt_ns'] = (os.readlink(f'{proc}/self/ns/mnt'), os.readlink(f'{proc}/1/ns/mnt'))
    except OSError:
        facts['mnt_ns'] = None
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
    facts['way_base'] = bool(record and stat.S_ISREG(record.st_mode))
    return facts


def _judge(facts):
    """(True, '') when the facts are a builder guest's, else (False, the first rule that fails)."""
    rules = (
        ('not root', facts['uid'] == 0 and facts['euid'] == 0),
        ('a /proc file is not on a real procfs (or cannot be read)',
         None not in (facts['cmdline'], facts['uid_map'], facts['mountinfo'])),
        ('not the initial user namespace', (facts['uid_map'] or '').split() == IDENTITY_MAP),
        ('not the initial mount namespace', bool(facts['mnt_ns']) and facts['mnt_ns'][0] == facts['mnt_ns'][1]),
        ('no exact payload token on the kernel command line',
         any(TOKEN.fullmatch(word) for word in (facts['cmdline'] or '').split())),
    )
    for reason, ok in rules:
        if not ok:
            return False, reason
    device, root_mount, way = facts['root_device'], facts['root_mount'], facts['payload_mount']
    source = facts['payload_source']
    rules = (
        ('the root is not mounted at its own root from the block device /dev/vda1',
         bool(device and device[0] and root_mount and root_mount[2] == '/'
              and root_mount[:2] == device[1:] == facts['root_dev'])),
        ('the payload is not mounted at its own root',
         bool(way and way[2] == '/' and facts['payload_dev'] == way[:2])),
        ('the payload is not read-only', bool(way and 'ro' in way[3])),
        ('the payload is not on a block device of its own',
         bool(way and way[0] != 0 and root_mount and way[:2] != root_mount[:2]
              and source and source[0] and source[1:] == way[:2])),
        ('the payload holds no .way-base record (a regular file)', facts['way_base']),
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
