# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether this process runs in a Debian builder guest, and the shipped qcow2 written there.

inside() is the builder guest's own test: root; /proc a real procfs (its file system magic, so
that a chroot's or a pivoted root's /proc files do not count); the payload's exact token on the
kernel command line (way.payload or way.payload=<seconds>, tools/instance/run-instance.sh); the
root file system on /dev/vda1, a real block device (none can be made in an unprivileged user
namespace); and the payload mounted read-only at /way/payload from a real block device, holding the
.way-base record run-instance.sh stages. The build machine runs nothing as root, so no setting of
the environment there makes it true. Its paths are arguments only for the host test's fake trees.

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

ROOT = Path(__file__).resolve().parents[1]


PROC_SUPER_MAGIC = 0x9fa0


def fs_magic(path):
    """The file system magic of path (statfs), or None."""
    class StatFs(ctypes.Structure):
        _fields_ = [('f_type', ctypes.c_long), ('rest', ctypes.c_byte * 112)]
    buf = StatFs()
    try:
        return buf.f_type if ctypes.CDLL(None, use_errno=True).statfs(os.fsencode(path), ctypes.byref(buf)) == 0 else None
    except (OSError, AttributeError):
        return None


def payload_token(cmdline):
    """The payload's exact token on a kernel command line: way.payload or way.payload=<seconds>."""
    return any(re.fullmatch(r'way\.payload(=[0-9]+)?', word) for word in cmdline.split())


def block(path):
    try:
        return stat.S_ISBLK(os.stat(path).st_mode)
    except OSError:
        return False


def same_device(device, mounted):
    """device is a real block device and the file system at mounted is on it (by device number: the
    kernel names the root's source /dev/root in its mount table)."""
    try:
        info = os.stat(device)
        return stat.S_ISBLK(info.st_mode) and info.st_rdev == os.stat(mounted).st_dev
    except OSError:
        return False


def read_only(path):
    try:
        return bool(os.statvfs(path).f_flag & os.ST_RDONLY)
    except OSError:
        return False


def inside(proc='/proc', root_device='/dev/vda1', root='/', payload='/way/payload', uid=None):
    if (os.getuid() if uid is None else uid) != 0 or fs_magic(proc) != PROC_SUPER_MAGIC:
        return False
    try:
        cmdline = Path(proc, 'cmdline').read_text()
        mounts = [line.split() for line in Path(proc, 'self/mounts').read_text().splitlines()]
    except OSError:
        return False
    sources = [fields[0] for fields in mounts if len(fields) >= 4 and fields[1] == str(payload)]
    record = Path(payload, '.way-base')
    return (payload_token(cmdline) and same_device(root_device, root) and sources != [] and
            same_device(sources[-1], payload) and read_only(payload) and
            record.is_file() and not record.is_symlink())


def ship(raw, target, *options):
    if not inside():
        raise SystemExit('a shipped qcow2 is written in the builder guest only (owner decision), not here')
    pinned = os.environ.get('WL_GUEST_QEMU_UTILS')
    if not pinned or not Path(pinned).is_file():
        raise SystemExit('no pinned qemu-utils version file (WL_GUEST_QEMU_UTILS)')
    subprocess.run(['sh', str(ROOT / 'tools/guest-qemu-img.sh'), 'ship', f'{target}.sha256', pinned,
                    *map(str, options), str(raw), str(target)], check=True)
