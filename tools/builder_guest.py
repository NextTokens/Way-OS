# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether this process runs in a Debian builder guest, and the shipped qcow2 written there.

inside() is the builder guest's own test (tools/release/guest-step.sh, tools/guest-qemu-img.sh):
root, the payload's mark on the kernel command line and the guest's own root file system on
/dev/vda1. The build machine runs nothing as root, so no setting of the environment there makes it
true.

ship(raw, target, *options) writes a shipped qcow2 from raw in the guest, through
tools/guest-qemu-img.sh (the pinned qemu-utils named by WL_GUEST_QEMU_UTILS, the staged version
file), with its record next to it (<target>.sha256). Refused outside a builder guest: a shipped
qcow2 is never written on the build machine.
"""
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def inside():
    try:
        cmdline = Path('/proc/cmdline').read_text()
        mounts = Path('/proc/self/mounts').read_text().splitlines()
    except OSError:
        return False
    root = [line.split()[0] for line in mounts if len(line.split()) > 1 and line.split()[1] == '/']
    return os.getuid() == 0 and 'way.payload' in cmdline and root[-1:] == ['/dev/vda1']


def ship(raw, target, *options):
    if not inside():
        raise SystemExit('a shipped qcow2 is written in the builder guest only (owner decision), not here')
    pinned = os.environ.get('WL_GUEST_QEMU_UTILS')
    if not pinned or not Path(pinned).is_file():
        raise SystemExit('no pinned qemu-utils version file (WL_GUEST_QEMU_UTILS)')
    subprocess.run(['sh', str(ROOT / 'tools/guest-qemu-img.sh'), 'ship', f'{target}.sha256', pinned,
                    *map(str, options), str(raw), str(target)], check=True)
