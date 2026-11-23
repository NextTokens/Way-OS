# SPDX-License-Identifier: GPL-3.0-or-later
"""The selection of the tool root's host programs by NAME, for Python scripts.

Importing this module puts this checkout's tools/toolroot-bin in os.environ['PATH'] just before
the first entry that IS one of the machine's program folders, compared by physical path
(os.path.realpath), as tools/toolroot-path.sh does for shell scripts, so that a command naming
qemu-img (and every other program that folder carries) runs the selected tool root's program,
never the machine's. A folder a caller put earlier (a test's stand-ins) still comes first; a
PATH with none of the machine's folders (a test's closed list) is left as it is; empty entries
are kept. What the script starts inherits it. In a Debian builder guest (tools/builder_guest.py)
PATH is left as it is: the programs there are Debian's own, of the pinned snapshot, and the tool
root is the build machine's, not in the guest's tree.
"""
import importlib.util
import os
from pathlib import Path

BIN = str(Path(__file__).resolve().parent / 'toolroot-bin')
MACHINE_FOLDERS = ('/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin')


def _physical(folder):
    return os.path.realpath(folder) if folder and os.path.isdir(folder) else None


def selected(path):
    """PATH with tools/toolroot-bin before the first machine folder (unchanged if already, or if none)."""
    machine = {_physical(folder) for folder in MACHINE_FOLDERS} - {None}
    own = _physical(BIN) or BIN
    parts = path.split(os.pathsep) if path else []
    for index, folder in enumerate(parts):
        physical = _physical(folder)
        if physical is None:
            continue
        if physical == own:
            return path
        if physical in machine:
            return os.pathsep.join(parts[:index] + [BIN] + parts[index:])
    return path


def in_builder_guest():
    """tools/builder_guest.py's test, beside this file (absent beside a staged copy: no guest)."""
    path = Path(__file__).resolve().parent / 'builder_guest.py'
    if not path.is_file():
        return False
    spec = importlib.util.spec_from_file_location('builder_guest', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.inside()


def select():
    if 'PATH' in os.environ and not in_builder_guest():
        os.environ['PATH'] = selected(os.environ['PATH'])


select()
