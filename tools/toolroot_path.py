# SPDX-License-Identifier: GPL-3.0-or-later
"""The selection of the tool root's host programs by NAME, for Python scripts.

Importing this module puts this checkout's tools/toolroot-bin in os.environ['PATH'] before the
first of the machine's program folders, as tools/toolroot-path.sh does for shell scripts, so
that a command naming qemu-img (and every other program that folder carries) runs the selected
tool root's program, never the machine's; a folder a caller put earlier (a test's stand-ins)
still comes first. What the script starts inherits it.
"""
import os
from pathlib import Path

BIN = str(Path(__file__).resolve().parent / 'toolroot-bin')
MACHINE = {'/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin'}


def selected(path):
    """PATH with tools/toolroot-bin before the first machine folder (unchanged if already)."""
    parts = path.split(os.pathsep) if path else []
    for index, folder in enumerate(parts):
        if folder == BIN:
            return path
        if folder.rstrip('/') in MACHINE:
            return os.pathsep.join(parts[:index] + [BIN] + parts[index:])
    return os.pathsep.join(parts + [BIN])


def select():
    os.environ['PATH'] = selected(os.environ.get('PATH', ''))


select()
