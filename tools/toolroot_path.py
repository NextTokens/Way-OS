# SPDX-License-Identifier: GPL-3.0-or-later
"""The selection of the tool root's host programs by NAME, for Python scripts.

Importing this module puts this checkout's tools/toolroot-bin first in os.environ['PATH']
(unless PATH already holds it), as tools/toolroot-path.sh does for shell scripts, so that a
command naming qemu-img (and every other program that folder carries) runs the selected tool
root's program, never the machine's. What the script starts inherits it.
"""
import os
from pathlib import Path

BIN = str(Path(__file__).resolve().parent / 'toolroot-bin')


def select():
    """Put tools/toolroot-bin first in PATH unless PATH already holds it."""
    path = os.environ.get('PATH', '')
    if BIN not in path.split(os.pathsep):
        os.environ['PATH'] = BIN + (os.pathsep + path if path else '')


select()
