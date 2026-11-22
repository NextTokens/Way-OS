#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Install a preinstalled medium onto an existing blank virtual disk, rootlessly.
Never accepts a block device, symlink, backing chain or path outside local/.
"""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
sys.path.append(str(Path(__file__).resolve().parents[1] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[1]

def checked(path):
    path = Path(path).absolute()
    resolved = path.resolve(strict=True)
    if path != resolved or not resolved.is_relative_to(ROOT / 'local'):
        raise ValueError('image paths must be real files below local/, without symlinks')
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_nlink != 1:
        raise ValueError('only private regular virtual-disk files are accepted')
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(path)]))
    if info['format'] != 'qcow2' or info.get('backing-filename'):
        raise ValueError('only standalone qcow2 disks are accepted')
    return path, info

def main():
    if len(sys.argv) != 3:
        raise ValueError('usage: python3 image/install.py MEDIUM.qcow2 BLANK.qcow2')
    source, sinfo = checked(sys.argv[1])
    target, tinfo = checked(sys.argv[2])
    if source == target or tinfo['virtual-size'] != sinfo['virtual-size']:
        raise ValueError('the blank disk must be distinct and the same virtual size')
    blocks = json.loads(subprocess.check_output(['qemu-img', 'map', '--output=json', str(target)]))
    if any(not block.get('zero') for block in blocks):
        raise ValueError('target is not blank; refusing to overwrite it')
    # Conversion writes only the already-validated virtual disk, never /dev/*.
    subprocess.run(['qemu-img', 'convert', '-n', '-O', 'qcow2', str(source), str(target)], check=True)
    subprocess.run(['qemu-img', 'check', str(target)], check=True)
    print(f'way-image install: PASS ({target})')

if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f'way-image install: FAIL: {error}')
