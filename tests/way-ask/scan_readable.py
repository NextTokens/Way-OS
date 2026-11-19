#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only second-user scan. Comparison bytes arrive on stdin, not argv/env."""
import os
from pathlib import Path
import stat
import sys

values = sys.stdin.buffer.readline().strip(), sys.stdin.buffer.readline().strip()
if any(not value or len(value) > 128 for value in values):
    raise SystemExit('invalid scan input')
roots = sys.argv[1:] or ['/etc', '/var', '/run', '/tmp']
if any(root not in ('/etc', '/var', '/run', '/tmp') for root in roots):
    raise SystemExit('invalid scan root')
count = 0
matches = []
for root in roots:
    for directory, _dirs, files in os.walk(root):
        for name in files:
            path = Path(directory) / name
            try:
                if not stat.S_ISREG(path.stat().st_mode):
                    continue
                with path.open('rb') as stream:
                    tail = b''
                    while chunk := stream.read(65536):
                        data = tail + chunk
                        if any(value in data for value in values):
                            matches.append(str(path))
                        tail = data[-127:]
                count += 1
            except (OSError, PermissionError):
                continue
if matches:
    print('WAY-ASK readable-file leak in ' + ', '.join(matches), file=sys.stderr)
    raise SystemExit(99)
if count == 0:
    raise SystemExit('readable-file scan covered no regular files')
print(f'WAY-ASK second-user readable-file scan: PASS files={count}')
