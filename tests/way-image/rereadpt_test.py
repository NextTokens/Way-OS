#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host stand-ins for the builder guest's first partition re-read. No block device is used."""

import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
builder = (ROOT / 'image/debian/builder.sh').read_text()
match = re.search(r'^reread_target\(\) \{\n.*?^\}', builder, re.M | re.S)
assert match, 'builder has no re-read helper'
target = re.search(r'^target_disk\(\) \{\n(.*?)^\}', builder, re.M | re.S)
assert target and re.search(r'disklayout\.py verify .*\n\s*reread_target\n\s*udevadm settle', target[1]), (
    'the first partition re-read must use the helper after GPT verification')


def run(busy, other=False):
    with tempfile.TemporaryDirectory(prefix='way-rereadpt-') as tmp:
        work = Path(tmp)
        commands = work / 'bin'
        commands.mkdir()
        for name, body in {
            'blockdev': '''#!/bin/sh
count=$(cat "$STATE/count")
count=$((count + 1))
printf '%s\\n' "$count" > "$STATE/count"
if [ "$count" -le "$BUSY" ]; then
    if [ "$OTHER" = 1 ]; then
        echo 'blockdev: ioctl error on BLKRRPART: Invalid argument' >&2
    else
        echo 'blockdev: ioctl error on BLKRRPART: Device or resource busy' >&2
    fi
    exit 1
fi
''',
            'udevadm': '''#!/bin/sh
echo settle >> "$STATE/settles"
''',
            'sleep': '''#!/bin/sh
echo sleep >> "$STATE/sleeps"
''',
            'lsblk': '''#!/bin/sh
echo /dev/way-rereadpt-test
''',
        }.items():
            path = commands / name
            path.write_text(body)
            path.chmod(0o755)
        (work / 'count').write_text('0\n')
        env = dict(os.environ, PATH=str(commands) + ':' + os.environ['PATH'], STATE=str(work),
                   BUSY=str(busy), OTHER='1' if other else '0')
        script = ('set -euo pipefail\n'
                  'DISK=/dev/way-rereadpt-test\n'
                  'fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }\n'
                  + match[0] + '\nreread_target\n')
        result = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=30)
        count = int((work / 'count').read_text())
        settles = (work / 'settles').read_text().splitlines()
        sleeps = (work / 'sleeps').read_text().splitlines() if (work / 'sleeps').exists() else []
        return result, count, len(settles), len(sleeps)


result, count, settles, sleeps = run(2)
assert (result.returncode, count, settles, sleeps) == (0, 3, 3, 2), result.stdout + result.stderr
assert 'attempt 1/5' in result.stdout and 'attempt 2/5' in result.stdout
print('rereadpt test: transient EBUSY settles and succeeds on the third attempt')

result, count, settles, sleeps = run(5)
assert (result.returncode, count, settles, sleeps) == (1, 5, 5, 4), result.stdout + result.stderr
assert 'attempt 5/5' in result.stdout and 'remained busy after 5' in result.stdout
print('rereadpt test: persistent EBUSY fails after five logged attempts')

result, count, settles, sleeps = run(5, other=True)
assert (result.returncode, count, settles, sleeps) == (1, 1, 1, 0), result.stdout + result.stderr
assert 'Invalid argument' in result.stdout and 'could not be re-read' in result.stdout
print('rereadpt test: another ioctl error fails without retry')
