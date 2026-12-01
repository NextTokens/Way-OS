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
assert target and 'flock -x "$DISK" sh -c ' in target[1] and 'reread_target' in target[1], (
    'the first partition re-read must be locked, with its bounded fallback')


def run(busy, other=False, whole_disk_holder=False, settle_fail_at=0):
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
[ "$(wc -l < "$STATE/settles")" -ne "$SETTLE_FAIL_AT" ]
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
        procroot = work / 'proc'
        procroot.mkdir()
        source = match[0].replace('/proc/', str(procroot) + '/')
        if whole_disk_holder:
            sysroot = work / 'sys/block'
            holder = sysroot / 'way-rereadpt-test/holders/dm-0'
            holder.parent.mkdir(parents=True)
            holder.write_text('')
            source = source.replace('/sys/block/', str(sysroot) + '/')
        env = dict(os.environ, PATH=str(commands) + ':' + os.environ['PATH'], STATE=str(work),
                   BUSY=str(busy), OTHER='1' if other else '0', SETTLE_FAIL_AT=str(settle_fail_at))
        script = ('set -euo pipefail\n'
                  'DISK=/dev/way-rereadpt-test\n'
                  'fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }\n'
                  + source + '\nreread_target\n')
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

result, count, settles, sleeps = run(5, whole_disk_holder=True)
assert (result.returncode, count, settles, sleeps) == (1, 5, 5, 4), result.stdout + result.stderr
assert 'target device way-rereadpt-test held by dm-0' in result.stdout
print('rereadpt test: persistent failure names a whole-disk holder')

for at, count, settles in ((1, 0, 1), (2, 1, 2)):
    result, seen, waited, sleeps = run(1, settle_fail_at=at)
    assert (result.returncode, seen, waited, sleeps) == (1, count, settles, 0), result.stdout + result.stderr
    assert 'WAY-IMAGE FAILED udev did not settle' in result.stdout
print('rereadpt test: a settle failure names the build failure')


def locked_initial(locked_busy=False, settle_fail_at=0):
    """Execute the first part of target_disk with stand-ins that require the disk lock."""
    with tempfile.TemporaryDirectory(prefix='way-rereadpt-lock-') as tmp:
        work = Path(tmp)
        commands = work / 'bin'
        commands.mkdir()
        for name, body in {
            'flock': '''#!/bin/sh
[ "$1" = -x ] && [ "$2" = "$DISK" ] || exit 90
echo lock >> "$STATE/events"
: > "$STATE/locked"
shift 2
"$@"
status=$?
rm "$STATE/locked"
echo unlock >> "$STATE/events"
exit "$status"
''',
            'python3': '''#!/bin/sh
if [ "$1" = -I ] && [ "$2" = -c ]; then echo 4096; exit 0; fi
[ "$1" = -I ] && [ "$2" = disklayout.py ] || exit 91
case "$3" in
    check) exit 0 ;;
    write|verify)
        [ -e "$STATE/locked" ] || exit 92
        echo "$3" >> "$STATE/events"
        exit 0 ;;
esac
exit 93
''',
            'blockdev': '''#!/bin/sh
if [ "$1" = --getsize64 ]; then echo 4096; exit 0; fi
[ "$1" = --rereadpt ] || exit 94
if [ "$LOCKED_BUSY" = 1 ]; then
    if [ -e "$STATE/locked" ]; then
        echo reread-busy >> "$STATE/events"
        echo 'blockdev: ioctl error on BLKRRPART: Device or resource busy' >&2
        exit 1
    fi
    echo reread-retry >> "$STATE/events"
    exit 0
fi
[ -e "$STATE/locked" ] || exit 95
echo reread >> "$STATE/events"
''',
            'udevadm': '''#!/bin/sh
echo settle >> "$STATE/events"
if [ "$SETTLE_FAIL_AT" -ne 0 ] && [ "$(grep -c '^settle$' "$STATE/events")" -eq "$SETTLE_FAIL_AT" ]; then
    exit 1
fi
''',
        }.items():
            path = commands / name
            path.write_text(body)
            path.chmod(0o755)
        env = dict(os.environ, PATH=str(commands) + ':' + os.environ['PATH'], STATE=str(work),
                   LOCKED_BUSY='1' if locked_busy else '0', SETTLE_FAIL_AT=str(settle_fail_at))
        prelude = target[1].split('    for number in 1 2 3 4; do', 1)[0]
        script = ('set -euo pipefail\n'
                  'export DISK=/dev/way-rereadpt-test\n'
                  'outer_commit=outer kernel_commit=kernel\n'
                  'fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }\n'
                  + match[0] + '\ntarget_disk() {\n' + prelude + '}\ntarget_disk\n')
        result = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=30)
        events = (work / 'events').read_text().splitlines()
        return result, events


result, events = locked_initial()
assert result.returncode == 0, result.stdout + result.stderr
assert events == ['settle', 'lock', 'write', 'verify', 'reread', 'unlock', 'settle'], events
print('rereadpt test: initial write, verify and re-read share one disk flock')

result, events = locked_initial(locked_busy=True)
assert result.returncode == 0, result.stdout + result.stderr
assert events == ['settle', 'lock', 'write', 'verify', 'reread-busy', 'unlock',
                  'settle', 'reread-retry', 'settle'], events
print('rereadpt test: EBUSY fallback settles after the disk lock is released')

for at in (1, 2):
    result, events = locked_initial(settle_fail_at=at)
    assert result.returncode == 1 and 'WAY-IMAGE FAILED udev did not settle' in result.stdout, (
        result.stdout + result.stderr)
    assert events.count('settle') == at, events
print('rereadpt test: target path settles fail with the build marker')
