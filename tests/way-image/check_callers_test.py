#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: every tracked shell caller of the two image checks names the base it judges.

image/brand-check.py has no default base (a call without --base is refused), and
tools/preview-kernels.py's default pin is the earlier base's (image/guest/way-boot.pref): a caller
that omits the pin judges a Debian disk with the other base's rules. Every tracked shell file's call of image/brand-check.py must pass
--base, and every call of tools/preview-kernels.py with --kind must pass --pin (a call is its line
with the lines its trailing backslashes continue). A text check over the tracked callers; the test
also shows that it finds a call without either.
"""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CALL = re.compile(r'(?:^|[\s;|&(])(?:python3\s+(?:-\S+\s+)*)?"?(?:\$WL/|\$HERE/)?(image/brand-check\.py|tools/preview-kernels\.py)\b')


def calls(text):
    """(script, command) for each call in a shell text, continuation lines joined."""
    joined = re.sub(r'\\\n', ' ', text)
    for line in joined.splitlines():
        stripped = line.strip()
        if stripped.startswith('#'):
            continue
        match = CALL.search(line)
        if match and 'python3' in line:
            yield match[1], line


def faults(text):
    found = []
    for script, line in calls(text):
        if script == 'image/brand-check.py' and '--base' not in line:
            found.append(f'image/brand-check.py without --base: {line.strip()[:160]}')
        if script == 'tools/preview-kernels.py' and '--kind' in line and '--pin' not in line:
            found.append(f'tools/preview-kernels.py without --pin: {line.strip()[:160]}')
    return found


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"check-callers test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    listed = subprocess.run(['git', 'ls-files', '-z', '*.sh'], cwd=ROOT, capture_output=True, check=True).stdout
    found, counted = [], 0
    for name in filter(None, listed.decode().split('\0')):
        text = (ROOT / name).read_text(encoding='utf-8', errors='replace')
        counted += sum(1 for _ in calls(text))
        found += [f'{name}: {fault}' for fault in faults(text)]
    check(f'every tracked shell call of the two checks names its base ({counted} calls)', not found and counted >= 8,
          '; '.join(found) or f'only {counted} calls found')
    check('a brand check without --base is found',
          faults('TMPDIR=$S python3 image/brand-check.py "$OUT/way-release.qcow2"\n') != [])
    check('a kernel check without --pin is found, across a continued line',
          faults('python3 tools/preview-kernels.py "$D" --kind uki \\\n    --release "$R" --kernel "$K"\n') != [])
    check('a call with both is not', faults('python3 image/brand-check.py --base debian "$D"\n'
                                            'python3 tools/preview-kernels.py "$D" --kind uki --pin image/debian/way-boot.pref \\\n'
                                            '    --release "$R"\n') == [])
    print('check-callers test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
