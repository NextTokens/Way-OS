#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host check: every LSM list in the tracked files agrees with tests/way-lsmorder/lsm-order.

Finds each `lsm=<a>,<b>,...` list and each `CONFIG_LSM="..."` value in the files git tracks and
fails when one names both apparmor and bpf with bpf first, or names modules of lsm-order in
another relative order than lsm-order has them (modules lsm-order does not name are passed
over). The one list allowed to differ is listed in EXCEPTIONS by file, line and text: the bpffirst
mode of tests/way-lsmorder/run.sh, which boots bpf ahead of apparmor on purpose. An exception
that no longer matches its line fails too, so it cannot outlive the line it excuses.

Usage: python3 tests/way-lsmorder/order-check.py
Prints one line per list found and a verdict; exits 0 on PASS, 1 on FAIL. Runs no guest.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORDER = (ROOT / 'tests/way-lsmorder/lsm-order').read_text().strip().split(',')
LIST = re.compile(r'\blsm=([a-z0-9_]+(?:,[a-z0-9_]+)+)')
CONFIG = re.compile(r'\bCONFIG_LSM="([a-z0-9_]+(?:,[a-z0-9_]+)*)"')
EXCEPTIONS = {
    ('tests/way-lsmorder/run.sh', 31):
        # Split, so that this file does not hold the list it excuses.
        ('lsm=' + 'capability,landlock,yama,ipe,way,bpf,apparmor,ima',
         'mode bpffirst boots bpf ahead of apparmor on purpose'),
}


def problems(names):
    found = []
    if 'apparmor' in names and 'bpf' in names and names.index('bpf') < names.index('apparmor'):
        found.append('bpf ahead of apparmor')
    known = [n for n in names if n in ORDER]
    if known != sorted(known, key=ORDER.index):
        found.append('order differs from lsm-order (' + ','.join(ORDER) + ')')
    if len(set(names)) != len(names):
        found.append('a module is named twice')
    return found


def main():
    files = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], check=True,
                           capture_output=True).stdout.decode().split('\0')
    failed = 0
    seen = 0
    used = set()
    for name in filter(None, files):
        path = ROOT / name
        if not path.is_file():
            continue
        try:
            text = path.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for kind, pattern in (('lsm=', LIST), ('CONFIG_LSM', CONFIG)):
                for match in pattern.finditer(line):
                    seen += 1
                    names = match.group(1).split(',')
                    where = f'{name}:{number}'
                    found = problems(names)
                    exception = EXCEPTIONS.get((name, number))
                    if exception and exception[0] in line:
                        used.add((name, number))
                        print(f'order-check: exception {where} {match.group(0)}: {exception[1]}')
                        continue
                    if found:
                        failed += 1
                        print(f'order-check: FAILED {where} {match.group(0)}: ' + '; '.join(found))
                    else:
                        print(f'order-check: ok {where} {match.group(0)}')
    for (name, number), (text, why) in EXCEPTIONS.items():
        if (name, number) not in used:
            failed += 1
            print(f'order-check: FAILED exception {name}:{number} no longer holds {text}')
    if seen == 0:
        failed += 1
        print('order-check: FAILED no LSM list found at all')
    print(f'order-check: {"PASS" if not failed else "FAIL"} ({seen} lists, {failed} failed)')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
