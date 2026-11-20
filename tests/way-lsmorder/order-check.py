#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host check: every LSM list in the tracked files agrees with tests/way-lsmorder/lsm-order.

Finds each `lsm=<a>,<b>,...` list and each `CONFIG_LSM="..."` value in the files git tracks and
fails when one names both apparmor and bpf with bpf first, or names modules of lsm-order in
another relative order than lsm-order has them (modules lsm-order does not name are passed
over). The one list allowed to differ is listed in EXCEPTIONS by file, line and text: the bpffirst
mode of tests/way-lsmorder/run.sh, which boots bpf ahead of apparmor on purpose. An exception
that no longer matches its line fails too, so it cannot outlive the line it excuses.

It also checks every bare order string, a comma-joined run of four or more LSM names anywhere in
the tracked files (the prose of the documents, a WAY-LSM line, a comment): the same two rules,
and one more: a full order as the kernel reports it, from capability to ima, that names apparmor
must be lsm-order itself, so a later change of order cannot leave a document stale. (A full order
without apparmor is the report of a kernel that does not build it and is held to the two rules.)

What it is: a tripwire over literal spellings on one line, not an enforcement. A list split across
a line continuation, held in a variable (lsm=$LIST) or assembled at run time escapes it. Without
--file it asks git for the tracked files, so outside a git checkout it stops with git's error; with
--file it needs no git and checks only the files given. A built-in list that does not name apparmor
passes it, because it cannot put bpf ahead of apparmor, though security=apparmor then appends
AppArmor after bpf. The order a kernel really runs is checked by booting it: lsm_order in
tests/way-lsmorder/test.sh and instance-run.sh.

Usage: python3 tests/way-lsmorder/order-check.py [--file <path>]...
  --file  check these files (tracked or not) instead of the tracked files, for instance an old
          version of a document taken with git show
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
MODULES = ('capability', 'landlock', 'lockdown', 'yama', 'loadpin', 'safesetid', 'ipe', 'way',
           'selinux', 'smack', 'tomoyo', 'apparmor', 'bpf', 'ima', 'evm')
BARE = re.compile(r'(?<![a-z0-9_=,])((?:' + '|'.join(MODULES) + r')(?:,(?:' + '|'.join(MODULES) +
                  r')){3,})(?![a-z0-9_,])')
EXCEPTIONS = {
    ('tests/way-lsmorder/run.sh', 31):
        # Split, so that this file does not hold the list it excuses.
        ('lsm=' + ','.join(('capability', 'landlock', 'yama', 'ipe', 'way', 'bpf', 'apparmor',
                            'ima')),
         'mode bpffirst boots bpf ahead of apparmor on purpose'),
}


def problems(names, bare=False):
    found = []
    if bare and names[0] == 'capability' and names[-1] == 'ima' and 'apparmor' in names \
            and names != ORDER:
        found.append('a full order with apparmor that is not lsm-order')
    if 'apparmor' in names and 'bpf' in names and names.index('bpf') < names.index('apparmor'):
        found.append('bpf ahead of apparmor')
    known = [n for n in names if n in ORDER]
    if known != sorted(known, key=ORDER.index):
        found.append('order differs from lsm-order (' + ','.join(ORDER) + ')')
    if len(set(names)) != len(names):
        found.append('a module is named twice')
    return found


def main():
    args = sys.argv[1:]
    if args:
        if len(args) % 2 or any(flag != '--file' for flag in args[::2]):
            print('usage: order-check.py [--file <path>]...', file=sys.stderr)
            return 2
        files = [str(Path(path).resolve()) for path in args[1::2]]
    else:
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
            spans = []
            for kind, pattern in (('lsm=', LIST), ('CONFIG_LSM', CONFIG), ('bare', BARE)):
                for match in pattern.finditer(line):
                    # A bare run inside a list already checked is that list.
                    if kind == 'bare' and any(a < match.end(1) and match.start(1) < b
                                              for a, b in spans):
                        continue
                    spans.append(match.span(1))
                    seen += 1
                    names = match.group(1).split(',')
                    where = f'{name}:{number}'
                    found = problems(names, bare=kind == 'bare')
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
        if (name, number) not in used and not args:
            failed += 1
            print(f'order-check: FAILED exception {name}:{number} no longer holds {text}')
    if seen == 0:
        failed += 1
        print('order-check: FAILED no LSM list found at all')
    print(f'order-check: {"PASS" if not failed else "FAIL"} ({seen} lists, {failed} failed)')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
