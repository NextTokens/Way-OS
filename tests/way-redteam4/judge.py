#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require exactly one guest verdict for every case and the guest's completion."""
import pathlib
import re
import sys

CASES = {
    'peer': ['peer-nonroot', 'peer-thread-handle'],
    'routes': ['kexec-unload', 'fanotify-gates', 'fanotify-root-transfer',
               'fanotify-agent-transfer'],
    'actor': ['audit-borrowed-actor'],
    'consent-full': ['consent-full-turns', 'consent-displaced-answer'],
    'consent-edges': ['consent-line-withdraw', 'consent-expiry-edge'],
    'audit': ['audit-shared-debt', 'audit-shared-rate'],
    'decide-replace': ['decide-replace'],
    'decide-unload': ['decide-unload'],
    'decide-fifo': ['decide-fifo'],
}


def judge(case, data):
    lines = data.replace('\r', '').splitlines()
    if any('WAY-RT4-FAILED' in line for line in lines):
        raise ValueError('guest fixture failed')
    if lines.count(f'WAY-RT4-DONE {case}') != 1:
        raise ValueError('missing or repeated guest completion')
    if not any(line.startswith('run-vm: PASS (') for line in lines):
        raise ValueError('missing complete kernel-log verdict')
    actual = []
    for line in lines:
        match = re.fullmatch(r'WAY-RT4-(HELD|OPEN|NOTRUN) (\S+) (.+)', line)
        if match:
            actual.append((match[2], match[1], match[3]))
    if sorted(item[0] for item in actual) != sorted(CASES[case]):
        raise ValueError('missing, repeated or unexpected case verdict')
    for name, result, evidence in actual:
        if result == 'NOTRUN' and name not in ('audit-shared-debt', 'decide-replace',
                                             'decide-unload', 'decide-fifo'):
            raise ValueError('unexpected unavailable case')
        print(f'judge: {result} {name}: {evidence}')
    return actual


if __name__ == '__main__':
    try:
        judge(sys.argv[1], pathlib.Path(sys.argv[2]).read_text())
    except (ValueError, KeyError) as error:
        raise SystemExit(f'judge: FAILED: {error}')
