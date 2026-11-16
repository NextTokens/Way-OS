#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: the walk's audit_check() judges way-audit-check by its exit status."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)

LAG = ('way-auditlog: INCONCLUSIVE boots=1 recoveries=0 ak_sha256=none\n'
       'way-auditlog: inconclusive: collector lag: the collector did not catch up with the '
       'kernel head; journal_seq=9 kernel_head=11\n')


def boot_with(output, status):
    boot = walk.Boot.__new__(walk.Boot)
    boot.number = 7
    boot.command = lambda command, expected=0, timeout=30: \
        f'{output}way-audit-check: exit={status}\nWAY-CMD-7:{status}\n'
    return boot


def expect_failure(output, status, words):
    try:
        boot_with(output, status).audit_check()
    except AssertionError as error:
        for word in words:
            assert word in str(error), (word, str(error))
        return
    raise SystemExit(f'audit_check passed exit {status}')


assert 'VERIFIED' in boot_with('way-auditlog: VERIFIED boots=1\n', 0).audit_check()
expect_failure(LAG, 3, ['collector lag', 'exit 3', 'kernel_head=11'])
expect_failure('way-auditlog: INCOMPLETE/UNATTESTED boots=1\n', 2, ['exited 2'])
expect_failure('way-auditlog: FAILED: live TPM mismatch\n', 1, ['exited 1'])
print('way-image audit_check host test: PASS')
