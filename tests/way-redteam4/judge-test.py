#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside-judge checks; no governance ioctl or guest payload runs on the host."""
import contextlib
import io
from judge import CASES, judge

checks = 0


def accepts(case, text, expected):
    global checks
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            judge(case, text)
        accepted = True
    except ValueError:
        accepted = False
    assert accepted == expected, (case, text)
    checks += 1


for case, names in CASES.items():
    rows = [f'WAY-RT4-HELD {name} checked control' for name in names]
    rows += [f'WAY-RT4-DONE {case}', 'run-vm: PASS (serial.log)']
    text = '\n'.join(rows)
    accepts(case, text, True)
    accepts(case, text.replace('\n', '\r\n'), True)
    accepts(case, text.replace('HELD', 'OPEN'), True)
    accepts(case, text + '\nWAY-RT4-FAILED child fixture', False)
    for index in range(len(rows)):
        accepts(case, '\n'.join(rows[:index] + rows[index+1:]), False)
    accepts(case, text + '\n' + rows[0], False)
    accepts(case, text + '\nWAY-RT4-HELD unrelated invented', False)
print(f'judge-test: PASS ({checks} table-driven assertions; no guest cases run)')
