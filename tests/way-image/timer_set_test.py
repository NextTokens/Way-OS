#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side cases of the image walk's check of the shipped timer set (tests/way-image/walk.py,
shipped_timer_problems): the booted image runs its base's own daily jobs, and nothing of the
builder guest's masking reaches it. The guest outputs below are in the form the walk reads
(`systemctl list-unit-files --state=masked --no-legend --plain`, `systemctl list-timers
--no-legend --plain`), with the units the built images of the unit way-debimage carry. No guest.

    python3 tests/way-image/timer_set_test.py
"""
import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)
FAILED = []


def masked(*names):
    return ''.join(f'{name} masked enabled\n' for name in names)


def timers(*names):
    return ''.join(f'Sat 2026-11-21 00:00:00 UTC 6h - - {name} {name[:-6]}.service\n' for name in names)


def case(name, base, masked_output, timers_output, good):
    problems = walk.shipped_timer_problems(base, masked_output, timers_output)
    ok = (not problems) == good
    print(f"timer-set test: {'ok' if ok else 'FAIL'} {base}: {name}{'' if ok else ': ' + '; '.join(problems)}")
    if not ok:
        FAILED.append(f'{base}: {name}')


def main():
    # The walk judges the Debian image only: its timer set is the one it knows.
    if set(walk.SHIPPED_TIMERS) != {'debian'}:
        FAILED.append(f'the walk knows the timer sets of {sorted(walk.SHIPPED_TIMERS)}, not of debian alone')
    for base in ('debian',):
        required, intended = walk.SHIPPED_TIMERS[base]
        good_masked = masked(*sorted(intended), 'user@61200.service', 'x11-common.service')
        good_timers = timers(*sorted(required))
        case('the shipped set', base, good_masked, good_timers, True)
        # The controls: each fails the check.
        case('the trim timer masked (the builder\'s mask reached the image)', base,
             good_masked + masked('fstrim.timer'), timers(*sorted(required - {'fstrim.timer'})), False)
        case('the temporary-file cleaning not active', base, good_masked,
             timers(*sorted(required - {'systemd-tmpfiles-clean.timer'})), False)
        case('a daily job masked', base, good_masked + masked('man-db.service'), good_timers, False)
        case('cron masked', base, good_masked + masked('cron.service'), good_timers, False)
        case('the update timers no longer masked', base,
             masked('user@61200.service'), good_timers, False)
        case('no timer active at all', base, good_masked, '', False)
    print('timer-set test: ' + ('PASS' if not FAILED else f'FAIL ({", ".join(FAILED)})'))
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
