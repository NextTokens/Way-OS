#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record the shared volume's observed peak while one image build runs."""
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
LIMIT_PERCENT = 85


def over_limit(usage):
    return usage.used * 100 >= usage.total * LIMIT_PERCENT


def stop_job(child):
    # The build and its guest children are in a private session created below.
    if child.poll() is not None:
        return
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError:
        child.wait()
        return
    try:
        child.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()


def main():
    if len(sys.argv) < 4 or sys.argv[2] != '--':
        raise SystemExit('usage: disk_peak.py LOG -- COMMAND ...')
    report = Path(sys.argv[1])
    baseline = shutil.disk_usage(ROOT)
    if over_limit(baseline):
        raise SystemExit('way-image: drive is at or above 85%; build not started')
    peak = baseline.used
    child = subprocess.Popen(sys.argv[3:], start_new_session=True)
    stopped = False
    try:
        while True:
            usage = shutil.disk_usage(ROOT)
            peak = max(peak, usage.used)
            if over_limit(usage):
                stop_job(child)
                stopped = True
                status = 1
                break
            try:
                status = child.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
    except BaseException:
        stop_job(child)
        raise
    final = shutil.disk_usage(ROOT)
    peak = max(peak, final.used)
    line = (f'way-image disk peak: baseline_bytes={baseline.used} '
            f'peak_bytes={peak} delta_bytes={peak - baseline.used} '
            f'peak_percent={100 * peak / baseline.total:.1f}\n')
    report.write_text(line)
    print(line, end='', flush=True)
    if stopped:
        print('way-image: drive reached 85%; sent SIGTERM to build and stopped',
              file=sys.stderr, flush=True)
    raise SystemExit(status)


if __name__ == '__main__':
    main()
