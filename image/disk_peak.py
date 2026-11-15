#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record the shared volume's observed peak while one image build runs."""
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def main():
    if len(sys.argv) < 4 or sys.argv[2] != '--':
        raise SystemExit('usage: disk_peak.py LOG -- COMMAND ...')
    report = Path(sys.argv[1])
    baseline = shutil.disk_usage(ROOT)
    peak = baseline.used
    child = subprocess.Popen(sys.argv[3:])
    try:
        while True:
            usage = shutil.disk_usage(ROOT)
            peak = max(peak, usage.used)
            try:
                status = child.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
    except BaseException:
        child.terminate()
        child.wait()
        raise
    final = shutil.disk_usage(ROOT)
    peak = max(peak, final.used)
    line = (f'way-image disk peak: baseline_bytes={baseline.used} '
            f'peak_bytes={peak} delta_bytes={peak - baseline.used} '
            f'peak_percent={100 * peak / baseline.total:.1f}\n')
    report.write_text(line)
    print(line, end='', flush=True)
    raise SystemExit(status)


if __name__ == '__main__':
    main()
