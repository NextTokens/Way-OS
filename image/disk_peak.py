#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record the shared volume's observed peak while one image build runs."""
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
LIMIT_PERCENT = 85


def over_limit(usage):
    return usage.used * 100 >= usage.total * LIMIT_PERCENT


def session_processes(session):
    """Return exact PIDs and start ticks in the private session we started.

    GNU timeout creates another process group inside this session. Its QEMU
    child therefore cannot be reached with killpg(build_pid).
    """
    found = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if entry.stat().st_uid != os.getuid():
                continue
            fields = (entry / 'stat').read_text().rsplit(')', 1)[1].split()
            if int(fields[3]) == session and fields[0] != 'Z':
                found[int(entry.name)] = fields[19]
        except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError):
            continue
    return found


def signal_session(session, sig):
    for pid, start in session_processes(session).items():
        try:
            fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
            if int(fields[3]) == session and fields[19] == start:
                os.kill(pid, sig)
        except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError):
            pass


def stop_job(child):
    # Every signalled PID belongs to the unique session created by this Popen.
    session = child.pid
    deadline = time.monotonic() + 10
    signal_session(session, signal.SIGTERM)
    while session_processes(session) and time.monotonic() < deadline:
        time.sleep(0.1)
    if session_processes(session):
        signal_session(session, signal.SIGKILL)
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        signal_session(session, signal.SIGKILL)
        child.wait(timeout=2)


def cleanup_scratch(report):
    """Remove this build's large private files after all its writers stop."""
    scratch = report.parent
    for marker in ('active-builder-disk', 'active-instance-disks'):
        path = scratch / marker
        if path.is_file():
            target = Path(path.read_text().strip())
            allowed = ROOT / 'local/build/instance'
            if target.parent == allowed and target.name.startswith('way-'):
                if marker == 'active-instance-disks':
                    shutil.rmtree(target, ignore_errors=True)
                else:
                    target.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
    for name in ('image.raw', 'canonical.raw', 'canonical.raw.root',
                 'canonical.raw.boot', 'canonical.raw.esp',
                 'canonical.raw.source-root', 'canonical.raw.source-boot'):
        (scratch / name).unlink(missing_ok=True)
    shutil.rmtree(scratch / 'builder', ignore_errors=True)
    output = os.environ.get('WL_IMAGE_OUT')
    if output:
        for name in ('way-test.new.qcow2', 'way-agentic.new.qcow2'):
            (Path(output) / name).unlink(missing_ok=True)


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
                cleanup_scratch(report)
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
        cleanup_scratch(report)
        raise
    final = shutil.disk_usage(ROOT)
    peak = max(peak, final.used)
    line = (f'way-image disk peak: baseline_bytes={baseline.used} '
            f'peak_bytes={peak} delta_bytes={peak - baseline.used} '
            f'peak_percent={100 * peak / baseline.total:.1f}\n')
    report.write_text(line)
    print(line, end='', flush=True)
    if stopped:
        print('way-image: drive reached 85%; stopped private session and removed build scratch',
              file=sys.stderr, flush=True)
    raise SystemExit(status)


if __name__ == '__main__':
    main()
