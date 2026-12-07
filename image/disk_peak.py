#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record the shared volume's observed peak while one image build runs."""
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
LIMIT_PERCENT = 85


def limit_percent():
    """A caller may lower, but never raise, the normal 85% build limit."""
    value = os.environ.get('WL_DISK_PEAK_LIMIT_PERCENT', str(LIMIT_PERCENT))
    if not re.fullmatch(r'[1-9][0-9]?', value) or int(value) > LIMIT_PERCENT:
        raise ValueError('WL_DISK_PEAK_LIMIT_PERCENT must be 1..85')
    return int(value)


def over_limit(usage, limit=LIMIT_PERCENT):
    return usage.used * 100 >= usage.total * limit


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
    # A child can fork between enumerating /proc and the first signal sweep.
    signal_session(session, signal.SIGTERM)
    while session_processes(session) and time.monotonic() < deadline:
        time.sleep(0.1)
    if session_processes(session):
        signal_session(session, signal.SIGKILL)
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        signal_session(session, signal.SIGKILL)
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            return False
    deadline = time.monotonic() + 2
    while session_processes(session) and time.monotonic() < deadline:
        signal_session(session, signal.SIGKILL)
        time.sleep(0.05)
    return child.poll() is not None and not session_processes(session)


def private_directory(value, root, label):
    path = Path(value).resolve()
    project = ROOT.resolve()
    local = (project / 'local').resolve()
    allowed = (ROOT / 'local' / root).resolve()
    if (local == project or not local.is_relative_to(project)
            or allowed == local or not allowed.is_relative_to(local)
            or path == allowed or not path.is_relative_to(allowed)):
        raise ValueError(f'{label} must resolve under local/{root}/ in a private directory')
    return path


def validated_paths(report):
    scratch = private_directory(report.parent, 'tmp', 'build scratch')
    if report.resolve().parent != scratch:
        raise ValueError('disk peak report must resolve inside build scratch')
    for variable in ('TMPDIR', 'WL_IMAGE_SCRATCH'):
        value = os.environ.get(variable)
        if value and private_directory(value, 'tmp', variable) != scratch:
            raise ValueError(f'{variable} must match build scratch')
    output = os.environ.get('WL_IMAGE_OUT')
    if output:
        output = private_directory(output, 'build', 'WL_IMAGE_OUT')
    return scratch, output


def marker_target(marker, path):
    target = Path(path.read_text().strip())
    instance = private_directory(ROOT / 'local/build/instance-debian', 'build',
                                 'instance disk directory')
    if not target.is_absolute() or target.is_symlink():
        raise ValueError(f'{marker} must name a private instance disk')
    resolved = target.resolve()
    if resolved.parent != instance:
        raise ValueError(f'{marker} must resolve inside the instance disk directory')
    stamp = r'\d{8}-\d{6}-\d+'
    if marker == 'active-instance-disks':
        if not re.fullmatch(rf'run-{stamp}', target.name):
            raise ValueError('active-instance-disks must name a run-YYYYmmdd-HHMMSS-PID folder')
    elif not re.fullmatch(
            rf'(?:way-image-builder|way-secureboot-builder|way-agentic-image)-{stamp}\.qcow2',
            target.name):
        raise ValueError('active-builder-disk must name a declared image builder qcow2')
    return resolved


def cleanup_scratch(report, scan_before=()):
    """Remove this build's large private files after all its writers stop."""
    scratch, output = validated_paths(report)
    errors = []

    def attempt(label, action):
        try:
            action()
        except (OSError, ValueError) as error:
            errors.append(f'{label}: {error}')

    def remove_marker(marker):
        path = scratch / marker
        if not path.exists() and not path.is_symlink():
            return
        if path.is_symlink() or not path.is_file():
            raise ValueError('marker is not a regular file')
        target = marker_target(marker, path)
        if marker == 'active-instance-disks':
            if target.exists():
                shutil.rmtree(target)
        else:
            target.unlink(missing_ok=True)
        path.unlink()

    for marker in ('active-builder-disk', 'active-instance-disks'):
        attempt(marker, lambda marker=marker: remove_marker(marker))
    for name in ('image.raw', 'canonical.raw', 'canonical.raw.root',
                 'canonical.raw.boot', 'canonical.raw.esp',
                 'canonical.raw.source-root', 'canonical.raw.source-boot'):
        attempt(name, lambda name=name: (scratch / name).unlink(missing_ok=True))
    builder = scratch / 'builder'

    def remove_builder():
        if builder.is_symlink():
            raise ValueError('builder is a symlink')
        if builder.exists():
            shutil.rmtree(builder)
    attempt('builder', remove_builder)

    # Both scanners use TemporaryDirectory under TMPDIR. Preserve older work.
    for pattern in ('expanded-*', 'nbd-*'):
        try:
            entries = list(scratch.glob(pattern))
        except OSError as error:
            errors.append(f'{pattern}: {error}')
            continue
        for work in entries:
            if work.name in scan_before:
                continue

            def remove_scan_work(work=work):
                if work.is_symlink():
                    raise ValueError('scanner scratch is a symlink')
                if work.is_dir():
                    shutil.rmtree(work)
                elif work.exists():
                    raise ValueError('scanner scratch is not a directory')
            attempt(work.name, remove_scan_work)
    if output:
        for name in ('way-test.new.qcow2', 'way-agentic.new.qcow2'):
            attempt(name, lambda name=name: (output / name).unlink(missing_ok=True))
    return errors


def stop_and_cleanup(child, report, scan_before):
    if not stop_job(child):
        return 'private session is still running; scratch was retained'
    try:
        errors = cleanup_scratch(report, scan_before)
    except (OSError, ValueError) as error:
        return f'private scratch cleanup failed: {error}'
    if errors:
        return 'private scratch cleanup failed: ' + '; '.join(errors)
    return None



def run_preflight_reclaim(limit, scratch=None):
    """Run opt-in preflight reclaim guard before the build when configured.

    Preserves legacy normal behavior when WL_PREFLIGHT_RECLAIM_PINS is unset.
    No environment lock-override is accepted; the guard verifies flock ownership.
    """
    pins = os.environ.get('WL_PREFLIGHT_RECLAIM_PINS', '').strip()
    if not pins:
        return
    manifest = os.environ.get('WL_PREFLIGHT_RECLAIM_MANIFEST', '').strip()
    guard_limit_raw = os.environ.get('WL_PREFLIGHT_RECLAIM_LIMIT_PERCENT', str(min(limit, 70)))
    if not re.fullmatch(r'[1-9][0-9]?', guard_limit_raw) or int(guard_limit_raw) > limit:
        raise ValueError(f'WL_PREFLIGHT_RECLAIM_LIMIT_PERCENT must be 1..{limit}')
    expected_mib = os.environ.get('WL_PREFLIGHT_RECLAIM_EXPECTED_MIB', '4096')
    buffer_mib = os.environ.get('WL_PREFLIGHT_RECLAIM_BUFFER_MIB', '512')
    if not re.fullmatch(r'[0-9]+', expected_mib) or not re.fullmatch(r'[0-9]+', buffer_mib):
        raise ValueError('WL_PREFLIGHT_RECLAIM_EXPECTED_MIB and _BUFFER_MIB must be non-negative integers')
    cmd = [
        sys.executable, '-I', '-B', str(ROOT / 'tools/preflight-reclaim.py'),
        'guard', '--apply', '--root', str(ROOT),
        '--limit-percent', guard_limit_raw, '--expected-mib', expected_mib,
        '--buffer-mib', buffer_mib, '--pins', pins,
    ]
    if manifest:
        cmd.extend(['--manifest', manifest])
    if scratch is not None:
        cmd.extend(['--json-out', str(Path(scratch) / 'preflight-reclaim.json')])
    done = subprocess.run(cmd, check=False)
    if done.returncode != 0:
        raise SystemExit(f'way-image: preflight reclaim guard refused start (exit {done.returncode})')


def main():
    if len(sys.argv) < 4 or sys.argv[2] != '--':
        raise SystemExit('usage: disk_peak.py LOG -- COMMAND ...')
    report = Path(sys.argv[1])
    scratch, _ = validated_paths(report)
    limit = limit_percent()
    run_preflight_reclaim(limit, scratch)
    baseline = shutil.disk_usage(ROOT)
    if over_limit(baseline, limit):
        raise SystemExit(f'way-image: drive is at or above {limit}%; build not started')
    peak = baseline.used
    scan_before = {path.name for pattern in ('expanded-*', 'nbd-*')
                   for path in scratch.glob(pattern)}
    child = subprocess.Popen(sys.argv[3:], start_new_session=True)
    stopped = False
    stop_error = None
    try:
        while True:
            usage = shutil.disk_usage(ROOT)
            peak = max(peak, usage.used)
            if over_limit(usage, limit):
                stop_error = stop_and_cleanup(child, report, scan_before)
                stopped = True
                status = 1
                break
            try:
                status = child.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
    except BaseException:
        issue = stop_and_cleanup(child, report, scan_before)
        if issue:
            print(f'way-image: {issue}', file=sys.stderr, flush=True)
        raise
    final = shutil.disk_usage(ROOT)
    peak = max(peak, final.used)
    line = (f'way-image disk peak: baseline_bytes={baseline.used} '
            f'peak_bytes={peak} delta_bytes={peak - baseline.used} '
            f'peak_percent={100 * peak / baseline.total:.1f} status={status}\n')
    report.write_text(line)
    print(line, end='', flush=True)
    if stopped:
        detail = stop_error or 'private session stopped and build scratch removed'
        print(f'way-image: drive reached {limit}%; {detail}', file=sys.stderr, flush=True)
    raise SystemExit(status)


if __name__ == '__main__':
    main()
