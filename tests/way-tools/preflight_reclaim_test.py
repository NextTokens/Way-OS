#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Focused host tests for tools/preflight-reclaim.py and image/disk_peak.py."""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools/preflight-reclaim.py'
DISK_PEAK = ROOT / 'image/disk_peak.py'


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PR = load_module('preflight_reclaim', TOOL)
DP = load_module('disk_peak', DISK_PEAK)


def write_compressible_file(path: Path, size_bytes: int, pattern: bytes = b'WayLinuxScratch0') -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    block = (pattern * ((4096 // len(pattern)) + 1))[:4096]
    with path.open('wb') as handle:
        rem = size_bytes
        while rem > 0:
            n = min(rem, len(block))
            handle.write(block[:n])
            rem -= n
        handle.flush()
        os.fsync(handle.fileno())
    return path.lstat().st_blocks * 512


def scratch_base() -> Path:
    env_scratch = os.environ.get('WL_TOOLS_TEST_SCRATCH')
    base = (Path(env_scratch) / 'preflight-reclaim-cases') if env_scratch else (ROOT / 'local/tmp/way-tools-test/preflight-reclaim-cases')
    base.mkdir(parents=True, exist_ok=True)
    return base


class FakeFilesystemTracker:
    """Tracks real physical byte changes under a synthetic repo against a simulated volume."""

    def __init__(self, repo_root: Path, total_bytes: int, initial_used_bytes: int) -> None:
        self.repo_root = repo_root
        self.total_bytes = total_bytes
        self.initial_used_bytes = initial_used_bytes
        self.initial_repo_bytes = self._repo_alloc()

    def _repo_alloc(self) -> int:
        seen: set[tuple[int, int]] = set()
        total = 0
        for r, ds, fs in os.walk(self.repo_root, followlinks=False):
            rp = Path(r)
            ds[:] = [d for d in ds if not (rp / d).is_symlink()]
            for fn in fs:
                try:
                    st = (rp / fn).lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                k = (st.st_dev, st.st_ino)
                if k not in seen:
                    seen.add(k)
                    total += st.st_blocks * 512
        return total

    def measure_fs(self, _root: Path) -> dict[str, int]:
        used = max(0, self.initial_used_bytes + (self._repo_alloc() - self.initial_repo_bytes))
        free = max(0, self.total_bytes - used)
        return {'total_bytes': self.total_bytes, 'used_bytes': used, 'free_bytes': free, 'available_bytes': free}

    def disk_usage(self, _root: Path) -> shutil._ntuple_diskusage:
        m = self.measure_fs(_root)
        return shutil._ntuple_diskusage(m['total_bytes'], m['used_bytes'], m['free_bytes'])


class PreflightReclaimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix='case-', dir=scratch_base()))
        self.repo = self.td / 'repo'
        self.repo.mkdir()
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                   GIT_AUTHOR_NAME='Test', GIT_AUTHOR_EMAIL='test@example.invalid',
                   GIT_COMMITTER_NAME='Test', GIT_COMMITTER_EMAIL='test@example.invalid')
        subprocess.run(['git', '-C', str(self.repo), 'init', '-q', '-b', 'main'], env=env, check=True)
        (self.repo / '.gitignore').write_text('local/\n', encoding='utf-8')
        (self.repo / 'tracked.txt').write_text('tracked\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(self.repo), 'add', '.gitignore', 'tracked.txt'], env=env, check=True)
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-q', '-m', 'init'], env=env, check=True)

        for rel in ('local/tmp', 'local/locks', 'local/s', 'local/sd', 'local/downloads', 'local/export'):
            (self.repo / rel).mkdir(parents=True, exist_ok=True)
        self.anchor = self.repo / 'local/downloads/pinned.bin'
        write_compressible_file(self.anchor, 64 * 1024, b'PINNED_DATA_1234')
        self.anchor_sha = PR.sha256_file(self.anchor)
        self.pins_file = self.td / 'pins.json'
        self.manifest_file = self.td / 'manifest.json'
        self._write_pins([{'path': 'local/downloads/pinned.bin', 'kind': 'file', 'sha256': self.anchor_sha}])

    def tearDown(self) -> None:
        shutil.rmtree(self.td, ignore_errors=True)

    def _write_pins(self, pins: list[dict]) -> None:
        self.pins_file.write_text(json.dumps({'schema_version': 1, 'pins': pins}, indent=2) + '\n', encoding='utf-8')

    def _write_manifest(self, entries: list[dict]) -> None:
        self.manifest_file.write_text(json.dumps({'schema_version': 1, 'entries': entries}, indent=2) + '\n', encoding='utf-8')

    def test_01_baseline_noop_preserves_normal_behavior(self) -> None:
        walk = self.repo / 'local/sd/walk-fixture-a'
        disk = walk / 'installed.qcow2'
        write_compressible_file(disk, 2 * 1024 * 1024)
        verdict = walk / 'verdict.json'
        verdict.write_text('{"verdict": "PASS"}\n', encoding='utf-8')
        self._write_manifest([{
            'id': 'walk-a', 'mode': 'lossless-archive',
            'path': 'local/sd/walk-fixture-a/installed.qcow2',
            'archive_dir': 'local/tmp/walk-archives',
            'closed_receipt': 'local/sd/walk-fixture-a/verdict.json',
            'closed_receipt_expect': {'verdict': 'PASS'},
        }])
        tracker = FakeFilesystemTracker(self.repo, 100 * 1024 * 1024, 55 * 1024 * 1024)
        with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
            rc = PR.main([
                'run', '--apply', '--root', str(self.repo), '--limit-percent', '70',
                '--expected-mib', '2', '--buffer-mib', '1',
                '--pins', str(self.pins_file), '--manifest', str(self.manifest_file),
                '--', sys.executable, '-c', 'raise SystemExit(9)',
            ])
        self.assertEqual(rc, 9)
        self.assertTrue(disk.is_file())
        self.assertFalse((self.repo / 'local/tmp/walk-archives').exists())

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('WL_PREFLIGHT_RECLAIM_PINS', None)
            with mock.patch.object(DP.subprocess, 'run') as sub_run:
                DP.run_preflight_reclaim(85, self.repo / 'local/tmp')
                sub_run.assert_not_called()

    def test_02_lossless_archive_readback_restore_and_skip_already_archived(self) -> None:
        walk = self.repo / 'local/sd/walk-fixture-b'
        disk = walk / 'installed.qcow2'
        write_compressible_file(disk, 2 * 1024 * 1024, b'WalkDiskPayload0')
        orig_sha = PR.sha256_file(disk)
        orig_st = disk.lstat()
        verdict = walk / 'verdict.json'
        verdict.write_text('{"verdict": "PASS"}\n', encoding='utf-8')
        unregistered = self.repo / 'local/tmp/unregistered-scratch.bin'
        write_compressible_file(unregistered, 2 * 1024 * 1024, b'KeepMeUntouched0')
        planned_input = self.td / 'planned-iso.bin'
        measured_alloc = write_compressible_file(planned_input, 1 * 1024 * 1024, b'IsoInputBytes000')

        self._write_manifest([{
            'id': 'walk-b-installed', 'mode': 'lossless-archive',
            'path': 'local/sd/walk-fixture-b/installed.qcow2',
            'archive_dir': 'local/tmp/walk-archives',
            'closed_receipt': 'local/sd/walk-fixture-b/verdict.json',
            'closed_receipt_expect': {'verdict': 'PASS'},
            'estimated_savings_ratio': 0.9,
        }])

        tracker = FakeFilesystemTracker(self.repo, 100 * 1024 * 1024, 69 * 1024 * 1024)
        with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
            rc, rep = PR.run_guard(
                root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=1024 * 1024,
                measure_inputs=[planned_input], pins_file=self.pins_file, manifest_file=self.manifest_file,
                min_archive_savings_bytes=256 * 1024, held_lock_fd=None, apply=True,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(rep['action'], 'reclaimed_and_admitted')
        self.assertEqual(rep['measured_input_bytes'], measured_alloc)
        self.assertTrue(rep['admitted'])
        self.assertTrue(rep['post_reclaim_pins_verified'])
        self.assertEqual(len(rep['reclaimed']), 1)
        self.assertTrue(rep['reclaimed'][0]['full_decode_verified'])
        self.assertFalse(disk.exists())
        self.assertTrue(verdict.is_file())
        self.assertTrue(unregistered.is_file())

        receipt_path = Path(rep['reclaimed'][0]['receipt'])
        self.assertTrue(receipt_path.is_file())
        with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
            rc2, rep2 = PR.run_guard(
                root=self.repo, limit_percent=70, expected_bytes=5 * 1024 * 1024, buffer_bytes=0,
                measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                min_archive_savings_bytes=256 * 1024, held_lock_fd=None, apply=False,
            )
        self.assertEqual(rc2, 1)
        self.assertEqual(len(rep2['skipped_already_archived']), 1)
        self.assertEqual(rep2['skipped_already_archived'][0]['status'], 'already_archived')
        self.assertEqual(len(rep2['eligible_candidates']), 0)

        restored = PR.restore_archived_file(self.repo, receipt_path)
        self.assertEqual(restored['sha256'], orig_sha)
        self.assertTrue(disk.is_file())
        self.assertEqual(PR.sha256_file(disk), orig_sha)
        rst = disk.lstat()
        self.assertEqual(stat.S_IMODE(rst.st_mode), stat.S_IMODE(orig_st.st_mode))
        self.assertEqual(rst.st_mtime_ns, orig_st.st_mtime_ns)

    def test_03_verified_duplicate_readback_and_corrupt_duplicate_refusal(self) -> None:
        cache = self.repo / 'local/tmp/cache-copy/media.bin'
        write_compressible_file(cache, 2 * 1024 * 1024, b'CanonicalMedia00')
        ext_dup = self.repo / 'local/downloads/canonical-media.bin'
        write_compressible_file(ext_dup, 2 * 1024 * 1024, b'CanonicalMedia00')
        dup_sha = PR.sha256_file(ext_dup)
        closed_rec = self.repo / 'local/tmp/cache-copy/closed.json'
        closed_rec.write_text('{"state": "closed"}\n', encoding='utf-8')
        self._write_pins([
            {'path': 'local/downloads/pinned.bin', 'kind': 'file', 'sha256': self.anchor_sha},
            {'path': 'local/downloads/canonical-media.bin', 'kind': 'file', 'sha256': dup_sha},
        ])
        self._write_manifest([{
            'id': 'dup-media', 'mode': 'verified-duplicate',
            'path': 'local/tmp/cache-copy/media.bin',
            'duplicate_of': 'local/downloads/canonical-media.bin',
            'expected_sha256': dup_sha,
            'closed_receipt': 'local/tmp/cache-copy/closed.json',
            'closed_receipt_expect': {'state': 'closed'},
        }])
        tracker = FakeFilesystemTracker(self.repo, 100 * 1024 * 1024, 71 * 1024 * 1024)
        with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
            rc, rep = PR.run_guard(
                root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=0,
                measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                min_archive_savings_bytes=0, held_lock_fd=None, apply=True,
            )
        self.assertEqual(rc, 0)
        self.assertFalse(cache.exists())
        self.assertTrue(ext_dup.is_file())
        self.assertEqual(PR.sha256_file(ext_dup), dup_sha)
        self.assertTrue(rep['reclaimed'][0]['readback_verified_before_unlink'])

        cache_bad = self.repo / 'local/tmp/cache-copy/bad-media.bin'
        write_compressible_file(cache_bad, 2 * 1024 * 1024, b'DifferentBytes99')
        self._write_manifest([{
            'id': 'dup-bad', 'mode': 'verified-duplicate',
            'path': 'local/tmp/cache-copy/bad-media.bin',
            'duplicate_of': 'local/downloads/canonical-media.bin',
            'closed_receipt': 'local/tmp/cache-copy/closed.json',
            'closed_receipt_expect': {'state': 'closed'},
        }])
        with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
            with self.assertRaises(PR.GuardError):
                PR.run_guard(
                    root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=0,
                    measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                    min_archive_savings_bytes=0, held_lock_fd=None, apply=True,
                )
        self.assertTrue(cache_bad.is_file())

    def test_04_busy_locks_real_fd_ownership_ancestor_flock_and_open_file_refusal(self) -> None:
        cache = self.repo / 'local/tmp/busy-case/item.bin'
        write_compressible_file(cache, 2 * 1024 * 1024, b'BusyItemPayload0')
        ext_dup = self.repo / 'local/downloads/busy-dup.bin'
        write_compressible_file(ext_dup, 2 * 1024 * 1024, b'BusyItemPayload0')
        rec = self.repo / 'local/tmp/busy-case/closed.json'
        rec.write_text('{"state": "closed"}\n', encoding='utf-8')
        self._write_manifest([{
            'id': 'busy-item', 'mode': 'verified-duplicate',
            'path': 'local/tmp/busy-case/item.bin',
            'duplicate_of': 'local/downloads/busy-dup.bin',
            'closed_receipt': 'local/tmp/busy-case/closed.json',
            'closed_receipt_expect': {'state': 'closed'},
        }])

        lane_lock = self.repo / 'local/locks/lane-heavy.lock'
        lane_lock.touch()
        fake_file = self.td / 'unrelated.lock'
        fake_file.touch()

        # 1. Peer (non-ancestor) process holding lane-heavy.lock MUST fail closed
        holder = subprocess.Popen(
            [sys.executable, '-I', '-B', '-c',
             f'import fcntl, os, sys; fd=os.open({str(lane_lock)!r}, os.O_RDWR); '
             f'fcntl.flock(fd, fcntl.LOCK_EX); sys.stdout.write("LOCKED\\n"); sys.stdout.flush(); sys.stdin.read()'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            assert holder.stdout is not None and holder.stdout.readline().strip() == 'LOCKED'
            tracker = FakeFilesystemTracker(self.repo, 100 * 1024 * 1024, 71 * 1024 * 1024)
            with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
                with self.assertRaises(PR.GuardError):
                    PR.run_guard(
                        root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=0,
                        measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                        min_archive_savings_bytes=0, held_lock_fd=None, apply=True,
                    )
            self.assertTrue(cache.is_file())
        finally:
            if holder.stdin:
                holder.stdin.close()
            if holder.stdout:
                holder.stdout.close()
            holder.wait(timeout=5)

        lfd = os.open(str(lane_lock), os.O_RDWR)
        ffd = os.open(str(fake_file), os.O_RDWR)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(ffd, fcntl.LOCK_EX | fcntl.LOCK_NB)

            # 2. Same-PID lock without explicit --held-lock-fd fails closed
            with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
                with self.assertRaises(PR.GuardError):
                    PR.run_guard(
                        root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=0,
                        measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                        min_archive_savings_bytes=0, held_lock_fd=None, apply=True,
                    )
            self.assertTrue(cache.is_file())

            # 3. Fake --held-lock-fd pointing to unrelated file fails closed
            with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
                with self.assertRaises(PR.GuardError):
                    PR.run_guard(
                        root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=0,
                        measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                        min_archive_savings_bytes=0, held_lock_fd=ffd, apply=True,
                    )
            self.assertTrue(cache.is_file())

            # 4. Genuine caller-owned --held-lock-fd verified in child subprocess via pass_fds
            child_code = (
                f'import importlib.util; from pathlib import Path; '
                f'spec=importlib.util.spec_from_file_location("pr", {str(TOOL)!r}); '
                f'pr=importlib.util.module_from_spec(spec); spec.loader.exec_module(pr); '
                f'pr._verify_inherited_lock_fd(Path({str(lane_lock)!r}), {lfd})'
            )
            done = subprocess.run([sys.executable, '-I', '-B', '-c', child_code], pass_fds=(lfd,), capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)

            # 5. Open target file refused even when caller owns lane-heavy.lock
            with cache.open('rb'):
                with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
                    with self.assertRaises(PR.GuardError):
                        PR.run_guard(
                            root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=0,
                            measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                            min_archive_savings_bytes=0, held_lock_fd=lfd, apply=True,
                        )
            self.assertTrue(cache.is_file())
        finally:
            fcntl.flock(lfd, fcntl.LOCK_UN)
            fcntl.flock(ffd, fcntl.LOCK_UN)
            os.close(lfd)
            os.close(ffd)

        # 6. Strict ancestor flock -x (both inherited and -o closed FD) verified via kernel fdinfo
        flock_bin = shutil.which('flock')
        if flock_bin:
            for extra in ([], ['-o']):
                probe = (
                    f'import importlib.util\nfrom pathlib import Path\n'
                    f'spec=importlib.util.spec_from_file_location("pr", {str(TOOL)!r})\n'
                    f'pr=importlib.util.module_from_spec(spec); spec.loader.exec_module(pr)\n'
                    f'with pr.HeavyLaneGuardLock(Path({str(self.repo)!r}), None):\n    pass\n'
                )
                done = subprocess.run([flock_bin, '-x', *extra, str(lane_lock), sys.executable, '-I', '-B', '-c', probe],
                                      capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)

    def test_05_forbidden_git_tracked_dir_symlink_hardlink_and_bad_receipt_refused(self) -> None:
        rec = self.repo / 'local/tmp/rec.json'
        rec.write_text('{"verdict": "PASS"}\n', encoding='utf-8')
        dup = self.repo / 'local/downloads/dup.bin'
        write_compressible_file(dup, 64 * 1024, b'D')
        protected = PR.verify_protected_pins(self.repo, self.pins_file, required=True)

        exp_file = self.repo / 'local/export/store.bin'
        write_compressible_file(exp_file, 64 * 1024, b'D')
        self._write_manifest([{'id': 'e1', 'mode': 'verified-duplicate', 'path': 'local/export/store.bin',
                               'duplicate_of': 'local/downloads/dup.bin', 'closed_receipt': 'local/tmp/rec.json'}])
        with self.assertRaises(PR.GuardError):
            PR.load_and_validate_manifest(self.repo, self.manifest_file, protected)

        d_target = self.repo / 'local/tmp/some-dir'
        d_target.mkdir()
        self._write_manifest([{'id': 'e2', 'mode': 'verified-duplicate', 'path': 'local/tmp/some-dir',
                               'duplicate_of': 'local/downloads/dup.bin', 'closed_receipt': 'local/tmp/rec.json'}])
        with self.assertRaises(PR.GuardError):
            PR.load_and_validate_manifest(self.repo, self.manifest_file, protected)

        sym_target = self.repo / 'local/tmp/sym.bin'
        os.symlink(str(dup), sym_target)
        self._write_manifest([{'id': 'e3', 'mode': 'verified-duplicate', 'path': 'local/tmp/sym.bin',
                               'duplicate_of': 'local/downloads/dup.bin', 'closed_receipt': 'local/tmp/rec.json'}])
        with self.assertRaises(PR.GuardError):
            PR.load_and_validate_manifest(self.repo, self.manifest_file, protected)

        hl_target = self.repo / 'local/tmp/hl.bin'
        os.link(dup, hl_target)
        self._write_manifest([{'id': 'e4', 'mode': 'verified-duplicate', 'path': 'local/tmp/hl.bin',
                               'duplicate_of': 'local/downloads/dup.bin', 'closed_receipt': 'local/tmp/rec.json'}])
        with self.assertRaises(PR.GuardError):
            PR.load_and_validate_manifest(self.repo, self.manifest_file, protected)

        ok_file = self.repo / 'local/tmp/ok.bin'
        write_compressible_file(ok_file, 64 * 1024, b'D')
        self._write_manifest([{'id': 'e5', 'mode': 'verified-duplicate', 'path': 'local/tmp/ok.bin',
                               'duplicate_of': 'local/downloads/dup.bin', 'closed_receipt': 'local/tmp/rec.json',
                               'closed_receipt_expect': {'verdict': 'FAIL'}}])
        with self.assertRaises(PR.GuardError):
            PR.load_and_validate_manifest(self.repo, self.manifest_file, protected)

        self._write_manifest([{'id': 'e6', 'mode': 'verified-duplicate', 'path': 'tracked.txt',
                               'duplicate_of': 'local/downloads/dup.bin', 'closed_receipt': 'local/tmp/rec.json'}])
        with self.assertRaises(PR.GuardError):
            PR.load_and_validate_manifest(self.repo, self.manifest_file, protected)

        self._write_manifest([{'id': 'e7', 'mode': 'lossless-archive', 'path': 'local/tmp/ok.bin',
                               'archive_dir': 'local/export/bad-arch', 'closed_receipt': 'local/tmp/rec.json'}])
        with self.assertRaises(PR.GuardError):
            PR.load_and_validate_manifest(self.repo, self.manifest_file, protected)

    def test_06_pin_tamper_insufficient_pool_and_limit_bounds(self) -> None:
        for bad in (0, -5, 86, 99):
            with self.assertRaises(PR.GuardError):
                PR.parse_limit_percent(bad)

        cache = self.repo / 'local/tmp/small/item.bin'
        write_compressible_file(cache, 256 * 1024, b'SmallPayload0000')
        dup = self.repo / 'local/downloads/small-dup.bin'
        write_compressible_file(dup, 256 * 1024, b'SmallPayload0000')
        rec = self.repo / 'local/tmp/small/closed.json'
        rec.write_text('{"state": "closed"}\n', encoding='utf-8')
        self._write_manifest([{
            'id': 'small-item', 'mode': 'verified-duplicate',
            'path': 'local/tmp/small/item.bin',
            'duplicate_of': 'local/downloads/small-dup.bin',
            'closed_receipt': 'local/tmp/small/closed.json',
            'closed_receipt_expect': {'state': 'closed'},
        }])
        sentinel = self.td / 'must-not-exist'
        tracker = FakeFilesystemTracker(self.repo, 100 * 1024 * 1024, 71 * 1024 * 1024)
        with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
            rc = PR.main([
                'run', '--apply', '--root', str(self.repo), '--limit-percent', '70',
                '--expected-mib', '5', '--buffer-mib', '0',
                '--pins', str(self.pins_file), '--manifest', str(self.manifest_file),
                '--', sys.executable, '-c', f'from pathlib import Path; Path({str(sentinel)!r}).write_text("x")',
            ])
        self.assertEqual(rc, 1)
        self.assertFalse(sentinel.exists())
        self.assertTrue(cache.is_file())

        self.anchor.write_bytes(b'tampered')
        with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
            with self.assertRaises(PR.GuardError):
                PR.run_guard(
                    root=self.repo, limit_percent=70, expected_bytes=0, buffer_bytes=0,
                    measure_inputs=[], pins_file=self.pins_file, manifest_file=self.manifest_file,
                    min_archive_savings_bytes=0, held_lock_fd=None, apply=True,
                )
        self.assertTrue(cache.is_file())

        with mock.patch.dict(os.environ, {'WL_PREFLIGHT_RECLAIM_PINS': str(self.pins_file), 'WL_PREFLIGHT_RECLAIM_LIMIT_PERCENT': '80'}, clear=False):
            with self.assertRaises(ValueError):
                DP.run_preflight_reclaim(70)

    def test_07_real_disk_peak_preflight_wiring_constrained_budget(self) -> None:
        # Part A: Synthetic constrained budget (71 MiB/100 MiB > 70% limit) routed end-to-end
        # through image/disk_peak.py -> tools/preflight-reclaim.py with real lossless-archive
        walk = self.repo / 'local/sd/walk-peak-a'
        disk = walk / 'installed.qcow2'
        write_compressible_file(disk, 2 * 1024 * 1024, b'DiskPeakArchive0')
        verdict = walk / 'verdict.json'
        verdict.write_text('{"verdict": "PASS"}\n', encoding='utf-8')
        self._write_manifest([{
            'id': 'walk-peak-a', 'mode': 'lossless-archive',
            'path': 'local/sd/walk-peak-a/installed.qcow2',
            'archive_dir': 'local/tmp/walk-archives',
            'closed_receipt': 'local/sd/walk-peak-a/verdict.json',
            'closed_receipt_expect': {'verdict': 'PASS'},
            'estimated_savings_ratio': 0.9,
        }])
        build_scratch = self.repo / 'local/tmp/build-case-a'
        build_scratch.mkdir(parents=True, exist_ok=True)
        report_log = build_scratch / 'disk-peak.log'
        ran_marker = build_scratch / 'ran.ok'
        tracker = FakeFilesystemTracker(self.repo, 100 * 1024 * 1024, 71 * 1024 * 1024)

        real_run = subprocess.run

        def invoke_guard_inproc(cmd: list[str], *args, **kwargs):
            if len(cmd) >= 4 and Path(str(cmd[3])).name == 'preflight-reclaim.py':
                with mock.patch.object(PR, 'measure_fs', side_effect=tracker.measure_fs):
                    rc = PR.main(cmd[4:] + ['--min-archive-savings-mib', '1'])
                return mock.Mock(returncode=rc)
            return real_run(cmd, *args, **kwargs)

        env_a = {
            'TMPDIR': str(build_scratch),
            'WL_IMAGE_SCRATCH': str(build_scratch),
            'WL_DISK_PEAK_LIMIT_PERCENT': '70',
            'WL_PREFLIGHT_RECLAIM_PINS': str(self.pins_file),
            'WL_PREFLIGHT_RECLAIM_MANIFEST': str(self.manifest_file),
            'WL_PREFLIGHT_RECLAIM_LIMIT_PERCENT': '70',
            'WL_PREFLIGHT_RECLAIM_EXPECTED_MIB': '0',
            'WL_PREFLIGHT_RECLAIM_BUFFER_MIB': '0',
        }
        argv_a = [
            'disk_peak.py', str(report_log), '--',
            sys.executable, '-I', '-B', '-c', f'from pathlib import Path; Path({str(ran_marker)!r}).write_text("ok")',
        ]
        with mock.patch.object(DP, 'ROOT', self.repo), \
             mock.patch.object(DP.shutil, 'disk_usage', side_effect=tracker.disk_usage), \
             mock.patch.object(DP.subprocess, 'run', side_effect=invoke_guard_inproc), \
             mock.patch.dict(os.environ, env_a, clear=False), \
             mock.patch.object(sys, 'argv', argv_a):
            with self.assertRaises(SystemExit) as cm:
                DP.main()
        self.assertEqual(cm.exception.code, 0)
        self.assertTrue(ran_marker.is_file())
        self.assertFalse(disk.exists())
        receipt_a = json.loads((build_scratch / 'preflight-reclaim.json').read_text(encoding='utf-8'))
        self.assertEqual(receipt_a['action'], 'reclaimed_and_admitted')
        self.assertTrue(receipt_a['admitted'])
        self.assertTrue(receipt_a['reclaimed'][0]['full_decode_verified'])
        self.assertIn('status=0', report_log.read_text(encoding='utf-8'))

        # Negative case: insufficient pool refuses build start without launching wrapped command
        never_ran = build_scratch / 'must-not-run'
        env_neg = dict(env_a, WL_PREFLIGHT_RECLAIM_EXPECTED_MIB='10')
        argv_neg = [
            'disk_peak.py', str(report_log), '--',
            sys.executable, '-I', '-B', '-c', f'from pathlib import Path; Path({str(never_ran)!r}).write_text("bad")',
        ]
        with mock.patch.object(DP, 'ROOT', self.repo), \
             mock.patch.object(DP.shutil, 'disk_usage', side_effect=tracker.disk_usage), \
             mock.patch.object(DP.subprocess, 'run', side_effect=invoke_guard_inproc), \
             mock.patch.dict(os.environ, env_neg, clear=False), \
             mock.patch.object(sys, 'argv', argv_neg):
            with self.assertRaises(SystemExit) as cm_neg:
                DP.main()
        self.assertIn('preflight reclaim guard refused start', str(cm_neg.exception))
        self.assertFalse(never_ran.exists())

        # Part B: Unmocked subprocess chain under real flock -x and real os.statvfs
        # (flock -> image/disk_peak.py -> tools/preflight-reclaim.py guard --apply -> wrapped cmd)
        (self.repo / 'image').mkdir(exist_ok=True)
        (self.repo / 'tools').mkdir(exist_ok=True)
        shutil.copy2(DISK_PEAK, self.repo / 'image/disk_peak.py')
        shutil.copy2(TOOL, self.repo / 'tools/preflight-reclaim.py')

        dup_src = self.repo / 'local/tmp/live-cache/reclaimable.bin'
        dup_ext = self.repo / 'local/downloads/canonical-live.bin'
        write_compressible_file(dup_src, 16 * 1024 * 1024, b'LiveWireBudget00')
        write_compressible_file(dup_ext, 16 * 1024 * 1024, b'LiveWireBudget00')
        live_sha = PR.sha256_file(dup_ext)
        live_closed = self.repo / 'local/tmp/live-cache/closed.json'
        live_closed.write_text('{"closed": true}\n', encoding='utf-8')
        self._write_pins([
            {'path': 'local/downloads/pinned.bin', 'kind': 'file', 'sha256': self.anchor_sha},
            {'path': 'local/downloads/canonical-live.bin', 'kind': 'file', 'sha256': live_sha},
        ])
        self._write_manifest([{
            'id': 'live-dup-16m', 'mode': 'verified-duplicate',
            'path': 'local/tmp/live-cache/reclaimable.bin',
            'duplicate_of': 'local/downloads/canonical-live.bin',
            'expected_sha256': live_sha,
            'closed_receipt': 'local/tmp/live-cache/closed.json',
            'closed_receipt_expect': {'closed': True},
        }])

        live_usage = shutil.disk_usage(self.repo)
        used_pct = (live_usage.used * 100) // live_usage.total
        flock_bin = shutil.which('flock')
        if flock_bin and used_pct <= 84 and live_usage.total >= 64 * 1024 * 1024:
            guard_limit = used_pct + 1
            limit_bytes = (live_usage.total * guard_limit) // 100
            headroom_mib = max(0, (limit_bytes - live_usage.used) // (1024 * 1024))
            expected_mib = headroom_mib + 6  # exceeds guard_limit by ~6 MiB; 16 MiB reclaim clears it

            live_scratch = self.repo / 'local/tmp/build-case-b'
            live_scratch.mkdir(parents=True, exist_ok=True)
            live_log = live_scratch / 'disk-peak.log'
            live_ok = live_scratch / 'live-ran.ok'
            lane_lock = self.repo / 'local/locks/lane-heavy.lock'

            live_env = dict(os.environ,
                            TMPDIR=str(live_scratch),
                            WL_IMAGE_SCRATCH=str(live_scratch),
                            WL_DISK_PEAK_LIMIT_PERCENT=str(guard_limit),
                            WL_PREFLIGHT_RECLAIM_PINS=str(self.pins_file),
                            WL_PREFLIGHT_RECLAIM_MANIFEST=str(self.manifest_file),
                            WL_PREFLIGHT_RECLAIM_LIMIT_PERCENT=str(guard_limit),
                            WL_PREFLIGHT_RECLAIM_EXPECTED_MIB=str(expected_mib),
                            WL_PREFLIGHT_RECLAIM_BUFFER_MIB='0')
            live_env.pop('WL_IMAGE_OUT', None)
            done = subprocess.run(
                [flock_bin, '-x', str(lane_lock), sys.executable, '-I', '-B',
                 str(self.repo / 'image/disk_peak.py'), str(live_log), '--',
                 sys.executable, '-I', '-B', '-c', f'from pathlib import Path; Path({str(live_ok)!r}).write_text("ok")'],
                env=live_env, capture_output=True, text=True,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertTrue(live_ok.is_file())
            self.assertFalse(dup_src.exists())
            self.assertTrue(dup_ext.is_file())
            self.assertEqual(PR.sha256_file(dup_ext), live_sha)
            live_rec = json.loads((live_scratch / 'preflight-reclaim.json').read_text(encoding='utf-8'))
            self.assertEqual(live_rec['action'], 'reclaimed_and_admitted')
            self.assertTrue(live_rec['admitted'])
            self.assertTrue(live_rec['post_reclaim_pins_verified'])
            self.assertIn('status=0', live_log.read_text(encoding='utf-8'))

            # Unmocked negative control: deficit exceeds verified pool -> refuses without running command or deleting file
            small_src = self.repo / 'local/tmp/live-cache/small-keep.bin'
            small_ext = self.repo / 'local/downloads/small-keep-ext.bin'
            write_compressible_file(small_src, 256 * 1024, b'KeepOnRefusal000')
            write_compressible_file(small_ext, 256 * 1024, b'KeepOnRefusal000')
            self._write_manifest([{
                'id': 'small-keep', 'mode': 'verified-duplicate',
                'path': 'local/tmp/live-cache/small-keep.bin',
                'duplicate_of': 'local/downloads/small-keep-ext.bin',
                'closed_receipt': 'local/tmp/live-cache/closed.json',
                'closed_receipt_expect': {'closed': True},
            }])
            live_never = live_scratch / 'live-must-not-run'
            neg_env = dict(live_env, WL_PREFLIGHT_RECLAIM_EXPECTED_MIB=str(headroom_mib + 128))
            done_neg = subprocess.run(
                [flock_bin, '-x', str(lane_lock), sys.executable, '-I', '-B',
                 str(self.repo / 'image/disk_peak.py'), str(live_log), '--',
                 sys.executable, '-I', '-B', '-c', f'from pathlib import Path; Path({str(live_never)!r}).write_text("bad")'],
                env=neg_env, capture_output=True, text=True,
            )
            self.assertNotEqual(done_neg.returncode, 0)
            self.assertIn('preflight reclaim guard refused start', done_neg.stderr)
            self.assertFalse(live_never.exists())
            self.assertTrue(small_src.is_file())


    def test_08_strict_limit_and_explicit_closed_receipt(self) -> None:
        self.assertEqual(PR.limit_bytes_for(100, 70), 69)
        self.assertEqual(PR.limit_bytes_for(101, 70), 70)
        receipt = self.repo / 'local/closure.json'
        receipt.write_text('{"verdict": "PASS"}', encoding='utf-8')
        entry = {'id': 'closure', 'closed_receipt': str(receipt.relative_to(self.repo))}
        with self.assertRaisesRegex(PR.GuardError, 'requires an expected'):
            PR._verify_closed_receipt(self.repo, entry)

        entry['closed_receipt_expect'] = {'verdict': 'PASS'}
        self.assertEqual(PR._verify_closed_receipt(self.repo, entry)['sha256'], PR.sha256_file(receipt))
        for invalid, expected in (('not JSON', 'invalid JSON'), ('[]', 'JSON object')):
            receipt.write_text(invalid, encoding='utf-8')
            with self.assertRaisesRegex(PR.GuardError, expected):
                PR._verify_closed_receipt(self.repo, entry)


if __name__ == '__main__':
    unittest.main(verbosity=2)
