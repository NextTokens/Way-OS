#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail-closed preflight disk-headroom guard and verified-artifact reclaim helper.

Runs before planned disk-heavy work so explicitly designated reproducible cache
or closed scratch files are reclaimed before reaching the 70% physical VM start
threshold rather than failing at the threshold.

Safety model:
  - Preserves legacy normal behavior when unconfigured or when current usage
    plus projected work and safety reserve already fits under the threshold
    (default 70%, strictly capped at 85%).
  - Operates only on single git-ignored regular files (st_nlink == 1) strictly
    under <root>/local/ listed in an explicit manifest; never recursive directory
    deletion, never git/worktree/export stores, reference images, or lease assets.
  - Every eviction requires both a verified positive closed receipt and full
    content readback before unlink:
      * verified-duplicate: size + SHA-256 readback of a distinct-inode external
        immutable duplicate before and after unlink.
      * lossless-archive: zstd --check compression + full streaming zstd -qdc
        SHA-256 readback + fsynced restoration receipt (with restore subcommand).
  - Verifies protected pins before and after reclaim, checks target files are
    closed, and enforces kernel-verified flock ownership on lane-heavy.lock
    (non-blocking acquire, explicit --held-lock-fd, or strict-ancestor flock;
    no environment override).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Iterator

DEFAULT_LIMIT_PERCENT = 70
MAX_LIMIT_PERCENT = 85
DEFAULT_BUFFER_MIB = 512
DEFAULT_MIN_ARCHIVE_SAVINGS_MIB = 64

SECONDARY_LOCKS = (
    'build.0', 'build.1', 'kguest-disk.lock',
    'image-kernel.lock', 'host-suite.lock', 'host-suite-product.lock',
)

FORBIDDEN_SUBTREES = frozenset({
    '.git', 'linux', 'local/export', 'local/toolroot',
    'local/toolroot-debian', 'local/downloads', 'local/archive', 'local/locks',
})


class GuardError(RuntimeError):
    """Fail-closed configuration, lock, pin, busy, or verification error."""


def default_root() -> Path:
    return Path(__file__).resolve().parent.parent


def sha256_file(path: Path) -> str:
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def parse_limit_percent(value: int) -> int:
    if not isinstance(value, int) or value < 1 or value > MAX_LIMIT_PERCENT:
        raise GuardError(f'limit percent must be 1..{MAX_LIMIT_PERCENT}, got {value!r}')
    return value


def measure_fs(root: Path) -> dict[str, int]:
    st = os.statvfs(str(root))
    total = st.f_blocks * st.f_frsize
    free = st.f_bfree * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    if total <= 0:
        raise GuardError(f'invalid filesystem size for {root}')
    return {'total_bytes': total, 'used_bytes': total - free, 'free_bytes': free, 'available_bytes': avail}


def limit_bytes_for(total_bytes: int, limit_percent: int) -> int:
    return (total_bytes * limit_percent - 1) // 100


def same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return all(getattr(a, k) == getattr(b, k) for k in (
        'st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_nlink',
    ))


def resolve_zstd(root: Path) -> str:
    tr = root / 'local/toolroot-debian/usr/bin/zstd'
    if tr.is_file() and os.access(tr, os.X_OK):
        return str(tr)
    found = shutil.which('zstd')
    if found:
        return found
    raise GuardError('zstd binary not found in toolroot or PATH')


def _iter_regular_stats(root: Path) -> Iterator[os.stat_result]:
    for r, ds, fs in os.walk(root, followlinks=False):
        rp = Path(r)
        ds[:] = [d for d in ds if not (rp / d).is_symlink()]
        for fn in fs:
            try:
                st = (rp / fn).lstat()
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                yield st


def measure_inputs_bytes(paths: list[Path]) -> tuple[int, list[dict[str, Any]]]:
    seen: set[tuple[int, int]] = set()
    total = 0
    details: list[dict[str, Any]] = []
    for raw in paths:
        p = raw.resolve()
        if not p.exists():
            raise GuardError(f'measured input does not exist: {raw}')
        part = 0
        if p.is_file():
            stats = [p.lstat()]
        elif p.is_dir():
            stats = list(_iter_regular_stats(p))
        else:
            raise GuardError(f'measured input must be file or directory: {raw}')
        for st in stats:
            key = (st.st_dev, st.st_ino)
            if key not in seen:
                seen.add(key)
                alloc = st.st_blocks * 512
                part += alloc
                total += alloc
        details.append({'path': str(p), 'allocated_bytes': part})
    return total, details


def resolve_no_symlink(root_real: Path, raw: str | Path, *, require_local: bool) -> Path:
    p = Path(raw)
    if '..' in p.parts or '.' in p.parts:
        raise GuardError(f'relative traversal refused: {raw}')
    cand = p if p.is_absolute() else (root_real / p)
    try:
        rel = cand.relative_to(root_real)
    except ValueError as exc:
        raise GuardError(f'path outside repository root: {raw}') from exc
    if require_local and (len(rel.parts) < 2 or rel.parts[0] != 'local'):
        raise GuardError(f'path must lie strictly under local/: {raw}')
    cur = root_real
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise GuardError(f'symlink component refused: {cur}')
    return cand


def open_dir_nofollow(path: Path, expected_dev: int) -> int:
    if not path.is_absolute() or '..' in path.parts or '.' in path.parts:
        raise GuardError(f'invalid directory path: {path}')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_dev != expected_dev:
            raise GuardError(f'directory check failed at {path}')
        fd_link = Path(f'/proc/self/fd/{fd}')
        if fd_link.exists() and os.readlink(str(fd_link)) != str(path):
            raise GuardError(f'descriptor path mismatch at {path}')
        return fd
    except BaseException:
        os.close(fd)
        raise


def unlink_single_verified_file(target: Path, expected_stat: os.stat_result) -> None:
    """Unlink one regular file through an O_NOFOLLOW parent dir_fd after stat match."""
    parent_fd = open_dir_nofollow(target.parent, expected_stat.st_dev)
    try:
        cur = os.lstat(target.name, dir_fd=parent_fd)
        if not stat.S_ISREG(cur.st_mode) or not same_file(expected_stat, cur):
            raise GuardError(f'file changed before unlink: {target}')
        if cur.st_nlink != 1:
            raise GuardError(f'refusing unlink when st_nlink != 1: {target}')
        os.unlink(target.name, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', dir=path.parent, prefix='.receipt-', delete=False, encoding='utf-8') as handle:
        tmp = Path(handle.name)
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    dfd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _process_ancestry_pids(*, include_self: bool = True) -> set[int]:
    pids: set[int] = set()
    cur = os.getpid()
    while cur > 1 and cur not in pids:
        if include_self or cur != os.getpid():
            pids.add(cur)
        try:
            fields = Path(f'/proc/{cur}/stat').read_text(encoding='utf-8').rsplit(')', 1)[1].split()
            cur = int(fields[1])
        except (OSError, IndexError, ValueError):
            break
    return pids


def _fdinfo_holds_flock(fdinfo: Path, lst: os.stat_result, allowed_holders: set[int]) -> bool:
    dev_ino = f'{os.major(lst.st_dev):02x}:{os.minor(lst.st_dev):02x}:{lst.st_ino}'
    try:
        text = fdinfo.read_text(encoding='utf-8')
    except OSError:
        return False
    for line in text.splitlines():
        if not line.startswith('lock:'):
            continue
        parts = line.split()
        # Format: lock: 1: FLOCK ADVISORY WRITE <pid> <maj>:<min>:<ino> ...
        if len(parts) >= 7 and parts[2] == 'FLOCK' and parts[4] == 'WRITE' and parts[6] == dev_ino:
            try:
                if int(parts[5]) in allowed_holders:
                    return True
            except ValueError:
                continue
    return False


def _verify_inherited_lock_fd(lock_path: Path, fd: int) -> None:
    """Verify explicit --held-lock-fd refers to lock_path and holds an ancestor-owned exclusive flock."""
    if fd < 0:
        raise GuardError(f'invalid --held-lock-fd: {fd}')
    if not lock_path.exists() or lock_path.is_symlink():
        raise GuardError(f'expected lock file missing or symlink: {lock_path}')
    lst = lock_path.lstat()
    try:
        fst = os.fstat(fd)
    except OSError as exc:
        raise GuardError(f'--held-lock-fd {fd} is not an open descriptor: {exc}') from exc
    if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
        raise GuardError(f'--held-lock-fd {fd} does not refer to {lock_path}')
    fdinfo = Path(f'/proc/self/fdinfo/{fd}')
    if not fdinfo.is_file():
        raise GuardError(f'cannot verify lock ownership: {fdinfo} unavailable')
    if not _fdinfo_holds_flock(fdinfo, lst, _process_ancestry_pids(include_self=True)):
        raise GuardError(f'--held-lock-fd {fd} does not hold an ancestor-owned exclusive FLOCK on {lock_path}')


def _strict_ancestor_holds_lock(lock_path: Path) -> bool:
    """Return True only when a strict ancestor process (same UID) holds exclusive FLOCK on lock_path."""
    if not lock_path.exists() or lock_path.is_symlink():
        return False
    lst = lock_path.lstat()
    uid = os.getuid()
    for pid in _process_ancestry_pids(include_self=False):
        proc = Path(f'/proc/{pid}')
        try:
            if proc.lstat().st_uid != uid:
                continue
            for fd_entry in (proc / 'fd').iterdir():
                try:
                    fst = fd_entry.stat()
                except OSError:
                    continue
                if (fst.st_dev, fst.st_ino) == (lst.st_dev, lst.st_ino):
                    if _fdinfo_holds_flock(proc / 'fdinfo' / fd_entry.name, lst, {pid}):
                        return True
        except OSError:
            continue
    return False


def _probe_lock_free(path: Path) -> bool:
    if not path.exists():
        return True
    if path.is_symlink():
        raise GuardError(f'lock file is a symlink: {path}')
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            return True
        except BlockingIOError:
            return False
    finally:
        os.close(fd)


class HeavyLaneGuardLock:
    """Acquires lane-heavy.lock non-blockingly or verifies real ancestor/caller flock ownership."""

    def __init__(self, root_real: Path, held_lock_fd: int | None) -> None:
        self.root_real = root_real
        self.held_lock_fd = held_lock_fd
        self._owned_fd: int | None = None

    def __enter__(self) -> HeavyLaneGuardLock:
        locks_dir = self.root_real / 'local/locks'
        locks_dir.mkdir(parents=True, exist_ok=True)
        lane_lock = locks_dir / 'lane-heavy.lock'
        if self.held_lock_fd is not None:
            _verify_inherited_lock_fd(lane_lock, self.held_lock_fd)
        else:
            fd = os.open(str(lane_lock), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._owned_fd = fd
            except BlockingIOError as exc:
                os.close(fd)
                if not _strict_ancestor_holds_lock(lane_lock):
                    raise GuardError(f'busy: {lane_lock} is held by another process') from exc
        for name in SECONDARY_LOCKS:
            lp = locks_dir / name
            if not _probe_lock_free(lp):
                self._release()
                raise GuardError(f'busy: project lock {lp} is held')
        return self

    @property
    def lock_fd(self) -> int | None:
        """Descriptor for a nested guard, or None for a verified ancestor-owned lock."""
        return self._owned_fd if self._owned_fd is not None else self.held_lock_fd

    def _release(self) -> None:
        if self._owned_fd is not None:
            try:
                fcntl.flock(self._owned_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._owned_fd)
                self._owned_fd = None

    def __exit__(self, *_exc: object) -> None:
        self._release()


def ensure_file_not_open(path: Path, target_stat: os.stat_result) -> None:
    """Confirm no process holds target_stat open via /proc and lsof (when present)."""
    uid = os.getuid()
    target_key = (target_stat.st_dev, target_stat.st_ino)
    for proc_entry in Path('/proc').iterdir():
        if not proc_entry.name.isdecimal():
            continue
        try:
            if proc_entry.lstat().st_uid != uid:
                continue
            for fd_link in (proc_entry / 'fd').iterdir():
                try:
                    fst = fd_link.stat()
                except OSError:
                    continue
                if (fst.st_dev, fst.st_ino) == target_key:
                    raise GuardError(f'busy: file is open by pid {proc_entry.name}: {path}')
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            continue
    lsof_bin = shutil.which('lsof')
    if lsof_bin:
        done = subprocess.run([lsof_bin, '-t', '--', str(path)], capture_output=True, check=False)
        if done.returncode != 1 or done.stdout:
            raise GuardError(f'busy: lsof could not confirm file is closed: {path}')


def ensure_git_ignored(root_real: Path, path: Path) -> None:
    if not (root_real / '.git').exists():
        return
    done = subprocess.run(['git', '-C', str(root_real), 'check-ignore', '-q', '--', str(path)],
                          capture_output=True, check=False)
    if done.returncode != 0:
        raise GuardError(f'refusing non-ignored path (must be git-ignored under local/): {path}')


def verify_protected_pins(root_real: Path, pins_file: Path | None, *, required: bool) -> dict[str, Any]:
    if required and pins_file is None:
        raise GuardError('--pins is required when applying reclaim')
    checks: list[dict[str, Any]] = []
    pin_paths: list[Path] = []
    pin_inodes: set[tuple[int, int]] = set()
    if pins_file is not None:
        if not pins_file.is_file() or pins_file.is_symlink():
            raise GuardError(f'protected pins file missing or symlink: {pins_file}')
        try:
            data = json.loads(pins_file.read_text(encoding='utf-8'))
        except Exception as exc:
            raise GuardError(f'invalid JSON in {pins_file}: {exc}') from exc
        if not isinstance(data, dict) or data.get('schema_version') != 1 or not isinstance(data.get('pins'), list) or not data['pins']:
            raise GuardError('protected pins manifest must have schema_version=1 and non-empty pins list')
        for idx, item in enumerate(data['pins']):
            if not isinstance(item, dict) or not isinstance(item.get('path'), str):
                raise GuardError(f'invalid pin entry at index {idx}')
            target = resolve_no_symlink(root_real, item['path'], require_local=False)
            if not target.exists():
                raise GuardError(f'protected pin missing: {target}')
            st = target.lstat()
            kind = item.get('kind', 'auto')
            if kind == 'file' and not stat.S_ISREG(st.st_mode):
                raise GuardError(f'protected pin not a regular file: {target}')
            if kind in ('dir', 'git_repo') and not stat.S_ISDIR(st.st_mode):
                raise GuardError(f'protected pin not a directory: {target}')
            rec: dict[str, Any] = {'path': str(target), 'kind': kind, 'inode': [st.st_dev, st.st_ino], 'ok': True}
            if 'sha256' in item:
                if not stat.S_ISREG(st.st_mode):
                    raise GuardError(f'sha256 pin requires regular file: {target}')
                actual = sha256_file(target)
                if actual != item['sha256']:
                    raise GuardError(f'protected pin sha256 mismatch at {target}')
                rec['sha256'] = actual
            if item.get('git_fsck') is True:
                done = subprocess.run(
                    ['git', '--no-optional-locks', '--git-dir', str(target), 'fsck', '--full', '--strict', '--no-dangling'],
                    capture_output=True, check=False,
                )
                if done.returncode != 0:
                    raise GuardError(f'protected git_repo pin failed git fsck: {target}')
                rec['git_fsck_ok'] = True
            pin_paths.append(target)
            if stat.S_ISREG(st.st_mode):
                pin_inodes.add((st.st_dev, st.st_ino))
            elif stat.S_ISDIR(st.st_mode):
                for fst in _iter_regular_stats(target):
                    pin_inodes.add((fst.st_dev, fst.st_ino))
            checks.append(rec)
    return {
        'all_verified': True, 'pin_count': len(checks), 'pin_checks': checks,
        'pin_prefixes': tuple(sorted({str(p) for p in pin_paths})), 'pin_inodes': pin_inodes,
    }


def _verify_closed_receipt(root_real: Path, entry: dict[str, Any]) -> dict[str, Any]:
    raw_rec = entry.get('closed_receipt')
    if not isinstance(raw_rec, str) or not raw_rec:
        raise GuardError(f"entry {entry.get('id')!r} missing required closed_receipt path")
    rec_path = resolve_no_symlink(root_real, raw_rec, require_local=True)
    if not rec_path.is_file():
        raise GuardError(f'closed receipt missing: {rec_path}')
    want_sha = entry.get('closed_receipt_sha256')
    want_field = entry.get('closed_receipt_expect')
    if want_sha is None and want_field is None:
        raise GuardError(f'closed receipt requires an expected SHA-256 or JSON fields: {rec_path}')
    raw = rec_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if want_sha is not None and actual_sha != want_sha:
        raise GuardError(f'closed receipt sha256 mismatch at {rec_path}')
    if want_field is not None:
        if not isinstance(want_field, dict) or not want_field:
            raise GuardError(f"entry {entry.get('id')!r} invalid closed_receipt_expect")
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise GuardError(f'closed receipt is invalid JSON: {rec_path}') from exc
        if not isinstance(parsed, dict):
            raise GuardError(f'closed receipt must be a JSON object: {rec_path}')
        for k, v in want_field.items():
            if parsed.get(k) != v:
                raise GuardError(f'closed receipt {rec_path} field {k!r}={parsed.get(k)!r} != {v!r}')
    return {'path': str(rec_path), 'sha256': actual_sha}


def _reject_forbidden_path(root_real: Path, path: Path, protected: dict[str, Any], label: str) -> None:
    rel = path.relative_to(root_real).as_posix()
    for pref in FORBIDDEN_SUBTREES:
        if rel == pref or rel.startswith(pref + '/'):
            raise GuardError(f'{label} in forbidden protected subtree ({pref}): {path}')
    if '/.git/' in f'/{rel}/' or rel.endswith('.git'):
        raise GuardError(f'git store {label} refused: {path}')
    pstr = str(path)
    for pref in protected['pin_prefixes']:
        if pstr == pref or pstr.startswith(pref + '/') or pref.startswith(pstr + '/'):
            raise GuardError(f'{label} overlaps protected pin ({pref}): {path}')


def _archive_locations(root_real: Path, entry: dict[str, Any], target: Path, protected: dict[str, Any]) -> tuple[Path, Path, Path]:
    raw_dir = entry.get('archive_dir')
    if not isinstance(raw_dir, str) or not raw_dir:
        raise GuardError(f"entry {entry.get('id')!r} requires archive_dir")
    adir = resolve_no_symlink(root_real, raw_dir, require_local=True)
    _reject_forbidden_path(root_real, adir, protected, 'archive_dir')
    aname = entry.get('archive_name') or f'{target.parent.name}-{target.name}.zst'
    if not isinstance(aname, str) or '/' in aname or '..' in aname:
        raise GuardError(f'invalid archive_name: {aname}')
    archive_path = adir / aname
    return adir, archive_path, archive_path.with_suffix('.json')


def load_and_validate_manifest(
    root_real: Path,
    manifest_file: Path,
    protected: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not manifest_file.is_file() or manifest_file.is_symlink():
        raise GuardError(f'reclaim manifest missing or symlink: {manifest_file}')
    data = json.loads(manifest_file.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('schema_version') != 1 or not isinstance(data.get('entries'), list):
        raise GuardError('reclaim manifest must have schema_version=1 and entries list')

    eligible: list[dict[str, Any]] = []
    skipped_archived: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    for idx, entry in enumerate(data['entries']):
        if not isinstance(entry, dict):
            raise GuardError(f'invalid manifest entry at index {idx}')
        eid, mode, raw_path = entry.get('id'), entry.get('mode'), entry.get('path')
        if not isinstance(eid, str) or not eid or mode not in ('verified-duplicate', 'lossless-archive') or not isinstance(raw_path, str):
            raise GuardError(f'entry {idx} requires id, mode (verified-duplicate|lossless-archive), and path')

        target = resolve_no_symlink(root_real, raw_path, require_local=True)
        if str(target) in seen_targets:
            raise GuardError(f'duplicate target in manifest: {target}')
        seen_targets.add(str(target))
        _reject_forbidden_path(root_real, target, protected, 'target')

        if mode == 'lossless-archive':
            adir, archive_path, receipt_path = _archive_locations(root_real, entry, target, protected)
            if not target.exists() and receipt_path.is_file() and archive_path.is_file():
                meta = json.loads(receipt_path.read_text(encoding='utf-8'))
                if meta.get('status') == 'archived' and meta.get('full_decode_verified') is True:
                    skipped_archived.append({
                        'id': eid, 'path': str(target), 'archive': str(archive_path),
                        'receipt': str(receipt_path), 'status': 'already_archived',
                    })
                    continue
        if not target.exists():
            continue

        st = target.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise GuardError(f'only single regular files may be reclaimed: {target}')
        if st.st_nlink != 1:
            raise GuardError(f'refusing multi-linked file (st_nlink={st.st_nlink}): {target}')
        if (st.st_dev, st.st_ino) in protected['pin_inodes']:
            raise GuardError(f'target inode matches a protected pin: {target}')

        ensure_git_ignored(root_real, target)
        receipt_info = _verify_closed_receipt(root_real, entry)
        alloc = st.st_blocks * 512
        rec: dict[str, Any] = {
            'id': eid, 'mode': mode, 'path': str(target), 'size_bytes': st.st_size,
            'allocated_bytes': alloc, 'closed_receipt': receipt_info,
            '_target': target, '_stat': st, '_entry': entry,
        }
        if mode == 'verified-duplicate':
            dup_raw = entry.get('duplicate_of')
            if not isinstance(dup_raw, str) or not dup_raw:
                raise GuardError(f'entry {eid} mode=verified-duplicate requires duplicate_of')
            dup = resolve_no_symlink(root_real, dup_raw, require_local=False)
            if not dup.is_file():
                raise GuardError(f'immutable duplicate missing: {dup}')
            dst = dup.lstat()
            if (dst.st_dev, dst.st_ino) == (st.st_dev, st.st_ino):
                raise GuardError(f'duplicate_of is same inode as target: {dup}')
            if dst.st_size != st.st_size:
                raise GuardError(f'duplicate size mismatch between {target} and {dup}')
            rec.update(duplicate_of=str(dup), expected_reclaim_bytes=alloc, _dup_path=dup)
        else:
            if archive_path.exists() or receipt_path.exists():
                raise GuardError(f'archive or receipt already exists while source still present: {archive_path}')
            est_ratio = float(entry.get('estimated_savings_ratio', 0.5))
            if not (0.0 < est_ratio <= 1.0):
                raise GuardError(f'invalid estimated_savings_ratio for {eid}: {est_ratio}')
            rec.update(
                archive_path=str(archive_path), archive_receipt_path=str(receipt_path),
                expected_reclaim_bytes=int(alloc * est_ratio),
                _archive_dir=adir, _archive_path=archive_path, _archive_receipt=receipt_path,
            )
        eligible.append(rec)
    return eligible, skipped_archived


def _execute_verified_duplicate(item: dict[str, Any]) -> dict[str, Any]:
    target, dup, orig_st = item['_target'], item['_dup_path'], item['_stat']
    ensure_file_not_open(target, orig_st)
    src_sha, dup_sha = sha256_file(target), sha256_file(dup)
    if src_sha != dup_sha:
        raise GuardError(f'duplicate SHA-256 mismatch before eviction: {target} != {dup}')
    want_sha = item['_entry'].get('expected_sha256')
    if want_sha is not None and src_sha != want_sha:
        raise GuardError(f'target SHA-256 mismatch against expected_sha256: {target}')
    unlink_single_verified_file(target, orig_st)
    if not dup.is_file() or sha256_file(dup) != dup_sha:
        raise GuardError(f'external duplicate verification failed after eviction: {dup}')
    return {
        'id': item['id'], 'mode': 'verified-duplicate', 'path': str(target),
        'duplicate_of': str(dup), 'verified_sha256': src_sha,
        'allocated_bytes_reclaimed': orig_st.st_blocks * 512, 'readback_verified_before_unlink': True,
    }


def _execute_lossless_archive(item: dict[str, Any], zstd_bin: str, min_savings_bytes: int) -> dict[str, Any]:
    target, orig_st = item['_target'], item['_stat']
    adir, archive_path, receipt_path = item['_archive_dir'], item['_archive_path'], item['_archive_receipt']
    ensure_file_not_open(target, orig_st)
    adir.mkdir(parents=True, exist_ok=True)

    with target.open('rb') as source:
        if not same_file(orig_st, os.fstat(source.fileno())):
            raise GuardError(f'source changed while opening for archive: {target}')
        src_sha = hashlib.file_digest(source, 'sha256').hexdigest()
        source.seek(0)
        with tempfile.NamedTemporaryFile(dir=adir, prefix='.preflight-arch-') as tmp:
            subprocess.run([zstd_bin, '-q', '-T1', '-3', '--check', '-c'], stdin=source, stdout=tmp.file, check=True)
            tmp.flush()
            os.fsync(tmp.fileno())
            with subprocess.Popen([zstd_bin, '-qdc', '--', tmp.name], stdout=subprocess.PIPE) as dec:
                assert dec.stdout is not None
                h = hashlib.sha256()
                dec_size = 0
                for chunk in iter(lambda: dec.stdout.read(2**20), b''):
                    dec_size += len(chunk)
                    h.update(chunk)
                if dec.wait() != 0:
                    raise GuardError(f'zstd decode verification failed for {target}')
            if dec_size != orig_st.st_size or h.hexdigest() != src_sha:
                raise GuardError(f'archive decode readback mismatch for {target}')
            savings = orig_st.st_blocks * 512 - os.fstat(tmp.fileno()).st_blocks * 512
            if not same_file(orig_st, target.lstat()):
                raise GuardError(f'source changed during archival: {target}')
            if savings < min_savings_bytes:
                return {
                    'id': item['id'], 'mode': 'lossless-archive', 'path': str(target),
                    'skipped_below_min_savings': True, 'measured_savings_bytes': savings,
                    'allocated_bytes_reclaimed': 0,
                }
            os.link(tmp.name, archive_path)

    archive_sha = sha256_file(archive_path)
    meta: dict[str, Any] = {
        'schema_version': 1, 'path': str(target), 'archive': str(archive_path),
        'original_bytes': orig_st.st_size, 'sha256': src_sha,
        'archive_bytes': archive_path.lstat().st_size, 'archive_sha256': archive_sha,
        'mode': stat.S_IMODE(orig_st.st_mode), 'uid': orig_st.st_uid, 'gid': orig_st.st_gid,
        'atime_ns': orig_st.st_atime_ns, 'mtime_ns': orig_st.st_mtime_ns,
        'allocated_bytes_reclaimed': savings, 'full_decode_verified': True,
        'status': 'verified_before_eviction', 'at': datetime.now(timezone.utc).isoformat(),
    }
    atomic_write_json(receipt_path, meta)
    unlink_single_verified_file(target, orig_st)
    meta['status'] = 'archived'
    atomic_write_json(receipt_path, meta)
    return {
        'id': item['id'], 'mode': 'lossless-archive', 'path': str(target),
        'archive': str(archive_path), 'receipt': str(receipt_path),
        'verified_sha256': src_sha, 'archive_sha256': archive_sha,
        'allocated_bytes_reclaimed': savings, 'full_decode_verified': True,
    }


def restore_archived_file(root: Path, receipt: Path, *, held_lock_fd: int | None = None) -> dict[str, Any]:
    root_real = root.resolve(strict=True)
    rec_path = resolve_no_symlink(root_real, receipt, require_local=True)
    if not rec_path.is_file():
        raise GuardError(f'archive receipt missing: {rec_path}')
    meta = json.loads(rec_path.read_text(encoding='utf-8'))
    archive_path = resolve_no_symlink(root_real, meta['archive'], require_local=True)
    dest_path = resolve_no_symlink(root_real, meta['path'], require_local=True)
    if archive_path.parent != rec_path.parent:
        raise GuardError('archive path must reside beside its receipt')
    if [meta['uid'], meta['gid']] != [os.getuid(), os.getgid()]:
        raise GuardError('restore requires the original uid/gid')
    zstd_bin = resolve_zstd(root_real)

    with HeavyLaneGuardLock(root_real, held_lock_fd):
        if dest_path.exists() or dest_path.is_symlink():
            raise GuardError(f'destination already exists: {dest_path}')
        if not archive_path.is_file() or sha256_file(archive_path) != meta['archive_sha256']:
            raise GuardError(f'archive digest mismatch: {archive_path}')
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with archive_path.open('rb') as src, tempfile.NamedTemporaryFile(dir=dest_path.parent, prefix='.restore-') as tmp:
            subprocess.run([zstd_bin, '-qd', '-c'], stdin=src, stdout=tmp.file, check=True)
            tmp.flush()
            tmp.seek(0)
            if os.fstat(tmp.fileno()).st_size != meta['original_bytes']:
                raise GuardError('restored size mismatch')
            if hashlib.file_digest(tmp, 'sha256').hexdigest() != meta['sha256']:
                raise GuardError('restored sha256 mismatch')
            os.fchmod(tmp.fileno(), meta['mode'])
            os.utime(tmp.fileno(), ns=(meta['atime_ns'], meta['mtime_ns']))
            os.fsync(tmp.fileno())
            os.link(tmp.name, dest_path)
    return {'restored_path': str(dest_path), 'sha256': meta['sha256'], 'bytes': meta['original_bytes']}


def run_guard(
    *,
    root: Path,
    limit_percent: int,
    expected_bytes: int,
    buffer_bytes: int,
    measure_inputs: list[Path],
    pins_file: Path | None,
    manifest_file: Path | None,
    min_archive_savings_bytes: int,
    held_lock_fd: int | None,
    apply: bool,
) -> tuple[int, dict[str, Any]]:
    limit_percent = parse_limit_percent(limit_percent)
    if expected_bytes < 0 or buffer_bytes < 0 or min_archive_savings_bytes < 0:
        raise GuardError('byte thresholds must be >= 0')
    root_real = root.resolve(strict=True)
    measured_bytes, measured_details = measure_inputs_bytes(measure_inputs)
    total_expected = expected_bytes + measured_bytes
    before = measure_fs(root_real)
    limit_bytes = limit_bytes_for(before['total_bytes'], limit_percent)
    projected_before = before['used_bytes'] + total_expected + buffer_bytes
    required_reclaim = max(0, projected_before - limit_bytes)
    protected = verify_protected_pins(root_real, pins_file, required=apply)

    report: dict[str, Any] = {
        'schema_version': 1, 'recorded_at_utc': datetime.now(timezone.utc).isoformat(),
        'root': str(root_real), 'mode': 'apply' if apply else 'dry_run',
        'limit_percent': limit_percent, 'limit_bytes': limit_bytes,
        'expected_bytes': expected_bytes, 'measured_input_bytes': measured_bytes,
        'measured_inputs': measured_details, 'total_expected_bytes': total_expected,
        'buffer_bytes': buffer_bytes,
        'before': {
            **before, 'used_percent': round(100.0 * before['used_bytes'] / before['total_bytes'], 6),
            'projected_used_bytes': projected_before,
            'headroom_after_work_and_buffer_bytes': limit_bytes - projected_before,
            'required_reclaim_bytes': required_reclaim,
        },
        'protected_pins': {'all_verified': protected['all_verified'], 'pin_count': protected['pin_count']},
    }
    if required_reclaim == 0:
        report.update(action='noop_sufficient_headroom', admitted=True, reclaimed=[], actual_freed_bytes=0)
        return 0, report
    if manifest_file is None:
        report.update(action='refused_no_reclaim_manifest', admitted=False, actual_freed_bytes=0)
        return 1, report

    eligible, skipped_archived = load_and_validate_manifest(root_real, manifest_file, protected)
    est_pool = sum(item['expected_reclaim_bytes'] for item in eligible)
    report.update(
        skipped_already_archived=skipped_archived,
        eligible_candidates=[{k: v for k, v in item.items() if not k.startswith('_')} for item in eligible],
        estimated_eligible_reclaim_bytes=est_pool,
    )
    if not apply:
        report.update(action='dry_run_plan_only', admitted=False)
        return 1, report
    if est_pool < required_reclaim:
        report.update(action='refused_insufficient_verified_pool', admitted=False, actual_freed_bytes=0)
        return 1, report

    zstd_bin = resolve_zstd(root_real) if any(i['mode'] == 'lossless-archive' for i in eligible) else ''
    with HeavyLaneGuardLock(root_real, held_lock_fd):
        verify_protected_pins(root_real, pins_file, required=True)
        reclaimed_records: list[dict[str, Any]] = []
        for item in eligible:
            if measure_fs(root_real)['used_bytes'] + total_expected + buffer_bytes <= limit_bytes:
                break
            rec = (
                _execute_verified_duplicate(item) if item['mode'] == 'verified-duplicate'
                else _execute_lossless_archive(item, zstd_bin, min_archive_savings_bytes)
            )
            reclaimed_records.append(rec)
        post_pins = verify_protected_pins(root_real, pins_file, required=True)
        after = measure_fs(root_real)
        projected_after = after['used_bytes'] + total_expected + buffer_bytes
        admitted = projected_after <= limit_bytes
        report.update(
            action='reclaimed_and_admitted' if admitted else 'reclaimed_but_still_over_limit',
            reclaimed=reclaimed_records, post_reclaim_pins_verified=post_pins['all_verified'],
            after={
                **after, 'used_percent': round(100.0 * after['used_bytes'] / after['total_bytes'], 6),
                'projected_used_bytes': projected_after,
                'headroom_after_work_and_buffer_bytes': limit_bytes - projected_after,
            },
            actual_freed_bytes=before['used_bytes'] - after['used_bytes'], admitted=admitted,
        )
        return (0 if admitted else 1), report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description='Preflight disk-headroom guard and verified-artifact reclaim helper.')
    sub = p.add_subparsers(dest='command', required=True)

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument('--root', type=Path, default=default_root())
        sp.add_argument('--limit-percent', type=int, default=DEFAULT_LIMIT_PERCENT)
        sp.add_argument('--expected-bytes', type=int, default=0)
        sp.add_argument('--expected-mib', type=int, default=0)
        sp.add_argument('--measure-input', type=Path, action='append', default=[])
        sp.add_argument('--buffer-bytes', type=int, default=None)
        sp.add_argument('--buffer-mib', type=int, default=None)
        sp.add_argument('--pins', type=Path, default=None, help='Verified protected pins JSON manifest')
        sp.add_argument('--manifest', type=Path, default=None, help='Explicit reclaimable artifacts JSON manifest')
        sp.add_argument('--min-archive-savings-mib', type=int, default=DEFAULT_MIN_ARCHIVE_SAVINGS_MIB)
        sp.add_argument('--held-lock-fd', type=int, default=None,
                        help='Inherited open FD holding exclusive flock on local/locks/lane-heavy.lock')
        sp.add_argument('--json-out', type=Path, default=None)

    add_common(sub.add_parser('plan', help='Read-only dry-run plan'))
    sp_guard = sub.add_parser('guard', help='Preflight headroom check and optional --apply reclaim')
    add_common(sp_guard)
    sp_guard.add_argument('--apply', action='store_true')

    sp_run = sub.add_parser('run', help='Run preflight guard before executing -- COMMAND ...')
    add_common(sp_run)
    sp_run.add_argument('--apply', action='store_true')
    sp_run.add_argument('cmd', nargs=argparse.REMAINDER)

    sp_res = sub.add_parser('restore', help='Restore one archived file from its verified receipt')
    sp_res.add_argument('--root', type=Path, default=default_root())
    sp_res.add_argument('--held-lock-fd', type=int, default=None)
    sp_res.add_argument('receipt', type=Path)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == 'restore':
        try:
            res = restore_archived_file(args.root, args.receipt, held_lock_fd=args.held_lock_fd)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        except (GuardError, OSError, subprocess.CalledProcessError) as exc:
            print(f'preflight-reclaim: restore refused: {exc}', file=sys.stderr)
            return 2

    if args.buffer_bytes is not None and args.buffer_mib is not None:
        print('preflight-reclaim: use at most one of --buffer-bytes or --buffer-mib', file=sys.stderr)
        return 2
    buffer_bytes = (
        args.buffer_bytes if args.buffer_bytes is not None
        else (args.buffer_mib if args.buffer_mib is not None else DEFAULT_BUFFER_MIB) * 1024 * 1024
    )
    expected_bytes = args.expected_bytes + args.expected_mib * 1024 * 1024
    apply = bool(getattr(args, 'apply', False)) and args.command in ('guard', 'run')

    run_cmd: list[str] = []
    if args.command == 'run':
        run_cmd = list(args.cmd[1:] if args.cmd and args.cmd[0] == '--' else args.cmd)
        if not run_cmd:
            print('preflight-reclaim: run requires -- COMMAND ...', file=sys.stderr)
            return 2

    try:
        rc, report = run_guard(
            root=args.root, limit_percent=args.limit_percent, expected_bytes=expected_bytes,
            buffer_bytes=buffer_bytes, measure_inputs=args.measure_input, pins_file=args.pins,
            manifest_file=args.manifest, min_archive_savings_bytes=args.min_archive_savings_mib * 1024 * 1024,
            held_lock_fd=args.held_lock_fd, apply=apply,
        )
    except GuardError as exc:
        print(f'preflight-reclaim: refused: {exc}', file=sys.stderr)
        return 2
    except OSError as exc:
        print(f'preflight-reclaim: system error ({errno.errorcode.get(exc.errno, exc.errno)}): {exc}', file=sys.stderr)
        return 2

    if args.json_out is not None:
        atomic_write_json(args.json_out, report)
    if args.command == 'plan':
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.command == 'run':
        return subprocess.run(run_cmd, check=False).returncode if rc == 0 else rc
    return rc


if __name__ == '__main__':
    raise SystemExit(main())
