# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared physical VM lane and disk headroom for signed-installer manufacturing."""
from contextlib import contextmanager
from decimal import Decimal
import importlib.util
import math
import os
from pathlib import Path
import subprocess

_spec = importlib.util.spec_from_file_location(
    "way_preflight_reclaim", Path(__file__).resolve().parents[1] / "preflight-reclaim.py")
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

MAX_PERCENT = 70


def ceiling_bytes(total, percent):
    value = Decimal(str(percent))
    if not value.is_finite() or not 0 < value <= MAX_PERCENT:
        raise guard.GuardError("the physical VM start limit must be greater than 0 and at most 70 percent")
    if total <= 0:
        raise guard.GuardError("invalid physical filesystem size")
    numerator, denominator = value.as_integer_ratio()
    return (total * numerator - 1) // (100 * denominator)


def shared_root(checkout, requested):
    """Linked worktrees share their main checkout; disposable local/ clones share its owner."""
    root = checkout.resolve(strict=True)
    if (root / ".git").is_file():
        common = Path(subprocess.check_output(
            ["git", "-C", root, "rev-parse", "--path-format=absolute", "--git-common-dir"],
            text=True).strip())
        if common.name == ".git":
            root = common.parent
    for parent in root.parents:
        if root.is_relative_to(parent / "local") and (parent / "tools/preflight-reclaim.py").is_file():
            root = parent
    if requested is not None:
        requested = requested.resolve(strict=True)
        if root != checkout.resolve() and requested != root:
            raise guard.GuardError("resource root conflicts with the owning project checkout")
        root = requested
    if not root.is_dir():
        raise guard.GuardError("resource root must be a directory")
    return root


def stage_budget(disk_size, percent):
    """Use the operator's physical work estimate or reserve one full requested disk."""
    mib = 1024 ** 2
    default = int(disk_size[:-1]) * (1024 if disk_size.endswith("G") else 1)
    expected = os.environ.get("WL_PREFLIGHT_RECLAIM_EXPECTED_MIB", str(default))
    buffer = os.environ.get("WL_PREFLIGHT_RECLAIM_BUFFER_MIB", str(guard.DEFAULT_BUFFER_MIB))
    # The stock guard accepts whole percentages. prepare() reserves the exact
    # byte difference when the VM cutoff is fractional.
    limit = os.environ.get("WL_PREFLIGHT_RECLAIM_LIMIT_PERCENT", str(math.ceil(percent)))
    if not all(s.isascii() and s.isdecimal() for s in (expected, buffer, limit)):
        raise guard.GuardError("invalid reclaim estimate, buffer, or limit")
    if not 1 <= int(limit) <= math.ceil(percent):
        raise guard.GuardError("reclaim limit must be a whole percent within the VM start limit")
    return int(expected)*mib, int(buffer)*mib, int(limit)


@contextmanager
def heavy_lane(root, held_fd=None):
    with guard.HeavyLaneGuardLock(root, held_fd) as lease:
        yield lease.lock_fd


def prepare(root, stage, disk_size, percent, lock_fd):
    ceiling_bytes(100, percent)
    expected, buffer, limit = stage_budget(disk_size, percent)
    pins = os.environ.get("WL_PREFLIGHT_RECLAIM_PINS") or None
    manifest = os.environ.get("WL_PREFLIGHT_RECLAIM_MANIFEST") or None
    if manifest and not pins:
        raise guard.GuardError("configured reclaim manifest requires protected pins")
    same_volume = root.stat().st_dev == stage.stat().st_dev
    if not same_volume:
        fs = guard.measure_fs(stage)
        if fs["used_bytes"] + expected + buffer > ceiling_bytes(fs["total_bytes"], min(percent, limit)):
            raise guard.GuardError("staging filesystem lacks projected headroom")
    total = guard.measure_fs(root)["total_bytes"]
    rounding = guard.limit_bytes_for(total, limit) - ceiling_bytes(total, min(percent, limit))
    rc, report = guard.run_guard(
        root=root, limit_percent=limit, expected_bytes=rounding + (expected if same_volume else 0),
        buffer_bytes=buffer if same_volume else 0, measure_inputs=[], pins_file=Path(pins) if pins else None,
        manifest_file=Path(manifest) if manifest else None,
        min_archive_savings_bytes=guard.DEFAULT_MIN_ARCHIVE_SAVINGS_MIB * 1024**2,
        held_lock_fd=lock_fd, apply=bool(pins))
    if rc or not report["admitted"]:
        raise guard.GuardError(f'proactive storage admission refused: {report["action"]}')
    return {"action": report["action"], "expected_bytes": expected, "buffer_bytes": buffer, "limit_percent": limit}
