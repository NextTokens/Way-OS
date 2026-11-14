# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize paired site-off/site-on OOM measurements from the QEMU guest."""
import re
import statistics
import sys


log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
pattern = re.compile(
    r"WAY-HOOK-MEASURE mode=(off|unbound|on) pass=(\d+) ops=(\d+) "
    r"op_med_us=([\d.]+) op_p99_us=([\d.]+) "
    r"wake_med_us=([\d.]+) wake_p99_us=([\d.]+) throughput=([\d.]+)"
)
rows = {(mode, int(p)): tuple(map(float, (op, op99, wake, wake99, rate)))
        for mode, p, _ops, op, op99, wake, wake99, rate in pattern.findall(log)}
pass_match = re.search(r"WAY-HOOK-PASSES count=(\d+)", log)
expected = int(pass_match[1]) if pass_match else 0
passes = sorted({p for _mode, p in rows if p > 0})
if not expected or passes != list(range(1, expected + 1)) or any(
    (mode, p) not in rows for p in passes for mode in ("off", "unbound", "on")
):
    raise SystemExit(f"way-hook measure: FAIL: {expected} three-state passes were not recorded")

shadow = {(mode, int(p)): int(count) for mode, p, count in re.findall(
    r"WAY-HOOK-SHADOW mode=(unbound|on) pass=(\d+) count=(\d+)", log)}
if (len(shadow) != 2 * (expected + 1) or
        any(not 1 <= shadow[mode, p] <= 8
            for p in passes for mode in ("unbound", "on"))):
    raise SystemExit(f"way-hook measure: FAIL: missing or invalid shadow call counts {shadow}")
if any(not 1 <= shadow[mode, 0] <= 2 for mode in ("unbound", "on")):
    raise SystemExit("way-hook measure: FAIL: warm-up shadow call count")
for mode in ("unbound", "on"):
    print(f"way-hook measure: shadow calls per {mode} pass: " +
          ", ".join(f"{p}:{shadow[mode, p]}" for p in passes) +
          f" (total {sum(shadow[mode, p] for p in passes)})")

names = ("OOM operation median us", "OOM operation p99 us", "wake median us",
         "wake p99 us", "OOM operations per second")
for index, name in enumerate(names):
    off = [rows["off", p][index] for p in passes]
    off_med = statistics.median(off)
    print(f"way-hook measure: {name}: off={off_med:.2f} "
          f"[{min(off):.2f},{max(off):.2f}]")
    for mode in ("unbound", "on"):
        measured = [rows[mode, p][index] for p in passes]
        middle = statistics.median(measured)
        change = 100 * (middle / off_med - 1) if off_med else float("nan")
        print(f"way-hook measure: {name}: {mode}={middle:.2f} "
              f"[{min(measured):.2f},{max(measured):.2f}] change={change:+.1f}%")
print(f"way-hook measure: PASS ({expected} three-state guest passes recorded)")
