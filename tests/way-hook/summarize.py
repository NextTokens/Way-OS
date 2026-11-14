# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize paired site-off/site-on OOM measurements from the QEMU guest."""
import re
import statistics
import sys


log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
pattern = re.compile(
    r"WAY-HOOK-MEASURE mode=(off|on) pass=(\d+) ops=(\d+) "
    r"op_med_us=([\d.]+) op_p99_us=([\d.]+) "
    r"wake_med_us=([\d.]+) wake_p99_us=([\d.]+) throughput=([\d.]+)"
)
rows = {(mode, int(p)): tuple(map(float, (op, op99, wake, wake99, rate)))
        for mode, p, _ops, op, op99, wake, wake99, rate in pattern.findall(log)}
passes = sorted({p for _mode, p in rows if p > 0})
if passes != list(range(1, 11)) or any((mode, p) not in rows for p in passes for mode in ("off", "on")):
    raise SystemExit("way-hook measure: FAIL: ten paired passes were not recorded")

shadow = {int(p): int(count) for p, count in re.findall(
    r"WAY-HOOK-SHADOW pass=(\d+) count=(\d+)", log)}
if sorted(shadow) != list(range(11)) or any(not 1 <= shadow[p] <= 8 for p in passes):
    raise SystemExit(f"way-hook measure: FAIL: missing or invalid shadow call counts {shadow}")
if not 1 <= shadow[0] <= 2:
    raise SystemExit(f"way-hook measure: FAIL: warm-up shadow call count {shadow[0]}")
print("way-hook measure: shadow calls per on pass: " +
      ", ".join(f"{p}:{shadow[p]}" for p in passes) +
      f" (total {sum(shadow[p] for p in passes)})")

names = ("OOM operation median us", "OOM operation p99 us", "wake median us",
         "wake p99 us", "OOM operations per second")
for index, name in enumerate(names):
    off = [rows["off", p][index] for p in passes]
    on = [rows["on", p][index] for p in passes]
    off_med, on_med = statistics.median(off), statistics.median(on)
    change = 100 * (on_med / off_med - 1) if off_med else float("nan")
    print(f"way-hook measure: {name}: off={off_med:.2f} "
          f"[{min(off):.2f},{max(off):.2f}] on={on_med:.2f} "
          f"[{min(on):.2f},{max(on):.2f}] change={change:+.1f}%")
print("way-hook measure: PASS (ten paired guest passes recorded)")
