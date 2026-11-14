#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Turn the serial log of a measure run into the tables of the interface document.

Usage: python3 tests/way-engine/summarize.py <serial log>

Reads the WAY-BENCH and WAY-HARM lines that engine_bench and engine_harm
print inside the guest. Each harm measurement is repeated in several passes;
the tables give the median of the passes for the median and the 99th
percentile, and the largest value of any pass for the maximum.
"""
import statistics
import sys


def fields(line):
    out = {}
    for word in line.split()[1:]:
        if "=" in word:
            key, value = word.split("=", 1)
            out[key] = int(value) if value.lstrip("-").isdigit() else value
    return out


def us(ns):
    """Microseconds, with more digits where the value is small."""
    if ns < 10_000:
        return f"{ns / 1000:.2f}"
    return f"{ns / 1000:.1f}"


def main(path):
    bench, harm, sweep, context = [], {}, [], ""
    order = []
    current = None
    with open(path, errors="replace") as log:
        for raw in log:
            line = raw.strip()
            if line.startswith("WAY-MEASURE "):
                context = line[len("WAY-MEASURE "):]
            elif line.startswith("WAY-BENCH "):
                row = fields(line)
                row["sweep"] = current is not None and current.get("pass") == "sweep"
                bench.append(row)
            elif line.startswith("WAY-HARM-PASS "):
                current = fields(line)
            elif line.startswith("WAY-HARM model="):
                row = fields(line)
                if current and current.get("pass") == "sweep":
                    sweep.append(row)
                    continue
                key = (row["slice"], row["policy"], row["load"], row["model"])
                if key not in harm:
                    harm[key] = []
                    order.append(key)
                harm[key].append(row)

    print(f"Guest: {context}\n")

    print("### Time per call\n")
    print("| Model | Parameters | Rows | Slice | Pauses | Median | 99th pct | Fastest |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for row in bench:
        if row["sweep"]:
            continue
        print(f"| {row['model']} | {row['params']} | {row['rows']} | {row['slice']} | {row['pauses']} | "
              f"{us(row['p50_ns'])} | {us(row['p99_ns'])} | {us(row['min_ns'])} |")
    print("\nTimes in microseconds per call of the run ioctl, system call included. "
          "Each sample is a batch average; percentiles are over those averages.\n")

    print("### Wake-up lateness at a 1 ms period\n")
    for slice_ in sorted({key[0] for key in harm}, reverse=True):
        for policy in ("other", "fifo"):
            keys = [key for key in order if key[0] == slice_ and key[1] == policy]
            if not keys:
                continue
            label = "ordinary task (SCHED_OTHER)" if policy == "other" else "real-time task (SCHED_FIFO 50)"
            what = f"slice {slice_}" if slice_ else "no reschedule points (slice 0)"
            print(f"#### {label}, {what}\n")
            print("| Load on every processor | Parameters | Median | 99th pct | Maximum | 99th pct per pass | Late by a period | Runs per second |")
            print("|---|---:|---:|---:|---:|---|---:|---:|")
            for key in keys:
                rows = harm[key]
                load, model = key[2], key[3]
                # Idle is measured before and after the loads of each pass.
                name = {"idle": "idle", "spin": "user-space loop"}.get(load, f"engine, {model}")
                params = rows[0]["params"] if load == "engine" else ""
                p50 = statistics.median(r["p50_ns"] for r in rows)
                p99 = statistics.median(r["p99_ns"] for r in rows)
                worst = max(r["max_ns"] for r in rows)
                per_pass = " ".join(us(r["p99_ns"]) for r in rows)
                overruns = sum(r["overruns"] for r in rows)
                rate = int(statistics.median(r["load_calls_per_s"] for r in rows)) if load == "engine" else ""
                print(f"| {name} | {params} | {us(p50)} | {us(p99)} | {us(worst)} | {per_pass} | {overruns} | {rate} |")
            print()
    print("Lateness in microseconds. Median and 99th percentile are the median over the passes; "
          "the maximum is the largest of any pass.\n")

    if sweep:
        print(f"### Slice length, {sweep[0]['model']}, ordinary task\n")
        print("| Slice | Pauses per run | Median | 99th pct | Maximum | Fastest run | Median run |")
        print("|---:|---:|---:|---:|---:|---:|---:|")
        times = {row["slice"]: row for row in bench if row["sweep"]}
        for row in sweep:
            timing = times.get(row["slice"])
            pauses = timing["pauses"] if timing else ""
            fastest = us(timing["min_ns"]) if timing else ""
            median = us(timing["p50_ns"]) if timing else ""
            print(f"| {row['slice']} | {pauses} | {us(row['p50_ns'])} | {us(row['p99_ns'])} | "
                  f"{us(row['max_ns'])} | {fastest} | {median} |")
        print("\nLateness and run times in microseconds; one measurement of each.\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
