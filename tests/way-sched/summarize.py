#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check recorded BPF scores and wake samples, then reproduce the report table."""
import math
import statistics
import sys
from pathlib import Path


def fields(line):
    return dict(word.split("=", 1) for word in line.split()[1:])


def ints(value):
    return list(map(int, value.split(",")))


def main(path):
    lines = Path(path).read_text().splitlines()
    rows, scores, measures, samples = [], 0, {}, {}
    for line in lines:
        if line.startswith("WAY-SCORE "):
            f = fields(line)
            features, weights = ints(f["features"]), ints(f["weights"])
            assert len(features) == len(weights) == 4
            score = sum(a * b for a, b in zip(features, weights))
            assert score == int(f["score"]), f
            rows.append((int(f["class"]), score, int(f["chosen"]), f["epoch"], weights))
            if len(rows) == 3:
                assert [r[0] for r in rows] == [0, 1, 2]
                assert all(r[2:] == rows[0][2:] for r in rows)
                assert max(range(3), key=lambda i: rows[i][1]) == rows[0][2]
                rows.clear()
                scores += 1
        elif line.startswith("WAY-MEASURE "):
            f = fields(line)
            key = f.pop("mode"), int(f.pop("pass"))
            assert key not in measures
            measures[key] = {k: int(v) for k, v in f.items()}
        elif line.startswith("WAY-SAMPLES "):
            f = fields(line)
            key = f["mode"], int(f["pass"])
            assert key not in samples
            samples[key] = ints(f["ns"])
    assert not rows and scores, "missing or partial scorer observations"
    assert measures.keys() == samples.keys() and measures
    for key, m in measures.items():
        s = sorted(samples[key])
        assert len(s) == m["samples"] == m["seconds"] * 200
        assert s[len(s) // 2] == m["p50_ns"]
        assert s[math.ceil(len(s) * 0.99) - 1] == m["p99_ns"]
        assert s[-1] == m["max_ns"]
        assert sum(v >= 5_000_000 for v in s) == m["late"]
        assert m["batch"] > 0 and m["inference"] > 0
    assert "WAY-SCHED all checks passed" in lines
    assert "WAY-TEST exit=0" in lines
    print(f"Verified {scores} scorer snapshots and {sum(map(len, samples.values()))} wake-up samples.")
    print("| Mode | Passes | Median lateness (us) | p99 lateness (us) | Batch units/s | Inference units/s |")
    print("|---|---:|---:|---:|---:|---:|")
    aggregate = {}
    for mode in ("default", "shadow", "active"):
        ms = [m for (name, p), m in measures.items() if name == mode and p > 0]
        if not ms:
            continue
        values = [statistics.median([m[key] / div(m) for m in ms])
                  for key, div in (("p50_ns", lambda m: 1000),
                                   ("p99_ns", lambda m: 1000),
                                   ("batch", lambda m: m["seconds"]),
                                   ("inference", lambda m: m["seconds"]))]
        aggregate[mode] = values
        print(f"| {mode} | {len(ms)} | " + " | ".join(f"{v:.2f}" for v in values) + " |")
    if "default" in aggregate and "active" in aggregate:
        d, a = aggregate["default"], aggregate["active"]
        ratios = [d[0] / a[0], d[1] / a[1], a[2] / d[2], a[3] / d[3]]
        wins = all(r >= 1 for r in ratios) and max(ratios) >= 1.05
        print("Gate: " + ("candidate benefit; repeat on representative workloads" if wins else
                         "SHADOW: active did not beat default across latency and throughput"))
        for mode in ("default", "shadow", "active"):
            ms = [(p, m) for (name, p), m in measures.items() if name == mode and p > 0]
            print(mode + " p99 us by pass: " + ", ".join(f'{m["p99_ns"] / 1000:.2f}' for _, m in sorted(ms)))


if __name__ == "__main__":
    main(sys.argv[1])
