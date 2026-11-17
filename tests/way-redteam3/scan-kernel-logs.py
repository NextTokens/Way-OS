#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Repeat the fourth-leg splat-head scan on the retained final evidence."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tests/way-redteam3/kernel-scan-files.txt"
# Heads, including the six later additions to tools/judge-log.sh. This scan is
# independent of that runner, so its source and complete file set are printed.
HEADS = (
    r"Kernel panic", r"WARNING: ", r"BUG: ", r"kernel BUG at ",
    r"Oops(?:: |#)", r"(?:UBSAN|KASAN|KFENCE|KCSAN|KMSAN): ",
    r"INFO: rcu[a-z_]* (?:self-)?detected(?: expedited)? stall",
    r"Watchdog detected hard LOCKUP", r"INFO: task .* blocked.* for more than [0-9]+ seconds",
    r"kmemleak: [0-9]+ new suspected memory leaks", r"INFO: trying to register non-static key",
    r"\[ (?:BUG|INFO|WARNING): [^]]*\]", r"BUG [^ :]+ \([^)]*\): ",
    r"(?:list_add|list_del|plist) corruption", r"refcount_t: ",
    r"DEBUG_LOCKS_WARN_ON\(", r"ODEBUG: ", r"irq [0-9]+: nobody cared",
    r"[A-Za-z][A-Za-z ]*: [0-9a-f]{4} \[#[0-9]+\]",
)
HEAD = re.compile(r"^(?:" + "|".join(HEADS) + r")")
RECORD = re.compile(r"^(\d+),(\d+),(\d+),[^;]*;(.*)$")
STAMP = re.compile(r"^\[\s*\d+\.\d{6}\] (?:way-instance kernel: )?(.*)$")
JOURNAL = re.compile(r"^[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d [^ ]+ kernel: (.*)$")


def kernel_lines(kind, path):
    data = path.read_text(errors="replace").replace("\r", "")
    if kind == "journal" and data.startswith("No journal files were found."):
        return [], "empty"
    if path.name.endswith("serial.log"):
        assert data.count("WAY-KMSG-BEGIN") == data.count("WAY-KMSG-END") == 1, path
        data = data.split("WAY-KMSG-BEGIN\n", 1)[1].split("WAY-KMSG-END", 1)[0]
    lines = []
    for line in data.splitlines():
        record = RECORD.match(line)
        if record:
            if int(record[1]) // 8 == 0:
                lines.append(record[4])
            continue
        stamped = STAMP.match(line)
        if stamped:
            lines.append(stamped[1])
            continue
        journal = JOURNAL.match(line)
        if journal:
            lines.append(journal[1])
    assert lines or kind == "journal", path
    return lines, "read"


def main():
    entries = []
    for line in MANIFEST.read_text().splitlines():
        if line and not line.startswith("#"):
            kind, name = line.split(" ", 1)
            assert kind in ("kernel", "journal") and name.startswith("local/tmp/")
            entries.append((kind, name))
    assert len(entries) == 50 and len(set(entries)) == 50
    assert sum(kind == "kernel" for kind, _ in entries) == 39
    assert sum(kind == "journal" for kind, _ in entries) == 11
    print("manifest=tests/way-redteam3/kernel-scan-files.txt")
    for pattern in HEADS:
        print("pattern=" + pattern)
    hits = 0
    for kind, name in entries:
        path = ROOT / name
        assert path.is_file(), name
        lines, state = kernel_lines(kind, path)
        print(f"{kind} {name} lines={len(lines)} state={state}")
        for number, line in enumerate(lines, 1):
            if HEAD.search(line):
                print(f"SPLAT {name}:{number}:{line}")
                hits += 1
    print(f"kernel_logs=39 journals=11 splat_heads={hits}")
    return bool(hits)


if __name__ == "__main__":
    sys.exit(main())
