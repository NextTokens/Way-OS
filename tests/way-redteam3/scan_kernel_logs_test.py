#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tests/way-redteam3/scan-kernel-logs.py: a clean manifest passes with its
counts; a manifest shorter or longer than the counts a claim names fails; a splat head fails;
a path outside local/tmp/ or named twice is refused. No guest. Scratch under
$WL_TOOLS_TEST_SCRATCH (default local/tmp/way-tools-test)/scan."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "tests/way-redteam3/scan-kernel-logs.py"
SCRATCH = Path(os.environ.get("WL_TOOLS_TEST_SCRATCH", ROOT / "local/tmp/way-tools-test")) / "scan"
cases = wrong = 0


def run(manifest_lines, *args):
    manifest = SCRATCH / "manifest.txt"
    manifest.write_text("".join(line + "\n" for line in manifest_lines))
    return subprocess.run([sys.executable, "-B", str(SCAN), str(manifest), "--root", str(SCRATCH), *args],
                          capture_output=True, text=True).returncode


def expect(what, got, want):
    global cases, wrong
    cases += 1
    if got != want:
        wrong += 1
        print(f"scan-kernel-logs-test: WRONG {what}: exit {got}, expected {want}", file=sys.stderr)


def main():
    if SCRATCH.exists():
        shutil.rmtree(SCRATCH)
    logs = SCRATCH / "local/tmp/run"
    logs.mkdir(parents=True)
    (logs / "a.log").write_text("[    0.000000] Linux version x\n[    1.000000] ok\n")
    (logs / "b.log").write_text("[    0.000000] Linux version x\n[    1.000000] fine\n")
    (logs / "bad.log").write_text("[    0.000000] Linux version x\n[    1.000000] WARNING: CPU: 0 at x\n")
    (logs / "journal.log").write_text("No journal files were found.\n")
    two = ["kernel local/tmp/run/a.log", "kernel local/tmp/run/b.log", "journal local/tmp/run/journal.log"]
    counts = ("--expect-kernel", "2", "--expect-journal", "1")
    expect("a clean manifest with its counts", run(two, *counts), 0)
    expect("a manifest without counts", run(two), 0)
    expect("a short manifest (one kernel log missing)", run(two[1:], *counts), 1)
    expect("a short manifest (the journal missing)", run(two[:2], *counts), 1)
    expect("a longer manifest", run(two + ["kernel local/tmp/run/bad.log"], *counts), 1)
    expect("a splat head", run(["kernel local/tmp/run/bad.log"]), 1)
    expect("a path outside local/tmp/", run(["kernel /etc/hostname"]), 1)
    expect("a path named twice", run(two + two[:1]), 1)
    if wrong:
        print(f"scan-kernel-logs-test: FAIL ({wrong} of {cases} cases)", file=sys.stderr)
        return 1
    shutil.rmtree(SCRATCH)
    print(f"scan-kernel-logs-test: PASS ({cases} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
