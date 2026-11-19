#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require a licence identifier near the start of every tracked source file."""

import argparse
from pathlib import Path
import subprocess

EXTENSIONS = {".py", ".rs", ".c", ".h", ".sh", ".js", ".ts", ".go", ".pl", ".rb"}
# Exact path -> reason. No current source needs an exception. Add an entry only after
# recording why that file cannot carry a header in docs/LICENSING.md.
EXCEPTIONS = {}


def check(root: Path) -> int:
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    source = [name for name in paths if name and Path(name).suffix in EXTENSIONS]
    failures = []
    for name in source:
        if name in EXCEPTIONS:
            continue
        head = (root / name).read_bytes().splitlines()[:30]
        if not any(b"SPDX-License-Identifier:" in line for line in head):
            failures.append(f"missing SPDX header: {name}")
    for name, reason in EXCEPTIONS.items():
        if name not in source or not reason.strip():
            failures.append(f"stale or unexplained SPDX exception: {name}")
    for failure in failures:
        print(failure)
    print(f"SPDX: {len(source)} tracked source files, {len(EXCEPTIONS)} exceptions, {len(failures)} failures")
    return bool(failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    raise SystemExit(check(args.repo))
