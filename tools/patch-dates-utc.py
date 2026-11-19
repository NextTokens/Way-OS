#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Write the Date: header of each mail of format-patch files as the same instant in UTC.

Usage: patch-dates-utc.py FILE...           in place; prints how many headers changed
       patch-dates-utc.py --check FILE...   exit 1 if a header is not in UTC

The header is the line `Date: ...` between a mail's `From <commit id>` line and the first empty
line; the message and the diff are not touched, so the patch applies exactly as before. The same
code is the export's patch-date-utc rule (tools/sanitize-export.py). Every refresh of
kernel/series/ ends with it (kernel/README.md), whatever produced the patches.
"""
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("sanitize_export", Path(__file__).resolve().parent / "sanitize-export.py")
sx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sx)


def main(argv):
    if not argv:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    check = argv[0] == "--check"
    if check:
        argv = argv[1:]
    total = 0
    for name in argv:
        path = Path(name)
        try:
            data, count = sx.utc_patch_dates(path.read_bytes())
        except sx.Fail as error:
            print(f"patch-dates-utc: {name}: {error}", file=sys.stderr)
            return 1
        if count and not check:
            path.write_bytes(data)
        total += count
    if check:
        print(f"patch-dates-utc: {total} Date: headers not in UTC in {len(argv)} files")
        return 1 if total else 0
    print(f"patch-dates-utc: {total} Date: headers written in UTC in {len(argv)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
