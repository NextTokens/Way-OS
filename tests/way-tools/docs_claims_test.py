#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject obsolete first-boot instructions in current reader documents.

Use --revision COMMIT to check the same documents at an earlier tree. This
checks a2e00120 as a positive control without scanning historical records.
"""

import argparse
from bisect import bisect_right
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[2]
DOCS = ("README.md", "docs/STATUS.md") + tuple(
    f"docs/{path.name}" for path in sorted((ROOT / "docs").glob("preview-*.md"))
)
CLAIMS = (
    re.compile(r"\bfirst[- ]boot\b.{0,120}\b(?:serial|terminal)\b.{0,50}"
               r"\b(?:only|solely|exclusively|not on)\b", re.I),
    re.compile(r"\bfirst[- ]boot\b.{0,100}\b(?:only|solely|exclusively)\b"
               r".{0,40}\b(?:serial|terminal)\b", re.I),
    re.compile(r"\b(?:only|solely|exclusively)\b.{0,40}\b(?:serial|terminal)\b"
               r".{0,100}\bfirst[- ]boot\b", re.I),
    re.compile(r"\bserial terminal\b.{0,60}\bhosts?\b.{0,60}"
               r"\bfirst[- ]boot\b", re.I),
    re.compile(r"\banswer\b.{0,80}\bfirst[- ]boot questions\b.{0,80}"
               r"\bin (?:the )?terminal\b", re.I),
    re.compile(r"\bUI change in progress\b.{0,120}\bfirst[- ]boot\b", re.I),
    re.compile(r"\b(?:graphical|screen|UI)\b.{0,50}\bfirst[- ]boot\b.{0,100}"
               r"\b(?:in progress|being built|will replace)\b", re.I),
    re.compile(r"\bfirst[- ]boot\b.{0,90}\b(?:graphical|screen|UI)\b.{0,80}"
               r"\b(?:in progress|being built)\b", re.I),
)


def stale_claims(markdown):
    # Check paragraphs, including shell comments. A bounded match cannot reach
    # from an unrelated status row or a historical record into a current claim.
    for paragraph in re.finditer(r"(?s)(?:\A|\n\n)(.*?)(?=\n\n|\Z)", markdown):
        words = list(re.finditer(r"\S+", paragraph.group(1)))
        if not words:
            continue
        passage = " ".join(word.group() for word in words)
        starts = []
        offset = 0
        for word in words:
            starts.append(offset)
            offset += len(word.group()) + 1
        matches = [match.start() for pattern in CLAIMS
                   if (match := pattern.search(passage))]
        if matches:
            word = words[bisect_right(starts, min(matches)) - 1]
            yield markdown.count("\n", 0, paragraph.start(1) + word.start()) + 1


def read_doc(name, revision):
    if revision is None:
        return (ROOT / name).read_text(encoding="utf-8")
    return subprocess.check_output(
        ["git", "-C", str(ROOT), "show", f"{revision}:{name}"], text=True
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", help="check reader docs at this commit")
    args = parser.parse_args()

    # Controls taken from the old guide and status. Keep the detector working
    # even after a history export no longer contains the old commit.
    for old in ("First-boot setup is on the serial console only.",
                "UI change in progress: a graphical first-boot screen is being built."):
        if not list(stale_claims(old)):
            print("docs-claims: FAIL positive control was missed")
            return 1
    if list(stale_claims("The serial console remains a complete recovery path.")):
        print("docs-claims: FAIL serial fallback was mistaken for an obsolete claim")
        return 1

    failures = []
    for name in DOCS:
        body = read_doc(name, args.revision)
        if name == "docs/STATUS.md":
            body = body.split("\n## Work packages", 1)[0]
        for line in stale_claims(body):
            failures.append(f"{name}:{line}: obsolete first-boot claim")
    for failure in failures:
        print("docs-claims: FAIL " + failure)
    if failures:
        return 1
    print(f"docs-claims: PASS ({len(DOCS)} current reader documents)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
