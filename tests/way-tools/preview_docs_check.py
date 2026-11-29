#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check preview update wording and shell syntax in the reader VM recipe.

Usage: python3 tests/way-tools/preview_docs_check.py
Reads tracked Markdown only; runs no VM, network command, or document command.
"""

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = (
    "This preview has no in-place update or rollback. A new preview means a new "
    "virtual disk and explicit migration of user data. The “previous” UKI is "
    "a copy of the same build, not an older release. Debian's update timers remain disabled."
)
CONTRACT_DOCS = (
    "docs/preview-guide.md",
    "docs/preview-recovery.md",
    "docs/preview-signing.md",
)
PROMISE = re.compile(
    r"\b(?:preview|alpha)\b[^.!?]{0,120}\b"
    r"(?:has|offers?|supports?|provides?|includes?|receives?|can|will)\b\s+"
    r"(?P<detail>[^.!?]{0,100}\b(?:in-place updates?|automatic updates?|"
    r"update channel|rollback)\b)",
    re.I,
)
REVERSE_PROMISE = re.compile(
    r"\b(?:in-place updates?|automatic updates?|update channel|rollback)\b[^.!?]{0,70}"
    r"\b(?:is|are)\s+(?:available|enabled|supported|provided|included)\s+"
    r"(?:for|in)\s+(?:the\s+)?(?:preview|alpha)\b",
    re.I,
)


def words(markdown: str) -> str:
    return " ".join(re.sub(r"(?m)^\s*>\s?", "", markdown).split())


def promises(markdown: str):
    for paragraph in re.finditer(r"(?s)(?:\A|\n\n)(.*?)(?=\n\n|\Z)", markdown):
        line = markdown.count("\n", 0, paragraph.start(1)) + 1
        passage = words(paragraph.group(1))
        forward = PROMISE.search(passage)
        if forward and not re.search(r"\b(?:no|not|never|without)\b",
                                     forward.group("detail"), re.I):
            yield line
        elif REVERSE_PROMISE.search(passage):
            yield line


def shell_blocks(markdown: str):
    blocks = re.findall(r"(?ms)^```sh\n(.*?)^```\s*$", markdown)
    return blocks


def main() -> int:
    names = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "--cached", "-z", "--", "*.md"]
    ).decode().split("\0")
    failures = []
    checked = 0
    for name in names:
        if not name or Path(name).name.startswith("PRIVATE"):
            continue
        path = ROOT / name
        if not path.is_file():
            continue
        body = path.read_text(encoding="utf-8")
        checked += 1
        for line in promises(body):
            failures.append(f"{name}:{line}: affirmative preview update or rollback claim")
        if name in CONTRACT_DOCS and CONTRACT not in words(body):
            failures.append(f"{name}: missing shared update and recovery contract")

    for name in CONTRACT_DOCS:
        if name not in names:
            failures.append(f"{name}: document is not tracked")

    vm = (ROOT / "docs/preview-vm.md").read_text(encoding="utf-8")
    blocks = shell_blocks(vm)
    if len(blocks) != 1:
        failures.append("docs/preview-vm.md: expected one complete sh recipe")
    for index, block in enumerate(blocks, 1):
        result = subprocess.run(["sh", "-n"], input=block, text=True,
                                capture_output=True, check=False)
        if result.returncode:
            failures.append(f"docs/preview-vm.md: sh block {index}: {result.stderr.strip()}")

    for item in failures:
        print("preview-docs: FAIL " + item, file=sys.stderr)
    if failures:
        return 1
    print(f"preview-docs: PASS ({checked} tracked Markdown files; {len(blocks)} shell recipe)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
