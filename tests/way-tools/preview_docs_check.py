#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the preview changelog, update wording and shell syntax in the reader VM recipe.

Usage: python3 tests/way-tools/preview_docs_check.py
       python3 tests/way-tools/preview_docs_check.py --probe 'planted claim'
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
SUBJECT = r"(?:previews?|alpha|test image|WayLinux|Way-OS|WayOS)"
EVENT = (r"(?:in-place updates?|automatic updates?|update channel|rollbacks?|"
         r"roll(?:s|ed)? back|updates?[^.!?]{0,50}in place)")
PROMISE = re.compile(
    rf"\b{SUBJECT}\b[^.!?]{{0,120}}\b"
    r"(?:has|offers?|supports?|provides?|includes?|receives?|can|will)\b\s+"
    rf"(?P<detail>[^.!?]{{0,120}}\b{EVENT}\b)",
    re.I,
)
REVERSE_PROMISE = re.compile(
    rf"\b(?:updates?|{EVENT})\b[^.!?]{{0,80}}"
    r"\b(?:is|are|arrive|arrives)\s+"
    r"(?:available|enabled|supported|provided|included|automatically)\s+"
    rf"(?:for|in)\s+(?:the\s+)?\b{SUBJECT}\b",
    re.I,
)
USER_UPDATE = re.compile(
    rf"\b(?:can|may|will)\s+updates?\s+(?:the\s+)?{SUBJECT}\s+in\s+place\b",
    re.I,
)


def words(markdown: str) -> str:
    return " ".join(re.sub(r"(?m)^\s*>\s?", "", markdown).split())


def promises(markdown: str):
    for paragraph in re.finditer(r"(?s)(?:\A|\n\n)(.*?)(?=\n\n|\Z)", markdown):
        line = markdown.count("\n", 0, paragraph.start(1)) + 1
        passage = words(paragraph.group(1))
        forward = any(
            not re.search(r"\b(?:no|not|never|without)\b", match.group("detail"), re.I)
            for match in PROMISE.finditer(passage)
        )
        if forward or REVERSE_PROMISE.search(passage) or USER_UPDATE.search(passage):
            yield line


def shell_blocks(markdown: str):
    blocks = re.findall(r"(?ms)^```sh\n(.*?)^```\s*$", markdown)
    return blocks


def check_versions(config: str, changelog: str) -> list[str]:
    version = re.search(r'^VERSION_ID="(\d+\.\d+\.\d+)"$', config, re.M)
    entries = re.findall(r"^## (\d+\.\d+(?:\.\d+)?) Preview$", changelog, re.M)
    if not version or not entries:
        return ["expected a three-part VERSION_ID and numbered changelog entries"]
    if version[1] != entries[0]:
        return [f"CHANGELOG.md starts with {entries[0]}, but VERSION_ID is {version[1]}"]
    # The original preview used a two-part display version.
    releases = []
    for entry in entries:
        parts = entry.split(".")
        if len(parts) == 2:
            parts.append("0")
        releases.append(tuple(map(int, parts)))
    if any(new <= old for new, old in zip(releases, releases[1:])):
        return ["CHANGELOG.md preview entries must be unique and newest first"]
    return []


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        if list(promises(sys.argv[2])):
            print("preview-docs: FAIL planted affirmative preview update or rollback claim")
            return 1
        print("preview-docs: PASS no affirmative preview update or rollback claim")
        return 0
    if len(sys.argv) != 1:
        print("usage: preview_docs_check.py [--probe CLAIM]", file=sys.stderr)
        return 2
    names = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "--cached", "-z", "--", "*.md"]
    ).decode().split("\0")
    failures = check_versions((ROOT / "brand/brand.conf").read_text(encoding="utf-8"),
                              (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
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
    if len(blocks) != 2:
        failures.append("docs/preview-vm.md: expected install and returning-boot sh recipes")
    for index, block in enumerate(blocks, 1):
        result = subprocess.run(["sh", "-n"], input=block, text=True,
                                capture_output=True, check=False)
        if result.returncode:
            failures.append(f"docs/preview-vm.md: sh block {index}: {result.stderr.strip()}")
    if blocks:
        embedded = re.findall(r"(?ms)^cat > \"\$work/boot\.sh\" <<'BOOT'\n(.*?)^BOOT$", blocks[0])
        if len(embedded) != 1:
            failures.append("docs/preview-vm.md: missing saved boot script")
        else:
            result = subprocess.run(["sh", "-n"], input=embedded[0], text=True,
                                    capture_output=True, check=False)
            if result.returncode:
                failures.append("docs/preview-vm.md: saved boot script: " + result.stderr.strip())

    for item in failures:
        print("preview-docs: FAIL " + item, file=sys.stderr)
    if failures:
        return 1
    print(f"preview-docs: PASS ({checked} tracked Markdown files; {len(blocks)} shell recipes and saved boot script)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
