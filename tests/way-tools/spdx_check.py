#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require a licence identifier near the start of every tracked source file.

A tracked file is source when its name ends in one of SOURCE_SUFFIXES, its name starts with
"Makefile", it is a cloud-init seed file (CLOUD_INIT names), or its first line starts with
"#!" (scripts without an extension). Everything else
is data that cannot or need not carry a comment: documents (.md), kernel patches (.patch, each
added file carries its own SPDX line inside), images, generated models and vectors, JSON, lock
files, logs, settings read as values (.env, .conf, .txt, .tree, .sha256), dotfiles, and the
licence texts themselves.

Only a file's first 30 lines are read: an identifier further down is reported as missing, which
is a false failure in the safe direction.

--no-exceptions checks a repository other than this one (the host cases' scratch repositories),
where this repository's exact exceptions do not exist.
"""

import argparse
from pathlib import Path
import subprocess

SOURCE_SUFFIXES = {
    # programs
    ".py", ".rs", ".c", ".h", ".sh", ".js", ".ts", ".go", ".pl", ".rb",
    # build files, workflows, style
    ".mk", ".yml", ".yaml", ".toml", ".css",
    # systemd, polkit and sysusers units; the agent's trigger, runbook and tool formats
    ".service", ".rules", ".sysusers", ".trigger", ".run", ".tool",
    # desktop schemas; kernel configuration fragments
    ".xml", ".config",
}
HEAD_LINES = 30
# cloud-init seed files have fixed names and no suffix; they are YAML text.
CLOUD_INIT = {"user-data", "meta-data", "network-config", "vendor-data"}
MARK = b"SPDX-License-Identifier:"

# Exact path -> reason. Add an entry only after recording why that file cannot carry a header
# in docs/LICENSING.md.
_STAMPED = ("kernel configuration fragment: its bytes are an input of the build stamp of "
            "tools/kernel-variant.sh, so a comment line would rebuild every unit's kernel "
            "outputs; it gets its GPL-2.0-only line with the next change that rebuilds anyway")
EXCEPTIONS = {name: _STAMPED for name in (
    "image/kernel.config",
    "image/secureboot/kernel.config",
    "kernel/configs/instance.config",
    "kernel/configs/way-audit-test.config",
    "kernel/configs/way-audit-vtpm.config",
    "kernel/configs/way-auditquote-delay.config",
    "kernel/configs/way-consent-test.config",
    "kernel/configs/way-consent.config",
    "kernel/configs/way-dev.config",
    "kernel/configs/way-engine.config",
    "kernel/configs/way-hook.config",
    "kernel/configs/way-lsm-test.config",
    "kernel/configs/way-lsm.config",
    "kernel/configs/way-store.config",
    "kernel/configs/way-w1.config",
)}


def is_source(root: Path, name: str) -> bool:
    path = Path(name)
    if (path.suffix in SOURCE_SUFFIXES or path.name.startswith("Makefile")
            or path.name in CLOUD_INIT):
        return True
    try:
        with open(root / name, "rb") as stream:
            return stream.readline().startswith(b"#!")
    except OSError:
        return False


def labelled(root: Path, name: str) -> bool:
    head = (root / name).read_bytes().splitlines()[:HEAD_LINES]
    return any(MARK in line for line in head)


def check(root: Path, exceptions: dict) -> int:
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    source = [name for name in paths if name and is_source(root, name)]
    failures = [f"missing SPDX header: {name}" for name in source
                if name not in exceptions and not labelled(root, name)]
    for name, reason in exceptions.items():
        if name not in source or not reason.strip():
            failures.append(f"stale or unexplained SPDX exception: {name}")
        elif labelled(root, name):
            failures.append(f"SPDX exception no longer needed: {name}")
    for failure in failures:
        print(failure)
    print(f"SPDX: {len(source)} tracked source files, {len(exceptions)} exceptions, {len(failures)} failures")
    return bool(failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--no-exceptions", action="store_true")
    args = parser.parse_args()
    raise SystemExit(check(args.repo, {} if args.no_exceptions else EXCEPTIONS))
