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

Two rules more, on every tracked file (host cases: spdx_check_test.py):

TEXTS. Every licence and exception identifier used has its text under LICENSES/. "Used": the
expression of a file's licence line (the first in its first 30 lines), and of every line that a
kernel patch (.patch) adds. A text covers the identifier that is its file name and the ones its
head names (Valid-License-Identifier:, SPDX-Exception-Identifier:); for the GNU family the
-only, -or-later and + forms of its name too. Exceptions (after WITH) are looked for in
LICENSES/exceptions/ only. An expression that cannot be read is a failure.

APACHE. A GPL-2.0-only file (its expression is GPL-2.0-only or the kernel's GPL-2.0, with or
without an exception, and offers no other licence) never includes an Apache-2.0-only file,
directly or through other files. Includes are #include lines of C and of the files a kernel
patch adds (every file of a patch is kernel code: GPL-2.0-only unless its own added licence
line says otherwise), and include!/include_str!/include_bytes!/#[path] of Rust. An include is
resolved against the including file's folder, and failing that against every tracked file
whose path ends in it (as an -I option could make it), so an include that might reach an
Apache-2.0 file is taken to: a false failure is in the safe direction.
"""

import argparse
import os
from pathlib import Path
import re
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


GNU_FAMILY = re.compile(r"(?:GPL|LGPL|AGPL|GFDL)-\d+\.\d+")
ID = re.compile(r"(?:LicenseRef-)?[A-Za-z0-9][A-Za-z0-9.-]*\+?")
INCLUDE_C = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", re.M)
INCLUDE_RS = re.compile(r"\b(?:include|include_str|include_bytes)!\s*\(\s*\"([^\"]+)\"\s*\)"
                        r"|#\[\s*path\s*=\s*\"([^\"]+)\"\s*\]")
C_SUFFIXES = {".c", ".h"}


def expression(line: str):
    """The licence expression of a line that holds the marker, without comment closers."""
    text = line.split("SPDX-License-Identifier:", 1)[1]
    for closer in ("*/", "-->"):
        text = text.split(closer, 1)[0]
    return text.strip().strip("\"'").strip()


def parse(expr: str):
    """(licences, exceptions, offers_choice) of an expression; None when it cannot be read."""
    tokens = re.findall(r"[()]|[^\s()]+", expr)
    licences, exceptions, choice, after_with, expect_id = set(), set(), False, False, True
    for token in tokens:
        if token in "()":
            continue
        if token in ("AND", "OR", "WITH"):
            if expect_id:
                return None
            choice |= token == "OR"
            after_with, expect_id = token == "WITH", True
            continue
        if not expect_id or not ID.fullmatch(token):
            return None
        (exceptions if after_with else licences).add(token)
        after_with, expect_id = False, False
    return (licences, exceptions, choice) if tokens and not expect_id else None


def known_texts(root: Path, paths):
    """(licence identifiers, exception identifiers) whose text is tracked under LICENSES/."""
    licences, exceptions = set(), set()
    for name in paths:
        parts = name.split("/")
        if len(parts) != 3 or parts[0] != "LICENSES":
            continue
        head = (root / name).read_text(errors="replace").splitlines()[:12]
        if parts[1] == "exceptions":
            exceptions.add(parts[2])
            exceptions.update(l.split(":", 1)[1].strip() for l in head
                              if l.startswith("SPDX-Exception-Identifier:"))
            continue
        names = {parts[2]} | {l.split(":", 1)[1].strip() for l in head
                              if l.startswith("Valid-License-Identifier:")}
        for n in list(names):
            if GNU_FAMILY.fullmatch(n):
                names |= {n + "-only", n + "-or-later", n + "+"}
        licences |= names
    return licences, exceptions


def patch_files(text: str):
    """{path in the kernel tree: the lines the patch adds to it} of one kernel patch."""
    files, current = {}, None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            current = line.rsplit(" b/", 1)[-1]
            files.setdefault(current, [])
        elif current and line.startswith("+") and not line.startswith("+++ "):
            files[current].append(line[1:])
    return files


def gpl2_only(parsed) -> bool:
    return bool(parsed) and not parsed[2] and parsed[0] in ({"GPL-2.0-only"}, {"GPL-2.0"})


def apache_only(parsed) -> bool:
    return bool(parsed) and not parsed[2] and parsed[0] == {"Apache-2.0"}


def licence_rules(root: Path, paths) -> list:
    """The TEXTS and APACHE rules of the module text; their failure lines."""
    failures = []
    have, have_exc = known_texts(root, paths)
    tracked = [n for n in paths if n and not n.startswith("LICENSES/")]
    labels, includes = {}, {}   # node -> parsed expression; node -> include names (with its folder)

    def note_use(where, expr):
        parsed = parse(expr)
        if parsed is None:
            failures.append(f"unreadable licence expression in {where}: {expr!r}")
            return None
        for ident in sorted(parsed[0] - have):
            failures.append(f"licence {ident} used in {where} has no text under LICENSES/")
        for ident in sorted(parsed[1] - have_exc):
            failures.append(f"exception {ident} used in {where} has no text under LICENSES/exceptions/")
        return parsed

    for name in tracked:
        try:
            text = (root / name).read_text(errors="replace")
        except (OSError, IsADirectoryError):
            continue
        if name.endswith(".patch"):
            for inner, added in patch_files(text).items():
                node = f"{name}:{inner}"
                parsed = None
                for line in added:
                    if "SPDX-License-Identifier:" in line:
                        got = note_use(node, expression(line))
                        parsed = parsed or got
                labels[node] = parsed or ({"GPL-2.0-only"}, set(), False)
                if Path(inner).suffix in C_SUFFIXES:
                    includes[node] = (os.path.dirname(inner), INCLUDE_C.findall("\n".join(added)), True)
            continue
        for line in text.splitlines()[:HEAD_LINES]:
            if "SPDX-License-Identifier:" in line:
                labels[name] = note_use(name, expression(line))
                break
        suffix = Path(name).suffix
        if suffix in C_SUFFIXES:
            includes[name] = (os.path.dirname(name), INCLUDE_C.findall(text), False)
        elif suffix == ".rs":
            includes[name] = (os.path.dirname(name),
                              [a or b for a, b in INCLUDE_RS.findall(text)], False)

    tracked_set = set(tracked)
    by_tail = {}
    for n in tracked:
        parts = n.split("/")
        for i in range(len(parts)):
            by_tail.setdefault("/".join(parts[i:]), []).append(n)

    def resolve(folder, inc, foreign):
        if not foreign:
            here = os.path.normpath(os.path.join(folder, inc))
            if here in tracked_set:
                return [here]
        tail = os.path.normpath(inc).lstrip("/")
        while tail.startswith("../"):
            tail = tail[3:]
        return by_tail.get(tail, [])

    edges = {}
    for node, (folder, names, foreign) in includes.items():
        edges[node] = [t for inc in names for t in resolve(folder, inc, foreign)]
    for root_node, parsed in sorted(labels.items()):
        if not gpl2_only(parsed):
            continue
        seen, stack = {root_node}, [(root_node, [root_node])]
        while stack:
            node, chain = stack.pop()
            for nxt in edges.get(node, []):
                if nxt in seen:
                    continue
                seen.add(nxt)
                if apache_only(labels.get(nxt)):
                    failures.append(f"GPL-2.0-only {root_node} includes Apache-2.0 {nxt}"
                                    + (f" through {' -> '.join(chain[1:])}" if len(chain) > 1 else ""))
                    continue
                stack.append((nxt, chain + [nxt]))
    return failures


def check(root: Path, exceptions: dict) -> int:
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    source = [name for name in paths if name and is_source(root, name)]
    failures = [f"missing SPDX header: {name}" for name in source
                if name not in exceptions and not labelled(root, name)]
    failures += licence_rules(root, paths)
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
