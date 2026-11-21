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

FORBIDDEN. A GPL-2.0-only file never takes in an Apache-2.0 or a GPL-3.0 file, directly or
through other files. Licences are read as SPDX expressions (AND, OR, WITH, parentheses): a file
is GPL-2.0-only when every way of meeting its expression includes GPL-2.0-only (or the kernel's
GPL-2.0), and a header carries Apache-2.0 (or GPL-3.0) when every way includes it; so
"X AND Apache-2.0" carries Apache's terms and "GPL-2.0-only OR Apache-2.0" does not. A file
takes in another by C #include and #include_next (read as the preprocessor reads it: comments
removed, a backslash with blanks before the newline joined, the digraph %: for #, an include in
a comment not counted) and by Rust include!, include_str!, include_bytes! (any delimiter) and
path = in #[path] or #[cfg_attr(...)] (comments and plain, raw, byte and C strings skipped). Every file a kernel patch adds is kernel code, GPL-2.0-only unless its own added
licence line says otherwise, and is read the same way. Resolution as the compiler would find a
file, as far as this tree tells: a quoted name beside the includer first, then (like an -I
option) every tracked file whose path ends in it, and the tracked file the name itself ends in
(an -I above this tree); an angle name only those two ways; #include_next never the includer's
own folder. An absolute name fails. What is
found nowhere: an angle name is a system or kernel header (outside this tree, allowed); an
include of a kernel file that no patch adds is an upstream kernel file (allowed); a quoted
name, a macro include or a computed Rust path of any other file FAILS, unless it is named,
exactly and with a reason, in INCLUDE_EXCEPTIONS (a computed Rust include by the exact text of
its call; a stale entry fails).
Limits, stated rather than checked: the implicit module files of Rust's `mod name;` are not
followed (they are the crate's own files, labelled each on its own); only .c, .h and .rs files
are read for includes, so what a tracked .inc, .def or .S file includes is not walked; an angle
name found nowhere in this tree is taken for a system or kernel header, so an -I option that
reaches a tracked file under another name (a symbolic link, a generated copy) is not seen; a
tracked symbolic link to a folder, or one that points at nothing, is skipped (none is tracked
today).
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


# (file or patch:file, include as written) -> reason: includes of GPL-2.0-only files that name
# no file of this tree and are not system or kernel headers. Each is exact and must still be
# met (a stale one fails), like EXCEPTIONS.
# A computed Rust include is keyed by the exact text of its call, blanks dropped, so another or a
# changed one is not excused.
_KERNEL_SOURCES = ("the include!(concat!(env!(\"OUT_DIR\"), ...)) file is written by the package's own "
                   "GPL-2.0-only build.rs, and holds only #[path] modules naming files of the kernel "
                   "tree (GPL-2.0-only, outside this repository); see docs/LICENSING.md")
_SKELETON = ("a BPF skeleton that bpftool generates at build time from the GPL-2.0-only .bpf.c "
             "beside it (kernel/bpf/sched/Makefile); it is never tracked")
INCLUDE_EXCEPTIONS = {
    ("hosttests/way-consent/src/lib.rs", 'include!(concat!(env!("OUT_DIR"),"/consent_src.rs"))'): _KERNEL_SOURCES,
    ("hosttests/way-decide/src/lib.rs", 'include!(concat!(env!("OUT_DIR"),"/sources.rs"))'): _KERNEL_SOURCES,
    ("hosttests/way-engine/src/lib.rs", 'include!(concat!(env!("OUT_DIR"),"/engine_src.rs"))'): _KERNEL_SOURCES,
    ("hosttests/way-store/src/lib.rs", 'include!(concat!(env!("OUT_DIR"),"/logic.rs"))'): _KERNEL_SOURCES,
    ("tests/way-redteam/host/long_model.rs", 'include!(env!("RT_ENGINE_SRC"))'):
        "include!(env!(\"RT_ENGINE_SRC\")): tests/way-redteam/host-test.sh points it at a file it "
        "assembles from the kernel tree's engine sources (GPL-2.0-only, outside this repository)",
    ("kernel/bpf/sched/scx_way.c", "scx_way.bpf.skel.h"): _SKELETON,
    ("tests/way-sched/scx_broken.c", "scx_broken.bpf.skel.h"): _SKELETON,
}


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
C_SUFFIXES = {".c", ".h"}
OPERATORS = ("AND", "OR", "WITH")
GPL2_ONLY = {"GPL-2.0-only", "GPL-2.0"}
APACHE = {"Apache-2.0"}
GPL3 = {"GPL-3.0-only", "GPL-3.0-or-later", "GPL-3.0", "GPL-3.0+"}
# The licences a GPL-2.0-only file must not take in (FORBIDDEN rule, module text): name -> ids.
FORBIDDEN = {"Apache-2.0": APACHE, "GPL-3.0": GPL3}


def expression(line: str):
    """The licence expression of a line that holds the marker, without comment closers."""
    text = line.split("SPDX-License-Identifier:", 1)[1]
    for closer in ("*/", "-->"):
        text = text.split(closer, 1)[0]
    return text.strip().strip("\"'").strip()


def parse(expr: str):
    """(licences, exceptions, alternatives) of an SPDX expression, or None when it is not one.
    alternatives: the sets of licences one of which a user must all meet (OR of ANDs); WITH
    binds an exception to one licence, AND binds tighter than OR, parentheses group."""
    tokens = re.findall(r"[()]|[^\s()]+", expr)
    licences, exceptions, pos = set(), set(), 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def atom():
        nonlocal pos
        tok = peek()
        if tok == "(":
            pos += 1
            node = any_of()
            if peek() != ")":
                raise ValueError
            pos += 1
            return node
        if tok is None or tok in OPERATORS or tok == ")" or not ID.fullmatch(tok):
            raise ValueError
        pos += 1
        licences.add(tok)
        if peek() == "WITH":
            pos += 1
            exc = peek()
            if exc is None or exc in OPERATORS or exc in "()" or not ID.fullmatch(exc):
                raise ValueError
            pos += 1
            exceptions.add(exc)
        return [frozenset({tok})]

    def all_of():
        nonlocal pos
        left = atom()
        while peek() == "AND":
            pos += 1
            right = atom()
            left = [a | b for a in left for b in right]
        return left

    def any_of():
        nonlocal pos
        left = all_of()
        while peek() == "OR":
            pos += 1
            left = left + all_of()
        return left

    try:
        alternatives = any_of()
    except ValueError:
        return None
    return (licences, exceptions, alternatives) if pos == len(tokens) else None


def requires(parsed, ids) -> bool:
    """Every way of meeting the expression meets one of `ids`."""
    return bool(parsed) and all(alt & ids for alt in parsed[2])


def gpl2_only(parsed) -> bool:
    return requires(parsed, GPL2_ONLY)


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


def c_includes(text: str):
    """[(form, name)] of the #include directives of C text as the preprocessor sees them:
    backslash-newlines joined, comments replaced by a space, string and character literals
    kept whole. form: "q" for "name", "a" for <name>, "nq" and "na" for the same with
    #include_next, "m" for anything else (a macro). The digraph %: counts as #."""
    text = re.sub(r"\\[ \t]*\r?\n", "", text)  # GCC splices a backslash, blanks, newline
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            out.append(" ")
            i = n if j < 0 else j + 2
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] not in (c, "\n"):
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    found = []
    for line in "".join(out).split("\n"):
        m = re.match(r"\s*(?:#|%:)\s*include(_next)?\b\s*(.*?)\s*$", line)
        if not m:
            continue
        rest, nxt = m.group(2), "n" if m.group(1) else ""
        q = re.match(r"\"([^\"]+)\"", rest)
        a = re.match(r"<([^>]+)>", rest)
        found.append((nxt + "q", q.group(1)) if q else (nxt + "a", a.group(1)) if a else ("m", rest))
    return found


def rust_tokens(text: str):
    """(kind, value) tokens of Rust text: comments dropped (nested block comments too),
    strings (plain, raw, byte) as ("str", content), identifiers, single punctuation."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        elif (m := re.match(r"[bc]?r(#*)\"", text[i:i + 300])):
            close = "\"" + m.group(1)
            start = i + m.end()
            j = text.find(close, start)
            j = n if j < 0 else j
            out.append(("str", text[start:j]))
            i = j + len(close)
        elif c == "\"" or text.startswith(("b\"", "c\""), i):
            j = i + (1 if c == "\"" else 2)
            value = []
            while j < n and text[j] != "\"":
                if text[j] == "\\" and j + 1 < n:
                    value.append(text[j + 1] if text[j + 1] in "\"\\'" else text[j:j + 2])
                    j += 2
                else:
                    value.append(text[j])
                    j += 1
            out.append(("str", "".join(value)))
            i = j + 1
        elif c == "'":
            m = re.match(r"'(?:\\.[^']*|[^\\'])'", text[i:i + 16])
            if m:
                i += m.end()  # a character literal
            else:
                m = re.match(r"'[A-Za-z_][A-Za-z0-9_]*", text[i:])
                i += m.end() if m else 1  # a lifetime
        elif c.isalpha() or c == "_":
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
            out.append(("ident", m.group()))
            i += m.end()
        else:
            out.append(("punct", c))
            i += 1
    return out


def _call_text(toks, k):
    """The tokens from toks[k] through the bracket that closes the first one opened after it,
    joined without blanks (strings in double quotes): the normalised text of a macro call or
    attribute value."""
    out, depth, j = [], 0, k
    while j < len(toks):
        kind, value = toks[j]
        out.append(f'"{value}"' if kind == "str" else value)
        if (kind, value) in (("punct", "("), ("punct", "["), ("punct", "{")):
            depth += 1
        elif (kind, value) in (("punct", ")"), ("punct", "]"), ("punct", "}")):
            depth -= 1
            if depth <= 0:
                break
        j += 1
    return "".join(out)


def rust_includes(text: str):
    """[(form, name)] of what Rust text takes in by path: include!, include_str! and
    include_bytes! with any delimiters, and path = ... in #[path = ...] or inside
    #[cfg_attr(..., path = ...)]. form "q" for a literal path (relative to the file's folder),
    "m" for a computed one, named by the exact normalised text of the call."""
    toks = rust_tokens(text)
    found = []
    attr = []  # (attribute name, bracket depth) of the attributes open at this token
    depth = 0
    for k, (kind, value) in enumerate(toks):
        if kind == "punct" and value in "([{":
            depth += 1
            if value == "[" and k >= 1 and toks[k - 1] in (("punct", "#"), ("punct", "!")):
                name = toks[k + 1][1] if k + 1 < len(toks) and toks[k + 1][0] == "ident" else ""
                attr.append((name, depth))
        elif kind == "punct" and value in ")]}":
            if attr and attr[-1][1] == depth and value == "]":
                attr.pop()
            depth -= 1
        if kind == "ident" and value in ("include", "include_str", "include_bytes") \
                and toks[k + 1:k + 2] == [("punct", "!")] and k + 2 < len(toks) \
                and toks[k + 2] in (("punct", "("), ("punct", "["), ("punct", "{")):
            close = {"(": ")", "[": "]", "{": "}"}[toks[k + 2][1]]
            arg = toks[k + 3:k + 5]
            if len(arg) == 2 and arg[0][0] == "str" and arg[1] == ("punct", close):
                found.append(("q", arg[0][1]))
            else:
                found.append(("m", _call_text(toks, k)))
        elif kind == "ident" and value == "path" and attr \
                and toks[k + 1:k + 2] == [("punct", "=")] \
                and (toks[k - 1] == ("punct", "[") or
                     (toks[k - 1] == ("punct", ",") and attr[-1][0] == "cfg_attr")):
            arg = toks[k + 2:k + 4]
            if len(arg) == 2 and arg[0][0] == "str" and arg[1] in (("punct", "]"), ("punct", ")"),
                                                                    ("punct", ",")):
                found.append(("q", arg[0][1]))
            else:
                found.append(("m", "path=" + (f'"{arg[0][1]}"' if arg and arg[0][0] == "str"
                                              else arg[0][1] if arg else "")))
    return found


def includes_of(name: str, text: str):
    suffix = Path(name).suffix
    if suffix in C_SUFFIXES:
        return c_includes(text)
    if suffix == ".rs":
        return rust_includes(text)
    return []


def licence_line(text: str):
    """Return the first licence expression in a source file's header."""
    for line in text.splitlines()[:HEAD_LINES]:
        if "SPDX-License-Identifier:" in line:
            return expression(line)
    return None


def patch_licence_lines(added):
    """Return every licence expression added to one file by a patch."""
    return [expression(line) for line in added if "SPDX-License-Identifier:" in line]


def licence_rules(root: Path, paths, include_exceptions: dict, forbidden=FORBIDDEN) -> list:
    """The TEXTS and FORBIDDEN rules of the module text; their failure lines."""
    failures = []
    have, have_exc = known_texts(root, paths)
    tracked = [n for n in paths if n and not n.startswith("LICENSES/")]
    labels, includes = {}, {}  # node -> parsed expression; node -> (folder, [(form, name)], kernel)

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

    kernel_nodes = {}  # path in the kernel tree -> node, for the files the patches add
    for name in tracked:
        try:
            text = (root / name).read_text(errors="replace")
        except (OSError, IsADirectoryError):
            continue
        if name.endswith(".patch"):
            for inner, added in patch_files(text).items():
                node = f"{name}:{inner}"
                kernel_nodes.setdefault(inner, node)
                parsed = None
                for expr in patch_licence_lines(added):
                    got = note_use(node, expr)
                    parsed = parsed or got
                labels[node] = parsed or ({"GPL-2.0-only"}, set(), [frozenset({"GPL-2.0-only"})])
                includes[node] = (os.path.dirname(inner), includes_of(inner, "\n".join(added)), True)
            continue
        expr = licence_line(text)
        if expr is not None:
            labels[name] = note_use(name, expr)
        includes[name] = (os.path.dirname(name), includes_of(name, text), False)

    tracked_set = set(tracked)
    by_tail = {}
    for n in tracked:
        parts = n.split("/")
        for i in range(len(parts)):
            by_tail.setdefault("/".join(parts[i:]), []).append(n)
    kernel_tail = {}
    for k, node in kernel_nodes.items():
        parts = k.split("/")
        for i in range(len(parts)):
            kernel_tail.setdefault("/".join(parts[i:]), []).append(node)

    def resolve(node, folder, form, inc, kernel):
        """(targets, resolved?) of one include, as the compiler would find it as far as this
        tree tells: a quoted name beside the includer first, then everywhere an -I option
        could point (every tracked file whose path ends in it); an angle name only the
        second way. A kernel file's includes are also looked for among the files the patches
        add; one found nowhere is an upstream kernel file, outside this tree."""
        if form == "m" or inc.startswith("/"):
            return [], False  # a macro, or an absolute path: nothing here says what it is
        nxt, form = form.startswith("n"), form[-1]
        here = os.path.normpath(os.path.join(folder, inc))
        if form == "q" and not nxt:
            if kernel and here in kernel_nodes:
                return [kernel_nodes[here]], True
            if not kernel and here in tracked_set:
                return [here], True
        tail = os.path.normpath(inc).lstrip("/")
        while tail.startswith("../"):
            tail = tail[3:]
        found = by_tail.get(tail, []) + (kernel_tail.get(tail, []) if kernel else [])
        # A name that ends in a path of this tree (an -I above it) is that file.
        parts = tail.split("/")
        found += [s for s in ("/".join(parts[i:]) for i in range(1, len(parts))) if s in tracked_set]
        if nxt:  # #include_next searches past the includer's own folder
            found = [f for f in found if f != node and os.path.dirname(f.split(":")[-1]) != folder]
        if found:
            return found, True
        # Not in this tree: an angle name is a system or kernel header; so is anything a kernel
        # file includes. A quoted or computed name of a file outside the kernel is unknown.
        return [], form == "a" or kernel

    edges, unresolved = {}, {}
    for node, (folder, incs, kernel) in includes.items():
        for form, inc in incs:
            targets, ok = resolve(node, folder, form, inc, kernel)
            edges.setdefault(node, []).extend(targets)
            if not ok:
                unresolved.setdefault(node, []).append(inc)
    used_exceptions = set()
    for root_node, parsed in sorted(labels.items()):
        if not gpl2_only(parsed):
            continue
        seen, stack = {root_node}, [(root_node, [root_node])]
        while stack:
            node, chain = stack.pop()
            for inc in unresolved.get(node, []):
                if (node, inc) in include_exceptions:
                    used_exceptions.add((node, inc))
                    continue
                failures.append(f"GPL-2.0-only {root_node} reaches an include that cannot be resolved: "
                                f"{node}: {inc}")
            for nxt in edges.get(node, []):
                if nxt in seen:
                    continue
                seen.add(nxt)
                # Forbidden when every way of meeting the header's expression meets a forbidden
                # licence, one set or another ("Apache-2.0 OR GPL-3.0-or-later" is).
                label = labels.get(nxt)
                hit = ""
                if requires(label, set().union(*forbidden.values())):
                    alone = [name for name, ids in forbidden.items() if requires(label, ids)]
                    hit = " AND ".join(alone) or " OR ".join(
                        name for name, ids in forbidden.items() if any(alt & ids for alt in label[2]))
                if hit:
                    failures.append(f"GPL-2.0-only {root_node} includes {hit} {nxt}"
                                    + (f" through {' -> '.join(chain[1:])}" if len(chain) > 1 else ""))
                    continue
                stack.append((nxt, chain + [nxt]))
    for key, reason in include_exceptions.items():
        if key not in used_exceptions or not reason.strip():
            failures.append(f"stale or unexplained include exception: {key[0]}: {key[1]}")
    return failures


def check(root: Path, exceptions: dict, include_exceptions: dict) -> int:
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    source = [name for name in paths if name and is_source(root, name)]
    failures = [f"missing SPDX header: {name}" for name in source
                if name not in exceptions and not labelled(root, name)]
    failures += licence_rules(root, paths, include_exceptions)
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
    raise SystemExit(check(args.repo, {} if args.no_exceptions else EXCEPTIONS,
                           {} if args.no_exceptions else INCLUDE_EXCEPTIONS))
