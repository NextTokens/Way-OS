#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check an export of tools/sanitize-export.py against its source, read-only.

Usage:
  sanitize-verify.py --source REPO --export REPO --map FILE [--ref NAME ...] [--rules FILE]
                     [--private FILE] [--other-repo DIR ...] [--timezone utc|keep] [--list N]

What it proves, over every commit of the export (not only the tip):
  structure  one published commit per original and no other commit; the map is complete and
             one to one; each published commit has the published copies of its original's
             parents, in their order; each ref points at the copy of its original
  records    author and committer names and addresses unchanged, the same instants, the
             offset +0000 with --timezone utc (unchanged with keep); no other header changed
             but tree, parent and dropped signatures
  trees      the same paths with the same modes (paths of drop-path rules gone, of
             replace-path rules replaced); every binary blob byte for byte the same
  texts      every text blob and every message equals its original after the rules' text
             replacements, except at commit-id words: there the original word names a commit
             of the source (directly, or a rebased one by its patch-id) and the published word
             is at least as long and a prefix of that commit's published id
  ids        no word of the export names a source commit that is not published; every
             rewritten word names exactly one object of the export and none of an --other-repo
  leftovers  no text blob or message of the export holds a literal of the text rules, a word of
             a run-name shape (tools/sanitize-export.py RUN_SHAPES, less what the run-name-ok
             and run-shape-ok rules of that text's scope explain),
             or this machine's host or user name (a machine named as the project names its
             own guests is refused instead, before anything is read: tools/machine-names.py)
It also prints the tip's diff summary: each changed path with its replaced and rewritten words.
The rules' own semantics come from tools/sanitize-export.py; the id check does not.
Exit 0 when every check holds, 1 otherwise, 2 on a wrong command or a machine it cannot judge (REFUSED).
"""
import sys


class _Holder:
    """RULE (tools/redact-streams.py, PURPOSE): until the output filter is installed, this tool
    writes NOTHING to either stream, whatever is imported from wherever. The first statements,
    with only the built-in sys, put this holder in place of both streams: it keeps what is written
    to it, in order, and writes nothing. It has write, flush, isatty, writable, readable, an
    encoding and errors; it lacks fileno and buffer, so a module that needs a real descriptor
    fails inside the guarded block below. It holds LIMIT characters at most, generous for honest
    warnings: past that it drops what it kept, keeps nothing more and raises Overflow, and the
    tool ends as on any other early failure."""
    encoding, errors = "utf-8", "strict"
    LIMIT = 1_000_000

    class Overflow(BaseException):
        """Past the limit (a BaseException, so that a module's `except Exception` cannot keep it)."""

    def __init__(self, kept, which, size):
        self.kept, self.which, self.size = kept, which, size  # size: one count, shared by both

    def write(self, text):
        text = str(text)
        if self.size[0] < 0:
            raise _Holder.Overflow()
        self.size[0] += len(text)
        if self.size[0] > self.LIMIT:
            self.kept.clear()
            self.size[0] = -1
            raise _Holder.Overflow()
        self.kept.append((self.which, text))
        return len(text)

    def flush(self):
        pass

    def isatty(self):
        return False

    def writable(self):
        return True

    def readable(self):
        return False


_kept, _size, _real = [], [0], (sys.stdout, sys.stderr)
sys.stdout, sys.stderr = _Holder(_kept, 0, _size), _Holder(_kept, 1, _size)
try:
    # One guarded block, from the statement after the holder: every import, the loading and the
    # checking of the filter (install and mask callable; the pattern finds, and mask changes, a
    # sample credential) and its installation. Any failure in it, of any kind, gives back the
    # real streams, DROPS what the holder kept, and ends the tool with one fixed line on the real
    # error stream and status 2; imported as a module, it raises one fixed error without its
    # cause. Once the filter is installed, what the holder kept goes THROUGH it, in order, each
    # stream to itself.
    if __name__ == "__main__":
        # A second line only, NOT the guarantee (the holder is): the tool's own directory, as the
        # interpreter put it there, and the empty entry leave the import path.
        import os
        _own = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
        sys.path[:] = [entry for entry in sys.path if entry and os.path.realpath(entry) != _own]
    import argparse
    import importlib.util
    import os
    import re
    import subprocess
    import sys
    from pathlib import Path
    _spec = importlib.util.spec_from_file_location("redact_streams", Path(__file__).resolve().parent / "redact-streams.py")
    REDACT = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(REDACT)
    _sample = "tok" + "en = '" + "abcdefgh" + "12345678'"  # a credential shape, put together here
    if not (callable(REDACT.install) and callable(REDACT.mask) and REDACT.CREDENTIAL.search(_sample)
            and isinstance(REDACT.mask(_sample), str) and REDACT.mask(_sample) != _sample):
        raise TypeError("unusable filter")
    if _size[0] < 0:
        raise _Holder.Overflow()  # even when a module kept the first one from reaching this block
    if __name__ == "__main__":
        # The holder stays in place until the masked streams are: install() puts them over the
        # real streams given to it, so an installer that writes, or fails after writing, reaches
        # the holder (dropped on failure), never a real stream.
        REDACT.install(*_real)
        for _which, _text in _kept:
            (sys.stdout, sys.stderr)[_which].write(_text)
    else:  # the importer's streams are not this tool's to replace: what was kept, masked, to them
        sys.stdout, sys.stderr = _real
        for _which in (0, 1):
            _text = "".join(text for which, text in _kept if which == _which)
            if _text:
                _real[_which].write(REDACT.mask(_text))
    _failed = False
except BaseException:
    sys.stdout, sys.stderr = _real
    _failed = True
_kept.clear()
if _failed:
    if __name__ != "__main__":
        raise ImportError("sanitize-verify: its modules or its output filter could not be loaded")
    _real[1].write("sanitize-verify: its modules or its output filter could not be loaded; it stops here\n")
    _real[1].flush()
    __import__("posix")._exit(2)

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sanitize_export", HERE / "sanitize-export.py")
sx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sx)
TOKEN = sx.TOKEN
SIGNATURES = (b"gpgsig", b"gpgsig-sha256", b"mergetag")
NEWLINE = b"\n"


class Check:
    def __init__(self, args):
        self.args = args
        self.src, self.out = sx.Reader(args.source), sx.Reader(args.export)
        rules, self.rule_files = sx.load_rules(Path(args.rules), args.private)
        self.edits = [r for r in rules if r.kind in sx.EDITS]
        self.keep_ids = [r for r in rules if r.kind == "keep-ids"]
        self.drops = [r for r in rules if r.kind == "drop-path"]
        self.replaces = [r for r in rules if r.kind == "replace-path"]
        self.pinned = {r.match: r.replacement for r in rules if r.kind == "alias"}
        self.literals = [r.match.encode() for r in rules if r.kind == "text"]
        self.run_ok = [r for r in rules if r.kind in ("run-name-ok", "run-shape-ok")]
        self.machine = machine_words()
        self.source_ids, self.source_commits = sx.all_objects(args.source)
        self.export_ids, self.export_commits = sx.all_objects(args.export)
        self.export_set = set(self.export_ids)
        self.other = []
        for repo in args.other_repo:
            self.other += sx.all_objects(repo)[0]
        self.other.sort()
        self.map = {}
        for line in Path(args.map).read_text().splitlines():
            a, b = line.split()
            self.map[a] = b
        self.pinned = {o: n for o, n in self.pinned.items() if n in self.map and o not in self.map}
        self.failures, self.counts, self.tip_changes = [], {}, {}
        self.aliases = {}

    def fail(self, text):
        self.failures.append(text)

    def count(self, key, n=1):
        self.counts[key] = self.counts.get(key, 0) + n

    # --- structure -------------------------------------------------------------------------
    def structure(self):
        a = self.args
        tips = []
        for name in a.ref:
            src = sx.git(a.source, "rev-parse", f"refs/heads/{name}").decode().strip()
            pub = sx.git(a.export, "rev-parse", f"refs/heads/{name}").decode().strip()
            tips.append((name, src, pub))
            if self.map.get(src) != pub:
                self.fail(f"ref {name}: published {pub[:12]} is not the copy of {src[:12]}")
        listing = sx.git(a.source, "rev-list", "--parents", *[s for _, s, _ in tips]).decode().split("\n")
        parents = {l.split()[0]: l.split()[1:] for l in listing if l}
        published = sx.git(a.export, "rev-list", "--parents", "--all").decode().split("\n")
        pub_parents = {l.split()[0]: l.split()[1:] for l in published if l}
        self.count("original commits", len(parents))
        self.count("published commits", len(pub_parents))
        self.count("map lines", len(self.map))
        if set(self.map) != set(parents):
            self.fail(f"map: {len(set(parents) - set(self.map))} originals missing, "
                      f"{len(set(self.map) - set(parents))} not in the source history")
        if len(set(self.map.values())) != len(self.map):
            self.fail("map: two originals share a published commit")
        if set(self.map.values()) != set(pub_parents) or len(self.export_commits) != len(pub_parents):
            self.fail("the export holds commits that are not in the map, or misses some")
        for orig, pub in self.map.items():
            if pub_parents.get(pub) != [self.map.get(p) for p in parents.get(orig, [])]:
                self.fail(f"parents of {pub[:12]} are not the copies of the parents of {orig[:12]}")
        self.tips = tips
        self.order = [l.split()[0] for l in reversed(listing) if l]

    # --- what words name -------------------------------------------------------------------
    def source_commit(self, word):
        found = set(sx.with_prefix(self.source_commits, word, 2)) | {o for o in self.pinned if o.startswith(word)}
        return found.pop() if len(found) == 1 else None

    def alias(self, commit):
        """The exported original with the same patch as an unexported one, recomputed here."""
        if commit in self.pinned:
            return self.pinned[commit]
        if commit not in self.aliases:
            def pid(c):
                if len(sx.git(self.args.source, "rev-list", "--parents", "-1", c).split()) != 2:
                    return None
                out = sx.git(self.args.source, "patch-id", "--stable", data=sx.git(self.args.source, "show", c))
                return out.split()[0] if out.strip() else None
            mine = pid(commit)
            subject = sx.git(self.args.source, "log", "-1", "--format=%s", commit).decode().strip()
            same = sx.git(self.args.source, "log", "--format=%H", "--fixed-strings", f"--grep={subject}",
                          *[s for _, s, _ in self.tips]).decode().split()
            hits = [c for c in same if c in self.map and mine and pid(c) == mine]
            self.aliases[commit] = hits[0] if len(hits) == 1 else None
        return self.aliases[commit]

    def compare_words(self, expected, published, where, keep):
        """expected (original after the text rules) and published differ only at id words."""
        e_parts, p_parts = TOKEN.split(expected), TOKEN.split(published)
        e_words, p_words = TOKEN.findall(expected), TOKEN.findall(published)
        if e_parts != p_parts or len(e_words) != len(p_words):
            self.fail(f"{where}: differs from its original beyond the rules and commit-id words")
            return 0
        rewritten = 0
        for e, p in zip(e_words, p_words):
            e, p = e.decode(), p.decode()
            commit = None if keep else self.source_commit(e)
            target = None
            if commit and not sx.with_prefix(self.other, e, 1):
                target = commit if commit in self.map else self.alias(commit)
            if e == p:
                if target and not self.map[target].startswith(p):
                    self.fail(f"{where}: {e} names published commit {target[:12]} but was left")
                continue
            if not target or len(p) < len(e) or not self.map[target].startswith(p):
                self.fail(f"{where}: {e} became {p}, which is not the published id of the commit it names")
                continue
            rewritten += 1
            if len(sx.with_prefix(self.export_ids, p, 2)) != 1 or sx.with_prefix(self.other, p, 1):
                self.fail(f"{where}: rewritten word {p} does not name exactly one object")
        return rewritten

    # --- trees, blobs, records ---------------------------------------------------------------
    def scope(self, path):
        edits = [r for r in self.edits if r.applies(path)]
        return (edits, any(r.applies(path) for r in self.keep_ids),
                any(r.applies(path) for r in self.drops), next((r for r in self.replaces if r.applies(path)), None))

    def walk(self, oid, reader, prefix=""):
        """path -> (mode, oid) of every entry below a tree, folders included."""
        out = {}
        kind, data = reader.read(oid)
        i = 0
        while i < len(data):
            space = data.index(b" ", i)
            nul = data.index(b"\0", space)
            mode, name = data[i:space].decode(), data[space + 1:nul].decode("utf-8", "surrogateescape")
            child = data[nul + 1:nul + 21].hex()
            i = nul + 21
            out[prefix + name] = (mode, child)
            if mode == "40000":
                out.update(self.walk(child, reader, prefix + name + "/"))
        return out

    def blob_pair(self, path, old, new):
        key = (path, old, new)
        if key in self.seen:
            return
        self.seen.add(key)
        edits, keep, _, repl = self.scope(path)
        before = self.src.read(old)[1]
        after = self.out.read(new)[1]
        if repl:
            if after != Path(repl.replacement).read_bytes():
                self.fail(f"{path}: not the content its replace-path rule names")
            return
        if sx.binary(before):
            self.count("binary blob versions")
            if before != after:
                self.fail(f"{path}: a binary blob changed")
            return
        self.count("text blob versions")
        expected = before
        for rule in edits:
            expected = rule.apply(expected)
        if expected != before:
            self.count("text blob versions with rule replacements")
        rewritten = self.compare_words(expected, after, f"{path} ({old[:12]})", keep)
        if rewritten:
            self.count("text blob versions with rewritten ids")

    def tip_diff(self):
        """The tips' trees, path by path: what the rules and the id rewriting changed."""
        for _, src, pub in self.tips:
            o_tree = self.walk(self.record(self.src, src)[0][0].split()[1].decode(), self.src)
            p_tree = self.walk(self.record(self.out, pub)[0][0].split()[1].decode(), self.out)
            for path, (mode, oid) in sorted(o_tree.items()):
                if mode in ("40000", "160000") or path not in p_tree or p_tree[path][1] == oid:
                    continue
                edits, keep, _, _ = self.scope(path)
                before, after = self.src.read(oid)[1], self.out.read(p_tree[path][1])[1]
                expected = before
                for rule in edits:
                    expected = rule.apply(expected)
                ruled = sum(1 for x, y in zip(before.split(b"\n"), expected.split(b"\n")) if x != y)
                ids = sum(1 for x, y in zip(TOKEN.findall(expected), TOKEN.findall(after)) if x != y)
                self.tip_changes[path] = (ruled, ids, len(before), len(after))

    def commits(self):
        self.seen = set()
        for orig in self.order:
            pub = self.map.get(orig)
            if not pub:
                continue
            o_head, o_msg = self.record(self.src, orig)
            p_head, p_msg = self.record(self.out, pub)
            o_keep = [l for l in o_head if not l.startswith((b"tree ", b"parent ")) and not l.startswith(SIGNATURES)
                      and not l.startswith(b" ")]
            p_keep = [l for l in p_head if not l.startswith((b"tree ", b"parent "))]
            if len(o_keep) != len(p_keep):
                self.fail(f"commit {pub[:12]}: headers differ")
            for a, b in zip(o_keep, p_keep):
                if a.startswith((b"author ", b"committer ")):
                    ma, mb = sx.PERSON.match(a), sx.PERSON.match(b)
                    tz = b"+0000" if self.args.timezone == "utc" else ma.group(4)
                    if not mb or ma.group(1, 2, 3) != mb.group(1, 2, 3) or mb.group(4) != tz:
                        self.fail(f"commit {pub[:12]}: {a.split()[0].decode()} changed beyond the time zone")
                elif a != b:
                    self.fail(f"commit {pub[:12]}: header {a.split()[0].decode()} changed")
            if (o_msg is None) != (p_msg is None):
                self.fail(f"commit {pub[:12]}: message presence changed")
            elif o_msg is not None:
                expected = o_msg
                for rule in self.edits:
                    if rule.applies(None):
                        expected = rule.apply(expected)
                if expected != o_msg:
                    self.count("messages with rule replacements")
                if self.compare_words(expected, p_msg, f"message of {orig[:12]}", False):
                    self.count("messages with rewritten ids")
            o_tree = self.walk(o_head[0].split()[1].decode(), self.src)
            p_tree = self.walk(p_head[0].split()[1].decode(), self.out)
            for path, (mode, oid) in o_tree.items():
                drop = self.scope(path)[2]
                if drop:
                    if path in p_tree:
                        self.fail(f"{path}: a dropped path is still in {pub[:12]}")
                    continue
                if path not in p_tree:
                    if not any(path.startswith(p + "/") for p in o_tree if self.scope(p)[2]):
                        self.fail(f"{path}: missing from {pub[:12]}")
                    continue
                pmode, poid = p_tree[path]
                if pmode != mode:
                    self.fail(f"{path}: mode {mode} became {pmode} in {pub[:12]}")
                if mode not in ("40000", "160000"):
                    self.blob_pair(path, oid, poid)
                elif mode == "160000" and poid != oid:
                    self.fail(f"{path}: a gitlink changed")
            extra = set(p_tree) - set(o_tree)
            if extra:
                self.fail(f"{pub[:12]}: paths that the original does not have: {sorted(extra)[:3]}")

    def record(self, reader, oid):
        data = reader.read(oid)[1]
        head, blank, message = data.partition(b"\n\n")
        if not blank:
            return data.rstrip(b"\n").split(b"\n"), None
        return head.split(b"\n"), message

    # --- words left in the export ------------------------------------------------------------
    def words(self):
        """Every hex word of every published text blob and message, by what it names."""
        published = set(self.map.values())
        kinds = {}
        pub_commits = sorted(published)
        blobs = set()
        for pub in published:
            head, msg = self.record(self.out, pub)
            self.classify(msg or b"", f"message of {pub[:12]}", pub_commits, kinds, False)
            self.leftovers(msg or b"", f"message of {pub[:12]}", None)
        for path, old, new in self.seen:
            if (new, path) in blobs:
                continue
            blobs.add((new, path))
            data = self.out.read(new)[1]
            if not sx.binary(data):
                self.classify(data, path, pub_commits, kinds, self.scope(path)[1])
                self.leftovers(data, f"{path} ({new[:12]})", path)
        for kind, places in sorted(kinds.items()):
            self.count(f"words naming {kind}", len(places))
        self.word_kinds = kinds

    def leftovers(self, data, where, path):
        """What the export must not hold: a literal of the private rules, a word of a run-name
        shape (less what the run-name rules of the scope of path explain; None: a message), this
        machine's host or user name."""
        for literal in self.literals:
            if literal in data:
                self.fail(f"{where}: still holds a literal of the rules ({len(literal)} bytes)")
        for shape, line, word in sx.run_names(data, self.run_ok, path):
            self.fail(f"{where}:{line}: a {shape} run name is left: {word}")
        for name, rx in self.machine:
            m = rx.search(data)
            if m:
                line = data.count(NEWLINE, 0, m.start()) + 1
                self.fail(f"{where}:{line}: this machine's {name}")

    def classify(self, data, where, pub_commits, kinds, keep):
        for m in TOKEN.finditer(data):
            w = m.group().decode()
            if len(sx.with_prefix(pub_commits, w, 2)) == 1 and w in self.rewritten_words():
                kind = "a published commit (rewritten)"
            elif sx.with_prefix(self.other, w, 1):
                kind = "an object of an other repository"
            elif self.source_commit(w) and not keep:
                kind = "an unpublished source commit"
                self.fail(f"{where}: {w} names a source commit that is not published")
            elif self.source_commit(w):
                kind = "a source commit inside a keep-ids path"
            else:
                kind = "nothing in these repositories"
            kinds.setdefault(kind, set()).add((where, w))

    def rewritten_words(self):
        if not hasattr(self, "_rewritten"):
            self._rewritten = set()
            for pub in self.map.values():
                for n in range(7, 41):
                    self._rewritten.add(pub[:n])
        return self._rewritten


def machine_words():
    """This machine's host name and user name, as words (read at run time; never written down)."""
    import getpass
    import socket
    out = []
    host = socket.gethostname().split(".")[0]
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = ""
    for name, word in (("host name", host), ("user name", user)):
        if len(word) >= 4 and word.lower() not in ("localhost", "ubuntu", "runner", "root", "user"):
            out.append((name, re.compile(rb"(?i)(?<![\w-])" + re.escape(word.encode()) + rb"(?![\w-])")))
    return out


def machine_refusal():
    """Why this tool cannot judge the machine it runs on, or None: its host or account name is one
    the project gives its own guests (tools/machine-names.py, beside this file, says which and
    why). A machine-names.py that is not beside this file or cannot be loaded is a refusal too:
    this machine's names cannot be judged without it."""
    path = Path(__file__).resolve().parent / "machine-names.py"
    try:
        spec = importlib.util.spec_from_file_location("machine_names", path)
        names = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(names)
        return names.refusal()
    except Exception:  # noqa: BLE001: any failure to load is the same refusal
        return f"{path.name} is not beside this tool or cannot be loaded: this machine's names cannot be judged"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--source", required=True)
    parser.add_argument("--export", required=True)
    parser.add_argument("--map", required=True)
    parser.add_argument("--ref", action="append")
    parser.add_argument("--rules", default=str(HERE / "sanitize-rules.txt"))
    parser.add_argument("--private")
    parser.add_argument("--other-repo", action="append", default=[])
    parser.add_argument("--timezone", choices=("utc", "keep"), default="utc")
    parser.add_argument("--list", type=int, default=12, help="words of each kind to print")
    args = parser.parse_args(argv)
    args.ref = args.ref or ["main"]
    refusal = machine_refusal()
    if refusal:
        print(f"sanitize-verify: REFUSED {refusal}", file=sys.stderr)
        return 2
    try:
        check = Check(args)
        check.structure()
        check.commits()
        check.words()
        check.tip_diff()
    except (sx.Fail, OSError, ValueError) as error:
        print(f"sanitize-verify: {error}", file=sys.stderr)
        return 2
    print("rules files: " + " ".join(str(f) for f in check.rule_files))
    print("other repositories: " + " ".join(str(Path(r).resolve()) for r in args.other_repo))
    for key, value in sorted(check.counts.items()):
        print(f"{key}: {value}")
    for kind, places in sorted(check.word_kinds.items()):
        if kind != "a published commit (rewritten)":
            sample = sorted(places)[:args.list]
            print(f"  {kind}: " + "; ".join(f"{w} in {where}" for where, w in sample)
                  + (" ..." if len(places) > args.list else ""))
    print("tip diff summary (path: lines changed by the rules, commit-id words rewritten, bytes before -> after):")
    for path, (ruled, ids, before, after) in sorted(check.tip_changes.items()):
        print(f"  {path}: {ruled} lines by rules, {ids} ids, {before} -> {after} bytes")
    if not check.tip_changes:
        print("  (the tips' trees are identical)")
    for failure in check.failures[:50]:
        print(f"FAIL {failure}")
    if check.failures:
        print(f"sanitize-verify: FAIL ({len(check.failures)} failures)", file=sys.stderr)
        return 1
    print("sanitize-verify: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
