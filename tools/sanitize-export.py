#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Export a sanitized copy of a repository's history, one published commit per original.

Usage:
  sanitize-export.py --source REPO --out DIR --map FILE [--ref NAME ...] [--rules FILE]
                     [--private FILE] [--other-repo DIR ...] [--timezone utc|keep]
                     [--report FILE] [--strict]

The source is only read (git cat-file, rev-list, show, patch-id). The output is a new bare
repository whose objects are written here directly, plus a MAP file of every original commit id
to its published id (`<original> <published>`, oldest first). The map relates private evidence
to the published history: it stays private, with the original. No network; nothing installed.

What changes, and nothing else:
  - text blobs and commit messages: the replacements of the rules file, in their order; a blob
    with a NUL byte anywhere is binary and passes byte for byte;
  - commit-id references: a hexadecimal word of 7 to 40 characters that names exactly one
    commit of the source (any object of its store, reachable or not) is rewritten into the id
    of that commit's published copy, at the same length, longer where it would not name one
    object alone in the published repository or in an --other-repo. A cited commit outside the
    export whose patch (git patch-id --stable) equals that of exactly one exported commit, a
    commit that was rebased, is rewritten into that commit's published copy. A word that also
    names an object of an --other-repo (the kernel repository) is ambiguous and left as it is;
    a word naming no source commit (a kernel id, an id of another project, a digest) is left;
  - author and committer: names and addresses as they are; with --timezone utc (the default)
    the same instant, written with offset +0000;
  - signatures (gpgsig, mergetag) cannot survive a rewrite and are dropped (counted);
  - path rules: drop a path, or replace its content, through the whole history.
File modes, names, tree structure, parents and the order of parents are kept. The same source,
rules and options give the same published ids every time.

Rules file: one rule per line, `<kind> | <scope> | <match> | <replacement> | <reason>`; every
rule has a written reason (four words or more). Kinds:
  text          exact text (in the untracked private file only: a tracked file would publish it)
  pattern       a Python regular expression over bytes; the replacement may use \\1, \\g<name>
  private       <match> names another rules file (relative to the root of the checkout that
                holds this one), read at this place in the order; --private overrides the path.
                It must exist: an export without it would leave what it holds
  keep-ids      no commit-id rewriting in blobs at the paths of the scope
  foreign-id    <match> is an id of a repository not given as --other-repo; it is left alone
                and reported as such (an id of an earlier project, say)
  alias         <match> (a full id) is a commit outside the export, cited by its old id, and
                <replacement> (a full id) the exported commit that stands for it: a rebased
                copy pinned by hand, which holds even when the old object is gone from the store
  patch-date-utc  the `Date:` header of each mail-format patch (`git format-patch` output) in
                the blobs of the scope is written as the same instant in UTC (+0000)
  run-name-ok   <match> is a word of a run-name shape that is no run identifier (a fixture, a
                placeholder): the report does not list a found word that holds it, in the texts of
                the rule's scope
  run-shape-ok  <match> is a Python regular expression over bytes for a form that has a run-name
                shape and is no run identifier (a public archive's timestamp, say): a found word
                inside one of its matches, in the texts of the rule's scope, is not listed
  drop-path     the paths of the scope leave every tree
  replace-path  the blobs at the paths of the scope get the content of the file <replacement>
                (relative to the rules file)
Scopes: `all` (text blobs and messages), `blobs`, `messages`, `path:<glob>` (text blobs whose
path matches the glob, fnmatch over the whole path). Fields are separated by ` | `; the
replacement `-` is the empty text for text and pattern rules.

The report also lists every rewritten commit-id word with its path (or commit) and line, and
every word of the export, in text blobs and messages, that still has the shape of a run-specific
name (a date and time, a random hexadecimal or mktemp-style suffix or a process number in a
scratch path): a form the rules missed shows up there.

Exit status: 0 done; 1 with --strict when a cited commit stays dangling, a word is ambiguous or a
run-name shape is left; 2 on a wrong command, rules file or repository.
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
    import bisect
    import fnmatch
    import hashlib
    import heapq
    import os
    import re
    import subprocess
    import sys
    import zlib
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
        raise ImportError("sanitize-export: its modules or its output filter could not be loaded")
    _real[1].write("sanitize-export: its modules or its output filter could not be loaded; it stops here\n")
    _real[1].flush()
    __import__("posix")._exit(2)

TOKEN = re.compile(rb"(?<![0-9A-Za-z_])[0-9a-f]{7,40}(?![0-9A-Za-z_])")
KINDS = ("text", "pattern", "patch-date-utc", "run-name-ok", "run-shape-ok", "private", "keep-ids", "foreign-id", "alias",
         "drop-path", "replace-path")
EDITS = ("text", "pattern", "patch-date-utc")
# Shapes of run-specific names, looked for in the export (see the report). A date and time; a
# name with a random hexadecimal suffix; a process number or a mktemp-style suffix in a scratch
# or build path. Each found word is listed unless a run-name-ok or run-shape-ok rule explains it.
# Prefixes the suites give their run folders, read from their generators (tests/, tools/,
# image/): with a random hexadecimal suffix (secrets.token_hex(3) or (4)) ...
RUN_HEX_PREFIXES = (rb"replay-run|quote-run|permissive-run|release-run|run|walk|fw|change|image-action|"
                    rb"audit-test|gate-test|host|shutdown|w|r")
# ... with a process number ($$, os.getpid()) ...
RUN_PID_PREFIXES = (rb"run|regressions|instance|host|services|session-loop|leave|reboot|retire|probe|"
                    rb"way-release-decoy|nonexistent-way-release|way-auditlog(?:-[a-z]+)*|way-auditquote(?:-[a-z]+)*|"
                    rb"way-auditharden(?:-[a-z]+)*|way-qcow2repro(?:-[a-z]+)*|disk-peak-bad-entry|untouched-builder|"
                    rb"way-tools-kept|h-[a-z0-9]+")
# ... and Python's tempfile names: the default prefix tmp and the suites' own prefixes, then eight
# characters of [a-z0-9_].
TEMPFILE_PREFIXES = (rb"tmp|(?:compare-[a-z0-9]+|way-mtimes|way-auditquote|product-kernel|way-rt3-ext4|kernel|"
                     rb"expanded|journal|nbd|decompress|selftest|audit)-")
SCRATCH_PATH = rb"(?:local/(?:tmp|build)/|/tmp/|/run/)[\w./{},-]*?"
RUN_SHAPES = (
    # a date and a time, with or without separators, anywhere
    ("date-time", re.compile(rb"(?<![0-9])20[0-9]{6}[-T_]?[0-2][0-9][0-5][0-9][0-5][0-9](?![0-9])")),
    # any name with a 6- to 8-digit hexadecimal suffix that mixes digits and letters, anywhere
    ("hex-suffix", re.compile(rb"(?<![0-9A-Za-z_.-])[a-z][a-z0-9]*(?:-[a-z][a-z0-9]*)*-"
                              rb"(?=[0-9a-f]{6,8}(?![0-9A-Za-z_]))(?=[a-f]*[0-9])(?=[0-9]*[a-f])[0-9a-f]{6,8}")),
    # a suite's hexadecimal run folder whose suffix is all digits (not all zeros: placeholders)
    ("hex-suffix", re.compile(rb"(?<![0-9A-Za-z_.-])(?:" + RUN_HEX_PREFIXES + rb")-(?!0+(?![\w-]))"
                              rb"(?:[0-9]{8}|[0-9]{6})(?![\w-])")),
    # a process number at the end of a name in a scratch, build or runtime path
    ("pid-suffix", re.compile(SCRATCH_PATH + rb"[A-Za-z][\w]*-[0-9]{4,8}(?![\w])")),
    # a suite's process-numbered name anywhere (a message, a log line), and the kernel build's
    # hidden .way-*.<pid> files
    ("pid-suffix", re.compile(rb"(?<![\w.-])(?:" + RUN_PID_PREFIXES + rb")-[0-9]{3,8}(?![\w-])"
                              rb"|\.way-(?:wanted|validated|hardening-check|fragments\.new)\.[0-9]{3,8}(?![\w])")),
    # mktemp: .XXXXXX to .XXXXXXXXXX (digits or capitals with letters), or -XXXXXX to -XXXXXXXXXX
    # (capitals and small letters), in a scratch, build or runtime path; templates of X are left
    ("mktemp-suffix", re.compile(SCRATCH_PATH + rb"[A-Za-z][\w-]*(?:"
                                 rb"\.(?=[A-Za-z0-9]{6,10}(?![\w]))(?!X+(?![\w]))(?=[A-Za-z]*[0-9]|[a-z0-9]*[A-Z])(?=[0-9]*[A-Za-z])"
                                 rb"[A-Za-z0-9]{6,10}|-(?=[A-Za-z0-9]{6,10}(?![\w]))(?=[a-z0-9]*[A-Z])(?=[A-Z0-9]*[a-z])"
                                 rb"[A-Za-z0-9]{6,10})")),
    # mktemp outside a path (a message): a lower-case name, a dot and 6 to 10 characters with a
    # digit and a small letter directly before a capital, which code names (check.Ext4Reader,
    # padding.PKCS1v15, x509.NameOID) do not combine
    ("mktemp-suffix", re.compile(rb"(?<![\w./-])[a-z][a-z0-9-]*\.(?=[A-Za-z0-9]{6,10}(?![\w]))"
                                 rb"(?=[A-Za-z]*[0-9])(?=[A-Za-z0-9]*[a-z][A-Z])[A-Za-z0-9]{6,10}")),
    # Python tempfile, anywhere: a known prefix and eight of [a-z0-9_] with a digit or an underscore
    ("tempfile-suffix", re.compile(rb"(?<![\w.-])(?:" + TEMPFILE_PREFIXES + rb")(?!0{8}(?![\w-]))"
                                   rb"(?=[a-z0-9_]{8}(?![\w-]))(?=[a-z]*[0-9_])[a-z0-9_]{8}")),
)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
PERSON = re.compile(rb"^(author|committer) (.*) (\d+) ([+-]\d{4})$")
MAX_PASSES = 6


class Fail(Exception):
    pass


ENV = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1")  # replace refs never change what is read


def git(repo, *args, data=None):
    run = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, env=ENV)
    if run.returncode:
        raise Fail(f"git {' '.join(args[:3])}: {run.stderr.decode(errors='replace').strip()}")
    return run.stdout


class Reader:
    """Objects of one repository, read one at a time through one `git cat-file --batch`."""

    def __init__(self, repo):
        self.proc = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env=ENV)  # a missing object is a Fail
        self.cache = {}

    def read(self, oid):
        if oid in self.cache:
            return self.cache[oid]
        self.proc.stdin.write(oid.encode() + b"\n")
        self.proc.stdin.flush()
        head = self.proc.stdout.readline().split()
        if len(head) != 3:
            raise Fail(f"object {oid} missing from the source")
        kind, size = head[1].decode(), int(head[2])
        data = self.proc.stdout.read(size)
        self.proc.stdout.read(1)
        if kind != "blob":  # blobs are read once each; trees and commits more often
            self.cache[oid] = (kind, data)
        return kind, data

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


def all_objects(repo):
    """Sorted ids of every object in a repository's store, and the commits among them."""
    out = git(repo, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)")
    ids, commits = [], []
    for line in out.decode().splitlines():
        oid, kind = line.split()
        ids.append(oid)
        if kind == "commit":
            commits.append(oid)
    return sorted(ids), sorted(commits)


def with_prefix(ids, prefix, limit=3):
    i = bisect.bisect_left(ids, prefix)
    out = []
    while i < len(ids) and ids[i].startswith(prefix) and len(out) < limit:
        out.append(ids[i])
        i += 1
    return out


class Rule:
    def __init__(self, kind, scope, match, replacement, reason, origin):
        self.kind, self.scope, self.reason, self.origin = kind, scope, reason, origin
        self.match, self.replacement = match, replacement
        self.hits = 0
        if kind in ("pattern", "run-shape-ok"):
            try:
                self.regex = re.compile(match.encode())
            except re.error as error:
                raise Fail(f"{origin}: not a regular expression: {error}")

    def applies(self, path):
        """Whether this rule acts on a text blob at path (None: a commit message)."""
        if self.scope == "all":
            return True
        if self.scope == "messages":
            return path is None
        if self.scope == "blobs":
            return path is not None
        return path is not None and fnmatch.fnmatchcase(path, self.scope[5:])

    def apply(self, data):
        if self.kind == "patch-date-utc":
            data, count = utc_patch_dates(data)
        elif self.kind == "text":
            needle = self.match.encode()
            count = data.count(needle)
            if count:
                data = data.replace(needle, self.replacement.encode())
        else:
            data, count = self.regex.subn(self.replacement.encode(), data)
        self.hits += count
        return data


def binary(data):
    """Binary when a NUL byte is anywhere in the blob, not only near its start."""
    return b"\0" in data


def utc_date(value):
    """An RFC 2822 date as git format-patch writes it, the same instant in UTC."""
    import datetime
    import email.utils
    try:
        when = email.utils.parsedate_to_datetime(value.decode("ascii").strip())
    except (TypeError, ValueError, UnicodeDecodeError):
        raise Fail(f"a Date: header it cannot read: {value[:60]!r}")
    if when.tzinfo is None:
        raise Fail(f"a Date: header without an offset: {value[:60]!r}")
    u = when.astimezone(datetime.timezone.utc)
    return (f"{DAYS[u.weekday()]}, {u.day} {MONTHS[u.month - 1]} {u.year} "
            f"{u.hour:02d}:{u.minute:02d}:{u.second:02d} +0000").encode()


def utc_patch_dates(data):
    """The Date: header of every mail in a format-patch file (between its `From <id>` line and the
    first empty line) in UTC; nothing else is touched. Returns (data, headers rewritten)."""
    lines = data.split(b"\n")
    header, count = False, 0
    for i, line in enumerate(lines):
        if re.match(rb"From [0-9a-f]{40} ", line):
            header = True
        elif header and line in (b"", b"\r"):
            header = False
        elif header and line.startswith(b"Date: "):
            new = b"Date: " + utc_date(line[6:].rstrip(b"\r")) + (b"\r" if line.endswith(b"\r") else b"")
            if new != line:
                lines[i] = new
                count += 1
    return b"\n".join(lines), count


def run_names(data, allowed, path=None):
    """(shape, line, word) of every word of a run-name shape in a text, less the allowed words.
    allowed: run-name-ok and run-shape-ok rules, each for the texts of its scope (path: the text
    blob's path, None for a commit message; a bytes word stands for a run-name-ok rule of scope
    all). Each rule counts the words it explained in its hits."""
    words, shapes = [], []
    for rule in allowed:
        if isinstance(rule, bytes):
            words.append((rule, None))
        elif rule.applies(path):
            if rule.kind == "run-shape-ok":
                shapes.append((rule, [(m.start(), m.end()) for m in rule.regex.finditer(data)]))
            else:
                words.append((rule.match.encode(), rule))
    out = []
    for shape, rx in RUN_SHAPES:
        for m in rx.finditer(data):
            word = m.group()
            why = next((r for w, r in words if w in word), False)
            if why is False:
                why = next((r for r, spans in shapes if any(s <= m.start() and m.end() <= e for s, e in spans)),
                           False)
            if why is not False:
                if why is not None:
                    why.hits += 1
                continue
            out.append((shape, data.count(b"\n", 0, m.start()) + 1, word.decode("latin-1")))
    return out


def checkout_root(path):
    run = subprocess.run(["git", "-C", str(path.parent), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True)
    return Path(run.stdout.strip()) if run.returncode == 0 else path.parent


def load_rules(path, private_override, depth=0, seen=None):
    seen = seen if seen is not None else set()
    path = path.resolve()
    if path in seen or depth > 3:
        raise Fail(f"{path}: rules files include each other")
    seen.add(path)
    if not path.is_file():
        raise Fail(f"rules file {path} is not there")
    rules, files = [], [path]
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        origin = f"{path.name}:{number}"
        fields = [field.strip() for field in line.split(" | ")]
        if len(fields) != 5:
            raise Fail(f"{origin}: needs <kind> | <scope> | <match> | <replacement> | <reason>")
        kind, scope, match, replacement, reason = fields
        if kind not in KINDS:
            raise Fail(f"{origin}: unknown kind {kind!r}")
        if not (scope in ("all", "blobs", "messages") or (scope.startswith("path:") and len(scope) > 5)):
            raise Fail(f"{origin}: unknown scope {scope!r}")
        if len(reason.split()) < 4:
            raise Fail(f"{origin}: every rule needs a written reason (four words or more)")
        if not match:
            raise Fail(f"{origin}: empty match")
        replacement = "" if replacement == "-" else replacement
        if kind == "private":
            target = Path(private_override) if private_override else checkout_root(path) / match
            sub, sub_files = load_rules(target, None, depth + 1, seen)
            rules += sub
            files += sub_files
            continue
        if kind in ("keep-ids", "drop-path", "replace-path", "patch-date-utc") and not scope.startswith("path:"):
            raise Fail(f"{origin}: a {kind} rule has a path: scope")
        if kind == "alias" and not (re.fullmatch(r"[0-9a-f]{40}", match) and re.fullmatch(r"[0-9a-f]{40}", replacement)):
            raise Fail(f"{origin}: an alias names two full commit ids")
        if kind == "foreign-id" and not re.fullmatch(r"[0-9a-f]{7,40}", match):
            raise Fail(f"{origin}: a foreign id is 7 to 40 lowercase hexadecimal digits")
        if kind == "replace-path":
            source = path.parent / replacement
            if not source.is_file():
                raise Fail(f"{origin}: replacement file {source} is not there")
            replacement = str(source)
        rules.append(Rule(kind, scope, match, replacement, reason, origin))
    return rules, files


class Export:
    def __init__(self, args):
        self.args = args
        self.source = Path(args.source)
        self.rules, self.rule_files = load_rules(Path(args.rules), args.private)
        self.edits = [r for r in self.rules if r.kind in EDITS]
        self.run_ok = [r for r in self.rules if r.kind in ("run-name-ok", "run-shape-ok")]
        self.left = []
        self.keep_ids = [r for r in self.rules if r.kind == "keep-ids"]
        self.drops = [r for r in self.rules if r.kind == "drop-path"]
        self.replaces = [r for r in self.rules if r.kind == "replace-path"]
        self.foreign = {r.match for r in self.rules if r.kind == "foreign-id"}
        self.pinned = {r.match: r.replacement for r in self.rules if r.kind == "alias"}
        self.reader = Reader(self.source)
        self.source_ids, self.source_commits = all_objects(self.source)
        self.other = []
        for repo in args.other_repo:
            ids, _ = all_objects(repo)
            self.other += ids
        self.other.sort()
        self.refs = []
        for name in args.ref:
            oid = git(self.source, "rev-parse", "--verify", "--quiet", f"refs/heads/{name}^{{commit}}")
            self.refs.append((name, oid.decode().strip()))
        listing = git(self.source, "rev-list", "--topo-order", "--reverse", "--parents",
                      *[oid for _, oid in self.refs]).decode().split("\n")
        self.order, self.parents = [], {}
        for line in listing:
            if line:
                ids = line.split()
                self.order.append(ids[0])
                self.parents[ids[0]] = ids[1:]
        self.position = {c: i for i, c in enumerate(self.order)}
        self.inactive = sorted(old for old, new in self.pinned.items() if new not in self.position or old in self.position)
        for old in self.inactive:
            del self.pinned[old]  # an alias for another history: reported, not used
        self.scope_cache, self.resolved, self.findings, self.ok_cache = {}, {}, {}, {}
        self.aliases = {}

    # --- what a word names -----------------------------------------------------------------
    def note(self, kind, token, where):
        self.findings.setdefault((kind, token), set()).add(where)

    def resolve(self, token, where):
        """The exported original commit a word cites, or None (and why, in the findings)."""
        key = token
        if key in self.resolved:
            target, kind = self.resolved[key]
        else:
            target, kind = None, None
            commits = with_prefix(self.source_commits, token)
            pinned = [old for old in self.pinned if old.startswith(token)]
            if any(token.startswith(f) or f.startswith(token) for f in self.foreign):
                kind = "foreign-rule"
            elif pinned and (len(pinned) > 1 or any(c != pinned[0] for c in commits)):
                kind = "ambiguous-in-source"
            elif pinned and with_prefix(self.other, token, 1):
                kind = "ambiguous-with-other-repo"
            elif pinned:
                target, kind = self.pinned[pinned[0]], "rewritten-by-alias-rule"
            elif not commits:
                kind = None
            elif len(commits) > 1:
                kind = "ambiguous-in-source"
            elif with_prefix(self.other, token, 1):
                kind = "ambiguous-with-other-repo"
            elif commits[0] in self.position:
                target, kind = commits[0], "rewritten"
            else:
                target = self.alias(commits[0])
                kind = "rewritten-rebased" if target else "dangling"
            self.resolved[key] = (target, kind)
        if kind and kind not in ("rewritten",):
            self.note(kind, token, where)
        return target

    def alias(self, commit):
        """The exported commit with the same patch as an unexported one (a rebased copy)."""
        if commit in self.aliases:
            return self.aliases[commit]
        found = None
        subject = git(self.source, "log", "-1", "--format=%s", commit).decode().strip()
        mine = self.patch_id(commit)
        if mine and subject:
            same = git(self.source, "log", "--format=%H", "--fixed-strings", f"--grep={subject}",
                       *[oid for _, oid in self.refs]).decode().split()
            matches = [c for c in same if c in self.position and self.patch_id(c) == mine]
            if len(matches) == 1:
                found = matches[0]
        self.aliases[commit] = found
        return found

    def patch_id(self, commit):
        if len(git(self.source, "rev-list", "--parents", "-1", commit).split()) != 2:
            return None  # a merge or a root has no single patch
        out = git(self.source, "patch-id", "--stable", data=git(self.source, "show", commit))
        return out.split()[0].decode() if out.strip() else None

    def cited(self, data, where):
        return {t for t in (self.resolve(m.group().decode(), where) for m in TOKEN.finditer(data)) if t}

    # --- blobs and trees -------------------------------------------------------------------
    def scope_of(self, path):
        if path not in self.scope_cache:
            edits = tuple(i for i, r in enumerate(self.edits) if r.applies(path))
            keep = any(r.applies(path) for r in self.keep_ids)
            drop = next((r for r in self.drops if r.applies(path)), None)
            repl = next((r for r in self.replaces if r.applies(path)), None)
            self.scope_cache[path] = (edits, keep, drop, repl)
        return self.scope_cache[path]

    def edited(self, data, edits):
        if binary(data):
            return data, True
        for i in edits:
            data = self.edits[i].apply(data)
        return data, False

    def rewrite_ids(self, data, where):
        def one(match):
            token = match.group().decode()
            target = self.resolve(token, where)
            if not target:
                return match.group()
            line = data.count(b"\n", 0, match.start()) + 1
            return self.abbrev(self.published[target], len(token), token, f"{where}:{line}").encode()
        return TOKEN.sub(one, data)

    def abbrev(self, published, length, token, where):
        n = length
        while n < 40 and (with_prefix(self.avoid, published[:n], 1)
                          or len(with_prefix(self.published_sorted, published[:n], 2)) > 1):
            n += 1
        self.written.append((published[:n], published, token, where))
        return published[:n]

    def look_for_run_names(self, data, where, path):
        for shape, line, word in run_names(data, self.run_ok, path):
            self.left.append((where, line, shape, word))

    def scan_tree(self, oid, prefix):
        """First pass: the commits a tree's text blobs cite, after the replacements."""
        key = (oid, prefix)
        if key in self.tree_refs:
            return self.tree_refs[key]
        refs = set()
        for mode, name, child in self.entries(oid):
            path = prefix + name
            edits, keep, drop, repl = self.scope_of(path)
            if drop:
                continue
            if mode == b"40000":
                refs |= self.scan_tree(child, path + "/")
            elif mode != b"160000" and not repl and not keep:
                bkey = (child, edits)
                if bkey not in self.blob_text:
                    data, binary = self.edited(self.reader.read(child)[1], edits)
                    self.blob_text[bkey] = (data, binary,
                                            set() if binary else self.cited(data, path))
                refs |= self.blob_text[bkey][2]
        self.tree_refs[key] = refs
        return refs

    def entries(self, oid):
        kind, data = self.reader.read(oid)
        if kind != "tree":
            raise Fail(f"{oid} is a {kind}, not a tree")
        out, i = [], 0
        while i < len(data):
            space = data.index(b" ", i)
            nul = data.index(b"\0", space)
            out.append((data[i:space], data[space + 1:nul].decode("utf-8", "surrogateescape"),
                        data[nul + 1:nul + 21].hex()))
            i = nul + 21
        return out

    def put(self, kind, data):
        oid = hashlib.sha1(b"%s %d\0" % (kind.encode(), len(data)) + data).hexdigest()
        self.objects[oid] = (kind, data)
        return oid

    def blob(self, oid, path):
        edits, keep, drop, repl = self.scope_of(path)
        if repl:
            repl.hits += 1
            return self.put("blob", Path(repl.replacement).read_bytes())
        # the run-name rules of this path's scope: a blob judged at one path is judged again at
        # a path whose rules differ
        oks = self.ok_cache.get(path)
        if oks is None:
            oks = self.ok_cache[path] = tuple(i for i, r in enumerate(self.run_ok) if r.applies(path))
        key = (oid, edits, keep, oks)
        if key not in self.blob_out:
            if keep:
                next(r for r in self.keep_ids if r.applies(path)).hits += 1
                data, _ = self.edited(self.reader.read(oid)[1], edits)
                binary = True  # no id rewriting here
            else:
                data, binary, _ = self.blob_text[(oid, edits)]
            if not binary:
                data = self.rewrite_ids(data, f"{path} (blob {oid[:12]})")
                self.look_for_run_names(data, f"{path} (blob {oid[:12]})", path)
            self.blob_out[key] = self.put("blob", data)
        return self.blob_out[key]

    def tree(self, oid, prefix):
        key = (oid, prefix)
        if key in self.tree_out:
            return self.tree_out[key]
        out = []
        for mode, name, child in self.entries(oid):
            path = prefix + name
            drop = self.scope_of(path)[2]
            if drop:
                drop.hits += 1
                continue
            if mode == b"40000":
                new = self.tree(child, path + "/")
                if new is None:
                    continue
            elif mode == b"160000":
                new = child  # a gitlink names a commit of another repository
            else:
                new = self.blob(child, path)
            out.append(mode + b" " + name.encode("utf-8", "surrogateescape") + b"\0" + bytes.fromhex(new))
        if not out and prefix:
            self.tree_out[key] = None  # a folder whose paths were all dropped leaves its tree
            return None
        self.tree_out[key] = self.put("tree", b"".join(out))
        return self.tree_out[key]

    # --- commits ---------------------------------------------------------------------------
    def split_commit(self, oid):
        kind, data = self.reader.read(oid)
        if kind != "commit":
            raise Fail(f"{oid} is a {kind}, not a commit")
        head, blank, message = data.partition(b"\n\n")
        if not blank:  # no message and no blank line after the headers
            return data.rstrip(b"\n").split(b"\n"), None
        return head.split(b"\n"), message

    def message(self, oid):
        message = self.split_commit(oid)[1]
        if message is None:
            return None
        for rule in self.edits:
            if rule.applies(None):
                message = rule.apply(message)
        return message

    def schedule(self):
        """Every commit after its parents and after every exported commit it cites."""
        self.message_text = {c: self.message(c) for c in self.order}
        needs = {}
        for c in self.order:
            lines, _ = self.split_commit(c)
            tree = lines[0].split()[1].decode()
            cited = self.scan_tree(tree, "") | self.cited(self.message_text[c] or b"", f"commit:{c[:12]}")
            needs[c] = set(self.parents[c]) | (cited - {c})
            if c in cited:
                self.note("cites-itself", c[:12], f"commit:{c[:12]}")
        waiting = {c: len(n) for c, n in needs.items()}
        users = {}
        for c, n in needs.items():
            for d in n:
                users.setdefault(d, []).append(c)
        ready = [(self.position[c], c) for c, k in waiting.items() if k == 0]
        heapq.heapify(ready)
        order = []
        while ready:
            _, c = heapq.heappop(ready)
            order.append(c)
            for u in users.get(c, ()):
                waiting[u] -= 1
                if waiting[u] == 0:
                    heapq.heappush(ready, (self.position[u], u))
        if len(order) != len(self.order):
            stuck = sorted(c[:12] for c, k in waiting.items() if k)
            raise Fail("commits cite each other in a cycle (a keep-ids or foreign-id rule decides): "
                       + " ".join(stuck[:20]))
        return order

    def person(self, line):
        m = PERSON.match(line)
        if not m:
            raise Fail(f"an author or committer line it cannot read: {line[:60]!r}")
        if self.args.timezone == "utc":
            return b"%s %s %s +0000" % (m.group(1), m.group(2), m.group(3))
        return line

    def commit(self, oid):
        lines, _ = self.split_commit(oid)
        out, skip = [], False
        for line in lines:
            if skip and line.startswith(b" "):
                continue  # continuation of a dropped multi-line header
            skip = False
            name = line.split(b" ", 1)[0]
            if name == b"tree":
                out.append(b"tree " + self.tree(line.split()[1].decode(), "").encode())
            elif name == b"parent":
                out.append(b"parent " + self.published[line.split()[1].decode()].encode())
            elif name in (b"author", b"committer"):
                out.append(self.person(line))
            elif name in (b"gpgsig", b"gpgsig-sha256", b"mergetag"):
                self.dropped_signatures += 1
                skip = True
            else:
                out.append(line)
        message = self.message_text[oid]
        if message is None:
            return self.put("commit", b"\n".join(out) + b"\n")
        message = self.rewrite_ids(message, f"commit:{oid[:12]}")
        self.look_for_run_names(message, f"commit:{oid[:12]}", None)
        return self.put("commit", b"\n".join(out) + b"\n\n" + message)

    def one_pass(self):
        self.objects, self.published, self.published_sorted, self.written = {}, {}, [], []
        self.left = []
        self.blob_out, self.tree_out, self.dropped_signatures = {}, {}, 0
        for rule in self.drops + self.replaces + self.keep_ids + self.run_ok:
            rule.hits = 0  # counted again in each pass; replacements are counted once, at the scan
        for c in self.schedule_order:
            new = self.commit(c)
            self.published[c] = new
            bisect.insort(self.published_sorted, new)
        everything = sorted(self.objects)
        clashes = set()
        for prefix, full, _, _ in self.written:
            for other in with_prefix(everything, prefix, 3):
                if other != full:
                    clashes.add(other)
        return clashes

    def run(self):
        self.blob_text, self.tree_refs = {}, {}
        self.schedule_order = self.schedule()
        self.avoid = list(self.other)
        for passes in range(1, MAX_PASSES + 1):
            clashes = self.one_pass()
            if not clashes:
                self.passes = passes
                return
            self.avoid = sorted(set(self.avoid) | clashes)
        raise Fail(f"abbreviations still clash after {MAX_PASSES} passes")

    # --- output ----------------------------------------------------------------------------
    def write(self):
        out = Path(self.args.out)
        git(out.parent, "init", "-q", "--bare", str(out))
        objects = out / "objects"
        for oid in sorted(self.objects):
            kind, data = self.objects[oid]
            folder = objects / oid[:2]
            folder.mkdir(exist_ok=True)
            target = folder / oid[2:]
            if not target.exists():
                target.write_bytes(zlib.compress(b"%s %d\0" % (kind.encode(), len(data)) + data, 9))
        for name, oid in self.refs:
            git(out, "update-ref", f"refs/heads/{name}", self.published[oid])
        git(out, "symbolic-ref", "HEAD", f"refs/heads/{self.refs[0][0]}")
        fsck = subprocess.run(["git", "-C", str(out), "fsck", "--full", "--no-dangling"],
                              capture_output=True, text=True)
        if fsck.returncode:
            raise Fail("git fsck refuses the export: " + fsck.stderr.strip()[:400])
        with open(self.args.map, "w") as handle:
            for c in self.order:
                handle.write(f"{c} {self.published[c]}\n")

    def report(self):
        lines = [f"source refs: " + " ".join(f"{n}={o}" for n, o in self.refs),
                 f"published refs: " + " ".join(f"{n}={self.published[o]}" for n, o in self.refs),
                 f"commits: {len(self.order)} original, {len(self.published)} published; "
                 f"objects written: {len(self.objects)}; passes: {self.passes}",
                 f"timezone: {self.args.timezone}; signatures dropped: {self.dropped_signatures}",
                 "rules files: " + " ".join(str(f) for f in self.rule_files),
                 "other repositories: " + " ".join(str(Path(r).resolve()) for r in self.args.other_repo)]
        for rule in self.rules:
            unit = {"text": "occurrences in distinct blob versions and messages",
                    "pattern": "occurrences in distinct blob versions and messages",
                    "patch-date-utc": "Date: headers written in UTC in distinct blob versions",
                    "drop-path": "paths dropped", "replace-path": "blobs replaced",
                    "keep-ids": "blob versions kept without id rewriting",
                    "run-name-ok": "run-name words explained", "run-shape-ok": "run-name words explained"}.get(rule.kind, "")
            lines.append(f"rule {rule.origin} {rule.kind} {rule.scope}: {rule.hits} {unit}".rstrip())
        words = sorted(set(self.written), key=lambda w: (w[3], w[2]))
        lines.append(f"commit-id words rewritten: {len(words)} (each with its path or original commit, "
                     "and line; read every one: a digest prefix that names a commit would be here too)")
        for prefix, full, token, where in words:
            lines.append(f"  rewritten {where}: {token} -> {prefix}")
        left = sorted(set(self.left))
        lines.append(f"run-name shapes left in the export: {len(left)}")
        for where, line, shape, word in left:
            lines.append(f"  run-name {shape} {where}:{line}: {word}")
        for (kind, token), where in sorted(self.findings.items()):
            lines.append(f"  {kind} {token}: {' '.join(sorted(where)[:6])}")
        for old in self.inactive:
            lines.append(f"  alias rule for {old[:12]} not used: its commit is exported or its target is not")
        for commit, target in sorted(self.aliases.items()):
            if target:
                lines.append(f"  rebased {commit} -> {target} (same patch-id)")
        return "\n".join(lines) + "\n"

    def failed(self):
        return sorted(k for k in self.findings if k[0] in
                      ("dangling", "ambiguous-in-source", "ambiguous-with-other-repo", "cites-itself")) \
            + sorted(set(self.left))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--source", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--map", required=True)
    parser.add_argument("--ref", action="append")
    parser.add_argument("--rules", default=str(Path(__file__).resolve().parent / "sanitize-rules.txt"))
    parser.add_argument("--private")
    parser.add_argument("--other-repo", action="append", default=[])
    parser.add_argument("--timezone", choices=("utc", "keep"), default="utc")
    parser.add_argument("--report")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    args.ref = args.ref or ["main"]
    out, map_file = Path(args.out).resolve(), Path(args.map).resolve()
    args.out, args.map = str(out), str(map_file)
    if out.exists():
        print(f"sanitize-export: {out} exists; the export writes a new repository", file=sys.stderr)
        return 2
    if map_file.exists() or out in map_file.parents:
        print(f"sanitize-export: the map {map_file} exists or would be inside the export", file=sys.stderr)
        return 2
    try:
        export = Export(args)
        export.run()
        export.write()
        text = export.report()
    except (Fail, OSError) as error:
        print(f"sanitize-export: {error}", file=sys.stderr)
        return 2
    if args.report:
        Path(args.report).write_text(REDACT.mask(text))  # it holds paths and words of the tree
    print(text, end="")
    bad = export.failed()
    if bad:
        print(f"sanitize-export: {len(bad)} cited words dangle or are ambiguous, or run-name shapes are left (see above)",
              file=sys.stderr)
        if args.strict:
            return 1
    print(f"sanitize-export: done; map {map_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
