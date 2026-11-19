#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that what a push would publish holds no machine, personal or secret data.

Usage:
  publish-check.py [--repo DIR] [--allow FILE] [--rev REV]   the tree of REV (default HEAD)
  publish-check.py [--repo DIR] [--allow FILE] --history REV  every (path, blob) pair and every
                                                              commit record reachable from REV
  --scan-limit BYTES  a blob larger than this is a finding by its size and is not scanned
                      (default 16 MiB); --digests  also print the sha256 of each finding's
                      full text, to write an allow entry (never in a public log)

No network; reads the repository through git only, one object at a time. Each finding is
printed as `<class> <where>:<line>: <text>`, the text abbreviated for printing and the local
part of every e-mail address masked. Exit 1 on a finding or a stale allow entry, 2 on a wrong
command or allow-list, 0 otherwise.

Classes:
  machine-path  an absolute path that exists on one machine only (a data or removable-drive
                mount, a Windows drive, this checkout's own location)
  home-path     a home folder (of Linux, macOS or Windows, and this user's own)
  host-name     this machine's host name
  session       an agent session identifier or its private folder
  email         an e-mail address that is not a reserved, example or no-reply address
  private-key   a private-key marker, or private-key material found by parsing (PKCS#8,
                PKCS#1, SEC1, encrypted PKCS#8, OpenSSH), raw, or base64 on one line or
                wrapped over several, in text and in binary blobs
  credential    a token or password shape (cloud, forge and API tokens, credentials in a URL,
                an assigned password, secret or API key)
  large-file    a blob above 1,000,000 bytes (above the scan limit: not scanned, and said so)

What it does NOT cover: run identifiers (dates, times, process numbers and random suffixes in
paths); host names, user names and paths of machines other than the one it runs on; the time
zones and identities in commit records beyond e-mail addresses; personal names; secrets in
shapes it does not know (an arbitrary random string); data inside images and archives beyond
their printable strings; rights, licences and provenance of what is published. Read the diff.

The allow-list (default tools/publish-allow.txt) has one entry per line:
  <class> | <path> | <exact finding> | <reason>
An entry allows one exact finding in one file: the path is compared whole, the finding is the
full matched text (or `sha256:<hex>` of it, for a secret that must not be written out), and
every entry needs a written reason. An entry that allows nothing in the tree checked is stale
and fails the check. Key material found by parsing is never allowed. A finding inside the
allow-list itself is covered when an entry there names exactly its text.
"""
import argparse
import base64
import binascii
import getpass
import hashlib
import os
import re
import socket
import subprocess
import sys
import threading
from pathlib import Path

LARGE = 1_000_000
SCAN_LIMIT = 16 * 1024 * 1024
CHUNK = 1 << 20
CLASSES = ("machine-path", "home-path", "host-name", "session", "email",
           "private-key", "credential", "large-file")

# Paths that exist on one machine only. A path inside a guest or a build (the neutral home
# of reproducible builds, a guest's own mounts) is allowed by an entry with its reason.
MACHINE = re.compile(
    r"(?<![\w.$/-])/(?:data|mnt|media|Volumes|run/media)(?=[/\s'\"`)\],;:]|$)[^\s'\"`)\],;]*"
    r"|(?<![\w\\])[A-Za-z]:\\(?!Users\\)[A-Za-z0-9._ -]{2,}\\[^\s'\"`]+")
HOME = re.compile(r"(?<![\w.$/-])(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)"
                  r"|(?<![\w])[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")
SESSION = re.compile(r"claude\.ai/(?:code/)?(?:session|chat)[/_][\w-]+|/tmp/claude-\d+/"
                     r"|\.claude/projects/-[\w-]+|\bsession[_ -]?id\s*[:=]\s*['\"]?[0-9a-f-]{16,}",
                     re.I)
EMAIL = re.compile(r"(?<![\w.%+-])([A-Za-z0-9][A-Za-z0-9._%+-]*)@((?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,24}))\b")
EMAIL_NOT_TLD = {"service", "socket", "target", "timer", "mount", "path", "slice", "scope",
                 "device", "swap", "conf", "automount"}
EMAIL_RESERVED = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|example|invalid|test|localhost|local)$",
                            re.I)
KEY_MARKER = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-\d")
CREDENTIAL = re.compile(
    r"github_pat_[A-Za-z0-9_]{22,}|\bgh[pousr]_[A-Za-z0-9]{36,}|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[abposr]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}|\bhf_[A-Za-z0-9]{30,}"
    r"|\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:[^/\s@'\"]{3,}@[^/\s'\"]+"
    r"|\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\s$]{8,}['\"]"
    r"|\bAuthorization:\s*(?:Bearer|token)\s+[A-Za-z0-9._~+/-]{20,}", re.I)
# Base64 on one line, or wrapped: consecutive lines of base64 characters only (PEM bodies
# with or without their markers, keys pasted into a file).
BASE64_RUN = re.compile(rb"(?:[A-Za-z0-9+/]{4}){24,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
BASE64_WRAPPED = re.compile(rb"(?:^[ \t]*[A-Za-z0-9+/]{16,}={0,2}[ \t]*\r?(?:\n|\Z)){2,}", re.M)

# DER bodies of the key-algorithm identifiers a PKCS#8 structure names.
KEY_OIDS = {
    bytes.fromhex("2a864886f70d010101"),  # rsaEncryption
    bytes.fromhex("2a864886f70d01010a"),  # RSASSA-PSS
    bytes.fromhex("2a8648ce3d0201"),      # id-ecPublicKey
    bytes.fromhex("2a8648ce380401"),      # id-dsa
    bytes.fromhex("2b656e"), bytes.fromhex("2b656f"),  # X25519, X448
    bytes.fromhex("2b6570"), bytes.fromhex("2b6571"),  # Ed25519, Ed448
}
PBES2 = bytes.fromhex("2a864886f70d01050d")


def tlv(buf, i, end):
    """One DER element at i: (tag, content start, content end), or None."""
    if i + 2 > end:
        return None
    tag, length = buf[i], buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 3 or i + n > end or buf[i] == 0:
            return None  # indefinite, too long, or not the shortest form: not DER
        length = int.from_bytes(buf[i:i + n], "big")
        if length < 0x80:
            return None
        i += n
    if i + length > end:
        return None
    return tag, i, i + length


def children(buf, start, end, limit=12):
    out, i = [], start
    while i < end and len(out) < limit:
        element = tlv(buf, i, end)
        if element is None:
            return None
        out.append(element)
        i = element[2]
    return out if i == end else None


def small_int(buf, element, values):
    tag, start, end = element
    return tag == 0x02 and end - start == 1 and buf[start] in values


def oid_of(buf, element):
    parts = children(buf, element[1], element[2]) if element[0] == 0x30 else None
    if parts and parts[0][0] == 0x06:
        return bytes(buf[parts[0][1]:parts[0][2]])
    return None


def der_private_key(buf, i):
    """The kind of private key whose DER encoding starts at buf[i], or None."""
    outer = tlv(buf, i, len(buf))
    if outer is None or outer[0] != 0x30 or outer[2] - outer[1] < 32:
        return None
    parts = children(buf, outer[1], outer[2])
    if not parts or len(parts) < 2:
        return None
    if len(parts) >= 3 and small_int(buf, parts[0], (0, 1)) and parts[2][0] == 0x04:
        if oid_of(buf, parts[1]) in KEY_OIDS:
            return "PKCS#8"
    if len(parts) == 9 and small_int(buf, parts[0], (0,)) and all(p[0] == 0x02 for p in parts):
        if parts[1][2] - parts[1][1] >= 64:
            return "PKCS#1 RSA"
    if len(parts) >= 3 and small_int(buf, parts[0], (1,)) and parts[1][0] == 0x04:
        if 20 <= parts[1][2] - parts[1][1] <= 66 and all(p[0] in (0xA0, 0xA1) for p in parts[2:]):
            return "SEC1 EC"
    if len(parts) == 2 and parts[1][0] == 0x04 and oid_of(buf, parts[0]) == PBES2:
        return "encrypted PKCS#8"
    return None


def parsed_keys(data):
    """(offset, kind) of private-key material in raw bytes."""
    found = []
    at = data.find(b"openssh-key-v1\0")
    if at >= 0:
        found.append((at, "OpenSSH"))
    i = data.find(b"\x30")
    while i >= 0 and len(found) < 20:
        kind = der_private_key(data, i)
        if kind:
            found.append((i, kind))
        i = data.find(b"\x30", i + 1)
    return found


def decoded_keys(data):
    """(offset, kind) of private-key material in base64 inside a blob, text or binary."""
    found, seen = [], set()
    spans = [(m.start(), re.sub(rb"\s", b"", m.group())) for m in BASE64_WRAPPED.finditer(data)]
    spans += [(m.start(), m.group()) for m in BASE64_RUN.finditer(data)]
    for offset, text in spans:
        text = text.rstrip(b"=")
        if len(text) % 4 == 1:
            text = text[:-1]  # one character too many for any byte: drop it
        text += b"=" * (-len(text) % 4)
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            continue
        for _, kind in parsed_keys(raw)[:1]:
            if offset not in seen:
                seen.add(offset)
                found.append((offset, kind))
    return found


def strings(data, least=6):
    """Printable runs of a binary blob, with their offsets: metadata can hold paths."""
    for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % least, data):
        yield m.start(), m.group().decode("ascii")


class Machine:
    """What names the machine the check runs on: its user, home, host and this checkout."""

    def __init__(self, repo):
        self.patterns = []
        home = os.path.expanduser("~")
        if len(home) > 5:
            self.patterns.append(("home-path", re.compile(re.escape(home) + r"(?![\w.-])")))
        root = str(Path(repo).resolve())
        if not root.startswith(("/tmp/", "/var/tmp/")) and root.count("/") >= 2:
            self.patterns.append(("machine-path", re.compile(re.escape(root) + r"(?![\w.-])")))
        host = socket.gethostname().split(".")[0]
        if len(host) >= 5 and host.lower() not in ("localhost", "ubuntu", "debian", "runner"):
            self.patterns.append(("host-name", re.compile(r"(?<![\w-])" + re.escape(host) + r"(?![\w-])")))
        try:
            user = getpass.getuser()
        except (KeyError, OSError):
            user = ""
        if len(user) >= 3:
            self.patterns.append(("home-path", re.compile(r"/(?:home|Users)/" + re.escape(user) + r"\b")))


def text_findings(text, machine):
    """(class, offset, full matched text) in one text."""
    for cls, pattern in (("machine-path", MACHINE), ("home-path", HOME), ("session", SESSION),
                         ("private-key", KEY_MARKER), ("credential", CREDENTIAL)):
        for m in pattern.finditer(text):
            yield cls, m.start(), m.group()
    for m in EMAIL.finditer(text):
        local, domain, tld = m.group(1), m.group(2), m.group(3)
        if tld.lower() in EMAIL_NOT_TLD or EMAIL_RESERVED.search(domain):
            continue
        if local.lower() in ("noreply", "no-reply") or domain.lower() == "users.noreply.github.com":
            continue
        yield "email", m.start(), m.group()
    for cls, pattern in machine.patterns:
        for m in pattern.finditer(text):
            yield cls, m.start(), m.group()


def mask_emails(text):
    return EMAIL.sub(lambda m: "***@" + m.group(2), text)


def shown(cls, text):
    """What a finding prints: never a whole secret or address, never more than one short line."""
    text = text.replace("\n", " ").replace("\r", " ")
    if cls == "credential":
        return text[:6] + "..." if len(text) > 6 else text
    text = mask_emails(text)
    return text if len(text) <= 120 else text[:117] + "..."


def blob_findings(data, machine):
    """(class, line, full text) of one blob that was read whole; line 0 for a binary blob."""
    out = []
    if len(data) > LARGE:
        out.append(("large-file", 0, f"{len(data)} bytes"))
    for_binary = b"\0" in data[:8192]
    if for_binary:
        for offset, kind in parsed_keys(data):
            out.append(("private-key", 0, f"{kind} material at byte {offset} (parsed)"))
        for offset, kind in decoded_keys(data):
            out.append(("private-key", 0, f"{kind} material in base64 at byte {offset} (parsed)"))
        for _, run in strings(data):
            for cls, _, match in text_findings(run, machine):
                out.append((cls, 0, match))
        return out
    newlines = [m.start() for m in re.finditer(rb"\n", data)]

    def line_of(offset):
        lo, hi = 0, len(newlines)
        while lo < hi:
            mid = (lo + hi) // 2
            if newlines[mid] < offset:
                lo = mid + 1
            else:
                hi = mid
        return lo + 1

    text = data.decode("latin-1")  # one character per byte: offsets stay byte offsets
    for cls, offset, match in text_findings(text, machine):
        out.append((cls, line_of(offset), match))
    for offset, kind in decoded_keys(data):
        out.append(("private-key", line_of(offset), f"{kind} material in base64 (parsed)"))
    return out


def sha(text):
    return "sha256:" + hashlib.sha256(text.encode("latin-1", "replace")).hexdigest()


class Allow:
    def __init__(self, path, own_path=None):
        self.entries = []
        self.errors = []
        self.own_path = own_path
        if not path.exists():
            self.errors.append(f"{path}: no such file")
            return
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fields = [field.strip() for field in line.split(" | ")]
            if len(fields) != 4:
                self.errors.append(f"line {number}: needs <class> | <path> | <exact finding> | <reason>")
                continue
            cls, where, text, reason = fields
            if cls not in CLASSES:
                self.errors.append(f"line {number}: unknown class {cls!r}")
            elif not where or not text or any(c in where for c in "*?["):
                self.errors.append(f"line {number}: an entry names one path (no pattern) and one finding")
            elif text.startswith("sha256:") and not re.fullmatch(r"sha256:[0-9a-f]{64}", text):
                self.errors.append(f"line {number}: a digest is sha256: and 64 hexadecimal digits")
            elif len(reason.split()) < 4:
                self.errors.append(f"line {number}: an entry needs a written reason (four words or more)")
            else:
                self.entries.append({"cls": cls, "path": where, "text": text, "line": number, "used": 0})

    def covers(self, cls, path, text):
        if text.endswith("(parsed)"):
            return False  # key material found by parsing is never allowed
        if path == self.own_path:
            return any(e["cls"] == cls and e["text"] == text for e in self.entries)
        digest = None
        for entry in self.entries:
            if entry["cls"] != cls or entry["path"] != path:
                continue
            if entry["text"].startswith("sha256:"):
                digest = digest or sha(text)
                if entry["text"] != digest:
                    continue
            elif entry["text"] != text:
                continue
            entry["used"] += 1
            return True
        return False


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True).stdout


def pairs_of_tree(repo, rev):
    """(path, oid, None) of every blob in one tree."""
    for record in git(repo, "ls-tree", "-r", "-z", "--full-tree", rev).split(b"\0"):
        if record:
            meta, path = record.split(b"\t", 1)
            mode, kind, oid = meta.split()
            if kind == b"blob":
                yield path.decode("utf-8", "replace"), oid.decode(), None


def pairs_of_history(repo, rev):
    """(path, oid, commit) of every (path, blob) pair reachable from rev, with the first commit
    that put that blob at that path (merges included, against each parent)."""
    first = {}
    out = git(repo, "log", "--reverse", "-m", "--format=commit %H", "--raw", "--no-abbrev", "-z",
              "--no-renames", rev)
    fields = out.split(b"\0")
    commit, i = None, 0
    while i < len(fields):
        field = fields[i].lstrip(b"\n")
        if field.startswith(b"commit "):
            line, _, field = field.partition(b"\n")
            commit = line.split()[1].decode()
            field = field.lstrip(b"\n")
        if field.startswith(b":") and i + 1 < len(fields):
            parts = field.split()
            oid = parts[3].decode()
            path = fields[i + 1].decode("utf-8", "replace")
            i += 1
            if oid.strip("0") and parts[0] != b":160000" and parts[1] != b"160000":
                first.setdefault((path, oid), commit)
        i += 1
    # Every blob of every tree is in some commit's raw diff; rev-list adds any it did not show.
    listing = git(repo, "rev-list", "--objects", "--filter=object:type=blob", rev)
    for line in listing.decode("utf-8", "replace").splitlines():
        oid, _, path = line.partition(" ")
        if path:
            first.setdefault((path, oid), None)
    for (path, oid), commit in first.items():
        yield path, oid, commit


def scan_blobs(repo, oids, machine, limit):
    """oid -> findings, read through one `git cat-file --batch`, one object at a time: the size
    in the header decides first, and no object above the limit is held in memory."""
    proc = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def feed():
        try:
            for oid in oids:
                proc.stdin.write(oid.encode() + b"\n")
            proc.stdin.close()
        except BrokenPipeError:
            pass

    writer = threading.Thread(target=feed, daemon=True)
    writer.start()
    result, skipped = {}, 0
    for oid in oids:
        header = proc.stdout.readline().split()
        if len(header) < 3:  # "<oid> missing"
            result[oid] = []
            continue
        kind, size = header[1], int(header[2])
        if kind != b"blob" or size > limit:
            left = size
            while left:
                left -= len(proc.stdout.read(min(CHUNK, left)))
            proc.stdout.read(1)
            if kind == b"blob":
                skipped += 1
                result[oid] = [("large-file", 0, f"{size} bytes, not scanned: above the scan limit of {limit} bytes")]
            continue
        data = proc.stdout.read(size)
        proc.stdout.read(1)
        result[oid] = blob_findings(data, machine)
    writer.join()
    proc.wait()
    return result, skipped


def commit_records(repo, rev):
    """(commit, text) of every commit: its author, its committer and its message."""
    out = git(repo, "log", "--format=%H%x1f%an <%ae>%n%cn <%ce>%n%B%x1e", rev)
    for record in out.decode("utf-8", "replace").split("\x1e"):
        record = record.strip("\n")
        if record:
            commit, _, text = record.partition("\x1f")
            yield commit, text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--allow", type=Path)
    parser.add_argument("--scan-limit", type=int, default=SCAN_LIMIT)
    parser.add_argument("--digests", action="store_true")
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--rev", default="HEAD")
    which.add_argument("--history", metavar="REV")
    args = parser.parse_args(argv)
    repo = args.repo
    allow_path = (args.allow or Path(repo) / "tools/publish-allow.txt").resolve()
    try:
        own = allow_path.relative_to(Path(repo).resolve()).as_posix()
    except ValueError:
        own = None
    allow = Allow(allow_path, own)
    if allow.errors:
        for error in allow.errors:
            print(f"publish-check: allow-list {error}", file=sys.stderr)
        return 2
    rev = args.history or args.rev
    try:
        git(repo, "rev-parse", "--verify", "--quiet", rev + "^{commit}")
    except subprocess.CalledProcessError:
        print(f"publish-check: no commit {rev} in {repo}", file=sys.stderr)
        return 2
    machine = Machine(repo)
    pairs = list(pairs_of_history(repo, rev) if args.history else pairs_of_tree(repo, rev))
    oids = list(dict.fromkeys(oid for _, oid, _ in pairs))
    found, skipped = scan_blobs(repo, oids, machine, args.scan_limit)
    findings, allowed = set(), 0
    for path, oid, commit in pairs:
        where = f"{commit[:12]}:{path}" if commit else path
        for cls, line, text in found.get(oid, ()):
            if allow.covers(cls, path, text):
                allowed += 1
            else:
                extra = f" ({sha(text)})" if args.digests else ""
                findings.add(f"{cls} {where}:{line}: {shown(cls, text)}{extra}")
    commits = 0
    if args.history:
        for commit, text in commit_records(repo, rev):
            commits += 1
            for cls, line, full in blob_findings(text.encode("utf-8", "replace"), machine):
                if allow.covers(cls, "commit", full):
                    allowed += 1
                else:
                    findings.add(f"{cls} commit:{commit[:12]}:{line}: {shown(cls, full)}")
    stale = [e for e in allow.entries if not e["used"]]
    for finding in sorted(findings):
        print(finding)
    for entry in stale:
        message = f"allow-list line {entry['line']} ({entry['cls']} {entry['path']}) allows nothing"
        if args.history:
            print(f"publish-check: note: {message} in this history", file=sys.stderr)
        else:
            print(f"stale-allow {own or allow_path.name}:{entry['line']}: {message}")
    what = (f"history of {rev}: {len(pairs)} path and blob pairs, {len(oids)} blobs, {commits} commits"
            if args.history else f"tree of {rev}: {len(pairs)} files")
    if skipped:
        what += f"; {skipped} blobs above the scan limit not scanned"
    failed = len(findings) + (0 if args.history else len(stale))
    if failed:
        print(f"publish-check: FAIL ({len(findings)} findings, "
              f"{0 if args.history else len(stale)} stale allow entries, {allowed} allowed; {what})",
              file=sys.stderr)
        return 1
    print(f"publish-check: PASS ({allowed} allowed; {what})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
