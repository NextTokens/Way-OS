#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that what a push would publish holds no machine, personal or secret data.

Usage:
  publish-check.py [--repo DIR] [--allow FILE] [--rev REV]   the tree of REV (default HEAD)
  publish-check.py [--repo DIR] [--allow FILE] --history REV  every (path, blob) pair and every
                                                              commit record reachable from REV
  --scan-limit BYTES  an object larger than this is a finding by its size and is not
                      scanned (default 16 MiB)
  --object-findings N, --total-findings N  caps on what is kept (default 100 per object,
                      5000 in all); reaching either is itself a failing finding
  --digests           also print the sha256 of each finding's full text, to write an allow
                      entry (never in a public log)
  --mailbox-domain D  judge addresses at domain D as mailboxes although D is reserved (for host
                      cases, which then show the address rules with a made-up address at a
                      reserved test domain); it only adds findings

No network; reads the repository through git only, one object at a time and framed by the
size git states for it: blobs; in --history the raw commit objects with their identities and
messages; and the annotated tags and notes that belong to what is checked (a tag whose target
is the checked commit, or in --history any commit of the history, and the notes of those
commits with the commits of their notes refs), since pushing them publishes their text. Each finding is printed as `<class> <where>:<line>: <text>`, the text
abbreviated for printing and the local part of every e-mail address masked.

REDACTION. Its purpose: nothing that these tools print or save about TRACKED content, file
names, commit messages or history reproduces a credential-shaped text: on either stream, in a
normal run, in a failing run, and when the tool itself fails. It is not a scrubber for the
machine at large: a secret that exists only in the environment or in a path OUTSIDE the
repository, shown by a failure of the operating system or of the language runtime before the
filter is installed, is outside its job. Before the filter is installed the check writes nothing
to either stream, whatever is imported from wherever: its first statements put a holder in place
of both streams, and every import and the loading, checking and installing of the filter of
tools/redact-streams.py are one guarded block (its PURPOSE gives the rule whole, the case of an
import as a module, and what is outside it: what the interpreter writes by itself, and code in a
tracked file that sets out to write around the holder); a failure there
ends the check with one fixed line and status 2. Once it is installed, every line that leaves the
check, on either stream and whoever writes it (its prints, the argument parser, the trace of an uncaught error), has every
credential-shaped span (the credential class's shapes, also across a line end) abbreviated to its
first six characters; its own lines also have the local part of every e-mail address masked. A finding of any class is printed
from its text with every character that lay inside a credential-shaped span of the text it was
found in written as `*`, so a path or an address found around or inside a secret does not show
it; a run name found inside one is printed as `*` only. Allow entries and digests are compared
with the full text, never printed. Exit 1 on a
finding, a stale allow entry, a cap reached or an object git cannot give; 2 on a wrong
command or allow-list, and on a machine it cannot judge (REFUSED, before anything is read: its host
or account name is one the project gives its own guests, tools/machine-names.py); 0 otherwise.

Classes:
  machine-path  an absolute path that exists on one machine only (a data or removable-drive
                mount, a Windows drive, this checkout's own location)
  home-path     a home folder (of Linux, macOS or Windows, and this user's own)
  host-name     this machine's host name (a machine named as the project names its own guests
                is refused instead: tools/machine-names.py)
  session       an agent session identifier or its private folder
  email         an e-mail address that is not a reserved, example or no-reply address, except
                the one form admitted below (SIGN-OFF)
  private-key   a private-key marker, or private-key material found by parsing: PKCS#8,
                PKCS#8 encrypted under PBES2 or a PBES1 algorithm, PKCS#1 RSA, SEC1 EC,
                traditional DSA, OpenSSH. Found as raw DER, as hex (pairs, optionally
                separated by spaces or colons), and as base64 or base64url found by what it
                decodes to when its lines are joined only by spaces, newlines or escaped
                newlines and it starts at the start of a token; in text and in binary blobs.
                The smallest such key, Ed25519 in PKCS#8, is 48 bytes.
  credential    a token or password shape (cloud, forge and API tokens, credentials in a URL,
                an assigned password, secret or API key)
  large-file    a blob above 1,000,000 bytes (above the scan limit: not scanned, and said so)
  unscanned     an object git does not give (missing), a commit, tag or note record above the
                scan limit, a tag chain not followed to its end (a tag record above the scan
                limit, or more than 16 nested tags: where it points is unknown), a base64 run with more candidate keys than the search takes, or a
                hex run longer than the hex decode limit (bounds on work); never allowed
  finding-cap   an object had more findings that no entry allows than the cap keeps, or the
                whole run had more than the total cap; never allowed
  freeze        what the publication freeze refuses (FREEZE below); never allowed

What it does NOT cover: run identifiers (dates, times, process numbers and random suffixes in
paths); host names, user names and paths of machines other than the one it runs on; the time
zones and identities in commit records beyond e-mail addresses; personal names (there is no
names rule: a name in a file, a message or an identity is never found, and the name on an
admitted sign-off line is not judged either; nothing can tell a real name from an invented one,
so names are left to review); secrets in shapes it does not know (an arbitrary random string); data inside images and archives beyond
their printable strings; rights, licences and provenance of what is published. Key forms it
does not find: a JWK; a PuTTY key whose marker line was removed; base64 with comment lines
between its lines; a key that starts inside a token (glued after other base64 that does not
end on a 3-byte boundary); a key split across files; a PKCS#12 file; a key inside a compressed
or encrypted container; tags that point at no checked commit and refs other than tags and
notes. Read the diff.

NAMES. Every path is published as well as its content, so each path, as the bytes git holds,
is judged as a name at the place `name:<path>`, line 0 (a path is written everywhere as one
label, one to one with its bytes: a backslash twice, a control character or a byte that is not
UTF-8 as \\xNN; git's records are read as the exact bytes between their separators): the classes above, and the run-name
shapes of tools/sanitize-export.py (class run-name; no rule explains one in a name, since the
export never rewrites a name). The tree check judges the names of the tree of REV; --history
judges the names of every path any commit of the history wrote. An entry of the allow-list
names `name:<path>` as its path.

SIGN-OFF. One thing is admitted without an entry: the address of a Developer Certificate of
Origin sign-off in a commit message, read by --history. It is the address between the angle
brackets of a line that is exactly `Signed-off-by: <name> <address>` (that spelling of the
token, one address that is the whole bracketed text, nothing after it), standing in the
message's closing trailer block: its last paragraph, not its first, every line of which is a
trailer (`Token: value`). Nothing else is admitted: the same address in the message body, on
another trailer, on a sign-off line outside that block, in the name part of the line, in the
author or committer line, in a file, a tag or a note is found as before; and every other class
applies to the sign-off line as to any text (a path, a host name or a secret in it is found).
The run's last line counts the sign-off addresses admitted.

SIGN-OFF in the kernel patch series. The published patches under kernel/series/ are files, and
each mail of such a file (`git format-patch` output: a `From <40-digit id> ` line, its headers up
to the first empty line with a Subject: among them, the message up to the line `---`) carries
its commit's message. The first mail starts at the file's first line; a further mail is
recognised only where the one before it ends, its patch read to its end as git writes it (the
diffstat, each `diff --git` section with its hunks counted by their headers, the signature). The
address of a `Signed-off-by:` line standing in that message's closing trailer block is admitted
on the same terms as in a commit record: the same spelling, one address, the last paragraph of
the message, every line of it a trailer (the subject is in a header, so the message's paragraphs
all come after its first). Nowhere else in a file: the same line in the message body, in the
diff, in a file of kernel/series/ that is no mail, or in a patch at any other path is found.

FREEZE. The file tools/publish-freeze.txt, read from the tree of the revision checked (by the
tree check and by --history alike), records one commit (`since <id>`), the pictures of that
commit under tests/*/evidence/ that may stay (`picture <path> sha256:<digest of its content>`),
and the files that are not text and came in after it through a reviewed line
(`cleared <path> sha256:<digest> | <reason>`). A file is text when it holds no NUL byte and is
valid UTF-8, the tree's encoding; an empty file is text. The check then refuses, as a freeze
finding that no entry allows:
  - in the commit record of every commit after the recorded one (since..REV): a run-name shape
    (the shapes of tools/sanitize-export.py, less what the run-name-ok and run-shape-ok rules of
    scope all or messages in the tree's tools/sanitize-rules.txt explain; such a rule there that
    tools/sanitize-export.py would refuse is a finding itself), and any finding of the classes
    above (the sign-off address of the closing trailer block admitted as before);
  - anywhere in the tree, in a file a commit after the recorded one wrote: content that is not
    text, unless a cleared line names it with its path and digest (a merge's own diff that
    repeats what the recorded commit held at that path is no write, and a recorded picture at
    its recorded path has its picture line for its line; a file deleted and written again on a
    straight line of history needs its line like any new one); a path that is not valid UTF-8
    (paths are compared as the exact text git holds, so two names never share one line); an object the check cannot read whole (above the scan
    limit, or missing: it cannot tell whether it is text, so it fails closed, and only a larger
    --scan-limit lets such a file be judged and cleared); a link to another repository;
  - the recorded pictures, followed by their object: in the tree of REV, or written after the
    recorded commit, at any path, one of them is refused unless it is at a recorded path that
    held it, with that path's picture line still in the list (moved, copied, its folder renamed,
    its line removed: all refused);
  - a picture line that names no picture of the recorded commit's tree; a cleared line whose
    digest is that of a picture anywhere in the recorded commit's tree, whose path held a
    picture under tests/*/evidence/ there (a new file takes a new path), or that names no file
    that is not text of a commit after the recorded one (none booked ahead, none left behind);
    a cleared line without a reason of four words or more;
  - in every commit after the recorded one, against each of its parents that holds the file:
    a version without the file, another recorded commit, or a picture line the parent's
    version does not hold (the picture lines may only shrink, through merges too);
  - a recorded commit that is not an ancestor of REV, a shallow repository (its history may
    end before what it must judge), a line of the file it cannot read, and a tree that holds
    tools/publish-check.py but not the file.
A limit no digest can pass: a picture saved again in another encoding has other bytes and
another digest, so no rule here can tell that it shows the same thing as one of the recorded
pictures. A cleared line is therefore accepted only after a reviewer has LOOKED AT the file it
names; its reason says what the file is and where it comes from. A limit of the text rule: a
picture or an archive in a TEXT form (a vector drawing, an image or an archive written out in
base64, hex or another text encoding) is text here and needs no line; it shows in a diff, and a
reviewer looks at a drawing and at any long encoded block in a text file as at a cleared file.
A repository whose tree holds neither (a test's own) has no freeze.

The allow-list (default tools/publish-allow.txt) has one entry per line:
  <class> | <path> | <exact finding> | <reason>
An entry allows one exact finding in one file: the path is compared whole, the finding is the
full matched text (or `sha256:<hex>` of it, for a secret that must not be written out), and
every entry needs a written reason. An entry that allows nothing in the tree checked is stale
and fails the check. Key material found by parsing is never allowed. A finding inside the
allow-list itself is covered when an entry there names exactly its text.

--history also reads an optional history allow-list (the allow-list's name with `-history`, by
default tools/publish-allow-history.txt) for findings that exist only in past versions:
  <class> | <path> | sha256:<digest of the finding> | blob:<id>[,<id>...] | <reason>
  <class> | commit | sha256:<digest of the finding> | commit:<id>[,<id>...] | <reason>
Each id is written whole (40 hexadecimal digits) and compared whole. An entry there allows its
finding only in the blobs it names (at its path), or only in the messages of the commits it
names: the versions it was reviewed for, never a later one, never a
blob in the tree of the revision checked (a file put back to an allowed old version) and never
that revision's own message. It holds digests and ids only, no finding text, and no check of a
tree reads it. Tag and note records are never covered by it.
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
    from array import array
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
        raise ImportError("publish-check: its modules or its output filter could not be loaded")
    _real[1].write("publish-check: its modules or its output filter could not be loaded; it stops here\n")
    _real[1].flush()
    __import__("posix")._exit(2)

LARGE = 1_000_000
SCAN_LIMIT = 16 * 1024 * 1024
CHUNK = 1 << 20
OBJECT_FINDINGS = 100
TOTAL_FINDINGS = 5000
SMALLEST_KEY = 48      # bytes of DER: an Ed25519 or X25519 key in PKCS#8
LARGEST_KEY = 16384    # bytes of DER decoded for one candidate (an RSA-16384 key fits)
RUN_DECODE = 1 << 20   # base64 characters of one run decoded whole
WINDOW = 1 << 20       # base64 characters of one run searched at a time
OVERLAP = -(-LARGEST_KEY // 3) * 4 + 8  # carried into the next window: a whole candidate
CANDIDATES = 4096      # keys decoded in full per window, at most (a bound on work)
HEX_DECODE = 1 << 20   # hex characters of one run decoded
CLASSES = ("machine-path", "home-path", "host-name", "session", "email",
           "private-key", "credential", "run-name", "large-file", "unscanned", "finding-cap", "freeze")
NEVER_ALLOWED = ("unscanned", "finding-cap", "freeze")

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
CREDENTIAL = REDACT.CREDENTIAL  # one definition, beside the stream filter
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
# PBES1: PKCS#5 (1.2.840.113549.1.5.x, PBES2 among them) and PKCS#12 (1.2.840.113549.1.12.1.x).
PBE_ARCS = (bytes.fromhex("2a864886f70d0105"), bytes.fromhex("2a864886f70d010c01"))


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
    if len(parts) == 6 and small_int(buf, parts[0], (0,)) and all(p[0] == 0x02 for p in parts):
        if parts[1][2] - parts[1][1] >= 64 and 20 <= parts[2][2] - parts[2][1] <= 33:
            return "traditional DSA"
    if len(parts) == 2 and parts[1][0] == 0x04:
        oid = oid_of(buf, parts[0])
        if oid and any(oid.startswith(arc) and len(oid) == len(arc) + 1 for arc in PBE_ARCS):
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


# Base64 is found by what it decodes to. A token is a run of base64 or base64url characters;
# tokens joined by whitespace (or by escaped newlines in a string) form one run, however the
# lines are cut. A run is searched in windows of WINDOW characters held as one string, so the
# work is linear in its length and bounded per window.
TOKEN = re.compile(rb"[A-Za-z0-9+/_-]+={0,2}")
GAP = re.compile(rb"[ \t\r\n]*")
ESCAPED = re.compile(rb"\\[nrt]")
URLSAFE = bytes.maketrans(b"-_", b"+/")
OPENSSH_B64 = b"b3BlbnNzaC1rZXktdjE"  # "openssh-key-v1" in base64
HEX_RUN = re.compile(rb"(?:[0-9a-fA-F]{2}[ \t:]?(?:\r?\n)?){48,}")


def b64(chars):
    chars = chars.rstrip(b"=")
    if len(chars) % 4 == 1:
        chars = chars[:-1]
    try:
        return base64.b64decode(chars + b"=" * (-len(chars) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


class Window:
    """Part of a base64 run: its characters joined, where each token starts in them, and the
    blob offset of each token."""

    def __init__(self):
        self.chars, self.starts, self.offsets = bytearray(), array("l"), array("l")

    def add(self, offset, token):
        self.starts.append(len(self.chars))
        self.offsets.append(offset)
        self.chars += token

    def tail(self, keep_from):
        """A new window holding the tokens that start at or after character keep_from."""
        out = Window()
        k = bisect.bisect_left(self.starts, keep_from)
        base = self.starts[k] if k < len(self.starts) else len(self.chars)
        out.chars = self.chars[base:]
        out.starts = array("l", (x - base for x in self.starts[k:]))
        out.offsets = self.offsets[k:]
        return out


def windows(data):
    """(window, number of tokens whose candidates belong to it, first window of its run?)."""
    norm = ESCAPED.sub(b"  ", data)  # same length: offsets stay
    window, first, end, closed = Window(), True, -1, False
    for m in TOKEN.finditer(norm):
        joined_by_space = GAP.fullmatch(norm, end, m.start()) is not None
        if window.starts and (closed or not joined_by_space):
            yield window, len(window.starts), first
            window, first = Window(), True
        window.add(m.start(), m.group().translate(URLSAFE))
        end, closed = m.end(), m.group().endswith(b"=")
        if len(window.chars) >= WINDOW + OVERLAP:
            keep_from = len(window.chars) - OVERLAP
            owned = bisect.bisect_left(window.starts, keep_from)
            yield window, owned, first
            window, first = window.tail(keep_from), False
    if window.starts:
        yield window, len(window.starts), first


def candidate_key(chars, at):
    """The kind of key whose base64 starts at chars[at], or None; True when its DER header
    was plausible and the key was decoded in full (the work the window bounds)."""
    if chars.startswith(OPENSSH_B64[:4], at):
        return ("OpenSSH" if b64(bytes(chars[at:at + 20])).startswith(b"openssh-key-v1") else None), False
    if chars[at:at + 1] != b"M":
        return None, False  # the base64 of a DER SEQUENCE (0x30) starts with M
    head = b64(bytes(chars[at:at + 8]))
    outer = tlv(head + bytes(LARGEST_KEY), 0, len(head) + LARGEST_KEY) if len(head) >= 2 else None
    if outer is None or outer[0] != 0x30 or not SMALLEST_KEY <= outer[2] <= LARGEST_KEY:
        return None, False
    need = -(-outer[2] // 3) * 4
    raw = b64(bytes(chars[at:at + need]))
    return (der_private_key(raw, 0) if len(raw) >= outer[2] else None), True


def hex_keys(data):
    """(offset, kind) of DER keys written as hex; kind None for a run longer than HEX_DECODE,
    which is searched in its first HEX_DECODE characters only and so is a failing finding."""
    for m in HEX_RUN.finditer(data):
        if len(m.group()) > HEX_DECODE:
            yield m.start(), None
        digits = re.sub(rb"[^0-9a-fA-F]", b"", m.group()[:HEX_DECODE])
        try:
            raw = bytes.fromhex(digits[:len(digits) - len(digits) % 2].decode())
        except ValueError:
            continue
        for _, kind in parsed_keys(raw)[:1]:
            yield m.start(), kind


def key_findings(data):
    """(offset, text) of private-key material in a blob: raw DER where the blob holds NUL
    bytes, hex-encoded DER, and base64 found by what it decodes to."""
    seen = set()
    if b"\0" in data:
        for offset, kind in parsed_keys(data):
            seen.add(offset)
            yield offset, f"{kind} material at byte {offset} (parsed)"
    for offset, kind in hex_keys(data):
        if kind is None:
            yield offset, (f"hex run longer than {HEX_DECODE} characters: searched in its first "
                           f"{HEX_DECODE} only (unscanned)")
        elif offset not in seen:
            seen.add(offset)
            yield offset, f"{kind} material in hex at byte {offset} (parsed)"
    for window, owned, first in windows(data):
        if first and len(window.chars) * 3 // 4 < SMALLEST_KEY:
            continue
        chars, decoded = window.chars, 0
        for k in range(owned):
            kind, full = candidate_key(chars, window.starts[k])
            decoded += full
            if kind and window.offsets[k] not in seen:
                seen.add(window.offsets[k])
                yield window.offsets[k], f"{kind} material in base64 at byte {window.offsets[k]} (parsed)"
            if decoded >= CANDIDATES:
                yield window.offsets[k], (f"key search stopped at the cap of {CANDIDATES} candidate keys "
                                          "decoded in one base64 run window (unscanned)")
                break
        if first:  # a key inside a larger encoded file
            whole = b64(bytes(chars[:RUN_DECODE]))
            for at, kind in parsed_keys(whole)[:1]:
                if window.offsets[0] not in seen:
                    seen.add(window.offsets[0])
                    yield window.offsets[0], f"{kind} material in base64 (byte {at} of the run decoded) (parsed)"


def strings(data, least=6):
    """Printable runs of a binary blob, with their offsets: metadata can hold paths."""
    for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % least, data):
        yield m.start(), m.group().decode("ascii")


class Machine:
    """What names the machine the check runs on: its user, home, host and this checkout."""

    def __init__(self, repo, mailbox=()):
        self.patterns = []
        self.mailbox = {d.lower() for d in mailbox}  # --mailbox-domain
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


class Found(str):
    """The full text of a finding (what allow entries and digests are compared with), carrying
    `display`: the same text with every character that lies inside a credential-shaped span of
    the text it was found in written as `*`. Only `display` is ever printed (shown())."""

    def __new__(cls, text, display):
        self = super().__new__(cls, text)
        self.display = display
        return self


def masked(text, start, secrets):
    """text, found at offset start of a larger text, with the characters inside any of the
    (start, end) spans in secrets written as `*`."""
    chars = list(text)
    for a, b in secrets:
        for i in range(max(a, start), min(b, start + len(text))):
            chars[i - start] = "*"
    return "".join(chars)


def text_findings(text, machine):
    """(class, offset, full matched text) in one text; each text a Found whose display masks the
    credential-shaped spans of `text` (REDACTION in the module text)."""
    secrets = [(m.start(), m.end()) for m in CREDENTIAL.finditer(text)]
    for found in _text_findings(text, machine):
        cls, offset, match = found
        if cls == "credential":
            display = match[:6] + "..." if len(match) > 6 else "..."
        else:
            display = masked(match, offset, secrets)
        yield cls, offset, Found(match, display)


def _text_findings(text, machine):
    for cls, pattern in (("machine-path", MACHINE), ("home-path", HOME), ("session", SESSION),
                         ("private-key", KEY_MARKER), ("credential", CREDENTIAL)):
        for m in pattern.finditer(text):
            yield cls, m.start(), m.group()
    for m in EMAIL.finditer(text):
        local, domain, tld = m.group(1), m.group(2), m.group(3)
        if domain.lower() not in machine.mailbox and (tld.lower() in EMAIL_NOT_TLD or EMAIL_RESERVED.search(domain)):
            continue
        if local.lower() in ("noreply", "no-reply") or domain.lower() == "users.noreply.github.com":
            continue
        yield "email", m.start(), m.group()
    for cls, pattern in machine.patterns:
        for m in pattern.finditer(text):
            yield cls, m.start(), m.group()


# The closing trailer block of a commit message and the one line in it that may carry an
# address (SIGN-OFF in the module text).
TRAILER = re.compile(rb"[A-Za-z0-9][A-Za-z0-9-]*: \S[^\n]*")
SIGNOFF = re.compile(rb"Signed-off-by: [^<>\n]*[^<>\s] <([^<>\s]+)>")


def signoff_addresses(record):
    """{(start, end)} of the address on each sign-off line of a raw commit record's closing
    trailer block, as offsets into the record; empty when the message has none."""
    head = record.find(b"\n\n")
    if head < 0:
        return set()
    start = head + 2
    message = record[start:].rstrip(b"\n")
    cut = message.rfind(b"\n\n")
    if cut < 0:
        return set()  # the message is one paragraph: its first, which holds no trailers
    block_start = start + cut + 2
    lines = record[block_start:start + len(message)].split(b"\n")
    if not all(TRAILER.fullmatch(line) for line in lines):
        return set()
    spans, offset = set(), block_start
    for line in lines:
        m = SIGNOFF.fullmatch(line)
        if m:
            address = m.group(1).decode("latin-1")
            e = EMAIL.fullmatch(address)
            if e:
                spans.add((offset + m.start(1), offset + m.end(1)))
        offset += len(line) + 1
    return spans


SERIES = "kernel/series/"
MAIL_START = re.compile(rb"From [0-9a-f]{40} ")


HUNK = re.compile(rb"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def mail_end(lines, k):
    """The index of the line after the patch of a mail whose `---` line is lines[k], read as
    git format-patch writes it: the diffstat, then each `diff --git` section with its hunks
    counted by their headers, then the signature (`-- `, a version line, an empty line). None
    when the patch is not read to that end: then no further mail of the file is recognised."""
    i = k + 1
    while i < len(lines) and not lines[i].startswith(b"diff --git "):
        if lines[i] == b"-- ":
            break  # a mail without a diff (git format-patch of an empty commit)
        i += 1
    while i < len(lines) and lines[i].startswith(b"diff --git "):
        i += 1
        while i < len(lines) and not lines[i].startswith((b"@@ ", b"diff --git ")) and lines[i] != b"-- ":
            i += 1  # the section's header lines (index, mode, ---, +++, binary)
        while i < len(lines) and lines[i].startswith(b"@@ "):
            m = HUNK.match(lines[i])
            if not m:
                return None
            old = int(m.group(1)) if m.group(1) is not None else 1
            new = int(m.group(2)) if m.group(2) is not None else 1
            i += 1
            while old > 0 or new > 0:
                if i >= len(lines):
                    return None
                line = lines[i]
                if line.startswith(b" ") or line == b"":
                    old, new = old - 1, new - 1
                elif line.startswith(b"-"):
                    old -= 1
                elif line.startswith(b"+"):
                    new -= 1
                elif not line.startswith(b"\\"):
                    return None
                i += 1
                if old < 0 or new < 0:
                    return None
            while i < len(lines) and lines[i].startswith(b"\\"):
                i += 1  # "\ No newline at end of file"
    if i + 2 < len(lines) and lines[i] == b"-- " and lines[i + 1] and lines[i + 2] == b"":
        return i + 3
    return None


def series_signoff_addresses(data):
    """{(start, end)} of the address on each sign-off line of the closing trailer block of each
    mail of a format-patch file (SIGN-OFF in the kernel patch series), as offsets into it. The
    first mail starts at the file's first line; each further one only where the one before it
    ended, read to its end (mail_end)."""
    spans = set()
    lines = data.split(b"\n")
    offsets, at = [], 0
    for line in lines:
        offsets.append(at)
        at += len(line) + 1
    i = 0
    while i is not None and i < len(lines) and MAIL_START.match(lines[i]):
        j = i + 1
        while j < len(lines) and lines[j] not in (b"", b"\r"):
            j += 1  # the mail's headers
        if not any(line.startswith(b"Subject: ") for line in lines[i + 1:j]):
            break  # no Subject: header: no patch mail
        k = j + 1
        while k < len(lines) and lines[k] != b"---":
            k += 1  # the message
        if k >= len(lines):
            break  # no message separator: no patch mail, no admitted line
        message = lines[j + 1:k]
        while message and message[-1] == b"":
            message.pop()
        cut = max((n for n, line in enumerate(message) if line == b""), default=-1)
        block = message[cut + 1:]
        if block and all(TRAILER.fullmatch(line) for line in block):
            for n, line in enumerate(block):
                m = SIGNOFF.fullmatch(line)
                if m and EMAIL.fullmatch(m.group(1).decode("latin-1")):
                    start = offsets[j + 1 + cut + 1 + n]
                    spans.add((start + m.start(1), start + m.end(1)))
        i = mail_end(lines, k)
    return spans


def path_findings(path, data, machine, counted=None):
    """The findings of a file's content at a path, as blob_findings gives them: at a path under
    kernel/series/ the sign-off addresses of the closing trailer blocks of its patch mails are
    admitted (SIGN-OFF in the kernel patch series); at any other path nothing is. The one place
    of that rule, for this check and for the source bundle's verifier (tools/check-sources.py)."""
    admitted = series_signoff_addresses(data) if path.startswith(SERIES) else None
    return blob_findings(data, machine, admitted, [0] if counted is None else counted)


FREEZE_FILE = "tools/publish-freeze.txt"
PICTURE_NAME = re.compile(r"\.(?:png|jpe?g|gif|webp|bmp|tiff?|ico|svg|avif|heic)$", re.I)
PICTURE_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"II*\0", b"MM\0*")


def plain_path(path):
    """A path of the tree as git writes it: relative, no empty, `.` or `..` part."""
    return not path.startswith("/") and all(part not in ("", ".", "..") for part in path.split("/"))


def evidence_path(path):
    parts = path.split("/")
    return len(parts) >= 4 and parts[0] == "tests" and parts[2] == "evidence"


def picture(path, data):
    return bool(PICTURE_NAME.search(path)) or data.startswith(PICTURE_MAGIC) \
        or (data[:4] == b"RIFF" and data[8:12] == b"WEBP")


def text_file(data):
    """Text, for the freeze: no NUL byte and valid UTF-8 (the tree's encoding). An empty file is
    text."""
    if b"\0" in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def shown_at(repo, rev, path):
    """The bytes of path in the tree of rev, or None when it is not there."""
    run = subprocess.run(["git", "-C", repo, "cat-file", "blob", f"{rev}:{path}"], capture_output=True)
    return run.stdout if run.returncode == 0 else None


def freeze_list(text):
    """(since, {path: digest} of picture lines, {path: digest} of cleared lines, errors) of the
    text of a freeze file."""
    since, pictures, cleared, errors = None, {}, {}, []
    for number, line in enumerate(text.decode("utf-8", "replace").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        record, bar, reason = line.partition(" | ")
        fields = record.split()
        if not bar and len(fields) == 2 and fields[0] == "since" and re.fullmatch(r"[0-9a-f]{40}", fields[1]) \
                and not since:
            since = fields[1]
        elif not bar and len(fields) == 3 and fields[0] == "picture" and evidence_path(fields[1]) \
                and re.fullmatch(r"sha256:[0-9a-f]{64}", fields[2]) and fields[1] not in pictures:
            pictures[fields[1]] = fields[2]
        elif bar and len(fields) == 3 and fields[0] == "cleared" and plain_path(fields[1]) \
                and re.fullmatch(r"sha256:[0-9a-f]{64}", fields[2]) and fields[1] not in cleared \
                and len(reason.split()) >= 4:
            cleared[fields[1]] = fields[2]
        else:
            errors.append(f"line {number} is not `since <40-digit id>` (once), `picture <path under "
                          "tests/*/evidence/> sha256:<digest>` or `cleared <path> sha256:<digest> | <reason of "
                          "four words or more>` (once per path and kind)")
    if not since and not errors:
        errors.append("no `since <40-digit id>` line")
    for path in sorted(set(pictures) & set(cleared)):
        errors.append(f"{path} has a picture line and a cleared line")
    return since, pictures, cleared, errors


def run_ok_rules(repo, rev):
    """(rules, errors): the run-name-ok and run-shape-ok rules of scope all or messages of the
    tree's tools/sanitize-rules.txt, as tools/sanitize-export.py reads them (none without the
    file), and a text for each line of those kinds that tools/sanitize-export.py would refuse."""
    text = shown_at(repo, rev, "tools/sanitize-rules.txt")
    rules, errors = [], []
    for number, line in enumerate((text or b"").decode("utf-8", "replace").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = [field.strip() for field in line.split(" | ")]
        if fields[0] not in ("run-name-ok", "run-shape-ok"):
            continue
        where = f"tools/sanitize-rules.txt line {number}"
        if len(fields) != 5:
            errors.append(f"{where}: a {fields[0]} rule needs five fields")
            continue
        kind, scope, match, replacement, reason = fields
        if not (scope in ("all", "blobs", "messages") or (scope.startswith("path:") and len(scope) > 5)):
            errors.append(f"{where}: unknown scope")
        elif not match:
            errors.append(f"{where}: an empty match, which would explain every word")
        elif len(reason.split()) < 4:
            errors.append(f"{where}: no written reason of four words or more")
        else:
            try:
                rule = SX.Rule(kind, scope, match, replacement, reason, where)
            except SX.Fail as error:
                errors.append(str(error))
                continue
            if scope in ("all", "messages"):
                rules.append(rule)
    return rules, errors


def load_sanitize_export():
    import importlib.util
    path = Path(__file__).resolve().parent / "sanitize-export.py"
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location("sanitize_export", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SX = None


def freeze_findings(repo, rev, machine, limit, signed):
    """(where, line, text) of what the publication freeze refuses (FREEZE in the module text).
    Every text is printed through shown(), like any finding."""
    global SX
    text = shown_at(repo, rev, FREEZE_FILE)
    if text is None:
        if shown_at(repo, rev, "tools/publish-check.py") is not None:
            yield FREEZE_FILE, 0, "the tree holds tools/publish-check.py but not this file: the freeze is missing"
        return
    since, listed, cleared, errors = freeze_list(text)
    for error in errors:
        yield FREEZE_FILE, 0, error
    if not since:
        return
    if git(repo, "rev-parse", "--is-shallow-repository").strip() != b"false":
        yield FREEZE_FILE, 0, "a shallow repository: its history may end before what the freeze must judge"
        return
    tip = git(repo, "rev-parse", rev + "^{commit}").decode().strip()
    known = subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", since, tip], capture_output=True)
    if known.returncode:
        yield FREEZE_FILE, 0, (f"the recorded commit {since[:12]} is not an ancestor of {rev} here: "
                               "nothing after it can be judged")
        return
    SX = SX or load_sanitize_export()
    if SX is None:
        yield FREEZE_FILE, 0, "tools/sanitize-export.py is not beside the check: run names cannot be judged"
        return
    ok, rule_errors = run_ok_rules(repo, rev)
    for error in rule_errors:
        yield "tools/sanitize-rules.txt", 0, error
    # Commit records after the recorded commit.
    after = git(repo, "rev-list", "--parents", f"{since}..{tip}").decode().splitlines()
    parents = {line.split()[0]: line.split()[1:] for line in after}
    for oid, kind, size, data in objects(repo, list(parents), limit):
        where = f"commit:{oid[:12]}"
        if data is None:
            yield where, 0, "a commit record the check could not read whole"
            continue
        head = data.find(b"\n\n")
        secrets = [m.group() for m in CREDENTIAL.finditer(data.decode("latin-1"))]
        for shape, line, word in SX.run_names(data[head + 2:] if head >= 0 else b"", ok, None):
            if any(word in secret for secret in secrets):
                word = "*" * len(word)  # a run name inside a credential-shaped span is not shown
            # message line 1 is the record's line after its headers and the empty line
            yield where, line + (data.count(b"\n", 0, head) + 2 if head >= 0 else 0), f"a {shape} run name: {word}"
        for cls, line, found in blob_findings(data, machine, signoff_addresses(data), signed):
            yield where, line, f"{cls}: {shown(cls, found)}"
    # The recorded commit's pictures: anywhere in its tree, and under tests/*/evidence/.
    since_tree = list(pairs_of_tree(repo, since))
    since_pictures, base, base_oids = set(), {}, {}
    for (path, oid, _), (_, _, _, data) in zip(since_tree, objects(repo, [o for _, o, _ in since_tree], limit)):
        if data is not None and picture(path, data):
            since_pictures.add(sha(data.decode("latin-1")))
            if evidence_path(path):
                base[path] = sha(data.decode("latin-1"))
                base_oids[path] = oid
    for path, digest in sorted(listed.items()):
        if base.get(path) != digest:
            yield FREEZE_FILE, 0, f"the picture line for {path} names no picture of the recorded commit {since[:12]}"
    for path, digest in sorted(cleared.items()):
        if digest in since_pictures:
            yield FREEZE_FILE, 0, f"the cleared line for {path} names the content of a picture of the recorded commit"
        if path in base:
            yield FREEZE_FILE, 0, f"the cleared line for {path} names a path that held a picture of the recorded commit"
    # The tree of REV and what every commit after the recorded one wrote, at any path.
    present, undecodable = [], set()

    def strict(raw, where):
        """A path as text, exactly: one that is not valid UTF-8 fails closed (two different names
        must never read as one and share one cleared line)."""
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            undecodable.add((raw, where))
            return None
    for record in git(repo, "ls-tree", "-r", "-z", "--full-tree", tip).split(b"\0"):
        if record:
            meta, raw_path = record.split(b"\t", 1)
            mode, kind, oid = meta.split()
            path = strict(raw_path, None)
            if path is not None:
                present.append((path, mode, oid.decode(), None))
    raw = git(repo, "log", "--raw", "--no-renames", "--no-abbrev", "-m", "--format=commit %H", "-z",
              f"{since}..{tip}").split(b"\0")
    written, commit = [], None
    i = 0
    while i < len(raw):
        field = raw[i].lstrip(b"\n")
        if field.startswith(b"commit "):
            line, _, field = field.partition(b"\n")
            commit = line.split()[1].decode()
            field = field.lstrip(b"\n")
        if field.startswith(b":") and i + 1 < len(raw):
            parts = field.split()
            path = strict(raw[i + 1], commit)
            i += 1
            if parts[3].strip(b"0") and path is not None:
                written.append((path, parts[1], parts[3].decode(), commit))
        i += 1
    for raw_path, commit in sorted(undecodable, key=lambda x: (x[0], x[1] or "")):
        yield (raw_path.decode("utf-8", "replace") if commit is None else
               f"{commit[:12]}:{raw_path.decode('utf-8', 'replace')}"), 0, (
            "a path that is not valid UTF-8: it cannot be named exactly by a line of " + FREEZE_FILE)
    # The recorded pictures, followed by their object wherever they are: in the tree of REV or
    # written after the recorded commit, one of them is allowed only at a recorded path that
    # held it, with that path's picture line still in the list.
    recorded = {oid for oid in base_oids.values()}
    for path, mode, oid, commit in present + written:
        if oid in recorded and not (base_oids.get(path) == oid and listed.get(path) == base.get(path)):
            yield (path if commit is None else f"{commit[:12]}:{path}"), 0, (
                "one of the recorded pictures, at a path that did not hold it or without its picture line")
    # Default deny: a file a commit after the recorded one wrote, anywhere, that is not text.
    held = {(path, oid) for path, oid, _ in since_tree}
    seen, booked, todo = set(), set(), []
    for path, mode, oid, commit in written:
        if (path, oid) in seen:
            continue  # once each
        if (path, oid) in held and len(parents.get(commit, ())) > 1:
            continue  # a merge's own diff repeating what the recorded commit held at that path
        if base_oids.get(path) == oid and listed.get(path) == base.get(path):
            continue  # a recorded picture at its recorded path, with its picture line: its line
        seen.add((path, oid))
        where = f"{commit[:12]}:{path}"
        if mode == b"160000":
            yield where, 0, "a link to another repository: what it holds is not judged"
            continue
        todo.append((path, oid, where))
    for (path, oid, where), (_, kind, size, data) in zip(todo, objects(repo, [o for _, o, _ in todo], limit)):
        if data is None:
            yield where, 0, ("a file the check cannot read whole (above the scan limit, or missing): it cannot "
                             "tell whether it is text")
            continue
        if text_file(data):
            continue
        digest = sha(data.decode("latin-1"))
        booked.add((path, digest))
        if cleared.get(path) != digest:
            yield where, 0, f"a file that is not text, and no cleared line of {FREEZE_FILE} names it with this content"
    for path, digest in sorted(cleared.items()):
        if (path, digest) not in booked:
            yield FREEZE_FILE, 0, (f"the cleared line for {path} names no file that is not text in a commit after "
                                   "the recorded one")
    # Against every parent: the file stays, the recorded commit stays, the picture lines only shrink.
    blobs = dict(zip(list(parents) + [p for ps in parents.values() for p in ps],
                     [None] * (len(parents) + sum(len(ps) for ps in parents.values()))))
    check = subprocess.run(["git", "-C", repo, "cat-file", "--batch-check=%(objectname) %(objecttype)"],
                           input="".join(f"{c}:{FREEZE_FILE}\n" for c in blobs).encode(), capture_output=True)
    for c, line in zip(blobs, check.stdout.decode().splitlines()):
        fields = line.split()
        blobs[c] = fields[0] if len(fields) == 2 and fields[1] == "blob" else None
    versions = {}

    def version(blob):
        if blob not in versions:
            versions[blob] = freeze_list(git(repo, "cat-file", "blob", blob))
        return versions[blob]

    for c, ps in parents.items():
        mine = blobs[c]
        for p in ps:
            theirs = blobs[p]
            if theirs is None or theirs == mine:
                continue
            if mine is None:
                yield f"commit:{c[:12]}", 0, f"{FREEZE_FILE} is removed, against its parent {p[:12]}"
                break
            old, new = version(theirs), version(mine)
            if new[0] != old[0]:
                yield f"commit:{c[:12]}", 0, f"the recorded commit moved, against the parent {p[:12]}"
            grown = sorted(set(new[1].items()) - set(old[1].items()))
            if grown:
                yield f"commit:{c[:12]}", 0, (f"the picture lines grew by {len(grown)} against the parent {p[:12]} "
                                              f"({grown[0][0]} first)")


def mask_emails(text):
    return EMAIL.sub(lambda m: "***@" + m.group(2), text)


def redact(text):
    """A line as it may leave the program: every credential-shaped span abbreviated to its first
    six characters and every e-mail address with its local part masked."""
    return mask_emails(REDACT.mask(text))


def shown(cls, text):
    """What a finding prints: never a whole secret or address, never more than one short line.
    A Found prints its display (its credential-shaped spans masked where it was found)."""
    text = getattr(text, "display", text)
    text = text.replace("\n", " ").replace("\r", " ")
    if cls == "credential" and not isinstance(text, Found):
        text = text[:6] + "..." if len(text) > 6 else text
    text = redact(text)
    return text if len(text) <= 120 else text[:117] + "..."


def emit(text, stream=None):
    """The one place a line leaves the program (REDACTION), on either stream."""
    print(redact(text), file=stream or sys.stdout)


def label_of(raw):
    """A path's raw bytes as one printable label, one to one: a backslash is written twice, and a
    control character or a byte that is not UTF-8 as \\xNN; any other character as itself."""
    out = []
    for ch in raw.decode("utf-8", "surrogateescape"):
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def raw_records(repo, *args):
    """(commit, record fields, path) of every record of `git log --raw -z` over args: each path the
    exact bytes between its separators (NUL), never stripped or decoded."""
    fields = git(repo, "log", "--raw", "-z", "--no-abbrev", "--no-renames", "-m", "--format=commit %H", *args).split(b"\0")
    commit, i = None, 0
    while i < len(fields):
        field = fields[i]
        head = field.lstrip(b"\n")  # a record or a commit line, never a path
        if head.startswith(b"commit "):
            line, _, head = head.partition(b"\n")
            commit = line.split()[1].decode()
            head = head.lstrip(b"\n")
        if head.startswith(b":") and i + 1 < len(fields):
            yield commit, head.split(), fields[i + 1]
            i += 1
        i += 1


def names_of(repo, rev, history):
    """The paths (raw bytes, as git holds them) of every entry of the tree of rev, and with
    history of every path any commit reachable from rev wrote or removed."""
    out = set()
    for record in git(repo, "ls-tree", "-r", "-z", "--full-tree", rev).split(b"\0"):
        if record:
            out.add(record.split(b"\t", 1)[1])
    if history:
        out.update(path for _, _, path in raw_records(repo, "--root", rev))
    return out


def name_findings(name, machine):
    """(class, line, text) of one path as a name (NAMES in the module text): the classes of
    text_findings, and the run-name shapes of tools/sanitize-export.py with no rule explaining
    any of them (the export does not rewrite names)."""
    text = name.decode("latin-1")  # one character per byte: the name is judged as git holds it
    for cls, _, found in text_findings(text, machine):
        yield cls, 0, found
    if SX is None:
        yield "unscanned", 0, "tools/sanitize-export.py is not beside the check: run names in names are not judged"
        return
    secrets = [m.group() for m in CREDENTIAL.finditer(text)]
    for shape, _, word in SX.run_names(name, [], None):
        shown_word = "*" * len(word) if any(word in secret for secret in secrets) else word
        yield "run-name", 0, Found(word, f"a {shape} run name: {shown_word}")


def blob_findings(data, machine, admitted=None, counted=None):
    """(class, line, full text) of one blob that was read whole, as a generator: the caller
    caps how many it takes. Line 0 for a binary blob or a whole-blob finding. `admitted`: the
    (start, end) spans of the sign-off addresses of a commit record (signoff_addresses), whose
    e-mail findings are not given; each one skipped is counted in counted[0]."""
    if len(data) > LARGE:
        yield "large-file", 0, f"{len(data)} bytes"
    binary = b"\0" in data[:8192]

    def line_of(offset):
        return 0 if binary else data.count(b"\n", 0, offset) + 1

    for offset, text in key_findings(data):
        if text.endswith("(unscanned)"):
            yield "unscanned", line_of(offset), text[:-len(" (unscanned)")]
        else:
            yield "private-key", line_of(offset), text
    if binary:
        for _, run in strings(data):
            for cls, _, match in text_findings(run, machine):
                yield cls, 0, match
        return
    text = data.decode("latin-1")  # one character per byte: offsets stay byte offsets
    for cls, offset, match in text_findings(text, machine):
        if admitted and cls == "email" and (offset, offset + len(match)) in admitted:
            counted[0] += 1
            continue
        yield cls, line_of(offset), match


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


class PastAllow:
    """The history allow-list: each entry bound to the blob or commit ids it was reviewed for."""

    def __init__(self, path):
        self.entries, self.errors = [], []
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fields = [field.strip() for field in line.split(" | ")]
            kind, _, ids = fields[3].partition(":") if len(fields) == 5 else ("", "", "")
            ids = [i for i in ids.split(",") if i]
            if len(fields) != 5:
                self.errors.append(f"line {number}: needs <class> | <path> | sha256:<digest> | "
                                   "blob:<ids> or commit:<ids> | <reason>")
            elif fields[0] not in CLASSES or not re.fullmatch(r"sha256:[0-9a-f]{64}", fields[2]):
                self.errors.append(f"line {number}: a known class and the finding's sha256: digest")
            elif kind not in ("blob", "commit") or (kind == "commit") != (fields[1] == "commit") or not ids \
                    or not all(re.fullmatch(r"[0-9a-f]{40}", i) for i in ids):
                self.errors.append(f"line {number}: blob:<ids> for a path, commit:<ids> for path commit, "
                                   "each id written whole (40 hexadecimal digits)")
            elif len(fields[4].split()) < 4:
                self.errors.append(f"line {number}: an entry needs a written reason (four words or more)")
            else:
                self.entries.append({"cls": fields[0], "path": fields[1], "digest": fields[2],
                                     "ids": ids, "line": number, "used": 0})

    def covers(self, cls, path, text, oid):
        """oid: the blob holding the finding, or the commit whose message holds it."""
        if text.endswith("(parsed)") or not oid:
            return False
        for entry in self.entries:
            if entry["cls"] == cls and entry["path"] == path and entry["digest"] == sha(text) \
                    and oid in entry["ids"]:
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
                yield label_of(path), oid.decode(), None


def pairs_of_history(repo, rev):
    """(path, oid, commit) of every (path, blob) pair reachable from rev, with the first commit
    that put that blob at that path. RULE: a path of the history comes from exactly one reader,
    raw_records (git's exact records, every merge against each parent, the root's files shown),
    through label_of; no reader splits names on line ends or decodes them with replacement. That
    reader is complete: a blob in the tree of a commit either is the one its parent (each parent,
    for a merge) holds at that path, so an earlier record shows it, or differs, so this commit's
    record shows it; the root's records show every file it holds."""
    first = {}
    for commit, parts, raw in raw_records(repo, "--reverse", "--root", rev):
        oid = parts[3].decode()
        if oid.strip("0") and parts[0] != b":160000" and parts[1] != b"160000":
            first.setdefault((label_of(raw), oid), commit)
    for (path, oid), commit in first.items():
        yield path, oid, commit


TAG_CHAIN = 16  # nested tags followed from one tag ref, at most


def tags_and_notes(repo, commits, limit):
    """(label, oid) of the annotated tags whose target is one of `commits` (each tag object of a
    chain of tags), the note blobs of those commits, and the commits of each notes ref that
    holds one of them; and (label, text) of the tags that were not followed to their end: a
    record above the scan limit (not read) or a chain longer than TAG_CHAIN. Where those point
    is unknown, so each one is a failing finding."""
    out, unfollowed = [], []
    listing = git(repo, "for-each-ref", "--format=%(objectname) %(objecttype) %(refname)", "refs/tags")
    for line in listing.decode().splitlines():
        oid, kind, ref = line.split(" ", 2)
        label = f"tag:{ref[len('refs/tags/'):]}"
        chain = []
        while kind == "tag" and len(chain) < TAG_CHAIN:
            size = int(git(repo, "cat-file", "-s", oid))
            if size > limit:
                unfollowed.append((label, f"tag record {oid[:12]} of {size} bytes above the scan limit: "
                                          "not read, so not followed"))
                break
            chain.append(oid)
            record = git(repo, "cat-file", "tag", oid).split(b"\n\n", 1)[0].split(b"\n")
            fields = dict(l.split(b" ", 1) for l in record if b" " in l)
            oid, kind = fields[b"object"].decode(), fields[b"type"].decode()
        else:
            if kind == "tag":
                unfollowed.append((label, f"a chain of more than {TAG_CHAIN} nested tags: not followed "
                                          "to its end"))
        if kind == "commit" and oid in commits:
            out += [(label, tag) for tag in chain]
    listing = git(repo, "for-each-ref", "--format=%(refname)", "refs/notes")
    for ref in listing.decode().split():
        held = False
        for line in git(repo, "notes", "--ref", ref, "list").decode().splitlines():
            note, target = line.split()
            if target in commits:
                held = True
                out.append((f"note:{ref[len('refs/notes/'):]}:{target[:12]}", note))
        if held:
            out += [(f"notes-commit:{ref[len('refs/notes/'):]}:{c[:12]}", c)
                    for c in git(repo, "rev-list", ref).decode().split()]
    return out, unfollowed


def objects(repo, oids, limit):
    """(oid, kind, size, bytes or None) through one `git cat-file --batch`, one object at a time:
    the size in the header decides first, and no object above the limit is held. kind is None
    for an object git does not have."""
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
    try:
        for oid in oids:
            header = proc.stdout.readline().split()
            if len(header) != 3:  # "<oid> missing", or git stopped
                yield oid, None, 0, None
                continue
            kind, size = header[1].decode(), int(header[2])
            if size > limit:
                left = size
                while left:
                    got = len(proc.stdout.read(min(CHUNK, left)))
                    if not got:
                        break
                    left -= got
                proc.stdout.read(1)
                yield oid, kind, size, None
                continue
            data = proc.stdout.read(size)
            proc.stdout.read(1)
            yield oid, kind, size, data if len(data) == size else None
    finally:
        writer.join()
        proc.stdout.close()
        proc.wait()


class Report:
    """Findings kept for printing, at most `total`; reaching the cap is itself a failure."""

    def __init__(self, allow, past, total, digests):
        self.allow, self.past, self.total, self.digests = allow, past, total, digests
        self.kept, self.dropped, self.allowed = set(), 0, 0

    def covers(self, cls, path, text, oid):
        """oid: the blob of a (path, blob) pair or the commit of a commit record; None for a
        tag or note record, which no history entry covers."""
        return bool(self.past and oid and self.past.covers(cls, path, text, oid)) \
            or self.allow.covers(cls, path, text)

    def add(self, cls, path, where, line, text, oid=None):
        """True when the finding counts against its object (no entry allows it)."""
        if cls not in NEVER_ALLOWED and self.covers(cls, path, text, oid):
            self.allowed += 1
            return False
        extra = f" ({sha(text)})" if self.digests else ""
        finding = f"{cls} {where}:{line}: {shown(cls, text)}{extra}"
        if finding not in self.kept:
            if len(self.kept) < self.total:
                self.kept.add(finding)
            else:
                self.dropped += 1
        return True


def judge(report, findings, places, cap):
    """Judge one object's findings at each of its places as they come, without keeping them.
    Only findings that no entry allows count toward the cap of a place; past the cap, one
    failing finding says so and that place takes no more."""
    counts = [0] * len(places)
    for cls, line, text in findings:
        open_places = 0
        for k, (path, where, oid) in enumerate(places):
            if counts[k] > cap:
                continue
            open_places += 1
            if counts[k] == cap:
                if cls in NEVER_ALLOWED or not report.covers(cls, path, text, oid):
                    report.add("finding-cap", path, where, 0,
                               f"more than {cap} findings that no entry allows in this object; the rest are not listed")
                    counts[k] += 1
                else:
                    report.allowed += 1
                continue
            counts[k] += report.add(cls, path, where, line, text, oid)
        if not open_places:
            break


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
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--allow", type=Path)
    parser.add_argument("--scan-limit", type=int, default=SCAN_LIMIT)
    parser.add_argument("--object-findings", type=int, default=OBJECT_FINDINGS)
    parser.add_argument("--total-findings", type=int, default=TOTAL_FINDINGS)
    parser.add_argument("--digests", action="store_true")
    parser.add_argument("--mailbox-domain", action="append", default=[])
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--rev", default="HEAD")
    which.add_argument("--history", metavar="REV")
    args = parser.parse_args(argv)
    refusal = machine_refusal()
    if refusal:
        emit(f"publish-check: REFUSED {refusal}", sys.stderr)
        return 2
    repo = args.repo
    allow_path = (args.allow or Path(repo) / "tools/publish-allow.txt").resolve()
    try:
        own = allow_path.relative_to(Path(repo).resolve()).as_posix()
    except ValueError:
        own = None
    allow = Allow(allow_path, own)
    history_path = allow_path.with_name(allow_path.stem + "-history" + allow_path.suffix)
    past = PastAllow(history_path) if args.history and history_path.exists() else None
    for error in allow.errors + (past.errors if past else []):
        emit(f"publish-check: allow-list {error}", sys.stderr)
    if allow.errors or (past and past.errors):
        return 2
    rev = args.history or args.rev
    try:
        git(repo, "rev-parse", "--verify", "--quiet", rev + "^{commit}")
    except subprocess.CalledProcessError:
        emit(f"publish-check: no commit {rev} in {repo}", sys.stderr)
        return 2
    machine = Machine(repo, args.mailbox_domain)
    report = Report(allow, past, args.total_findings, args.digests)
    global SX
    SX = SX or load_sanitize_export()
    # NAMES: every path is published; each is judged as a name, at the place name:<path>.
    names = names_of(repo, rev, bool(args.history))
    for name in sorted(names):
        label = "name:" + label_of(name)
        judge(report, name_findings(name, machine), [(label, label, None)], args.object_findings)
    # The history allow-list is for the past: never for a blob in the tree of rev (a file put
    # back byte for byte to an allowed old version) nor for the message of rev itself.
    present = {(path, oid) for path, oid, _ in pairs_of_tree(repo, rev)} if past else set()
    tip = git(repo, "rev-parse", rev + "^{commit}").decode().strip() if past else ""
    places = {}
    for path, oid, commit in (pairs_of_history(repo, rev) if args.history else pairs_of_tree(repo, rev)):
        places.setdefault(oid, []).append((path, f"{commit[:12]}:{path}" if commit else path,
                                           None if (path, oid) in present else oid))
    skipped = 0
    signed = [0]
    for oid, kind, size, data in objects(repo, list(places), args.scan_limit):
        if kind is None:
            found = [("unscanned", 0, f"object {oid} missing from the repository: not scanned")]
        elif data is None:
            skipped += 1
            found = [("large-file", 0, f"{size} bytes, not scanned: above the scan limit of {args.scan_limit} bytes")]
        else:
            # SIGN-OFF in the kernel patch series: at a path under kernel/series/ only.
            series = [place for place in places[oid] if place[0].startswith(SERIES)]
            if series:
                judge(report, path_findings(series[0][0], data, machine, signed), series,
                      args.object_findings)
            rest = [place for place in places[oid] if not place[0].startswith(SERIES)]
            if rest:
                judge(report, path_findings(rest[0][0], data, machine), rest, args.object_findings)
            continue
        judge(report, found, places[oid], args.object_findings)
    pairs = sum(len(v) for v in places.values())
    blobs = len(places)
    places = None
    ids = git(repo, "rev-list", rev).decode().split() if args.history else [git(repo, "rev-parse", rev + "^{commit}").decode().strip()]
    records = [(f"commit:{oid[:12]}", oid) for oid in ids] if args.history else []
    extra, unfollowed = tags_and_notes(repo, set(ids), args.scan_limit)
    for label, text in unfollowed:
        report.add("unscanned", label.split(":", 1)[0], label, 0, text)
    records += extra
    labels = {}
    for label, oid in records:
        labels.setdefault(oid, []).append(label)
    commits = len(ids) if args.history else 0
    for oid, kind, size, data in objects(repo, list(labels), args.scan_limit):
        if kind is None:
            found = [("unscanned", 0, f"object {oid} missing from the repository: not scanned")]
        elif data is None:
            found = [("unscanned", 0, f"{kind} record of {size} bytes above the scan limit: not scanned")]
        else:
            # SIGN-OFF: only a record that is a commit of the history and nothing else.
            own = kind == "commit" and all(label.startswith("commit:") for label in labels[oid])
            found = blob_findings(data, machine, signoff_addresses(data) if own else None, signed)
        where = labels[oid]
        judge(report, found, [(label.split(":", 1)[0], label,
                               oid if label.startswith("commit:") and oid != tip else None)
                              for label in where], args.object_findings)
    frozen = 0
    for where, line, text in freeze_findings(repo, rev, machine, args.scan_limit, [0]):
        frozen += 1
        report.add("freeze", where.split(":", 1)[0], where, line, text)
    stale = [e for e in allow.entries if not e["used"]]
    for finding in sorted(report.kept):
        emit(finding)
    for entry in (past.entries if past else []):
        if not entry["used"]:
            emit(f"publish-check: note: history allow-list line {entry['line']} allows nothing in this history",
                  sys.stderr)
    if report.dropped:
        emit(f"finding-cap total: {report.dropped} more findings beyond the cap of {args.total_findings} are not listed")
    for entry in stale:
        message = f"allow-list line {entry['line']} ({entry['cls']} {entry['path']}) allows nothing"
        if args.history:
            emit(f"publish-check: note: {message} in this history", sys.stderr)
        else:
            emit(f"stale-allow {own or allow_path.name}:{entry['line']}: {message}")
    what = (f"history of {rev}: {pairs} path and blob pairs, {blobs} blobs, {commits} commits"
            if args.history else f"tree of {rev}: {pairs} files")
    what += f", {len(names)} names, {len(extra)} tag and note records, {signed[0]} sign-off addresses admitted"
    what += f", {frozen} freeze findings"
    if skipped:
        what += f"; {skipped} blobs above the scan limit not scanned"
    stale_failing = 0 if args.history else len(stale)
    if report.kept or report.dropped or stale_failing:
        emit(f"publish-check: FAIL ({len(report.kept) + report.dropped} findings, {stale_failing} stale allow "
              f"entries, {report.allowed} allowed; {what})", sys.stderr)
        return 1
    emit(f"publish-check: PASS ({report.allowed} allowed; {what})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
