#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tools/publish-check.py.

A planted example of each class is found at its path and line; a clean tree passes; an allow
entry allows one exact finding in one file and nothing else (a replaced credential, a longer
home name with an allowed prefix and a copy of an allowed file at another path are found), a
stale entry fails, an entry without a reason or with a pattern is refused, and key material
found by parsing is never allowed; a key without markers is found as one base64 line, wrapped
over lines, and as base64 text inside a binary blob; a blob above the scan limit is a finding by
its size and is not read; e-mail addresses are printed with their local part masked; --history
finds what a later commit removed, judges every (path, blob) pair and reads commit messages,
also one that holds the byte 0x1e. Real private keys made at test time (Ed25519, P-256 and RSA;
PKCS#8, traditional and OpenSSH forms) are found without their markers on one line and wrapped
at 12, 16, 64 and 76 characters, in a text file and in a blob with NUL bytes, and public keys
are not; the per-object and total finding caps fail the check and say so; an object git cannot
give fails the check. Real PBES1-encrypted and traditional DSA keys, keys in base64url and keys
in hex are found too. A crafted file of over a megabyte of one-letter tokens, and one of
plausible key headers, are searched within a time bound (the second fails closed); a key
whose wrapped lines cross character 1 << 20 of their run is found (the window overlap), so is
one whose opening reaches the second window only through the carried tail, and a
hex run longer than the hex decode limit, in an allowed large file, fails closed. Exactly as
many candidates as the cap fail closed with a text that says so; a chain of 15 nested tags is
followed to its innermost message, one of 17 and a tag record above the scan limit fail closed. An address in
an annotated tag's message or in a note is found. Only findings no entry allows count toward the
per-object cap: one real finding after 200 allowed ones fails as itself. An entry of the history
allow-list allows its finding only in the blobs or commit messages it names, under --history,
never in a blob of the tip's tree (a file put back to an allowed version), and no tree check
reads that list. The keys live only in the scratch, which is removed however the test ends.
SIGN-OFF, both ways: under --history the address on a `Signed-off-by:` line of a message's
closing trailer block is admitted (and counted), alone and beside other trailers; the same
address in the body, on another trailer, on a sign-off line outside the closing block, in a
one-paragraph message, in the name part of the line, in a lower-case token, in the author line,
in a file, in an annotated tag, in a git note and in a notes ref's commit is found; a home path or a credential on an admitted line is
found; a tree check reads no message and passes a signed tip. The signer is an invented name;
its address is the suite's invented address, because a reserved-domain address is never a
finding and could not show the rule (one case shows that too).
SIGN-OFF in the kernel patch series: the address of a sign-off line in the closing trailer block
of a mail in a file under kernel/series/ is admitted (in a tree check and under --history, in
each mail of a file), and found in the mail's body, after a line that is no trailer, on another
trailer, in a mail without its `---` line, in a file there that is no mail, at another path and
beside a home path. These cases use a made-up address at a reserved test domain, which
--mailbox-domain makes a mailbox; without it the same address is no finding (shown too).
FREEZE: with tools/publish-freeze.txt in the tree, a commit after the recorded one whose message
holds a run-name shape, a home path or a machine path is refused (one before it is not), and no
allow entry of either list allows that; a run-shape-ok rule of the tree's sanitize rules
explains its form; a picture under tests/*/evidence/ that is new, changed, recognised by its
bytes alone, or written and removed again after the recorded commit is refused; so are an entry
for a picture the recorded commit does not have (in the list's first version too), a list that grows back, a recorded commit that
is no ancestor, an unreadable line, and a missing file in a tree that holds the check.
Round 2 of the review, each case failing on the code before its fix: a credential in a message
after the recorded commit is printed only abbreviated; the picture lines cannot grow back through
a merge from either parent, nor across a removal of the file (which is a finding itself), and the
recorded commit cannot move; a picture above the scan limit, a missing object and a link to
another repository under tests/*/evidence/ are refused; the cleared line lets a new picture in
at a new path and nothing else (not the content of any picture of the recorded commit, not a path
that held one, not booked ahead, not without its reason, not beside a picture line); a run-name
rule of the tree that the export would refuse is a finding, not a pass or a crash; a shallow
clone fails closed; a run name and a path on one message line show one line number; a series
mail starts at the file's start or after an empty line and has a Subject: header, a sign-off after
its --- line is found, and one blob at a series path and another path is judged at each.
Round 3, each case failing on the code before its fix: a credential inside a path found in a
message, a secret around a home path in a file, a run name inside a credential and a credential
in an argument echoed on the error stream are in neither output stream; a recorded picture moved
with its folder renamed, copied outside the evidence folders, kept without its line, or moved to
another evidence folder is refused; a valid BMP with an odd suffix (inside or outside an evidence
folder), text that is not UTF-8 and a text file above the scan limit are refused after the
recorded commit, an empty file and UTF-8 text pass, a file that is not text passes anywhere with
its cleared line, and a merge whose diff lists the recorded commit's own files again passes; a
mail-shaped block inside a series mail's patch area admits nothing; a history entry with an id
cut short is refused.
Round 4, each case failing on the code before its fix: a credential in an argument error, in the
trace of an uncaught error and in a forced error's trace is in neither stream; a harmless file
whose name holds a credential, a run name or an address is a finding in the tree and in the
history, and an entry naming name:<path> allows one; a recorded file that is not text, deleted
and written again on a straight line, needs its cleared line (and then passes); a recorded
picture back at its path with its line passes; two names that are not valid UTF-8 cannot share
one cleared line.
Round 5, each case failing on the code before its fix: on either stream a label and its quoted
value on the next line are masked (in one write and in two), a label followed by other text and
a label never followed by a value are released unchanged, and a carry that reaches its bound is
withheld whole with the value below it masked; a filter that is missing, broken or empty ends
the check with one fixed line and status 2; under --history a deleted name that ends in a line
end is a name of its own beside its live twin, and a name with a backslash and one with a line
end are two labels.
Round 6, each case failing on the code before its fix: a scratch repository tracks the tools
beside two files named for standard modules (one the check imports, one the filter imports),
each a syntax error on a line with a credential-shaped text; started by its path, from another
folder, through its shell wrapper, with the safe-path switch, and from the repository's root with
the empty entry on the path, the check reads neither as a module and does its work; a filter
that loads but cannot be used (no install, an install that fails, one that breaks the stream
first, a pattern that is none) ends it with one fixed line and status 2; a deleted name that
holds a line end has exactly one finding under its label, cleared by an entry for that label
and not by one for the prefix before the line end; a blob that first appears in a merge, and the
root commit's files with log.showRoot set to false, are read.
Round 7, an enumeration in place of a list of probes: 4 tools x 4 kinds of early output from
tracked shadow files (a broken line, a module that prints and then works, a compile warning that
shows the line, a module that prints and then raises) x 9 ways to start a tool (by its path, from
another folder, through the shell wrapper, the safe-path switch with the root in PYTHONPATH, -m
from the root, the root in PYTHONPATH, a .pth line, a link to the script, imported by a test);
in every cell the planted text is on neither stream and the outcome is the tool's work, or the
one fixed line and status 2, or for the import the one fixed error.
Round 7b: a module that writes more than the holder's bound at import ends each tool with the one
fixed line and status 2; a filter whose installer writes and then raises leaves nothing on either
stream, only the fixed line and status 2.

Every planted string is put together at run time, so this file itself holds none of them.
No network. Scratch: $WL_TOOLS_TEST_SCRATCH/publish (default local/tmp/way-tools-test).
"""
import base64
import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "tools/publish-check.py"
SCRATCH = Path(os.environ.get("WL_TOOLS_TEST_SCRATCH", ROOT / "local/tmp/way-tools-test")) / "publish"
cases = wrong = 0
SLASH, AT, DASH5 = "/", "@", "-" * 5
ADDRESS = "jane.roe" + AT + "mail-provider.net"
HOME_BUILD = SLASH + "ho" + "me" + SLASH + "build"
KEY_ID = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
KEY_ID2 = "AK" + "IA" + "QRSTUVWXYZ234567"
HEX_DECODE = 1 << 20  # tools/publish-check.py: hex characters of one run decoded
CANDIDATES = 4096     # tools/publish-check.py: keys decoded in full per window, at most
WINDOW = 1 << 20      # tools/publish-check.py: base64 characters of one run searched at a time
OVERLAP = -(-16384 // 3) * 4 + 8  # tools/publish-check.py: carried into the next window


def expect(what, good):
    global cases, wrong
    cases += 1
    if not good:
        wrong += 1
        print(f"publish-check-test: WRONG {what}", file=sys.stderr)


def git(repo, *args):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, env=env)


def check(repo, *args, allow_text="# none\n"):
    allow = repo.parent / (repo.name + "-allow.txt")
    allow.write_text(allow_text)
    run = subprocess.run([sys.executable, "-B", str(CHECK), "--repo", str(repo), "--allow", str(allow), *args],
                         capture_output=True, text=True)
    return run.returncode, run.stdout, run.stderr


def der(tag, body):
    n = len(body)
    if n < 0x80:
        head = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + head + body


def pkcs8():
    """A structurally valid PKCS#8 container around bytes that are no key."""
    algorithm = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010101")) + der(0x05, b""))
    return der(0x30, der(0x02, b"\0") + algorithm + der(0x04, bytes(range(200))))


def new_repo(name):
    repo = SCRATCH / name
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    return repo


def rev(repo, name):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.run(["git", "-C", str(repo), "rev-parse", name], check=True, capture_output=True,
                          text=True, env=env).stdout.strip()


def commit(repo, message="c"):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode("latin-1")).hexdigest()


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def body(pem):
    """The base64 of a PEM or OpenSSH key file, without its marker lines."""
    return "".join(l for l in pem.decode().splitlines() if l and not l.startswith("-----"))


def real_keys(folder):
    """name -> base64 body of real keys made here: never kept, never committed."""
    folder.mkdir()
    keys = {}
    ed = openssl("genpkey", "-algorithm", "ed25519")
    p256 = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    rsa = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
    for name, pem in (("ed25519-pkcs8", ed), ("p256-pkcs8", p256), ("rsa-pkcs8", rsa)):
        keys[name] = body(pem)
        (folder / name).write_bytes(pem)
    keys["p256-sec1"] = body(openssl("pkey", "-in", str(folder / "p256-pkcs8"), "-traditional"))
    keys["rsa-pkcs1"] = body(openssl("pkey", "-in", str(folder / "rsa-pkcs8"), "-traditional"))
    keys["p256-public"] = body(openssl("pkey", "-in", str(folder / "p256-pkcs8"), "-pubout"))
    keys["rsa-pbes1"] = body(openssl("pkcs8", "-topk8", "-in", str(folder / "rsa-pkcs8"), "-v1", "PBE-SHA1-3DES",
                                     "-passout", "pass:test-only"))
    openssl("genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:2048",
            "-out", str(folder / "dsa-params"))
    openssl("genpkey", "-paramfile", str(folder / "dsa-params"), "-out", str(folder / "dsa-pkcs8"))
    keys["dsa-traditional"] = body(openssl("pkey", "-in", str(folder / "dsa-pkcs8"), "-traditional"))
    for name, kind in (("ed25519-openssh", ["-t", "ed25519"]), ("p256-openssh", ["-t", "ecdsa", "-b", "256"]),
                       ("rsa-openssh", ["-t", "rsa", "-b", "2048"])):
        subprocess.run(["ssh-keygen", "-q", *kind, "-N", "", "-C", "", "-f", str(folder / name)],
                       check=True, capture_output=True, stdin=subprocess.DEVNULL)
        keys[name] = body((folder / name).read_bytes())
    return keys


def key_cases():
    repo = new_repo("keys")
    keys = real_keys(SCRATCH / "made")
    names = []
    for name, b64 in keys.items():
        for width in (0, 12, 16, 64, 76):
            lines = [b64] if not width else [b64[i:i + width] for i in range(0, len(b64), width)]
            text_name = f"{name}-{width}.txt"
            (repo / text_name).write_text("the key follows\n" + "\n".join(lines) + "\nend\n")
            (repo / f"{name}-{width}.bin").write_bytes(b"\0\0head\n" + "\n".join(lines).encode() + b"\n\0tail")
            names.append((name, text_name, f"{name}-{width}.bin"))
    pem = (SCRATCH / "made" / "p256-pkcs8").read_text()
    (repo / "marked.pem").write_text(pem)
    (repo / "escaped.json").write_text('{"key": "' + "\\n".join(keys["rsa-pkcs8"][i:i + 64]
                                       for i in range(0, len(keys["rsa-pkcs8"]), 64)) + '"}\n')
    (repo / "spaced.txt").write_text("key: " + " ".join(keys["ed25519-pkcs8"][i:i + 16]
                                     for i in range(0, len(keys["ed25519-pkcs8"]), 16)) + "\n")
    urlsafe = base64.urlsafe_b64encode(base64.b64decode(keys["p256-pkcs8"])).rstrip(b"=").decode()
    (repo / "urlsafe.json").write_text('{"k": "' + urlsafe + '"}\n')
    der = base64.b64decode(keys["rsa-pkcs8"]).hex()
    (repo / "plain.hex").write_text("\n".join(der[i:i + 60] for i in range(0, len(der), 60)) + "\n")
    ed = base64.b64decode(keys["ed25519-pkcs8"]).hex()
    (repo / "spaced.hex").write_text("dump: " + " ".join(ed[i:i + 2] for i in range(0, len(ed), 2)) + "\n")
    (repo / "colons.hex").write_text(":".join(ed[i:i + 2] for i in range(0, len(ed), 2)) + "\n")
    commit(repo)
    status, out, err = check(repo)
    parsed = {l.split()[1].split(":")[0] for l in out.splitlines()
              if l.startswith("private-key ") and l.endswith("(parsed)")}
    for name, text_name, bin_name in names:
        want = not name.endswith("-public")
        expect(f"{'a real' if want else 'no'} key found in {text_name}", (text_name in parsed) == want)
        expect(f"{'a real' if want else 'no'} key found in {bin_name}", (bin_name in parsed) == want)
    expect("a key with its PEM markers is also found by parsing", "marked.pem" in parsed)
    expect("a key in a JSON string with escaped newlines is found", "escaped.json" in parsed)
    expect("a key split by spaces on one line is found", "spaced.txt" in parsed)
    expect("a key in base64url without padding is found", "urlsafe.json" in parsed)
    expect("a key in hex lines is found", "plain.hex" in parsed)
    expect("a key in spaced hex pairs is found", "spaced.hex" in parsed)
    expect("a key in colon-separated hex is found", "colons.hex" in parsed)
    expect("a PBES1-encrypted key is found as encrypted PKCS#8",
           any(l.startswith("private-key rsa-pbes1-64.txt:2: encrypted PKCS#8") for l in out.splitlines()))
    expect("a traditional DSA key is found as such",
           any(l.startswith("private-key dsa-traditional-0.bin:0: traditional DSA") for l in out.splitlines()))
    expect("a text key is reported at the line its base64 starts",
           "private-key ed25519-pkcs8-64.txt:2: " in out and "private-key rsa-openssh-12.txt:2: " in out)


def cap_and_missing_cases():
    many = new_repo("many")
    (many / "many.txt").write_text("".join(f"x{n}.y" + AT + "mail-provider.net\n" for n in range(30)))
    for n in range(12):
        (many / f"one-{n}.txt").write_text("a" + str(n) + AT + "mail-provider.net\n")
    commit(many)
    status, out, err = check(many, "--object-findings", "10")
    lines = out.splitlines()
    expect("the per-object cap fails the check and says so",
           status == 1 and "finding-cap many.txt:0: more than 10 findings that no entry allows in this object; the rest are not listed" in lines
           and sum(l.startswith("email many.txt:") for l in lines) == 10)
    status, out, err = check(many, "--total-findings", "5")
    lines = out.splitlines()
    expect("the total cap fails the check and says so",
           status == 1 and len([l for l in lines if l.startswith("email ")]) == 5
           and any(l.startswith("finding-cap total: ") and "beyond the cap of 5" in l for l in lines))

    gone = new_repo("missing")
    (gone / "kept.txt").write_text("fine\n")
    (gone / "lost.txt").write_text("this blob will be removed from the object store\n")
    commit(gone)
    oid = subprocess.run(["git", "-C", str(gone), "rev-parse", "HEAD:lost.txt"], capture_output=True,
                         text=True, check=True).stdout.strip()
    (gone / ".git/objects" / oid[:2] / oid[2:]).unlink()
    status, out, err = check(gone)
    expect(f"an object git cannot give fails the check (exit {status})",
           status == 1 and f"unscanned lost.txt:0: object {oid} missing from the repository: not scanned" in out)


def bound_cases():
    """The key search is linear and bounded: crafted files finish within a time bound."""
    repo = new_repo("bound")
    keys = real_keys(SCRATCH / "made-bound")
    (repo / "letters.txt").write_bytes(b"M " * 1_300_000 + keys["ed25519-pkcs8"].encode() + b"\n")
    header = base64.b64encode(bytes.fromhex("30823ff0020100")).decode()[:8]
    (repo / "headers.txt").write_bytes((" ".join(header) + " ").encode() * 40_000 + b"\n")
    commit(repo)
    start = time.monotonic()
    status, out, err = check(repo)
    took = time.monotonic() - start
    expect(f"two crafted multi-megabyte runs are searched in seconds (took {took:.1f} s)", took < 30)
    expect("a real key after 1.3 million one-letter tokens is found (second window)",
           any(l.startswith("private-key letters.txt:1: ") and l.endswith("(parsed)") for l in out.splitlines()))
    expect("a run with more plausible headers than the search decodes fails closed",
           any(l.startswith("unscanned headers.txt:1: key search stopped") for l in out.splitlines()))

    # A key whose tokens cross character 1 << 20 of its run: the first window ends inside it,
    # so only the overlap carried into the next window keeps it whole.
    edge = new_repo("edge")
    lines = keys["ed25519-pkcs8"]
    wrapped = "\n".join(lines[i:i + 16] for i in range(0, len(lines), 16))
    prefix = (1 << 20) - 16
    (edge / "straddle.txt").write_bytes(b"a " * prefix + wrapped.encode() + b"\n")
    commit(edge)
    status, out, err = check(edge)
    expect("a key whose tokens straddle the 1 MiB window edge is found (the overlap holds it)",
           any(l.startswith("private-key straddle.txt:") and l.endswith("(parsed)") for l in out.splitlines()))
    # The same key where the first window is cut at its real length, WINDOW + OVERLAP: its first
    # line ends at the cut and starts after the point from which the window's tail is kept, so
    # the first window does not own it and only the tail carried into the second window brings
    # the key's opening there.
    carry = new_repo("carry")
    (carry / "carried.txt").write_bytes(b"a " * (WINDOW + OVERLAP - 16) + wrapped.encode() + b"\n")
    commit(carry)
    status, out, err = check(carry)
    expect("a key whose opening reaches the second window only through the carried tail is found",
           any(l.startswith("private-key carried.txt:") and l.endswith("(parsed)") for l in out.splitlines()))

    # A hex run longer than the hex decode limit can only be in a blob above the large-file
    # bound, so only an allowed large file could hide one: such a run ends in a failing finding.
    hexrun = new_repo("hexrun")
    data = b"00" * (HEX_DECODE // 2 + 64) + base64.b64decode(keys["ed25519-pkcs8"]).hex().encode() + b"\n"
    (hexrun / "dump.hex").write_bytes(data)
    commit(hexrun)
    status, out, err = check(hexrun, allow_text=f"large-file | dump.hex | {len(data)} bytes | a test of the hex limit\n")
    expect(f"a hex run longer than the decode limit fails closed, never a silent pass (exit {status}: {out})",
           status == 1 and any(l.startswith("unscanned dump.hex:1: hex run") for l in out.splitlines()))


def tag_and_note_cases():
    repo = new_repo("tags")
    (repo / "a.txt").write_text("one\n")
    commit(repo)
    git(repo, "tag", "-a", "v0", "-m", "First release\n\nquestions to " + ADDRESS)
    git(repo, "notes", "add", "-m", "reviewed with " + ADDRESS.replace("jane", "john"), "HEAD")
    (repo / "a.txt").write_text("two\n")
    commit(repo)
    git(repo, "tag", "-a", "v1", "-m", "Second\n\nby " + ADDRESS.replace("jane", "joan"))
    status, out, err = check(repo, "--history", "main")
    lines = out.splitlines()
    expect("an address in an annotated tag on an older commit is found in --history",
           any(l.startswith("email tag:v0:") for l in lines))
    expect("an address in a note on an older commit is found in --history",
           any(l.startswith("email note:commits:") for l in lines))
    status, out, err = check(repo)
    lines = out.splitlines()
    expect(f"an address in a tag on the checked commit is found by the tip check (exit {status})",
           status == 1 and any(l.startswith("email tag:v1:") for l in lines)
           and not any(l.startswith("email tag:v0:") for l in lines))


def cap_text_and_tag_chain_cases():
    """The candidate cap says what happened; a tag chain or tag record the check does not follow
    fails closed."""
    repo = new_repo("cap-exact")
    header = base64.b64encode(bytes.fromhex("30823ff0020100")).decode()[:8]
    (repo / "exact.txt").write_bytes((" ".join(header) + " ").encode() * CANDIDATES + b"\n")
    commit(repo)
    status, out, err = check(repo)
    stopped = [l for l in out.splitlines() if l.startswith("unscanned exact.txt:1: key search stopped")]
    expect(f"exactly {CANDIDATES} candidates still fail closed, and the text does not say 'more than' ({stopped})",
           status == 1 and stopped and "more than" not in stopped[0] and f"cap of {CANDIDATES}" in stopped[0])

    for depth, label in ((15, "followed"), (17, "too deep")):
        chain = new_repo(f"chain-{depth}")
        (chain / "a.txt").write_text("plain\n")
        commit(chain)
        git(chain, "tag", "-a", "t1", "-m", f"innermost {ADDRESS}")
        for n in range(2, depth + 1):
            git(chain, "tag", "-a", f"t{n}", "-m", "outer", f"t{n - 1}")
        for n in range(1, depth):
            git(chain, "tag", "-d", f"t{n}")
        status, out, err = check(chain)
        if depth == 15:
            expect(f"a chain of {depth} nested tags is followed to its innermost record (exit {status}: {out})",
                   status == 1 and "email tag:t15:" in out)
        else:
            expect(f"a chain of {depth} nested tags, past the limit, fails closed (exit {status}: {out})",
                   status == 1 and any(l.startswith(f"unscanned tag:t{depth}:0: ") for l in out.splitlines()))
    big = new_repo("tag-big")
    (big / "a.txt").write_text("plain\n")
    commit(big)
    git(big, "tag", "-a", "large", "-m", "x" * 5000)
    status, out, err = check(big, "--scan-limit", "2000")
    expect(f"a tag record above the scan limit is not read and fails closed (exit {status}: {out})",
           status == 1 and any(l.startswith("unscanned tag:large:0: ") for l in out.splitlines()))


def allowed_cap_case():
    repo = new_repo("allowedcap")
    (repo / "fixture.txt").write_text("use " + HOME_BUILD + "\n" * 1 + ("use " + HOME_BUILD + "\n") * 199
                                      + "real " + SLASH + "ho" + "me" + SLASH + "someone\n")
    commit(repo)
    status, out, err = check(repo, allow_text=f"home-path | fixture.txt | {HOME_BUILD} | 200 allowed lines of this case\n")
    lines = out.splitlines()
    expect("one real finding after 200 allowed ones fails as itself, with no cap finding",
           status == 1 and lines == ["home-path fixture.txt:201: " + SLASH + "home" + SLASH + "someone"])


def separator_case():
    repo = new_repo("separator")
    (repo / "a.txt").write_text("fine\n")
    commit(repo, "Subject\n\nbefore \x1e then key=" + KEY_ID + "\n")
    status, out, err = check(repo, "--history", "main")
    expect("a commit message holding the byte 0x1e cannot hide what follows it",
           status == 1 and any(l.startswith("credential commit:") for l in out.splitlines()))


def signoff_cases():
    """SIGN-OFF in both directions (module text of tools/publish-check.py)."""
    name = "Ada " + "Example"
    line = f"Signed-off-by: {name} <{ADDRESS}>"
    masked = "***" + AT + ADDRESS.split(AT)[1]

    def run(label, message, *, author=None, files=None, tag=None, note=None, notes_commit=None,
            mode=("--history", "main")):
        repo = new_repo("signoff-" + label)
        (repo / "a.txt").write_text("plain\n")
        for path, text in (files or {}).items():
            (repo / path).write_text(text)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "--cleanup=verbatim", *(["--author", author] if author else []),
            "-m", message)
        if tag:
            git(repo, "tag", "-a", "v1", "-m", tag)
        if note or notes_commit:
            git(repo, "notes", "add", "-m", note or "a note", "HEAD")
        if notes_commit:  # the notes ref's own commit, rewritten to carry the line in its message
            tree = rev(repo, "refs/notes/commits^{tree}")
            env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
                       GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid")
            made = subprocess.run(["git", "-C", str(repo), "commit-tree", tree, "-m", notes_commit],
                                  check=True, capture_output=True, text=True, env=env).stdout.strip()
            git(repo, "update-ref", "refs/notes/commits", made)
        return check(repo, *mode)

    status, out, err = run("plain", f"Add a file\n\nWhy it is added.\n\n{line}\n")
    expect(f"a sign-off address in the closing trailer block is admitted under --history (exit {status}: {out}{err})",
           status == 0 and "1 sign-off addresses admitted" in out)
    status, out, err = run("beside", f"Add a file\n\nWhy.\n\nAssisted-by: a coding assistant\n{line}\n"
                           "Co-authored-by: tool <noreply" + AT + "tool.example>\n")
    expect(f"a sign-off beside other trailers is admitted (exit {status}: {out}{err})", status == 0)
    status, out, err = run("reserved", f"Add\n\nSigned-off-by: {name} <ada" + AT + "example.org>\n")
    expect(f"a reserved-domain sign-off passes and is no admission: it was never a finding (exit {status})",
           status == 0 and "0 sign-off addresses admitted" in out)
    status, out, err = run("tree", f"Add\n\nWhy.\n\n{line}\n", mode=())
    expect(f"a tree check reads no commit message: a signed tip passes (exit {status}: {out}{err})", status == 0)

    found = (
        ("body", f"Add\n\nWrite to {ADDRESS} about it.\n\n{line}\n", {}, "the address in the message body"),
        ("trailer", f"Add\n\nWhy.\n\nReviewed-by: {name} <{ADDRESS}>\n", {}, "the address on another trailer"),
        ("middle", f"Add\n\n{line}\n\nA paragraph after it.\n", {}, "a sign-off line outside the closing block"),
        ("mixed", f"Add\n\nWhy.\n\n{line}\nthis line is no trailer\n", {}, "a closing block with a line that is no trailer"),
        ("subject", line, {}, "a one-paragraph message (its first paragraph holds no trailers)"),
        ("lower", f"Add\n\nsigned-off-by: {name} <{ADDRESS}>\n", {}, "another spelling of the token"),
        ("namepart", f"Add\n\nSigned-off-by: {ADDRESS} <{ADDRESS}>\n", {}, "the address in the name part"),
        ("two", f"Add\n\nSigned-off-by: {name} <{ADDRESS}> <{ADDRESS}>\n", {}, "a line with two addresses"),
        ("author", f"Add\n\n{line}\n", {"author": f"{name} <{ADDRESS}>"}, "the address in the author line"),
        ("file", "Add\n", {"files": {"NOTE.txt": line + "\n"}}, "a sign-off line in a file"),
        ("tag", "Add\n", {"tag": f"Release\n\n{line}\n"}, "a sign-off line in an annotated tag"),
        ("note", "Add\n", {"note": f"Reviewed\n\n{line}\n"}, "a sign-off line in a git note"),
        ("notescommit", "Add\n", {"notes_commit": f"Notes\n\n{line}\n"},
         "a sign-off line in the closing block of a notes ref's commit"),
    )
    for label, message, extra, what in found:
        status, out, err = run(label, message, **extra)
        expect(f"under --history {what} is found (exit {status}: {out}{err})",
               status == 1 and f"email " in out and masked in out)
    status, out, err = run("filetree", "Add\n", files={"NOTE.txt": line + "\n"}, mode=())
    expect(f"a tree check finds a sign-off line in a file (exit {status})", status == 1 and masked in out)
    status, out, err = run("path", f"Add\n\nSigned-off-by: {HOME_BUILD}x <{ADDRESS}>\n")
    expect(f"a home path on an admitted sign-off line is found (exit {status}: {out})",
           status == 1 and "home-path commit:" in out and "email " not in out)
    status, out, err = run("secret", f"Add\n\nSigned-off-by: {KEY_ID} <{ADDRESS}>\n")
    expect(f"a credential on an admitted sign-off line is found (exit {status}: {out})",
           status == 1 and "credential commit:" in out and "email " not in out)


def series_signoff_cases():
    """SIGN-OFF in the kernel patch series (module text of tools/publish-check.py)."""
    domain = "signoff" + ".test"  # a reserved test domain, judged as a mailbox with --mailbox-domain
    address = "ada.example" + AT + domain
    line = f"Signed-off-by: Ada Example <{address}>"
    masked = "***" + AT + domain
    hunk = ("---\n a.c | 1 +\n 1 file changed, 1 insertion(+)\n\ndiff --git a/a.c b/a.c\n"
            "--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n int a;\n+int b;\n-- \n2.47.0\n\n")

    def mail(message, separator=True):
        return ("From " + "0123456789abcdef" * 2 + "01234567 Mon Sep 17 00:00:00 2001\n"
                "From: A Writer <noreply" + AT + "example.org>\nDate: Fri, 20 Nov 2026 15:10:58 +0000\n"
                "Subject: [PATCH] add a line\n\n" + message + (hunk if separator else "\n"))

    def run(label, files, *mode, mailbox=True):
        repo = new_repo("series-" + label)
        for path, text in files.items():
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_text(text)
        commit(repo, "Add the series")
        return check(repo, *mode, *(["--mailbox-domain", domain] if mailbox else []))

    patch = "kernel/series/0001-add-a-line.patch"
    plain = mail(f"Why the line is added.\n\nCo-authored-by: tool <noreply{AT}tool.example>\n{line}\n")
    status, out, err = run("tree", {patch: plain})
    expect(f"a tree check admits the sign-off address of a series patch's closing trailer block (exit {status}: {out}{err})",
           status == 0 and "1 sign-off addresses admitted" in out)
    status, out, err = run("history", {patch: plain}, "--history", "main")
    expect(f"--history admits it the same way (exit {status}: {out}{err})", status == 0 and "1 sign-off addresses admitted" in out)
    status, out, err = run("two", {patch: plain + mail(f"Another reason.\n\n{line}\n")})
    expect(f"each mail of a series file has its own closing block (exit {status}: {out}{err})",
           status == 0 and "2 sign-off addresses admitted" in out)
    status, out, err = run("only", {patch: mail(f"{line}\n")})
    expect(f"a message that is only its trailer block is admitted: the subject is a header (exit {status}: {out}{err})",
           status == 0 and "1 sign-off addresses admitted" in out)
    status, out, err = run("reserved", {patch: mail(f"Why.\n\n{line}\n"), "NOTE.txt": line + "\n"}, mailbox=False)
    expect(f"without --mailbox-domain the reserved address is no finding and no admission (exit {status})",
           status == 0 and "0 sign-off addresses admitted" in out)
    status, out, err = run("mailbox", {"NOTE.txt": line + "\n"})
    expect(f"with --mailbox-domain the same address in a file is found (exit {status})",
           status == 1 and f"email NOTE.txt:1: {masked}" in out)
    found = (
        ("elsewhere", {"docs/0001-add-a-line.patch": plain}, "the same patch at a path outside kernel/series/"),
        ("body", {patch: mail(f"{line}\n\nWhy the line is added.\n\nCo-authored-by: tool <noreply{AT}tool.example>\n")},
         "a sign-off line in the mail's body"),
        ("mixed", {patch: mail(f"Why.\n\n{line}\nthis line is no trailer\n")}, "a closing block with a line that is no trailer"),
        ("trailer", {patch: mail(f"Why.\n\nReviewed-by: Ada Example <{address}>\n")}, "the address on another trailer"),
        ("noseparator", {patch: mail(f"Why.\n\n{line}\n", separator=False)}, "a mail without its --- line"),
        ("nomail", {"kernel/series/README": f"About the series.\n\n{line}\n"}, "a file under kernel/series/ that is no mail"),
    )
    for label, files, what in found:
        status, out, err = run(label, files)
        expect(f"{what} is found (exit {status}: {out}{err})", status == 1 and f"email " in out and masked in out)
    status, out, err = run("home", {patch: mail(f"Why.\n\nSigned-off-by: {HOME_BUILD}x <{address}>\n")})
    expect(f"a home path on an admitted series line is found, its address not (exit {status}: {out})",
           status == 1 and "home-path kernel/series/" in out and "email " not in out)


PICTURE = b"\x89PNG\r\n\x1a\n" + bytes(range(64))


def frozen_repo(name, *, rules=None):
    """A repository under the freeze: a stand-in of the check, one picture listed, and a first
    commit whose message holds a run-name shape (before the recorded commit: not judged)."""
    repo = new_repo("freeze-" + name)
    (repo / "tools").mkdir()
    (repo / "tools/publish-check.py").write_text("# a stand-in: the tree holds the check\n")
    if rules:
        (repo / "tools/sanitize-rules.txt").write_text(rules)
    (repo / "tests/way-x/evidence").mkdir(parents=True)
    (repo / "tests/way-x/evidence/a.png").write_bytes(PICTURE)
    (repo / "tests/way-x/evidence/README.md").write_text("what the pictures show\n")
    commit(repo, "Base, from the run " + "2026" + "0101-101010")
    base = rev(repo, "HEAD")
    write_freeze(repo, base, {"tests/way-x/evidence/a.png": PICTURE})
    commit(repo, "Freeze")
    return repo, base


def write_freeze(repo, since, pictures, extra="", cleared=None):
    lines = [f"since {since}"] + [f"picture {path} sha256:{hashlib.sha256(data).hexdigest()}"
                                  for path, data in pictures.items()]
    lines += [f"cleared {path} sha256:{hashlib.sha256(data).hexdigest()} | a picture of the new build, reviewed"
              for path, data in (cleared or {}).items()]
    (repo / "tools/publish-freeze.txt").write_text("# the freeze\n" + "\n".join(lines) + "\n" + extra)


def freeze_cases():
    """FREEZE (module text of tools/publish-check.py)."""
    repo, base = frozen_repo("clean")
    status, out, err = check(repo)
    expect(f"a frozen tree passes; a run name before the recorded commit is not judged (exit {status}: {out}{err})",
           status == 0 and "0 freeze findings" in out)
    status, out, err = check(repo, "--history", "main")
    expect(f"--history passes it too (exit {status}: {out}{err})", status == 0)

    def after(label, message, *mode, rules=None, allow_text="# none\n"):
        repo, base = frozen_repo(label, rules=rules)
        (repo / "b.txt").write_text("b\n")
        commit(repo, message)
        return check(repo, *mode, allow_text=allow_text)

    home = SLASH + "ho" + "me" + SLASH + "someone"
    mount = SLASH + "mn" + "t" + SLASH + "disk"
    for label, message, what in (
            ("runname", "Build b1 (run-" + "2026" + "0102-030405) passed", "a run-name shape"),
            ("tempname", "Scratch in local/tmp/way-x/tmp" + "a8k2" + "m9q1 kept", "a tempfile run name"),
            ("home", f"Notes in {home}/x", "a home path"),
            ("mount", f"Copied to {mount} first", "a machine path")):
        status, out, err = after(label, message)
        expect(f"a message after the recorded commit with {what} is refused (exit {status}: {out})",
               status == 1 and "freeze commit:" in out)
    status, out, err = after("history-allowed", f"Notes in {home}/x", "--history", "main",
                             allow_text=f"home-path | commit | {home} | an entry that must not cover the freeze\n"
                             f"freeze | commit | home-path: {home} | an entry that must not cover the freeze\n")
    expect(f"no allow entry covers a freeze finding (exit {status}: {out})",
           status == 1 and f"freeze commit:" in out and f": home-path: {home}" in out)
    snapshot = "Pinned the snapshot " + "2026" + "1125T000000Z"
    status, out, err = after("snapshot", snapshot)
    expect(f"an archive snapshot day in a message has a run-name shape (exit {status})", status == 1 and "freeze commit:" in out)
    shape = r"(?<![0-9A-Za-z])20[0-9]{6}T000000Z(?![0-9A-Za-z])"
    status, out, err = after("snapshot-ok", snapshot,
                             rules=f"run-shape-ok | messages | {shape} | - | a day of the snapshot archive, no run\n")
    expect(f"a run-shape-ok rule of the tree's sanitize rules explains it (exit {status}: {out}{err})", status == 0)
    status, out, err = after("snapshot-path", snapshot,
                             rules=f"run-shape-ok | path:docs/x.md | {shape} | - | a rule for one file, not for messages\n")
    expect(f"a rule scoped to a path does not explain a message (exit {status})", status == 1 and "freeze commit:" in out)

    def picture_case(label, change, what, *mode):
        repo, base = frozen_repo(label)
        change(repo, base)
        status, out, err = check(repo, *mode)
        expect(f"{what} is refused (exit {status}: {out}{err})", status == 1 and "freeze " in out)

    ev = "tests/way-x/evidence/"

    def new_picture(repo, base):
        (repo / (ev + "b.png")).write_bytes(PICTURE + b"b")
        commit(repo, "Another picture")

    def by_bytes(repo, base):
        (repo / (ev + "c.dat")).write_bytes(PICTURE + b"c")
        commit(repo, "A picture without its extension")

    def by_name(repo, base):
        (repo / "tests/way-y/evidence/deep").mkdir(parents=True)
        (repo / "tests/way-y/evidence/deep/d.jpg").write_text("not even an image\n")
        commit(repo, "A file named as a picture, deeper down")

    def changed(repo, base):
        (repo / (ev + "a.png")).write_bytes(PICTURE + b"new")
        commit(repo, "The listed picture, retaken")

    def passing(repo, base):
        (repo / (ev + "e.png")).write_bytes(PICTURE + b"e")
        commit(repo, "A picture for a while")
        (repo / (ev + "e.png")).unlink()
        commit(repo, "And gone again")

    def entry(repo, base):
        (repo / (ev + "f.png")).write_bytes(PICTURE + b"f")
        write_freeze(repo, base, {ev + "a.png": PICTURE, ev + "f.png": PICTURE + b"f"})
        commit(repo, "A new picture and its entry")

    def grows(repo, base):
        (repo / (ev + "a.png")).unlink()
        write_freeze(repo, base, {})
        commit(repo, "The picture leaves, its line too")
        (repo / (ev + "a.png")).write_bytes(PICTURE)
        write_freeze(repo, base, {ev + "a.png": PICTURE})
        commit(repo, "And comes back")

    def missing(repo, base):
        (repo / "tools/publish-freeze.txt").unlink()
        commit(repo, "Without the freeze")

    def stranger(repo, base):
        write_freeze(repo, "f" * 40, {ev + "a.png": PICTURE})
        commit(repo, "A commit that is no ancestor")

    def unreadable(repo, base):
        write_freeze(repo, base, {ev + "a.png": PICTURE}, extra="picture docs/a.png sha256:" + "0" * 64 + "\n")
        commit(repo, "A line outside the evidence folders")

    for change, what in ((new_picture, "a new picture under tests/*/evidence/"),
                         (by_bytes, "a picture known by its bytes alone"),
                         (changed, "a listed picture whose content changed"),
                         (entry, "an entry for a picture the recorded commit does not have"),
                         (grows, "a list that grows back"),
                         (missing, "a tree that holds the check but not the freeze file"),
                         (stranger, "a recorded commit that is no ancestor"),
                         (unreadable, "a freeze line it cannot read")):
        picture_case(change.__name__, change, what)
    repo, base = frozen_repo("text-named-picture")
    by_name(repo, base)
    status, out, err = check(repo)
    expect(f"a text file named as a picture is judged as text: it passes (exit {status}: {out}{err})", status == 0)
    picture_case("passing", passing, "a picture written and removed after the recorded commit")
    picture_case("passing-history", passing, "under --history, a picture written and removed after the recorded commit",
                 "--history", "main")
    repo = new_repo("freeze-first-entry")  # the list's first version names a picture made after the commit it records
    (repo / "tools").mkdir()
    (repo / "tools/publish-check.py").write_text("# a stand-in: the tree holds the check\n")
    commit(repo, "Base without pictures")
    base = rev(repo, "HEAD")
    (repo / (ev + "g.png")).parent.mkdir(parents=True)
    (repo / (ev + "g.png")).write_bytes(PICTURE + b"g")
    write_freeze(repo, base, {ev + "g.png": PICTURE + b"g"})
    commit(repo, "The freeze, listing a picture of its own")
    status, out, err = check(repo)
    expect(f"a first list that names a picture the recorded commit does not have is refused (exit {status}: {out})",
           status == 1 and "names no picture of the recorded commit" in out)
    repo, base = frozen_repo("shrinks")
    (repo / (ev + "a.png")).unlink()
    write_freeze(repo, base, {})
    commit(repo, "The picture leaves, its line too")
    status, out, err = check(repo)
    expect(f"the list may shrink with its picture (exit {status}: {out}{err})", status == 0)


def round2_cases():
    """The review's findings of round 2, each a case that fails on the code before its fix."""
    ev = "tests/way-x/evidence/"
    home = SLASH + "ho" + "me" + SLASH + "someone"

    def fails(label, status, out, err, *needles):
        expect(f"{label} (exit {status}: {out[-400:]}{err[-300:]})",
               status == 1 and "Traceback" not in err and all(n in out for n in needles))

    # 1. A credential in a message after the recorded commit is never printed whole.
    repo, base = frozen_repo("r2-secret")
    (repo / "b.txt").write_text("b\n")
    commit(repo, "Configure with key=" + KEY_ID)
    status, out, err = check(repo)
    fails("a credential in a message after the recorded commit is a freeze finding", status, out, err, "freeze commit:")
    expect("and the credential is printed only abbreviated", KEY_ID[6:] not in out + err)

    # 2. The picture lines only shrink, through a merge and across a removal of the file.
    repo, base = frozen_repo("r2-merge-side")
    git(repo, "branch", "side")
    (repo / (ev + "a.png")).unlink()
    write_freeze(repo, base, {})
    commit(repo, "Main: the picture leaves, its line too")
    git(repo, "merge", "-q", "--no-commit", "--no-ff", "-s", "ours", "side")
    git(repo, "checkout", "side", "--", "tools/publish-freeze.txt", ev + "a.png")
    commit(repo, "Merge side, keeping its longer list")
    status, out, err = check(repo)
    fails("a merge that brings back the longer list of its second parent", status, out, err, "picture lines grew")
    repo, base = frozen_repo("r2-merge-first")
    git(repo, "checkout", "-q", "-b", "side")
    (repo / (ev + "a.png")).unlink()
    write_freeze(repo, base, {})
    commit(repo, "Side: the picture leaves")
    (repo / (ev + "a.png")).write_bytes(PICTURE)
    write_freeze(repo, base, {ev + "a.png": PICTURE})
    commit(repo, "Side: and comes back")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-s", "ours", "-m", "Merge side, keeping main", "side")
    status, out, err = check(repo)
    fails("a side branch that shrinks and grows again before a merge that keeps the first parent",
          status, out, err, "picture lines grew")
    repo, base = frozen_repo("r2-merge-second")  # only the second parent shows the growth
    git(repo, "checkout", "-q", "-b", "side")
    git(repo, "checkout", "-q", "main")
    (repo / (ev + "a.png")).unlink()
    write_freeze(repo, base, {})
    commit(repo, "Main: the picture leaves, its line too")
    git(repo, "checkout", "-q", "side")
    git(repo, "merge", "-q", "--no-ff", "-s", "ours", "-m", "Merge main into side, keeping side's list", "main")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--ff-only", "side")
    status, out, err = check(repo)
    fails("a merge whose first parent holds the longer list and whose second parent shrank it",
          status, out, err, "picture lines grew")
    for label, again in (("r2-readd-longer", {ev + "a.png": PICTURE, ev + "z.png": PICTURE + b"z"}),
                         ("r2-readd-shorter", {})):
        repo, base = frozen_repo(label)
        if len(again) == 2:  # a second picture of the recorded commit, listed again after it left
            repo = new_repo("freeze-" + label)
            (repo / "tools").mkdir()
            (repo / "tools/publish-check.py").write_text("# a stand-in\n")
            (repo / "tests/way-x/evidence").mkdir(parents=True)
            for path, data in again.items():
                (repo / path).write_bytes(data)
            commit(repo, "Base")
            base = rev(repo, "HEAD")
            write_freeze(repo, base, again)
            commit(repo, "Freeze")
            (repo / (ev + "z.png")).unlink()
            write_freeze(repo, base, {ev + "a.png": PICTURE})
            commit(repo, "One picture leaves")
        (repo / "tools/publish-freeze.txt").unlink()
        commit(repo, "Without the list")
        for path, data in again.items():
            (repo / path).write_bytes(data)
        write_freeze(repo, base, again)
        commit(repo, "The list again")
        status, out, err = check(repo)
        fails(f"the list removed and added again ({label[3:]})", status, out, err, "publish-freeze.txt is removed")
    repo, base = frozen_repo("r2-moved")
    write_freeze(repo, rev(repo, "HEAD"), {ev + "a.png": PICTURE})
    commit(repo, "The recorded commit moves forward")
    status, out, err = check(repo)
    fails("a recorded commit that moves", status, out, err, "recorded commit moved")

    # 3. The picture rule fails closed.
    repo, base = frozen_repo("r2-large")
    (repo / (ev + "big.png")).write_bytes(PICTURE + bytes(5000))
    commit(repo, "A large picture")
    (repo / (ev + "big.png")).unlink()
    commit(repo, "And gone")
    status, out, err = check(repo, "--scan-limit", "2000")
    fails("a picture above the scan limit written after the recorded commit", status, out, err, "cannot read whole")
    repo, base = frozen_repo("r2-missing")
    (repo / (ev + "lost.png")).write_bytes(PICTURE + b"lost")
    commit(repo, "A picture whose object goes missing")
    lost = rev(repo, "HEAD:" + ev + "lost.png")
    (repo / (ev + "lost.png")).unlink()
    commit(repo, "And gone")
    (repo / ".git/objects" / lost[:2] / lost[2:]).unlink()
    status, out, err = check(repo)
    fails("a picture whose object is missing", status, out, err, "cannot read whole")
    repo, base = frozen_repo("r2-gitlink")
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},{ev}sub")
    git(repo, "commit", "-q", "-m", "A link to another repository")
    status, out, err = check(repo)
    fails("a link to another repository under tests/*/evidence/", status, out, err, "a link to another repository")

    # The cleared record: how a new picture comes in.
    def cleared_case(label, setup):
        repo, base = frozen_repo("r2-" + label)
        setup(repo, base)
        return check(repo)

    def new_shot(repo, base):
        (repo / (ev + "debian-01.png")).write_bytes(PICTURE + b"debian")
        write_freeze(repo, base, {ev + "a.png": PICTURE}, cleared={ev + "debian-01.png": PICTURE + b"debian"})
        commit(repo, "A screenshot of the new build, cleared")
    status, out, err = cleared_case("cleared-ok", new_shot)
    expect(f"a new picture at a new path with its cleared line passes (exit {status}: {out}{err})", status == 0)

    def renamed(repo, base):
        (repo / (ev + "a.png")).rename(repo / (ev + "renamed.png"))
        write_freeze(repo, base, {}, cleared={ev + "renamed.png": PICTURE})
        commit(repo, "An old picture under a new name")
    status, out, err = cleared_case("cleared-old-content", renamed)
    fails("a cleared line for the content of a picture of the recorded commit", status, out, err,
          "names the content of a picture of the recorded commit")

    def elsewhere(repo, base):
        (repo / "brand").mkdir()
        (repo / "brand/logo.png").write_bytes(PICTURE + b"logo")
        commit(repo, "A logo")
        (repo / (ev + "logo.png")).write_bytes(PICTURE + b"logo")
        write_freeze(repo, base, {ev + "a.png": PICTURE},
                     cleared={ev + "logo.png": PICTURE + b"logo", "brand/logo.png": PICTURE + b"logo"})
        commit(repo, "The logo as evidence")
    status, out, err = cleared_case("cleared-after-since", elsewhere)
    expect(f"a cleared picture whose content entered after the recorded commit passes (exit {status}: {out}{err})",
           status == 0)
    repo = new_repo("freeze-r2-cleared-anywhere")  # a picture of the recorded commit outside the evidence folders
    (repo / "tools").mkdir()
    (repo / "tools/publish-check.py").write_text("# a stand-in\n")
    (repo / "brand").mkdir()
    (repo / "brand/logo.png").write_bytes(PICTURE + b"logo")
    commit(repo, "Base with a logo")
    base = rev(repo, "HEAD")
    (repo / (ev + "logo.png")).parent.mkdir(parents=True)
    (repo / (ev + "logo.png")).write_bytes(PICTURE + b"logo")
    write_freeze(repo, base, {}, cleared={ev + "logo.png": PICTURE + b"logo"})
    commit(repo, "The logo as evidence")
    status, out, err = check(repo)
    fails("a cleared line for the content of any picture of the recorded commit's tree", status, out, err,
          "names the content of a picture of the recorded commit")

    def same_path(repo, base):
        (repo / (ev + "a.png")).write_bytes(PICTURE + b"retaken")
        write_freeze(repo, base, {}, cleared={ev + "a.png": PICTURE + b"retaken"})
        commit(repo, "A new shot at an old path")
    status, out, err = cleared_case("cleared-old-path", same_path)
    fails("a cleared line at a path that held a picture of the recorded commit", status, out, err,
          "names a path that held a picture of the recorded commit")

    def ahead(repo, base):
        write_freeze(repo, base, {ev + "a.png": PICTURE}, cleared={ev + "later.png": PICTURE + b"later"})
        commit(repo, "A line booked ahead")
    status, out, err = cleared_case("cleared-ahead", ahead)
    fails("a cleared line that names no file", status, out, err, "names no file that is not text")

    def passing(repo, base):
        (repo / (ev + "brief.png")).write_bytes(PICTURE + b"brief")
        write_freeze(repo, base, {ev + "a.png": PICTURE}, cleared={ev + "brief.png": PICTURE + b"brief"})
        commit(repo, "A cleared picture")
        (repo / (ev + "brief.png")).unlink()
        commit(repo, "And gone, its line kept for the history")
    status, out, err = cleared_case("cleared-past", passing)
    expect(f"a cleared line for a picture written after the recorded commit and removed again passes "
           f"(exit {status}: {out}{err})", status == 0)

    def no_reason(repo, base):
        (repo / (ev + "n.png")).write_bytes(PICTURE + b"n")
        write_freeze(repo, base, {ev + "a.png": PICTURE},
                     extra=f"cleared {ev}n.png sha256:{hashlib.sha256(PICTURE + b'n').hexdigest()} | short\n")
        commit(repo, "A cleared line without its reason")
    status, out, err = cleared_case("cleared-no-reason", no_reason)
    fails("a cleared line without a reason of four words", status, out, err, "freeze tools/publish-freeze.txt:0: line")

    def both(repo, base):
        write_freeze(repo, base, {ev + "a.png": PICTURE}, cleared={ev + "a.png": PICTURE})
        commit(repo, "Both kinds for one path")
    status, out, err = cleared_case("cleared-both", both)
    fails("a path with a picture line and a cleared line", status, out, err, "has a picture line and a cleared line")

    # 4. The tree's run-name rules are judged as the export judges them.
    for label, line, what in (
            ("r2-rule-empty", "run-name-ok | messages |  | - | a rule that explains every word\n", "an empty match"),
            ("r2-rule-regex", "run-shape-ok | messages | 20[0-9 | - | an unclosed set of a test\n", "not a regular expression")):
        repo, base = frozen_repo(label, rules=line)
        (repo / "b.txt").write_text("b\n")
        commit(repo, "Build b1 (run-" + "2026" + "0102-030405) passed")
        status, out, err = check(repo)
        fails(f"a run-name rule of the tree the export would refuse ({what})", status, out, err,
              "freeze tools/sanitize-rules.txt:0: ", "a date-time run name")

    # 8. A shallow repository fails closed; a run name and a path on one line show one line number.
    repo, base = frozen_repo("r2-shallow")
    for n in range(3):
        (repo / "b.txt").write_text(f"{n}\n")
        commit(repo, f"Step {n}")
    shallow = SCRATCH / "freeze-r2-shallow-clone"
    subprocess.run(["git", "clone", "-q", "--depth", "5", "file://" + str(repo), str(shallow)], check=True,
                   capture_output=True, env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull))
    status, out, err = check(shallow)
    fails("a shallow clone that holds the recorded commit", status, out, err, "a shallow repository")
    repo, base = frozen_repo("r2-line")
    (repo / "b.txt").write_text("b\n")
    commit(repo, "Subject\n\nBody\nNotes in " + home + " of run-" + "2026" + "0102-030405\n")
    status, out, err = check(repo)
    lines = {l.split(": ", 1)[0].rsplit(":", 1)[1] for l in out.splitlines() if l.startswith("freeze commit:")}
    expect(f"a run name and a home path on one message line show the same line ({out})", status == 1 and len(lines) == 1)

    # 7. A series mail starts at the file's start or after an empty line, and has a Subject: header.
    domain = "signoff" + ".test"
    address = "ada.example" + AT + domain
    line = f"Signed-off-by: Ada Example <{address}>"
    start = "From " + "0123456789abcdef" * 2 + "01234567 Mon Sep 17 00:00:00 2001\n"
    headers = "From: A Writer <noreply" + AT + "example.org>\nDate: Fri, 20 Nov 2026 15:10:58 +0000\n"
    hunk = "---\n a.c | 1 +\n\ndiff --git a/a.c b/a.c\n"
    patch = "kernel/series/0001-a.patch"
    for label, text, what in (
            ("glued", "notes\n" + start + headers + "Subject: [PATCH] a\n\nWhy.\n\n" + line + "\n" + hunk,
             "a From line that follows another line"),
            ("nosubject", start + headers + "\nWhy.\n\n" + line + "\n" + hunk, "a mail without its Subject: header"),
            ("diffstat", start + headers + "Subject: [PATCH] a\n\nWhy.\n---\n" + line + "\n a.c | 1 +\n",
             "a sign-off line after the --- line")):
        repo = new_repo("r2-series-" + label)
        (repo / "kernel/series").mkdir(parents=True)
        (repo / patch).write_text(text)
        commit(repo)
        status, out, err = check(repo, "--mailbox-domain", domain)
        fails(f"{what} admits nothing", status, out, err, f"email {patch}:")
    repo = new_repo("r2-series-shared")
    (repo / "kernel/series").mkdir(parents=True)
    (repo / "docs").mkdir()
    text = start + headers + "Subject: [PATCH] a\n\nWhy.\n\n" + line + "\n" + hunk
    (repo / patch).write_text(text)
    (repo / "docs/0001-a.patch").write_text(text)
    commit(repo)
    status, out, err = check(repo, "--mailbox-domain", domain)
    fails("one blob at a series path and at another path: found at the other path only", status, out, err,
          "email docs/0001-a.patch:")
    expect("and admitted at the series path", f"email {patch}:" not in out and "1 sign-off addresses admitted" in err)


def bmp():
    """A valid picture of one pixel in the BMP format: no suffix or short magic list names it."""
    pixels = b"\x00\x00\xff\x00"
    info = (40).to_bytes(4, "little") + (1).to_bytes(4, "little") + (1).to_bytes(4, "little") \
        + (1).to_bytes(2, "little") + (24).to_bytes(2, "little") + bytes(4) + len(pixels).to_bytes(4, "little") \
        + bytes(16)
    head = b"BM" + (14 + len(info) + len(pixels)).to_bytes(4, "little") + bytes(4) + (14 + len(info)).to_bytes(4, "little")
    return head + info + pixels


def round3_cases():
    """The second review's findings, each a case that fails on the code before its fix."""
    ev = "tests/way-x/evidence/"

    def fails(label, status, out, err, *needles):
        expect(f"{label} (exit {status}: {out[-400:]}{err[-300:]})",
               status == 1 and "Traceback" not in err and all(n in out for n in needles))

    # 1. Redaction by content: whatever the class, on both streams.
    repo, base = frozen_repo("r3-overlap")
    (repo / "b.txt").write_text("b\n")
    commit(repo, "Copied to " + SLASH + "mn" + "t" + SLASH + KEY_ID + SLASH + "x")
    status, out, err = check(repo)
    fails("a credential inside a path in a message after the recorded commit is a finding", status, out, err, "freeze commit:")
    expect(f"and it is in neither output stream ({out}{err})", KEY_ID[6:] not in out + err)
    secret = "s3cr3t" + "VALUEx9"
    repo = new_repo("r3-file-overlap")
    (repo / "f.cfg").write_text("token='" + SLASH + "ho" + "me" + SLASH + secret + "'\n")
    commit(repo)
    status, out, err = check(repo)
    expect(f"a home path that lies inside a credential is a finding (exit {status})", status == 1 and "home-path f.cfg:1:" in out)
    expect(f"and the secret is in neither output stream ({out}{err})", secret[3:] not in out + err)
    repo, base = frozen_repo("r3-runname-secret")
    (repo / "b.txt").write_text("b\n")
    commit(repo, "Set token='run-" + "2026" + "0102-030405'")
    status, out, err = check(repo)
    fails("a run name inside a credential in a message is a finding", status, out, err, "a date-time run name")
    expect(f"and is printed masked ({out})", "0102-030405" not in out + err)
    repo = new_repo("r3-stream")
    (repo / "a.txt").write_text("a\n")
    commit(repo)
    status, out, err = check(repo, "--rev", "token='" + secret + "'")
    expect(f"a credential in a line written to the error stream is abbreviated (exit {status}: {err})",
           status == 2 and secret[3:] not in out + err)

    # 2. The recorded pictures are followed by their object, at any path.
    def moved_folder(repo, base):
        (repo / "tests/way-x/evidence").rename(repo / "tests/way-x/old-shots")
        write_freeze(repo, base, {})
        commit(repo, "The evidence folder renamed, its lines removed")

    def copied(repo, base):
        (repo / "docs").mkdir()
        (repo / "docs/a.png").write_bytes(PICTURE)
        commit(repo, "A copy of a recorded picture")

    def line_gone(repo, base):
        write_freeze(repo, base, {})
        commit(repo, "The line removed, the picture kept")

    def other_folder(repo, base):
        (repo / "tests/way-y/evidence").mkdir(parents=True)
        (repo / (ev + "a.png")).rename(repo / "tests/way-y/evidence/a.png")
        commit(repo, "A recorded picture moved to another evidence folder, its line kept")
    for change, what in ((moved_folder, "a recorded picture whose folder was renamed and its line removed"),
                         (copied, "a copy of a recorded picture outside the evidence folders"),
                         (line_gone, "a recorded picture kept at its path without its line"),
                         (other_folder, "a recorded picture moved to another evidence folder")):
        repo, base = frozen_repo("r3-" + change.__name__)
        change(repo, base)
        status, out, err = check(repo)
        fails(what, status, out, err, "one of the recorded pictures")

    # 3. Default deny for what is not text, anywhere, decided by content.
    def deny(label, files, what, *mode, cleared=None, ok=False):
        repo, base = frozen_repo("r3-" + label)
        for path, data in files.items():
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_bytes(data)
        if cleared:
            write_freeze(repo, base, {ev + "a.png": PICTURE}, cleared=cleared)
        commit(repo, "Files after the recorded commit")
        status, out, err = check(repo, *mode)
        if ok:
            expect(f"{what} passes (exit {status}: {out}{err})", status == 0)
        else:
            fails(what, status, out, err, "freeze ")
    deny("bmp-evidence", {ev + "pixel.dat": bmp()}, "a valid BMP with an odd suffix under an evidence folder")
    deny("bmp-docs", {"docs/pixel.dat": bmp()}, "a valid BMP with an odd suffix outside the evidence folders")
    deny("latin1", {"docs/notes.txt": b"caf\xe9\n"}, "text that is not valid UTF-8 (no NUL byte)")
    deny("large-text", {"docs/big.txt": b"x" * 5000 + b"\n"}, "a text file above the scan limit (fails closed)",
         "--scan-limit", "4000")
    deny("empty", {"docs/empty": b""}, "an empty file (text)", ok=True)
    deny("utf8", {"docs/word.txt": "na\u00efve caf\u00e9\n".encode()}, "UTF-8 text with letters beyond ASCII", ok=True)
    deny("cleared-font", {"fonts/x.bin": b"\0font\0"}, "a file that is not text, outside the evidence folders, with its cleared line",
         cleared={"fonts/x.bin": b"\0font\0"}, ok=True)
    # A merge of a branch that left before the recorded commit: its diff lists the recorded
    # commit's own files again; they are not new.
    repo = new_repo("freeze-r3-old-side")
    (repo / "tools").mkdir()
    (repo / "tools/publish-check.py").write_text("# a stand-in\n")
    commit(repo, "Start")
    git(repo, "branch", "side")
    (repo / "data.bin").write_bytes(b"\0data\0")
    commit(repo, "A file that is not text, before the recorded commit")
    base = rev(repo, "HEAD")
    write_freeze(repo, base, {})
    commit(repo, "Freeze")
    git(repo, "checkout", "-q", "side")
    (repo / "side.txt").write_text("side\n")
    commit(repo, "Side work")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "Merge side", "side")
    status, out, err = check(repo)
    expect(f"a merge whose diff lists a file of the recorded commit again passes (exit {status}: {out}{err})", status == 0)

    # A finding's text is redacted before it is cut to its printed length: a credential that
    # straddles the cut is not printed in part.
    long_path = "docs/" + "d" * 78 + "/" + KEY_ID + ".bin"
    repo, base = frozen_repo("r3-cut")
    write_freeze(repo, base, {ev + "a.png": PICTURE}, cleared={long_path: b"\0x"})
    commit(repo, "A cleared line booked ahead, at a long path")
    status, out, err = check(repo)
    fails("a cleared line booked ahead at a long path is a freeze finding", status, out, err,
          "freeze tools/publish-freeze.txt:0: the cleared line for docs/")
    expect(f"and the credential in its path is not printed in part ({out})", KEY_ID[6:12] not in out + err)

    # Every line leaves through the one redaction, the notes on the error stream too.
    repo = new_repo("r3-note")
    (repo / "a.txt").write_text("a\n")
    commit(repo)
    (repo.parent / "r3-note-allow-history.txt").write_text(
        f"home-path | a.txt | sha256:{'0' * 64} | blob:{'1' * 40} | an entry that allows nothing here\n")
    status, out, err = check(repo, "--history", "main")
    expect(f"an unused history entry is a note on the error stream (exit {status}: {err})",
           status == 0 and "allows nothing in this history" in err and "Traceback" not in err)

    # 4. A second mail of a series file only where the first one ended.
    domain = "signoff" + ".test"
    address = "ada.example" + AT + domain
    line = f"Signed-off-by: Ada Example <{address}>"
    start = "From " + "0123456789abcdef" * 2 + "01234567 Mon Sep 17 00:00:00 2001\n"
    headers = "From: A Writer <noreply" + AT + "example.org>\nDate: Fri, 20 Nov 2026 15:10:58 +0000\n"
    patch = "kernel/series/0001-a.patch"
    nested = (start + headers + "Subject: [PATCH] a\n\nWhy.\n---\n a.c | 1 +\n\n"
              + start + headers + "Subject: [PATCH] b\n\nWhy.\n\n" + line + "\n---\n")
    repo = new_repo("r3-series-nested")
    (repo / "kernel/series").mkdir(parents=True)
    (repo / patch).write_text(nested)
    commit(repo)
    status, out, err = check(repo, "--mailbox-domain", domain)
    fails("a mail-shaped block inside the first mail's patch area admits nothing", status, out, err, f"email {patch}:")


FORCED_TRACE = """import argparse, runpy, sys
TOKEN = sys.argv[1]
def boom(self, *args, **kwargs):
    raise RuntimeError("planted " + TOKEN)
argparse.ArgumentParser.parse_args = boom
tool = sys.argv[2]
sys.argv = [tool]
runpy.run_path(tool, run_name="__main__")
"""


def forced_trace(tool, token):
    """An uncaught error inside a tool run as a program, after its own start: its trace names
    the token. (stdout, stderr)."""
    run = subprocess.run([sys.executable, "-B", "-c", FORCED_TRACE, token, str(tool)], capture_output=True, text=True)
    return run.stdout, run.stderr


def round4_cases():
    """The third review's findings, each a case that fails on the code before its fix."""
    ev = "tests/way-x/evidence/"

    def fails(label, status, out, err, *needles):
        expect(f"{label} (exit {status}: {out[-400:]}{err[-300:]})",
               status == 1 and "Traceback" not in err and all(n in out for n in needles))

    # 1. The streams themselves are masked: the argument parser, an uncaught error's trace.
    run = subprocess.run([sys.executable, "-B", str(CHECK), "--scan-limit", KEY_ID], capture_output=True, text=True)
    expect(f"a credential in an argument error is in neither stream (exit {run.returncode}: {run.stderr})",
           run.returncode == 2 and "--scan-limit" in run.stderr and KEY_ID[6:] not in run.stdout + run.stderr)
    folder = SCRATCH / ("allow-" + KEY_ID)
    folder.mkdir(parents=True)
    repo = new_repo("r4-trace")
    (repo / "a.txt").write_text("a\n")
    commit(repo)
    run = subprocess.run([sys.executable, "-B", str(CHECK), "--repo", str(repo), "--allow", str(folder)],
                         capture_output=True, text=True)
    expect(f"a credential in the trace of an uncaught error is in neither stream ({run.stderr[-300:]})",
           "Traceback" in run.stderr and KEY_ID[6:] not in run.stdout + run.stderr)
    out, err = forced_trace(CHECK, KEY_ID)
    expect(f"a forced uncaught error's trace is masked ({err[-200:]})",
           "RuntimeError: planted" in err and KEY_ID[6:] not in out + err)

    # The filter itself: a span written in two pieces is seen whole; what is left without a line
    # end is written, masked, when the program ends.
    code = ("import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('r', sys.argv[1])\n"
            "r = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(r)\n"
            "r.install()\n"
            "token = sys.argv[2]\n"
            "sys.stdout.write('key ' + token[:9]); sys.stdout.flush(); sys.stdout.write(token[9:] + ' end\\n')\n"
            "sys.stderr.write('last ' + token)\n")
    run = subprocess.run([sys.executable, "-B", "-c", code, str(ROOT / "tools/redact-streams.py"), KEY_ID],
                         capture_output=True, text=True)
    expect(f"a span written in two pieces, and a last line without its end, are masked ({run.stdout}{run.stderr})",
           run.stdout == "key " + KEY_ID[:6] + "... end\n" and run.stderr == "last " + KEY_ID[:6] + "...")

    # 2. Names are judged like content: a harmless file whose name alone holds the span.
    for label, name, cls in (("credential", "docs/" + KEY_ID + ".txt", "credential"),
                             ("runname", "logs/run-" + "2026" + "0102-030405" + ".txt", "run-name"),
                             ("address", "docs/" + ADDRESS + ".txt", "email")):
        repo = new_repo("r4-name-" + label)
        (repo / name).parent.mkdir(parents=True)
        (repo / name).write_text("harmless\n")
        commit(repo)
        status, out, err = check(repo)
        fails(f"a name that holds a {label} is a finding", status, out, err, f"{cls} name:")
        expect(f"and its span is printed masked ({out})", KEY_ID[6:] not in out + err and "jane.roe" not in out + err)
        (repo / name).unlink()
        commit(repo)
        status, out, err = check(repo, "--history", "main")
        fails(f"under --history, a past name that holds a {label} is a finding", status, out, err, f"{cls} name:")
    repo = new_repo("r4-name-secret")
    name = "docs/token='run-" + "2026" + "0102-030405'.txt"
    (repo / name).parent.mkdir(parents=True)
    (repo / name).write_text("harmless\n")
    commit(repo)
    status, out, err = check(repo)
    fails("a run name inside a credential in a name is a finding", status, out, err, "run-name name:")
    expect(f"and the run name is printed masked ({out})", "0102-030405" not in out + err)
    repo = new_repo("r4-name-allowed")
    name = "logs/run-" + "2026" + "0102-030405" + ".txt"
    (repo / name).parent.mkdir(parents=True)
    (repo / name).write_text("harmless\n")
    commit(repo)
    status, out, err = check(repo, allow_text=f"run-name | name:{name} | {'2026' + '0102-030405'} | a made-up run name of a test\n")
    expect(f"an entry naming name:<path> allows a name finding (exit {status}: {out}{err})", status == 0)

    # 3. A recorded file that is not text, deleted and written again on a straight line.
    def deleted_again(label, cleared):
        repo = new_repo("freeze-r4-" + label)
        (repo / "tools").mkdir()
        (repo / "tools/publish-check.py").write_text("# a stand-in\n")
        (repo / "data.bin").write_bytes(b"\0data\0")
        commit(repo, "Base with a file that is not text")
        base = rev(repo, "HEAD")
        write_freeze(repo, base, {})
        commit(repo, "Freeze")
        (repo / "data.bin").unlink()
        commit(repo, "The file leaves")
        (repo / "data.bin").write_bytes(b"\0data\0")
        if cleared:
            write_freeze(repo, base, {}, cleared={"data.bin": b"\0data\0"})
        commit(repo, "And is written again")
        return check(repo)
    status, out, err = deleted_again("readd", False)
    fails("a recorded file that is not text, deleted and written again, without its line", status, out, err,
          "a file that is not text")
    status, out, err = deleted_again("readd-cleared", True)
    expect(f"with its cleared line it passes, the line not stale (exit {status}: {out}{err})", status == 0)
    repo, base = frozen_repo("r4-picture-again")
    (repo / (ev + "a.png")).unlink()
    commit(repo, "The recorded picture leaves, its line kept")
    (repo / (ev + "a.png")).write_bytes(PICTURE)
    commit(repo, "And comes back at its path")
    status, out, err = check(repo)
    expect(f"a recorded picture back at its path with its picture line passes (exit {status}: {out}{err})", status == 0)

    # 4. Two names that read as one text never share one cleared line.
    repo, base = frozen_repo("r4-names-collide")
    for raw in (b"x\xff.bin", b"x\xfe.bin"):
        with open(os.path.join(os.fsencode(str(repo)), raw), "wb") as handle:
            handle.write(b"\0same\0")
    write_freeze(repo, base, {ev + "a.png": PICTURE}, cleared={"x\ufffd.bin": b"\0same\0"})
    commit(repo, "Two files whose names are not UTF-8")
    status, out, err = check(repo)
    fails("two names that are not valid UTF-8 and one cleared line", status, out, err, "not valid UTF-8")


FILTER_PROBE = """import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("r", sys.argv[1])
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
r.install()
stream = sys.stdout if sys.argv[2] == "out" else sys.stderr
for piece in json.loads(sys.argv[3]):
    stream.write(piece)
"""


def through_filter(stream, *pieces):
    """What the installed filter lets out of one stream for these writes, in this order."""
    import json
    run = subprocess.run([sys.executable, "-B", "-c", FILTER_PROBE, str(ROOT / "tools/redact-streams.py"), stream,
                          json.dumps(pieces)], capture_output=True, text=True)
    return run.stdout if stream == "out" else run.stderr


def round5_cases():
    """The fourth review's findings, each a case that fails on the code before its fix."""
    value = "'" + "s3cr3t" + "VALUEx9" + "'"
    hidden = value[4:-1]
    # 1. A credential whose shape spans two lines: a label, then its quoted value below it.
    for stream in ("out", "err"):
        got = through_filter(stream, "token:\n", "  " + value + "\n")
        expect(f"std{stream}: a label and its value on the next line, in two writes, are masked ({got!r})",
               hidden not in got and got.startswith("token:..."))
        got = through_filter(stream, "token:\n  " + value + "\n")
        expect(f"std{stream}: the same two lines in one write are masked ({got!r})", hidden not in got)
        got = through_filter(stream, "Authorization:\n", "Bearer " + "abcdefghij" * 3 + "\n")
        expect(f"std{stream}: an Authorization label and its value below it are masked ({got!r})",
               "abcdefghij" not in got)
        got = through_filter(stream, "the token\n", "is described below\n")
        expect(f"std{stream}: a label followed by other text is released as it is ({got!r})",
               got == "the token\nis described below\n")
        got = through_filter(stream, "start\n", "token =\n")
        expect(f"std{stream}: a label never followed by a value is released, unchanged, when the stream ends "
               f"({got!r})", got == "start\ntoken =\n")
        got = through_filter(stream, "token =\n", *(["\n"] * 5000), value + "\n")
        expect(f"std{stream}: a carry that reaches its bound is withheld whole and the value below it masked "
               f"({got[:80]!r})", hidden not in got and got.startswith("[withheld: a possible credential across lines]"))

    # 2. A filter that cannot be loaded: one fixed line, no path, no error text, status 2.
    line = "publish-check: its modules or its output filter could not be loaded; it stops here\n"
    for label, content in (("missing", None), ("broken", "this is not ( python\n"), ("empty", "")):
        folder = SCRATCH / f"bootstrap-{label}-{KEY_ID}"
        folder.mkdir(parents=True)
        shutil.copy(CHECK, folder / "publish-check.py")
        if content is not None:
            (folder / "redact-streams.py").write_text(content)
        run = subprocess.run([sys.executable, "-B", str(folder / "publish-check.py"), "--repo", str(folder)],
                             capture_output=True, text=True)
        expect(f"a filter that is {label}: one fixed line and status 2 (exit {run.returncode}: {run.stderr[-300:]!r})",
               run.returncode == 2 and run.stdout == "" and run.stderr == line)

    # 3. Names are read as the exact bytes git holds: a deleted name that ends in a line end
    # beside its otherwise identical live name is a name of its own.
    repo = new_repo("r5-names-exact")
    live = b"docs/" + KEY_ID.encode() + b".txt"
    root = os.fsencode(str(repo))
    os.makedirs(os.path.join(root, b"docs"))
    for raw in (live, live + b"\n"):
        with open(os.path.join(root, raw), "wb") as handle:
            handle.write(b"harmless\n")
    commit(repo, "Two names")
    os.unlink(os.path.join(root, live + b"\n"))
    commit(repo, "One of them leaves")
    entry = f"credential | name:docs/{KEY_ID}.txt | {KEY_ID} | a made-up key in the name of a test file\n"
    status, out, err = check(repo, "--history", "main", allow_text=entry)
    expect(f"under --history the deleted name with its line end is judged as its own name, printed as \\x0a "
           f"(exit {status}: {out}{err})", status == 1 and "credential name:" in out and "\\x0a" in out)
    repo = new_repo("r5-names-backslash")
    root = os.fsencode(str(repo))
    os.makedirs(os.path.join(root, b"docs"))
    literal = b"docs/" + KEY_ID.encode() + b"\\x0a.txt"  # a backslash, an x, a zero, an a
    for raw in (literal, b"docs/" + KEY_ID.encode() + b"\n.txt"):
        with open(os.path.join(root, raw), "wb") as handle:
            handle.write(b"harmless\n")
    commit(repo, "A backslash in one name, a line end in the other")
    entry = f"credential | name:docs/{KEY_ID}\\\\x0a.txt | {KEY_ID} | a made-up key in the name of a test file\n"
    status, out, err = check(repo, allow_text=entry)
    expect(f"a name with a backslash and one with a line end are two labels: one entry allows one "
           f"(exit {status}: {out}{err})", status == 1 and out.count("credential name:") == 1)


TOOLS = ("publish-check.py", "publish-check.sh", "sanitize-export.py", "sanitize-verify.py", "sanitize-dryrun.py",
         "redact-streams.py", "machine-names.py")
SHADOW = "token = '" + "s3cr3t" + "SHADOWx9'  (\n"  # a credential-shaped text on a line that is no Python


def shadowed(name, *, filter_text=None, root_shadow=False):
    """A scratch repository that tracks the publication tools and, beside them, a module named
    for one the tools import (argparse) and one the filter imports (re), each a syntax error on
    a line holding a credential-shaped text; with root_shadow, argparse.py at its root too."""
    repo = new_repo(name)
    (repo / "tools").mkdir()
    for tool in TOOLS:
        shutil.copy(ROOT / "tools" / tool, repo / "tools" / tool)
    (repo / "tools/publish-allow.txt").write_text("# nothing allowed\n")
    for module in ("argparse", "re"):
        (repo / "tools" / (module + ".py")).write_text(SHADOW)
    if root_shadow:
        (repo / "argparse.py").write_text(SHADOW)
    if filter_text is not None:
        (repo / "tools/redact-streams.py").write_text(filter_text)
    commit(repo, "Tools, and two tracked files named for standard modules")
    return repo


def round6_cases():
    """The fifth review's findings, each a case that fails on the code before its fix."""
    hidden = "SHADOWx9"

    # 1. Until the filter is installed, nothing is imported from the repository.
    repo = shadowed("r6-shadow")
    tool = repo / "tools/publish-check.py"
    starts = (("by its path", [sys.executable, "-B", str(tool), "--repo", str(repo)], None),
              ("from another folder, by a relative path", [sys.executable, "-B", "../" + repo.name + "/tools/publish-check.py",
                                                         "--repo", str(repo)], SCRATCH / "elsewhere"),
              ("through its shell wrapper", ["sh", str(repo / "tools/publish-check.sh"), "--repo", str(repo)], None),
              ("with the interpreter's safe-path switch", [sys.executable, "-B", "-P", str(tool), "--repo", str(repo)], None))
    (SCRATCH / "elsewhere").mkdir(exist_ok=True)
    for label, command, cwd in starts:
        run = subprocess.run(command, capture_output=True, text=True, cwd=cwd)
        expect(f"started {label}, the check reads no tracked file as a module and does its work "
               f"(exit {run.returncode}: {run.stdout[-200:]}{run.stderr[-300:]})",
               run.returncode == 1 and "credential tools/argparse.py:1:" in run.stdout
               and "SyntaxError" not in run.stderr and hidden not in run.stdout + run.stderr)
    repo = shadowed("r6-shadow-root", root_shadow=True)
    code = "import runpy, sys; sys.argv = [sys.argv[1], '--repo', '.']; runpy.run_path(sys.argv[0], run_name='__main__')"
    run = subprocess.run([sys.executable, "-B", "-c", code, "tools/publish-check.py"], capture_output=True, text=True, cwd=repo)
    expect(f"run from the repository's root with the empty entry on the path, no tracked file is read as a module "
           f"(exit {run.returncode}: {run.stderr[-300:]})",
           run.returncode == 1 and "SyntaxError" not in run.stderr and hidden not in run.stdout + run.stderr)

    # 3. A filter that loads but cannot be used: one fixed line and status 2.
    line = "publish-check: its modules or its output filter could not be loaded; it stops here\n"
    base = ("import re\nCREDENTIAL = re.compile(r\"token\\s*=\\s*'[^']+'\")\n"
            "def mask(text):\n    return CREDENTIAL.sub('token=...', text)\n")
    for label, text in (("no install", base + "install = None\n"),
                        ("an install that fails", base + "def install(*streams):\n    raise RuntimeError('" + KEY_ID + "')\n"),
                        ("an install that breaks the stream, then fails",
                         base + "def install(*streams):\n    import sys\n    sys.stderr = None\n    raise RuntimeError('" + KEY_ID + "')\n"),
                        ("a pattern that is no pattern", "CREDENTIAL = 'x'\ndef mask(text):\n    return text\ndef install(*streams):\n    pass\n"),
                        ("a mask that masks nothing", "import re\nCREDENTIAL = re.compile(r\"token\\s*=\\s*'[^']+'\")\n"
                         "def mask(text):\n    return text\ndef install(*streams):\n    pass\n")):
        repo = shadowed("r6-unusable-" + label.replace(" ", "-").replace(",", ""), filter_text=text)
        run = subprocess.run([sys.executable, "-B", str(repo / "tools/publish-check.py"), "--repo", str(repo)],
                             capture_output=True, text=True)
        expect(f"a filter with {label}: one fixed line and status 2 (exit {run.returncode}: {run.stderr[-300:]!r})",
               run.returncode == 2 and run.stdout == "" and run.stderr == line)

    # 2. One reader of history paths, the exact one, through the label function.
    home = SLASH + "ho" + "me" + SLASH + "someone"
    repo = new_repo("r6-history-name")
    root = os.fsencode(str(repo))
    os.makedirs(os.path.join(root, b"docs"))
    with open(os.path.join(root, b"docs/f\n.txt"), "w") as handle:
        handle.write(f"notes in {home}/x\n")
    commit(repo, "A file whose name holds a line end")
    os.unlink(os.path.join(root, b"docs/f\n.txt"))
    (repo / "a.txt").write_text("a\n")
    commit(repo, "It leaves")
    status, out, err = check(repo, "--history", "main")
    lines = [l for l in out.splitlines() if l.startswith("home-path ")]
    expect(f"a deleted name that holds a line end: exactly one finding, under its label ({lines})",
           status == 1 and len(lines) == 1 and ":docs/f\\x0a.txt:1: " in lines[0])
    real = f"home-path | docs/f\\x0a.txt | {home} | a made-up home in a test file\n"
    status, out, err = check(repo, "--history", "main", allow_text=real)
    expect(f"an entry for the real path allows it (exit {status}: {out}{err})", status == 0)
    status, out, err = check(repo, "--history", "main", allow_text=f"home-path | docs/f | {home} | a prefix of the name, no path\n")
    expect(f"an entry for the prefix before the line end does not (exit {status}: {out})", status == 1)
    repo = new_repo("r6-merge-blob")
    (repo / "a.txt").write_text("a\n")
    commit(repo, "Start")
    git(repo, "checkout", "-q", "-b", "side")
    (repo / "s.txt").write_text("s\n")
    commit(repo, "Side")
    git(repo, "checkout", "-q", "main")
    (repo / "m.txt").write_text("m\n")
    commit(repo, "Main")
    git(repo, "merge", "-q", "--no-commit", "--no-ff", "side")
    (repo / "merged.txt").write_text(f"only the merge holds {home}/x\n")
    commit(repo, "Merge, with a file that only the merge adds")
    (repo / "merged.txt").unlink()
    commit(repo, "It leaves")
    status, out, err = check(repo, "--history", "main")
    expect(f"a blob that first appears in a merge is checked (exit {status}: {out})",
           status == 1 and ":merged.txt:1: " in out)
    repo = new_repo("r6-root-blob")
    (repo / "first.txt").write_text(f"the root holds {home}/x\n")
    commit(repo, "Root")
    (repo / "first.txt").unlink()
    (repo / "a.txt").write_text("a\n")
    commit(repo, "It leaves")
    allow = repo.parent / (repo.name + "-allow.txt")
    allow.write_text("# none\n")
    env = dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="log.showRoot", GIT_CONFIG_VALUE_0="false")
    run = subprocess.run([sys.executable, "-B", str(CHECK), "--repo", str(repo), "--allow", str(allow), "--history", "main"],
                         capture_output=True, text=True, env=env)
    expect(f"with log.showRoot set to false, the root commit's files are still read (exit {run.returncode}: {run.stdout})",
           run.returncode == 1 and ":first.txt:1: " in run.stdout)


def round7_cases():
    """RULE of tools/redact-streams.py: before the filter is installed a tool writes nothing to
    either stream, whatever is imported from wherever. An enumeration: 4 tools x 4 kinds of early
    output from TRACKED shadow files of a module the tools import (argparse) and one the filter
    imports (re), at the repository's root and beside the tools, x 9 ways to start a tool. In
    every cell the planted text is on neither stream; where no shadow is reached, or the shadow
    works after its output, the tool does its work (what was kept passes, masked); where a shadow
    breaks the tool, exactly the one fixed line and status 2 (imported as a module: the one fixed
    error)."""
    import argparse as real_argparse
    import json
    import re as real_re
    secret = "token = '" + "s3cr3t" + "GRIDx9'"
    hidden = "GRIDx9"
    real = {"argparse": (real_argparse.__file__, None),
            "re": (real_re.__file__, [os.path.dirname(real_re.__file__)])}

    def works(name):
        path, places = real[name]
        return ("import importlib.util as _u, sys as _s\n"
                f"_spec = _u.spec_from_file_location({name!r}, {path!r}, submodule_search_locations={places!r})\n"
                f"_m = _u.module_from_spec(_spec)\n_s.modules[{name!r}] = _m\n_spec.loader.exec_module(_m)\n")
    kinds = {
        "broken": lambda name: secret + "  (\n",
        "prints": lambda name: f"print({secret!r})\n" + works(name),
        "warning": lambda name: '_note = "token = \'s3cr3t' + "\\" + 'dGRIDx9\'"\n' + works(name),
        "raises": lambda name: f"print({secret!r})\nraise RuntimeError({secret!r})\n",
    }
    tools = ("publish-check", "sanitize-export", "sanitize-verify", "sanitize-dryrun")
    userbase = SCRATCH / "grid-userbase"
    site_dir = subprocess.run([sys.executable, "-c", "import site; print(site.getusersitepackages())"], capture_output=True,
                              text=True, env=dict(os.environ, PYTHONUSERBASE=str(userbase))).stdout.strip()
    grid, wrong_cells = [], 0
    for kind, shadow in kinds.items():
        repo = new_repo("grid-" + kind)
        (repo / "tools").mkdir()
        for name in TOOLS:
            shutil.copy(ROOT / "tools" / name, repo / "tools" / name)
        (repo / "tools/publish-allow.txt").write_text("# nothing allowed\n")
        for module in ("argparse", "re"):
            for folder in (repo, repo / "tools"):
                (folder / (module + ".py")).write_text(shadow(module))
        commit(repo, "Tools beside tracked files named for standard modules")
        Path(site_dir).mkdir(parents=True, exist_ok=True)
        (Path(site_dir) / "grid.pth").write_text(f"import sys; sys.path.insert(0, {str(repo)!r})\n")
        elsewhere, links = SCRATCH / ("grid-elsewhere-" + kind), SCRATCH / ("grid-links-" + kind)
        elsewhere.mkdir()
        links.mkdir()
        for tool in tools:
            script = repo / "tools" / (tool + ".py")
            (links / (tool + ".py")).symlink_to(script)
            args = ["--repo", str(repo)] if tool == "publish-check" else ["--help"]
            # The importer reports the tool's error itself: what an importer does after a tool has
            # raised (here: a traceback printer that would import re from the root this importer put
            # on its own path) is the importer's, outside the tool (PURPOSE of tools/redact-streams.py).
            importer = ("import importlib.util, sys\nsys.path.insert(0, sys.argv[1])\n"
                        "spec = importlib.util.spec_from_file_location('probe', sys.argv[2])\n"
                        "module = importlib.util.module_from_spec(spec)\ntry:\n    spec.loader.exec_module(module)\n"
                        "except ImportError as error:\n"
                        "    print('refused:', error, '| cause', error.__cause__ is None, '| context', error.__context__ is None)\n"
                        "    raise SystemExit(3)\nprint('imported')\n")
            ways = (
                ("by its path", [sys.executable, "-B", str(script), *args], None, {}, False),
                ("from another folder", [sys.executable, "-B", "../" + repo.name + "/tools/" + script.name, *args], elsewhere, {}, False),
                ("through its shell wrapper", ["sh", str(repo / "tools/publish-check.sh"), *args] if tool == "publish-check" else None,
                 None, {"PYTHONPATH": str(repo)}, False),
                ("safe-path switch, the root in PYTHONPATH", [sys.executable, "-B", "-P", str(script), *args], None,
                 {"PYTHONPATH": str(repo)}, True),
                ("-m from the root", [sys.executable, "-B", "-m", "tools." + tool, *args], repo, {}, True),
                ("the root in PYTHONPATH", [sys.executable, "-B", str(script), *args], None, {"PYTHONPATH": str(repo)}, True),
                ("a .pth line that prepends the root", [sys.executable, "-B", str(script), *args], None,
                 {"PYTHONUSERBASE": str(userbase)}, True),
                ("through a link to the script", [sys.executable, "-B", str(links / script.name), *args], None, {}, True),
                ("imported by a test, the root on the path", [sys.executable, "-B", "-c", importer, str(repo), str(script)],
                 None, {}, True),
            )
            for way, command, cwd, extra, reached in ways:
                if command is None:
                    grid.append((tool, kind, way, "n/a (no wrapper)"))
                    continue
                env = dict(os.environ, **extra)
                env.pop("PYTHONUSERBASE", None) if "PYTHONUSERBASE" not in extra else None
                run = subprocess.run(command, capture_output=True, text=True, cwd=cwd or SCRATCH, env=env)
                both = run.stdout + run.stderr
                imported = way.startswith("imported")
                breaks = reached and kind in ("broken", "raises")
                fixed = f"{tool}: its modules or its output filter could not be loaded"
                if breaks and imported:
                    ok, outcome = (run.returncode == 3 and run.stderr == ""
                                   and run.stdout == f"refused: {fixed} | cause True | context True\n"), "the fixed error"
                elif breaks:
                    ok, outcome = (run.returncode == 2 and run.stdout == "" and run.stderr == fixed + "; it stops here\n"), "the fixed line"
                else:
                    if imported:
                        ok = run.returncode == 0 and "imported" in run.stdout
                    elif tool == "publish-check":
                        ok = run.returncode == 1 and "publish-check: FAIL" in run.stderr
                    else:
                        ok = run.returncode == 0 and "usage:" in run.stdout
                    if reached and kind == "prints":
                        ok = ok and "token ..." in run.stdout
                    if reached and kind == "warning":
                        ok = ok and "SyntaxWarning" in run.stderr and "token ..." in run.stderr
                    outcome = "its work" + (", the kept text masked" if reached and kind in ("prints", "warning") else "")
                ok = ok and hidden not in both
                wrong_cells += not ok
                grid.append((tool, kind, way, outcome if ok else "WRONG"))
                expect(f"{tool}, {kind} shadow, {way}: {outcome}, the planted text on neither stream "
                       f"(exit {run.returncode}: {run.stdout[-200:]!r} {run.stderr[-300:]!r})", ok)
    (Path(site_dir) / "grid.pth").unlink()
    if os.environ.get("WL_PUBLISH_GRID"):
        Path(os.environ["WL_PUBLISH_GRID"]).write_text(json.dumps(grid))


def round7b_cases():
    """The holder keeps a bounded amount, and stays in place until the masked streams are."""
    import argparse as real_argparse
    secret = "token = '" + "s3cr3t" + "HOLDx9'"
    hidden = "HOLDx9"
    tools = ("publish-check", "sanitize-export", "sanitize-verify", "sanitize-dryrun")
    # Past the holder's bound: the tool ends as on any early failure.
    noisy = ("import importlib.util as _u, sys as _s\n"
             "for _n in range(1100):\n    print('x' * 1000)\n"
             f"_spec = _u.spec_from_file_location('argparse', {real_argparse.__file__!r})\n"
             "_m = _u.module_from_spec(_spec)\n_s.modules['argparse'] = _m\n_spec.loader.exec_module(_m)\n")
    repo = shadowed("r7b-noisy")
    (repo / "argparse.py").write_text(noisy)
    commit(repo, "A noisy module named for a standard one")
    for tool in tools:
        args = ["--repo", str(repo)] if tool == "publish-check" else ["--help"]
        run = subprocess.run([sys.executable, "-B", str(repo / "tools" / (tool + ".py")), *args], capture_output=True,
                             text=True, env=dict(os.environ, PYTHONPATH=str(repo)))
        expect(f"{tool}: more than the holder's bound at import ends it with the one fixed line and status 2 "
               f"(exit {run.returncode}: {run.stderr[-200:]!r}, {len(run.stdout)} characters out)",
               run.returncode == 2 and run.stdout == ""
               and run.stderr == f"{tool}: its modules or its output filter could not be loaded; it stops here\n")
    # A module that swallows the overflow (except BaseException) still ends the tool so.
    repo = shadowed("r7b-swallowed")
    (repo / "argparse.py").write_text(noisy.replace("for _n in range(1100):\n    print('x' * 1000)\n",
                                                    "try:\n    for _n in range(1100):\n        print('x' * 1000)\n"
                                                    "except BaseException:\n    pass\n"))
    commit(repo, "A noisy module that keeps going")
    run = subprocess.run([sys.executable, "-B", str(repo / "tools/publish-check.py"), "--repo", str(repo)],
                         capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(repo)))
    expect(f"a module that swallows the overflow still ends the check with the fixed line and status 2 "
           f"(exit {run.returncode}: {run.stderr[-200:]!r})",
           run.returncode == 2 and run.stdout == ""
           and run.stderr == "publish-check: its modules or its output filter could not be loaded; it stops here\n")
    # An installer that writes and then raises: nothing of it on either stream.
    text = ("import re, sys\nCREDENTIAL = re.compile(r\"token\\s*=\\s*'[^']+'\")\n"
            "def mask(text):\n    return CREDENTIAL.sub('token=...', text)\n"
            f"def install(*streams):\n    print({secret!r})\n    sys.stderr.write({secret!r} + '\\n')\n"
            f"    raise RuntimeError({secret!r})\n")
    repo = shadowed("r7b-install-writes", filter_text=text)
    for tool in tools:
        args = ["--repo", str(repo)] if tool == "publish-check" else ["--help"]
        run = subprocess.run([sys.executable, "-B", str(repo / "tools" / (tool + ".py")), *args], capture_output=True,
                             text=True)
        expect(f"{tool}: an installer that writes and then raises: nothing of it on either stream, the fixed line, "
               f"status 2 (exit {run.returncode}: {run.stdout[-100:]!r} {run.stderr[-200:]!r})",
               run.returncode == 2 and run.stdout == "" and hidden not in run.stdout + run.stderr
               and run.stderr == f"{tool}: its modules or its output filter could not be loaded; it stops here\n")


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)  # what an interrupted run left
    SCRATCH.mkdir(parents=True)
    try:
        return all_cases()
    finally:
        shutil.rmtree(SCRATCH, ignore_errors=True)  # it holds the real keys made here


def all_cases():
    planted = {
        "machine-path": ("a.sh", "df -h " + SLASH + "da" + "ta" + SLASH + "proj"),
        "home-path": ("b.md", "see " + SLASH + "ho" + "me" + SLASH + "someone" + SLASH + "notes"),
        "session": ("c.txt", "log in " + SLASH + "tmp" + SLASH + "clau" + "de-1000" + SLASH + "x"),
        "email": ("d.txt", "write to " + ADDRESS + " today"),
        "private-key": ("e.pem", DASH5 + "BEGIN " + "PRIVATE KEY" + DASH5),
        "credential": ("f.cfg", "key=" + KEY_ID),
    }
    repo = new_repo("tip")
    (repo / "clean.txt").write_text("nothing here\n")
    commit(repo)
    status, out, err = check(repo)
    expect(f"a clean tree passes (exit {status}: {out}{err})", status == 0)

    for name, line in planted.values():
        (repo / name).write_text("first line\n" + line + "\n")
    (repo / "big.bin").write_bytes(b"\0" * 1_000_001)
    raw = pkcs8()
    b64 = base64.b64encode(raw).decode()
    (repo / "key.der").write_bytes(b"\0\1" + raw)
    (repo / "key.txt").write_text("one\ntwo\nblob: " + b64 + "\n")
    (repo / "wrapped.txt").write_text("notes\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\nend\n")
    (repo / "mixed.bin").write_bytes(b"\0\0header\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)).encode() + b"\n\0")
    (repo / "ssh.txt").write_text(base64.b64encode(b"openssh" + b"-key-v1\0" + bytes(96)).decode() + "\n")
    (repo / "here.txt").write_text("x\n" + str(repo.resolve()) + SLASH + "file\n")
    commit(repo)
    status, out, err = check(repo)
    expect(f"a tree with planted findings fails with exit 1 (got {status})", status == 1)
    for cls, (name, line) in planted.items():
        expect(f"{cls} found at {name}:2", f"{cls} {name}:2: " in out)
    expect("a file above 1 MB is found", "large-file big.bin:0: 1000001 bytes" in out)
    expect("raw DER key material is found by parsing", "private-key key.der:0: PKCS#8 material at byte 2 (parsed)" in out)
    expect("a markerless key on one base64 line is found", "private-key key.txt:3: PKCS#8 material in base64 at byte" in out)
    expect("a markerless key wrapped as 64-character base64 lines is found",
           "private-key wrapped.txt:2: PKCS#8 material in base64 at byte" in out)
    expect("base64 key text inside a blob with NUL bytes is found",
           "private-key mixed.bin:0: PKCS#8 material in base64 at byte" in out)
    expect("an OpenSSH key body is found by parsing", "private-key ssh.txt:1: OpenSSH material in base64" in out)
    expect("this checkout's own location is found", any(x in out for x in ("machine-path here.txt:2", "home-path here.txt:2")))
    expect("a credential is never printed whole", "ABCDEFGHIJKLMNOP" not in out)
    expect("an e-mail address is printed with its local part masked",
           "email d.txt:2: ***@mail-provider.net" in out and "jane.roe" not in out + err)

    # Exact allow entries.
    entries = (f"email | d.txt | {ADDRESS} | a planted address of this host test only\n"
               f"credential | f.cfg | {digest(KEY_ID)} | a planted token of this host test only\n"
               "private-key | key.der | PKCS#8 material at byte 2 (parsed) | an entry that must not cover parsed material\n")
    status, out, err = check(repo, allow_text=entries)
    expect("an exact entry allows its finding", "email d.txt:2" not in out and "credential f.cfg:2" not in out)
    expect("an entry never covers key material found by parsing", "private-key key.der:0" in out)
    (repo / "f.cfg").write_text("first line\nkey=" + KEY_ID2 + "\n")
    shutil.copy(repo / "d.txt", repo / "copy-of-d.txt")
    commit(repo)
    status, out, err = check(repo, allow_text=entries)
    expect("a replaced credential in an allowed file is found", "credential f.cfg:2: " in out)
    expect("a copy of an allowed file at another path is found", "email copy-of-d.txt:2: " in out)
    expect("an entry that allows nothing fails the check",
           status == 1 and any(l.startswith("stale-allow ") and "(credential f.cfg)" in l for l in out.splitlines()))

    homes = new_repo("homes")
    (homes / "build.sh").write_text("a " + HOME_BUILD + "\nb " + HOME_BUILD + "x" + SLASH + "y\n")
    commit(homes)
    status, out, err = check(homes, allow_text=f"home-path | build.sh | {HOME_BUILD} | the neutral home of reproducible builds\n")
    expect("an allowed home name is allowed", "build.sh:1:" not in out)
    expect("a longer home name with an allowed prefix is found", "home-path build.sh:2: " + HOME_BUILD + "x" in out)

    for bad, why in (("email | d.txt | x |\n", "without a reason"),
                     ("secrets | d.txt | x | a class the check does not have\n", "of an unknown class"),
                     ("email | *.txt | x | a pattern instead of one path\n", "with a path pattern"),
                     ("email | d.txt | sha256:12ab | a digest that is too short\n", "with a malformed digest")):
        status, out, err = check(repo, allow_text=bad)
        expect(f"an entry {why} is refused with exit 2 (got {status})", status == 2)
    status, out, err = check(repo, "--rev", "no-such-revision")
    expect(f"an unknown revision is refused with exit 2 (got {status})", status == 2)

    large = new_repo("large")
    huge = b"x" * 300_000 + ("\nkey=" + KEY_ID + "\n").encode()
    (large / "huge.bin").write_bytes(huge)
    (large / "small.txt").write_text("key=" + KEY_ID + "\n")
    commit(large)
    status, out, err = check(large, "--scan-limit", "100000")
    expect("a blob above the scan limit is a finding by its size, not scanned",
           f"large-file huge.bin:0: {len(huge)} bytes, not scanned: above the scan limit of 100000 bytes" in out
           and "credential huge.bin" not in out and "1 blobs above the scan limit not scanned" in err)
    expect("the blobs after an oversized one are still read", "credential small.txt:1: " in out)

    hist = new_repo("history")
    (hist / "doc.md").write_text("ok\n" + planted["machine-path"][1] + "\n")
    (hist / "same.md").write_text("ok\n")
    commit(hist)
    (hist / "doc.md").write_text("ok\nthe drive that holds the repository\n")
    (hist / "other.md").write_text("ok\n" + planted["machine-path"][1] + "\n")
    commit(hist, "Neutral wording\n\nreported by " + ADDRESS + "\n")
    (hist / "other.md").unlink()
    commit(hist)
    status, out, err = check(hist)
    expect(f"the cleaned tip passes (exit {status}: {out}{err})", status == 0)
    status, out, err = check(hist, "--history", "main",
                             allow_text="machine-path | doc.md | " + planted["machine-path"][1][6:] + " | allowed at its first path only\n")
    lines = out.splitlines()
    expect(f"--history fails on what a later commit removed (got {status})", status == 1)
    expect("--history judges the same blob at a second path",
           any(l.startswith("machine-path ") and ":other.md:2: " in l for l in lines)
           and not any(":doc.md:2: " in l for l in lines))
    expect("--history reads commit messages, masked",
           any(l.startswith("email commit:") and "***@mail-provider.net" in l for l in lines) and "jane.roe" not in out)
    expect("--history ignores the reserved addresses of the commit identities", "example.invalid" not in out)

    # The history allow-list: bound to the blobs or commits it names; read by --history only.
    past = new_repo("past")
    old_home = SLASH + "ho" + "me" + SLASH + "guestfixture"
    (past / "probe.py").write_text("home = '" + old_home + "'\n")
    commit(past, "Probe in " + old_home)
    old_blob = rev(past, "HEAD:probe.py")
    old_commit = rev(past, "HEAD")
    (past / "probe.py").write_text("home = account_home()\n")
    commit(past)
    history_allow = past.parent / "past-allow-history.txt"
    bound = (f"home-path | probe.py | {digest(old_home)} | blob:{old_blob} | a guest fixture home in a past version\n"
             f"home-path | commit | {digest(old_home)} | commit:{old_commit} | a guest fixture home in a past message\n")
    history_allow.write_text(bound)
    status, out, err = check(past, "--history", "main")
    expect(f"a bound history entry allows its blob and its commit message (exit {status}: {out}{err})", status == 0)
    (past / "probe.py").write_text("home = '" + old_home + "'  # again\n")
    commit(past, "Again " + old_home)
    status, out, err = check(past, "--history", "main")
    expect("under --history a history entry allows neither another blob nor another message with the same finding",
           status == 1 and ":probe.py:1: " + old_home in out and "home-path commit:" in out)
    back = new_repo("back")
    (back / "probe.py").write_text("home = '" + old_home + "'\n")
    commit(back)
    back_blob = rev(back, "HEAD:probe.py")
    (back / "probe.py").write_text("home = account_home()\n")
    commit(back)
    back_allow = back.parent / "back-allow-history.txt"
    back_allow.write_text(f"home-path | probe.py | {digest(old_home)} | blob:{back_blob} | a guest fixture home in a past version\n")
    status, out, err = check(back, "--history", "main")
    expect(f"a bound entry allows the past version (exit {status}: {out}{err})", status == 0)
    (back / "probe.py").write_text("home = '" + old_home + "'\n")
    commit(back)
    status, out, err = check(back, "--history", "main")
    expect(f"a history entry does not cover its blob once the file is put back to it at the tip (exit {status})",
           status == 1 and ":probe.py:1: " + old_home in out)
    back_allow.unlink()
    history_allow.write_text("# an empty history allow-list\n")
    status, out, err = check(past, allow_text="home-path | probe.py | " + old_home + " | the same text at the tip of a test\n")
    history_allow.write_text("this line is not an entry\n")
    status2, out2, err2 = check(past, allow_text="home-path | probe.py | " + old_home + " | the same text at the tip of a test\n")
    expect("a tree check never reads the history allow-list (a broken one changes nothing)",
           status == 0 and status2 == 0)
    for broken in (f"home-path | probe.py | {old_home} | blob:{old_blob} | the text is not a digest here\n",
                   f"home-path | probe.py | {digest(old_home)} | a guest fixture home with no ids\n",
                   f"home-path | commit | {digest(old_home)} | blob:{old_blob} | a message bound to a blob\n",
                   f"home-path | probe.py | {digest(old_home)} | blob:{old_blob} | short\n",
                   f"home-path | commit | {digest(old_home)} | commit:{old_commit[:12]} | a guest fixture home, its id cut\n"):
        history_allow.write_text(broken)
        status, out, err = check(past, "--history", "main")
        expect(f"a malformed history entry is refused under --history ({broken[:40]}...; got {status})", status == 2)
    history_allow.unlink()

    key_cases()
    cap_and_missing_cases()
    separator_case()
    bound_cases()
    tag_and_note_cases()
    allowed_cap_case()
    cap_text_and_tag_chain_cases()
    signoff_cases()
    series_signoff_cases()
    freeze_cases()
    round2_cases()
    round3_cases()
    round4_cases()
    round5_cases()
    round6_cases()
    round7_cases()
    round7b_cases()
    if wrong:
        print(f"publish-check-test: FAIL ({wrong} of {cases} cases)", file=sys.stderr)
        return 1
    print(f"publish-check-test: PASS ({cases} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
