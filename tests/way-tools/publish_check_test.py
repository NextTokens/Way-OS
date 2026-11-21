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


def write_freeze(repo, since, pictures, extra=""):
    lines = [f"since {since}"] + [f"picture {path} sha256:{hashlib.sha256(data).hexdigest()}"
                                  for path, data in pictures.items()]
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
                         (by_name, "a file named as a picture in a deeper folder"),
                         (changed, "a listed picture whose content changed"),
                         (entry, "an entry for a picture the recorded commit does not have"),
                         (grows, "a list that grows back"),
                         (missing, "a tree that holds the check but not the freeze file"),
                         (stranger, "a recorded commit that is no ancestor"),
                         (unreadable, "a freeze line it cannot read")):
        picture_case(change.__name__, change, what)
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
             f"home-path | commit | {digest(old_home)} | commit:{old_commit[:12]} | a guest fixture home in a past message\n")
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
                   f"home-path | probe.py | {digest(old_home)} | blob:{old_blob} | short\n"):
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
    if wrong:
        print(f"publish-check-test: FAIL ({wrong} of {cases} cases)", file=sys.stderr)
        return 1
    print(f"publish-check-test: PASS ({cases} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
