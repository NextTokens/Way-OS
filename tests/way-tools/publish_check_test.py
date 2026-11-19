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
finds what a later commit removed, judges every (path, blob) pair and reads commit messages.

Every planted string is put together at run time, so this file itself holds none of them.
No network. Scratch: $WL_TOOLS_TEST_SCRATCH/publish (default local/tmp/way-tools-test).
"""
import base64
import hashlib
import os
import shutil
import subprocess
import sys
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


def commit(repo, message="c"):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode("latin-1")).hexdigest()


def main():
    SCRATCH.mkdir(parents=True, exist_ok=True)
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
    expect("a markerless key on one base64 line is found", "private-key key.txt:3: PKCS#8 material in base64 (parsed)" in out)
    expect("a markerless key wrapped as 64-character base64 lines is found",
           "private-key wrapped.txt:2: PKCS#8 material in base64 (parsed)" in out)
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

    if not wrong:
        shutil.rmtree(SCRATCH)
    if wrong:
        print(f"publish-check-test: FAIL ({wrong} of {cases} cases)", file=sys.stderr)
        return 1
    print(f"publish-check-test: PASS ({cases} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
