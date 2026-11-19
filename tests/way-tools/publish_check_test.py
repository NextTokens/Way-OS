#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tools/publish-check.py: a planted example of each class is found, at its path
and line; a clean tree passes; an allow-list entry needs its reason and covers only what it
names; key material found by parsing is never allowed; --history finds what a later commit
removed and what a commit message says.

Every planted string is put together at run time, so this file itself holds none of them.
No network. Scratch: $WL_TOOLS_TEST_SCRATCH/publish (default local/tmp/way-tools-test).
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "tools/publish-check.py"
SCRATCH = Path(os.environ.get("WL_TOOLS_TEST_SCRATCH", ROOT / "local/tmp/way-tools-test")) / "publish"
cases = wrong = 0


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


def check(repo, *args, allow=None):
    allow = allow or repo / "allow.txt"
    if not allow.exists():
        allow.write_text("# none\n")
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
    return der(0x30, der(0x02, b"\0") + algorithm + der(0x04, bytes(range(48))))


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


def main():
    import base64
    SCRATCH.mkdir(parents=True, exist_ok=True)
    slash = "/"
    at = "@"
    dash5 = "-" * 5
    planted = {
        # class: (file, text on line 2)
        "machine-path": ("a.sh", "df -h " + slash + "da" + "ta" + slash + "proj"),
        "home-path": ("b.md", "see " + slash + "ho" + "me" + slash + "someone" + slash + "notes"),
        "session": ("c.txt", "log in " + slash + "tmp" + slash + "clau" + "de-1000" + slash + "x"),
        "email": ("d.txt", "write to jane.roe" + at + "mail-provider.net today"),
        "private-key": ("e.pem", dash5 + "BEGIN " + "PRIVATE KEY" + dash5),
        "credential": ("f.cfg", "key=" + "AK" + "IA" + "ABCDEFGHIJKLMNOP"),
    }
    repo = new_repo("tip")
    (repo / "clean.txt").write_text("nothing here\n")
    commit(repo)
    status, out, err = check(repo)
    expect(f"a clean tree passes (exit {status}: {out}{err})", status == 0)

    for cls, (name, line) in planted.items():
        (repo / name).write_text("first line\n" + line + "\n")
    (repo / "big.bin").write_bytes(b"\0" * 1_000_001)
    raw = pkcs8()
    (repo / "key.der").write_bytes(b"\0\1" + raw)  # binary: found by parsing
    (repo / "key.txt").write_text("one\ntwo\nblob: " + base64.b64encode(raw * 2).decode() + "\n")
    (repo / "ssh.txt").write_text(base64.b64encode(b"openssh" + b"-key-v1\0" + bytes(96)).decode() + "\n")
    (repo / "here.txt").write_text("x\n" + str(repo.resolve()) + slash + "file\n")
    commit(repo)
    status, out, err = check(repo)
    expect(f"a tree with planted findings fails with exit 1 (got {status})", status == 1)
    for cls, (name, line) in planted.items():
        expect(f"{cls} found at {name}:2", f"{cls} {name}:2: " in out)
    expect("a file above 1 MB is found", "large-file big.bin:0: 1000001 bytes" in out)
    expect("raw DER key material is found by parsing", "private-key key.der:0: PKCS#8 material at byte 2" in out)
    expect("base64 key material without a marker is found by parsing",
           "private-key key.txt:3: PKCS#8 material in base64 (parsed)" in out)
    expect("an OpenSSH key body is found by parsing", "private-key ssh.txt:1: OpenSSH material in base64" in out)
    expect("this checkout's own location is found", any(x in out for x in ("machine-path here.txt:2", "home-path here.txt:2")))
    expect("a credential is never printed whole", "ABCDEFGHIJKLMNOP" not in out)

    allow = repo / "allow-ok.txt"
    allow.write_text("email | d.txt | mail-provider.net | a planted address of this host test only\n"
                     "private-key | key.der | PKCS#8 | an entry that must not cover parsed material\n")
    status, out, err = check(repo, allow=allow)
    expect("an entry with its reason covers its finding", "email d.txt:2" not in out and "credential f.cfg:2" in out)
    expect("an entry never covers key material found by parsing", "private-key key.der:0" in out)
    reasonless = repo / "allow-bad.txt"
    reasonless.write_text("email | d.txt | mail-provider.net |\n")
    status, out, err = check(repo, allow=reasonless)
    expect(f"an entry without a reason is refused with exit 2 (got {status})", status == 2 and "reason" in err)
    unknown = repo / "allow-class.txt"
    unknown.write_text("secrets | * | x | a class the check does not have\n")
    status, out, err = check(repo, allow=unknown)
    expect(f"an entry of an unknown class is refused (got {status})", status == 2)
    status, out, err = check(repo, "--rev", "no-such-revision")
    expect(f"an unknown revision is refused with exit 2 (got {status})", status == 2)

    hist = new_repo("history")
    (hist / "doc.md").write_text("ok\n" + planted["machine-path"][1] + "\n")
    commit(hist)
    (hist / "doc.md").write_text("ok\nthe drive that holds the repository\n")
    commit(hist, "Neutral wording\n\nreported by jane.roe" + at + "mail-provider.net\n")
    status, out, err = check(hist)
    expect(f"the cleaned tip passes (exit {status}: {out}{err})", status == 0)
    status, out, err = check(hist, "--history", "main")
    expect(f"--history fails on what a later commit removed (got {status})", status == 1)
    expect("--history names the blob's first commit, path and line",
           any(line.startswith("machine-path ") and ":doc.md:2: " in line for line in out.splitlines()))
    expect("--history reads commit messages", any(line.startswith("email commit:") for line in out.splitlines()))
    expect("--history ignores the reserved addresses of the commit identities", "example.invalid" not in out)

    shutil.rmtree(SCRATCH)
    if wrong:
        print(f"publish-check-test: FAIL ({wrong} of {cases} cases)", file=sys.stderr)
        return 1
    print(f"publish-check-test: PASS ({cases} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
