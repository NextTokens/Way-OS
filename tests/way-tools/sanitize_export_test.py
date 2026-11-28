#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tools/sanitize-export.py and tools/sanitize-verify.py, on synthetic repositories.

A small history holds a planted machine path (replaced by a literal rule from a private rules
file), a run identifier (replaced by the tracked pattern) next to a line of code that FORMATS
such a name (untouched), commit-id references in a document and in a message (rewritten into
published ids), an id of another repository (left), a commit that was rebased away and is cited
by its old id (rewritten into its rebased copy), a merge, an empty commit, an executable and a
symbolic link, a binary blob holding the planted path (byte for byte), a renamed file and a file
that exists only in the past. The export keeps the structure, writes UTC times for the same
instants (or keeps the offsets), gives the same ids twice, passes the verifier, and the verifier
refuses a tampered map and an export made with other rules. Path rules drop and replace a file
through the whole history. New forms: hexadecimal run folders in a record and in a message, a
blob that is binary only after its first 8000 bytes, a format-patch Date: header written in UTC
(the patch still applies to the same tree), the report's list of rewritten words with path and
line, and a run name of an unknown form listed by the report and refused by --strict and by the
verifier, the series refresh's date step (tools/patch-dates-utc.py), and the gated dry run
(tools/sanitize-dryrun.py): its PASS line only when every gate passed, a failing gate stopping
it, its freeze gate refusing a tag, and each of its options reaching every tool it stands for.
Wrong rules files and a dangling citation under --strict are refused;
an alias rule pins the rebased copy of a commit whose old object was pruned from the store.
Rules for words of a run-name shape that are no runs act in their scope only: a run-shape-ok
rule for an archive's snapshot time at one path, and the tracked one for a snapshot day in
messages, explain those words there and nowhere else (the same blob at another path, and
another form, are still listed, by the export and by the verifier), a run-name-ok rule with a
path scope explains its word at that path only, and a run-shape-ok rule that is no regular
expression is refused. The tracked rule for a build run named by its date and time writes it
<id>. The dry run's messages gate allows a mount path in a past message that the export's own
history allow-list allows there, and refuses it without that entry; with only a tree allow-list
entry (which the history check honours) the messages gate itself refuses it, and a mount glued
to a letter, which the history check does not read as a path, is refused there too
whatever entry names the bare mount. The tracked run-shape-ok rules leave listed a time of day
where a place only ever named days, a name glued to a time with - or _, and explain APT's list
file of a snapshot. The messages gate, called directly, never allows a mount in the tip's
message.

Every planted string is put together at run time, so this file itself holds none of them.
Each tool's two output streams are masked first thing: a credential-shaped span in an argument
error, in an uncaught error's trace (forced, and natural ones of the export and the dry run) and
in a report line naming a file is in neither stream, nor in the export's saved report or the
dry run's proof files; the map, which holds ids only, is written as it is. A filter that is
missing, broken or empty ends each tool with one fixed line and status 2. Beside a scratch copy
of each tool, tracked files named for standard modules, each a syntax error on a line with a
credential-shaped text, are never read as modules and the tool does its work; a filter that
loads but cannot be used ends each tool with one fixed line and status 2.

No network. Scratch: $WL_TOOLS_TEST_SCRATCH/sanitize (default local/tmp/way-tools-test).
"""
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPORT = ROOT / "tools/sanitize-export.py"
VERIFY = ROOT / "tools/sanitize-verify.py"
RULES = ROOT / "tools/sanitize-rules.txt"
SCRIPT_DIR = ROOT / "tools"
DRYRUN = ROOT / "tools/sanitize-dryrun.py"
SCRATCH = Path(os.environ.get("WL_TOOLS_TEST_SCRATCH", ROOT / "local/tmp/way-tools-test")) / "sanitize"
SLASH = "/"
MOUNT = SLASH + "da" + "ta"  # the kind of path the private rules replace
RUN_ID = "vm-way-lsm-" + "2026" + "1117-103318-" + "2185544"
FORMATTED = "name = f\"vm-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}\"\n"
FORMATTED_HEX = "run = SCRATCH / ('replay-run-' + secrets.token_hex(4))\n"
REPLAY = "replay-run-" + "54f4" + "17e9"      # a hexadecimal run folder, in a record
REPLAY_MSG = "replay-run-" + "8384" + "16fe"  # the same form, in a commit message
SB_WALK = "w-" + "0ad0" + "f5ad"             # the Secure Boot suite's walk folder
GATE_DIGITS = "gate-test-" + "1234" + "5678"     # a hexadecimal run folder whose suffix is all digits
SHUTDOWN_HEX = "shutdown-" + "9a8b" + "7c"         # a suite prefix rule line 20 did not know
INSTANCE_ID = "way-instance-" + "2026" + "1118093000"  # the instance seed's date and time
PLACEHOLDER = "quote-run-" + "0000" + "0000"       # all zeros: a placeholder, not a run
# Forms the leftover detector sees now and did not before (no rule replaces them):
WIDENED = ["local/tmp/product-kernel-" + "k8m2" + "p4q7",   # Python tempfile, a suite prefix
           "local/tmp/way-hook/tmp" + "a8k2" + "m9q1",      # Python tempfile, the default prefix
           "local/tmp/way-sak/runtime-payload-" + "Ab3d" + "E9",  # six-character dash mktemp
           "/run/way-archive." + "Ab3d" + "E9",             # mktemp under /run/
           ".way-wanted." + "4321",                         # the kernel build's process-numbered file
           "regressions-" + "123456",                       # a process-numbered name in a message
           "decide." + "Ab3d" + "E9qZ"]                      # a mktemp name in a message
LATE_NUL = b"a" * 9000 + b"\0" + RUN_ID.encode() + b"\n"  # binary only after 8000 bytes
ENV = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, TZ="UTC")
cases = wrong = 0


def expect(what, good):
    global cases, wrong
    cases += 1
    if not good:
        wrong += 1
        print(f"sanitize-export-test: WRONG {what}", file=sys.stderr)


def git(repo, *args, date=None):
    env = dict(ENV)
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    run = subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test Person", "-c",
                          "user.email=test@example.invalid", "-c", "commit.gpgsign=false", *args],
                         capture_output=True, env=env)
    if run.returncode:
        raise RuntimeError(f"git {args}: {run.stderr.decode()}")
    return run.stdout.decode().strip()


def tool(script, *args):
    run = subprocess.run([sys.executable, "-B", str(script), *map(str, args)], capture_output=True, text=True, env=ENV)
    return run.returncode, run.stdout, run.stderr


class History:
    def __init__(self):
        self.n = 0

    def commit(self, repo, message, *extra):
        self.n += 1
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "--allow-empty", "-m", message, *extra, date=f"2026-11-1{self.n % 10} 10:00:00 -0500")
        return git(repo, "rev-parse", "HEAD")


def build():
    if SCRATCH.exists():
        shutil.rmtree(SCRATCH)
    SCRATCH.mkdir(parents=True)
    other = SCRATCH / "kernel"
    other.mkdir()
    git(other, "init", "-q", "-b", "main")
    (other / "k.c").write_text("int k;\n")
    h = History()
    kernel_id = h.commit(other, "kernel commit")

    repo = SCRATCH / "source"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "docs").mkdir()
    (repo / "docs/record.md").write_text(f"Disk use was 17% of `{MOUNT}`.\nRun dir local/tmp/{RUN_ID}/serial.log\n"
                                         f"Replay local/tmp/way-auditquote/{REPLAY}/serial.log\n"
                                         f"Evidence local/tmp/way-secureboot/{SB_WALK}\n"
                                         f"Gate {GATE_DIGITS} and {SHUTDOWN_HEX}; seed {INSTANCE_ID}\n"
                                         f"Socket length measured with {PLACEHOLDER}\n")
    (repo / "run.py").write_text("import os, time\n" + FORMATTED + FORMATTED_HEX)
    (repo / "scratch.sh").write_text('work=$(mktemp -d "$WL/local/tmp/way-x/case.XXXXXXXX")\n')  # a template, no run
    (repo / "late.bin").write_bytes(LATE_NUL)
    # A kernel patch as git format-patch writes it, with the author's local offset in Date:.
    git(other, "checkout", "-q", "-b", "work")
    (other / "k.c").write_text("int k;\nint l;\n")
    git(other, "commit", "-q", "-am", "kernel change", date="2026-11-14 21:08:06 -0500")
    kernel_change = git(other, "rev-parse", "HEAD")
    (repo / "kernel/series").mkdir(parents=True)
    git(other, "format-patch", "-q", "-o", str(repo / "kernel/series"), "main..work")
    git(other, "checkout", "-q", "main")
    (repo / "tool.sh").write_text("#!/bin/sh\necho ok\n")
    os.chmod(repo / "tool.sh", 0o755)
    os.symlink("tool.sh", repo / "link.sh")
    (repo / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n\0\0" + MOUNT.encode() + b"\0" + bytes(range(256)))
    (repo / "past.txt").write_text(f"old note on {MOUNT}\n")
    first = h.commit(repo, "First")
    (repo / "past.txt").unlink()
    git(repo, "mv", "run.py", "runner.py")
    second = h.commit(repo, f"Rename the runner; follows {first[:7]}")
    h.commit(repo, "An empty commit")
    git(repo, "checkout", "-q", "-b", "side")
    (repo / "side.txt").write_text("side\n")
    side = h.commit(repo, "Side work")
    git(repo, "checkout", "-q", "main")
    (repo / "main.txt").write_text("main\n")
    h.commit(repo, f"Main work; the control's runs ({REPLAY_MSG}) stopped")
    git(repo, "merge", "-q", "--no-ff", "-m", "Merge side", "side", date="2026-11-19 10:00:00 -0500")
    merge = git(repo, "rev-parse", "HEAD")
    # A commit made on a branch that was then rebased away: only its rebased copy is in main.
    git(repo, "checkout", "-q", "-b", "gone")
    (repo / "fix.txt").write_text("fix\n")
    gone = h.commit(repo, "A fix")
    git(repo, "checkout", "-q", "main")
    git(repo, "cherry-pick", gone, date="2026-11-19 11:00:00 -0500")
    picked = git(repo, "rev-parse", "HEAD")
    git(repo, "branch", "-q", "-D", "gone", "side")
    (repo / "docs/ids.md").write_text(
        f"Outer commit {second[:7]}, the merge {merge}, kernel {kernel_id[:9]}, rebased {gone[:7]}.\n")
    cite = h.commit(repo, f"Cite {second[:7]} and {merge[:10]}; kernel {kernel_id[:12]} stays")
    private = SCRATCH / "rules.private"
    private.write_text(f"text | all | `{MOUNT}` | the drive that holds the repository | the data mount of a machine in a record\n"
                       f"text | all | {MOUNT} | the drive | the data mount of a machine, anywhere else\n")
    return repo, other, private, dict(first=first, second=second, merge=merge, gone=gone, picked=picked,
                                      kernel=kernel_id, cite=cite, side=side, kernel_change=kernel_change)


def export(repo, other, private, name, *extra, rules=RULES):
    out, mapping = SCRATCH / f"{name}.git", SCRATCH / f"{name}.map"
    status, stdout, stderr = tool(EXPORT, "--source", repo, "--out", out, "--map", mapping, "--rules", rules,
                                  "--private", private, "--other-repo", other, *extra)
    return status, stdout + stderr, out, mapping


def read_map(mapping):
    if not mapping.exists():
        return {}
    return dict(line.split() for line in mapping.read_text().splitlines())


FORCED_TRACE = """import argparse, runpy, sys
TOKEN = sys.argv[1]
def boom(self, *args, **kwargs):
    raise RuntimeError("planted " + TOKEN)
argparse.ArgumentParser.parse_args = boom
tool = sys.argv[2]
sys.argv = [tool]
runpy.run_path(tool, run_name="__main__")
"""


def stream_cases(other, private):
    """Each tool's two output streams are masked first thing (tools/redact-streams.py): a
    credential-shaped span in an argument error, in an uncaught error's trace and in a report
    line is in neither stream, nor in a saved report or proof file."""
    token = "AK" + "IA" + "QRSTUVWXYZ234567"
    hidden = token[6:]
    for script in (EXPORT, VERIFY, DRYRUN):
        run = subprocess.run([sys.executable, "-B", "-c", FORCED_TRACE, token, str(script)], capture_output=True,
                             text=True, env=ENV)
        expect(f"{script.name}: an uncaught error's trace is masked ({run.stderr[-200:]})",
               "RuntimeError: planted" in run.stderr and hidden not in run.stdout + run.stderr)
    for script, args in ((EXPORT, ["--source", "x", "--out", "y", "--map", "z", "--timezone", token]),
                         (VERIFY, ["--source", "x", "--export", "y", "--map", "z", "--list", token]),
                         (DRYRUN, ["--source", "x", "--work", "y", "--private", "z", "--kernel", "k", "--extra", token])):
        status, out, err = tool(script, *args)
        expect(f"{script.name}: a credential in an argument error is in neither stream (exit {status}: {err[-200:]})",
               status == 2 and "usage:" in err and hidden not in out + err)
    # A report line: a file named by the token cites a commit, so the export reports its path.
    source = SCRATCH / ("streams-" + token)  # its path is in what the dry run itself writes
    source.mkdir()
    git(source, "init", "-q", "-b", "main")
    first = History().commit(source, "First")
    (source / (token + ".md")).write_text(f"See {first[:9]}.\n")
    History().commit(source, "Cite it")
    report = SCRATCH / "streams-report.txt"
    status, out, published, mapping = export(source, other, private, "streams", "--report", report)
    expect(f"sanitize-export.py: the report line naming the file is masked on the stream and in the saved "
           f"report (exit {status})", status == 0 and f"{token[:6]}....md" in out and hidden not in out
           and report.exists() and hidden not in report.read_text())
    expect("and the map, ids only, is written as it is", len(read_map(mapping)) == 2)
    status, out, err = tool(VERIFY, "--source", source, "--export", published, "--map", mapping, "--rules", RULES,
                            "--private", private, "--other-repo", other)
    expect(f"sanitize-verify.py: its summary line naming the file is masked (exit {status}: {out[-300:]})",
           f"{token[:6]}....md" in out and hidden not in out + err)
    status, out, err = tool(DRYRUN, "--source", source, "--work", SCRATCH / "dry-streams", "--kernel", other,
                            "--private", private, "--rules", RULES, "--no-host-suite")
    saved = "".join(f.read_text() for f in (SCRATCH / "dry-streams/proof").glob("*"))
    expect(f"sanitize-dryrun.py: what it prints and its proof files are masked (exit {status})",
           f"{token[:6]}..." in saved and hidden not in out + err + saved)
    blocker = SCRATCH / "streams-file"
    blocker.write_text("a file, not a folder\n")
    status, out, err = tool(DRYRUN, "--source", source, "--work", blocker / token / "w", "--kernel", other,
                            "--private", private, "--rules", RULES)
    expect(f"sanitize-dryrun.py: an uncaught error naming a work folder under a file is masked ({err[-200:]})",
           "Traceback" in err and hidden not in out + err)
    status, out, *_ = export(SCRATCH / ("no-source-" + token), other, private, "streams-nosource")
    expect(f"sanitize-export.py: a child's error about a missing source never reaches the streams unmasked "
           f"(exit {status}: {out[-200:]})", status == 2 and hidden not in out)
    # A filter that cannot be loaded: each tool writes one fixed line, no path and no error text,
    # and stops with status 2.
    for script in (EXPORT, VERIFY, DRYRUN):
        name = script.stem
        for label, content in (("missing", None), ("broken", "this is not ( python\n"), ("empty", "")):
            folder = SCRATCH / f"bootstrap-{name}-{label}-{token}"
            folder.mkdir()
            for sibling in ("sanitize-export.py", "publish-check.py", script.name):
                shutil.copy(SCRIPT_DIR / sibling, folder / sibling)
            if content is not None:
                (folder / "redact-streams.py").write_text(content)
            status, out, err = tool(folder / script.name, "--source", folder)
            expect(f"{script.name}: a filter that is {label}: one fixed line and status 2 (exit {status}: {err[-200:]!r})",
                   status == 2 and out == "" and err == f"{name}: its modules or its output filter could not be loaded; it stops here\n")
    folder = SCRATCH / ("report-" + token)
    folder.mkdir()
    status, out, *_ = export(source, other, private, "streams-again", "--report", folder)
    expect(f"sanitize-export.py: an uncaught error writing its report to a folder is masked (exit {status})",
           "Traceback" in out and hidden not in out)


def import_path_cases(other, private):
    """Until its filter is installed a tool imports nothing from the repository: beside a scratch
    copy of each tool, tracked files named for a module the tool imports (argparse) and one the
    filter imports (re), each a syntax error on a line with a credential-shaped text, are never
    read as modules; the tool does its work. A filter that loads but cannot be used ends each tool
    with one fixed line and status 2."""
    shadow_text = "token = '" + "s3cr3t" + "SHADOWx9'  (\n"
    hidden = "SHADOWx9"

    def shadowed(name, filter_text=None):
        repo = SCRATCH / name
        (repo / "tools").mkdir(parents=True)
        for tool_name in ("publish-check.py", "sanitize-export.py", "sanitize-verify.py", "sanitize-dryrun.py",
                          "redact-streams.py", "machine-names.py"):
            shutil.copy(SCRIPT_DIR / tool_name, repo / "tools" / tool_name)
        (repo / "tools/publish-allow.txt").write_text("# nothing allowed\n")
        for module in ("argparse", "re"):
            (repo / "tools" / (module + ".py")).write_text(shadow_text)
        if filter_text is not None:
            (repo / "tools/redact-streams.py").write_text(filter_text)
        git(repo, "init", "-q", "-b", "main")
        History().commit(repo, "Tools, and two tracked files named for standard modules")
        return repo

    repo = shadowed("shadow")
    tools = repo / "tools"
    status, out, err = tool(tools / "sanitize-export.py", "--source", repo, "--out", SCRATCH / "shadow.git", "--map",
                            SCRATCH / "shadow.map", "--rules", RULES, "--private", private, "--other-repo", other)
    expect(f"sanitize-export.py beside the shadow files exports and reads none of them (exit {status}: {err[-300:]})",
           status == 0 and "SyntaxError" not in err and hidden not in out + err)
    status, out, err = tool(tools / "sanitize-verify.py", "--source", repo, "--export", SCRATCH / "shadow.git", "--map",
                            SCRATCH / "shadow.map", "--rules", RULES, "--private", private, "--other-repo", other)
    expect(f"sanitize-verify.py beside them verifies and reads none of them (exit {status}: {err[-300:]})",
           status == 0 and "SyntaxError" not in err and hidden not in out + err)
    status, out, err = tool(tools / "sanitize-dryrun.py", "--source", repo, "--work", SCRATCH / "dry-shadow", "--kernel",
                            other, "--private", private, "--rules", RULES, "--no-host-suite")
    expect(f"sanitize-dryrun.py beside them runs its gates and reads none of them (exit {status}: {out[-300:]}{err[-200:]})",
           "ok export" in out and "SyntaxError" not in out + err and hidden not in out + err)
    base = ("import re\nCREDENTIAL = re.compile(r\"token\\s*=\\s*'[^']+'\")\n"
            "def mask(text):\n    return CREDENTIAL.sub('token=...', text)\n")
    for label, text in (("no install", base + "install = None\n"),
                        ("an install that fails", base + "def install(*streams):\n    raise RuntimeError('fails')\n"),
                        ("a mask that masks nothing", "import re\nCREDENTIAL = re.compile(r\"token\\s*=\\s*'[^']+'\")\n"
                         "def mask(text):\n    return text\ndef install(*streams):\n    pass\n")):
        repo = shadowed("unusable-" + label.replace(" ", "-"), filter_text=text)
        for script in ("sanitize-export.py", "sanitize-verify.py", "sanitize-dryrun.py"):
            status, out, err = tool(repo / "tools" / script, "--source", repo)
            expect(f"{script}: a filter with {label}: one fixed line and status 2 (exit {status}: {err[-200:]!r})",
                   status == 2 and out == "" and err == f"{script[:-3]}: its modules or its output filter could not be loaded; it stops here\n")


def main():
    repo, other, private, ids = build()
    status, out, pub, mapping = export(repo, other, private, "one")
    expect(f"the export succeeds (exit {status}: {out})", status == 0)
    m = read_map(mapping)
    show = lambda rev, path: git(pub, "show", f"{rev}:{path}")
    tip = m[ids["cite"]]
    count = git(repo, "rev-list", "--count", "main")
    expect("one published commit per original, map complete",
           len(m) == int(count) and git(pub, "rev-list", "--count", "--all") == count and len(set(m.values())) == len(m))
    expect("the merge keeps both parents, in their order",
           git(pub, "rev-list", "--parents", "-1", m[ids["merge"]]).split()[1:]
           == [m[p] for p in git(repo, "rev-list", "--parents", "-1", ids["merge"]).split()[1:]])
    expect("the empty commit stays, empty",
           git(pub, "log", "--format=%s", "--all").count("An empty commit") == 1)
    record = show(tip, "docs/record.md")
    expect("the planted machine path is replaced by its private literal rule",
           MOUNT not in record and "17% of the drive that holds the repository" in record)
    expect("the run identifier is written <id>", "local/tmp/vm-way-lsm-<id>/serial.log" in record and RUN_ID not in record)
    expect("code that formats a run name is untouched",
           show(tip, "runner.py").endswith((FORMATTED + FORMATTED_HEX).rstrip("\n")))
    expect("a hexadecimal run folder in a record is written <id>",
           "local/tmp/way-auditquote/replay-run-<id>/serial.log" in record and REPLAY not in record)
    expect("rule line 20 also takes an all-digit suffix and the suite prefixes it did not know",
           "Gate gate-test-<id> and shutdown-<id>" in record and GATE_DIGITS not in record and SHUTDOWN_HEX not in record)
    expect("the instance seed's date-time id is written <id>", "seed way-instance-<id>" in record and INSTANCE_ID not in record)
    expect("an all-zero placeholder is left as it is", f"measured with {PLACEHOLDER}" in record)
    expect("the Secure Boot suite's walk folder is written <id>",
           "local/tmp/way-secureboot/w-<id>" in record and SB_WALK not in record)
    expect("a hexadecimal run folder in a commit message is written <id>",
           "(replay-run-<id>) stopped" in git(pub, "log", "--format=%B", "main") and REPLAY_MSG not in git(pub, "log", "--format=%B", "main"))
    expect("a blob that is binary only after its first 8000 bytes passes byte for byte",
           git(pub, "rev-parse", f"{tip}:late.bin") == git(repo, "rev-parse", f"{ids['cite']}:late.bin"))
    import email.utils
    patch_name = git(repo, "ls-tree", "--name-only", f"{ids['cite']}:kernel/series")
    before = git(repo, "show", f"{ids['cite']}:kernel/series/{patch_name}").split("\n")
    after = git(pub, "show", f"{tip}:kernel/series/{patch_name}").split("\n")
    changed = [(a, b) for a, b in zip(before, after) if a != b]
    expect("a patch's Date: header is the same instant in UTC, and nothing else in the patch changed",
           len(before) == len(after) and len(changed) == 1 and changed[0][1].endswith("+0000")
           and email.utils.parsedate_to_datetime(changed[0][0][6:]) == email.utils.parsedate_to_datetime(changed[0][1][6:]))
    applied = SCRATCH / "applied"
    git(SCRATCH, "clone", "-q", str(other), str(applied))
    patch_file = SCRATCH / "published.patch"
    patch_file.write_text("\n".join(after) + ("" if after[-1] == "" else "\n"))
    git(applied, "am", "-q", str(patch_file))
    expect("the patch with its UTC date still applies and gives the same tree",
           git(applied, "rev-parse", "HEAD^{tree}") == git(other, "rev-parse", f"{ids['kernel_change']}^{{tree}}"))
    expect("the report lists every rewritten word with its path and line",
           f"rewritten docs/ids.md (blob " in out and f":1: {ids['second'][:7]} -> {m[ids['second']][:7]}" in out
           and f"rewritten commit:{ids['cite'][:12]}:1: {ids['second'][:7]} -> " in out)
    expect("the report lists no run-name shape left", "run-name shapes left in the export: 0" in out)
    first_pub = m[ids["first"]]
    expect("a file that exists only in the past is cleaned in its past version",
           show(first_pub, "past.txt") == "old note on the drive" and "past.txt" not in git(pub, "ls-tree", "--name-only", tip))
    expect("the renamed file keeps its content and new name",
           "runner.py" in git(pub, "ls-tree", "--name-only", tip) and "run.py" in git(pub, "ls-tree", "--name-only", first_pub))
    blob_src = git(repo, "rev-parse", f"{ids['cite']}:shot.png")
    expect("a binary blob passes byte for byte (the same id)", git(pub, "rev-parse", f"{tip}:shot.png") == blob_src)
    modes = lambda r, rev: sorted(l.split()[0] + l.split("\t")[1] for l in git(r, "ls-tree", "-r", rev).splitlines())
    expect("file modes are the same (executable, symbolic link)", modes(repo, ids["cite"]) == modes(pub, tip)
           and any(x.startswith("100755") for x in modes(pub, tip)) and any(x.startswith("120000") for x in modes(pub, tip)))
    doc = show(tip, "docs/ids.md")
    expect("a 7-character outer id in a document becomes its published id at 7 or more",
           f"Outer commit {m[ids['second']][:7]}" in doc and ids["second"][:7] not in doc)
    expect("a full outer id in a document becomes the full published id", m[ids["merge"]] in doc and ids["merge"] not in doc)
    expect("an id of the other repository is left", f"kernel {ids['kernel'][:9]}" in doc)
    expect("an id of a rebased-away commit becomes the published copy of its rebased commit",
           f"rebased {m[ids['picked']][:7]}" in doc and ids["gone"][:7] not in doc)
    message = git(pub, "log", "-1", "--format=%B", tip)
    expect("ids in a commit message are rewritten, the other repository's kept",
           f"Cite {m[ids['second']][:7]} and {m[ids['merge']][:10]}" in message and ids["kernel"][:12] in message)
    expect("an id in an older message is rewritten too",
           f"follows {first_pub[:7]}" in git(pub, "log", "-1", "--format=%s", m[ids["second"]]))
    src_times = git(repo, "log", "--format=%an %ae %at %ct %ai", "main")
    pub_times = git(pub, "log", "--format=%an %ae %at %ct %ai", "main")
    expect("identities kept, the same instants, written in UTC",
           [l.rsplit(" ", 3)[0] for l in src_times.splitlines()] == [l.rsplit(" ", 3)[0] for l in pub_times.splitlines()]
           and all(l.endswith("+0000") for l in pub_times.splitlines()) and "-0500" in src_times)
    status, out, pub2, mapping2 = export(repo, other, private, "two")
    expect("a second export gives the same ids", status == 0 and mapping2.read_text() == mapping.read_text()
           and git(pub2, "rev-parse", "main") == git(pub, "rev-parse", "main"))
    status, out, keep, keep_map = export(repo, other, private, "keep", "--timezone", "keep")
    expect("--timezone keep keeps the offsets", status == 0 and "-0500" in git(keep, "log", "-1", "--format=%ai", "main"))

    verify = lambda pub_repo, mp, *extra: tool(VERIFY, "--source", repo, "--export", pub_repo, "--map", mp,
                                               "--rules", RULES, "--private", private, "--other-repo", other, *extra)
    status, out, err = verify(pub, mapping)
    expect(f"the verifier passes the export (exit {status}: {out}{err})", status == 0 and "sanitize-verify: PASS" in out)
    expect("the verifier shows the tip's changed paths", "docs/record.md: 5 lines by rules" in out and "docs/ids.md:" in out)
    status, out, err = verify(keep, keep_map, "--timezone", "keep")
    expect(f"the verifier passes the export with kept offsets (exit {status})", status == 0)
    status, out, err = verify(keep, keep_map)
    expect("the verifier refuses offsets that are not UTC when UTC is asked", status == 1)
    lines = mapping.read_text().splitlines()
    bad_map = SCRATCH / "bad.map"
    bad_map.write_text("\n".join([lines[1].split()[0] + " " + lines[0].split()[1],
                                  lines[0].split()[0] + " " + lines[1].split()[1]] + lines[2:]) + "\n")
    status, out, err = verify(pub, bad_map)
    expect("the verifier refuses a map that swaps two commits", status == 1 and "FAIL" in out)
    bare_private = SCRATCH / "none.private"
    bare_private.write_text("# no literal rules\n")
    status, out, other_pub, other_map = export(repo, other, bare_private, "norules")
    status, out, err = verify(other_pub, other_map)
    expect("the verifier refuses an export that misses a replacement of the rules",
           status == 1 and "beyond the rules" in out)

    # The gated dry run: every check passes and only then the PASS line; a failing check stops it.
    dry = lambda name, *extra: tool(DRYRUN, "--source", repo, "--work", SCRATCH / name, "--kernel", other,
                                    "--rules", RULES, "--no-host-suite", *extra)
    status, out, err = dry("dry-ok", "--private", private)
    expect(f"the dry run passes every gate and ends with its PASS line (exit {status}: {out[-600:]}{err[-300:]})",
           status == 0 and out.strip().splitlines()[-1].startswith("sanitize-dryrun: PASS (")
           and "left out by request: freeze, check-series, host-suite" in out)
    status, out, err = dry("dry-fail", "--private", bare_private)
    expect(f"a failing check stops the dry run, names itself and prints no PASS line (exit {status})",
           status == 1 and "sanitize-dryrun: FAIL at history-check" in out and "sanitize-dryrun: PASS" not in out
           and "sanitize-dryrun: ok messages" not in out)
    git(repo, "tag", "a-tag")
    status, out, err = dry("dry-freeze", "--private", private, "--freeze-check")
    expect(f"the freeze gate refuses a source with a tag (exit {status})",
           status == 1 and "sanitize-dryrun: FAIL at freeze" in out and "refs/tags/a-tag" in out)
    git(repo, "tag", "-d", "a-tag")

    # Path rules, unused by default: drop a path and replace one, through the whole history.
    content = SCRATCH / "replacement.txt"
    content.write_text("replaced\n")
    path_rules = SCRATCH / "path-rules.txt"
    path_rules.write_text(RULES.read_text().replace("local/sanitize/rules.private", "rules.private")
                          + "drop-path | path:shot.png | - | - | a screenshot that is not published\n"
                          + "replace-path | path:docs/record.md | - | replacement.txt | a record that is published in another form\n")
    status, out, paths, paths_map = export(repo, other, private, "paths", rules=path_rules)
    pm = read_map(paths_map)
    expect(f"path rules: the export succeeds (exit {status}: {out})", status == 0)
    expect("a dropped path is in no commit", all("shot.png" not in git(paths, "ls-tree", "-r", "--name-only", c) for c in pm.values()))
    expect("a replaced path has the given content in every commit",
           all(git(paths, "show", f"{c}:docs/record.md") == "replaced" for c in pm.values()))
    status, out, err = tool(VERIFY, "--source", repo, "--export", paths, "--map", paths_map, "--rules", path_rules,
                            "--private", private, "--other-repo", other)
    expect(f"the verifier passes the path-rule export (exit {status}: {out}{err})", status == 0)

    # A run-name form the rules do not know shows up in the report, and --strict stops on it.
    novel = SCRATCH / "novel"
    novel.mkdir()
    git(novel, "init", "-q", "-b", "main")
    novel_tmp = "local/tmp/way-x/novel." + "Ab3d" + "E9qZ"
    novel_hex = "case-" + "1a2b" + "3c4d"
    (novel / "record.md").write_text(f"see {novel_tmp}/log\n")
    History().commit(novel, f"Runs in local/tmp/way-x/{novel_hex}")
    status, out, *_ = export(novel, other, private, "novel", "--strict")
    expect(f"a run name of an unknown form is listed with path and line, and --strict stops (exit {status})",
           status == 1 and f"run-name mktemp-suffix record.md (blob " in out and novel_tmp in out
           and f"run-name hex-suffix commit:" in out and novel_hex in out)
    status, out, err = tool(VERIFY, "--source", novel, "--export", SCRATCH / "novel.git", "--map", SCRATCH / "novel.map",
                            "--rules", RULES, "--private", private, "--other-repo", other)
    expect("the verifier refuses an export with a run name left", status == 1 and "run name is left" in out)
    ok_rules = SCRATCH / "ok-rules.txt"
    ok_rules.write_text(RULES.read_text() + f"run-name-ok | all | {novel_tmp} | - | a made-up folder name of a test\n"
                        f"run-name-ok | all | {novel_hex} | - | a made-up case name of a test\n")
    status, out, *_ = export(novel, other, private, "novel-ok", "--strict", rules=ok_rules)
    expect(f"run-name-ok rules explain such words (exit {status})", status == 0 and "run-name shapes left in the export: 0" in out)
    # Words of a run-name shape that are no runs: each rule acts in its own scope only.
    shapes = SCRATCH / "shapes"
    shapes.mkdir()
    (shapes / 'tools/instance/debian').mkdir(parents=True)
    shutil.copyfile(ROOT / 'tools/instance/debian/archive-pins', shapes / 'tools/instance/debian/archive-pins')
    git(shapes, "init", "-q", "-b", "main")
    snap = "2026" + "1118T000000Z"
    run_dated = "run-" + "2026" + "0102-030405"
    (shapes / "pins").write_text(f"snapshot {snap}\n")
    (shapes / "copy").write_text(f"snapshot {snap}\n")  # the same blob at a path no rule names
    (shapes / "case.md").write_text(f"see local/tmp/way-x/{novel_hex}/log\n")
    (shapes / "other.md").write_text(f"see local/tmp/way-x/{novel_hex}/log\n")
    (shapes / "time.txt").write_text("at " + "2026" + "1031T211000 local\n")  # no Z: another form
    History().commit(shapes, f"Asked for {snap}; the build {run_dated} passed")
    shape = r"(?<![0-9A-Za-z])20[0-9]{6}T[0-9]{6}Z(?![0-9A-Za-z])"
    scoped = SCRATCH / "scoped-rules.txt"
    scoped.write_text(RULES.read_text() + f"run-shape-ok | path:pins | {shape} | - | the snapshot time of a made-up pin file\n"
                      f"run-name-ok | path:case.md | {novel_hex} | - | a made-up case name of one file\n")
    status, out, shapes_pub, shapes_map = export(shapes, other, private, "shapes", "--strict", rules=scoped)
    left = [l for l in out.splitlines() if l.startswith("  run-name ")]
    expect('the Debian archive pins have their scoped public archive-time rule',
           not any('tools/instance/debian/archive-pins' in line for line in left))
    expect(f"run-name rules explain words in their scope only (exit {status}: {left})",
           status == 1 and len(left) == 3 and any("copy (blob " in l and snap[:15] in l for l in left)
           and any("other.md (blob " in l for l in left) and any("time.txt (blob " in l for l in left)
           and not any(" pins (blob " in l or "case.md" in l or "commit:" in l for l in left))
    expect("the report counts the words each such rule explained",
           any(l.startswith("rule scoped-rules.txt:") and "run-shape-ok path:pins: 1 run-name words explained" in l
               for l in out.splitlines()))
    message = git(shapes_pub, "log", "-1", "--format=%B", "main")
    expect("a build run named by its date and time is written <id>; a snapshot day in a message is left",
           "the build run-<id> passed" in message and run_dated not in message and f"Asked for {snap}" in message)
    status, out, err = tool(VERIFY, "--source", shapes, "--export", shapes_pub, "--map", shapes_map, "--rules", scoped,
                            "--private", private, "--other-repo", other)
    fails = [l for l in out.splitlines() if "run name is left" in l]
    expect(f"the verifier judges the same words by the same scopes (exit {status}: {fails})",
           status == 1 and len(fails) == 3 and any(l.startswith("FAIL copy (") for l in fails)
           and not any(l.startswith(("FAIL pins (", "FAIL case.md", "FAIL message")) for l in fails))
    scoped.write_text(scoped.read_text() + f"run-shape-ok | path:copy | {shape} | - | the snapshot time of its copy\n"
                      f"run-name-ok | path:other.md | {novel_hex} | - | a made-up case name of the other file\n"
                      "run-name-ok | path:time.txt | " + "2026" + "1031T211000 | - | a made-up local time of a test\n")
    status, out, shapes_pub2, shapes_map2 = export(shapes, other, private, "shapes2", "--strict", rules=scoped)
    expect(f"with a rule for each place the strict export passes (exit {status})", status == 0)
    status, out, err = tool(VERIFY, "--source", shapes, "--export", shapes_pub2, "--map", shapes_map2, "--rules", scoped,
                            "--private", private, "--other-repo", other)
    expect(f"and so does the verifier (exit {status}: {out[-300:]})", status == 0)
    status, out, err = tool(DRYRUN, '--source', shapes, '--work', SCRATCH / 'dry-image-env', '--kernel', other,
                            '--private', private, '--rules', scoped, '--no-host-suite')
    expect('the dry run accepts the retained image pin', status == 0 and 'sanitize-dryrun: PASS' in out)
    broken = SCRATCH / "broken-shape.txt"
    broken.write_text(RULES.read_text() + "run-shape-ok | all | 20[0-9 | - | an unclosed set of a test\n")
    status, out, *_ = export(shapes, other, private, "broken-shape", rules=broken)
    expect(f"a run-shape-ok rule that is no regular expression is refused (exit {status})",
           status == 2 and "not a regular expression" in out)

    # The dry run's messages gate and the export's own history allow-list.
    allowed = SCRATCH / "allowed"
    (allowed / "tools").mkdir(parents=True)
    for name in ("publish-check.py", "sanitize-export.py", "redact-streams.py", "machine-names.py"):
        shutil.copy(SCRIPT_DIR / name, allowed / "tools" / name)
    (allowed / "tools/publish-allow.txt").write_text("# nothing\n")
    git(allowed, "init", "-q", "-b", "main")
    seed = SLASH + "mn" + "t"
    past = History().commit(allowed, f"The guest's seed lines name {seed} as the default seed does")
    entry = (f"machine-path | commit | sha256:{hashlib.sha256(seed.encode()).hexdigest()} | commit:{past} | "
             "the test guest's own seed mount in a past message\n")
    (allowed / "tools/publish-allow-history.txt").write_text(entry)
    (allowed / "tools/publish-freeze.txt").write_text(f"since {past}\n")
    History().commit(allowed, "The freeze and the history allow-list")
    status, out, err = tool(DRYRUN, "--source", allowed, "--work", SCRATCH / "dry-allowed", "--kernel", other,
                            "--private", private, "--rules", RULES, "--no-host-suite")
    expect(f"the messages gate allows a mount path the export's history allow-list allows in that message "
           f"(exit {status}: {out[-400:]}{err[-200:]})",
           status == 0 and "1 mount paths allowed by entries of the history allow-list" in out)
    (allowed / "tools/publish-allow-history.txt").write_text("# nothing\n")
    History().commit(allowed, "Without the entry")
    status, out, err = tool(DRYRUN, "--source", allowed, "--work", SCRATCH / "dry-unallowed", "--kernel", other,
                            "--private", private, "--rules", RULES, "--no-host-suite")
    expect(f"without the entry the mount path in that message stops the dry run (exit {status}: {out[-300:]})",
           status == 1 and "sanitize-dryrun: FAIL at history-check" in out)
    # The messages gate itself: an entry of the tree allow-list lets the history check pass, and
    # the messages gate reads only the history allow-list, so it must refuse the mount.
    (allowed / "tools/publish-allow.txt").write_text(
        f"machine-path | commit | {seed} | the test guest's own seed mount, an entry the messages gate does not read\n"
        f"machine-path | tools/publish-allow.txt | {seed} | the entry above names the mount itself\n")
    History().commit(allowed, "The mount allowed by the tree allow-list only")
    status, out, err = tool(DRYRUN, "--source", allowed, "--work", SCRATCH / "dry-messages", "--kernel", other,
                            "--private", private, "--rules", RULES, "--no-host-suite")
    expect(f"the messages gate refuses a mount path no history entry allows in that message (exit {status}: {out[-300:]})",
           status == 1 and "sanitize-dryrun: FAIL at messages" in out)
    # A mount glued to a letter is no path to the history check (it reads a message byte by byte
    # as Latin-1: the last byte of the UTF-8 letter is a letter there); an entry for the bare
    # mount in that message does not let the messages gate pass it.
    glued = SCRATCH / "glued"
    (glued / "tools").mkdir(parents=True)
    for name in ("publish-check.py", "sanitize-export.py", "redact-streams.py", "machine-names.py"):
        shutil.copy(SCRIPT_DIR / name, glued / "tools" / name)
    (glued / "tools/publish-allow.txt").write_text("# nothing\n")
    git(glued, "init", "-q", "-b", "main")
    (glued / "msg").write_bytes("Copied to b\u00ea".encode() + seed.encode() + b"/disk\n")
    git(glued, "commit", "-q", "--allow-empty", "-F", str(glued / "msg"))
    (glued / "msg").unlink()
    past_glued = git(glued, "rev-parse", "HEAD")
    (glued / "tools/publish-allow-history.txt").write_text(
        f"machine-path | commit | sha256:{hashlib.sha256(seed.encode()).hexdigest()} | commit:{past_glued} | "
        "the bare mount, allowed in that message\n")
    (glued / "tools/publish-freeze.txt").write_text(f"since {past_glued}\n")
    History().commit(glued, "The freeze and the history allow-list")
    status, out, err = tool(DRYRUN, "--source", glued, "--work", SCRATCH / "dry-glued", "--kernel", other,
                            "--private", private, "--rules", RULES, "--no-host-suite")
    expect(f"a mount the history check does not see as a path is refused by the messages gate (exit {status}: "
           f"{out[-300:]})", status == 1 and "sanitize-dryrun: FAIL at messages" in out)

    # The messages gate never allows a mount in the tip's message, whatever the history
    # allow-list says (checked directly: a history entry cannot name the commit whose tree holds it).
    import importlib.util
    spec = importlib.util.spec_from_file_location("sanitize_dryrun", DRYRUN)
    dryrun = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dryrun)

    class Everything:
        def covers(self, *args):
            return True
    body = b"Copied to " + seed.encode() + b"/disk\n"
    gate = getattr(dryrun, "mount_allowed", None)
    expect("the messages gate allows an allowed mount in a past message, never in the tip's",
           gate is not None and gate(Everything(), body, 10, "a" * 40, "b" * 40)
           and not gate(Everything(), body, 10, "b" * 40, "b" * 40) and not gate(None, body, 10, "a" * 40, "b" * 40))

    # The tracked run-shape-ok rules explain the archive's times only: nothing glued to them, and
    # where a place has only ever named a day of the archive, nothing but its midnight.
    tight = SCRATCH / "tight"
    (tight / "tests/way-debpin").mkdir(parents=True)
    (tight / "tests/way-tools").mkdir(parents=True)
    # the two places' scripts, named in pieces: this test runs neither (tests/way-tools/boot-names.py)
    debpin, tools_run = "tests/way-debpin/" + "run.s" + "h", "tests/way-tools/" + "run.s" + "h"
    noon = "2026" + "1101T120000Z"
    glued_time = "probe-" + "2026" + "1118T000000Z"
    apt = "snapshot.debian.org_archive_debian_" + "2026" + "1118T000000Z" + "_dists_trixie_InRelease"
    (tight / debpin).write_text(f"want {noon}\n")
    (tight / tools_run).write_text(f"dir {glued_time}\nlist {apt}\n")
    git(tight, "init", "-q", "-b", "main")
    History().commit(tight, "Probe " + "run_" + "2026" + "1118T000000Z" + " done")
    status, out, *_ = export(tight, other, private, "tight", "--strict")
    left = [l for l in out.splitlines() if l.startswith("  run-name ")]
    expect(f"a time of day where only days were named, a name glued to a time with - and a message's _ form are "
           f"listed; APT's list file name is not ({left})",
           status == 1 and len(left) == 3 and any(debpin in l for l in left)
           and any(tools_run in l and ":1:" in l for l in left)
           and any(l.startswith("  run-name date-time commit:") for l in left))

    # Each widened form of the leftover detector is listed (none of them was before).
    wide = SCRATCH / "wide"
    wide.mkdir()
    git(wide, "init", "-q", "-b", "main")
    (wide / "record.md").write_text("".join(f"see {w}/x\n" for w in WIDENED[:5]))
    History().commit(wide, f"Stopped {WIDENED[5]} early; the run {WIDENED[6]} failed")
    status, out, *_ = export(wide, other, private, "wide", "--strict")
    missing = [w for w in WIDENED if w.split("/")[-1] not in out]
    expect(f"every widened run-name form is listed and --strict stops (exit {status}; missing {missing})",
           status == 1 and not missing and "run-name tempfile-suffix" in out and "run-name pid-suffix commit:" in out
           and "run-name mktemp-suffix commit:" in out)

    # Every option of the dry run reaches every tool it stands for.
    status, out, err = tool(DRYRUN, "--source", novel, "--work", SCRATCH / "dry-rules", "--kernel", other,
                            "--private", private, "--rules", ok_rules, "--no-host-suite")
    expect(f"the dry run gives its --rules to the exports and the verifier (exit {status}: {out[-300:]})",
           status == 0 and all(str(ok_rules) in (SCRATCH / "dry-rules/proof" / f).read_text()
                               for f in ("export-report1.txt", "export-report2.txt", "verify.txt")))
    extra = SCRATCH / "extra"
    extra.mkdir()
    git(extra, "init", "-q", "-b", "main")
    status, out, err = dry("dry-other", "--private", private, "--other-repo", extra)
    reports = [(SCRATCH / "dry-other/proof" / f).read_text() if (SCRATCH / "dry-other/proof" / f).exists() else ""
               for f in ("export-report1.txt", "export-report2.txt", "verify.txt")]
    expect(f"the dry run gives every --other-repo to the exports as to the verifier (exit {status})",
           status == 0 and all(f"other repositories: {other.resolve()} {extra.resolve()}" in r for r in reports))
    status, out, err = dry("dry-tree", "--private", private, "--series-tree", "0" * 40)
    expect(f"an option no gate would use is refused (--series-tree without --check-series; exit {status})",
           status == 2 and "--check-series" in err and not (SCRATCH / "dry-tree").exists())

    # The date step of a series refresh: format-patch output written in UTC, checked, still applying.
    kern = SCRATCH / "kern"
    kern.mkdir()
    git(kern, "init", "-q", "-b", "main")
    (kern / "a.c").write_text("int a;\n")
    git(kern, "add", "-A")
    git(kern, "commit", "-q", "-m", "base", date="2026-11-13 09:00:00 -0500")
    git(kern, "tag", "base-v1")
    (kern / "a.c").write_text("int a;\nint b;\n")
    git(kern, "commit", "-q", "-am", "one change\n\nDate: Sat, 14 Nov 2026 23:30:00 -0500 is a body line",
        date="2026-11-14 23:30:00 -0500")
    series = SCRATCH / "series"
    git(kern, "format-patch", "-q", "-o", str(series), "base-v1..main")
    patches = sorted(series.glob("*.patch"))
    dates = SCRIPT_DIR / "patch-dates-utc.py"
    first = subprocess.run([sys.executable, "-B", str(dates), "--check", *map(str, patches)], capture_output=True, text=True)
    run = subprocess.run([sys.executable, "-B", str(dates), *map(str, patches)], capture_output=True, text=True)
    second = subprocess.run([sys.executable, "-B", str(dates), "--check", *map(str, patches)], capture_output=True, text=True)
    text = patches[0].read_text()
    expect(f"the date step writes the header in UTC, leaves the body, and --check tells the two apart "
           f"({first.returncode}, {run.returncode}, {second.returncode})",
           first.returncode == 1 and run.returncode == 0 and second.returncode == 0
           and "\nDate: Sun, 15 Nov 2026 04:30:00 +0000\n" in text
           and "Date: Sat, 14 Nov 2026 23:30:00 -0500 is a body line" in text)
    again = SCRATCH / "kern-again"
    git(SCRATCH, "clone", "-q", "-b", "main", str(kern), str(again))
    git(again, "reset", "-q", "--hard", "base-v1")
    git(again, "am", "-q", str(patches[0]))
    expect("the patch with its UTC date applies and gives the same tree",
           git(again, "rev-parse", "HEAD^{tree}") == git(kern, "rev-parse", "main^{tree}"))

    # Refusals.
    short = SCRATCH / "short-rules.txt"
    short.write_text("pattern | all | x+ | y | too short\n")
    status, out, *_ = export(repo, other, private, "short", rules=short)
    expect(f"a rule without a written reason is refused (exit {status})", status == 2)
    status, out, *_ = export(repo, other, SCRATCH / "missing.private", "missing")
    expect(f"a missing private rules file is refused (exit {status})", status == 2 and "not there" in out)
    status, out, *_ = export(repo, other, private, "one")
    expect(f"an existing output is never overwritten (exit {status})", status == 2)
    # A citation of a commit that is in no exported history and has no rebased copy dangles.
    git(repo, "checkout", "-q", "-b", "lost")
    (repo / "lost.txt").write_text("lost\n")
    lost = History().commit(repo, "Lost work")
    git(repo, "checkout", "-q", "main")
    git(repo, "branch", "-q", "-D", "lost")
    (repo / "docs/ids.md").write_text(f"See {lost[:8]}.\n")
    History().commit(repo, "Cite lost work")
    status, out, *_ = export(repo, other, private, "dangling", "--strict")
    expect(f"--strict refuses a dangling citation (exit {status})", status == 1 and f"dangling {lost[:8]}" in out)
    status, out, *_ = export(repo, other, private, "dangling-lax")
    expect(f"without --strict a dangling citation is reported, the export written (exit {status})",
           status == 0 and f"dangling {lost[:8]}" in out)

    # An alias rule pins a rebased copy for a citation whose old object is gone from the store.
    git(repo, "checkout", "-q", "-b", "pruned")
    (repo / "pruned.txt").write_text("pruned\n")
    old = History().commit(repo, "Pruned work")
    git(repo, "checkout", "-q", "main")
    git(repo, "cherry-pick", old, date="2026-11-19 12:00:00 -0500")
    copy = git(repo, "rev-parse", "HEAD")
    git(repo, "branch", "-q", "-D", "pruned")
    (repo / "docs/ids.md").write_text(f"See {old[:9]}.\n")
    History().commit(repo, "Cite pruned work")
    for name in ("ORIG_HEAD", "CHERRY_PICK_HEAD"):
        if (repo / ".git" / name).exists():
            git(repo, "update-ref", "-d", name)
    git(repo, "reflog", "expire", "--expire=now", "--all")
    git(repo, "gc", "-q", "--prune=now")
    status, out, pruned_pub, _ = export(repo, other, private, "pruned", "--strict")
    expect(f"without an alias rule a citation of a pruned commit names nothing and is left (exit {status})",
           status == 0 and git(pruned_pub, "show", "main:docs/ids.md") == f"See {old[:9]}.")
    alias_rules = SCRATCH / "alias-rules.txt"
    alias_rules.write_text(RULES.read_text() + f"alias | all | {old} | {copy} | the rebased copy of a pruned commit\n")
    status, out, alias_pub, alias_map = export(repo, other, private, "alias", "--strict", rules=alias_rules)
    am = read_map(alias_map)
    expect(f"an alias rule rewrites it into the copy's published id (exit {status}: {out})",
           status == 0 and am and f"See {am[copy][:9]}." == git(alias_pub, "show", "main:docs/ids.md"))
    status, out, err = tool(VERIFY, "--source", repo, "--export", alias_pub, "--map", alias_map, "--rules", alias_rules,
                            "--private", private, "--other-repo", other)
    expect(f"the verifier accepts the aliased citation (exit {status}: {out}{err})", status == 0)
    alias_rules.write_text(RULES.read_text() + f"alias | all | {old[:20]} | {copy} | the rebased copy of a pruned commit\n")
    status, out, *_ = export(repo, other, private, "alias-short", rules=alias_rules)
    expect(f"an alias names full ids (exit {status})", status == 2)
    stream_cases(other, private)
    import_path_cases(other, private)

    if not wrong:
        shutil.rmtree(SCRATCH)
        print(f"sanitize-export-test: PASS ({cases} cases)")
        return 0
    print(f"sanitize-export-test: FAIL ({wrong} of {cases} cases)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
