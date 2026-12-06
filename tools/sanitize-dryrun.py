#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Export a repository's history and prove the export, every check a gate.

Usage:
  sanitize-dryrun.py --source REPO --work DIR --private FILE --kernel REPO [--ref NAME]
                     [--other-repo REPO ...] [--freeze-check] [--check-series DOWNLOADS]
                     [--no-host-suite]

The source is only read: it is cloned (bare, objects copied, unreachable ones too) into
WORK/src.git, and with --ref the clone's main is set to that branch (the clone only). WORK must
not exist. Every check below is a gate: the first that fails stops the run with
`sanitize-dryrun: FAIL at <gate>: <why>` and exit 1; the line `sanitize-dryrun: PASS` is printed
only when every gate passed. Each gate's output is saved in WORK/proof/. On a machine it cannot
judge (its host or account name is one the project gives its own guests, tools/machine-names.py)
it prints `sanitize-dryrun: REFUSED <why>` and exits 2 before WORK is made.

Gates, in order:
  freeze        (--freeze-check) the source holds no ref but refs/heads/main: no other branch,
                tag, note, stash, replace or remote ref, which the export would not carry
  export        two exports with --strict (no dangling or ambiguous citation, no run name left)
  determinism   the two maps, refs and object sets are identical
  verify        tools/sanitize-verify.py over every commit (structure, records, trees, texts,
                ids, leftovers), with the kernel and every --other-repo
  structure     commit, merge and root counts equal; the parent graph mapped back through the
                map is the original's; git fsck --full --strict
  history-check tools/publish-check.py --history on a checkout of the export (the export's own
                check and allow-list when it has them, else this checkout's)
  messages      every published commit message: no run-name shape (less what the run-name-ok
                and run-shape-ok rules of scope all or messages explain), no literal of the
                private rules, no data or removable-drive mount path (but one that an entry of
                the export's own history allow-list, tools/publish-allow-history.txt, allows in
                that commit's message, never in the tip's), no host or user name
  tip           the tips' trees: the same paths, modes and types; every binary blob the same id
  patch-dates   every Date: header of kernel/series/*.patch at the published tip in UTC
  check-series  (--check-series DOWNLOADS) replay the published tip offline. For a pinned
                kernel, its materialize-kernel.py must reproduce its tree and commit. Older
                tips use their tree check (or this checkout's check in a copy of a tip that
                predates it). --series-tree supplies a missing historical tree pin.
  host-suite    at the published tip: sh tests/way-tools/run.sh and sh tools/publish-check.sh
                (left out only with --no-host-suite, and the PASS line then says so)
The rules, the private rules and every foreign repository (--kernel first, then each
--other-repo) are given alike to both exports, the verifier and the messages gate; an option
that no gate would use (--series-tree without --check-series) is refused.
No network (check-series runs offline); nothing outside WORK is written.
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
    import tempfile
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
        raise ImportError("sanitize-dryrun: its modules or its output filter could not be loaded")
    _real[1].write("sanitize-dryrun: its modules or its output filter could not be loaded; it stops here\n")
    _real[1].flush()
    __import__("posix")._exit(2)

HERE = Path(__file__).resolve().parent

spec = importlib.util.spec_from_file_location("sanitize_export", HERE / "sanitize-export.py")
sx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sx)
spec = importlib.util.spec_from_file_location("publish_check", HERE / "publish-check.py")
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)
MOUNT = re.compile(rb"(?<![\w.$/-])/(?:data|mnt|media|Volumes|run/media)(?=[/\s'\"`)\],;:]|$)")


class Stop(Exception):
    pass


class Run:
    def __init__(self, args):
        self.args = args
        self.work = Path(args.work).resolve()
        self.proof = self.work / "proof"
        self.env = dict(os.environ, TMPDIR=str(self.work / "tmp"), GIT_NO_REPLACE_OBJECTS="1")
        self.passed = []

    def sh(self, *cmd, cwd=None, env=None, save=None, check=True):
        run = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env or self.env, capture_output=True, text=True,
                             errors="replace")
        if save:
            save_masked(self.proof / save, f"$ {' '.join(map(str, cmd))}\n{run.stdout}{run.stderr}\nexit {run.returncode}\n")
        if check and run.returncode:
            raise Stop(f"`{' '.join(map(str, cmd[:4]))} ...` exit {run.returncode}: "
                       f"{(run.stderr or run.stdout).strip().splitlines()[-1:] or ''}")
        return run

    def git(self, repo, *args):
        return self.sh("git", "-C", repo, *args).stdout

    def gate(self, name, function):
        try:
            detail = function()
        except Stop as stop:
            print(f"sanitize-dryrun: FAIL at {name}: {stop}")
            raise
        self.passed.append(name)
        print(f"sanitize-dryrun: ok {name}" + (f": {detail}" if detail else ""))
        sys.stdout.flush()

    # --- gates ---------------------------------------------------------------------------
    def clone(self):
        a = self.args
        self.src = self.work / "src.git"
        self.sh("git", "clone", "-q", "--bare", "--no-hardlinks", a.source, self.src)
        if a.ref != "main":
            self.git(self.src, "update-ref", "refs/heads/main", f"refs/heads/{a.ref}")
        tip = self.git(self.src, "rev-parse", "main").strip()
        count = self.git(self.src, "rev-list", "--count", "main").strip()
        refs = self.git(a.source, "for-each-ref", "--format=%(refname)")
        save_masked(self.proof / "source.txt", f"source {a.source} ref {a.ref}: {tip}, {count} commits\n"
                                               f"refs of the source:\n{refs}")
        return f"{a.ref} = {tip[:12]}, {count} commits"

    def freeze(self):
        refs = self.git(self.args.source, "for-each-ref", "--format=%(refname)").split()
        others = [r for r in refs if r != "refs/heads/main"]
        stash = self.sh("git", "-C", self.args.source, "rev-parse", "--verify", "--quiet", "refs/stash", check=False)
        if others or stash.returncode == 0:
            raise Stop(f"{len(others)} refs besides refs/heads/main: {' '.join(others[:8])}")
        return "only refs/heads/main"

    def shared(self):
        """The options the export and the verifier both take, the same for both: the rules, the
        private rules and every foreign repository (the kernel first)."""
        a = self.args
        out = ["--rules", a.rules, "--private", a.private]
        for other in [a.kernel] + a.other_repo:
            out += ["--other-repo", other]
        return out

    def export(self):
        a = self.args
        for n in (1, 2):
            cmd = [sys.executable, "-B", HERE / "sanitize-export.py", "--source", self.src, "--ref", "main",
                   "--out", self.work / f"pub{n}.git", "--map", self.work / f"map{n}.txt", *self.shared(),
                   "--report", self.proof / f"export-report{n}.txt", "--strict"]
            self.sh(*cmd, save=f"export{n}.log")
        report = (self.proof / "export-report1.txt").read_text()
        words = re.search(r"commit-id words rewritten: (\d+)", report).group(1)
        left = re.search(r"run-name shapes left in the export: (\d+)", report).group(1)
        return f"twice, --strict; {words} rewritten words listed, {left} run-name shapes left"

    def determinism(self):
        m1, m2 = (self.work / "map1.txt").read_bytes(), (self.work / "map2.txt").read_bytes()
        if m1 != m2:
            raise Stop("the two maps differ")
        r1, r2 = (self.git(self.work / f"pub{n}.git", "for-each-ref", "--format=%(objectname) %(refname)")
                  for n in (1, 2))
        o1, o2 = (self.git(self.work / f"pub{n}.git", "cat-file", "--batch-all-objects", "--batch-check")
                  for n in (1, 2))
        if r1 != r2 or o1 != o2:
            raise Stop("the two exports' refs or object sets differ")
        self.pub = self.work / "pub1.git"
        self.map = dict(line.split() for line in m1.decode().splitlines())
        return f"maps ({len(self.map)} lines), refs and {len(o1.splitlines())} objects identical"

    def verify(self):
        a = self.args
        cmd = [sys.executable, "-B", HERE / "sanitize-verify.py", "--source", self.src, "--export", self.pub,
               "--map", self.work / "map1.txt", *self.shared(), "--list", "40"]
        self.sh(*cmd, save="verify.txt")
        return "sanitize-verify: PASS"

    def structure(self):
        lines = []
        for what, args in (("commits", ["rev-list", "--count", "main"]),
                           ("merges", ["rev-list", "--count", "--merges", "main"]),
                           ("roots", ["rev-list", "--count", "--max-parents=0", "main"])):
            s, p = self.git(self.src, *args).strip(), self.git(self.pub, *args).strip()
            lines.append(f"{what}: source {s}, export {p}")
            if s != p:
                raise Stop(f"{what}: source {s}, export {p}")
        total = self.git(self.pub, "rev-list", "--count", "--all").strip()
        if total != self.git(self.src, "rev-list", "--count", "main").strip() or int(total) != len(self.map):
            raise Stop(f"the export holds {total} commits, the map {len(self.map)}")
        back = {v: k for k, v in self.map.items()}
        mapped = sorted(" ".join(back[i] for i in l.split()) for l in self.git(self.pub, "rev-list", "--parents", "main").splitlines())
        orig = sorted(self.git(self.src, "rev-list", "--parents", "main").splitlines())
        if mapped != orig:
            raise Stop("the parent graph mapped back through the map is not the original's")
        self.sh("git", "-C", self.pub, "fsck", "--full", "--strict", save="fsck.txt")
        lines.append(f"parent graph mapped back: identical ({len(orig)} commits); fsck --full --strict clean")
        save_masked(self.proof / "structure.txt", "\n".join(lines) + "\n")
        return "; ".join(lines)

    def checkout(self):
        self.co = self.work / "co"
        self.sh("git", "clone", "-q", self.pub, self.co)

    def history_check(self):
        tool = self.co / "tools/publish-check.py"
        allow = self.co / "tools/publish-allow.txt"
        if not tool.exists():
            tool, allow = HERE / "publish-check.py", HERE / "publish-allow.txt"
        run = self.sh(sys.executable, "-B", tool, "--repo", self.co, "--allow", allow, "--history", "main",
                      save="publish-history.txt")
        empty = self.work / "tmp/empty-allow.txt"
        empty.write_text("# nothing allowed\n")
        lone = self.work / "tmp/empty-allow-history.txt"
        if lone.exists():
            lone.unlink()
        used = self.sh(sys.executable, "-B", tool, "--repo", self.co, "--allow", empty, "--history", "main",
                       check=False)
        save_masked(self.proof / "publish-history-without-allow.txt", used.stdout + used.stderr)
        return f"{run.stdout.strip().splitlines()[-1]} (check {tool}, allow {allow} and its -history file)"

    def messages(self):
        rules, _ = sx.load_rules(Path(self.args.rules), self.args.private)
        literals = [r.match.encode() for r in rules if r.kind == "text"]
        ok = [r for r in rules if r.kind in ("run-name-ok", "run-shape-ok")]
        names = machine_words()
        listed = self.co / "tools/publish-allow-history.txt"
        past = pc.PastAllow(listed) if listed.exists() else None
        if past and past.errors:
            raise Stop(f"the export's history allow-list: {past.errors[0]}")
        allowed = 0
        log = subprocess.run(["git", "-C", str(self.pub), "log", "--format=%H%x1f%B%x1e", "main"],
                             capture_output=True, check=True).stdout
        tip = self.git(self.pub, "rev-parse", "main").strip()
        bad, count = [], 0
        for record in log.split(b"\x1e"):
            if not record.strip():
                continue
            count += 1
            commit, _, body = record.strip(b"\n").partition(b"\x1f")
            where = commit.decode()[:12]
            bad += [f"{where}:{l}: {shape} {w}" for shape, l, w in sx.run_names(body, ok, None)]
            bad += [f"{where}: a literal of the private rules" for lit in literals if lit in body]
            for m in MOUNT.finditer(body):
                if mount_allowed(past, body, m.start(), commit.decode(), tip):
                    allowed += 1
                    continue
                bad.append(f"{where}: a mount path")
            bad += [f"{where}: this machine's {n}" for n, rx in names if rx.search(body)]
        save_masked(self.proof / "messages.txt", f"{count} messages searched, {allowed} mount paths allowed by "
                                                 "the history allow-list\n" + "\n".join(bad) + "\n")
        if bad:
            raise Stop(f"{len(bad)} findings in messages, first: {bad[0]}")
        return (f"{count} messages: no run name, private literal, mount, host or user name"
                + (f" ({allowed} mount paths allowed by entries of the history allow-list)" if allowed else ""))

    def tip(self):
        def tree(repo):
            out = {}
            for line in self.git(repo, "ls-tree", "-r", "-z", "main").split("\0"):
                if line:
                    meta, path = line.split("\t", 1)
                    mode, kind, oid = meta.split()
                    out[path] = (mode, kind, oid)
            return out
        o, p = tree(self.src), tree(self.pub)
        if {k: v[:2] for k, v in o.items()} != {k: v[:2] for k, v in p.items()}:
            raise Stop("the tips' paths, modes or types differ")
        reader = sx.Reader(self.src)
        binary = [path for path, (mode, kind, oid) in o.items() if kind == "blob" and sx.binary(reader.read(oid)[1])]
        reader.close()
        changed = [path for path in o if o[path][2] != p[path][2]]
        if any(path in changed for path in binary):
            raise Stop("a binary blob changed at the tip")
        save_masked(self.proof / "tip.txt", f"paths {len(o)}, changed {len(changed)}, binary {len(binary)} identical\n"
                                            + "\n".join(sorted(changed)) + "\n")
        return f"{len(o)} paths, modes and types identical; {len(binary)} binary blobs identical; {len(changed)} paths changed"

    def patch_dates(self):
        patches = sorted((self.co / "kernel/series").glob("*.patch"))
        if not patches:
            return "no kernel/series/*.patch at the tip"
        self.sh(sys.executable, "-B", HERE / "patch-dates-utc.py", "--check", *patches, save="patch-dates.txt")
        return f"{len(patches)} patches, every Date: header in UTC"

    def check_series(self):
        """Verify the published kernel identity, or the tree alone for a historical tip."""
        env = dict(self.env, WL_KERNEL_OFFLINE="1", WL_KERNEL_DOWNLOADS=str(Path(self.args.check_series).resolve()),
                   WL_SERIES_SCRATCH=str(self.work / "tmp/series"))
        pins = self.co / "kernel"
        materializer = self.co / "tools/materialize-kernel.py"
        identity_files = (pins / "series.commit", pins / "series.epoch", materializer)
        if any(path.exists() for path in identity_files):
            for path in (*identity_files, pins / "series.tree"):
                if not path.is_file():
                    raise Stop(f"the published kernel identity requires {path.relative_to(self.co)}")
            if not Path(env["WL_KERNEL_DOWNLOADS"]).is_dir():
                raise Stop("the offline kernel downloads directory must exist")
            # The published materializer checks the tree during its single import. Read its
            # verified checkout back before discarding it, keeping all replay files in WORK.
            with tempfile.TemporaryDirectory(dir=self.work / "tmp", prefix="published-kernel-") as scratch:
                checkout = Path(scratch) / "linux"
                self.sh(sys.executable, "-B", materializer, "--into", checkout, cwd=self.co,
                        env=env, save="check-series.txt")
                git_env = {k: v for k, v in env.items() if not k.startswith("GIT_")}
                git_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS="1")
                actual = self.sh("git", "-C", checkout, "rev-parse", "HEAD", "HEAD^{tree}", env=git_env)
                commit = (pins / "series.commit").read_text().strip()
                tree = (pins / "series.tree").read_text().strip()
                if actual.stdout.splitlines() != [commit, tree]:
                    raise Stop("the materialized kernel differs from its published commit or tree pin")
            return f"commit {commit}, tree {tree} (the tip's materializer)"

        where, note = self.co, "the tip's own check"
        if not (self.co / "tools/check-series.sh").exists():
            where = self.work / "co-series"
            self.sh("git", "clone", "-q", self.pub, where)
            for name in ("check-series.sh", "fetch-kernel.sh"):
                if not (where / "tools" / name).exists():
                    (where / "tools" / name).write_bytes((HERE / name).read_bytes())
            note = f"this checkout's check, in a copy of the tip ({where.name})"
        if not (where / "kernel/series.tree").exists():
            if not self.args.series_tree:
                raise Stop("the published tip has no kernel/series.tree (give --series-tree)")
            if where == self.co:
                where = self.work / "co-series"
                self.sh("git", "clone", "-q", self.pub, where)
            (where / "kernel/series.tree").write_text(self.args.series_tree + "\n")
            note += f", expected tree {self.args.series_tree[:12]} given by --series-tree"
        run = self.sh("sh", "tools/check-series.sh", cwd=where, env=env, save="check-series.txt")
        return (run.stdout.strip().splitlines() or ["PASS"])[-1] + f" ({note})"

    def host_suite(self):
        if not (self.co / "tests/way-tools/run.sh").exists():
            raise Stop("the published tip has no tests/way-tools/run.sh (use --no-host-suite to leave it out)")
        env = dict(self.env, WL_TOOLS_TEST_SCRATCH=str(self.work / "tmp/way-tools-test"))
        one = self.sh("sh", "tests/way-tools/run.sh", cwd=self.co, env=env, save="host-way-tools.txt")
        line = one.stdout.strip().splitlines()[-1]
        if (self.co / "tools/publish-check.sh").exists():
            two = self.sh("sh", "tools/publish-check.sh", cwd=self.co, save="host-publish-check.txt")
            line += "; " + two.stdout.strip().splitlines()[-1]
        return line


def save_masked(path, text):
    """A proof file, written through the stream filter's mask: it holds what the tools printed."""
    path.write_text(REDACT.mask(text))


def mount_allowed(past, body, at, commit, tip):
    """Whether the history allow-list allows the mount path found at offset `at` of the message of
    `commit`: only the whole path the history check would find (a mount that check does not see
    as a path is refused), and never in the message of the tip, as in that check."""
    if past is None or commit == tip:
        return False
    found = pc.MACHINE.match(body.decode("latin-1"), at)
    return bool(found) and past.covers("machine-path", "commit", found.group(), commit)


def machine_words():
    import getpass
    import socket
    host = socket.gethostname().split(".")[0]
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = ""
    return [(n, re.compile(rb"(?i)(?<![\w-])" + re.escape(w.encode()) + rb"(?![\w-])"))
            for n, w in (("host name", host), ("user name", user))
            if len(w) >= 4 and w.lower() not in ("localhost", "ubuntu", "runner", "root", "user")]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--source", required=True)
    parser.add_argument("--ref", default="main")
    parser.add_argument("--work", required=True)
    parser.add_argument("--private", required=True)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--rules", default=str(HERE / "sanitize-rules.txt"))
    parser.add_argument("--other-repo", action="append", default=[])
    parser.add_argument("--freeze-check", action="store_true")
    parser.add_argument("--check-series", metavar="DOWNLOADS")
    parser.add_argument("--series-tree", metavar="ID", help="the tree the series must give, for a tip without kernel/series.tree")
    parser.add_argument("--no-host-suite", action="store_true")
    args = parser.parse_args(argv)
    if args.series_tree and not args.check_series:
        print("sanitize-dryrun: --series-tree is used by the check-series gate only: give --check-series too",
              file=sys.stderr)
        return 2
    # Its messages gate searches for this machine's names, and its gates run the two tools that
    # do: a machine named as the project names its own guests is refused before any gate
    # (tools/machine-names.py, through the publish check's own refusal).
    refusal = pc.machine_refusal()
    if refusal:
        print(f"sanitize-dryrun: REFUSED {refusal}", file=sys.stderr)
        return 2
    work = Path(args.work).resolve()
    if work.exists():
        print(f"sanitize-dryrun: {work} exists; give a new folder", file=sys.stderr)
        return 2
    (work / "proof").mkdir(parents=True)
    (work / "tmp").mkdir()
    run = Run(args)
    gates = [("clone", run.clone)]
    if args.freeze_check:
        gates.append(("freeze", run.freeze))
    gates += [("export", run.export), ("determinism", run.determinism), ("verify", run.verify),
              ("structure", run.structure), ("checkout", run.checkout), ("history-check", run.history_check),
              ("messages", run.messages), ("tip", run.tip), ("patch-dates", run.patch_dates)]
    if args.check_series:
        gates.append(("check-series", run.check_series))
    if not args.no_host_suite:
        gates.append(("host-suite", run.host_suite))
    try:
        for name, function in gates:
            run.gate(name, function)
    except Stop:
        return 1
    except (OSError, sx.Fail, subprocess.CalledProcessError) as error:
        print(f"sanitize-dryrun: FAIL at {run.passed[-1] if run.passed else 'start'}+1: {error}")
        return 1
    left_out = [g for g, on in (("freeze", args.freeze_check), ("check-series", bool(args.check_series)),
                                ("host-suite", not args.no_host_suite)) if not on]
    print(f"sanitize-dryrun: PASS ({len(run.passed)} gates passed"
          + (f"; left out by request: {', '.join(left_out)}" if left_out else "") + ")")
    return 0


if __name__ == "__main__":
    sys.exit(main())
