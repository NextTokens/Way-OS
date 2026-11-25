# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare compiled-off OOM code with base source, both using fork headers.

The comparison compiles in a configured build tree, with the compiler that built it: the fork's
mm/oom_kill.o command (mm/.oom_kill.o.cmd), its generated configuration and headers. A guest
build's output holds no build tree, so the comparison runs where the tree is, in the builder guest
(tools/guest/build-kernel.sh runs this tool there with --tree, for every configuration with
CONFIG_WAY_HOOK), and its report comes back in the output, as compare-off.txt, in the output's
manifest.

  python3 tests/way-hook/compare-off.py            (WL_KERNEL_OUT: a guest build's output)
      Judges the guest's report of a GUEST-built tree: the output must pass the shared check
      (tools/kernel-guest-verify.sh --guest: every file with its manifest digest, so the report
      is the guest's; with WL_KERNEL_REQUIRE_GUEST_BOOT=1, whatever the caller's environment says,
      so the chain of kernels its builder guests booted passes the allowlist, as the image
      builders and the boot check hold it), and the report must hold a PASS for each compared
      function (a cold body: PASS, or none split in either object) and the guest's exit status 0.
  python3 tests/way-hook/compare-off.py --tree     (WL_KERNEL_SRC, WL_KERNEL_OUT, TMPDIR)
      Compares in the configured build tree WL_KERNEL_OUT (the builder guest's own run; also a
      development build tree here, WL_KERNEL_BUILDER=host-development, which is no evidence).
"""
import functools
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import types


# The checkout (this file is its tests/way-hook/compare-off.py); None for a copy too shallow to be in
# one (a lone copy, whatever folder it lies in, is judged by binutil()).
_PARENTS = Path(__file__).resolve().parents
ROOT = _PARENTS[2] if len(_PARENTS) > 2 else None
FUNCTIONS = ("oom_evaluate_task", "out_of_memory")
REPORT = "compare-off.txt"


# The lone copy (no tools/ beside it: the builder guest's payload, tools/build-kernel-guest.sh) takes
# the guest's own binutils only once it trusts what lies beside it. What it trusts is bound to what a
# caller who is not root cannot forge: this process runs as root; this file and the shared test
# beside it, tools/builder_guest.py, are regular files (no link), with one link each, owned by root
# and writable by nobody else; the folder holding them is a real folder of the same owner and modes
# (the payload disk is packed so: owner 0, go-w, its top folder 0755). Only then is builder_guest.py
# read, from a descriptor opened without following a link and checked by fstat, and its inside()
# must say this is a builder guest. Root means the real one: the process is in the initial user
# namespace (/proc/self/uid_map the identity map), since a user namespace of an ordinary user's
# own (unshare -Ur, open to every user on Debian 13) shows that user as uid 0 and the user's own
# files as root's. The file is taken by its real path, the folder by the real path's folder: a
# path reached through a link (a ".." after one included, which a lexical join would drop) is
# refused. The threat is accidental evidence: a lone copy run on the build machine, or with
# something else beside it, must never pass for the guest's comparison. A deliberate root on the
# build machine is out of scope (it can be anything this check reads), and so is a deliberate
# namespace with crafted mounts over /proc (the shared test's own checks, procfs magic and real
# block devices, are what stand against that).
IDENTITY_MAP = ["0", "0", "4294967295"]
GUEST_TEST = "builder_guest.py"


def _held_by_root(info, what, owner):
    if info.st_uid != owner:
        return f"{what} is owned by uid {info.st_uid}, not {owner}"
    if info.st_mode & 0o022:
        return f"{what} is writable by its group or others (mode {stat.S_IMODE(info.st_mode):o})"
    return None


def lone_refusal(folder, euid=None, owner=0, uid_map=None):
    """Why a lone copy in `folder` may not run the guest's comparison, or None. euid, owner and
    uid_map are this process's, root's and the initial namespace's; a host test gives its own to
    reach each rule."""
    if (os.geteuid() if euid is None else euid) != 0:
        return "this process is not root"
    if uid_map is None:
        try:
            with open("/proc/self/uid_map", encoding="ascii") as stream:
                uid_map = stream.read()
        except OSError:
            uid_map = ""
    if uid_map.split() != IDENTITY_MAP:
        return "this process is not in the initial user namespace (its uid map is not the identity)"
    try:
        held = os.lstat(folder)
    except OSError as error:
        return f"its folder {folder} cannot be read ({error.strerror})"
    if not stat.S_ISDIR(held.st_mode) or os.path.realpath(folder) != str(folder):
        return f"its folder {folder} is not a real folder (a link, or reached through one)"
    reason = _held_by_root(held, f"its folder {folder}", owner)
    if reason:
        return reason
    for name in ("compare-off.py", GUEST_TEST):
        path = os.path.join(folder, name)
        try:
            info = os.lstat(path)
        except OSError:
            return f"{path} is not there"
        if not stat.S_ISREG(info.st_mode):
            return f"{path} is not a regular file (a link or another kind)"
        if info.st_nlink != 1:
            return f"{path} has {info.st_nlink} links, not one"
        reason = _held_by_root(info, path, owner)
        if reason:
            return reason
    return None


def builder_guest(folder, owner=0):
    """tools/builder_guest.py as staged beside this copy, read from a descriptor opened without
    following a link and checked by fstat as lone_refusal checks it, and run as a module."""
    path = os.path.join(folder, GUEST_TEST)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        reason = (f"{path} is not a regular file" if not stat.S_ISREG(info.st_mode) else
                  f"{path} has {info.st_nlink} links, not one" if info.st_nlink != 1 else
                  _held_by_root(info, path, owner))
        if reason:
            raise SystemExit(f"compare-off: refused: {reason}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            source = stream.read(1024 * 1024 + 1)
    finally:
        os.close(fd)
    if len(source) > 1024 * 1024:
        raise SystemExit(f"compare-off: refused: {path} is larger than 1 MiB")
    module = types.ModuleType("builder_guest")
    module.__file__ = path
    exec(compile(source, path, "exec"), module.__dict__)  # pylint: disable=exec-used
    return module


def copy_folder(path=None):
    """(the folder of this copy by its real path, or None; why not, or None): a copy reached through
    a link anywhere in its path (a ".." after a link included) is refused."""
    path = __file__ if path is None else path
    real, absolute = os.path.realpath(path), os.path.abspath(path)
    if real != absolute:
        return None, f"{path} is reached through a link (its real path is {real})"
    return os.path.dirname(real), None


def lone_copy():
    """True for a copy with no tools/toolroot_select.py beside it; such a copy is let on only in a
    builder guest, by the rules above, or the run stops with the line that says why."""
    if ROOT is not None and (ROOT / "tools/toolroot_select.py").is_file():
        return False
    folder, reason = copy_folder()
    reason = reason or lone_refusal(folder)
    if reason:
        raise SystemExit(f"compare-off: a copy with no tools/ beside it runs only as the builder guest's own, "
                         f"and {reason}: refused (run the checkout's tests/way-hook/compare-off.py)")
    if not builder_guest(folder).inside():
        raise SystemExit("compare-off: no tools/toolroot_select.py beside this copy, and this is no builder "
                         "guest (tools/builder_guest.py): refused (run the checkout's tests/way-hook/compare-off.py)")
    return True


@functools.lru_cache(maxsize=None)
def binutil(name):
    """The selected tool root's binutils program <name> by path, and the environment that runs it
    with that root's library folder (tools/toolroot_select.py: WL_TOOLROOT, else
    local/toolroot-debian; the program and the folder each resolving physically inside the root),
    as tools/toolroot-bin/ar runs the tool root's binutils; never the machine's: a clean Debian
    machine has no binutils. A root without it, or one whose program or folder leads outside it,
    stops here with that line.

    The builder guest runs a copy of this file staged alone (tools/build-kernel-guest.sh puts it in
    the payload with tools/builder_guest.py beside it, no tools/): there, and only once lone_copy()
    lets it on, the programs are the guest's own Debian binutils, the ones its kernel build used,
    by path. Any other lone copy is refused."""
    if lone_copy():
        program = f"/usr/bin/x86_64-linux-gnu-{name}"
        real = os.path.realpath(program)
        if not (os.path.isfile(real) and os.access(real, os.X_OK)):
            raise SystemExit(f"compare-off: the builder guest has no {name} ({program})")
        return program, dict(os.environ)
    sys.path.insert(0, str(ROOT / "tools"))
    import toolroot_select  # pylint: disable=import-outside-toplevel
    try:
        program = toolroot_select.program(f"usr/bin/x86_64-linux-gnu-{name}", name)
        folder = toolroot_select.library("usr/lib/x86_64-linux-gnu", "library folder")
    except toolroot_select.Missing as error:
        raise SystemExit(f"compare-off: {error}") from None
    return program, {**os.environ, "LD_LIBRARY_PATH": folder}


def output(*args):
    program, env = binutil(args[0])
    return subprocess.check_output([program, *args[1:]], text=True, env=env)


def symbol(obj, name):
    matches = re.findall(
        rf"^([0-9a-f]+)\s+\S+\s+F\s+(\.text(?:\.unlikely)?)\s+"
        rf"([0-9a-f]+)\s+{re.escape(name)}$",
        output("objdump", "-t", str(obj)),
        re.M,
    )
    if len(matches) > 1:
        raise RuntimeError(f"{name}: expected at most one text symbol, got {matches}")
    if not matches:
        return None
    start, text_section, size = matches[0]
    return text_section, int(start, 16), int(size, 16)


def section(obj, name, temp):
    path = temp / (obj.stem + name.replace(".", "-") + ".bin")
    objcopy, env = binutil("objcopy")
    # An output file of its own in the scratch: given none, objcopy rewrites its input in place,
    # which is a file of the tool root (read-only, and never to be written).
    subprocess.run([objcopy, "--dump-section", f"{name}={path}", str(obj), str(path) + ".o"], check=True, env=env)
    return path.read_bytes()


def relocations(obj, text_section, start, size, temp):
    dump = output("objdump", "-r", str(obj))
    heading = f"RELOCATION RECORDS FOR [{text_section}]:"
    if heading not in dump:
        return []
    text = dump.split(heading, 1)[1]
    text = text.split("RELOCATION RECORDS FOR [", 1)[0]
    rows = []
    for line in text.splitlines():
        match = re.match(r"([0-9a-f]+)\s+(R_\S+)\s+(\S+)", line)
        if not match:
            continue
        offset = int(match[1], 16)
        if not start <= offset < start + size:
            continue
        target = match[3]
        string = re.fullmatch(r"(\.rodata\.str1\.\d+)([+-]0x[0-9a-f]+)?", target)
        if string:
            data = section(obj, string[1], temp)
            addend = int(string[2], 16) if string[2] else 0
            # ELF PC32 points at S + A + 4; objdump reports A, not the
            # string's address. Absolute relocations use A directly.
            at = addend + (4 if match[2] == "R_X86_64_PC32" else 0)
            if not 0 <= at < len(data):
                raise RuntimeError(f"string relocation outside {string[1]}")
            target = (string[1], data[at:data.index(b"\0", at)])
        rows.append((offset - start, match[2], target))
    return rows


def judge(out):
    """The guest's report of the comparison in a guest build's output: exit 0 or the reason."""
    # The chain too (WL_KERNEL_REQUIRE_GUEST_BOOT=1, not the caller's value): a guest build whose
    # builder guest booted a kernel built on this machine is no guest-built tree for this judge.
    verify = subprocess.run(["sh", str(ROOT / "tools/kernel-guest-verify.sh"), "--guest", str(out)],
                            env=dict(os.environ, WL_KERNEL_REQUIRE_GUEST_BOOT="1"), capture_output=True, text=True)
    if verify.returncode != 0:
        raise SystemExit(f"compare-off: {out} is not a guest build's output that passes the shared check "
                         f"(tools/kernel-guest-verify.sh --guest): {verify.stderr.strip()}")
    report = out / REPORT
    if not report.is_file():
        raise SystemExit(f"compare-off: {out} holds no {REPORT}: the guest build ran no comparison "
                         "(its configuration has no CONFIG_WAY_HOOK; build the hook variant)")
    lines = report.read_text().splitlines()
    for line in lines:
        print(line)
    if not lines or lines[-1] != "compare-off: exit 0":
        raise SystemExit(f"compare-off: FAIL: the guest's comparison did not end with exit 0 ({out / REPORT})")
    missing = []
    for function in FUNCTIONS:
        if not any(line.startswith(f"{function}: PASS (") for line in lines):
            missing.append(function)
        cold = f"{function}.cold"
        if not any(line.startswith((f"{cold}: PASS (", f"{cold}: no split cold body")) for line in lines):
            missing.append(cold)
    if missing or any(": FAIL" in line for line in lines):
        raise SystemExit(f"compare-off: FAIL: the guest's report holds no PASS for {', '.join(missing) or 'every function'}")
    print(f"compare-off: PASS (the builder guest's comparison of {out}, a guest build)")


def main():
    if sys.argv[1:] == [] and (ROOT is None or not (ROOT / "tools/kernel-guest-verify.sh").is_file()):
        raise SystemExit("compare-off: the judge of a guest build's report runs from a checkout "
                         "(its tests/way-hook/compare-off.py), not from this copy")
    if sys.argv[1:] == []:
        judge(Path(os.environ["WL_KERNEL_OUT"]).resolve())
        return
    if sys.argv[1:] != ["--tree"]:
        raise SystemExit("usage: compare-off.py [--tree]")
    # A lone copy is let on (or refused) before anything else is read. Its trees are the ones its
    # caller names (tools/guest/build-kernel.sh gives WL_KERNEL_SRC and WL_KERNEL_OUT), never one
    # derived from where the copy lies; a checkout's copy defaults to the checkout's linux/.
    lone = lone_copy()
    source, out = os.environ.get("WL_KERNEL_SRC"), os.environ.get("WL_KERNEL_OUT")
    if lone and not (source and out):
        raise SystemExit("compare-off: a lone copy's --tree compares only the trees its caller names: "
                         "set WL_KERNEL_SRC (the kernel tree) and WL_KERNEL_OUT (its build tree)")
    if not out:
        raise SystemExit("compare-off: --tree needs WL_KERNEL_OUT (the configured build tree)")
    compare(Path(source or ROOT / "linux").resolve(), Path(out).resolve(), lone=lone)


def compare(SOURCE, OUT, lone=False):
    command = (OUT / "mm/.oom_kill.o.cmd").read_text().splitlines()[0].split(" := ", 1)[1]
    with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as temporary:
        temp = Path(temporary)
        base_source = temp / "base-oom_kill.c"
        base_source.write_bytes(subprocess.check_output(
            ["git", "-C", str(SOURCE), "show", "base-v7.3.4:mm/oom_kill.c"]
        ))
        off = temp / "off.h"
        off.write_text("#undef CONFIG_WAY_HOOK\n#undef CONFIG_WAY_HOOK_MODULE\n")
        objects = {}
        for variant, source in (("fork", SOURCE / "mm/oom_kill.c"),
                                ("base", base_source)):
            obj = temp / f"{variant}.o"
            args = shlex.split(command)
            args = [arg.replace("mm/.oom_kill.o.d", str(temp / f"{variant}.d"))
                    for arg in args]
            args[args.index("-o") + 1] = str(obj)
            args[-1] = str(source)
            args[args.index("-c"):args.index("-c")] = ["-include", str(off)]
            compile_env = (
                dict(os.environ)
                if lone
                else dict(
                    os.environ,
                    PATH=os.pathsep.join([str(ROOT / "tools/toolroot-bin"), os.environ.get("PATH", "")]),
                )
            )
            subprocess.run(args, cwd=OUT, env=compile_env, check=True)
            objects[variant] = obj
        for function in FUNCTIONS:
            for name in (function, f"{function}.cold"):
                symbols = {variant: symbol(obj, name) for variant, obj in objects.items()}
                if name.endswith(".cold") and all(found is None for found in symbols.values()):
                    print(f"{name}: no split cold body")
                    continue
                if any(found is None for found in symbols.values()):
                    raise SystemExit(f"{name}: FAIL: body present in only one object")
                results = []
                for variant in ("fork", "base"):
                    obj = objects[variant]
                    text_section, start, size = symbols[variant]
                    code = section(obj, text_section, temp)[start:start + size]
                    results.append((text_section, code,
                                    relocations(obj, text_section, start, size, temp)))
                if results[0] != results[1]:
                    raise SystemExit(f"{name}: FAIL: instructions or relocation targets differ")
                print(f"{name}: PASS ({len(results[0][1])} identical instruction bytes in "
                      f"{results[0][0]}, {len(results[0][2])} equivalent relocations)")


if __name__ == "__main__":
    main()
