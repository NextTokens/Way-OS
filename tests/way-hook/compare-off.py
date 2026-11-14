# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the compiled-off OOM functions with base-v7.3.4 using one build config."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(os.environ.get("WL_KERNEL_SRC", ROOT / "linux")).resolve()
OUT = Path(os.environ["WL_KERNEL_OUT"]).resolve()
FUNCTIONS = ("oom_evaluate_task", "out_of_memory")


def output(*args):
    return subprocess.check_output(args, text=True)


def symbol(obj, name):
    matches = re.findall(
        rf"^([0-9a-f]+) ([0-9a-f]+) [tT] {name}$",
        output("nm", "-S", "--defined-only", str(obj)),
        re.M,
    )
    if len(matches) != 1:
        raise RuntimeError(f"{name}: expected one text symbol, got {matches}")
    return tuple(int(value, 16) for value in matches[0])


def section(obj, name, temp):
    path = temp / (obj.stem + name.replace(".", "-") + ".bin")
    subprocess.run(["objcopy", "--dump-section", f"{name}={path}", str(obj)], check=True)
    return path.read_bytes()


def relocations(obj, start, size, temp):
    dump = output("objdump", "-r", str(obj))
    text = dump.split("RELOCATION RECORDS FOR [.text]:", 1)[1]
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
        string = re.fullmatch(r"(\.rodata\.str1\.\d+)\+0x([0-9a-f]+)", target)
        if string:
            data = section(obj, string[1], temp)
            at = int(string[2], 16)
            target = (string[1], data[at:data.index(b"\0", at)])
        rows.append((offset - start, match[2], target))
    return rows


def main():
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
            subprocess.run(args, cwd=OUT, check=True)
            objects[variant] = obj
        for name in FUNCTIONS:
            results = []
            for variant in ("fork", "base"):
                obj = objects[variant]
                start, size = symbol(obj, name)
                code = section(obj, ".text", temp)[start:start + size]
                results.append((code, relocations(obj, start, size, temp)))
            if results[0] != results[1]:
                raise SystemExit(f"{name}: FAIL: instructions or relocation targets differ")
            print(f"{name}: PASS ({len(results[0][0])} identical instruction bytes, "
                  f"{len(results[0][1])} equivalent relocations)")


if __name__ == "__main__":
    main()
