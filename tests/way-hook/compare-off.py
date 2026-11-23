# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare compiled-off OOM code with base source, both using fork headers."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(os.environ.get("WL_KERNEL_SRC", ROOT / "linux")).resolve()
OUT = Path(os.environ["WL_KERNEL_OUT"]).resolve()
# A guest build's output is read only when it passes the shared check (tools/kernel-guest-verify.sh;
# a host build's passes). A guest output has no build tree to compile in: this tool needs a host build.
if subprocess.run(["sh", str(ROOT / "tools/kernel-guest-verify.sh"), "--boot", str(OUT)], stdout=subprocess.DEVNULL).returncode != 0:
    raise SystemExit(f"compare-off: {OUT} does not pass the boot check (tools/kernel-guest-verify.sh --boot)")
FUNCTIONS = ("oom_evaluate_task", "out_of_memory")


def output(*args):
    return subprocess.check_output(args, text=True)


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
    subprocess.run(["objcopy", "--dump-section", f"{name}={path}", str(obj)], check=True)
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
