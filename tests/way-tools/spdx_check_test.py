#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the TEXTS and APACHE rules of tests/way-tools/spdx_check.py.

Each case is a scratch repository holding this repository's LICENSES/ and a few files; the
check must fail or pass it as said. APACHE: a GPL-2.0-only file that includes an Apache-2.0
header directly, through a GPL-3.0-or-later header, through two headers and a ../ path, by
an angle include that only an -I option would resolve, from a header with the syscall note,
from a file a kernel patch adds, and by a Rust include_str!, fails; a GPL-3.0-or-later file
including it, a GPL-2.0-only file including only GPL-2.0 headers, and a GPL-2.0-only file
including a header that offers GPL-2.0-only OR Apache-2.0, pass. TEXTS: an identifier without
a text, an exception without one, one used only in a patch's added line, and an unreadable
expression fail; the identifiers whose texts are there (GPL-3.0-or-later, GPL-2.0+ by the
text's own Valid-License-Identifier line, the syscall note) pass.
No network. Scratch: $WL_TOOLS_TEST_SCRATCH/spdx (default local/tmp/way-tools-test).
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "tests/way-tools/spdx_check.py"
SCRATCH = Path(os.environ.get("WL_TOOLS_TEST_SCRATCH", ROOT / "local/tmp/way-tools-test")) / "spdx"
MARK = "SPDX-License-" + "Identifier: "
cases = wrong = 0


def c_file(licence, *includes, body="int x;\n"):
    return f"/* {MARK}{licence} */\n" + "".join(f"#include {i}\n" for i in includes) + body


def run(name, files):
    repo = SCRATCH / name
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    shutil.copytree(ROOT / "LICENSES", repo / "LICENSES")
    for path, text in files.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text)
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=env)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, env=env)
    r = subprocess.run([sys.executable, "-B", str(CHECK), "--repo", str(repo), "--no-exceptions"],
                       capture_output=True, text=True)
    return r.returncode, r.stdout


def expect(what, name, files, status, needle=None):
    global cases, wrong
    cases += 1
    got, out = run(name, files)
    good = got == status and (needle is None or needle in out)
    print(f"spdx-check-test: {'ok' if good else 'WRONG'} {what} (exit {got})")
    if not good:
        wrong += 1
        print(out, file=sys.stderr)


APACHE_H = c_file("Apache-2.0", body="#define WIRE 2\n")
GPL3_H = c_file("GPL-3.0-or-later", '"iface.h"', body="")
PATCH = (
    "From 0 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] add a file\n---\n"
    "diff --git a/drivers/way/x.c b/drivers/way/x.c\nnew file mode 100644\n"
    "--- /dev/null\n+++ b/drivers/way/x.c\n@@ -0,0 +1,3 @@\n"
    f"+// {MARK}GPL-2.0-only\n+#include <gate/iface.h>\n+int x;\n")


def main():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    # APACHE, failing
    expect("a GPL-2.0-only file including an Apache-2.0 header fails", "direct",
           {"svc/iface.h": APACHE_H, "k/a.c": c_file("GPL-2.0-only", '"../svc/iface.h"')},
           1, "GPL-2.0-only k/a.c includes Apache-2.0 svc/iface.h")
    expect("through a GPL-3.0-or-later header it fails, the chain named", "through",
           {"svc/iface.h": APACHE_H, "svc/mid.h": GPL3_H, "k/a.c": c_file("GPL-2.0-only", '"../svc/mid.h"')},
           1, "includes Apache-2.0 svc/iface.h through svc/mid.h")
    expect("through two headers and a ../ path it fails", "two",
           {"svc/gate/iface.h": APACHE_H, "svc/gate/mid.h": c_file("GPL-3.0-or-later", '"iface.h"', body=""),
            "svc/top.h": c_file("GPL-3.0-or-later", '"gate/mid.h"', body=""),
            "k/sub/a.c": c_file("GPL-2.0-only", '"../../svc/top.h"')},
           1, "through svc/top.h -> svc/gate/mid.h")
    expect("an angle include that an -I option would resolve fails", "angle",
           {"svc/gate/iface.h": APACHE_H, "k/a.c": c_file("GPL-2.0-only", "<gate/iface.h>")},
           1, "includes Apache-2.0 svc/gate/iface.h")
    expect("a GPL-2.0-only header with the syscall note including it fails", "note",
           {"svc/iface.h": APACHE_H,
            "include/uapi/a.h": c_file("GPL-2.0-only WITH Linux-syscall-note", '"../../svc/iface.h"')},
           1, "includes Apache-2.0 svc/iface.h")
    expect("a file a kernel patch adds including it fails", "patch",
           {"svc/gate/iface.h": APACHE_H, "kernel/series/0001-x.patch": PATCH},
           1, "GPL-2.0-only kernel/series/0001-x.patch:drivers/way/x.c includes Apache-2.0")
    expect("a GPL-2.0-only Rust file taking it in with include_str! fails", "rust",
           {"svc/iface.h": APACHE_H,
            "host/src/lib.rs": f"// {MARK}GPL-2.0-only\nconst H: &str = include_str!(\"../../svc/iface.h\");\n"},
           1, "GPL-2.0-only host/src/lib.rs includes Apache-2.0 svc/iface.h")
    # APACHE, passing
    expect("a GPL-3.0-or-later file including it passes", "gpl3",
           {"svc/iface.h": APACHE_H, "svc/a.c": c_file("GPL-3.0-or-later", '"iface.h"')}, 0)
    expect("a GPL-2.0-only file including GPL-2.0 headers only passes", "gpl2",
           {"k/b.h": c_file("GPL-2.0-only", body=""), "k/a.c": c_file("GPL-2.0-only", '"b.h"', "<stdint.h>")}, 0)
    expect("a header offering GPL-2.0-only OR Apache-2.0 may be included", "dual",
           {"k/b.h": c_file("GPL-2.0-only OR Apache-2.0", body=""), "k/a.c": c_file("GPL-2.0-only", '"b.h"')}, 0)
    # TEXTS
    expect("an identifier without a text under LICENSES/ fails", "notext",
           {"a.c": c_file("MIT")}, 1, "licence MIT used in a.c has no text")
    expect("an exception without a text fails", "noexc",
           {"a.c": c_file("GPL-2.0-only WITH Autoconf-exception-2.0")}, 1,
           "exception Autoconf-exception-2.0 used in a.c has no text")
    expect("an identifier used only in a patch's added line is checked too", "patchtext",
           {"kernel/series/0001-x.patch": PATCH.replace("GPL-2.0-only", "BSD-3-Clause")}, 1,
           "licence BSD-3-Clause used in kernel/series/0001-x.patch:drivers/way/x.c has no text")
    expect("an expression that cannot be read fails", "unreadable",
           {"a.c": c_file("GPL-2.0-only OR")}, 1, "unreadable licence expression in a.c")
    expect("the identifiers whose texts are there pass", "texts",
           {"a.c": c_file("GPL-3.0-or-later"), "b.c": c_file("GPL-2.0+"),
            "c.h": c_file("GPL-2.0-only WITH Linux-syscall-note"), "d.h": c_file("Apache-2.0")}, 0)
    shutil.rmtree(SCRATCH)
    print(f"spdx-check-test: {'PASS' if not wrong else 'FAIL'} ({cases} cases, {wrong} wrong)")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
