#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the TEXTS and FORBIDDEN rules of tests/way-tools/spdx_check.py.

Review r1 gaps, each shown failing before the parser was rewritten: an include after or around a
comment and one continued by a backslash-newline are found, one inside a comment does not count;
an angle include is not hidden by a same-named file beside the includer; a quoted include of no
tracked file and a macro include fail closed, an angle include of a file outside this tree
(system or kernel header) passes; Rust raw strings, other delimiters, comments inside the
form, #[path] with a comment, a computed path (fails closed), a form inside a string or comment
(does not count), and a .rs file a patch adds; AND expressions on either side, AND inside
parentheses, and five malformed expressions. GPL-3.0: a GPL-2.0-only file including a GPL-3.0
header fails, directly and through others; a dual GPL-2.0-only OR GPL-3.0 header passes. The
include exception table: an exact entry covers its include, a stale one fails.
Review r2, each shown failing before its fix: a header under Apache-2.0 OR GPL-3.0-or-later; a
quoted #include_next beside the includer (it is not that file) and one found nowhere (fails
closed); a Rust path through cfg_attr; a raw C string before an include; an absolute angle name;
an angle name that ends in a tracked path; a digraph %:include; a backslash with blanks before
the newline; a second computed Rust include in a file whose first is excused.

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
MID_H = c_file("GPL-2.0-or-later", '"iface.h"', body="")
PATCH = (
    "From 0 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] add a file\n---\n"
    "diff --git a/drivers/way/x.c b/drivers/way/x.c\nnew file mode 100644\n"
    "--- /dev/null\n+++ b/drivers/way/x.c\n@@ -0,0 +1,3 @@\n"
    f"+// {MARK}GPL-2.0-only\n+#include <gate/iface.h>\n+int x;\n")


PATCH_RS = (
    "From 0 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] add a Rust file\n---\n"
    "diff --git a/rust/way/x.rs b/rust/way/x.rs\nnew file mode 100644\n"
    "--- /dev/null\n+++ b/rust/way/x.rs\n@@ -0,0 +1,2 @@\n"
    f"+// {MARK}GPL-2.0-only\n+const H: &str = include_str!(\"../../svc/iface.h\");\n")


def main():
    global cases, wrong
    SCRATCH.mkdir(parents=True, exist_ok=True)
    # APACHE, failing
    expect("a GPL-2.0-only file including an Apache-2.0 header fails", "direct",
           {"svc/iface.h": APACHE_H, "k/a.c": c_file("GPL-2.0-only", '"../svc/iface.h"')},
           1, "GPL-2.0-only k/a.c includes Apache-2.0 svc/iface.h")
    expect("through a GPL-2.0-or-later header it fails, the chain named", "through",
           {"svc/iface.h": APACHE_H, "svc/mid.h": MID_H, "k/a.c": c_file("GPL-2.0-only", '"../svc/mid.h"')},
           1, "includes Apache-2.0 svc/iface.h through svc/mid.h")
    expect("through two headers and a ../ path it fails", "two",
           {"svc/gate/iface.h": APACHE_H, "svc/gate/mid.h": c_file("GPL-2.0-or-later", '"iface.h"', body=""),
            "svc/top.h": c_file("GPL-2.0-or-later", '"gate/mid.h"', body=""),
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
    # APACHE, the gaps of review r1 (each failed before the parser was rewritten)
    expect("an include after a block comment on its line fails", "c-comment-before",
           {"svc/iface.h": APACHE_H, "k/a.c": f"/* {MARK}GPL-2.0-only */\n/* note */ #include \"../svc/iface.h\"\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("an include with a comment between the word and the name fails", "c-comment-inside",
           {"svc/iface.h": APACHE_H, "k/a.c": f"/* {MARK}GPL-2.0-only */\n#include /* note */ \"../svc/iface.h\"\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("an include continued over a backslash-newline fails", "c-continued",
           {"svc/iface.h": APACHE_H, "k/a.c": f"/* {MARK}GPL-2.0-only */\n#include \\\n \"../svc/iface.h\"\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("an include inside a comment does not count", "c-in-comment",
           {"svc/iface.h": APACHE_H, "k/a.c": f"/* {MARK}GPL-2.0-only */\n/*\n#include \"../svc/iface.h\"\n*/\nint x;\n"}, 0)
    expect("an angle include is not hidden by a same-named file beside the includer", "angle-shadow",
           {"svc/iface.h": APACHE_H, "k/iface.h": c_file("GPL-2.0-only", body=""),
            "k/a.c": c_file("GPL-2.0-only", "<iface.h>")},
           1, "includes Apache-2.0 svc/iface.h")
    expect("a quoted include that names no tracked file fails closed", "c-unresolved",
           {"k/a.c": c_file("GPL-2.0-only", '"../gone/missing.h"')},
           1, "cannot be resolved: k/a.c: ../gone/missing.h")
    expect("a macro include fails closed", "c-macro",
           {"k/a.c": f"/* {MARK}GPL-2.0-only */\n#define H \"x.h\"\n#include H\n"},
           1, "cannot be resolved: k/a.c: H")
    expect("an angle include of a file not in this tree (system or kernel header) passes", "c-system",
           {"k/a.c": c_file("GPL-2.0-only", "<stdint.h>", "<linux/way.h>")}, 0)
    expect("a Rust raw-string include fails", "rs-raw",
           {"svc/iface.h": APACHE_H, "h/src/lib.rs": f"// {MARK}GPL-2.0-only\nconst H: &str = include_str!(r\"../../svc/iface.h\");\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("a Rust include with square brackets and a comment fails", "rs-delims",
           {"svc/iface.h": APACHE_H, "h/src/lib.rs": f"// {MARK}GPL-2.0-only\nconst H: &str = include_str! [ /* c */ \"../../svc/iface.h\" ];\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("a Rust #[path] with a comment inside fails", "rs-path",
           {"svc/iface.h": APACHE_H, "h/src/lib.rs": f"// {MARK}GPL-2.0-only\n#[path /* c */ = \"../../svc/iface.h\"]\nmod m;\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("a Rust include of a computed path fails closed", "rs-macro",
           {"h/src/lib.rs": f"// {MARK}GPL-2.0-only\ninclude!(concat!(env!(\"OUT_DIR\"), \"/x.rs\"));\n"},
           1, "cannot be resolved")
    expect("a Rust include inside a string or a comment does not count", "rs-quoted",
           {"svc/iface.h": APACHE_H, "h/src/lib.rs": f"// {MARK}GPL-2.0-only\n// include_str!(\"../../svc/iface.h\")\nconst S: &str = \"include_str!(\\\"../../svc/iface.h\\\")\";\n"}, 0)
    expect("a .rs file a kernel patch adds is read for includes too", "patch-rs",
           {"svc/iface.h": APACHE_H, "kernel/series/0001-r.patch": PATCH_RS}, 1,
           "GPL-2.0-only kernel/series/0001-r.patch:rust/way/x.rs includes Apache-2.0 svc/iface.h")
    expect("a header under X AND Apache-2.0 still carries Apache's terms", "and-header",
           {"svc/iface.h": c_file("GPL-3.0-or-later AND Apache-2.0", body=""), "k/a.c": c_file("GPL-2.0-only", '"../svc/iface.h"')},
           1, "includes Apache-2.0 AND GPL-3.0 svc/iface.h")
    expect("a header under (A OR B) AND Apache-2.0 carries them in every choice", "and-or-header",
           {"svc/iface.h": c_file("(GPL-2.0-only OR GPL-3.0-or-later) AND Apache-2.0", body=""),
            "k/a.c": c_file("GPL-2.0-only", '"../svc/iface.h"')}, 1, "includes Apache-2.0 svc/iface.h")
    expect("a file under GPL-2.0-only AND another licence is still GPL-2.0-only", "and-includer",
           {"svc/iface.h": APACHE_H, "k/a.c": c_file("GPL-2.0-only AND Apache-2.0", '"../svc/iface.h"')},
           1, "includes Apache-2.0 svc/iface.h")
    for bad, name in (("((GPL-2.0-only", "open"), ("GPL-2.0-only)", "close"), ("GPL-2.0-only WITH Linux-syscall-note WITH Linux-syscall-note", "with2"),
                      ("(GPL-2.0-only) WITH Linux-syscall-note", "withparen"), ("GPL-2.0-only () ", "empty")):
        expect(f"a malformed expression is refused: {bad}", "bad-" + name, {"a.c": c_file(bad)}, 1, "unreadable licence expression")
    # GPL-3.0: a GPL-2.0-only file takes in no GPL-3.0 header either (red-team licence finding 6)
    expect("a GPL-2.0-only file including a GPL-3.0-or-later header fails", "gpl3-direct",
           {"svc/g3.h": c_file("GPL-3.0-or-later", body=""), "k/a.c": c_file("GPL-2.0-only", '"../svc/g3.h"')},
           1, "GPL-2.0-only k/a.c includes GPL-3.0 svc/g3.h")
    expect("through a GPL-2.0-or-later header too", "gpl3-through",
           {"svc/g3.h": c_file("GPL-3.0-only", body=""), "svc/mid.h": c_file("GPL-2.0-or-later", '"g3.h"', body=""),
            "k/a.c": c_file("GPL-2.0-only", '"../svc/mid.h"')}, 1, "includes GPL-3.0 svc/g3.h through svc/mid.h")
    expect("a header offering GPL-2.0-only OR GPL-3.0-or-later may be included", "gpl3-dual",
           {"svc/g.h": c_file("GPL-2.0-only OR GPL-3.0-or-later", body=""), "k/a.c": c_file("GPL-2.0-only", '"../svc/g.h"')}, 0)
    expect("a GPL-3.0-or-later file including a GPL-3.0-or-later header passes", "gpl3-gpl3",
           {"svc/g3.h": c_file("GPL-3.0-or-later", body=""), "svc/a.c": c_file("GPL-3.0-or-later", '"g3.h"')}, 0)
    # Review r2 (each failed before its fix)
    expect("a header under Apache-2.0 OR GPL-3.0-or-later, forbidden in every choice, fails", "r2-or-forbidden",
           {"svc/x.h": c_file("Apache-2.0 OR GPL-3.0-or-later", body=""), "k/a.c": c_file("GPL-2.0-only", '"../svc/x.h"')},
           1, "GPL-2.0-only k/a.c includes Apache-2.0 OR GPL-3.0 svc/x.h")
    expect("#include_next of a quoted name skips the file beside the includer", "r2-next",
           {"svc/iface.h": APACHE_H, "k/iface.h": f"/* {MARK}GPL-2.0-only */\n#include_next \"iface.h\"\n"},
           1, "GPL-2.0-only k/iface.h includes Apache-2.0 svc/iface.h")
    expect("#include_next of a quoted name found nowhere else fails closed", "r2-next-alone",
           {"k/only.h": f"/* {MARK}GPL-2.0-only */\n#include_next \"only.h\"\n"},
           1, "cannot be resolved: k/only.h: only.h")
    expect("a Rust path given through cfg_attr fails", "r2-cfg-attr",
           {"svc/iface.h": APACHE_H, "h/src/lib.rs": f"// {MARK}GPL-2.0-only\n#[cfg_attr(all(), path = \"../../svc/iface.h\")]\nmod m;\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("a raw C string does not hide a later include", "r2-craw",
           {"svc/iface.h": APACHE_H, "h/src/lib.rs": f"// {MARK}GPL-2.0-only\nconst C: &core::ffi::CStr = cr\"\\\";\n"
                                                    "const H: &str = include_str!(\"../../svc/iface.h\");\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("an angle include of an absolute path fails closed", "r2-abs",
           {"k/a.c": c_file("GPL-2.0-only", "</abs/x/iface.h>")}, 1, "cannot be resolved: k/a.c: /abs/x/iface.h")
    expect("an angle include that ends in a tracked path of this tree is that file", "r2-prefix",
           {"svc/gate/iface.h": APACHE_H, "k/a.c": c_file("GPL-2.0-only", "<waylinux/svc/gate/iface.h>")},
           1, "includes Apache-2.0 svc/gate/iface.h")
    expect("a digraph %:include fails", "r2-digraph",
           {"svc/iface.h": APACHE_H, "k/a.c": f"/* {MARK}GPL-2.0-only */\n%:include \"../svc/iface.h\"\n"},
           1, "includes Apache-2.0 svc/iface.h")
    expect("a backslash with trailing blanks before the newline still splices", "r2-splice-blank",
           {"svc/iface.h": APACHE_H, "k/a.c": f"/* {MARK}GPL-2.0-only */\n#include \\  \n \"../svc/iface.h\"\n"},
           1, "includes Apache-2.0 svc/iface.h")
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
    # INCLUDE_EXCEPTIONS: an exact entry covers its include; one that covers nothing fails.
    sys.path.insert(0, str(CHECK.parent))
    import spdx_check
    run("exc", {"k/a.c": c_file("GPL-2.0-only", '"gen.skel.h"')})
    repo = SCRATCH / "exc"
    names = subprocess.check_output(["git", "ls-files"], cwd=repo, text=True).split("\n")
    run("exc-rs", {"h/src/lib.rs": f"// {MARK}GPL-2.0-only\n"
                                    "include!(concat!(env!(\"OUT_DIR\"), \"/a.rs\"));\n"
                                    "include!(concat!(env!(\"OUT_DIR\"), \"/b.rs\"));\n"})
    rs_repo = SCRATCH / "exc-rs"
    rs_names = subprocess.check_output(["git", "ls-files"], cwd=rs_repo, text=True).split("\n")
    one = {("h/src/lib.rs", 'include!(concat!(env!("OUT_DIR"),"/a.rs"))'): "the first generated file"}
    cases += 1
    got = spdx_check.licence_rules(rs_repo, rs_names, one)
    ok = got == ['GPL-2.0-only h/src/lib.rs reaches an include that cannot be resolved: '
                 'h/src/lib.rs: include!(concat!(env!("OUT_DIR"),"/b.rs"))']
    print(f"spdx-check-test: {'ok' if ok else 'WRONG'} a computed Rust include is excused only by its exact call")
    if not ok:
        wrong += 1
        print(got, file=sys.stderr)
    for what, table, good in (
            ("an exact include exception covers its include", {("k/a.c", "gen.skel.h"): "generated at build time"},
             lambda f: not f),
            ("an include exception that covers nothing fails as stale",
             {("k/a.c", "gen.skel.h"): "generated at build time", ("k/b.c", "x.h"): "a stale entry"},
             lambda f: f == ["stale or unexplained include exception: k/b.c: x.h"])):
        cases += 1
        got = spdx_check.licence_rules(repo, names, table)
        ok = good(got)
        print(f"spdx-check-test: {'ok' if ok else 'WRONG'} {what}")
        if not ok:
            wrong += 1
            print(got, file=sys.stderr)
    shutil.rmtree(SCRATCH)
    print(f"spdx-check-test: {'PASS' if not wrong else 'FAIL'} ({cases} cases, {wrong} wrong)")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
