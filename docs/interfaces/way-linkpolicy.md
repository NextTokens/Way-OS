<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# How this project's programs are compiled and linked

Every program of this project that an image carries is compiled with properties written down
in one file, linked as one tracked policy says, and judged against that policy by a check that
reads the built file. Three files:

| File | What it is |
|---|---|
| `services/compat/buildflags.sh` | The flag set: every compile and link property of our programs, in one place. Its place is for this slice only: the image builder stages the services' shared sources and no folder of tools, so the file lies there; the guest build (B4.2) widens the staged sources and moves it to `tools/buildflags.sh`. Nothing is to be built on the present place |
| `image/programs.policy` | The policy: per compiled file, how it is linked and what its file must show |
| `tools/linkpolicy.py` | The check: reads one ELF file and judges it against its policy row |
| `tools/linkpolicy.shape` | The shape list: what a file the check reads may hold (default deny) |

**What the check is for.** It catches mistakes of this project's own recipes (a program built
without a protection, linked the wrong way, against a library the policy does not name, with a
build path in it) in files made by the toolchains the policy names. It is not a proof against
a file crafted to deceive it: whoever can craft such a file inside the builder can put any code
into it, and no reading of headers would notice. What an image's trust rests on is the
builder: packages pinned by the digests of signed indexes, the recorded network path, and two
independent builds compared byte for byte. What the check holds to on any bytes is that it is
safe to run: it is bounded, it never prints a line the file wrote, and a file it cannot read as
stated, or whose shape is not on its list, is refused with one line that says why.

The suite `tests/way-linkpolicy/run.sh` (host only, about 15 s) builds every row through its
recipe and judges it; `tests/way-linkpolicy/debian.sh` does the same with Debian 13's compilers
in a Debian instance (heavy lane). What the tools enforce: every recipe takes its flags from the
flag set; every file the recipes build holds its row, judged by the suite; the policy file is
well formed and names every program the recipes build.

## The flag set

`sh services/compat/buildflags.sh SET [TREE OUT NAME]` prints the flags of a set on one line. Every
recipe reads every set it needs before it runs a compiler, one set per read: a make file with
one `$(shell ...)` per assignment, each followed by its own `.SHELLSTATUS` check (make keeps the
status of the last call only), a shell script by assigning one set to a variable under
`set -e`. A failure of the script therefore stops the recipe before anything is compiled. A
path it cannot remap (not absolute, the root folder, or with a blank, quote, backslash or `=`)
ends it with status 2 before anything is printed. The make files name the script with
`override`, so a command line cannot put another in its place.

| Set | Flags |
|---|---|
| `c-exe` | `-O2 -g3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wformat -Wformat-security -fPIE`, and the remapping |
| `c-pic` | the same with `-fPIC`, for a shared object |
| `ld-pie` | `-pie`, and the link properties |
| `ld-static-pie` | `-static-pie`, and the link properties |
| `ld-static` | `-static -no-pie`, and the link properties (for a program the policy names with its reason; none does today) |
| `ld-shared` | `-shared -Wl,-z,defs`, and the link properties |
| `rust` | `-C opt-level=2 -C relocation-model=pie -C relro-level=full -C link-arg=-Wl,-z,noexecstack -C link-arg=-Wl,--build-id=sha1 -C link-arg=-Wl,--as-needed`, and the remapping |
| `rust-static` | `-C target-feature=+crt-static` (a static PIE, the C library linked in) |

The link properties are `-Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--build-id=sha1
-Wl,--as-needed`. The remapping maps the source tree to `/waylinux`, the output folder to the
recipe's `/build/<name>`, and the home folder, when `HOME` names one, to `/home/build`
(`-ffile-prefix-map`, `--remap-path-prefix`).

Why each is spelled out: the two compilers measured turn on different things by themselves.

| Property | Ubuntu GCC 15.2.0 (build machine) | Debian GCC 14.2.0-19 (Debian 13) |
|---|---|---|
| `-fstack-protector-strong`, `-fstack-clash-protection` | on | off |
| `-fcf-protection` | on | off |
| `_FORTIFY_SOURCE` | predefined to 3 at `-O1` and above (hence `-U` first: a redefinition is a warning, and warnings are errors) | not defined |
| PIE | on | on |
| immediate binding | on | off (lazy binding) |
| deterministic `ar` | on | on (`[D]` is the default) |

Each column is what a program compiled with `-O2 -g` and no flag of ours shows (the build
machine's measured here, Debian's by the measurement below).

With the set, both compilers build every row warning-free (`-Werror`, `-D warnings`).

Rust takes the stable compiler's options only. A Rust file can be held to position
independence, RELRO with immediate binding, no executable stack, a build id and the C-library
ceiling. It cannot be held to the IBT and shadow-stack note (no stable option marks Rust code,
so the linker drops the note for the whole file) or to stack protection of Rust code (none is
offered; Rust code is bounds-checked instead). The C objects linked into a Rust program are
compiled with `c-exe` and carry their own evidence.

The recipes take their compilers (`CC=`, `AR=`, `RUSTC=`), their output folder and their
include and library folders as parameters, and no compiler flag from the environment. A make
file stops when one of these variables comes from the environment rather than the command
line: `services/kernel.mk` `CC CFLAGS CPPFLAGS LDFLAGS`; `services/auditlog/Makefile`
`CC AR RUSTC CFLAGS CPPFLAGS LDFLAGS RUSTFLAGS`; `services/broker/Makefile`
`CC AR CFLAGS CPPFLAGS LDFLAGS EXTRA_CFLAGS`. The two desktop recipes also take `SCRATCH=`, the
compilers' temporary folder, so that they build from a source folder they cannot write to:

| Rows | Recipe | Parameters besides the compilers |
|---|---|---|
| `agentd`, `wayconsent`, `wayagent`, `wayagent-cli`, `way-session`, `way-launch`, `way-quota-record` | `services/kernel.mk` (`make -C services BACKEND=kernel`) | `OUT`, `KERNEL_SRC` |
| `way-auditlog` | `services/auditlog/Makefile` | `OUT`, `KERNEL_SRC`, `OPENSSL_ROOT`, `CRYPTO`, `CRYPTO_LIBS` |
| `wayllm-broker`, `way-askd`, `ai` | `services/broker/Makefile` (`TEST_MOCK=0`) | `OUT_ROOT`, `ASK_ROOT` |
| `way-agentic`, `console-drain` | `services/agentic/build.sh kernel` | `WL_AGENTIC_OUT`, `WL_KERNEL_SRC` |
| `way-desktop-presenter` | `desktop/build.sh` | `OUT=`, `KERNEL_SRC=`, `SCRATCH=` |
| `way-prompt`, `way-sak-listener`, `way-prompt-failure`, `no-xwayland.so`, `pam_way_rights.so`, `way-phrase` | `desktop/prompt/build.sh` | `OUT=`, `KERNEL_SRC=`, `PAM_INCLUDE=`, `PAM_LIB=`, `SCRATCH=` |
| `way-firstboot`, `way-ai-setup`, `way-ai-setup-client`, `way-audit-verify` | `image/programs.sh` | `OUT=`, `KERNEL_SRC=` |

With `env.sh` sourced, the default compilers come from `local/toolroot-debian`; the
PAM, OpenSSL and curl folders default there too. The builder guest uses its own Debian
compilers. Nothing of the build machine's own include or library folders is named.

## The policy

`image/programs.policy`: one section `[<name>]` per compiled file an image carries (24), then
`key = value` lines. Fields: `recipe`, `built` (its path below the recipe's output folder),
`path` (where the image installs it), `lang` (`c` or `rust`), `kind` (`pie`, `static-pie`,
`static` for a fixed address, `shared`), `reason` (why it is static, or why it links no C
library), `loader`, `needed` (the exact libraries, or `none`), `glibc` (the highest C-library
symbol version) and `require` (`stack-protector`, `stack-clash`, `fortify`, `cet`, or `none`). The parser is
strict: an unknown field, a field given twice, a second row of a name, two rows installed at one
path, or a field a row's kind cannot have (a loader on a static file, libraries on a static file,
a ceiling without `libc.so.6`) is an error with its line.

Rows state the target: the file the image builder guest will build with Debian's compilers,
linked dynamically against the image's libraries, except where a row says why not:

- static PIE: the eight files in `/usr/lib/way-w1`, because an agent's Landlock domain may
  execute only beneath that folder and cannot open the loader or the C library;
- a shared object without any library: `no-xwayland.so`, preloaded into the kiosk compositor.

The recipes link those rows as the target states when given `LINK=dynamic`, as the image's guest
build (`image/guest-build.sh`) and the host suite do; `LINK=static`, their default, links them
statically for the test guests that carry a build of this machine, and no row describes that
build. No row carries a host expectation now; the fields `host.kind` and `host.reason` remain
in the format for a row whose host build has to differ from its target for a time. `tools/linkpolicy.py --expect host`
judges a host-built file against that expectation, and its verdict line says which of the two
it judged. Nothing else is allowed for the host build.

What Debian's toolchain does not deliver, as measured (below), is not demanded, by one rule for
every row: `cet` is required of the one file made only of our own objects (`no-xwayland.so`,
linked without the C library's start files), and of no file linked with the image's C library,
whose start files carry no note; `fortify` is required only of files whose sources make a
checked call.

## The check

```
python3 tools/linkpolicy.py [--policy FILE] [--shape FILE] [--expect target|host] [--forbid PREFIX ...] PROGRAM FILE
python3 tools/linkpolicy.py [--policy FILE] [--shape FILE] --rows | --check
python3 tools/linkpolicy.py [--shape FILE] --describe FILE
```

**Default deny on shape.** `tools/linkpolicy.shape` lists every program-header kind, dynamic
tag, note (segment, owner, type) and x86 property that the named toolchains emit for the kinds
of file the policy has, each with how often one file may hold it and where it was seen: in the
24 files built on the build machine, in the 93 files of the four Debian measurements, or (the
two run-path tags) nowhere, listed so that the `runpath` rule judges them and names them.
Anything else, or more of it than stated, refuses the file by name (`linkpolicy: REFUSED
<program>: the dynamic tag DT_FILTER is not on the shape list`). So a tag that loads an object
other than `DT_NEEDED` (`DT_FILTER`, `DT_AUXILIARY`, `DT_AUDIT`, `DT_DEPAUDIT`), a second TLS
segment, old-style tags (`DT_BIND_NOW`) or a note no toolchain of ours writes are refused,
never ignored. The list is strictly parsed: an unknown kind of line, a field more or less, an
entry given twice, a count below 1 or a "seen" word other than `host`, `debian` and `rule` is
an error (status 2). A new toolchain, or a new kind of file in the policy, comes with its
entries, seen in its files.

It treats the file as hostile input. It sets its core limit to exactly 1 byte (soft and hard)
before it reads a byte, and reads nothing when it cannot. It opens the file without following a
link, refuses anything but a regular file of at most 256 MiB, and runs no tool on it. Its own
reader checks every offset and count before use: an x86-64 little-endian ELF of version 1,
executable or shared object; at most 128 program headers and 4096 section headers; the header,
the two tables and every section with bytes inside the file and none overlapping another; the
section name table a string table; at most 4096 dynamic entries, 256 version-need files and
4096 version-need entries (each chain must move forward), 4,000,000 symbols, 256 notes and
200,000 compile units; every string ends inside its table, within 4096 bytes. A file that
breaks one of these is refused (status 3) with one line, `linkpolicy: REFUSED <program>:
<why>`, never followed further.

What the loader reads, this reader reads the same way, or it refuses the file:

- loaded segments ascend in memory and share no page (their ranges rounded out to 4096 bytes do
  not meet): one address, one mapping;
- a note counts only as the format writes it: its exact name size, a name of one string ending
  in its one NUL, zero padding after the name and after the descriptor, and the notes filling
  their segment exactly; every property of the property note likewise, of its listed size;

- a single-valued thing stated twice refuses the file: every dynamic tag but `DT_NEEDED`, every
  segment kind but `PT_LOAD` and `PT_NOTE`, every note and property, are listed once (the
  shape list's counts), and two sections of one name refuse the file too;
- the dynamic, note and property segments must lie, at the address they state, in a loaded
  segment's file bytes (the loader reads them from memory); the string table and every
  version-need record are read inside the loaded segment that maps them;
- the x86 feature property is read from the property segment alone, the build id from the note
  segments alone.

Nothing taken from the file reaches the output as it is. A name a rule compares (the
interpreter, a library, a run path, a version, a section name) must be printable ASCII, or the
file is refused. What is only reported (the compiler's record in `.comment`, the C library's
name) is made printable (every other byte as `?`) and cut at 160 bytes; every printed line is
cut at 1024 characters and begins with this program's own words, so no file can forge a verdict
line.

Each rule prints a line, `ok`, `FAILED` or `NOT JUDGED on this compiler`, then a verdict line:
status 0 when every rule holds, 1 when one does not, 4 when every rule it could judge holds and
a required rule could not be judged on the compiler the file records (that rule is named on the
last line and is never counted as held). What each rule proves, and what it only finds evidence
of:

| Rule | Proves | Evidence only |
|---|---|---|
| `kind` | the file type, the interpreter's presence and the PIE flag (`pie` needs the interpreter and `DF_1_PIE`; an object with an interpreter and no PIE flag is a shared object, not a `pie`) | |
| `loader` | the interpreter string | |
| `needed` | the exact set of `DT_NEEDED` names | |
| `runpath` | no `DT_RPATH` or `DT_RUNPATH` | |
| `relro` | one non-empty `PT_GNU_RELRO` segment | not which data it covers |
| `bind-now` | `DF_BIND_NOW`, `DF_1_NOW` or `DT_BIND_NOW` (a fixed-address static file has no dynamic section: nothing to bind) | |
| `stack` | one `PT_GNU_STACK` segment, without the execute flag | |
| `wx` | no loaded segment both writable and executable | |
| `build-id` | one GNU build-id note | |
| `glibc` | no private `GLIBC_` version; the highest one at most the row's ceiling; where the row has no ceiling, no version need of any library at all | |
| `cet` | the property segment's x86 feature property marks IBT and shadow stack (the linker's AND over every object linked in) | |
| `stack-protector` | | each compile unit of `.debug_info` whose record is a GCC C record names `-fstack-protector-strong` or `-all` as its last stack-protector setting; a C unit without a readable GCC record fails the rule. The units judged are those with debug information (every recipe compiles with `-g`); Rust units carry no such record |
| `stack-clash` | | the same, for `-fstack-clash-protection` |
| `fortify` | | each GCC C unit's record states `_FORTIFY_SOURCE` at level 3 last (a bare `-D` is level 1, `-U` none); one unit does not answer for another. GCC 15 writes the level, so a GCC 15 record without one fails (that record shows neither the optimisation level nor a source that touches the macro: two limits of the GCC 15 path). GCC 14 writes none into its record; its evidence is the unit's macro table (`-g3`, `.debug_macro`): the command line's last word on `_FORTIFY_SOURCE` is level 3, the same table defines `__OPTIMIZE__` above 0 (glibc fortifies nothing without optimisation: `-Og`, `-O1`, `-Os`, `-O2`, `-O3` pass, `-O0` fails), and no later event in the unit (its own table or one it imports) defines or removes `_FORTIFY_SOURCE`; a GCC 14 unit without a macro table fails. The checked calls the debug information names are reported, not counted |
| `build-path` | none of these byte strings is in the file where a path starts: `/home/` (except the neutral `/home/build`), `/root/`, `/data/`, `/mnt/`, `/media/`, `/srv/`, `/tmp/`, `/var/tmp/`, `/run/user/`, and each `--forbid` prefix. A path starts after any byte that is not a letter, digit, `.` or `_` (a slash too: `//home`, `file:///data`) and after a compiler option that takes a folder (`-I`, `-L`, `-isystem`); not inside a longer component (`/proc/self/root/` holds no `/root/`). A compressed section fails it (it cannot be read for paths) | the strings are matched as the bytes the compilers write them in (ASCII) |
| `compiler` | reported, not judged: the `.comment` strings (and, for a static file, the C library's identity, when the file holds one) | |

`--describe FILE` prints what a file shows without a row.

**What a pass means, where a file is admitted.** A pass (status 0) says that the file's program
headers, dynamic section, notes and properties, read as the loader reads them, have the shape
of the named toolchains' output and the linkage, protections and paths its row states. The
loader-visible facts (kind, loader, libraries, run path, RELRO, binding, stack, segments,
build id, versions, the control-flow note) are what the loader acts on. The rules
`stack-protector`, `stack-clash` and `fortify` read the compile records of `.debug_info` and
`.debug_str`, sections the loader ignores: they are evidence written by the compiler, and a
file can omit or invent them. A later slice that admits files into an image on this check's
word (B4.3) takes those three rules as what they are: a check of our recipes on the named
toolchains' honest output, not proof of how each loaded unit was compiled; that proof is the
builder's (pinned packages, two builds compared). Status 4 is never a pass.

## The cases

`tests/way-linkpolicy/cases.py` (run by the suite) holds for every rule a file that fails it,
built on the spot by the selected tool root's compiler (`tools/toolroot-bin`) with the flag set
and one property taken away: lazy binding, no RELRO, an executable stack, a run path (new and
old style), an extra
library, another loader, no build id, no control-flow marking, no stack protector, no
stack-clash protection, fortification at level 2 and none, a second unit without a level, the
build path embedded (also after `-I`, `-L`, `-isystem`, `//` and `file://`), compressed debug
information, a dynamic file and a fixed-address one where the row says static PIE, a version
above the ceiling and a real `GLIBC_2.42` symbol against the 2.41 ceiling, a home folder in a
string; and patched copies of a built file: a segment made writable and executable, an empty
RELRO segment, the PIE flag cleared, a private C-library version (and one where the row needs no
C library), records of level 1, 2, 31 and none, GCC 14 records (with the macro table at level 3: held;
without a macro table, one unit of several without it, at -O0, with a source that removes or
lowers `_FORTIFY_SOURCE`: fortify fails), a
compiler record with a forged verdict line, an escape and 100,000 bytes, a line break or escape
in the interpreter, a library, a version and a section name, each single-valued dynamic tag
given twice, two sections of one name, the property note outside the property segment, a
feature property twice, two build ids, two stack and two RELRO segments, a section name table
that is not a string table, a version-need record beyond its segment, and dynamic and property
segments not where a loaded segment maps them. Crafted bytes that must be refused: a
truncated header, a file that is not ELF, a 32-bit file, another machine, each table beyond the
file, tables overlapping the header and each other, overlapping sections, one program header
and one section header above the bounds (and the bounds themselves read and judged), extended
numbering, 4097 dynamic entries, a library name and a string table outside their tables, a
version-need chain that does not move on, a note beyond its segment, a symbol table of the
wrong entry size, a file above 256 MiB, a link and a folder. Malformed policies, one per parser
rule, are refused; the real policy fails `no-xwayland.so` built without the note. The flag set
refuses a path it cannot remap, the root folder and an unknown set; the make files refuse
compiler flags from the environment; every recipe, copied beside a flag script that fails for
one set, stops before it runs a compiler, for each set it reads; the desktop recipes build from
a read-only source folder; the suite's listing of built files no row names (`unjudged.sh`)
finds a non-executable one and one whose name matches a row only as a pattern. No case may end
in a traceback.

`tests/way-linkpolicy/drain.sh` (one instance, heavy lane) runs the agentic image's console drain
as its recipe builds it, a static position-independent executable: on a terminal it starts the
first-boot program, passes on its status and is loaded at a new address each run; on a file it
fails, as its source says.

The round-3 cases, each made from a file built on the spot: a loaded segment moved to another's
address, and one moved into another's page; `DT_FILTER`, `DT_AUXILIARY`, `DT_AUDIT` and
`DT_DEPAUDIT` each naming a real string; old-style tags; a property note named `GNU` without its
terminator, a property with non-zero padding, a note and a property of types not on the list;
a second TLS segment and a segment kind not on the list; a version need of another library
where the row needs none; the shape list's parser, one case per rule; and the measurement's
judgement (`measured.sh`) with every row held (status 0), one not judged (4), one failing and
one missing (1).

## The measurement on Debian 13

`flock local/locks/lane-heavy.lock sh tests/way-linkpolicy/debian.sh` stages the tracked
sources the recipes read and the kernel's interface headers (no compiled file; it checks), boots
a Debian instance with the network, installs from the pinned snapshot only (the base's
package-source step; the runner checks the run's indexes against the pins) `gcc make binutils
libc6-dev rustc libpam0g-dev libssl-dev libcurl4-openssl-dev`, builds every recipe with
`CC=gcc`, the Debian folders as parameters and the link words of the image's own build
(`image/guest-build.sh`: `LINK=dynamic`, and `OPENSSL_ROOT=/usr` for auditlog), and brings back
the files,
the logs, the tool versions (`tools.txt`), the compiler's defaults (`defaults.txt`) and four
probes. On this machine `tests/way-linkpolicy/measured.sh` judges each file against its target
row and its host expectation. Its last line and status are the measurement's: 0 only when every
target row held; 1 when a row fails its target (the line says how many of those fail only where
their temporary host expectation differs); 4 when no row fails and some were not judged on this
compiler; `debian.sh` adds 2 for a measurement that did not complete. Nothing built there is
installed anywhere.

Measured at the snapshot `tools/instance/debian/archive-pins` names: gcc 14.2.0-19 (`gcc` 4:14.2.0-1), binutils 2.44-3,
make 4.4.1-2, libc6-dev 2.41-12+deb13u4, rustc and libstd-rust-dev 1.85.1+dfsg1-1+deb13u1
(LLVM 19.1.7), libpam0g-dev 1.7.0-5, libssl-dev 3.5.7-1~deb13u3, zlib1g-dev
1:1.3.dfsg+really1.3.1-1+deb13u1, libzstd-dev 1.5.7+dfsg-1, libcurl4-openssl-dev
8.14.1-2+deb13u7. Every recipe built every row. Judged by this check: `pam_way_rights.so` and
`no-xwayland.so` hold their target rows; the twelve other rows the target already describes
hold every rule but `fortify`, which was then NOT JUDGED on GCC 14 (that measurement predates
the macro-table evidence: built with `-g3`, all 24 rows now hold `fortify` under the Debian tool
root); the ten rows whose linkage moves with the guest build fail their target in `kind`,
`loader` and `needed` only, and hold their host expectation (six of them with `fortify` then
NOT JUDGED). What Debian's toolchain does not deliver:

- the IBT and shadow-stack note on a file linked with the C library: Debian's start files
  (`crt1.o`, `rcrt1.o`, `crti.o`) carry none, so the linker keeps it for no such file, dynamic
  or static; `no-xwayland.so`, linked without them (`-nostdlib`), keeps it;
- a fortification level in GCC 14's compile record: the evidence is the unit's macro table
  instead (`-g3`; see the `fortify` rule above), and a GCC 14 unit without it fails.

A dynamic Rust file needs `libgcc_s.so.1`, `libc.so.6` and `ld-linux-x86-64.so.2` with both
compilers; the highest C-library version of the probes is `GLIBC_2.34`.

## What the guest build adds

On the Debian base the image's programs are compiled in the builder guest through these recipes
(`image/guest-build.sh`), the rows outside `/usr/lib/way-w1` linked dynamically, and
`image/packages/check.py` runs this check on each file as the image carries it, against its
target row, with the compiler identity required (`docs/interfaces/way-image.md`). Status 4 (a
rule GCC 14 writes nothing to judge by: `fortify`) admits the file there and is counted apart in
the check's verdict line, never as held. The kernel, its modules and its boot files are not
programs of this policy: they come from the kernel build and are checked as `kernel/README.md`
says.
