<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# How this project's programs are compiled and linked

Every program of this project that an image carries is compiled with properties written down
in one file, linked as one tracked policy says, and judged against that policy by a check that
reads the built file. Three files:

| File | What it is |
|---|---|
| `services/compat/buildflags.sh` | The flag set: every compile and link property of our programs, in one place |
| `image/programs.policy` | The policy: per compiled file, how it is linked and what its file must show |
| `tools/linkpolicy.py` | The check: reads one ELF file and judges it against its policy row |

The suite `tests/way-linkpolicy/run.sh` (host only, about 15 s) builds every row through its
recipe and judges it; `tests/way-linkpolicy/debian.sh` does the same with Debian 13's compilers
in a Debian instance (heavy lane). What the tools enforce: every recipe takes its flags from the
flag set; every file the recipes build holds its row, judged by the suite; the policy file is
well formed and names every program the recipes build.

## The flag set

`sh services/compat/buildflags.sh SET [TREE OUT NAME]` prints the flags of a set on one line. A make file
reads it with `$(shell ...)` and stops when the script fails (`.SHELLSTATUS`); a shell script
assigns it to a variable under `set -e`. A path it cannot remap (not absolute, or with a blank,
quote, backslash or `=`) ends it with status 2 before anything is printed.

| Set | Flags |
|---|---|
| `c-exe` | `-O2 -g -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wformat -Wformat-security -fPIE`, and the remapping |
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
include and library folders as parameters, and no compiler flag from the environment (a make
file stops when `CC`, `CFLAGS`, `CPPFLAGS`, `LDFLAGS`, `RUSTFLAGS` or `EXTRA_CFLAGS` come from
the environment rather than the command line):

| Rows | Recipe | Parameters besides the compilers |
|---|---|---|
| `agentd`, `wayconsent`, `wayagent`, `wayagent-cli`, `way-session`, `way-launch`, `way-quota-record` | `services/kernel.mk` (`make -C services BACKEND=kernel`) | `OUT`, `KERNEL_SRC` |
| `way-auditlog` | `services/auditlog/Makefile` | `OUT`, `KERNEL_SRC`, `OPENSSL_ROOT`, `CRYPTO`, `CRYPTO_LIBS` |
| `wayllm-broker`, `way-askd`, `ai` | `services/broker/Makefile` (`TEST_MOCK=0`) | `OUT_ROOT`, `ASK_ROOT` |
| `way-agentic`, `console-drain` | `services/agentic/build.sh kernel` | `WL_AGENTIC_OUT`, `WL_KERNEL_SRC` |
| `way-desktop-presenter` | `desktop/build.sh` | `OUT=`, `KERNEL_SRC=` |
| `way-prompt`, `way-sak-listener`, `way-prompt-failure`, `no-xwayland.so`, `pam_way_rights.so`, `way-phrase` | `desktop/prompt/build.sh` | `OUT=`, `KERNEL_SRC=`, `PAM_INCLUDE=`, `PAM_LIB=` |
| `way-firstboot`, `way-ai-setup`, `way-ai-setup-client`, `way-audit-verify` | `image/programs.sh` | `OUT=`, `KERNEL_SRC=` |

The defaults are the build machine's compilers and the tool root's PAM, OpenSSL and curl
folders; nothing of the build machine's own include or library folders is named.

## The policy

`image/programs.policy`: one section `[<name>]` per compiled file an image carries (24), then
`key = value` lines. Fields: `recipe`, `built` (its path below the recipe's output folder),
`path` (where the image installs it), `lang` (`c` or `rust`), `kind` (`pie`, `static-pie`,
`static` for a fixed address, `shared`), `reason` (why it is static, or why it links no C
library), `loader`, `needed` (the exact libraries, or `none`), `glibc` (the highest C-library
symbol version) and `require` (`stack-protector`, `fortify`, `cet`, or `none`). The parser is
strict: an unknown field, a field given twice, a second row of a name, two rows installed at one
path, or a field a row's kind cannot have (a loader on a static file, libraries on a static file,
a ceiling without `libc.so.6`) is an error with its line.

Rows state the target: the file the image builder guest will build with Debian's compilers,
linked dynamically against the image's libraries, except where a row says why not:

- static PIE: the eight files in `/usr/lib/way-w1`, because an agent's Landlock domain may
  execute only beneath that folder and cannot open the loader or the C library;
- a shared object without any library: `no-xwayland.so`, preloaded into the kiosk compositor.

Where the host build differs from the target only because its linkage has not moved yet (the
audit log, and the Rust and C programs outside `/usr/lib/way-w1` that the host links
statically), the row carries `host.kind` and `host.reason`. `tools/linkpolicy.py --expect host`
judges a host-built file against that expectation, and its verdict line says which of the two
it judged. Nothing else is allowed for the host build.

What Debian's toolchain does not deliver, as measured (below), is not demanded: no row requires
`cet`, and `fortify` is required only of files whose sources make a checked call.

## The check

```
python3 tools/linkpolicy.py [--policy FILE] [--expect target|host] [--forbid PREFIX ...] PROGRAM FILE
python3 tools/linkpolicy.py [--policy FILE] --rows | --check
python3 tools/linkpolicy.py --describe FILE
```

It treats the file as hostile input. It sets its core limit to exactly 1 byte (soft and hard)
before it reads a byte, and reads nothing when it cannot. It opens the file without following a
link, refuses anything but a regular file of at most 256 MiB, and runs no tool on it. Its own
reader checks every offset and count before use: an x86-64 little-endian ELF of version 1,
executable or shared object; at most 128 program headers and 4096 section headers; the header,
the two tables and every section with bytes inside the file and none overlapping another; at
most 4096 dynamic entries, 256 version-need files and 4096 version-need entries (each chain
must move forward), 4,000,000 symbols and 256 notes; every string ends inside its table, within
4096 bytes; every address of the dynamic section falls in a loaded segment's file bytes. A file
that breaks one of these is refused (status 3) with one line, `linkpolicy: REFUSED <program>:
<why>`, never followed further.

Each rule prints a line, `ok` or `FAILED`, then a verdict line; status 0 when every rule holds,
1 otherwise. What each rule proves, and what it only finds evidence of:

| Rule | Proves | Evidence only |
|---|---|---|
| `kind` | the file type, the interpreter's presence and the PIE flag | |
| `loader` | the interpreter string | |
| `needed` | the exact set of `DT_NEEDED` names | |
| `runpath` | no `DT_RPATH` or `DT_RUNPATH` | |
| `relro` | a `PT_GNU_RELRO` segment is there | not which data it covers |
| `bind-now` | `DF_BIND_NOW`, `DF_1_NOW` or `DT_BIND_NOW` (a fixed-address static file has no dynamic section: nothing to bind) | |
| `stack` | a `PT_GNU_STACK` segment without the execute flag | |
| `wx` | no loaded segment both writable and executable | |
| `build-id` | one GNU build-id note | |
| `glibc` | the highest `GLIBC_` version the file requires is at most the row's, and none is private | |
| `cet` | the GNU property note marks IBT and shadow stack (the linker's AND over every object linked in) | |
| `stack-protector` | | every GCC C compile record (`DW_AT_producer`) in the debug strings names `-fstack-protector-strong` or `-all` as its last stack-protector setting: the evidence is the compile records of the C units with debug information (every recipe compiles with `-g`); Rust code carries no such record |
| `fortify` | | no compile record states a level other than 3 last, and the file shows fortification: a record stating level 3 (GCC 15 writes it, GCC 14 does not) or a checked call (`__*_chk`) named by our own units' debug information (the C library's archive carries none): the evidence is per file, from the records and calls the file holds |
| `build-path` | none of these byte strings is in the file: `/home/` (except the neutral `/home/build`), `/root/`, `/data/`, `/mnt/`, `/media/`, `/srv/`, `/tmp/`, `/var/tmp/`, `/run/user/`, and each `--forbid` prefix where a path starts; a compressed section fails it (it cannot be read for paths) | the strings are matched as the bytes the compilers write them in (ASCII) |
| `compiler` | reported, not judged: the `.comment` strings (and, for a static file, the C library's identity) | |

`--describe FILE` prints what a file shows without a row.

## The cases

`tests/way-linkpolicy/cases.py` (run by the suite) holds for every rule a file that fails it,
built on the spot by the build machine's compiler with the flag set and one property taken
away: lazy binding, no RELRO, an executable stack, a run path (new and old style), an extra
library, another loader, no build id, no control-flow marking, no stack protector,
fortification at level 2 and none, the build path embedded, compressed debug information, a
dynamic file and a fixed-address one where the row says static PIE, a version above the ceiling
and a real `GLIBC_2.42` symbol against the 2.41 ceiling, a home folder in a string; and patched
copies: a segment made writable and executable, a private C-library version, compile records
without a level, with and without named checked calls. Crafted bytes that must be refused: a
truncated header, a file that is not ELF, a 32-bit file, another machine, each table beyond the
file, tables overlapping the header and each other, overlapping sections, one program header
and one section header above the bounds (and the bounds themselves read and judged), extended
numbering, 4097 dynamic entries, a library name and a string table outside their tables, a
version-need chain that does not move on, a note beyond its segment, a symbol table of the
wrong entry size, a file above 256 MiB, a link and a folder. Malformed policies, one per parser
rule, are refused; the flag set refuses a path it cannot remap and an unknown set; the make
files refuse compiler flags from the environment. No case may end in a traceback.

## The measurement on Debian 13

`flock local/locks/lane-heavy.lock sh tests/way-linkpolicy/debian.sh` stages the tracked
sources the recipes read and the kernel's interface headers (no compiled file; it checks), boots
a Debian instance with the network, installs from the pinned snapshot only (the base's
package-source step; the runner checks the run's indexes against the pins) `gcc make binutils
libc6-dev rustc libpam0g-dev libssl-dev zlib1g-dev libzstd-dev libcurl4-openssl-dev`, builds
every recipe with `CC=gcc` and the Debian folders as parameters, and brings back the files,
the logs, the tool versions (`tools.txt`), the compiler's defaults (`defaults.txt`) and three
probes. On this machine each file is judged against its target row and, where the row has one,
its host expectation. Nothing built there is installed anywhere.

Measured at the snapshot `tools/instance/debian/archive-pins` names: gcc 14.2.0-19 (`gcc` 4:14.2.0-1), binutils 2.44-3,
make 4.4.1-2, libc6-dev 2.41-12+deb13u4, rustc and libstd-rust-dev 1.85.1+dfsg1-1+deb13u1
(LLVM 19.1.7), libpam0g-dev 1.7.0-5, libssl-dev 3.5.7-1~deb13u3, zlib1g-dev
1:1.3.dfsg+really1.3.1-1+deb13u1, libzstd-dev 1.5.7+dfsg-1, libcurl4-openssl-dev
8.14.1-2+deb13u7. Every recipe built every row; every file holds its target row except in
`kind`, `loader` and `needed` for the rows whose linkage moves with the guest build, and those
hold their host expectation. What Debian's toolchain does not deliver:

- the IBT and shadow-stack note: Debian's C library start files (`crt1.o`, `rcrt1.o`,
  `crti.o`) carry none, so the linker keeps it for no file, dynamic or static;
- a fortification level in GCC 14's compile record (the evidence is then the checked calls).

A dynamic Rust file needs `libgcc_s.so.1`, `libc.so.6` and `ld-linux-x86-64.so.2` with both
compilers; the highest C-library version of the probes is `GLIBC_2.34`.

## What the guest build adds

The guest build moves the image's own compile lines (`image/build.sh`) to these recipes, links
the rows outside `/usr/lib/way-w1` dynamically (their host expectations then go), and runs the
check on the files of the image against their target rows, with the compiler identity required.
