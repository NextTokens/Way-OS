#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""True-allowlist argument checker for tools/toolroot-bin/{cc,gcc,x86_64-linux-gnu-gcc,rustc,
rustc-kernel,ar,cargo-kernel}.

Usage: toolroot-args.py <root> [compiler arguments...]            (cc, gcc, x86_64-linux-gnu-gcc)
       toolroot-args.py --rustc <root> [rustc arguments...]       (rustc, rustc-kernel)
       toolroot-args.py --ar <root> [ar arguments...]             (ar)
       toolroot-args.py --cargo <root> [arguments...]             (cargo-kernel)

Structural rules enforced before any tool-root program runs (independent of the cleared
environment allowlist and Landlock execution jail in tools/toolroot-bin/toolroot-jail.py):

1. Response files are refused everywhere: any argument beginning with '@' in any position
   (including after an option that takes a separate value or after '--'), and any '@' inside
   -Wl, -Xlinker, -Wa, -Xassembler, -Wp, -Xpreprocessor or rustc -C link-arg(s).
2. True allowlist for EVERY mode (cc/gcc, rustc/rustc-kernel, ar, cargo-kernel): every option
   argument starting with '-' must match an explicitly allowlisted exact flag, validated prefix
   family, checked path option or validated pass-through option. All unrecognized options
   (including GCC long-option aliases --for-linker, --for-assembler, --warn-*, --plugin= and
   other --<x> forms, unstable rustc -Z flags, unlisted -C keys, and unlisted ar/cargo options)
   are refused by default.
3. Path confinement and honest READ-class scope (best-effort, invocation-time defence in
   depth binding wrapper calls only; NO completeness claim is made for READ-class paths at
   the argument layer; the guarantee for READ comes only from Landlock READ confinement
   after tmp/way-hostloader moves the host section and host-run outputs onto the tool root's
   own loader and libraries):
   - No external machine programs (no git, no python3 from PATH) are run by this checker.
   - Any path-taking option value or input/output operand that begins with '=', '$SYSROOT' or
     '${SYSROOT}', or contains '$', is refused outright (GCC, ld, rustc and ar interpret those
     forms inconsistently and no tracked build uses them). The sole intentional '$' exception
     is '$ORIGIN' / '${ORIGIN}' in -Wl,-rpath / -R (accepted by check_runpath).
   - Paths are walked raw component by component (resolving each symlink like the kernel, with
     no lexical normpath/abspath beforehand) to refuse /proc and /dev paths (including
     /proc/self/fd/*, /proc/<pid>/fd/*, /dev/fd/*, /dev/stdin, and symlinks or '..' traversals
     reaching /proc or /dev), and realpath targets ending in ' (deleted)' are refused. Exact
     literal '/dev/null' is allowed ONLY in the two positions kbuild passes to cc/gcc:
     positional input (scripts/Kconfig.include:28,64, scripts/Makefile.compiler:35,46,
     tools/build/Build.include:134, scripts/xen-hypercalls.sh:8 via $CPP) and -o
     (scripts/Kconfig.include:36,64, init/Kconfig:121,126,132,145,174,
     arch/x86/Kconfig:2336).
   - Every remaining path (after physical realpath, and for -I/-L also the parent folder) must
     lie inside the selected tool root, the repository checkout, a validated WL_KERNEL_SRC (or
     kbuild cwd/source), or the caller-named cwd / output / scratch subdirectories, tested
     strictly by path-component prefix (never a string prefix, never top-level roots such as
     '/', '/tmp', '/var', '/home', nor '/var/tmp' or '$HOME'), never inside machine
     system folders (/usr, /lib, /lib32, /lib64, /libx32, /opt, /etc) outside the selected
     root, never inside user-home host toolchain folders, and never inside any sibling or
     alternate tool root (such as toolroot-debian.new* or toolroot-debian.old-*). Env-var
     bases require existing directories; _output_root_of admits the parent folder of -o even
     when it does not exist yet. Existing paths are checked by kernel stat identity
     ((st_dev, st_ino) of the path the tool gets vs stat(realpath)) to refuse magic-link
     decoys.
   - Program prefix (-B) must resolve physically inside the selected root.
   - Linker scripts (-T / --script, .ld/.lds/.x/.script), non-regular existing input files
     (such as FIFOs, devices, sockets, directories, broken symlinks), and existing non-source,
     non-ELF/ar inputs outside the selected tool root are inspected by opening the caller-given
     path itself (comparing fstat (st_dev, st_ino) with stat(realpath) and reading magic bytes
     from that descriptor) and refused (the repository tracks no linker scripts).
   - Library search folders (-L, --library-path, -rpath-link across cc, -Wl, -Xlinker, rustc
     -L native=/all=/bare, and rustc -C link-arg(s)) outside the selected root are inspected
     at invocation time across all entries regardless of filename: regular files are opened by
     entry path, checked for (st_dev, st_ino) identity against realpath, and refused unless
     real ELF (\x7fELF) or real ar archive (!<arch>\n) (the sole exception is an empty 0-byte
     non-symlink 'build.lock' created by services/agentic/build.sh, which holds zero bytes and
     cannot carry any linker directive), and entries resolving outside the allowed roots (or
     into /proc, /dev, a machine/host-toolchain folder or another tool root) or broken /
     non-regular non-directory entries are refused. For rustc -L dependency= and crate= (never
     passed to ld; searched by rustc only for Rust crates), every entry's symlink target is
     likewise confined, all .so/.so.* files and symlinks are refused, and any *.a / *.ld /
     *.lds / *.x / *.script file outside the root must be a real ELF or ar archive (so
     parallel Cargo link outputs and .rmeta/.d files in target/debug/deps do not race with
     concurrent rustc invocations).
   - Exact-filename -l: is refused except the exact tracked toolroot_closure_test names
     -l:libdup.so.1 and -l:libonly.so.1; rustc -l refuses all link modifiers (including
     +verbatim).
   - -Wl,-R / -rpath naming files are refused. -Wl,-dynamic-linker refuses relative names,
     machine folders (including /lib64/ld-linux-x86-64.so.2 when spelled explicitly), sibling
     tool roots and arbitrary paths, allowing only paths inside the selected root or the
     explicit '/way/' test prefix (tests/way-linkpolicy/cases.py).
   - Writing into the tool root is refused for both explicit output options (-o, -MF,
     -Wp/-Xpreprocessor -MMD/-MD/-MF, -Wl/-Xlinker -Map, rustc -o/--out-dir/--emit, ar r
     archive, cargo --target-dir) AND implicit outputs / temporaries (cwd or TMPDIR resolving
     inside the selected tool root or another tool root).
   - rustc refuses bare --extern without explicit =PATH, .so proc-macros in --extern, and any
     -L folder outside the selected root containing a .so file or symlink to one.
   - Honest READ-class scope limit: this argument layer is best-effort defence in depth, NOT a
     complete READ boundary. Until Landlock confines READ (after tmp/way-hostloader moves the
     host section and host-run outputs onto the tool root's own loader), READ-class paths such
     as header search (-I holding a symlink to a machine header), #include "/usr/include/...",
     a build.rs reading host files, a literal copy of a real host archive placed inside an
     admitted -L folder, a concurrent writer modifying a checked file after invocation-time
     inspection while WRITE stays open, a jailed build script invoking a program inside the
     tool root directly (bypassing wrapper allowlists), or any unchecked path form remain
     outside what argument checking alone can guarantee.

Prints nothing on stdout; exits 0 when accepted, 1 with one line on stderr when refused.
"""
import os
import re
import stat
import sys

MACHINE = ('/usr', '/lib', '/lib32', '/lib64', '/libx32', '/opt', '/etc')
REPO_TREE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../..'))

# Exact zero-argument C compiler/driver flags observed in tracked builds, kbuild .o.cmd replays
# across all tracked kernel configs, rustc linker invocations and host suites.
CC_EXACT_FLAGS = {
    # Compilation / preprocessing / dependency modes and diagnostics
    '-c', '-S', '-E', '-fsyntax-only',
    '-M', '-MM', '-MD', '-MMD', '-MP', '-MG', '-H', '-P', '-C',
    '-v', '-w', '-s', '-r', '-pg', '-pipe',
    '-dM', '-dD', '-dN', '-Q', '-###',
    '--version', '-dumpmachine', '-dumpversion', '-dumpfullversion', '-dumpspecs',
    '-print-search-dirs', '-print-multiarch', '-print-libgcc-file-name',
    # Link / ABI / target flags (--shared: GCC's other spelling of -shared; libbpf's Makefile links with it)
    '-static', '-static-pie', '-pie', '-no-pie', '-nopie', '-shared', '--shared', '-rdynamic',
    '-pthread', '-nostdlib', '-nodefaultlibs', '-nostartfiles', '-nostdinc', '-ffreestanding',
    '-m16', '-m32', '-m64', '-mfentry', '-mrecord-mcount', '-mskip-rax-setup',
    '-mindirect-branch-cs-prefix', '-mindirect-branch-register',
    '-mno-3dnow', '-mno-80387', '-mno-avx', '-mno-fp-ret-in-387',
    '-mno-mmx', '-mno-red-zone', '-mno-sse', '-mno-sse2', '-mno-sse4a',
    # Optimisation and debug info
    '-O', '-O0', '-O1', '-O2', '-O3', '-Os', '-Og', '-Ofast', '-Oz',
    '-g', '-g0', '-g1', '-g2', '-g3', '-ggdb', '-ggdb1', '-ggdb2', '-ggdb3',
    '-gdwarf-2', '-gdwarf-3', '-gdwarf-4', '-gdwarf-5',
    '-gz', '-gz=none', '-gz=zlib', '-gz=zstd',
    # Warning switches
    '-W', '-Wall', '-Wextra', '-Werror', '-Wpedantic', '-pedantic', '-pedantic-errors',
    # Linker / LTO
    '-fuse-ld=bfd', '-flto', '-fno-lto',
    # Hardening and codegen booleans (explicit allowlist; never wildcard -f*)
    '-fPIC', '-fpic', '-fPIE', '-fpie', '-fno-PIC', '-fno-pic', '-fno-PIE', '-fno-pie',
    '-fstack-protector', '-fstack-protector-strong', '-fstack-protector-all', '-fno-stack-protector',
    '-fstack-clash-protection', '-fno-stack-clash-protection', '-fno-stack-check',
    '-fcf-protection', '-fcf-protection=full', '-fcf-protection=branch',
    '-fcf-protection=return', '-fcf-protection=none', '-fcf-protection=check',
    '-fomit-frame-pointer', '-fno-omit-frame-pointer',
    '-foptimize-sibling-calls', '-fno-optimize-sibling-calls',
    '-fno-sanitize-recover=undefined', '-fno-sanitize-recover=all',
    '-fsanitize-trap=undefined', '-fsanitize-trap=all', '-fsanitize-undefined-trap-on-error',
    '-fsanitize-undefined-ignore-overflow-pattern=all',
    '-fconserve-stack', '-fms-extensions', '-fshort-wchar', '-funsigned-char', '-fsigned-char',
    '-fno-allow-store-data-races', '-fno-asynchronous-unwind-tables', '-fasynchronous-unwind-tables',
    '-fno-builtin', '-fno-common', '-fcommon', '-fno-delete-null-pointer-checks', '-fno-jump-tables',
    '-fno-strict-aliasing', '-fstrict-aliasing', '-fno-strict-overflow', '-fwrapv',
    '-fno-exceptions', '-fno-rtti', '-fno-ident', '-fno-zero-initialized-in-bss',
    '-ffunction-sections', '-fno-function-sections', '-fdata-sections', '-fno-data-sections',
    '-finline-stringops=memset', '-fverbose-asm',
    '-fvisibility=hidden', '-fvisibility=default',
    '-fdiagnostics-color=never', '-fdiagnostics-color=always', '-fdiagnostics-color=auto',
}

# Validated single-token C compiler flag families (strictly anchored; no '--*' aliases).
CC_STD_RE = re.compile(r'^-std=(?:c|gnu|iso9899:)(?:89|90|99|11|17|18|23|2x|1990|1999|2011|2017)$')
CC_FLTO_RE = re.compile(r'^-flto=(?:auto|jobserver|[1-9][0-9]*)$')
CC_FNO_BUILTIN_RE = re.compile(r'^-fno-builtin-[A-Za-z0-9_]+$')
CC_FALIGN_RE = re.compile(r'^-falign-(?:functions|jumps|loops|labels)=[0-9]+(?:,[0-9]+)*$')
CC_FMIN_ALIGN_RE = re.compile(r'^-fmin-function-alignment=[0-9]+$')
CC_FPATCHABLE_RE = re.compile(r'^-fpatchable-function-entry=[0-9]+(?:,[0-9]+)?$')
CC_FSTRICT_FLEX_RE = re.compile(r'^-fstrict-flex-arrays=[0-3]$')
CC_FTRIVIAL_INIT_RE = re.compile(r'^-ftrivial-auto-var-init=(?:zero|pattern|uninitialized)$')
CC_FZERO_PAD_RE = re.compile(r'^-fzero-init-padding-bits=(?:unions|standard|all)$')
CC_FZERO_REGS_RE = re.compile(
    r'^-fzero-call-used-regs=(?:skip|used-gpr-arg|used-gpr|used-arg|used|all-gpr-arg|all-gpr|all-arg|all)$'
)
# Single-dash -W<warning> only (excludes -Wl/-Wa/-Wp pass-throughs, handled separately, and never --warn-*).
CC_WARN_RE = re.compile(r'^-W(?!l\b|l,|a\b|a,|p\b|p,)[a-z][a-z0-9_-]*(?:=[A-Za-z0-9_+-]+)?$')
CC_M_PARAM_RE = re.compile(
    r'^-m(?:arch|tune|cmodel|function-return|indirect-branch|'
    r'stack-protector-guard-reg|stack-protector-guard-symbol)=[A-Za-z0-9_+-]+$'
)
CC_MHARDEN_SLS_RE = re.compile(r'^-mharden-sls=(?:none|all|return|indirect-jmp)$')
CC_MREGPARM_RE = re.compile(r'^-mregparm=[0-3]$')
CC_M_BOUNDARY_RE = re.compile(r'^-mpreferred-stack-boundary=[0-9]+$')
CC_PRINT_FILE_RE = re.compile(r'^-print-file-name=[A-Za-z0-9_.+-]+$')
CC_LANG_VALUES = {'c', 'c-header', 'cpp-output', 'assembler', 'assembler-with-cpp', 'none'}
CC_SYM_RE = re.compile(r'^[A-Za-z0-9_.$-]+$')
CC_SANITIZERS = {
    'address', 'undefined',
    'bounds', 'bounds-strict', 'array-bounds', 'local-bounds',
    'shift', 'shift-base', 'shift-exponent',
    'bool', 'enum', 'integer-divide-by-zero', 'unreachable',
    'alignment', 'object-size', 'signed-integer-overflow', 'unsigned-integer-overflow',
    'implicit-signed-integer-truncation', 'implicit-unsigned-integer-truncation',
}

CC_PATH_OPTIONS = ('-I', '-isystem', '-idirafter', '-iquote', '-L', '-include', '-imacros', '-T')

# Linker (-Wl, / -Xlinker) allowlist: options used by tracked builds, rustc and host suites.
LINKER_ZERO_ARG = {
    '--as-needed', '--no-as-needed',
    '-Bstatic', '-Bdynamic',
    '--eh-frame-hdr',
    '--gc-sections', '--no-gc-sections',
    '--enable-new-dtags', '--disable-new-dtags',
    '--fatal-warnings',
    '--whole-archive', '--no-whole-archive',
    '--export-dynamic',
    '-O0', '-O1', '-O2', '-O3',
    '--strip-debug', '-S', '--strip-all', '-s',
    '--no-undefined-version',
    '--allow-shlib-undefined', '--no-allow-shlib-undefined',
    '--build-id',
    '-fuse-ld=bfd',
}
LINKER_Z_KEYWORDS = {
    'relro', 'norelro', 'now', 'lazy', 'noexecstack', 'execstack', 'defs', 'undefs',
    'origin', 'nodelete', 'nodlopen', 'separate-code', 'noseparate-code',
    'pack-relative-relocs', 'nopack-relative-relocs',
    'x86-64-baseline', 'x86-64-v2', 'x86-64-v3', 'x86-64-v4',
}
LINKER_Z_NUM_RE = re.compile(r'^(?:max-page-size|common-page-size)=(?:0x[0-9a-fA-F]+|[0-9]+)$')
BUILD_ID_RE = re.compile(r'^(?:none|sha1|md5|uuid|fast|0x[0-9a-fA-F]+)$')
HASH_STYLE_VALUES = {'sysv', 'gnu', 'both'}
SONAME_RE = re.compile(r'^[A-Za-z0-9_.+-]+$')
LIBNAME_RE = re.compile(r'^[A-Za-z0-9_.+-]+$')
# Exact tracked -l: names (tests/way-tools/toolroot_closure_test.py); all other -l: forms are refused.
ALLOWED_COLON_LIBS = frozenset({':libdup.so.1', ':libonly.so.1'})

# Assembler (-Wa, / -Xassembler) allowlist.
ASSEMBLER_ALLOWED = {
    '--version', '--fatal-warnings', '--noexecstack',
    '-mrelax-relocations=no',
    '-g', '-gdwarf-2', '-gdwarf-3', '-gdwarf-4', '-gdwarf-5',
}

# Preprocessor (-Wp, / -Xpreprocessor) allowlist.
PREPROC_PATH_OPTS = {'-MMD', '-MD', '-MF'}
PREPROC_TARGET_OPTS = {'-MT', '-MQ'}

# rustc -C link-arg(s) safe standalone flags.
RUSTC_LINK_FLAGS = {
    '-static', '-static-pie', '-pie', '-shared', '--shared', '-nostdlib', '-nodefaultlibs',
    '-pthread', '-rdynamic', '-fuse-ld=bfd',
}

# rustc true allowlists (options and -C / --codegen keys).
RUSTC_EXACT_FLAGS = {'-O', '-g', '-v', '-vV', '-V', '--version', '--test'}
RUSTC_EDITIONS = {'2015', '2018', '2021', '2024'}
RUSTC_CRATE_NAME_RE = re.compile(r'^[A-Za-z0-9_]+$')
RUSTC_CRATE_TYPES = {'bin', 'lib', 'rlib', 'dylib', 'cdylib', 'staticlib', 'proc-macro'}
RUSTC_EMIT_KINDS = {'asm', 'llvm-bc', 'llvm-ir', 'obj', 'metadata', 'link', 'dep-info', 'mir'}
RUSTC_PRINT_KINDS = {
    'crate-name', 'file-names', 'sysroot', 'target-libdir', 'cfg', 'check-cfg',
    'calling-conventions', 'target-list', 'target-cpus', 'target-features',
    'relocation-models', 'code-models', 'tls-models', 'native-static-libs',
    'stack-protector-strategies', 'link-args', 'split-debuginfo', 'deployment-target',
}
RUSTC_ERROR_FORMATS = {'human', 'json', 'short'}
RUSTC_JSON_KINDS = {
    'diagnostic-short', 'diagnostic-rendered-ansi', 'artifacts',
    'future-incompat', 'unused-externs', 'unused-externs-silent',
}
RUSTC_COLORS = {'auto', 'always', 'never'}
RUSTC_CAP_LINTS = {'allow', 'warn', 'deny', 'forbid'}
RUSTC_LINT_FLAGS = {'-A', '-W', '-D', '-F', '--allow', '--warn', '--deny', '--forbid', '--force-warn'}
RUSTC_LIB_KINDS = {'dependency', 'crate', 'native', 'all'}
RUSTC_LINK_LIB_KINDS = {'dylib', 'static', 'raw-dylib'}
RUSTC_BOOL_VALS = {'', 'yes', 'y', 'on', 'true', 'no', 'n', 'off', 'false'}
RUSTC_OPT_LEVELS = {'0', '1', '2', '3', 's', 'z'}
RUSTC_DEBUGINFO_VALS = {'', '0', '1', '2', 'none', 'line-directives-only', 'line-tables-only', 'limited', 'full'}
RUSTC_RELOC_MODELS = {'pic', 'pie', 'static', 'dynamic-no-pic', 'ropi', 'rwpi', 'ropi-rwpi', 'default'}
RUSTC_RELRO_LEVELS = {'full', 'partial', 'off', 'none'}
RUSTC_LTO_VALS = {'', 'no', 'n', 'off', 'false', 'yes', 'y', 'on', 'true', 'thin', 'fat'}
RUSTC_PANIC_VALS = {'unwind', 'abort'}
RUSTC_STRIP_VALS = {'none', 'debuginfo', 'symbols'}
RUSTC_SPLIT_DEBUG_VALS = {'off', 'packed', 'unpacked'}
RUSTC_SYM_MANGLING_VALS = {'legacy', 'v0'}
RUSTC_CODE_MODELS = {'tiny', 'small', 'kernel', 'medium', 'large'}
RUSTC_TARGET_CPUS = {'x86-64', 'x86-64-v2', 'x86-64-v3', 'x86-64-v4', 'generic'}
RUSTC_TARGET_FEAT_RE = re.compile(r'^[+-][A-Za-z0-9_.-]+(?:,[+-][A-Za-z0-9_.-]+)*$')
RUSTC_META_RE = re.compile(r'^[A-Za-z0-9_.-]+$')
RUSTC_EXTERN_NAME_RE = re.compile(r'^(?:[A-Za-z0-9_,:+-]+=)?[A-Za-z0-9_]+$')

LINT_NAME_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_:-]*$')
POS_INT_RE = re.compile(r'^[1-9][0-9]*$')


class Refused(Exception):
    pass


def inside(path, folder):
    """Strict path-component prefix test (never a string prefix, never '/')."""
    if not folder or folder == '/':
        return False
    folder = folder.rstrip('/')
    return path == folder or path.startswith(folder + '/')


def is_machine_folder(path):
    return any(inside(path, folder) for folder in MACHINE)


def is_proc_or_dev(path):
    return inside(path, '/proc') or inside(path, '/dev')


def _walk_raw_check_proc_or_dev(value, what):
    """Walk RAW path component by component like the Linux kernel (no lexical normpath/abspath
    beforehand), resolving each symlink in order and refusing any prefix or hop under /proc
    or /dev."""
    raw = value if value.startswith('/') else os.path.join(os.getcwd(), value)
    resolved = '/'
    remaining = list(reversed(raw.split('/')))
    hops = 0
    steps = 0
    while remaining:
        steps += 1
        if steps > 4096:
            raise Refused(f'{what} {value}: excessive path components refused under the selected tool root')
        part = remaining.pop()
        if not part or part == '.':
            continue
        if part == '..':
            resolved = os.path.dirname(resolved)
            if is_proc_or_dev(resolved):
                raise Refused(f'{what} {value}: /proc and /dev paths are refused under the selected tool root')
            continue
        nxt = '/' + part if resolved == '/' else resolved + '/' + part
        if is_proc_or_dev(nxt):
            if hops > 0:
                raise Refused(f'{what} {value}: symlink path reaches /proc or /dev ({nxt}) and is refused under the selected tool root')
            raise Refused(f'{what} {value}: /proc and /dev paths are refused under the selected tool root')
        if os.path.islink(nxt):
            hops += 1
            if hops > 40:
                raise Refused(f'{what} {value}: symlink loop refused under the selected tool root')
            try:
                target = os.readlink(nxt)
            except OSError:
                raise Refused(f'{what} {value}: unreadable symlink refused under the selected tool root')
            if target.startswith('/'):
                resolved = '/'
            if target:
                remaining.extend(reversed(target.split('/')))
            continue
        resolved = nxt
    if is_proc_or_dev(resolved):
        raise Refused(f'{what} {value}: /proc and /dev paths are refused under the selected tool root')
    return resolved


def check_not_proc_or_dev(value, what, allow_devnull=False):
    """Best-effort invocation-time check refusing paths whose raw kernel-order walk, symlink
    hops or physical realpath reach /proc or /dev (/proc/self/fd/*, /proc/<pid>/fd/*,
    /dev/fd/*, /dev/stdin, etc.), or whose realpath ends with ' (deleted)'. Allows exact
    literal '/dev/null' only in the two kbuild cc positions (cc input and cc -o)."""
    if not value:
        return
    if allow_devnull and value == '/dev/null' and os.path.realpath(value) == '/dev/null':
        return
    _walk_raw_check_proc_or_dev(value, what)
    real = os.path.realpath(value)
    if is_proc_or_dev(real):
        raise Refused(f'{what} {value} resolves to {real}: /proc and /dev paths are refused under the selected tool root')
    if real.endswith(' (deleted)'):
        raise Refused(f'{what} {value} resolves to {real}: deleted-target path is refused under the selected tool root')


def check_stat_identity(value, what, allow_devnull=False):
    """Verify that when value exists, stat(value) matches stat(realpath(value)) by (st_dev,
    st_ino) and realpath does not end in ' (deleted)', closing decoy files on magic links."""
    if not value:
        return
    if allow_devnull and value == '/dev/null' and os.path.realpath(value) == '/dev/null':
        return
    real = os.path.realpath(value)
    if real.endswith(' (deleted)'):
        raise Refused(f'{what} {value} resolves to {real}: deleted-target path is refused under the selected tool root')
    try:
        st_val = os.stat(value)
    except OSError:
        return
    try:
        st_real = os.stat(real)
    except OSError:
        raise Refused(f'{what} {value}: resolved target {real} does not exist (possible magic link)')
    if (st_val.st_dev, st_val.st_ino) != (st_real.st_dev, st_real.st_ino):
        raise Refused(f'{what} {value}: file identity mismatch with resolved target {real} (possible magic link)')


def _path_touches_proc_or_dev_or_deleted(value):
    try:
        check_not_proc_or_dev(value, 'path')
        check_stat_identity(value, 'path')
    except Refused:
        return True
    return False


def is_host_toolchain_folder(real):
    """Refuse user-home host toolchain directories outside the selected tool root."""
    home = os.environ.get('HOME')
    if not home:
        return False
    h = os.path.realpath(home)
    return any(inside(real, os.path.join(h, name)) for name in ('.rustup', '.cargo'))


def is_broad_root(real):
    """Refuse top-level filesystem roots ('/', '/tmp', '/var', '/home', ...),
    '/var/tmp', and '$HOME' itself as caller-named allow bases."""
    if not real or real == '/' or real == '/var/tmp':
        return True
    if len(real.strip('/').split('/')) <= 1:
        return True
    home = os.environ.get('HOME')
    if home and real == os.path.realpath(home):
        return True
    return False


def is_other_toolroot(real, root):
    """True when real lies inside a sibling or alternate tool root (e.g. toolroot-debian.new*,
    toolroot-debian.old-*, local/toolroot, or any sibling directory holding a MANIFEST file)
    other than the selected tool root."""
    if inside(real, root):
        return False
    for parent in (os.path.dirname(root), os.path.join(REPO_TREE, 'local')):
        if not parent or parent == '/' or not inside(real, parent):
            continue
        rel = real[len(parent.rstrip('/')) + 1:]
        first = rel.split('/', 1)[0]
        if not first:
            continue
        cand = os.path.join(parent, first)
        if cand == root:
            continue
        if first.startswith('toolroot') or os.path.isfile(os.path.join(cand, 'MANIFEST')):
            return True
    return False


def verify_host_run_maps(root):
    """When running on the tool root's [host-run] python3.13, verify /proc/self/maps maps no
    shared library (.so) from outside <root>/host-run."""
    host_run = os.path.realpath(os.path.join(root, 'host-run'))
    if not inside(os.path.realpath(sys.base_prefix), host_run):
        return
    try:
        with open('/proc/self/maps', encoding='ascii', errors='replace') as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) < 6:
                    continue
                mapped = parts[5].strip()
                if mapped.endswith(' (deleted)'):
                    mapped = mapped[:-len(' (deleted)')]
                if not mapped.startswith('/'):
                    continue
                base = os.path.basename(mapped)
                if base.endswith('.so') or '.so.' in base:
                    real = os.path.realpath(mapped)
                    if not inside(real, host_run):
                        raise Refused(f'host-run python3.13 mapped {mapped} outside {host_run}')
    except OSError as exc:
        raise Refused(f'cannot inspect /proc/self/maps: {exc}')


def check_path_syntax(value, what):
    """Refuse sysroot prefixes ('=', '$SYSROOT', '${SYSROOT}') and any '$' in path values
    and operands. GCC, ld, rustc and ar interpret these forms inconsistently and no tracked
    build uses them."""
    if not value:
        return
    if value.startswith(('=', '$SYSROOT', '${SYSROOT}')) or '$' in value:
        raise Refused(f'{what} {value}: sysroot prefixes (=, $SYSROOT) and $ in paths are refused under the selected tool root')


def _output_root_of(root, value, is_dir=False):
    if not value or value.startswith(('=', '$SYSROOT', '${SYSROOT}')) or '$' in value:
        return None
    if _path_touches_proc_or_dev_or_deleted(value):
        return None
    real = os.path.realpath(value)
    if is_proc_or_dev(real) or real.endswith(' (deleted)'):
        return None
    d = real if is_dir else os.path.dirname(real)
    root_parent = os.path.dirname(root)
    while d and not is_broad_root(d) and os.path.basename(d) in (
            'bin', 'obj', 'lib', 'include', 'deps', 'build', 'debug', 'release',
            'examples', 'incremental', 'tests'):
        nxt = os.path.dirname(d)
        if (not nxt or is_broad_root(nxt) or nxt == root_parent or not os.path.isdir(nxt)
                or is_machine_folder(nxt) or is_proc_or_dev(nxt) or is_host_toolchain_folder(nxt)
                or is_other_toolroot(nxt, root)):
            break
        d = nxt
    if (not d or is_broad_root(d) or is_machine_folder(d) or is_proc_or_dev(d)
            or is_host_toolchain_folder(d) or inside(d, root) or is_other_toolroot(d, root)):
        return None
    return d


def separate_value_options(mode):
    """The options of <mode> whose value is the next argument, as check_args, check_rustc and
    check_cargo read them (the rest of a call's options take no value or an attached one)."""
    if mode == 'cc':
        return CC_SEPARATE_VALUE
    if mode == 'rustc':
        return RUSTC_SEPARATE_VALUE | RUSTC_LINT_FLAGS
    if mode == 'cargo':
        return CARGO_VALUE_FLAGS
    return set()


# check_args' options that take the next argument as their value.
CC_SEPARATE_VALUE = {
    '-o', '-B', '-Xlinker', '-Xassembler', '-Xpreprocessor', '-l', '-MF', '-D', '-U', '-MT', '-MQ', '-x', '-u',
    '-e', '--sysroot', '-isysroot', '-wrapper', '-fplugin', '-iplugindir', '-specs', '--specs', '--prefix',
} | set(CC_PATH_OPTIONS)
# check_rustc's options that take the next argument as their value (and its lint flags).
RUSTC_SEPARATE_VALUE = {
    '-o', '--out-dir', '-C', '--codegen', '-L', '--extern', '-l', '--edition', '--crate-name', '--crate-type',
    '--emit', '--print', '--cfg', '--check-cfg', '--error-format', '--json', '--color', '--cap-lints',
    '--diagnostic-width', '--remap-path-prefix', '--sysroot', '--target', '-Z',
}


def build_allowed_roots(root, mode, args):
    """Build the allowed path-component base directories: the selected tool root, the
    repository checkout, a validated kernel source tree, and caller-named cwd / output /
    scratch subdirectories (excluding broad roots, /proc, /dev, machine folders, host
    toolchains and sibling tool roots)."""
    bases = [root]

    def add(path, require_dir=False):
        if not path:
            return
        if _path_touches_proc_or_dev_or_deleted(path):
            return
        real = os.path.realpath(path)
        if (not real or is_broad_root(real) or is_machine_folder(real) or is_proc_or_dev(real)
                or real.endswith(' (deleted)') or is_host_toolchain_folder(real)
                or is_other_toolroot(real, root)):
            return
        if require_dir and not os.path.isdir(real):
            return
        if real not in bases:
            bases.append(real)

    add(REPO_TREE)
    ksrc = os.environ.get('WL_KERNEL_SRC')
    if ksrc:
        kreal = os.path.realpath(ksrc)
        if os.path.isfile(os.path.join(kreal, 'Makefile')) and os.path.isdir(os.path.join(kreal, 'include')):
            add(kreal)
    for var in ('WL_KERNEL_OUT', 'WAY_CONSENT_SRC', 'WAY_ENGINE_SRC',
                'WAY_STORE_LOGIC', 'RT_ENGINE_SRC', 'WL_AGENTIC_OUT', 'WL_AGENTIC_SCRATCH',
                'WL_AGENTIC_TEST_OUT', 'WL_AGENTIC_TEST_SCRATCH', 'OUT_ROOT',
                'CARGO_TARGET_DIR', 'OUT_DIR', 'TMPDIR'):
        val = os.environ.get(var)
        if val:
            add(val, require_dir=True)
    cwd = os.getcwd()
    add(cwd)
    kbuild_src = os.path.join(cwd, 'source')
    if os.path.islink(kbuild_src) and os.path.isdir(kbuild_src):
        add(kbuild_src)

    # Include build output roots derived from explicit output arguments in this invocation, read
    # with the arities the checkers below read them with: the value of another option (-MT, -D,
    # --remap-path-prefix, --cfg, -p, ...) is never an output, whatever it looks like (-o<path>),
    # and nothing after '--' is this tool's option (cargo hands it to the program or test harness).
    values = separate_value_options(mode)
    i = 0
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if arg == '--':
            break
        if mode in ('cc', 'rustc'):
            if arg == '-o' and nxt is not None:
                add(_output_root_of(root, nxt))
                i += 2
                continue
        if arg in values and not (mode == 'rustc' and arg == '--out-dir') and not (
                mode == 'cargo' and arg in ('--target-dir', '--manifest-path')):
            i += 2
            continue
        if mode in ('cc', 'rustc'):
            if arg.startswith('-o') and len(arg) > 2:
                add(_output_root_of(root, arg[2:]))
        if mode == 'rustc':
            if arg == '--out-dir' and nxt is not None:
                add(_output_root_of(root, nxt, is_dir=True))
                i += 2
                continue
            if arg.startswith('--out-dir='):
                add(_output_root_of(root, arg.split('=', 1)[1], is_dir=True))
        if mode == 'cargo':
            if arg == '--target-dir' and nxt is not None:
                add(_output_root_of(root, nxt, is_dir=True))
                i += 2
                continue
            if arg.startswith('--target-dir='):
                add(_output_root_of(root, arg.split('=', 1)[1], is_dir=True))
            if arg == '--manifest-path' and nxt is not None:
                add(_output_root_of(root, nxt))
                i += 2
                continue
            if arg.startswith('--manifest-path='):
                add(_output_root_of(root, arg.split('=', 1)[1]))
        if mode == 'ar' and i == 1:
            add(_output_root_of(root, arg))
        i += 1
    return tuple(bases)


ALLOWED_ROOTS = ()


def check_env_and_cwd(root):
    """Refuse TMPDIR or working directory resolving inside /proc, /dev, the selected tool root
    or another tool root so implicit outputs (a.out, *.o, rustc outputs) and compiler
    temporaries cannot write into any tool root or virtual filesystem."""
    tmpdir = os.environ.get('TMPDIR')
    if tmpdir:
        check_not_proc_or_dev(tmpdir, 'TMPDIR')
        check_stat_identity(tmpdir, 'TMPDIR')
        real_tmp = os.path.realpath(tmpdir)
        if inside(real_tmp, root):
            raise Refused(f'TMPDIR {tmpdir} resolves to {real_tmp}, inside the selected tool root {root}: '
                          'writing into the tool root is refused')
        if is_other_toolroot(real_tmp, root):
            raise Refused(f'TMPDIR {tmpdir} resolves to {real_tmp}, inside another tool root: '
                          'writing into the tool root is refused')
    cwd = os.getcwd()
    check_not_proc_or_dev(cwd, 'working directory')
    check_stat_identity(cwd, 'working directory')
    cwd_real = os.path.realpath(cwd)
    if inside(cwd_real, root):
        raise Refused(f'working directory {cwd_real} lies inside the selected tool root {root}: '
                      'writing into the tool root is refused')
    if is_other_toolroot(cwd_real, root):
        raise Refused(f'working directory {cwd_real} lies inside another tool root: '
                      'writing into the tool root is refused')


def check_lib_search_dir(root, value, what, linker_visible=True):
    """Best-effort invocation-time inspection of entries in a library search folder outside
    the selected tool root:
    - refuse entries resolving into /proc, /dev, a machine folder, a host-toolchain folder,
      another tool root, or outside the allowed roots, or with a (st_dev, st_ino) mismatch
      against realpath;
    - for linker-visible folders (cc -L, -Wl/-Xlinker -L/--library-path/-rpath-link,
      rustc -L native=/all=/bare, rustc -C link-arg(s) -L), open each non-directory entry by
      its entry path, verify (st_dev, st_ino) against realpath, and refuse regular files
      outside the root that are neither real ELF (\\x7fELF) nor real ar archive (!<arch>\\n),
      regardless of filename, and any broken/non-regular non-directory entry;
    - for rustc -L dependency=/crate= (never passed to ld), symlink targets are likewise
      confined and .so files are refused by rust_search_path, while regular-file magic checks
      apply to library/script extensions (*.a, *.so*, *.ld, *.lds, *.x, *.script) so
      concurrent Cargo link binaries and .rmeta/.d files in target/debug/deps do not race."""
    real = os.path.realpath(value)
    if inside(real, root) or not os.path.isdir(real):
        return
    allowed = ALLOWED_ROOTS or (root, REPO_TREE)
    try:
        entries = os.listdir(real)
    except OSError as exc:
        raise Refused(f'{what} {value}: cannot inspect library search folder: {exc}')
    for entry in entries:
        full = os.path.join(real, entry)
        check_not_proc_or_dev(full, f'{what} {value} entry {entry}')
        check_stat_identity(full, f'{what} {value} entry {entry}')
        target = os.path.realpath(full)
        if not inside(target, root) and is_machine_folder(target):
            raise Refused(f'{what} {value}: entry {entry} resolves to {target}, '
                          'a folder of the development machine, not of the selected tool root')
        if not inside(target, root) and is_host_toolchain_folder(target):
            raise Refused(f'{what} {value}: entry {entry} resolves to {target}, '
                          'a host toolchain folder, not of the selected tool root')
        if is_other_toolroot(target, root):
            raise Refused(f'{what} {value}: entry {entry} resolves to {target}, '
                          f'another tool root, not the selected tool root {root}')
        if not any(inside(target, base) for base in allowed):
            raise Refused(f'{what} {value}: entry {entry} resolves to {target}, '
                          'outside the selected tool root, tree and build output')
        if inside(target, root):
            continue
        if os.path.isdir(full):
            continue
        if not linker_visible:
            if not (entry.endswith(('.a', '.ld', '.lds', '.x', '.script', '.so')) or '.so.' in entry):
                continue
        try:
            st_full = os.stat(full)
        except OSError:
            raise Refused(f'{what} {value}: entry {entry} is not a regular ELF or ar archive')
        if not stat.S_ISREG(st_full.st_mode):
            raise Refused(f'{what} {value}: entry {entry} is not a regular ELF or ar archive')
        try:
            fd = os.open(full, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            raise Refused(f'{what} {value}: cannot read library entry {entry}: {exc}')
        try:
            st_fd = os.fstat(fd)
            if not stat.S_ISREG(st_fd.st_mode):
                raise Refused(f'{what} {value}: entry {entry} is not a regular ELF or ar archive')
            try:
                st_target = os.stat(target)
            except OSError:
                raise Refused(f'{what} {value}: entry {entry}: resolved target {target} does not exist (possible magic link)')
            if not stat.S_ISREG(st_target.st_mode) or (st_fd.st_dev, st_fd.st_ino) != (st_target.st_dev, st_target.st_ino):
                raise Refused(f'{what} {value}: entry {entry}: file identity mismatch with resolved target {target} (possible magic link)')
            magic = os.read(fd, 8)
        except OSError as exc:
            raise Refused(f'{what} {value}: cannot read library entry {entry}: {exc}')
        finally:
            os.close(fd)
        if entry == 'build.lock' and not os.path.islink(full) and magic == b'':
            continue
        if not (magic.startswith(b'\x7fELF') or magic == b'!<arch>\n'):
            raise Refused(f'{what} {value}: entry {entry} outside the selected tool root is '
                          'neither ELF nor ar archive (possible linker script)')


def check_path(root, value, what, is_search_dir=False, allow_devnull=False,
               is_lib_dir=False, lib_dir_linker_visible=True):
    if not value:
        return
    check_path_syntax(value, what)
    check_not_proc_or_dev(value, what, allow_devnull=allow_devnull)
    if allow_devnull and value == '/dev/null' and os.path.realpath(value) == '/dev/null':
        return
    check_stat_identity(value, what, allow_devnull=allow_devnull)
    real = os.path.realpath(value)
    if not inside(real, root) and is_machine_folder(real):
        raise Refused(f'{what} {value} resolves to {real}, '
                      'a folder of the development machine, not of the selected tool root')
    if not inside(real, root) and is_host_toolchain_folder(real):
        raise Refused(f'{what} {value} resolves to {real}, '
                      'a host toolchain folder, not of the selected tool root')
    if is_other_toolroot(real, root):
        raise Refused(f'{what} {value} resolves to {real}, '
                      f'another tool root, not the selected tool root {root}')
    allowed = ALLOWED_ROOTS or (root, REPO_TREE)
    if not any(inside(real, base) for base in allowed):
        raise Refused(f'{what} {value} resolves to {real}, '
                      'outside the selected tool root, tree and build output')
    if is_search_dir:
        raw = (value if value.startswith('/') else os.path.join(os.getcwd(), value)).rstrip('/')
        last = raw.rsplit('/', 1)[-1] if '/' in raw else raw
        if last in ('', '.', '..'):
            folder = os.path.dirname(real.rstrip('/')) or '/'
        else:
            folder = os.path.realpath(os.path.dirname(raw) or '/')
        if not inside(folder, root) and is_machine_folder(folder):
            raise Refused(f'{what} {value}: parent folder resolves to {folder}, '
                          'a folder of the development machine, not of the selected tool root')
        if not inside(folder, root) and is_host_toolchain_folder(folder):
            raise Refused(f'{what} {value}: parent folder resolves to {folder}, '
                          'a host toolchain folder, not of the selected tool root')
        if is_other_toolroot(folder, root):
            raise Refused(f'{what} {value}: parent folder resolves to {folder}, '
                          f'another tool root, not the selected tool root {root}')
        if real != root and real not in allowed and not any(inside(folder, base) for base in allowed):
            raise Refused(f'{what} {value}: parent folder resolves to {folder}, '
                          'outside the selected tool root, tree and build output')
    if is_lib_dir:
        check_lib_search_dir(root, value, what, linker_visible=lib_dir_linker_visible)


def check_dynamic_linker(root, value, what):
    """Check -dynamic-linker / --dynamic-linker (ELF PT_INTERP string): refuse relative names,
    '..', sysroot/dollar syntax, machine folders (including /lib64/ld-linux-x86-64.so.2 when
    spelled explicitly), sibling tool roots and arbitrary nonexistent paths; allow only paths
    physically inside the selected tool root or under the explicit '/way/' test prefix."""
    if not value:
        raise Refused(f'{what}: missing dynamic linker path')
    check_path_syntax(value, what)
    check_not_proc_or_dev(value, what)
    check_stat_identity(value, what)
    if not value.startswith('/'):
        raise Refused(f'{what} {value}: relative dynamic linker path is refused')
    if '..' in value.split('/'):
        raise Refused(f'{what} {value}: dynamic linker path must not contain ..')
    real = os.path.realpath(value)
    if not inside(real, root) and is_machine_folder(real):
        raise Refused(f'{what} {value} resolves to {real}, '
                      'a folder of the development machine, not of the selected tool root')
    if is_other_toolroot(real, root):
        raise Refused(f'{what} {value} resolves to {real}, '
                      f'another tool root, not the selected tool root {root}')
    if inside(real, root):
        return
    if value.startswith('/way/') and not os.path.exists(real):
        return
    raise Refused(f'{what} {value}: dynamic linker path must lie inside the selected tool root '
                  'or the /way/ test prefix')


def check_not_in_root(root, value, what, allow_devnull=False):
    """Refuse any output path with sysroot/dollar syntax, under /proc or /dev (except exact
    literal /dev/null for cc -o), with a magic-link stat mismatch, or resolving physically
    inside the selected tool root (or another tool root)."""
    if not value:
        return
    check_path_syntax(value, what)
    check_not_proc_or_dev(value, what, allow_devnull=allow_devnull)
    if allow_devnull and value == '/dev/null' and os.path.realpath(value) == '/dev/null':
        return
    check_stat_identity(value, what, allow_devnull=allow_devnull)
    real = os.path.realpath(value)
    if inside(real, root):
        raise Refused(f'{what} {value} resolves to {real}, inside the selected tool root {root}: '
                      'writing into the tool root is refused')
    if is_other_toolroot(real, root):
        raise Refused(f'{what} {value} resolves to {real}, inside another tool root: refused')


def check_linker_script_path(root, value, what):
    """Refuse linker scripts (-T / --script) outside the selected tool root (the repository
    tracks no linker scripts)."""
    check_path(root, value, what)
    real = os.path.realpath(value)
    if not inside(real, root):
        raise Refused(f'{what} {value}: linker script outside the selected tool root is refused')


def check_input(root, value, what, allow_devnull=False):
    """Best-effort invocation-time check for a compiler/linker input file: no sysroot/dollar
    syntax, no /proc or /dev paths (except exact literal /dev/null when allow_devnull=True for
    kbuild cc probes), inside allowed roots, never another tool root or machine/host-toolchain
    folder; outside the selected root refuse linker-script extensions, non-regular existing
    paths (FIFOs, sockets, devices, directories, broken symlinks), and open the caller-given
    path itself to compare fstat (st_dev, st_ino) against stat(realpath) and read ELF/ar magic
    directly from that descriptor."""
    check_path(root, value, what, allow_devnull=allow_devnull)
    if not value:
        return
    if allow_devnull and value == '/dev/null' and os.path.realpath(value) == '/dev/null':
        return
    real = os.path.realpath(value)
    if real.endswith(' (deleted)'):
        raise Refused(f'{what} {value} resolves to {real}: deleted-target path is refused under the selected tool root')
    ext_real = os.path.splitext(real)[1]
    ext_val = os.path.splitext(value)[1]
    if not inside(real, root) and (
            ext_real in ('.ld', '.lds', '.x', '.script') or ext_val in ('.ld', '.lds', '.x', '.script')):
        raise Refused(f'{what} {value}: input linker script outside the selected tool root is refused')
    if os.path.lexists(value) or os.path.exists(value):
        try:
            st_val = os.stat(value)
        except OSError:
            raise Refused(f'{what} {value}: non-regular input file outside the selected tool root is refused')
        if not stat.S_ISREG(st_val.st_mode):
            raise Refused(f'{what} {value}: non-regular input file outside the selected tool root is refused')
        try:
            fd = os.open(value, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            raise Refused(f'{what} {value}: unreadable input outside the selected tool root')
        try:
            st_fd = os.fstat(fd)
            if not stat.S_ISREG(st_fd.st_mode):
                raise Refused(f'{what} {value}: non-regular input file outside the selected tool root is refused')
            try:
                st_real = os.stat(real)
            except OSError:
                raise Refused(f'{what} {value}: resolved target {real} does not exist (possible magic link)')
            if not stat.S_ISREG(st_real.st_mode) or (st_fd.st_dev, st_fd.st_ino) != (st_real.st_dev, st_real.st_ino):
                raise Refused(f'{what} {value}: file identity mismatch with resolved target {real} (possible magic link)')
            if inside(real, root):
                return
            if ext_val in ('.c', '.i', '.s', '.S', '.h', '.rs') and ext_real in ('.c', '.i', '.s', '.S', '.h', '.rs'):
                return
            try:
                magic = os.read(fd, 8)
            except OSError:
                raise Refused(f'{what} {value}: unreadable input outside the selected tool root')
        finally:
            os.close(fd)
        if magic.startswith(b'\x7fELF') or magic == b'!<arch>\n':
            return
        raise Refused(f'{what} {value}: input file outside the selected tool root is neither '
                      'source nor ELF/ar archive (possible linker script)')


def check_inside(root, value, what, why):
    """A path that names a program, plugin or spec the compiler takes: inside the tool root only."""
    if not value:
        raise Refused(f'{what} {value}: {why}, which must lie inside the selected tool root {root}')
    check_path_syntax(value, what)
    check_not_proc_or_dev(value, what)
    check_stat_identity(value, what)
    real = os.path.realpath(value)
    if not inside(real, root):
        raise Refused(f'{what} {value}: {why}, which must lie inside the selected tool root {root}')


def refuse_response_files(args):
    """Refuse @file response files in EVERY argv position (pre-pass, before option parsing)."""
    for arg in args:
        if arg.startswith('@'):
            raise Refused(f'{arg}: response files (@file) are refused under the selected tool root')


def check_no_at(value, what):
    if '@' in value:
        raise Refused(f'{what} {value}: response files (@) are refused under the selected tool root')


def check_runpath(value, what):
    """A run path the caller gives (-rpath, -R): each entry $ORIGIN-relative or a guest
    library folder (/usr/lib..., /lib..., /usr/lib64..., /lib64...), without '..' and never
    naming a file (GNU ld treats -R <file> as --just-symbols=<file>); never a folder of this
    machine (the tool root, the checkout, a scratch folder) written into a guest program."""
    if not value:
        raise Refused(f'{what}: empty run path')
    for entry in value.split(':'):
        if os.path.exists(entry) and not os.path.isdir(entry):
            raise Refused(f'{what} {entry}: run path names a file, not a library folder')
        if entry in ('$ORIGIN', '${ORIGIN}') or entry.startswith(('$ORIGIN/', '${ORIGIN}/')):
            continue
        if '..' not in entry.split('/') and any(
                entry == top or entry.startswith(top + '/')
                for top in ('/usr/lib', '/lib', '/usr/lib64', '/lib64')):
            base = os.path.basename(entry.rstrip('/'))
            if base.endswith(('.o', '.a', '.so', '.lo', '.ld', '.lds')) or '.so.' in base:
                raise Refused(f'{what} {entry}: run path names a file, not a library folder')
            continue
        raise Refused(f'{what} {entry}: a run path must be $ORIGIN-relative or a guest library folder')


def check_libname(root, value, what):
    check_no_at(value, what)
    if not value:
        raise Refused(f'{what}: missing library name')
    if value.startswith(':'):
        if value in ALLOWED_COLON_LIBS:
            return
        raise Refused(f'{what} {value}: exact-filename -l: is refused under the selected tool root '
                      '(only tracked toolroot_closure_test names -l:libdup.so.1 and -l:libonly.so.1 are allowed)')
    check_path_syntax(value, what)
    if '/' in value or '..' in value.split('/'):
        raise Refused(f'{what} {value}: library name must not contain / or ..')
    if not LIBNAME_RE.match(value):
        raise Refused(f'{what} {value}: library name is not on the allowlist')


def check_linker(root, items, what):
    """Strict allowlist for linker arguments passed through -Wl, or -Xlinker."""
    if not items:
        raise Refused(f'{what}: empty linker pass-through')
    for item in items:
        check_no_at(item, what)
    i = 0
    while i < len(items):
        item = items[i]
        nxt = items[i + 1] if i + 1 < len(items) else None
        if item in LINKER_ZERO_ARG:
            i += 1
            continue
        if item.startswith(('-fuse-ld', '--fuse-ld')):
            raise Refused(f"{what} {item}: the wrapper sets the only linker (the tool root's ld.bfd; "
                          '-fuse-ld=bfd alone is accepted)')
        if item in ('--sysroot',) or item.startswith('--sysroot='):
            raise Refused(f'{what} {item}: the wrapper sets the only sysroot')
        if item in ('-plugin', '--plugin') or item.startswith(('-plugin=', '--plugin=')):
            shown = item if '=' in item else (f'{item} {nxt}' if nxt is not None else item)
            raise Refused(f'{what} {shown}: a linker plugin is refused under the selected tool root')
        if item == '-z':
            if nxt is None or (nxt not in LINKER_Z_KEYWORDS and not LINKER_Z_NUM_RE.match(nxt)):
                raise Refused(f'{what} -z {nxt or ""}: -z keyword is not on the allowlist')
            i += 2
            continue
        if item.startswith('-z') and len(item) > 2:
            kw = item[2:]
            if kw not in LINKER_Z_KEYWORDS and not LINKER_Z_NUM_RE.match(kw):
                raise Refused(f'{what} {item}: -z keyword is not on the allowlist')
            i += 1
            continue
        if item.startswith('--build-id='):
            if not BUILD_ID_RE.match(item.split('=', 1)[1]):
                raise Refused(f'{what} {item}: --build-id value is not on the allowlist')
            i += 1
            continue
        if item.startswith('--hash-style='):
            if item.split('=', 1)[1] not in HASH_STYLE_VALUES:
                raise Refused(f'{what} {item}: --hash-style value is not on the allowlist')
            i += 1
            continue
        if item in ('-rpath', '--rpath', '-R'):
            if nxt is None:
                raise Refused(f'{what} {item}: missing run path value')
            check_runpath(nxt, f'{what} {item}')
            i += 2
            continue
        if item.startswith(('-rpath=', '--rpath=')):
            opt, val = item.split('=', 1)
            check_runpath(val, f'{what} {opt}')
            i += 1
            continue
        if item.startswith('-R') and len(item) > 2 and not item.startswith('-Rpath'):
            check_runpath(item[2:], f'{what} -R')
            i += 1
            continue
        if item in ('-soname', '--soname', '-h'):
            if nxt is None or not SONAME_RE.match(nxt) or '..' in nxt:
                raise Refused(f'{what} {item} {nxt or ""}: invalid soname')
            i += 2
            continue
        if item.startswith(('-soname=', '--soname=')):
            val = item.split('=', 1)[1]
            if not SONAME_RE.match(val) or '..' in val:
                raise Refused(f'{what} {item}: invalid soname')
            i += 1
            continue
        if item in ('-L', '--library-path', '-rpath-link', '--rpath-link', '-T', '--script',
                    '-dynamic-linker', '--dynamic-linker', '-Map', '--Map', '--version-script'):
            if nxt is None:
                raise Refused(f'{what} {item}: missing path value')
            if item in ('-T', '--script'):
                check_linker_script_path(root, nxt, f'{what} {item}')
            elif item in ('-dynamic-linker', '--dynamic-linker'):
                check_dynamic_linker(root, nxt, f'{what} {item}')
            else:
                check_path(root, nxt, f'{what} {item}',
                           is_search_dir=(item in ('-L', '--library-path')),
                           is_lib_dir=(item in ('-L', '--library-path', '-rpath-link', '--rpath-link')))
            if item in ('-Map', '--Map'):
                check_not_in_root(root, nxt, f'{what} {item}')
            i += 2
            continue
        matched = False
        for prefix in ('-L', '--library-path=', '-rpath-link=', '--rpath-link=', '-T', '--script=',
                       '-dynamic-linker=', '--dynamic-linker=', '-Map=', '--Map=', '--version-script='):
            if item.startswith(prefix) and len(item) > len(prefix):
                val = item[len(prefix):]
                if prefix in ('-T', '--script='):
                    check_linker_script_path(root, val, f'{what} {item}')
                elif prefix in ('-dynamic-linker=', '--dynamic-linker='):
                    check_dynamic_linker(root, val, f'{what} {item}')
                else:
                    check_path(root, val, f'{what} {item}',
                               is_search_dir=(prefix in ('-L', '--library-path=')),
                               is_lib_dir=(prefix in ('-L', '--library-path=', '-rpath-link=', '--rpath-link=')))
                if prefix in ('-Map=', '--Map='):
                    check_not_in_root(root, val, f'{what} {item}')
                matched = True
                break
        if matched:
            i += 1
            continue
        if item in ('-l', '--library'):
            if nxt is None:
                raise Refused(f'{what} {item}: missing library name')
            check_libname(root, nxt, f'{what} {item}')
            i += 2
            continue
        if item.startswith('-l') and len(item) > 2:
            check_libname(root, item[2:], f'{what} -l')
            i += 1
            continue
        if item.startswith('--library='):
            check_libname(root, item.split('=', 1)[1], f'{what} --library')
            i += 1
            continue
        raise Refused(f'{what} {item}: linker option is not on the allowlist')


def check_assembler(items, what):
    """Strict allowlist for assembler arguments passed through -Wa, or -Xassembler."""
    if not items:
        raise Refused(f'{what}: empty assembler pass-through')
    for item in items:
        check_no_at(item, what)
        if item not in ASSEMBLER_ALLOWED:
            raise Refused(f'{what} {item}: assembler option is not on the allowlist')


def check_preprocessor(root, items, what):
    """Strict allowlist for preprocessor arguments passed through -Wp, or -Xpreprocessor."""
    if not items:
        raise Refused(f'{what}: empty preprocessor pass-through')
    for item in items:
        check_no_at(item, what)
    i = 0
    while i < len(items):
        item = items[i]
        nxt = items[i + 1] if i + 1 < len(items) else None
        if item == '-MP':
            i += 1
            continue
        if item in PREPROC_PATH_OPTS:
            if nxt is None or nxt.startswith('-'):
                raise Refused(f'{what} {item}: missing dependency file path')
            check_path(root, nxt, f'{what} {item}')
            check_not_in_root(root, nxt, f'{what} {item}')
            i += 2
            continue
        if item in PREPROC_TARGET_OPTS:
            if nxt is None or nxt.startswith('-'):
                raise Refused(f'{what} {item}: missing target name')
            if nxt.startswith('/'):
                check_path(root, nxt, f'{what} {item}')
            i += 2
            continue
        raise Refused(f'{what} {item}: preprocessor option is not on the allowlist')


def check_prefix_map(arg):
    """Validate -ffile-prefix-map=OLD=NEW / -fdebug-prefix-map= / -fmacro-prefix-map=."""
    body = arg.split('=', 1)[1]
    if '=' not in body or '\n' in body or '\r' in body:
        raise Refused(f'{arg}: malformed prefix map')


def check_args(root, args):
    """True allowlist for cc / gcc / x86_64-linux-gnu-gcc: every option must match an explicit
    allowlisted flag, validated prefix family, checked path option or pass-through allowlist.
    Every unlisted option (including all GCC long-option aliases such as --for-linker,
    --for-assembler, --warn-*, --plugin= and other --<x> spellings) is refused."""
    global ALLOWED_ROOTS
    root = os.path.realpath(root)
    ALLOWED_ROOTS = build_allowed_roots(root, 'cc', args)
    check_env_and_cwd(root)
    refuse_response_files(args)
    i = 0
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None

        # Explicit informative refusals for security-critical flags tested by name.
        if arg in ('--sysroot', '-isysroot') or arg.startswith('--sysroot=') or \
                (arg.startswith('-isysroot') and arg != '-isysroot'):
            raise Refused(f'{arg}: the wrapper sets the only sysroot')
        if arg.startswith(('-fuse-ld', '--fuse-ld')):
            if arg != '-fuse-ld=bfd':
                raise Refused(f"{arg}: the wrapper sets the only linker (the tool root's ld.bfd; "
                              '-fuse-ld=bfd alone is accepted)')
            i += 1
            continue
        if arg.startswith(('--ld-path', '-ld-path')):
            raise Refused(f'{arg}: the wrapper sets the only linker')
        if arg == '-wrapper' or arg.startswith('-wrapper='):
            raise Refused(f'{arg}: the wrapper alone chooses the programs the compiler runs')
        if arg in ('-fplugin', '-iplugindir') or arg.startswith(('-fplugin=', '-iplugindir=')):
            val = arg.split('=', 1)[1] if '=' in arg else (nxt or '')
            opt = arg.split('=', 1)[0]
            raise Refused(f'{opt} {val}: a compiler plugin is a program the compiler loads, refused')
        if arg in ('-specs', '--specs') or arg.startswith(('-specs=', '--specs=')):
            val = arg.split('=', 1)[1] if '=' in arg else (nxt or '')
            raise Refused(f'-specs {val}: a spec file can name another linker, refused')

        # -B: program prefix allowed ONLY when physically inside the selected tool root.
        # --prefix is a GCC long-option alias for -B and is refused outright.
        if arg == '--prefix' or arg.startswith('--prefix='):
            val = arg.split('=', 1)[1] if '=' in arg else (nxt or '')
            raise Refused(f'--prefix {val}: a program prefix; use -B inside the selected tool root')
        if arg == '-B':
            if nxt is None:
                raise Refused(f'{arg}: missing program prefix')
            check_inside(root, nxt, arg, 'a program prefix')
            i += 2
            continue
        if arg.startswith('-B') and len(arg) > 2:
            check_inside(root, arg[2:], '-B', 'a program prefix')
            i += 1
            continue

        # Pass-through allowlists (-Wl/-Xlinker, -Wa/-Xassembler, -Wp/-Xpreprocessor).
        if arg == '-Wl' or arg.startswith('-Wl,'):
            if arg == '-Wl':
                raise Refused('-Wl: pass-through requires comma-separated options')
            check_linker(root, arg[4:].split(','), '-Wl')
            i += 1
            continue
        if arg == '-Xlinker':
            items = []
            while i < len(args) and args[i] == '-Xlinker':
                if i + 1 >= len(args):
                    raise Refused('-Xlinker: missing linker argument')
                items.append(args[i + 1])
                i += 2
            check_linker(root, items, '-Xlinker')
            continue
        if arg == '-Wa' or arg.startswith('-Wa,'):
            if arg == '-Wa':
                raise Refused('-Wa: pass-through requires comma-separated options')
            check_assembler(arg[4:].split(','), '-Wa')
            i += 1
            continue
        if arg == '-Xassembler':
            items = []
            while i < len(args) and args[i] == '-Xassembler':
                if i + 1 >= len(args):
                    raise Refused('-Xassembler: missing assembler argument')
                items.append(args[i + 1])
                i += 2
            check_assembler(items, '-Xassembler')
            continue
        if arg == '-Wp' or arg.startswith('-Wp,'):
            if arg == '-Wp':
                raise Refused('-Wp: pass-through requires comma-separated options')
            check_preprocessor(root, arg[4:].split(','), '-Wp')
            i += 1
            continue
        if arg == '-Xpreprocessor':
            items = []
            while i < len(args) and args[i] == '-Xpreprocessor':
                if i + 1 >= len(args):
                    raise Refused('-Xpreprocessor: missing preprocessor argument')
                items.append(args[i + 1])
                i += 2
            check_preprocessor(root, items, '-Xpreprocessor')
            continue

        # Exact zero-arg allowlisted flags.
        if arg in CC_EXACT_FLAGS:
            i += 1
            continue

        # Validated parameterized single-token families.
        if (CC_STD_RE.match(arg) or CC_FLTO_RE.match(arg) or CC_FNO_BUILTIN_RE.match(arg) or
                CC_FALIGN_RE.match(arg) or CC_FMIN_ALIGN_RE.match(arg) or CC_FPATCHABLE_RE.match(arg) or
                CC_FSTRICT_FLEX_RE.match(arg) or CC_FTRIVIAL_INIT_RE.match(arg) or
                CC_FZERO_PAD_RE.match(arg) or CC_FZERO_REGS_RE.match(arg) or CC_WARN_RE.match(arg) or
                CC_M_PARAM_RE.match(arg) or CC_MHARDEN_SLS_RE.match(arg) or CC_MREGPARM_RE.match(arg) or
                CC_M_BOUNDARY_RE.match(arg) or CC_PRINT_FILE_RE.match(arg)):
            i += 1
            continue
        if arg.startswith(('-ffile-prefix-map=', '-fdebug-prefix-map=', '-fmacro-prefix-map=')):
            check_prefix_map(arg)
            i += 1
            continue
        if arg.startswith('-fsanitize='):
            sans = [s for s in arg[len('-fsanitize='):].split(',') if s]
            if not sans or not set(sans).issubset(CC_SANITIZERS):
                raise Refused(f'{arg}: sanitizer is not on the allowlist')
            i += 1
            continue
        if arg.startswith(('-fno-sanitize=', '-fno-sanitize-trap=', '-fno-sanitize-recover=')):
            sans = [s for s in arg.split('=', 1)[1].split(',') if s]
            if not sans or not set(sans).issubset(CC_SANITIZERS | {'all'}):
                raise Refused(f'{arg}: sanitizer is not on the allowlist')
            i += 1
            continue

        # Checked path options (-I, -isystem, -idirafter, -iquote, -L, -include, -imacros, -T).
        if arg in CC_PATH_OPTIONS:
            if nxt is None:
                raise Refused(f'{arg}: missing path argument')
            if arg == '-T':
                check_linker_script_path(root, nxt, arg)
            else:
                check_path(root, nxt, arg,
                           is_search_dir=(arg in ('-I', '-isystem', '-idirafter', '-iquote', '-L')),
                           is_lib_dir=(arg == '-L'))
            i += 2
            continue
        matched = False
        for option in CC_PATH_OPTIONS:
            if arg.startswith(option) and len(arg) > len(option) and \
                    not (option == '-I' and arg.startswith('-iquote')):
                if option == '-T':
                    check_linker_script_path(root, arg[len(option):], option)
                else:
                    check_path(root, arg[len(option):], option,
                               is_search_dir=(option in ('-I', '-isystem', '-idirafter', '-iquote', '-L')),
                               is_lib_dir=(option == '-L'))
                matched = True
                break
        if matched:
            i += 1
            continue

        # Library flag (-l).
        if arg == '-l':
            if nxt is None:
                raise Refused('-l: missing library name')
            check_libname(root, nxt, '-l')
            i += 2
            continue
        if arg.startswith('-l') and len(arg) > 2:
            check_libname(root, arg[2:], '-l')
            i += 1
            continue

        # Output file (-o), macros (-D, -U), depfile/target (-MF, -MT, -MQ), language (-x), symbols (-u, -e).
        # Exact literal /dev/null is accepted for cc -o (kbuild scripts/Kconfig.include:36,64,
        # init/Kconfig:121,126,132,145,174, arch/x86/Kconfig:2336).
        if arg == '-o':
            if nxt is None:
                raise Refused('-o: missing output path')
            check_not_in_root(root, nxt, '-o', allow_devnull=True)
            i += 2
            continue
        if arg.startswith('-o') and len(arg) > 2:
            check_not_in_root(root, arg[2:], '-o', allow_devnull=True)
            i += 1
            continue
        if arg == '-MF':
            if nxt is None:
                raise Refused('-MF: missing option value')
            check_path(root, nxt, '-MF')
            check_not_in_root(root, nxt, '-MF')
            i += 2
            continue
        if arg.startswith('-MF') and len(arg) > 3:
            check_path(root, arg[3:], '-MF')
            check_not_in_root(root, arg[3:], '-MF')
            i += 1
            continue
        if arg in ('-D', '-U', '-MT', '-MQ'):
            if nxt is None:
                raise Refused(f'{arg}: missing option value')
            i += 2
            continue
        if arg.startswith(('-D', '-U', '-MT', '-MQ')) and len(arg) > (2 if arg[:2] in ('-D', '-U') else 3):
            i += 1
            continue
        if arg == '-x':
            if nxt is None or nxt not in CC_LANG_VALUES:
                raise Refused(f'-x {nxt or ""}: language is not on the allowlist')
            i += 2
            continue
        if arg.startswith('-x') and len(arg) > 2:
            if arg[2:] not in CC_LANG_VALUES:
                raise Refused(f'{arg}: language is not on the allowlist')
            i += 1
            continue
        if arg in ('-u', '-e'):
            if nxt is None or not CC_SYM_RE.match(nxt):
                raise Refused(f'{arg} {nxt or ""}: invalid symbol name')
            i += 2
            continue

        # Non-option inputs and stdin '-'. Exact literal /dev/null is accepted for cc inputs
        # (kbuild scripts/Kconfig.include:28,64, scripts/Makefile.compiler:35,46,
        # tools/build/Build.include:134, scripts/xen-hypercalls.sh:8 via $CPP).
        if arg == '-':
            i += 1
            continue
        if not arg.startswith('-'):
            check_input(root, arg, 'input', allow_devnull=True)
            i += 1
            continue

        # TRUE ALLOWLIST: every unrecognized '-' / '--' option is refused.
        raise Refused(f'{arg}: option is not on the allowlist')


def rust_search_path(root, value, what):
    """-L's value: [kind=]path; kind must be on RUSTC_LIB_KINDS, no sysroot/dollar syntax,
    path inside root/tree/output (never machine or sibling toolroot), and no folder outside
    the selected tool root may contain any shared object (.so / .so.*) that rustc could load
    as a proc-macro or dylib."""
    if not value:
        raise Refused(f'{what}: missing search path')
    kind, sep, rest = value.partition('=')
    if sep:
        if kind not in RUSTC_LIB_KINDS:
            raise Refused(f'{what} {value}: library search kind {kind!r} is not on the allowlist')
        path = rest
    else:
        path = value
    if not path:
        raise Refused(f'{what} {value}: empty search path')
    linker_visible = (not sep) or (kind in ('native', 'all'))
    check_path(root, path, what, is_search_dir=True, is_lib_dir=True,
               lib_dir_linker_visible=linker_visible)
    real = os.path.realpath(path)
    if not inside(real, root) and os.path.isdir(real):
        try:
            entries = os.listdir(real)
        except OSError as exc:
            raise Refused(f'{what} {value}: cannot inspect search folder: {exc}')
        for entry in entries:
            if entry.endswith('.so') or '.so.' in entry:
                raise Refused(f'{what} {value}: search folder outside the selected tool root '
                              f'contains shared object {entry}')
            full = os.path.join(real, entry)
            if os.path.islink(full):
                target_base = os.path.basename(os.path.realpath(full))
                if target_base.endswith('.so') or '.so.' in target_base:
                    raise Refused(f'{what} {value}: search folder outside the selected tool root '
                                  f'contains symlink to shared object {entry}')


def check_rustc_link_args(root, tokens, what):
    """Strict allowlist for tokens given to rustc -C link-arg= or -C link-args=."""
    if not tokens:
        raise Refused(f'{what}: empty linker argument')
    for tok in tokens:
        check_no_at(tok, what)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if tok in RUSTC_LINK_FLAGS:
            i += 1
            continue
        if tok.startswith(('-fuse-ld', '--fuse-ld')):
            raise Refused(f"{tok}: the wrapper sets the only linker (the tool root's ld.bfd; "
                          '-fuse-ld=bfd alone is accepted)')
        if tok.startswith(('--ld-path', '-ld-path')):
            raise Refused(f'{tok}: the wrapper sets the only linker')
        if tok == '-B' or tok.startswith('-B') or tok == '--prefix' or tok.startswith('--prefix='):
            val = tok[2:] if tok.startswith('-B') and len(tok) > 2 else (
                tok.split('=', 1)[1] if '=' in tok else (nxt or ''))
            raise Refused(f'-B {val}: a program prefix is refused in {what}')
        if tok.startswith('-Wl,'):
            check_linker(root, tok[4:].split(','), '-Wl')
            i += 1
            continue
        if tok.startswith('-fsanitize='):
            sans = [s for s in tok[len('-fsanitize='):].split(',') if s]
            if not sans or not set(sans).issubset(CC_SANITIZERS):
                raise Refused(f'{what} {tok}: only address and undefined sanitizers are on the allowlist')
            i += 1
            continue
        if tok == '-L':
            if nxt is None:
                raise Refused(f'{what} -L: missing library directory')
            check_path(root, nxt, '-L', is_search_dir=True, is_lib_dir=True)
            i += 2
            continue
        if tok.startswith('-L') and len(tok) > 2:
            check_path(root, tok[2:], '-L', is_search_dir=True, is_lib_dir=True)
            i += 1
            continue
        if tok == '-l':
            if nxt is None:
                raise Refused(f'{what} -l: missing library name')
            check_libname(root, nxt, '-l')
            i += 2
            continue
        if tok.startswith('-l') and len(tok) > 2:
            check_libname(root, tok[2:], '-l')
            i += 1
            continue
        if not tok.startswith('-'):
            check_input(root, tok, 'input')
            i += 1
            continue
        raise Refused(f'{what} {tok}: linker argument is not on the allowlist')


def shim_cc(root, here):
    """The physical path of the cc shim toolroot-jail.py made for this root and folder, when it
    verifies; '' otherwise."""
    import importlib.util
    from pathlib import Path
    try:
        # The jail beside this file (here is this file's folder), named as the runner-reruns map reads it.
        spec = importlib.util.spec_from_file_location('toolroot_jail_shims', Path(__file__).with_name('toolroot-jail.py'))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        shims = mod.shims_verified(os.path.realpath(root), here)
    except Exception:
        return ''
    return os.path.realpath(shims['cc']) if shims else ''


def check_codegen(root, value):
    """True allowlist for rustc -C / --codegen keys and values."""
    if not value:
        raise Refused('-C: empty codegen option')
    key, sep, rest = value.partition('=')
    # rustc reads '_' and '-' in a -C key alike (link_args is link-args).
    key = key.replace('_', '-')
    if key == 'linker':
        # The one linker accepted is the wrapper's own cc (beside this file), which the jail
        # appends last in any case, or that cc's shim on the tool root's sh (toolroot-jail.py's
        # shims_verified: cargo-kernel passes it as target linker for clippy's driver).
        here = os.path.dirname(os.path.abspath(__file__))
        own = os.path.realpath(os.path.join(here, 'cc'))
        if sep and rest and os.path.realpath(rest) in (own, shim_cc(root, os.path.realpath(here))):
            return
        raise Refused(f'-C {value}: the wrapper sets the only linker')
    if key in ('linker-flavor', 'link-self-contained', 'linker-features'):
        raise Refused(f'-C {value}: the wrapper links through its cc, which sets the only linker')
    if key == 'ar':
        raise Refused(f'-C {value}: the archiver cannot be overridden')
    if key == 'rpath':
        if sep and rest in ('no', 'n', 'off', 'false'):
            return
        raise Refused(f'-C {value}: rustc-generated rpaths are refused under the selected tool root')
    if key == 'linker-plugin-lto':
        raise Refused(f'-C linker-plugin-lto {rest}: a linker plugin is refused under the selected tool root')
    if key == 'incremental':
        raise Refused(f'-C {value}: a compiler cache is read as well as written, and one another '
                      'compiler made is an input nobody checked')
    if key == 'profile-use':
        if not sep or not rest:
            raise Refused(f'-C {value}: missing profile path')
        check_path(root, rest, '-C profile-use')
        return
    if key == 'link-arg':
        if not sep:
            raise Refused('-C link-arg: missing linker argument')
        check_no_at(rest, '-C link-arg')
        check_rustc_link_args(root, [rest], '-C link-arg')
        return
    if key == 'link-args':
        if not sep:
            raise Refused('-C link-args: missing linker arguments')
        check_no_at(rest, '-C link-args')
        check_rustc_link_args(root, rest.split(), '-C link-args')
        return
    if key == 'opt-level':
        if sep and rest in RUSTC_OPT_LEVELS:
            return
        raise Refused(f'-C {value}: opt-level value is not on the allowlist')
    if key == 'debuginfo':
        if rest in RUSTC_DEBUGINFO_VALS:
            return
        raise Refused(f'-C {value}: debuginfo value is not on the allowlist')
    if key in ('debug-assertions', 'overflow-checks', 'embed-bitcode', 'force-frame-pointers',
               'default-linker-libraries', 'force-unwind-tables', 'jump-tables', 'no-redzone'):
        if rest in RUSTC_BOOL_VALS:
            return
        raise Refused(f'-C {value}: expected boolean value')
    if key == 'symbol-mangling-version':
        if sep and rest in RUSTC_SYM_MANGLING_VALS:
            return
        raise Refused(f'-C {value}: symbol-mangling-version value is not on the allowlist')
    if key == 'code-model':
        if sep and rest in RUSTC_CODE_MODELS:
            return
        raise Refused(f'-C {value}: code-model value is not on the allowlist')
    if key == 'target-cpu':
        if sep and rest in RUSTC_TARGET_CPUS:
            return
        raise Refused(f'-C {value}: target-cpu value is not on the allowlist')
    if key == 'relocation-model':
        if sep and rest in RUSTC_RELOC_MODELS:
            return
        raise Refused(f'-C {value}: relocation-model value is not on the allowlist')
    if key == 'relro-level':
        if sep and rest in RUSTC_RELRO_LEVELS:
            return
        raise Refused(f'-C {value}: relro-level value is not on the allowlist')
    if key == 'target-feature':
        if sep and RUSTC_TARGET_FEAT_RE.match(rest):
            return
        raise Refused(f'-C {value}: target-feature value is not on the allowlist')
    if key == 'lto':
        if rest in RUSTC_LTO_VALS:
            return
        raise Refused(f'-C {value}: lto value is not on the allowlist')
    if key == 'codegen-units':
        if sep and POS_INT_RE.match(rest):
            return
        raise Refused(f'-C {value}: expected positive integer')
    if key == 'panic':
        if sep and rest in RUSTC_PANIC_VALS:
            return
        raise Refused(f'-C {value}: panic value is not on the allowlist')
    if key == 'strip':
        if sep and rest in RUSTC_STRIP_VALS:
            return
        raise Refused(f'-C {value}: strip value is not on the allowlist')
    if key == 'split-debuginfo':
        if sep and rest in RUSTC_SPLIT_DEBUG_VALS:
            return
        raise Refused(f'-C {value}: split-debuginfo value is not on the allowlist')
    if key in ('metadata', 'extra-filename'):
        if sep and RUSTC_META_RE.match(rest):
            return
        raise Refused(f'-C {value}: invalid {key} value')
    raise Refused(f'-C {value}: codegen option is not on the allowlist')


def check_rustc_extern(root, value):
    """Validate --extern [mods:]NAME=PATH. Refuses bare --extern without =PATH (which lets
    rustc discover a .so proc-macro via -L), machine paths, and .so proc-macros."""
    if not value:
        raise Refused('--extern: empty extern specification')
    name_part, sep, path = value.partition('=')
    if not RUSTC_EXTERN_NAME_RE.match(name_part):
        raise Refused(f'--extern {value}: invalid crate name')
    if not sep or not path:
        raise Refused(f'--extern {value}: explicit =PATH (.rlib or .rmeta) is required under the selected tool root')
    check_path(root, path, '--extern')
    if path.endswith('.so') or '.so.' in os.path.basename(path):
        raise Refused(f'--extern {value}: shared-object proc-macros (.so) are refused under the selected tool root')
    if not path.endswith(('.rlib', '.rmeta')):
        raise Refused(f'--extern {value}: extern path must be .rlib or .rmeta')


def check_rustc_emit(root, value):
    if not value:
        raise Refused('--emit: empty emit list')
    for item in value.split(','):
        kind, sep, path = item.partition('=')
        if kind not in RUSTC_EMIT_KINDS:
            raise Refused(f'--emit {value}: emit kind {kind!r} is not on the allowlist')
        if sep and path:
            check_path(root, path, '--emit')
            check_not_in_root(root, path, '--emit')


def check_rustc_link_lib(root, value):
    check_no_at(value, '-l')
    if not value:
        raise Refused('-l: missing library specification')
    if '=' in value:
        kind_spec, name = value.split('=', 1)
        kind, sep, mods = kind_spec.partition(':')
        if kind not in RUSTC_LINK_LIB_KINDS:
            raise Refused(f'-l {value}: library kind {kind!r} is not on the allowlist')
        if sep:
            for mod in mods.split(','):
                clean = mod.lstrip('+-')
                if not clean:
                    raise Refused(f'-l {value}: empty link modifier is refused under the selected tool root')
                if clean == 'verbatim':
                    raise Refused(f'-l {value}: +verbatim / verbatim modifier is refused under the selected tool root')
                raise Refused(f'-l {value}: link modifiers ({mod!r}) are refused under the selected tool root')
    else:
        name = value
    if not name or name.startswith(':') or '/' in name or '..' in name or not LIBNAME_RE.match(name):
        raise Refused(f'-l {value}: library name is not on the allowlist')


def check_rustc(root, args):
    """True allowlist for rustc / rustc-kernel: every option and -C key must be on the allowlist;
    unlisted flags, unstable -Z options, --sysroot, --target and .so proc-macros are refused."""
    global ALLOWED_ROOTS
    root = os.path.realpath(root)
    ALLOWED_ROOTS = build_allowed_roots(root, 'rustc', args)
    check_env_and_cwd(root)
    refuse_response_files(args)
    if args and args[0].startswith('+'):
        raise Refused(f"a rustup toolchain ({args[0]}) is the machine's, not the tool root's: drop it")
    i = 0
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None

        if arg == '--sysroot' or arg.startswith('--sysroot='):
            raise Refused(f'{arg}: the wrapper sets the only sysroot')
        if arg == '-Z' or arg.startswith('-Z'):
            raise Refused(f'{arg}: unstable -Z options are refused under the selected tool root')
        if arg == '--target' or arg.startswith('--target='):
            raise Refused(f'{arg}: custom target selection is refused under the selected tool root')

        if arg in RUSTC_EXACT_FLAGS:
            i += 1
            continue
        if arg == '-':
            i += 1
            continue

        # -C / --codegen (strict key allowlist)
        if arg in ('-C', '--codegen'):
            if nxt is None:
                raise Refused(f'{arg}: missing codegen option')
            check_codegen(root, nxt)
            i += 2
            continue
        if arg.startswith('--codegen='):
            check_codegen(root, arg[len('--codegen='):])
            i += 1
            continue
        if arg.startswith('-C') and len(arg) > 2:
            check_codegen(root, arg[2:])
            i += 1
            continue

        # -L [kind=]path
        if arg == '-L':
            if nxt is None:
                raise Refused('-L: missing search path')
            rust_search_path(root, nxt, '-L')
            i += 2
            continue
        if arg.startswith('-L') and len(arg) > 2:
            rust_search_path(root, arg[2:], '-L')
            i += 1
            continue

        # --extern
        if arg == '--extern':
            if nxt is None:
                raise Refused('--extern: missing crate specification')
            check_rustc_extern(root, nxt)
            i += 2
            continue
        if arg.startswith('--extern='):
            check_rustc_extern(root, arg[len('--extern='):])
            i += 1
            continue

        # -l
        if arg == '-l':
            if nxt is None:
                raise Refused('-l: missing library specification')
            check_rustc_link_lib(root, nxt)
            i += 2
            continue
        if arg.startswith('-l') and len(arg) > 2:
            check_rustc_link_lib(root, arg[2:])
            i += 1
            continue

        # --edition
        if arg == '--edition':
            if nxt not in RUSTC_EDITIONS:
                raise Refused(f'--edition {nxt or ""}: edition is not on the allowlist')
            i += 2
            continue
        if arg.startswith('--edition='):
            if arg.split('=', 1)[1] not in RUSTC_EDITIONS:
                raise Refused(f'{arg}: edition is not on the allowlist')
            i += 1
            continue

        # --crate-name
        if arg == '--crate-name':
            if nxt is None or not RUSTC_CRATE_NAME_RE.match(nxt):
                raise Refused(f'--crate-name {nxt or ""}: invalid crate name')
            i += 2
            continue
        if arg.startswith('--crate-name='):
            if not RUSTC_CRATE_NAME_RE.match(arg.split('=', 1)[1]):
                raise Refused(f'{arg}: invalid crate name')
            i += 1
            continue

        # --crate-type
        if arg == '--crate-type':
            if nxt is None or not set(nxt.split(',')).issubset(RUSTC_CRATE_TYPES):
                raise Refused(f'--crate-type {nxt or ""}: crate type is not on the allowlist')
            i += 2
            continue
        if arg.startswith('--crate-type='):
            vals = arg.split('=', 1)[1].split(',')
            if not vals or not set(vals).issubset(RUSTC_CRATE_TYPES):
                raise Refused(f'{arg}: crate type is not on the allowlist')
            i += 1
            continue

        # --emit
        if arg == '--emit':
            if nxt is None:
                raise Refused('--emit: missing emit specification')
            check_rustc_emit(root, nxt)
            i += 2
            continue
        if arg.startswith('--emit='):
            check_rustc_emit(root, arg.split('=', 1)[1])
            i += 1
            continue

        # --print
        if arg == '--print':
            if nxt not in RUSTC_PRINT_KINDS:
                raise Refused(f'--print {nxt or ""}: print request is not on the allowlist')
            i += 2
            continue
        if arg.startswith('--print='):
            if arg.split('=', 1)[1] not in RUSTC_PRINT_KINDS:
                raise Refused(f'{arg}: print request is not on the allowlist')
            i += 1
            continue

        # --cfg / --check-cfg
        if arg in ('--cfg', '--check-cfg'):
            if nxt is None:
                raise Refused(f'{arg}: missing cfg expression')
            check_no_at(nxt, arg)
            i += 2
            continue
        if arg.startswith(('--cfg=', '--check-cfg=')):
            check_no_at(arg.split('=', 1)[1], arg.split('=', 1)[0])
            i += 1
            continue

        # --error-format / --json / --color / --cap-lints / --diagnostic-width
        if arg == '--error-format':
            if nxt not in RUSTC_ERROR_FORMATS:
                raise Refused(f'--error-format {nxt or ""}: not on the allowlist')
            i += 2
            continue
        if arg.startswith('--error-format='):
            if arg.split('=', 1)[1] not in RUSTC_ERROR_FORMATS:
                raise Refused(f'{arg}: not on the allowlist')
            i += 1
            continue
        if arg == '--json':
            if nxt is None or not set(nxt.split(',')).issubset(RUSTC_JSON_KINDS):
                raise Refused(f'--json {nxt or ""}: not on the allowlist')
            i += 2
            continue
        if arg.startswith('--json='):
            vals = arg.split('=', 1)[1].split(',')
            if not vals or not set(vals).issubset(RUSTC_JSON_KINDS):
                raise Refused(f'{arg}: not on the allowlist')
            i += 1
            continue
        if arg == '--color':
            if nxt not in RUSTC_COLORS:
                raise Refused(f'--color {nxt or ""}: not on the allowlist')
            i += 2
            continue
        if arg.startswith('--color='):
            if arg.split('=', 1)[1] not in RUSTC_COLORS:
                raise Refused(f'{arg}: not on the allowlist')
            i += 1
            continue
        if arg == '--cap-lints':
            if nxt not in RUSTC_CAP_LINTS:
                raise Refused(f'--cap-lints {nxt or ""}: not on the allowlist')
            i += 2
            continue
        if arg.startswith('--cap-lints='):
            if arg.split('=', 1)[1] not in RUSTC_CAP_LINTS:
                raise Refused(f'{arg}: not on the allowlist')
            i += 1
            continue
        if arg == '--diagnostic-width':
            if nxt is None or not POS_INT_RE.match(nxt):
                raise Refused(f'--diagnostic-width {nxt or ""}: expected positive integer')
            i += 2
            continue
        if arg.startswith('--diagnostic-width='):
            if not POS_INT_RE.match(arg.split('=', 1)[1]):
                raise Refused(f'{arg}: expected positive integer')
            i += 1
            continue

        # Lint level flags (-A/-W/-D/-F / --allow/--warn/--deny/--forbid/--force-warn)
        if arg in RUSTC_LINT_FLAGS:
            if nxt is None or not LINT_NAME_RE.match(nxt):
                raise Refused(f'{arg} {nxt or ""}: invalid lint name')
            i += 2
            continue
        matched_lint = False
        for flag in ('-A', '-W', '-D', '-F'):
            if arg.startswith(flag) and len(arg) > 2:
                if not LINT_NAME_RE.match(arg[2:]):
                    raise Refused(f'{arg}: invalid lint name')
                matched_lint = True
                break
        if matched_lint:
            i += 1
            continue
        for flag in ('--allow=', '--warn=', '--deny=', '--forbid=', '--force-warn='):
            if arg.startswith(flag):
                if not LINT_NAME_RE.match(arg[len(flag):]):
                    raise Refused(f'{arg}: invalid lint name')
                matched_lint = True
                break
        if matched_lint:
            i += 1
            continue

        # -o / --out-dir / --remap-path-prefix
        if arg == '-o':
            if nxt is None:
                raise Refused('-o: missing output path')
            check_not_in_root(root, nxt, '-o')
            i += 2
            continue
        if arg.startswith('-o') and len(arg) > 2:
            check_not_in_root(root, arg[2:], '-o')
            i += 1
            continue
        if arg == '--out-dir':
            if nxt is None:
                raise Refused('--out-dir: missing output directory')
            check_path(root, nxt, '--out-dir')
            check_not_in_root(root, nxt, '--out-dir')
            i += 2
            continue
        if arg.startswith('--out-dir='):
            val = arg.split('=', 1)[1]
            check_path(root, val, '--out-dir')
            check_not_in_root(root, val, '--out-dir')
            i += 1
            continue
        if arg == '--remap-path-prefix':
            if nxt is None or '=' not in nxt:
                raise Refused(f'--remap-path-prefix {nxt or ""}: malformed prefix map')
            i += 2
            continue
        if arg.startswith('--remap-path-prefix='):
            if '=' not in arg.split('=', 1)[1]:
                raise Refused(f'{arg}: malformed prefix map')
            i += 1
            continue

        # Input file path
        if not arg.startswith('-'):
            check_path(root, arg, 'input')
            i += 1
            continue

        # TRUE ALLOWLIST: every unrecognized rustc option is refused.
        raise Refused(f'{arg}: rustc option is not on the allowlist')


AR_OPERATIONS = {'r', 't'}
AR_MODIFIERS = {'c', 's', 'D', 'U', 'v'}


def check_ar(root, args):
    """True allowlist for ar: --version/-V, or one operation (r, t) + modifiers (c, s, D, U, v)
    and checked operands. Refuses --plugin, @file and all other options/operations."""
    global ALLOWED_ROOTS
    root = os.path.realpath(root)
    ALLOWED_ROOTS = build_allowed_roots(root, 'ar', args)
    check_env_and_cwd(root)
    refuse_response_files(args)
    if args in (['--version'], ['-V']):
        return
    if len(args) < 2:
        raise Refused('ar requires an operation (r or t) and an archive operand')
    op_arg = args[0]
    for arg in args:
        if arg == '--plugin' or arg.startswith('--plugin='):
            raise Refused(f'{arg}: ar plugins are refused under the selected tool root')
    if op_arg.startswith('--'):
        raise Refused(f'{op_arg}: ar long option is not on the allowlist')
    letters = op_arg[1:] if op_arg.startswith('-') else op_arg
    if not letters:
        raise Refused(f'{op_arg}: empty ar operation')
    ops = [ch for ch in letters if ch in AR_OPERATIONS]
    bad = [ch for ch in letters if ch not in AR_OPERATIONS and ch not in AR_MODIFIERS]
    if bad:
        raise Refused(f'{op_arg}: ar operation/modifier {bad[0]!r} is not on the allowlist (allowed: r, t + c, s, D, U, v)')
    if len(ops) != 1:
        raise Refused(f'{op_arg}: ar requires exactly one operation from r or t')
    for idx, operand in enumerate(args[1:]):
        if operand.startswith('-'):
            raise Refused(f'{operand}: unexpected ar option after operation {op_arg}')
        check_path(root, operand, 'ar operand')
        if idx == 0 and 'r' in ops:
            check_not_in_root(root, operand, 'ar archive')


CARGO_SUBCOMMANDS = {'build', 'check', 'test', 'clippy', 'run'}
CARGO_BOOL_FLAGS = {
    '--offline', '--frozen', '--quiet', '-q', '--verbose', '-v', '-vv',
    '--all-targets', '--tests', '--bins', '--lib', '--examples', '--benches',
    '--no-run', '--release', '--locked', '--no-default-features', '--all-features',
    '--workspace', '--no-fail-fast', '--keep-going',
}
CARGO_VALUE_FLAGS = {
    '--manifest-path', '--target-dir', '--bin', '--test', '--package', '-p',
    '--jobs', '-j', '--features', '--color', '--message-format', '--profile',
}
CARGO_LINT_FLAGS = {'-D', '-W', '-A', '-F', '--deny', '--warn', '--allow', '--forbid'}
CARGO_TEST_BOOL_FLAGS = {
    '--nocapture', '--show-output', '--exact', '--ignored', '--include-ignored',
    '--list', '--quiet', '-q',
}
CARGO_TEST_VALUE_FLAGS = {'--test-threads', '--color', '--skip'}


def check_cargo_clippy_after(after):
    """Strict allowlist for arguments after '--' in clippy: lint-level flags only."""
    i = 0
    while i < len(after):
        arg = after[i]
        nxt = after[i + 1] if i + 1 < len(after) else None
        if arg in CARGO_LINT_FLAGS:
            if nxt is None or not LINT_NAME_RE.match(nxt):
                raise Refused(f'clippy -- {arg} {nxt or ""}: invalid lint name')
            i += 2
            continue
        matched = False
        for flag in ('-D', '-W', '-A', '-F'):
            if arg.startswith(flag) and len(arg) > 2:
                val = arg[2:]
                if not LINT_NAME_RE.match(val):
                    raise Refused(f'clippy -- {arg}: invalid lint name')
                matched = True
                break
        if matched:
            i += 1
            continue
        for flag in ('--deny=', '--warn=', '--allow=', '--forbid='):
            if arg.startswith(flag):
                val = arg[len(flag):]
                if not LINT_NAME_RE.match(val):
                    raise Refused(f'clippy -- {arg}: invalid lint name')
                matched = True
                break
        if matched:
            i += 1
            continue
        raise Refused(f'clippy -- {arg}: pass-through argument is not on the clippy lint allowlist')


def check_cargo_test_after(after):
    i = 0
    while i < len(after):
        arg = after[i]
        nxt = after[i + 1] if i + 1 < len(after) else None
        if arg in CARGO_TEST_BOOL_FLAGS:
            i += 1
            continue
        if arg in CARGO_TEST_VALUE_FLAGS:
            if nxt is None or nxt.startswith('-'):
                raise Refused(f'test -- {arg}: missing value')
            if arg == '--test-threads' and not POS_INT_RE.match(nxt):
                raise Refused(f'test -- {arg} {nxt}: expected positive integer')
            i += 2
            continue
        if arg.startswith('--test-threads='):
            if not POS_INT_RE.match(arg.split('=', 1)[1]):
                raise Refused(f'test -- {arg}: expected positive integer')
            i += 1
            continue
        if arg.startswith('--color='):
            if arg.split('=', 1)[1] not in ('auto', 'always', 'never'):
                raise Refused(f'test -- {arg}: invalid color value')
            i += 1
            continue
        if not arg.startswith('-'):
            i += 1
            continue
        raise Refused(f'test -- {arg}: test-harness argument is not on the allowlist')


def check_cargo(root, args):
    """True allowlist for cargo-kernel arguments before and after '--'."""
    global ALLOWED_ROOTS
    root = os.path.realpath(root)
    ALLOWED_ROOTS = build_allowed_roots(root, 'cargo', args)
    check_env_and_cwd(root)
    refuse_response_files(args)
    if args and args[0].startswith('+'):
        raise Refused(f"a rustup toolchain ({args[0]}) is the machine's, not the tool root's: drop it")
    if '--' in args:
        sep = args.index('--')
        before, after, has_sep = args[:sep], args[sep + 1:], True
    else:
        before, after, has_sep = args, [], False
    if not has_sep and before in (['--version'], ['-V']):
        return
    subcommand = None
    offline = False
    i = 0
    while i < len(before):
        arg = before[i]
        nxt = before[i + 1] if i + 1 < len(before) else None
        if arg == '--config' or arg.startswith('--config='):
            raise Refused(f"a caller's {arg} is refused: a cargo configuration can replace the compiler")
        if arg == '-Z' or arg.startswith('-Z'):
            raise Refused(f'{arg}: unstable -Z options are refused under the selected tool root')
        if arg == '--target' or arg.startswith('--target='):
            raise Refused(f'{arg}: custom target selection is refused under the selected tool root')
        if arg in ('--offline', '--frozen'):
            offline = True
            i += 1
            continue
        if arg in CARGO_BOOL_FLAGS:
            i += 1
            continue
        if arg in CARGO_VALUE_FLAGS:
            if nxt is None:
                raise Refused(f'{arg}: missing option value')
            if arg in ('--manifest-path', '--target-dir'):
                check_path(root, nxt, arg)
                if arg == '--target-dir':
                    check_not_in_root(root, nxt, arg)
            elif arg in ('--jobs', '-j') and not POS_INT_RE.match(nxt):
                raise Refused(f'{arg} {nxt}: expected positive integer')
            i += 2
            continue
        matched = False
        for flag in CARGO_VALUE_FLAGS:
            if flag.startswith('--') and arg.startswith(flag + '='):
                val = arg.split('=', 1)[1]
                if flag in ('--manifest-path', '--target-dir'):
                    check_path(root, val, flag)
                    if flag == '--target-dir':
                        check_not_in_root(root, val, flag)
                elif flag == '--jobs' and not POS_INT_RE.match(val):
                    raise Refused(f'{arg}: expected positive integer')
                matched = True
                break
            if flag in ('-j', '-p') and arg.startswith(flag) and len(arg) > 2:
                if flag == '-j' and not POS_INT_RE.match(arg[2:]):
                    raise Refused(f'{arg}: expected positive integer')
                matched = True
                break
        if matched:
            i += 1
            continue
        if not arg.startswith('-'):
            if subcommand is None:
                if arg not in CARGO_SUBCOMMANDS:
                    raise Refused(f'{arg}: subcommand is not on the allowlist ({", ".join(sorted(CARGO_SUBCOMMANDS))})')
                subcommand = arg
                i += 1
                continue
            if subcommand == 'test':
                i += 1
                continue
            raise Refused(f'{arg}: unexpected positional argument for {subcommand}')
        raise Refused(f'{arg}: option is not on the allowlist')
    if subcommand is None:
        raise Refused('no subcommand given')
    if not offline:
        raise Refused('--offline is required under the selected tool root (no registry)')
    if has_sep:
        if subcommand == 'clippy':
            check_cargo_clippy_after(after)
        elif subcommand in ('build', 'check'):
            raise Refused(f'{subcommand} --: pass-through arguments are refused for {subcommand}')
        elif subcommand == 'test':
            check_cargo_test_after(after)
        elif subcommand == 'run':
            for tok in after:
                if tok.startswith('-'):
                    raise Refused(f'run -- {tok}: option is not on the allowlist for run')
                check_path(root, tok, 'run operand')


def main(argv):
    mode = 'cc'
    if len(argv) > 1 and argv[1] in ('--rustc', '--ar', '--cargo'):
        mode = argv[1][2:]
        argv = argv[:1] + argv[2:]
    if len(argv) < 2:
        print('usage: toolroot-args.py [--rustc|--ar|--cargo] <root> [arguments...]', file=sys.stderr)
        return 2
    global ALLOWED_ROOTS
    root = os.path.realpath(argv[1])
    ALLOWED_ROOTS = build_allowed_roots(root, mode, argv[2:])
    prefix = {
        'cc': 'toolroot-cc',
        'rustc': 'toolroot-bin/rustc',
        'ar': 'toolroot-bin/ar',
        'cargo': 'toolroot-bin/cargo-kernel',
    }[mode]
    try:
        verify_host_run_maps(root)
        if mode == 'rustc':
            check_rustc(root, argv[2:])
        elif mode == 'ar':
            check_ar(root, argv[2:])
        elif mode == 'cargo':
            check_cargo(root, argv[2:])
        else:
            check_args(root, argv[2:])
    except Refused as refusal:
        print(f'{prefix}: refused: {refusal}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
