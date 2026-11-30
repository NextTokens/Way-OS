#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Environment allowlist and Landlock execution jail for tools/toolroot-bin wrappers.

Every wrapped tool-root program (cc, gcc, x86_64-linux-gnu-gcc, ar, rustc, rustc-kernel,
cargo-kernel) runs through this launcher (itself run on the tool root's [host-run] python3.13
through its own Debian loader) with:
  1. A CLEARED environment rebuilt from scratch from an explicit per-tool allowlist (never
     inheriting LIBRARY_PATH, C_INCLUDE_PATH, CPATH, CPLUS_INCLUDE_PATH, COMPILER_PATH,
     GCC_EXEC_PREFIX, MAKE, MAKEFLAGS, RUSTFLAGS, RUSTC_LINKER, CARGO_TARGET_*_LINKER,
     LD_PRELOAD, LD_AUDIT, LD_RUN_PATH, LDEMULATION, GNUTARGET, etc.).
  2. Physical-path checks keeping the executed program and its library folders inside the
     selected tool root.
  3. Landlock defence in depth (LANDLOCK_ACCESS_FS_EXECUTE, plus LANDLOCK_ACCESS_FS_REFER on
     ABI >= 2), FAILING CLOSED whenever Landlock is unavailable or cannot be installed:
     - Blocks direct execve() of any file outside the selected tool root (and outside the
       crate's target output directory for cargo-kernel build scripts and test binaries) across
       the entire process tree.
     - The host section and kernel-rust run on the tool root's own loader and libraries
       (<root>/host-loader, rewritten at fetch time by tools/toolroot-loader.py; the wrappers'
       toolroot_own_loader refuses a root that is not), so the cc, ar and cargo-meta jails allow
       EXECUTE beneath the selected root ONLY: a program of the root that names the machine's
       loader (/lib64/ld-linux-x86-64.so.2) cannot start there, as the kernel opens a program's
       loader for execution too (exec_confined says so and fails).
     - The rustc and cargo-kernel jails allow nothing of the machine either (decision 23): the
       wrapper scripts they start (rustc's linker cc; cargo's RUSTC and target linker, and the cc
       a build script finds on PATH) run as shims on the tool root's own static busybox sh, under
       <checkout>/local/tmp/toolroot-shims/<digest>: made once and read-only by descriptor (the
       folder walked from the checkout without a link), verified byte for byte through the
       descriptors their EXECUTE rules are added from, refused when they differ. cargo-kernel's
       build scripts and test programs are linked static (+crt-static), so they need no loader
       and no library of the machine. Not /bin/sh, not the machine's loader. A root of / (the
       builder guest, whose own Debian system is the tool root) keeps the wrapper scripts on its
       /bin/sh and dynamic host outputs.
     - The same two jails keep what they execute from unwritable to everything they start (build
       scripts, proc macros, tests): their Landlock layer also handles every write right (ABI >= 3)
       and grants it everywhere except in the shims' folder, the checkout's tools/ (the wrapper
       scripts the shims run, their argument rules, this jail) and the tool root, and the folders
       above them (write_cover). A shim verified once cannot be rewritten, truncated, removed,
       renamed or hard-linked into a writable folder before Cargo or rustc runs it again. Outside
       this model: a hard link to a shim, a wrapper or a root file that someone made in a writable
       folder BEFORE the jail started (its inode is the same file, written through the writable
       path).
     - +crt-static (cargo-kernel's host outputs) leaves no target able to load a proc macro: a
       proc-macro crate fails closed (rustc: the target cannot produce a proc-macro), so no crate
       with a proc-macro dependency builds here. The tree has none (the hosttests crates have no
       dependency, and none is a proc macro).
     - Honest scope: a writable EXECUTE-allowed target_dir allows copying a readable host binary
       into OUT_DIR while READ stays open; argument allowlists in toolroot-args.py are
       best-effort invocation-time defence in depth binding wrapper calls only (a jailed build
       script may run any program inside the root directly with any arguments); READ-class paths
       are not guaranteed closed by the argument layer (header search symlinks, #include
       "/usr/include/...", build.rs reading host files, a literal copy of a real host archive in
       -L, a concurrent writer altering a file after check time, or unchecked path forms);
       host-run's python3.13 inside the tool root remains EXECUTE-allowed. Confining READ to the
       root, tree, output and tmp is a separate unit.
"""
import ctypes
import os
import re
import stat
import sys

MACHINE = ('/usr', '/lib', '/lib32', '/lib64', '/libx32', '/opt', '/etc')

# Common caller variables needed by tracked builds across all tool-root wrappers:
#   HOME               user home (never altered for rustc/cargo; standard POSIX home)
#   TMPDIR             scratch folder for compiler/linker/archiver temporary files
#   SOURCE_DATE_EPOCH  reproducible timestamps (__DATE__, __TIME__, archive mtimes)
#   LC_ALL, LANG       deterministic locale and diagnostic formatting
#   TZ                 always UTC0 (base_env): UTC by rule, so the root's C library reads no
#                      machine /etc/localtime or zone file, whatever the caller set
COMMON_ENV = ('HOME', 'TMPDIR', 'SOURCE_DATE_EPOCH', 'LC_ALL', 'LANG', 'TZ')

# Additional compile-time variables passed ONLY to rustc-kernel (read by env!() in hosttests/*
# and tests/way-redteam/host/long_model.rs when built by cargo-kernel or host-test.sh):
#   OUT_DIR, CARGO_MANIFEST_DIR, CARGO_MANIFEST_PATH, CARGO_CRATE_NAME, CARGO_BIN_NAME,
#   CARGO_PRIMARY_PACKAGE, CARGO_PKG_*   set by cargo during crate compilation
#   WAY_CONSENT_SRC, WAY_ENGINE_SRC, WAY_STORE_LOGIC  set by hosttests/*/build.rs via rustc-env
#   RT_ENGINE_SRC                                     set by tests/way-redteam/host-test.sh
KERNEL_RUSTC_ENV = (
    'OUT_DIR', 'CARGO_MANIFEST_DIR', 'CARGO_MANIFEST_PATH',
    'CARGO_CRATE_NAME', 'CARGO_BIN_NAME', 'CARGO_PRIMARY_PACKAGE',
    'CARGO_PKG_NAME', 'CARGO_PKG_VERSION', 'CARGO_PKG_VERSION_MAJOR',
    'CARGO_PKG_VERSION_MINOR', 'CARGO_PKG_VERSION_PATCH', 'CARGO_PKG_VERSION_PRE',
    'CARGO_PKG_AUTHORS', 'CARGO_PKG_DESCRIPTION', 'CARGO_PKG_HOMEPAGE',
    'CARGO_PKG_REPOSITORY', 'CARGO_PKG_LICENSE', 'CARGO_PKG_LICENSE_FILE',
    'CARGO_PKG_RUST_VERSION', 'CARGO_PKG_README',
    'WAY_CONSENT_SRC', 'WAY_ENGINE_SRC', 'WAY_STORE_LOGIC', 'RT_ENGINE_SRC',
)

# Linux x86_64/generic Landlock syscalls (ABI v1+, Linux >= 5.13).
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14  # ABI >= 3
# Every write right of a file, and of a folder (what may be made, removed or written below it).
WRITE_FILE_RIGHTS = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE
WRITE_DIR_RIGHTS = (WRITE_FILE_RIGHTS | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE
                    | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG
                    | LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO
                    | LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM)
PR_SET_NO_NEW_PRIVS = 38


class RulesetAttr(ctypes.Structure):
    _fields_ = [('handled_access_fs', ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]


def die(prefix, msg, status=1):
    print(f'{prefix}: {msg}', file=sys.stderr)
    sys.exit(status)


REPO_TREE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../..'))


def inside(path, folder):
    if not folder or folder == '/':
        return False
    folder = folder.rstrip('/')
    return path == folder or path.startswith(folder + '/')


def is_other_toolroot(real, root):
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


def _touches_proc_or_dev_or_deleted(value):
    """Walk RAW path component by component like the Linux kernel (no lexical normpath/abspath
    beforehand) and also verify realpath and (st_dev, st_ino) identity."""
    if not value:
        return False
    raw = value if value.startswith('/') else os.path.join(os.getcwd(), value)
    resolved = '/'
    remaining = list(reversed(raw.split('/')))
    hops = 0
    steps = 0
    while remaining:
        steps += 1
        if steps > 4096:
            return True
        part = remaining.pop()
        if not part or part == '.':
            continue
        if part == '..':
            resolved = os.path.dirname(resolved)
            if inside(resolved, '/proc') or inside(resolved, '/dev'):
                return True
            continue
        nxt = '/' + part if resolved == '/' else resolved + '/' + part
        if inside(nxt, '/proc') or inside(nxt, '/dev'):
            return True
        if os.path.islink(nxt):
            hops += 1
            if hops > 40:
                return True
            try:
                target = os.readlink(nxt)
            except OSError:
                return True
            if target.startswith('/'):
                resolved = '/'
            if target:
                remaining.extend(reversed(target.split('/')))
            continue
        resolved = nxt
    if inside(resolved, '/proc') or inside(resolved, '/dev'):
        return True
    real = os.path.realpath(value)
    if inside(real, '/proc') or inside(real, '/dev') or real.endswith(' (deleted)'):
        return True
    try:
        st_val = os.stat(value)
    except OSError:
        return False
    try:
        st_real = os.stat(real)
    except OSError:
        return True
    return (st_val.st_dev, st_val.st_ino) != (st_real.st_dev, st_real.st_ino)


def machine_path(root, value):
    if _touches_proc_or_dev_or_deleted(value):
        return True
    real = os.path.realpath(value)
    if inside(real, root):
        return False
    return any(inside(real, folder) for folder in MACHINE)


def require_inside(prefix, root_phys, path, what):
    if not os.path.exists(path):
        die(prefix, f'the selected tool root {root_phys} has no {what} ({path}): run sh tools/fetch-toolroot.sh')
    real = os.path.realpath(path)
    if not inside(real, root_phys):
        die(prefix, f'the {what} {path} resolves to {real}, outside the selected tool root {root_phys}: refused')
    return real


def verify_host_run_maps(prefix, root_phys):
    """Verify /proc/self/maps maps no shared library (.so) from outside <root>/host-run when
    running on host-run's python3.13."""
    host_run = os.path.realpath(os.path.join(root_phys, 'host-run'))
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
                        die(prefix, f'host-run python3.13 mapped {mapped} outside {host_run}: refused')
    except OSError as exc:
        die(prefix, f'cannot inspect /proc/self/maps: {exc}')


def apply_landlock(prefix, allow_exec_paths, protect=None):
    """Confine direct execve() for this process and all descendants via Landlock (ABI v2+
    preferred so cross-directory renames of non-executable artifacts succeed via
    LANDLOCK_ACCESS_FS_REFER without permitting reparenting into executable trees).
    Fails closed whenever Landlock is unavailable (ENOSYS/EOPNOTSUPP) or cannot be installed,
    because the build host, Debian 13 and builder guests all enable Landlock.
    With <protect> (physical folders: protected_trees), the same layer also handles every write
    right (ABI >= 3, for truncate) and grants them by write_cover: everywhere except in those
    folders and the folders above them, so nothing this process tree runs can write, truncate,
    remove, rename or link into what it executes from (the shims) or reads its rules from."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ver = libc.syscall(SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0),
                       ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))
    if ver < 0:
        err = ctypes.get_errno()
        die(prefix, f'landlock is unavailable ({os.strerror(err)}): refusing to run unconfined')
    if ver < 1:
        die(prefix, f'landlock ABI {ver} is unsupported: refusing to run unconfined')
    use_refer = ver >= 2
    handled = LANDLOCK_ACCESS_FS_EXECUTE | (LANDLOCK_ACCESS_FS_REFER if use_refer else 0)
    cover = []
    if protect:
        if ver < 3:
            die(prefix, f'landlock ABI {ver} has no truncate right: the shims and wrappers cannot be kept '
                        'unwritable to the build: refusing to run')
        handled |= WRITE_DIR_RIGHTS
        cover = write_cover(prefix, protect)
    attr = RulesetAttr(handled)
    ruleset_fd = libc.syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr),
                              ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
    if ruleset_fd < 0:
        die(prefix, f'landlock_create_ruleset failed: {os.strerror(ctypes.get_errno())}')
    try:
        if use_refer:
            # Allow cross-directory rename/link across non-exec directories; Landlock still
            # forbids reparenting a non-exec file into an exec-allowed directory (EXDEV).
            rfd = os.open('/', os.O_PATH | os.O_CLOEXEC)
            try:
                rule = PathBeneathAttr(LANDLOCK_ACCESS_FS_REFER, rfd)
                rc = libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(ruleset_fd),
                                  ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                                  ctypes.byref(rule), ctypes.c_uint32(0))
                if rc != 0:
                    die(prefix, f'landlock_add_rule(/) failed: {os.strerror(ctypes.get_errno())}')
            finally:
                os.close(rfd)
        seen = set()
        for raw in allow_exec_paths:
            if not raw:
                continue
            if isinstance(raw, HeldFile):
                # A verified shim: its rule comes from the descriptor its bytes were checked through,
                # and only while it is still where it was checked (a file put at its path since is
                # another object and gets no rule).
                if fd_path(raw.fd) != raw.path:
                    die(prefix, f'{raw.path} moved or was replaced between its check and its rule: refused')
                rule = PathBeneathAttr(LANDLOCK_ACCESS_FS_EXECUTE, raw.fd)
                if libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(ruleset_fd),
                                ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                    die(prefix, f'landlock_add_rule({raw.path}) failed: {os.strerror(ctypes.get_errno())}')
                continue
            real = os.path.realpath(raw)
            if real in seen or not os.path.exists(real):
                continue
            seen.add(real)
            pfd = os.open(real, os.O_PATH | os.O_CLOEXEC)
            try:
                acc = LANDLOCK_ACCESS_FS_EXECUTE
                if use_refer and os.path.isdir(real):
                    acc |= LANDLOCK_ACCESS_FS_REFER
                rule = PathBeneathAttr(acc, pfd)
                rc = libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(ruleset_fd),
                                  ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                                  ctypes.byref(rule), ctypes.c_uint32(0))
                if rc != 0:
                    die(prefix, f'landlock_add_rule({real}) failed: {os.strerror(ctypes.get_errno())}')
            finally:
                os.close(pfd)
        for cfd, rights in cover:
            rule = PathBeneathAttr(rights, cfd)
            if libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(ruleset_fd),
                            ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                die(prefix, f'landlock_add_rule({fd_path(cfd)}, write) failed: {os.strerror(ctypes.get_errno())}')
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            die(prefix, f'prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(ctypes.get_errno())}')
        if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
            die(prefix, f'landlock_restrict_self failed: {os.strerror(ctypes.get_errno())}')
    finally:
        os.close(ruleset_fd)
        for cfd, _ in cover:
            os.close(cfd)


def protected_trees(root_phys):
    """What a jailed rustc or cargo-kernel run (and every build script, proc macro and test it
    starts) may never write: the shims' folder (what Cargo and rustc execute as the compiler and
    linker), the checkout's tools/ (the wrapper scripts the shims run, their argument rules and
    this jail) and the tool root."""
    return [SHIM_PARENT, os.path.join(REPO_TREE, 'tools'), root_phys]


def _write_closed(protect):
    """(the protected folders, the folders above them): no write rule covers either."""
    prot = {os.path.normpath(p) for p in protect}
    above = set()
    for p in prot:
        d = p
        while d != '/':
            d = os.path.dirname(d)
            above.add(d)
    above = {a for a in above if a not in prot and not any(inside(a, q) for q in prot)}
    return prot, above


def write_blocked(path, protect):
    """True when a jailed run cannot write in the physical folder <path>: it is a protected folder,
    lies inside one, or holds one."""
    prot, above = _write_closed(protect)
    return path in above or any(inside(path, q) for q in prot)


def refuse_write_blocked_tmp(prefix, env, protect):
    """A TMPDIR no jailed run could make a file in (a protected folder, or one above it) is one
    refusal line, not a later failure inside the build."""
    tmp = env.get('TMPDIR')
    if tmp and write_blocked(os.path.realpath(tmp), protect):
        die(prefix, f"TMPDIR {tmp} is, holds or lies in the shims' folder, the checkout's tools/ or the "
                    'tool root, none of which a build may write: name a folder beside them: refused')


def write_cover(prefix, protect):
    """The write rules of a jail that protects <protect>: [(O_PATH descriptor, rights)], one per
    entry of each folder above a protected folder that is neither protected nor above one
    (links skipped: a write through one is judged where it leads). Every folder is walked from /
    without a link. Nothing new can be made directly in a folder above a protected one."""
    prot, above = _write_closed(protect)
    for p in prot:
        fd = _walk_open(p)
        if fd is None:
            die(prefix, f'the protected folder {p} is not a physical folder: refused')
        os.close(fd)
    out = []
    try:
        for a in sorted(above):
            fd = _walk_open(a)
            if fd is None:
                die(prefix, f'the folder {a} above a protected folder is not a physical folder: refused')
            try:
                rfd = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
                try:
                    names = os.listdir(rfd)
                finally:
                    os.close(rfd)
                for name in names:
                    child = os.path.join(a, name)
                    if child in prot or child in above:
                        continue
                    try:
                        cfd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    except OSError:
                        continue
                    st = os.fstat(cfd)
                    if stat.S_ISLNK(st.st_mode):
                        os.close(cfd)
                        continue
                    out.append((cfd, WRITE_DIR_RIGHTS if stat.S_ISDIR(st.st_mode) else WRITE_FILE_RIGHTS))
            finally:
                os.close(fd)
    except BaseException:
        for cfd, _ in out:
            os.close(cfd)
        raise
    return out


# The wrapper scripts a jailed rustc and cargo-kernel start (rustc's linker cc; cargo's RUSTC and
# target linker) run on the tool root's own static busybox sh, never the machine's /bin/sh: shims
# under <checkout>/local/tmp/toolroot-shims/<digest>, made once and read-only, by descriptor (the
# folder walked from the checkout without a link, every mkdir, write, chmod and rename against held
# folders), and verified through the descriptors their EXECUTE rules are added from.
DIR_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
SHIM_PARENT = os.path.join(REPO_TREE, 'local/tmp/toolroot-shims')


class HeldFile:
    """A file held open once verified: <path> is where /proc/self/fd says the descriptor is. Its
    Landlock rule is added from this descriptor (apply_landlock), so a file put at the same path
    after the check is another object and gets no rule."""

    def __init__(self, fd, path):
        self.fd = fd
        self.path = path

    def close(self):
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


def fd_path(fd):
    """Where the descriptor is ('' when /proc cannot say)."""
    try:
        return os.readlink(f'/proc/self/fd/{fd}')
    except OSError:
        return ''


def _walk_open(path):
    """The folder at the physical path <path> opened from / one component at a time, never through a
    link: a descriptor, or None."""
    if not path.startswith('/') or os.path.normpath(path) != path or path.startswith('//'):
        return None
    try:
        fd = os.open('/', DIR_FLAGS)
    except OSError:
        return None
    for part in [p for p in path.split('/') if p]:
        try:
            nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = nxt
    if fd_path(fd) != path:
        os.close(fd)
        return None
    return fd


def shims_folder(prefix):
    """<checkout>/local/tmp/toolroot-shims walked from the checkout without a link (made where
    missing, against its held parent): its descriptor."""
    fd = _walk_open(REPO_TREE)
    if fd is None:
        die(prefix, f'the checkout {REPO_TREE} is not a physical folder: refused')
    try:
        for part in ('local', 'tmp', 'toolroot-shims'):
            try:
                nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
    except OSError as exc:
        os.close(fd)
        die(prefix, f'the shims\' folder {SHIM_PARENT}: a link, not a folder or not usable ({exc.strerror}): refused')
    if fd_path(fd) != SHIM_PARENT:
        os.close(fd)
        die(prefix, f'the shims\' folder is not at {SHIM_PARENT}: refused')
    return fd


def _sh_quote(text):
    return "'" + text.replace("'", "'\\''") + "'"


def shim_texts(root_phys, here_phys):
    """The wrapper scripts a jailed run starts (rustc's linker cc; cargo-kernel's RUSTC, named rustc as
    clippy's driver needs), each as a script on the tool root's own static busybox sh instead of
    the machine's /bin/sh: {name: text}."""
    busybox = os.path.join(root_phys, 'usr/bin/busybox')
    head = f'#!{busybox} sh\n# Made by tools/toolroot-bin/toolroot-jail.py: a wrapper on the tool root\'s sh.\n'
    run = f'exec {_sh_quote(busybox)} sh'
    return {
        'cc': f'{head}{run} {_sh_quote(os.path.join(here_phys, "cc"))} "$@"\n',
        'kernel/rustc': (f'{head}WL_TOOLROOT_RUST_KERNEL=1\nexport WL_TOOLROOT_RUST_KERNEL\n'
                         f'{run} {_sh_quote(os.path.join(here_phys, "rustc"))} "$@"\n'),
    }


def _fnv1a(data, basis):
    h = basis
    for byte in data:
        h = ((h ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return h


def shim_dir(root_phys, here_phys):
    """The shim folder's name is a digest of its texts (FNV-1a, two 64-bit bases: a name, not a
    seal; what the folder holds is compared byte for byte). No hashlib here: on host-run's
    python3.13 it loads a crypto library the section does not carry."""
    texts = shim_texts(root_phys, here_phys)
    data = b''.join(name.encode() + b'\0' + texts[name].encode('utf-8', 'surrogateescape') + b'\0'
                    for name in sorted(texts))
    name = '%016x%016x' % (_fnv1a(data, 0xcbf29ce484222325), _fnv1a(data, 0x84222325cbf29ce4))
    return os.path.join(SHIM_PARENT, name), texts


def held_shims(root_phys, here_phys):
    """The shims of (root, wrappers' folder), the folder walked from the checkout without a link and
    each file opened O_NOFOLLOW|O_NONBLOCK below its held folder and verified THROUGH that descriptor
    (a regular file of this user's, 0555, exactly shim_texts' bytes; folders this user's and 0555):
    {name: HeldFile}, else None. Never blocks (a FIFO in a shim's place is no regular file)."""
    final, texts = shim_dir(root_phys, here_phys)
    uid = os.getuid()
    top = _walk_open(final)
    if top is None:
        return None
    kfd = None
    out = {}
    try:
        try:
            kfd = os.open('kernel', DIR_FLAGS, dir_fd=top)
            for d in (top, kfd):
                st = os.fstat(d)
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o555:
                    return None
        except OSError:
            return None
        for name, text in texts.items():
            dfd, base = (kfd, name.split('/', 1)[1]) if name.startswith('kernel/') else (top, name)
            try:
                fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
            except OSError:
                return None
            held = HeldFile(fd, fd_path(fd))
            try:
                st = os.fstat(fd)
                ok = stat.S_ISREG(st.st_mode) and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o555
                want = text.encode('utf-8', 'surrogateescape')
                data = b''
                while ok and len(data) <= len(want):
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                ok = False
            if not ok or data != want or held.path != os.path.join(final, name):
                held.close()
                return None
            out[name] = held
        return out
    finally:
        if kfd is not None:
            os.close(kfd)
        os.close(top)
        if len(out) != len(texts):
            for h in out.values():
                h.close()


def shims_verified(root_phys, here_phys):
    """held_shims' paths ({name: path}), or None (toolroot-args.py's linker rule takes the verified
    cc shim by its path)."""
    shims = held_shims(root_phys, here_phys)
    if shims is None:
        return None
    for h in shims.values():
        h.close()
    return {name: h.path for name, h in shims.items()}


def _remove_tree_at(dir_fd, name):
    """Remove <name> below the held folder <dir_fd> by descriptor, a link removed as a link."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError:
        os.unlink(name, dir_fd=dir_fd)
        return
    try:
        os.chmod(fd, 0o700)
        for entry in list(os.scandir(fd)):
            if entry.is_dir(follow_symlinks=False):
                _remove_tree_at(fd, entry.name)
            else:
                os.unlink(entry.name, dir_fd=fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=dir_fd)


def wrapper_scripts(prefix, root_phys, here_phys):
    """The cc and kernel/rustc a jailed run starts: the shims (HeldFile), or for a root of / (the
    builder guest, whose own system is the tool root and runs /bin/sh) the wrapper scripts
    themselves (their paths)."""
    if root_phys == '/':
        return {'cc': os.path.join(here_phys, 'cc'), 'kernel/rustc': os.path.join(here_phys, 'kernel/rustc')}
    return ensure_shims(prefix, root_phys, here_phys)


def shim_path(shim):
    return shim.path if isinstance(shim, HeldFile) else shim


def ensure_shims(prefix, root_phys, here_phys):
    """Make (once, atomically: a folder written whole, then renamed into place, against held
    folders) and verify the shims of shim_texts under local/tmp/toolroot-shims/<digest>: {name:
    HeldFile}. A folder that exists but does not verify is refused, never rewritten; every error is
    one refusal line."""
    busybox = require_inside(prefix, root_phys, os.path.join(root_phys, 'usr/bin/busybox'), 'busybox')
    if not os.path.isfile(busybox) or not os.access(busybox, os.X_OK):
        die(prefix, f'the tool root\'s busybox {busybox} is not an executable file: refused')
    if any(c.isspace() for c in busybox) or len(busybox) > 200:
        die(prefix, f'the tool root\'s busybox path {busybox!r} cannot be a script interpreter: refused')
    if root_phys == '/':
        die(prefix, 'a root of / has no shims')
    final, texts = shim_dir(root_phys, here_phys)
    shims = held_shims(root_phys, here_phys)
    if shims is not None:
        return shims
    parent = shims_folder(prefix)
    try:
        try:
            os.lstat(os.path.basename(final), dir_fd=parent)
            present = True
        except FileNotFoundError:
            present = False
        if not present:
            tmp = '.new-' + os.urandom(8).hex()
            made = False
            try:
                os.mkdir(tmp, 0o755, dir_fd=parent)
                made = True
                tfd = os.open(tmp, DIR_FLAGS, dir_fd=parent)
                try:
                    os.mkdir('kernel', 0o755, dir_fd=tfd)
                    kfd = os.open('kernel', DIR_FLAGS, dir_fd=tfd)
                    try:
                        for name, text in texts.items():
                            dfd, base = (kfd, name.split('/', 1)[1]) if name.startswith('kernel/') else (tfd, name)
                            fd = os.open(base, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                         0o755, dir_fd=dfd)
                            with os.fdopen(fd, 'wb') as f:
                                f.write(text.encode('utf-8', 'surrogateescape'))
                            os.chmod(base, 0o555, dir_fd=dfd)
                    finally:
                        os.close(kfd)
                    os.chmod('kernel', 0o555, dir_fd=tfd)
                finally:
                    os.close(tfd)
                os.chmod(tmp, 0o555, dir_fd=parent)
                try:
                    os.rename(tmp, os.path.basename(final), src_dir_fd=parent, dst_dir_fd=parent)
                    made = False
                except OSError:
                    pass  # another run made it first: verified below
            finally:
                if made:
                    try:
                        _remove_tree_at(parent, tmp)
                    except OSError:
                        pass
    except OSError as exc:
        die(prefix, f'cannot make the shims in {SHIM_PARENT} ({exc.strerror}): refused')
    finally:
        os.close(parent)
    shims = held_shims(root_phys, here_phys)
    if shims is None:
        die(prefix, f'the shim folder {final} does not hold the wrappers\' shims (or is not this '
                    'user\'s, read-only): refused')
    return shims


def exec_confined(prefix, program, args, env):
    """execve() under the installed Landlock domain; a refusal (a program whose loader lies
    outside the allowed folders: EACCES) is one stderr line and status 126, never a traceback."""
    try:
        os.execve(program, [program, *args], env)
    except OSError as exc:
        die(prefix, f'exec {program}: {exc.strerror}: refused (a program of the tool root runs '
                    "only on the root's own loader: run sh tools/fetch-toolroot.sh)", status=126)


def base_env(prefix, root_phys):
    cwd_raw = os.getcwd()
    if _touches_proc_or_dev_or_deleted(cwd_raw):
        die(prefix, f'working directory {cwd_raw} lies under /proc or /dev: refused')
    cwd_real = os.path.realpath(cwd_raw)
    if inside(cwd_real, root_phys) or is_other_toolroot(cwd_real, root_phys):
        die(prefix, f'working directory {cwd_real} lies inside a tool root: writing into the tool root is refused')
    env = {}
    for key in COMMON_ENV:
        val = os.environ.get(key)
        if val is not None:
            if key == 'TMPDIR' and val:
                if _touches_proc_or_dev_or_deleted(val):
                    die(prefix, f'TMPDIR {val} lies under /proc or /dev: refused')
                real_tmp = os.path.realpath(val)
                if inside(real_tmp, root_phys) or is_other_toolroot(real_tmp, root_phys):
                    die(prefix, f'TMPDIR {val} resolves to {real_tmp}, inside a tool root: writing into the tool root is refused')
            env[key] = val
    env['TZ'] = 'UTC0'
    # No machine configuration by name (as toolroot_host_env): e2fsck, libblkid, mtools.
    mtools = os.path.join(root_phys, 'etc/mtools.conf')
    env.update({'E2FSCK_CONFIG': '/dev/null', 'BLKID_FILE': '/dev/null', 'BLKID_CONF': '/dev/null',
                'MTOOLSRC': mtools if os.path.isfile(mtools) and not os.path.islink(mtools) else '/dev/null'})
    return env


def host_loader_env(root_phys, env):
    """The character set modules of a run whose every program is the root's (the C compiler and
    what it starts, ar): GCONV_PATH names <root>/host-loader's gconv folder. Without it the root's
    C library has only the character sets it builds in (its built-in module folder and cache name
    no file: tools/toolroot-loader.py), so cc -finput-charset=ISO-8859-1 would find no module. Set
    by the cc and ar jails; rustc and cargo-kernel reach the root's C compiler only through the cc
    shim, whose own jail sets it. A root of / is left alone."""
    if root_phys == '/':
        return
    gconv = os.path.join(root_phys, 'host-loader/usr/lib/x86_64-linux-gnu/gconv')
    if os.path.isdir(gconv) and not os.path.islink(gconv):
        env['GCONV_PATH'] = gconv


def run_confined(prefix, program, args, env, allow_exec_paths, capture_stdout=False):
    r_fd = w_fd = None
    if capture_stdout:
        r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            if capture_stdout:
                os.close(r_fd)
                os.dup2(w_fd, 1)
                os.close(w_fd)
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, 2)
                os.close(devnull)
            apply_landlock(prefix, allow_exec_paths)
            os.execve(program, [program, *args], env)
        except OSError as exc:
            sys.stderr.write(f'{prefix}: exec {program}: {exc}\n')
            os._exit(126)
        except SystemExit as exc:
            os._exit(exc.code if isinstance(exc.code, int) else 1)
    out = b''
    if capture_stdout:
        os.close(w_fd)
        chunks = []
        while True:
            chunk = os.read(r_fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        os.close(r_fd)
        out = b''.join(chunks)
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status):
        code = 128 + os.WTERMSIG(status)
    else:
        code = os.WEXITSTATUS(status)
    return code, out


def check_output_runpath(prefix, output, readelf, env, allow_exec_paths):
    if not output or not os.path.isfile(output):
        return 0
    _rc, data = run_confined(prefix, readelf, ['-d', '--', output], env, allow_exec_paths,
                             capture_stdout=True)
    text = data.decode('utf-8', errors='replace')
    entries = []
    for line in text.splitlines():
        m = re.search(r'\((?:RPATH|RUNPATH)\).*\[\s*(.*?)\s*\]$', line)
        if m:
            entries.extend(m.group(1).split(':'))
    for entry in entries:
        if entry in ('', '$ORIGIN', '${ORIGIN}') or entry.startswith(('$ORIGIN/', '${ORIGIN}/')):
            continue
        if '..' not in entry.split('/') and any(
                entry == top or entry.startswith(top + '/')
                for top in ('/usr/lib', '/lib', '/usr/lib64', '/lib64')):
            continue
        try:
            os.unlink(output)
        except OSError:
            pass
        die(prefix, f"the output {output} names the run path '{entry}', "
                    'not $ORIGIN-relative and not a guest library folder: removed')
    return 0


# The machine's GCC specs file the root's driver checks by itself, with a name built into its code
# (its configured prefix /usr/lib/gcc/ with the machine name; read when present, replacing or
# adding to the driver's specs): a machine that has one could change every compile of the root,
# so the compile is refused instead (no such file on a Debian or Ubuntu machine by default).
MACHINE_GCC_SPECS = ('/usr/lib/gcc/x86_64-linux-gnu/specs',)


def exec_cc(params, args):
    name, root, driver, link_step, output, readelf = params
    prefix = f'toolroot-bin/{name}'
    root_phys = os.path.realpath(root)
    for specs in MACHINE_GCC_SPECS:
        if os.path.lexists(specs):
            die(prefix, f"the machine's {specs} exists: the root's GCC driver reads it by itself "
                        '(its built-in name), so a compile would take its specs: refused')
    verify_host_run_maps(prefix, root_phys)
    driver_phys = require_inside(prefix, root_phys, driver, 'C compiler')
    readelf_phys = require_inside(prefix, root_phys, readelf, 'readelf')
    lib_dir = os.path.join(root_phys, 'usr/lib/x86_64-linux-gnu')
    if os.path.exists(lib_dir) and not inside(os.path.realpath(lib_dir), root_phys):
        die(prefix, f'the library folder {lib_dir} resolves outside {root_phys}: refused')
    if os.environ.get('LD_RUN_PATH'):
        print(f'toolroot-cc: LD_RUN_PATH ignored for a tool-root link: {os.environ["LD_RUN_PATH"]}',
              file=sys.stderr)
    env = base_env(prefix, root_phys)
    env['PATH'] = f'{root_phys}/usr/bin'
    env['LD_LIBRARY_PATH'] = f'{root_phys}/usr/lib/x86_64-linux-gnu:{root_phys}/usr/lib/x86_64-linux-gnu/systemd'
    host_loader_env(root_phys, env)
    # The root's programs run on the root's own loader: nothing of the machine is EXECUTE-allowed.
    allow = [root_phys]
    if link_step != '1':
        apply_landlock(prefix, allow)
        exec_confined(prefix, driver_phys, args, env)
    rc, _ = run_confined(prefix, driver_phys, args, env, allow)
    if rc != 0:
        return rc
    return check_output_runpath(prefix, output, readelf_phys, env, allow)


def exec_ar(params, args):
    root, program = params
    prefix = 'toolroot-bin/ar'
    root_phys = os.path.realpath(root)
    verify_host_run_maps(prefix, root_phys)
    prog_phys = require_inside(prefix, root_phys, program, 'ar program')
    lib_phys = require_inside(prefix, root_phys, os.path.join(root_phys, 'usr/lib/x86_64-linux-gnu'),
                              'library folder')
    env = base_env(prefix, root_phys)
    env['PATH'] = f'{root_phys}/usr/bin'
    env['LD_LIBRARY_PATH'] = lib_phys
    host_loader_env(root_phys, env)
    apply_landlock(prefix, [root_phys])
    exec_confined(prefix, prog_phys, args, env)


def exec_rustc(params, args):
    name, root, driver, here, is_kernel = params
    prefix = f'toolroot-bin/{name}'
    root_phys = os.path.realpath(root)
    verify_host_run_maps(prefix, root_phys)
    here_phys = os.path.realpath(here)
    driver_phys = require_inside(prefix, root_phys, driver, 'Rust compiler')
    env = base_env(prefix, root_phys)
    if is_kernel == '1':
        env['PATH'] = f'{root_phys}/kernel-rust/usr/bin:{root_phys}/usr/bin'
        env['LD_LIBRARY_PATH'] = (
            f'{root_phys}/kernel-rust/usr/lib/x86_64-linux-gnu:{root_phys}/usr/lib/x86_64-linux-gnu'
        )
        for key in KERNEL_RUSTC_ENV:
            val = os.environ.get(key)
            if val is not None:
                if key == 'OUT_DIR' and val and machine_path(root_phys, val):
                    die(prefix, f'OUT_DIR {val} resolves into a machine folder: refused')
                env[key] = val
        caller_c = os.environ.get('CARGO')
        expected_c = os.path.join(root_phys, 'kernel-rust/usr/bin/cargo')
        if caller_c and os.path.exists(expected_c) and os.path.realpath(caller_c) == os.path.realpath(expected_c):
            env['CARGO'] = os.path.realpath(expected_c)
    else:
        env['PATH'] = f'{root_phys}/usr/bin'
        env['LD_LIBRARY_PATH'] = f'{root_phys}/usr/lib/x86_64-linux-gnu'
    env['WL_TOOLROOT'] = root_phys
    active = os.environ.get('WL_TOOLROOT_BIN_ACTIVE')
    if active:
        env['WL_TOOLROOT_BIN_ACTIVE'] = active
    # Keep rustc's temporary link inputs (symbols.o) inside the build output when TMPDIR is unset
    # or /tmp, so child cc invocations never see inputs under /tmp outside root/tree/output.
    cur_tmp = os.path.realpath(env['TMPDIR']) if env.get('TMPDIR') else ''
    if not cur_tmp or cur_tmp in ('/', '/tmp', '/var/tmp'):
        cand = None
        i = 0
        while i < len(args):
            a = args[i]
            if a == '-o' and i + 1 < len(args):
                cand = os.path.dirname(os.path.realpath(args[i + 1]))
                i += 2
                continue
            if a.startswith('-o') and len(a) > 2:
                cand = os.path.dirname(os.path.realpath(a[2:]))
            elif a == '--out-dir' and i + 1 < len(args):
                cand = os.path.realpath(args[i + 1])
                i += 2
                continue
            elif a.startswith('--out-dir='):
                cand = os.path.realpath(a.split('=', 1)[1])
            i += 1
        if not cand:
            cand = os.path.realpath(os.getcwd())
        if (cand and cand not in ('/', '/tmp', '/var/tmp')
                and not inside(cand, root_phys) and not machine_path(root_phys, cand)
                and (root_phys == '/' or not write_blocked(cand, protected_trees(root_phys)))
                and os.path.isdir(cand) and os.access(cand, os.W_OK)):
            env['TMPDIR'] = cand
    # The linker is the cc wrapper on the root's own busybox sh (a shim), appended last: nothing of
    # the machine is EXECUTE-allowed, not /bin/sh and not the machine's loader. Nothing this run
    # starts (a proc macro included) can write the shims, the wrappers or the root.
    shims = wrapper_scripts(prefix, root_phys, here_phys)
    allow = [root_phys, shims['cc']]
    args = [*args, '-C', f'linker={shim_path(shims["cc"])}']
    protect = None
    if root_phys != '/':
        protect = protected_trees(root_phys)
        refuse_write_blocked_tmp(prefix, env, protect)
    apply_landlock(prefix, allow, protect)
    exec_confined(prefix, driver_phys, args, env)


def refuse_machine_cargo_config(prefix):
    """Cargo reads .cargo/config and .cargo/config.toml from its working folder and every folder
    above it, to /: in the folders above this checkout they are the machine's, and their content
    would change the build (no switch stops that search), so a cargo run is refused while one
    exists there."""
    here = os.path.realpath(os.getcwd())
    folders = []
    while True:
        folders.append(here)
        up = os.path.dirname(here)
        if up == here:
            break
        here = up
    for folder in folders:
        if folder == REPO_TREE or inside(folder, REPO_TREE):
            continue
        for name in ('.cargo/config', '.cargo/config.toml'):
            path = os.path.join(folder, name)
            if os.path.lexists(path):
                die(prefix, f"the machine's {path} exists above this checkout: cargo would read it: refused")


def exec_cargo_meta(params, args):
    root, program, cargo_home = params
    prefix = 'toolroot-bin/cargo-kernel'
    refuse_machine_cargo_config(prefix)
    root_phys = os.path.realpath(root)
    verify_host_run_maps(prefix, root_phys)
    prog_phys = require_inside(prefix, root_phys, program, 'kernel Rust tool')
    env = base_env(prefix, root_phys)
    env['PATH'] = f'{root_phys}/kernel-rust/usr/bin:{root_phys}/usr/bin'
    env['LD_LIBRARY_PATH'] = (
        f'{root_phys}/kernel-rust/usr/lib/x86_64-linux-gnu:{root_phys}/usr/lib/x86_64-linux-gnu'
    )
    env['CARGO_HOME'] = cargo_home
    env['WL_TOOLROOT'] = root_phys
    tdir = os.environ.get('CARGO_TARGET_DIR')
    if tdir:
        if tdir.startswith(('=', '$SYSROOT', '${SYSROOT}')) or '$' in tdir:
            die(prefix, f'CARGO_TARGET_DIR {tdir}: sysroot prefixes and $ are refused')
        if machine_path(root_phys, tdir):
            die(prefix, f'CARGO_TARGET_DIR {tdir} resolves into a machine folder: refused')
        if inside(os.path.realpath(tdir), root_phys):
            die(prefix, f'CARGO_TARGET_DIR {tdir} resolves inside {root_phys}: writing into the tool root is refused')
        env['CARGO_TARGET_DIR'] = tdir
    apply_landlock(prefix, [root_phys])
    exec_confined(prefix, prog_phys, args, env)


def exec_cargo_kernel(params, args):
    root, program, here, cargo_home, target_dir = params
    prefix = 'toolroot-bin/cargo-kernel'
    refuse_machine_cargo_config(prefix)
    root_phys = os.path.realpath(root)
    verify_host_run_maps(prefix, root_phys)
    here_phys = os.path.realpath(here)
    prog_phys = require_inside(prefix, root_phys, program, 'kernel Rust tool')
    kbin = f'{root_phys}/kernel-rust/usr/bin'
    env = base_env(prefix, root_phys)
    shims = wrapper_scripts(prefix, root_phys, here_phys)
    # PATH's wrapper folder is the shims' (cc on the root's sh), not tools/toolroot-bin, whose
    # scripts name the machine's /bin/sh.
    env['PATH'] = f'{kbin}:{os.path.dirname(shim_path(shims["cc"]))}:{root_phys}/usr/bin'
    env['LD_LIBRARY_PATH'] = (
        f'{root_phys}/kernel-rust/usr/lib/x86_64-linux-gnu:{root_phys}/usr/lib/x86_64-linux-gnu'
    )
    env['CARGO_HOME'] = cargo_home
    env['RUSTC'] = shim_path(shims['kernel/rustc'])
    env['RUSTDOC'] = f'{kbin}/rustdoc'
    env['CARGO_INCREMENTAL'] = '0'
    env['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER'] = shim_path(shims['cc'])
    env['WL_TOOLROOT'] = root_phys
    active = os.environ.get('WL_TOOLROOT_BIN_ACTIVE')
    if active:
        env['WL_TOOLROOT_BIN_ACTIVE'] = active
    tdir = os.environ.get('CARGO_TARGET_DIR')
    if tdir:
        if tdir.startswith(('=', '$SYSROOT', '${SYSROOT}')) or '$' in tdir:
            die(prefix, f'CARGO_TARGET_DIR {tdir}: sysroot prefixes and $ are refused')
        if machine_path(root_phys, tdir):
            die(prefix, f'CARGO_TARGET_DIR {tdir} resolves into a machine folder: refused')
        if inside(os.path.realpath(tdir), root_phys):
            die(prefix, f'CARGO_TARGET_DIR {tdir} resolves inside {root_phys}: writing into the tool root is refused')
        env['CARGO_TARGET_DIR'] = tdir
    jobs = os.environ.get('CARGO_BUILD_JOBS')
    if jobs:
        if not re.match(r'^[1-9][0-9]*$', jobs):
            die(prefix, f'CARGO_BUILD_JOBS {jobs} is not a positive integer: refused')
        env['CARGO_BUILD_JOBS'] = jobs
    ksrc = os.environ.get('WL_KERNEL_SRC')
    if ksrc:
        if machine_path(root_phys, ksrc):
            die(prefix, f'WL_KERNEL_SRC {ksrc} resolves into a machine folder: refused')
        env['WL_KERNEL_SRC'] = ksrc
    # The compiler and linker wrappers run on the root's own busybox sh (shims), so /bin/sh is not
    # allowed; the build scripts and test programs are linked static (+crt-static: no loader, no
    # library of the machine when they run), so the machine's loader is not allowed either. Set
    # here, after cargo-kernel refused a caller's flag variables. A root of / (the builder guest)
    # keeps the wrapper scripts on its own /bin/sh and dynamic host outputs.
    if root_phys != '/':
        env['CARGO_ENCODED_RUSTFLAGS'] = '-Ctarget-feature=+crt-static'
        env['CARGO_ENCODED_RUSTDOCFLAGS'] = '-Ctarget-feature=+crt-static'
    allow = [root_phys, shims['cc'], shims['kernel/rustc']]
    if target_dir:
        if target_dir.startswith(('=', '$SYSROOT', '${SYSROOT}')) or '$' in target_dir:
            die(prefix, f'target directory {target_dir}: sysroot prefixes and $ are refused')
        if machine_path(root_phys, target_dir):
            die(prefix, f'target directory {target_dir} resolves into a machine folder: refused')
        if inside(os.path.realpath(target_dir), root_phys):
            die(prefix, f'target directory {target_dir} resolves inside {root_phys}: writing into the tool root is refused')
        # Judged before anything is made (a refused target leaves no folder behind), and again
        # once made (the path as it resolves then).
        blocked = (f'target directory {target_dir} is, holds or lies in the shims\' folder, the '
                   "checkout's tools/ or the tool root, none of which a build may write: refused")
        if root_phys != '/' and write_blocked(os.path.realpath(target_dir), protected_trees(root_phys)):
            die(prefix, blocked)
        os.makedirs(target_dir, exist_ok=True)
        real_target = os.path.realpath(target_dir)
        if root_phys != '/' and write_blocked(real_target, protected_trees(root_phys)):
            die(prefix, blocked)
        allow.append(real_target)
        # Keep compiler/cargo temporary files inside the same Landlock domain as target_dir
        # so rustc's atomic rename() into target_dir/debug/deps/ never crosses domains (EXDEV).
        way_tmp = os.path.join(real_target, '.way-tmp')
        os.makedirs(way_tmp, exist_ok=True)
        env['TMPDIR'] = way_tmp
    # The build scripts, proc macros and tests this run starts can write neither the shims Cargo
    # executes as the compiler and linker, nor the wrappers those run, nor the root.
    protect = None
    if root_phys != '/':
        protect = protected_trees(root_phys)
        refuse_write_blocked_tmp(prefix, env, protect)
    apply_landlock(prefix, allow, protect)
    exec_confined(prefix, prog_phys, args, env)


def main(argv):
    if '--' not in argv:
        print('usage: toolroot-jail.py --<mode> <params...> -- <args...>', file=sys.stderr)
        return 2
    sep = argv.index('--')
    head, args = argv[1:sep], argv[sep + 1:]
    if not head:
        return 2
    mode, params = head[0], head[1:]
    if mode == '--cc' and len(params) == 6:
        return exec_cc(params, args)
    if mode == '--ar' and len(params) == 2:
        return exec_ar(params, args)
    if mode == '--rustc' and len(params) == 5:
        return exec_rustc(params, args)
    if mode == '--cargo-meta' and len(params) == 3:
        return exec_cargo_meta(params, args)
    if mode == '--cargo-kernel' and len(params) == 5:
        return exec_cargo_kernel(params, args)
    print(f'toolroot-jail: invalid mode or parameter count: {head}', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
