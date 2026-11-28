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
     - Honest scope: the rustc and cargo-kernel jails still allow the machine's loader and
       /bin/sh, because they start the machine's /bin/sh (the interpreter of the cc and rustc
       wrapper scripts; builtins only, external exec blocked by Landlock) and, for cargo-kernel,
       build scripts and test programs linked by the root's compiler, whose loader is the guest's
       standard /lib64/ld-linux-x86-64.so.2, the machine's here. A writable EXECUTE-allowed
       target_dir allows copying a readable host binary into OUT_DIR while READ stays open;
       argument allowlists in toolroot-args.py are best-effort invocation-time defence in depth
       binding wrapper calls only (a jailed build script may run any program inside the root
       directly with any arguments); READ-class paths are not guaranteed closed by the argument
       layer (header search symlinks, #include "/usr/include/...", build.rs reading host files, a
       literal copy of a real host archive in -L, a concurrent writer altering a file after check
       time, or unchecked path forms); host-run's python3.13 inside the tool root remains
       EXECUTE-allowed. Confining READ to the root, tree, output and tmp is a separate unit.
"""
import ctypes
import os
import re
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
LANDLOCK_ACCESS_FS_REFER = 1 << 13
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


def apply_landlock(prefix, allow_exec_paths):
    """Confine direct execve() for this process and all descendants via Landlock (ABI v2+
    preferred so cross-directory renames of non-executable artifacts succeed via
    LANDLOCK_ACCESS_FS_REFER without permitting reparenting into executable trees).
    Fails closed whenever Landlock is unavailable (ENOSYS/EOPNOTSUPP) or cannot be installed,
    because the build host, Debian 13 and builder guests all enable Landlock."""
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
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            die(prefix, f'prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(ctypes.get_errno())}')
        if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
            die(prefix, f'landlock_restrict_self failed: {os.strerror(ctypes.get_errno())}')
    finally:
        os.close(ruleset_fd)


def exec_confined(prefix, program, args, env):
    """execve() under the installed Landlock domain; a refusal (a program whose loader lies
    outside the allowed folders: EACCES) is one stderr line and status 126, never a traceback."""
    try:
        os.execve(program, [program, *args], env)
    except OSError as exc:
        die(prefix, f'exec {program}: {exc.strerror}: refused (a program of the tool root runs '
                    "only on the root's own loader: run sh tools/fetch-toolroot.sh)", status=126)


def host_ld_so():
    for candidate in ('/lib64/ld-linux-x86-64.so.2', '/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'):
        if os.path.exists(candidate):
            return os.path.realpath(candidate)
    return None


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
    no file: tools/toolroot-loader.py), so cc -finput-charset=ISO-8859-1 would find no module. Not
    for rustc or cargo-kernel: they start the machine's /bin/sh and cargo's build scripts, which
    must not load Debian's modules into the machine's C library. A root of / is left alone."""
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
    cc_wrapper = os.path.realpath(os.path.join(here_phys, 'cc'))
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
                and os.path.isdir(cand) and os.access(cand, os.W_OK)):
            env['TMPDIR'] = cand
    # Wrappers run host-run's python3.13 inside root_phys, so /usr/bin/python3 is NOT allowed.
    # The machine's loader stays for /bin/sh, the cc wrapper script's interpreter.
    allow = [root_phys, host_ld_so(), '/bin/sh', cc_wrapper]
    apply_landlock(prefix, allow)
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
    env['PATH'] = f'{kbin}:{here_phys}:{root_phys}/usr/bin'
    env['LD_LIBRARY_PATH'] = (
        f'{root_phys}/kernel-rust/usr/lib/x86_64-linux-gnu:{root_phys}/usr/lib/x86_64-linux-gnu'
    )
    env['CARGO_HOME'] = cargo_home
    env['RUSTC'] = f'{here_phys}/kernel/rustc'
    env['RUSTDOC'] = f'{kbin}/rustdoc'
    env['CARGO_INCREMENTAL'] = '0'
    env['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER'] = f'{here_phys}/cc'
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
    # Wrappers run host-run's python3.13 inside root_phys, so /usr/bin/python3 is NOT allowed.
    # The machine's loader stays for /bin/sh and for the build scripts and test programs the
    # root's compiler links (their loader is the standard /lib64/ld-linux-x86-64.so.2).
    allow = [
        root_phys, host_ld_so(), '/bin/sh',
        os.path.join(here_phys, 'kernel/rustc'),
        os.path.join(here_phys, 'rustc'),
        os.path.join(here_phys, 'cc'),
    ]
    if target_dir:
        if target_dir.startswith(('=', '$SYSROOT', '${SYSROOT}')) or '$' in target_dir:
            die(prefix, f'target directory {target_dir}: sysroot prefixes and $ are refused')
        if machine_path(root_phys, target_dir):
            die(prefix, f'target directory {target_dir} resolves into a machine folder: refused')
        if inside(os.path.realpath(target_dir), root_phys):
            die(prefix, f'target directory {target_dir} resolves inside {root_phys}: writing into the tool root is refused')
        os.makedirs(target_dir, exist_ok=True)
        real_target = os.path.realpath(target_dir)
        allow.append(real_target)
        # Keep compiler/cargo temporary files inside the same Landlock domain as target_dir
        # so rustc's atomic rename() into target_dir/debug/deps/ never crosses domains (EXDEV).
        way_tmp = os.path.join(real_target, '.way-tmp')
        os.makedirs(way_tmp, exist_ok=True)
        env['TMPDIR'] = way_tmp
    apply_landlock(prefix, allow)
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
