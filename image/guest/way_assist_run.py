# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded ordinary-user shell execution for the terminal assistant."""
import contextlib
import ctypes
import errno
import fcntl
import os
from pathlib import Path
import pwd
import resource
import selectors
import signal
import stat
import subprocess
import sys
import time

MODULE = str(Path(__file__).resolve())
SETUP = '/etc/way/setup'
SETUP_OWNER = 0
DISABLED = 'Commands require AI and agent automation enabled in the owner setup. Manual control is available.'
OUTPUT = 16384
READY = b'\x01way-assist: command started\x01\n'
GUIDED = 'To use guided mode, review and approve the exact command again.'
RUNTIME = ('/usr/bin', '/usr/lib', '/usr/lib64')
SYSTEM_DIRS = ('/boot', '/dev', '/etc', '/proc', '/root', '/run', '/sys', '/usr', '/var')
MAX_ENTRIES = 256
MAX_DEPTH = 8
MAX_FILE = 2 * 1024**2
MAX_TOTAL = 8 * 1024**2


class Refused(Exception):
    pass


def ordinary():
    if os.getuid() == 0 or os.geteuid() != os.getuid() or os.getegid() != os.getgid():
        return False
    try:
        caps = {}
        with open('/proc/self/status', encoding='ascii') as status:
            for line in status:
                key, _, value = line.partition(':')
                if key in ('CapPrm', 'CapEff', 'CapAmb'):
                    caps[key] = int(value, 16)
    except (OSError, ValueError):
        return False
    return len(caps) == 3 and not any(caps.values())


def automation_enabled():
    try:
        fd = os.open(SETUP, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != SETUP_OWNER or info.st_mode & 0o022
                    or not 0 < info.st_size < 128):
                return False
            data = source.read(128)
            return len(data) == info.st_size and data == b'recorded=1\nai=enabled\nagents=enabled\n'
    except OSError:
        return False


def bounded_text(raw):
    # Preserve ordinary Unicode and line breaks. Render all terminal/control
    # characters (including CR and bidi controls) as inert, printable text.
    output = []
    size = 0
    for char in raw.decode('utf-8', errors='backslashreplace'):
        piece = char if char == '\n' or char.isprintable() else ascii(char)[1:-1]
        size += len(piece.encode('utf-8'))
        if size > OUTPUT:
            return ''.join(output), True
        output.append(piece)
    return ''.join(output), False


def child_limits(seconds, delegated):
    # Only the fresh child changes its own hard/soft resource limits.
    memory = (64 if delegated else 384) * 1024**2
    for kind, wanted in ((resource.RLIMIT_AS, memory), (resource.RLIMIT_CPU, seconds + 1),
                         (resource.RLIMIT_FSIZE, 16 * 1024**2), (resource.RLIMIT_NOFILE, 384),
                         (resource.RLIMIT_CORE, 0)):
        _, old = resource.getrlimit(kind)
        limit = wanted if old == resource.RLIM_INFINITY else min(old, wanted)
        resource.setrlimit(kind, (limit, limit))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.prctl(39, 0, 0, 0, 0) != 1:  # PR_SET/GET_NO_NEW_PRIVS
        raise Refused('Could not require no new privileges.')
    # An inert inheritable bit is possible in an ordinary login environment.
    # Drop it as well before running the shell or constructing the namespace.
    caps = ctypes.CDLL('libcap.so.2')
    caps.cap_init.restype = ctypes.c_void_p
    caps.cap_set_proc.argtypes = [ctypes.c_void_p]
    caps.cap_free.argtypes = [ctypes.c_void_p]
    empty = caps.cap_init()
    if not empty:
        raise Refused('Could not clear process capabilities.')
    try:
        if caps.cap_set_proc(empty) != 0:
            raise Refused('Could not clear process capabilities.')
    finally:
        caps.cap_free(empty)


def seccomp(delegated):
    """Keep children in the command group. Also prohibit socket creation/IO in delegation."""
    lib = ctypes.CDLL('libseccomp.so.2')
    ctx_type, uint, integer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int
    lib.seccomp_init.argtypes = [uint]
    lib.seccomp_init.restype = ctx_type
    lib.seccomp_release.argtypes = [ctx_type]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ctx_type, uint, integer, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctx_type]
    lib.seccomp_export_bpf.argtypes = [ctx_type, integer]
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW; unknown ABIs keep libseccomp's kill action.
    if not ctx:
        raise Refused('Could not initialize command restrictions.')
    try:
        names = ['setsid', 'setpgid']
        if delegated:
            names += ['socket', 'socketpair', 'connect', 'io_uring_setup', 'setns', 'unshare', 'mount', 'umount2',
                      'keyctl', 'add_key', 'request_key']
        for name in names:
            number = lib.seccomp_syscall_resolve_name(name.encode('ascii'))
            if number < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, number, 0) != 0:
                raise Refused('Could not build the required syscall restrictions.')
        if not delegated:
            if lib.seccomp_load(ctx) != 0:
                raise Refused('Could not apply command restrictions.')
            return None
        fd = os.memfd_create('way-assist-filter')
        if lib.seccomp_export_bpf(ctx, fd) != 0:
            raise Refused('Could not prepare sandbox restrictions.')
        os.lseek(fd, 0, os.SEEK_SET)
        os.set_inheritable(fd, True)
        return fd
    finally:
        lib.seccomp_release(ctx)


def mount_id(fd):
    # Compare mount IDs as well as inodes; same-filesystem bind mounts can
    # otherwise introduce files from outside the approved tree.
    with open(f'/proc/self/fdinfo/{fd}', encoding='ascii') as info:
        for line in info:
            if line.startswith('mnt_id:'):
                return int(line.split()[1])
    raise Refused('Cannot verify the working directory mount.')


def snapshot():
    cwd = Path.cwd()
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if (len(cwd.parts) < 3 or cwd == home or any(part.startswith('.') for part in cwd.parts)
            or any(cwd.is_relative_to(p) for p in SYSTEM_DIRS)):
        raise Refused('Choose an ordinary project subdirectory for delegation.')
    root = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
    root_stat = os.fstat(root)
    if root_stat.st_uid != os.getuid() or root_stat.st_mode & stat.S_IWOTH:
        raise Refused('The working directory must be user-owned and not world-writable.')
    mount = mount_id(root)
    options = ['--dir', '/work']
    entries = size = 0

    def visit(directory, prefix, depth):
        nonlocal entries, size
        with os.scandir(directory) as listing:
            for entry in listing:
                entries += 1
                if entries > MAX_ENTRIES:
                    raise Refused('The directory exceeds the snapshot entry or depth limit.')
                if entry.name.startswith('.'):
                    continue
                # Pin the object without opening devices, FIFO endpoints or links.
                fd = os.open(entry.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
                try:
                    info = os.fstat(fd)
                    if stat.S_ISLNK(info.st_mode):
                        continue
                    if mount_id(fd) != mount:
                        raise Refused('A nested mount is outside the approved directory.')
                    dest = prefix + '/' + entry.name
                    if stat.S_ISDIR(info.st_mode):
                        if depth >= MAX_DEPTH:
                            raise Refused('The directory exceeds the snapshot depth limit.')
                        options.extend(['--dir', dest])
                        child = os.open(f'/proc/self/fd/{fd}', os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            visit(child, dest, depth + 1)
                        finally:
                            os.close(child)
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        if info.st_size > MAX_FILE or size + info.st_size > MAX_TOTAL:
                            raise Refused('The directory exceeds the snapshot byte limit.')
                        with open(f'/proc/self/fd/{fd}', 'rb') as source:
                            data = source.read(info.st_size + 1)
                            after = os.fstat(source.fileno())
                        if len(data) != info.st_size or after.st_ctime_ns != info.st_ctime_ns:
                            raise Refused('A file changed while preparing the snapshot.')
                        size += len(data)
                        copy = os.memfd_create('way-assist-input', os.MFD_ALLOW_SEALING)
                        with os.fdopen(os.dup(copy), 'wb') as output:
                            output.write(data)
                        os.lseek(copy, 0, os.SEEK_SET)
                        fcntl.fcntl(copy, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK |
                                    fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
                        os.set_inheritable(copy, True)
                        options.extend(['--perms', '0555' if info.st_mode & 0o111 else '0444',
                                        '--file', str(copy), dest])
                    else:
                        raise Refused('The directory contains a special file or multiply linked file.')
                finally:
                    os.close(fd)
    try:
        visit(root, '/work', 0)
    finally:
        os.close(root)
    return options


def alternative_links(directory=Path('/etc/alternatives'), binaries=Path('/usr/bin'), owner=0):
    """Recreate executable alternatives as links into the existing read-only runtime."""
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return []
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        return []
    # Debian also registers /bin targets on merged-/usr installations.
    binary_dirs = {binaries}
    if Path('/bin').resolve() == binaries:
        binary_dirs.add(Path('/bin'))
    links = []
    for entry in directory.iterdir():
        try:
            info = entry.lstat()
            if not stat.S_ISLNK(info.st_mode) or info.st_uid != owner:
                continue
            target = entry.readlink()
            seen = set()
            while target.parent in binary_dirs and target.name not in seen and target.name != '..':
                seen.add(target.name)
                command = binaries / target.name
                info = command.lstat()
                if info.st_uid != owner:
                    break
                if stat.S_ISLNK(info.st_mode):
                    target = binaries / command.readlink()
                    continue
                if stat.S_ISREG(info.st_mode) and info.st_mode & 0o111 and not info.st_mode & 0o022:
                    links.extend(['--symlink', '/usr/bin/' + command.name, '/etc/alternatives/' + entry.name])
                break
        except FileNotFoundError:
            continue  # A selection was removed, or its target is not installed.
    return links


def runtime_mounts():
    # Never recursively import an unrelated mount below a distribution runtime
    # directory. Standard ro-bind also removes device access.
    with open('/proc/self/mountinfo', 'rb') as info:
        mounts = info.read(1024 * 1024 + 1)
    if len(mounts) > 1024 * 1024:
        raise Refused('Cannot verify the system runtime mounts within their limit.')
    paths = []
    for path in RUNTIME:
        if not os.path.isdir(path):
            continue
        mode = os.stat(path, follow_symlinks=False)
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o022:
            raise Refused('The system runtime directory has unexpected permissions.')
        if any(line.split()[4].startswith(path.encode('ascii') + b'/') for line in mounts.splitlines()):
            raise Refused('A nested system mount is outside the runtime view.')
        paths.extend(['--ro-bind', path, path, '--symlink', path[1:], '/' + Path(path).name])
    paths.extend(alternative_links())  # bwrap creates link parents inside its private root.
    return paths


def worker(command, delegated, timeout):
    if not ordinary():
        raise Refused('An ordinary user account is required.')
    if not automation_enabled():
        raise Refused(DISABLED)
    os.umask(0o077)
    child_limits(timeout, delegated)
    filter_fd = seccomp(delegated)
    if not delegated:
        os.write(1, READY)
        os.execv('/bin/sh', ['sh', '-c', command])
    args = ['/usr/bin/bwrap', '--unshare-user', '--unshare-net', '--unshare-pid', '--unshare-ipc',
            '--unshare-uts', '--hostname', 'way-assist', '--disable-userns', '--cap-drop', 'ALL', '--die-with-parent']
    args.extend(runtime_mounts())
    args.extend(snapshot())
    if not automation_enabled():
        raise Refused(DISABLED)
    args.extend(['--dir', '/dev', '--dir', '/proc', '--dir', '/run', '--dir', '/home',
                 '--size', str(8 * 1024**2), '--tmpfs', '/tmp',
                 '--size', str(8 * 1024**2), '--tmpfs', '/home/user',
                 '--remount-ro', '/', '--chdir', '/work', '--seccomp', str(filter_fd), '--',
                 '/usr/bin/prlimit', '--nproc=8:8', '--',
                 '/bin/sh', '-c', 'printf "\\001way-assist: command started\\001\\n"; exec /bin/sh -c "$1"',
                 'way-assist', command])
    os.execv(args[0], args)


def collect(proc, timeout):
    # Leave the leader unreaped until cleanup so its PGID cannot be reused.
    end = time.monotonic() + timeout
    received = bytearray()
    stopped = None
    try:
        with selectors.DefaultSelector() as watch:
            watch.register(proc.stdout, selectors.EVENT_READ)
            while True:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    stopped = (124, 'Command timed out. Partial effects are possible.')
                    break
                for _, _events in watch.select(min(.05, remaining)):
                    chunk = os.read(proc.stdout.fileno(), 8192)
                    if chunk:
                        received.extend(chunk)
                    else:
                        watch.unregister(proc.stdout)
                if len(received) > OUTPUT + len(READY):
                    stopped = (125, 'Command output exceeded the limit. Partial effects are possible.')
                    break
                if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                    # Close any background children, then drain already written output.
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    os.set_blocking(proc.stdout.fileno(), False)
                    while len(received) <= OUTPUT + len(READY):
                        try:
                            chunk = os.read(proc.stdout.fileno(), 8192)
                        except BlockingIOError:
                            break
                        if not chunk:
                            break
                        received.extend(chunk)
                    if len(received) > OUTPUT + len(READY):
                        stopped = (125, 'Command output exceeded the limit. Partial effects are possible.')
                    break
    except KeyboardInterrupt:
        stopped = (130, 'Command interrupted. Partial effects are possible.')
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        rc = proc.wait()
        proc.stdout.close()
    return rc, bytes(received), stopped


def run_command(command, *, delegated: bool, timeout: int = 30) -> tuple[int, str]:
    """Execute a caller-approved shell command. 124/125/130 mean timed out, refused/bounded, interrupted."""
    if (not isinstance(command, str) or not command.strip() or '\0' in command or
            len(command.encode('utf-8', errors='surrogatepass')) > 8192 or type(timeout) is not int or
            not 1 <= timeout <= 120 or type(delegated) is not bool):
        return 125, 'Invalid command or timeout (1 to 120 seconds).'
    if not ordinary():
        return 125, 'An ordinary user account is required.'
    if not automation_enabled():
        return 125, DISABLED
    mode = 'delegated' if delegated else 'guided'
    try:
        home = '/home/user' if delegated else pwd.getpwuid(os.getuid()).pw_dir
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'HOME': home, 'TMPDIR': '/tmp'}
        proc = subprocess.Popen(['/usr/bin/python3', '-I', MODULE, mode, str(timeout), command],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env, start_new_session=True, close_fds=True)
    except (OSError, KeyError, UnicodeError):
        return 125, 'Command runner unavailable.'
    rc, raw, stopped = collect(proc, timeout)
    started = raw.startswith(READY)
    text, clipped = bounded_text(raw[len(READY):] if started else raw)
    if stopped or clipped:
        status, note = stopped or (125, 'Rendered output exceeded the limit. Partial effects are possible.')
        suffix = '\n' + note
        room = OUTPUT - len(suffix)
        return status, text.encode('utf-8')[:room].decode('utf-8', errors='ignore') + suffix
    if not started:
        detail = text.strip()[:512] or 'Required isolation could not be established.'
        return 125, detail + (' ' + GUIDED if delegated else '')
    return rc if rc >= 0 else 128 - rc, text


if __name__ == '__main__':
    try:
        if len(sys.argv) != 4 or sys.argv[1] not in ('guided', 'delegated'):
            raise Refused('Use the terminal assistant for command review.')
        worker(sys.argv[3], sys.argv[1] == 'delegated', int(sys.argv[2]))
    except (OSError, ValueError, Refused) as error:
        detail = str(error) if isinstance(error, Refused) else 'A required OS facility is unavailable.'
        print(detail, file=sys.stderr)
        sys.exit(125)
