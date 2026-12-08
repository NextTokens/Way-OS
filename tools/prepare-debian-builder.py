#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in signed-installer Layer 1 Debian 13 builder preparation and verification CLI.

Prepares a reusable, read-only thin copy-on-write WayLinux builder overlay (Layer 1)
over an existing verified pristine Debian 13 builder disk (Layer 0) without modifying
the pristine disk, its sidecars, existing callers, or the default Debian cloud
engineering builder (docs/DECISIONS.md, Decision 17).

Provisioning runs offline (-nic none) using the pristine disk's own verified Debian
kernel/initrd and upstream systemd-run-generator, requiring zero prior passwords and
never reading /etc/shadow or /etc/gshadow.

Subcommands:
  preflight     Validate pristine Layer 0 disk, tracked WayLinux guest inputs,
                pinned toolroot binaries, and host KVM/headroom admission (0 VMs).
  prepare       Prepare frozen 0400 Layer 1 overlay under canonical shared heavy-lane
                lock and proactive storage admission, run stopped-disk readback plus
                returning offline normal GRUB boot and WayLinux payload-contract
                validation on throwaway Layer 2 overlays, verify original pristine
                disk unchanged, and atomically publish <output>, <output>.record,
                and <output>.proof.json only on PASS.
  verify-layer  Independently verify an existing prepared Layer 1 .qcow2, its .record,
                its 2-layer backing chain, qcow2 integrity on both layers, and
                stopped-disk readback without starting a virtual machine (0 VMs).
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import resource
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import termios
import time
from typing import Any, Callable, Iterator

_TOOLS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _TOOLS_DIR.parent
_MOD_DIR = _TOOLS_DIR / 'signed-installer'
for _p in (str(_MOD_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import admission  # noqa: E402
import iso as iso_mod  # noqa: E402
import layer as layer_mod  # noqa: E402
import readback_check as rb_mod  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_MAX_DISK_PERCENT = 70.0
DEFAULT_MIN_MEM_GIB = 4.0
DEFAULT_FORECAST_DISK_SIZE = '2048M'
DISK_SIZE_RE = re.compile(r'^[1-9][0-9]*[MG]$')

_TERMINAL_ESC_RE = re.compile(
    r'\x1b\[[0-?]*[ -/]*[@-~]'
    r'|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)'
    r'|\x1b[\(\)][0-9A-Za-z]'
    r'|\x1b[=>78cDEHM]'
)
_SIGNAL_TERMINATION_RE = re.compile(r'terminating on signal\s+\d+|received signal', re.I)
_CRYPT_HASH_RE = re.compile(rb'\$(?:1|5|6|y|2[aby])\$[A-Za-z0-9./$]{12,}')
_POWER_DOWN_RE = re.compile(r'(?:reboot:\s*Power down|Power down|System halted|acpi_power_off)')

_CRITICAL_JUDGE_RULES = frozenset({
    'no-console',
    'no-commitment',
    'no-handover',
    'test-status',
    'tail-mismatch',
    'no-kmsg-begin',
    'log-empty',
    'log-not-from-boot',
    'log-gap',
    'log-end-mismatch',
    'no-ratelimit-flush',
    'console-not-open',
    'no-done',
    'no-power-off',
    'second-handover',
    'firmware-measure',
    'no-event-log',
    'not-measured-from-start',
    'log.marker',
    'log.splat',
    'log.refused',
    'log',
})


class Refusal(ValueError):
    """Fail-closed stage refusal."""

    def __init__(self, stage: str, message: str) -> None:
        super().__init__(message)
        self.stage = stage
        self.message = message


def _require(ok: bool, stage: str, message: str) -> None:
    if not ok:
        raise Refusal(stage, message)


def _limit_core() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))


def normalize_terminal_stream(text: str) -> str:
    return _TERMINAL_ESC_RE.sub('', text).replace('\r\n', '\n').replace('\r', '')


def _trim_raw_buffer_at_newline(buf: bytearray, max_bytes: int = 524288, keep_bytes: int = 262144) -> None:
    if len(buf) <= max_bytes:
        return
    cut = len(buf) - keep_bytes
    nl = buf.find(b'\n', cut)
    if nl != -1 and nl + 1 < len(buf):
        del buf[:nl + 1]
    else:
        del buf[:cut]


def _fsync_file(path: Path) -> None:
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(str(path), flags)
    except PermissionError:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _stage_text_file(path: Path, text: str, *, mode: int = 0o444) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        data = text.encode('utf-8')
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _require_outputs_absent(targets: tuple[Path, ...]) -> None:
    existing = [t for t in targets if os.path.lexists(t)]
    if not existing:
        return
    names = ', '.join(str(p) for p in existing)
    raise Refusal('output', f'refusing to overwrite existing path(s): {names}')


def _publish_artifacts_no_clobber(pairs: list[tuple[Path, Path]]) -> None:
    published: list[Path] = []
    try:
        for src, dst in pairs:
            try:
                os.link(src, dst)
            except FileExistsError as exc:
                raise Refusal('output', f'refusing to overwrite existing path during publication: {dst}') from exc
            published.append(dst)
    except BaseException:
        for dst in reversed(published):
            try:
                os.unlink(dst)
            except OSError:
                pass
        if pairs:
            _fsync_dir(pairs[0][1].parent)
        raise
    for src, _dst in pairs:
        try:
            os.unlink(src)
        except OSError:
            pass
    if pairs:
        _fsync_dir(pairs[0][1].parent)


def write_json_atomic(path: Path, payload: dict[str, Any], *, mode: int = 0o644) -> None:
    _require(not path.is_symlink(), 'output', f'refusing symlink output path: {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    staged_path = path.with_name(f'.{path.name}.{os.getpid()}.staged')
    _require(not staged_path.is_symlink(), 'output', f'refusing symlink staging path: {staged_path}')
    staged_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    os.chmod(staged_path, mode)
    _fsync_file(staged_path)
    os.replace(staged_path, path)
    _fsync_dir(path.parent)


def resolve_toolroot(repo_root: Path, shared_root: Path, requested: Path | None) -> Path | None:
    if requested is not None:
        return requested.resolve()
    env_tr = os.environ.get('WL_TOOLROOT')
    if env_tr:
        return Path(env_tr).resolve()
    for base in (repo_root, shared_root):
        cand = base / 'local/toolroot-debian'
        if cand.is_dir():
            return cand.resolve()
    return None


def build_toolroot_env(
    repo_root: Path,
    work_tmp: Path,
    *,
    toolroot: Path | None = None,
) -> dict[str, str]:
    work_tmp.mkdir(parents=True, exist_ok=True)
    toolroot_bin = repo_root / 'tools/toolroot-bin'
    mke2fs_conf = repo_root / 'image/mke2fs.conf'
    env = {
        'PATH': f'{toolroot_bin}:/usr/sbin:/sbin:/usr/bin:/bin',
        'LANG': 'C.UTF-8',
        'LC_ALL': 'C.UTF-8',
        'TMPDIR': str(work_tmp),
        'HOME': str(work_tmp),
        'WL': str(repo_root),
        'MKE2FS_CONFIG': str(mke2fs_conf),
    }
    if toolroot is not None:
        env['WL_TOOLROOT'] = str(toolroot)
    for key in ('XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS'):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def resolve_tool_bins(
    repo_root: Path,
    *,
    qemu_system: Path | None = None,
    qemu_img: Path | None = None,
    mke2fs: Path | None = None,
    cc_bin: Path | None = None,
) -> dict[str, Path]:
    tb = repo_root / 'tools/toolroot-bin'
    return {
        'qemu_system': qemu_system or (tb / 'qemu-system-x86_64'),
        'qemu_img': qemu_img or (tb / 'qemu-img'),
        'mke2fs': mke2fs or (tb / 'mke2fs'),
        'cc': cc_bin or (tb / 'cc'),
    }


def _git_head(repo_root: Path) -> str | None:
    proc = subprocess.run(
        ['git', '--no-optional-locks', '-C', str(repo_root), 'rev-parse', '--verify', 'HEAD'],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    out = proc.stdout.strip()
    return out if re.fullmatch(r'[0-9a-f]{40}', out) else None


def measure_host_resources(target_dir: Path, *, max_disk_percent: float, min_mem_gib: float) -> dict[str, Any]:
    probe = target_dir
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    st = os.statvfs(str(probe))
    total = st.f_blocks * st.f_frsize
    free = st.f_bfree * st.f_frsize
    used = total - free
    used_pct = (used / total) * 100.0 if total else 100.0
    limit_bytes = admission.ceiling_bytes(total, max_disk_percent)

    mem_avail = 0
    mem_total = 0
    meminfo = Path('/proc/meminfo')
    if meminfo.is_file():
        for line in meminfo.read_text(encoding='utf-8').splitlines():
            if line.startswith('MemAvailable:'):
                mem_avail = int(line.split()[1]) * 1024
            elif line.startswith('MemTotal:'):
                mem_total = int(line.split()[1]) * 1024

    min_mem_bytes = int(min_mem_gib * (1024 ** 3))
    kvm_rw = os.path.exists('/dev/kvm') and os.access('/dev/kvm', os.R_OK | os.W_OK)
    return {
        'measured_at_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'kvm_device_writable': kvm_rw,
        'total_bytes': total,
        'used_bytes': used,
        'free_bytes': free,
        'used_percent': round(used_pct, 6),
        'max_disk_percent': max_disk_percent,
        'disk_limit_bytes': limit_bytes,
        'disk_admitted': used <= limit_bytes,
        'headroom_bytes': max(0, limit_bytes - used),
        'total_memory_bytes': mem_total,
        'available_memory_bytes': mem_avail,
        'available_memory_gib': round(mem_avail / (1024 ** 3), 3),
        'required_memory_bytes': min_mem_bytes,
        'min_memory_ok': mem_avail >= min_mem_bytes,
    }


def _wrap_systemd_scope(argv: list[str], *, memory_mib: int, headroom_mib: int, cpus: int) -> list[str]:
    sr = shutil.which('systemd-run')
    if not sr:
        return argv
    test = subprocess.run([sr, '--user', '--scope', '--', '/bin/true'], capture_output=True, check=False)
    if test.returncode != 0:
        return argv
    return [
        sr, '--user', '--scope',
        '-p', f'MemoryMax={memory_mib + headroom_mib}M',
        '-p', f'CPUQuota={cpus * 100}%',
        '-p', 'TasksMax=128',
        '--',
        *argv,
    ]


@contextmanager
def _exclusive_lock(path: Path) -> Iterator[int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise Refusal('lock', f'expected a regular lock file: {path}')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise Refusal('lock', f'exclusive lock already held: {path}') from exc
    try:
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def build_stage2_prepare_argv(
    *,
    qemu_bin: Path,
    vmlinuz_path: str,
    initrd_path: str,
    root_partuuid: str,
    overlay_qcow2: Path,
    prep_seed_img: Path,
    memory_mib: int = 2048,
    cpus: int = 4,
) -> list[str]:
    """Build strict offline systemd-run-generator QEMU argv for Layer 1 preparation."""
    cmdline = (
        f'root=PARTUUID={root_partuuid} ro console=ttyS0,115200n8 panic=-1 '
        'security=apparmor audit_backlog_limit=8192 '
        'systemd.mask=serial-getty@ttyS0.service '
        'systemd.run="/usr/bin/udevadm settle" '
        'systemd.run="/usr/bin/mkdir -p /run/way-prep" '
        'systemd.run="/usr/bin/mount -o ro LABEL=way-prep /run/way-prep" '
        'systemd.run="/usr/bin/sh /run/way-prep/prepare-fresh-builder.sh" '
        'systemd.run="/usr/bin/umount /run/way-prep" '
        'systemd.run_success_action=poweroff '
        'systemd.run_failure_action=poweroff'
    )
    return [
        str(qemu_bin),
        '-name', 'waylinux-signed-layer-prepare',
        '-machine', 'q35,accel=kvm',
        '-cpu', 'host',
        '-smp', str(cpus),
        '-m', f'{memory_mib}M',
        '-nodefaults',
        '-no-reboot',
        '-display', 'none',
        '-nic', 'none',
        '-device', 'virtio-rng-pci',
        '-kernel', vmlinuz_path,
        '-initrd', initrd_path,
        '-append', cmdline,
        '-drive', f'file={overlay_qcow2},id=hd0,if=none,format=qcow2,cache=writeback,discard=unmap',
        '-device', 'virtio-blk-pci,drive=hd0,bootindex=1',
        '-drive', f'file={prep_seed_img},id=prep0,if=none,format=raw,readonly=on',
        '-device', 'virtio-blk-pci,drive=prep0',
        '-chardev', 'stdio,id=console,signal=off',
        '-serial', 'chardev:console',
        '-monitor', 'none',
    ]


def build_normal_grub_return_boot_argv(
    *,
    qemu_bin: Path,
    overlay_qcow2: Path,
    qmp_sock_rel: str,
    memory_mib: int = 2048,
    cpus: int = 4,
) -> list[str]:
    """Build strict offline normal SeaBIOS/GRUB returning-boot QEMU argv (no -kernel/-initrd)."""
    return [
        str(qemu_bin),
        '-name', 'waylinux-signed-layer-return-grub',
        '-machine', 'q35,accel=kvm',
        '-cpu', 'host',
        '-smp', str(cpus),
        '-m', f'{memory_mib}M',
        '-nodefaults',
        '-no-reboot',
        '-display', 'none',
        '-nic', 'none',
        '-device', 'virtio-rng-pci',
        '-drive', f'file={overlay_qcow2},id=hd0,if=none,format=qcow2,cache=writeback,discard=unmap',
        '-device', 'virtio-blk-pci,drive=hd0,bootindex=1',
        '-qmp', f'unix:{qmp_sock_rel},server=on,wait=off',
        '-chardev', 'stdio,id=console,signal=off',
        '-serial', 'chardev:console',
        '-monitor', 'none',
    ]


def build_payload_probe_argv(
    *,
    qemu_bin: Path,
    kernel_path: str,
    initrd_path: str | None,
    root_partuuid: str,
    overlay_qcow2: Path,
    payload_img: Path,
    results_img: Path,
    modules_img: Path | None = None,
    memory_mib: int = 2048,
    cpus: int = 4,
    payload_limit_seconds: int = 120,
) -> list[str]:
    """Build strict offline WayLinux payload-contract QEMU argv mirroring tools/instance/boot.sh."""
    masks = ' '.join(f'systemd.mask={u}' for u in layer_mod.WAY_BUILDER_MASKED_UNITS)
    extra = ' audit_backlog_limit=8192' if initrd_path else ''
    mod_token = ' way.modules' if modules_img is not None else ''
    cmdline = (
        f'root=PARTUUID={root_partuuid} ro console=ttyS0 panic=-1 security=apparmor '
        f'sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400{extra} '
        f'{masks}{mod_token} way.payload={payload_limit_seconds} log_buf_len=16M way.shutdown=judged'
    )
    argv = [
        str(qemu_bin),
        '-name', 'waylinux-signed-layer-probe',
        '-machine', 'q35,accel=kvm',
        '-cpu', 'host',
        '-smp', str(cpus),
        '-m', f'{memory_mib}M',
        '-nodefaults',
        '-no-reboot',
        '-display', 'none',
        '-nic', 'none',
        '-device', 'virtio-rng-pci',
        '-kernel', kernel_path,
    ]
    if initrd_path:
        argv.extend(['-initrd', initrd_path])
    argv.extend([
        '-append', cmdline,
        '-drive', f'file={overlay_qcow2},if=virtio,format=qcow2,cache=unsafe,discard=unmap',
        '-drive', f'file={payload_img},if=virtio,format=raw,readonly=on',
        '-drive', f'file={results_img},if=virtio,format=raw',
    ])
    if modules_img is not None:
        argv.extend(['-drive', f'file={modules_img},if=virtio,format=raw,readonly=on'])
    argv.extend([
        '-chardev', 'stdio,id=console,signal=off',
        '-serial', 'chardev:console',
        '-monitor', 'none',
    ])
    return argv


def _read_qmp_reply(fh) -> dict[str, Any] | None:
    """Read QMP JSON lines, skipping asynchronous event messages, until return/error."""
    for _ in range(16):
        raw = fh.readline()
        if not raw:
            return None
        try:
            msg = json.loads(raw.decode('utf-8', 'replace'))
        except json.JSONDecodeError:
            return None
        if isinstance(msg, dict) and ('return' in msg or 'error' in msg):
            return msg
    return None


def _send_qmp_powerdown(sock_dir: Path, sock_rel: str) -> bool:
    orig_cwd = os.getcwd()
    try:
        os.chdir(sock_dir)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5.0)
            s.connect(sock_rel)
            fh = s.makefile('rwb', buffering=0)
            greeting = fh.readline()
            if not greeting:
                return False
            fh.write(b'{"execute":"qmp_capabilities"}\n')
            cap_reply = _read_qmp_reply(fh)
            if not cap_reply or 'return' not in cap_reply:
                return False
            fh.write(b'{"execute":"system_powerdown"}\n')
            pd_reply = _read_qmp_reply(fh)
            return bool(pd_reply and 'return' in pd_reply)
    except OSError:
        return False
    finally:
        os.chdir(orig_cwd)


def _run_serial_vm(
    *,
    argv: list[str],
    env: dict[str, str],
    serial_log_path: Path,
    stderr_log_path: Path,
    timeout_seconds: int,
    memory_mib: int,
    cpus: int,
    before_launch: Callable[[], None],
    use_systemd_scope: bool = True,
    cwd: Path | None = None,
) -> dict[str, Any]:
    """Run a non-interactive serial guest VM and capture raw serial + stderr cleanly."""
    wrapped = _wrap_systemd_scope(argv, memory_mib=memory_mib, headroom_mib=1024, cpus=cpus) if use_systemd_scope else argv
    started = time.monotonic()
    master_fd, slave_fd = pty.openpty()
    attrs = termios.tcgetattr(slave_fd)
    attrs[0] &= ~(termios.IXON | termios.IXOFF)
    attrs[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

    try:
        before_launch()
        proc = subprocess.Popen(
            wrapped,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=subprocess.PIPE,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
            close_fds=True,
        )
    except BaseException:
        os.close(master_fd)
        raise
    finally:
        os.close(slave_fd)

    timed_out = False
    runner_sent_sigterm = False
    try:
        with serial_log_path.open('wb') as log_fh:
            while True:
                if time.monotonic() - started > timeout_seconds:
                    timed_out = True
                    runner_sent_sigterm = True
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)
                    break

                rlist, _, _ = select.select([master_fd], [], [], 0.25)
                if master_fd in rlist:
                    try:
                        chunk = os.read(master_fd, 65536)
                    except OSError:
                        chunk = b''
                    if chunk:
                        log_fh.write(chunk)
                        log_fh.flush()

                if proc.poll() is not None:
                    while True:
                        r2, _, _ = select.select([master_fd], [], [], 0.1)
                        if master_fd not in r2:
                            break
                        try:
                            chunk = os.read(master_fd, 65536)
                        except OSError:
                            break
                        if not chunk:
                            break
                        log_fh.write(chunk)
                    break
    finally:
        os.close(master_fd)

    os.chmod(serial_log_path, 0o600)
    stderr_bytes = proc.stderr.read() if proc.stderr else b''
    if proc.stderr:
        proc.stderr.close()
    stderr_log_path.write_bytes(stderr_bytes)
    os.chmod(stderr_log_path, 0o600)

    stderr_text = stderr_bytes.decode('utf-8', 'replace')
    sig_match = _SIGNAL_TERMINATION_RE.search(stderr_text)
    terminated_by_signal = bool(sig_match) or runner_sent_sigterm or (proc.returncode is not None and proc.returncode < 0)
    return {
        'qemu_argv': argv,
        'qemu_exit': proc.returncode,
        'timed_out': timed_out,
        'terminated_by_signal': terminated_by_signal,
        'signal_notice': sig_match.group(0) if sig_match else None,
        'duration_seconds': round(time.monotonic() - started, 2),
        'serial_log_bytes': serial_log_path.stat().st_size,
    }


def _run_normal_grub_return_boot(
    *,
    argv: list[str],
    env: dict[str, str],
    sock_dir: Path,
    qmp_sock_rel: str,
    serial_log_path: Path,
    stderr_log_path: Path,
    timeout_seconds: int,
    memory_mib: int,
    cpus: int,
    before_launch: Callable[[], None],
    use_systemd_scope: bool = True,
) -> dict[str, Any]:
    """Boot prepared layer normally via SeaBIOS/GRUB, confirm login prompt, and cleanly ACPI poweroff."""
    wrapped = _wrap_systemd_scope(argv, memory_mib=memory_mib, headroom_mib=1024, cpus=cpus) if use_systemd_scope else argv
    started = time.monotonic()
    master_fd, slave_fd = pty.openpty()
    attrs = termios.tcgetattr(slave_fd)
    attrs[0] &= ~(termios.IXON | termios.IXOFF)
    attrs[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

    try:
        before_launch()
        proc = subprocess.Popen(
            wrapped,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=subprocess.PIPE,
            env=env,
            cwd=str(sock_dir),
            close_fds=True,
        )
    except BaseException:
        os.close(master_fd)
        raise
    finally:
        os.close(slave_fd)

    login_re = re.compile(r'(?:^|\n)way-instance login:\s*$')
    root_shell_re = re.compile(r'(?:^|\n)root@way-instance:[^\n]*#\s*$')

    raw_accum = bytearray()
    saw_login_at: float | None = None
    powerdown_sent_at: float | None = None
    powerdown_attempts = 0
    saw_root_autologin = False
    timed_out = False
    runner_sent_sigterm = False

    try:
        with serial_log_path.open('wb') as log_fh:
            while True:
                now = time.monotonic()
                if now - started > timeout_seconds:
                    timed_out = True
                    runner_sent_sigterm = True
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)
                    break

                rlist, _, _ = select.select([master_fd], [], [], 0.25)
                if master_fd in rlist:
                    try:
                        chunk = os.read(master_fd, 65536)
                    except OSError:
                        chunk = b''
                    if chunk:
                        log_fh.write(chunk)
                        log_fh.flush()
                        raw_accum.extend(chunk)
                        _trim_raw_buffer_at_newline(raw_accum)
                        norm = normalize_terminal_stream(raw_accum.decode('utf-8', 'replace'))
                        if root_shell_re.search(norm):
                            saw_root_autologin = True
                        if saw_login_at is None and login_re.search(norm):
                            saw_login_at = time.monotonic()

                if saw_login_at is not None:
                    now = time.monotonic()
                    if powerdown_sent_at is None and (now - saw_login_at) >= 2.0:
                        if _send_qmp_powerdown(sock_dir, qmp_sock_rel):
                            powerdown_sent_at = now
                            powerdown_attempts += 1
                    elif powerdown_sent_at is not None and powerdown_attempts < 2 and (now - powerdown_sent_at) >= 10.0:
                        if _send_qmp_powerdown(sock_dir, qmp_sock_rel):
                            powerdown_sent_at = now
                            powerdown_attempts += 1

                if proc.poll() is not None:
                    while True:
                        r2, _, _ = select.select([master_fd], [], [], 0.1)
                        if master_fd not in r2:
                            break
                        try:
                            chunk = os.read(master_fd, 65536)
                        except OSError:
                            break
                        if not chunk:
                            break
                        log_fh.write(chunk)
                    break
    finally:
        os.close(master_fd)

    os.chmod(serial_log_path, 0o600)
    stderr_bytes = proc.stderr.read() if proc.stderr else b''
    if proc.stderr:
        proc.stderr.close()
    stderr_log_path.write_bytes(stderr_bytes)
    os.chmod(stderr_log_path, 0o600)

    stderr_text = stderr_bytes.decode('utf-8', 'replace')
    sig_match = _SIGNAL_TERMINATION_RE.search(stderr_text)
    terminated_by_signal = bool(sig_match) or runner_sent_sigterm or (proc.returncode is not None and proc.returncode < 0)
    norm_full = normalize_terminal_stream(serial_log_path.read_text(encoding='utf-8', errors='replace'))
    saw_grub = 'GNU GRUB' in norm_full or 'Booting `Debian GNU/Linux' in norm_full
    saw_power_down = bool(_POWER_DOWN_RE.search(norm_full)) and not terminated_by_signal
    saw_panic = 'Kernel panic' in norm_full
    clean_return_boot = (
        proc.returncode == 0
        and not timed_out
        and not terminated_by_signal
        and not saw_panic
        and saw_grub
        and saw_login_at is not None
        and not saw_root_autologin
        and powerdown_attempts >= 1
        and saw_power_down
    )
    return {
        'qemu_argv': argv,
        'qemu_exit': proc.returncode,
        'timed_out': timed_out,
        'terminated_by_signal': terminated_by_signal,
        'signal_notice': sig_match.group(0) if sig_match else None,
        'duration_seconds': round(time.monotonic() - started, 2),
        'serial_log_bytes': serial_log_path.stat().st_size,
        'saw_grub': saw_grub,
        'saw_ordinary_login_prompt': saw_login_at is not None,
        'saw_root_autologin_prompt': saw_root_autologin,
        'acpi_powerdown_attempts': powerdown_attempts,
        'saw_kernel_power_down': saw_power_down,
        'saw_kernel_panic': saw_panic,
        'clean_normal_return_boot': clean_return_boot,
    }


def _inspect_boot_a_stopped_journal(
    *,
    repo_root: Path,
    qemu_img: Path,
    disk_qcow2: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    """Run unmodified tools/boot-journal.sh and readback checks on Boot A's stopped overlay."""
    journal_export = work_dir / 'boot-a-journal.txt'
    severe_export = work_dir / 'boot-a-severe.txt'
    bj = subprocess.run(
        ['sh', str(repo_root / 'tools/boot-journal.sh'), str(disk_qcow2), str(journal_export), str(severe_export)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    end_line = ''
    status_val = None
    missed_val = None
    total_val = None
    stopped_val = None
    if journal_export.is_file():
        for ln in journal_export.read_text(encoding='utf-8', errors='replace').splitlines():
            if ln.startswith('WAY-JOURNAL-END '):
                end_line = ln
                m = re.match(r'^WAY-JOURNAL-END status=(\d+) missed=(\d+) total=(\d+) stopped=(\d+)$', ln)
                if m:
                    status_val = int(m.group(1))
                    missed_val = int(m.group(2))
                    total_val = int(m.group(3))
                    stopped_val = int(m.group(4))
    severe_lines = (
        [ln for ln in severe_export.read_text(encoding='utf-8', errors='replace').splitlines() if ln.strip()]
        if severe_export.is_file()
        else []
    )

    # Also read back /var/log/journal via tools/readback.py to check non-activation of way-* units
    # during normal GRUB boot (without way.payload / way.modules).
    raw_file = work_dir / 'boot-a-raw.img'
    journal_dir_out = work_dir / 'boot-a-journal-dir'
    unit_starts: dict[str, list[str]] = {}
    boot_id: str | None = None
    reached_multi_user = False
    ext4_clean = False
    try:
        subprocess.run(
            [str(qemu_img), 'convert', '-O', 'raw', str(disk_qcow2), str(raw_file)],
            env=env,
            check=True,
            capture_output=True,
        )
        offs = subprocess.check_output(
            [sys.executable, '-I', str(repo_root / 'tools/readback.py'), '--partitions', str(raw_file)],
            env=env,
            text=True,
            preexec_fn=_limit_core,
        ).split()
        part_off = offs[0]
        rb_res = subprocess.run(
            [
                sys.executable, '-I', str(repo_root / 'tools/readback.py'),
                '--strict', '--offset', part_off,
                '--entries', '10000', '--depth', '8', '--file-bytes', '536870912', '--bytes', '4294967296',
                str(raw_file), str(journal_dir_out), '/var/log/journal', 'journal',
            ],
            env=env,
            capture_output=True,
            text=True,
            preexec_fn=_limit_core,
            check=False,
        )
        ext4_clean = rb_res.returncode == 0 and 'the journal was not finished' not in (rb_res.stdout + rb_res.stderr)
        jfiles = sorted(journal_dir_out.rglob('*.journal')) if journal_dir_out.is_dir() else []
        if jfiles:
            jdir = jfiles[0].parent
            j_all = subprocess.run(
                ['journalctl', '-D', str(jdir), '-b', '--no-pager', '-o', 'cat'],
                capture_output=True,
                text=True,
                check=False,
            )
            if j_all.returncode == 0:
                reached_multi_user = (
                    'Reached target multi-user.target' in j_all.stdout
                    or 'Startup finished in ' in j_all.stdout
                )
            j_bid = subprocess.run(
                ['journalctl', '-D', str(jdir), '--list-boots', '--no-pager'],
                capture_output=True,
                text=True,
                check=False,
            )
            if j_bid.returncode == 0:
                lines = [ln.strip() for ln in j_bid.stdout.splitlines() if ln.strip()]
                if lines:
                    parts = lines[-1].split()
                    if len(parts) >= 2 and re.fullmatch(r'[0-9a-f]{32}', parts[1]):
                        boot_id = parts[1]
            for unit in ('way-payload.service', 'way-builder-net.service', 'way-modules.service'):
                ju = subprocess.run(
                    ['journalctl', '-D', str(jdir), '-b', '-q', '--no-pager', '-o', 'cat', '-u', unit],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                unit_lines = [ln.strip() for ln in ju.stdout.splitlines() if ln.strip()]
                unit_starts[unit] = unit_lines
    finally:
        if raw_file.exists():
            raw_file.unlink()
        if journal_dir_out.exists():
            shutil.rmtree(journal_dir_out, ignore_errors=True)

    way_units_idle = bool(unit_starts) and all(
        all(('skipped' in ln and 'unmet condition check' in ln) for ln in lines)
        and not any(re.match(r'^(?:Starting|Started|Finished|Failed)\b', ln) for ln in lines)
        for lines in unit_starts.values()
    )
    ok = (
        bj.returncode == 0
        and status_val == 0
        and missed_val == 0
        and (total_val or 0) > 0
        and (stopped_val or 0) >= 1
        and ext4_clean
        and reached_multi_user
        and way_units_idle
    )
    return {
        'ok': ok,
        'boot_journal_exit': bj.returncode,
        'boot_journal_stderr': bj.stderr.strip(),
        'way_journal_end': end_line,
        'journal_status': status_val,
        'kernel_records_missed': missed_val,
        'kernel_records_total': total_val,
        'journal_stopped_count': stopped_val,
        'priority_0_to_4_count': len(severe_lines),
        'priority_0_to_4_sample': severe_lines[:10],
        'ext4_journal_clean': ext4_clean,
        'boot_id': boot_id,
        'reached_multi_user_or_startup_finished': reached_multi_user,
        'way_units_journal_lines_on_normal_boot': unit_starts,
        'way_units_skipped_without_cmdline_tokens': way_units_idle,
    }


def _run_payload_probe_boot(
    *,
    label: str,
    repo_root: Path,
    qemu_bin: Path,
    qemu_img: Path,
    mke2fs: Path,
    kernel_path: str,
    initrd_path: str | None,
    root_partuuid: str,
    backing_layer_qcow2: Path,
    payload_img: Path,
    modules_img: Path | None,
    extra_judge_scopes: list[str],
    require_zero_judge_warnings: bool,
    work_dir: Path,
    env: dict[str, str],
    timeout_seconds: int,
    memory_mib: int,
    cpus: int,
    before_launch: Callable[[], None],
    use_systemd_scope: bool,
) -> dict[str, Any]:
    """Run an offline WayLinux payload-contract validation boot on a throwaway Layer 2 overlay."""
    work_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    overlay = work_dir / 'throwaway-layer2.qcow2'
    results_img = work_dir / 'results.img'
    results_out = work_dir / 'results'
    serial_log = work_dir / 'serial.log'
    serial_txt = work_dir / 'serial.txt'
    stderr_log = work_dir / 'qemu.stderr'
    reasons_file = work_dir / 'judge-reasons.txt'

    subprocess.run(
        [str(qemu_img), 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(backing_layer_qcow2), str(overlay)],
        env=env,
        check=True,
    )
    subprocess.run(
        [str(mke2fs), '-t', 'ext4', '-q', '-F', '-E', 'lazy_itable_init=0', '-L', 'way-results', str(results_img), '64M'],
        env=env,
        check=True,
    )

    argv = build_payload_probe_argv(
        qemu_bin=qemu_bin,
        kernel_path=kernel_path,
        initrd_path=initrd_path,
        root_partuuid=root_partuuid,
        overlay_qcow2=overlay,
        payload_img=payload_img,
        results_img=results_img,
        modules_img=modules_img,
        memory_mib=memory_mib,
        cpus=cpus,
        payload_limit_seconds=max(60, timeout_seconds - 60),
    )

    vm_res = _run_serial_vm(
        argv=argv,
        env=env,
        serial_log_path=serial_log,
        stderr_log_path=stderr_log,
        timeout_seconds=timeout_seconds,
        memory_mib=memory_mib,
        cpus=cpus,
        before_launch=before_launch,
        use_systemd_scope=use_systemd_scope,
    )

    # Read back results.img via unmodified tools/readback.py --strict.
    results_out.mkdir(mode=0o700, exist_ok=True)
    rb = subprocess.run(
        [
            sys.executable, '-I', str(repo_root / 'tools/readback.py'),
            '--strict', '--into-empty', '--entries', '10000', '--depth', '16',
            str(results_img), str(results_out), '/', '.',
        ],
        env=env,
        capture_output=True,
        text=True,
        preexec_fn=_limit_core,
        check=False,
    )
    readback_summary = rb.stdout.strip()
    readback_journal_clean = rb.returncode == 0 and 'the journal was not finished' not in (rb.stdout + rb.stderr)

    probe_json_path = results_out / 'builder-probe.json'
    probe_data: dict[str, Any] | None = None
    if probe_json_path.is_file() and not probe_json_path.is_symlink():
        probe_data = json.loads(probe_json_path.read_text(encoding='utf-8'))

    raw_serial = serial_log.read_bytes().replace(b'\r', b'')
    serial_txt.write_bytes(raw_serial)
    os.chmod(serial_txt, 0o600)

    judge_cmd = [
        'sh', str(repo_root / 'tools/judge-boot.sh'),
        '--name', label,
        '--scope', 'guest:instance',
        '--scope', 'base:debian',
    ]
    for sc in extra_judge_scopes:
        judge_cmd.extend(['--scope', sc])
    judge_cmd.extend([
        '--console', str(serial_txt),
        '--handover', 'shutdown',
        '--reasons', str(reasons_file),
    ])
    judge_proc = subprocess.run(judge_cmd, env=env, capture_output=True, text=True, check=False)
    reasons_lines = (
        [ln for ln in reasons_file.read_text(encoding='utf-8', errors='replace').splitlines() if ln.strip()]
        if reasons_file.is_file()
        else []
    )
    reason_rules = [ln.split(' ', 1)[0] for ln in reasons_lines]
    critical_faults = [ln for ln, r in zip(reasons_lines, reason_rules) if r in _CRITICAL_JUDGE_RULES]
    warning_faults = [ln for ln, r in zip(reasons_lines, reason_rules) if r == 'log.warning']

    # Clean up transient overlay and results.img immediately to keep disk usage minimal.
    for p in (overlay, results_img):
        if p.exists():
            os.chmod(p, 0o600)
            p.unlink()

    handover_integrity_ok = (
        vm_res['qemu_exit'] == 0
        and not vm_res['timed_out']
        and not vm_res['terminated_by_signal']
        and not critical_faults
    )
    judge_ok = (judge_proc.returncode == 0) if require_zero_judge_warnings else handover_integrity_ok
    ok = bool(handover_integrity_ok and judge_ok and readback_journal_clean and probe_data and probe_data.get('ok'))

    return {
        'ok': ok,
        'label': label,
        'vm': vm_res,
        'results_readback': {
            'exit_code': rb.returncode,
            'summary': readback_summary,
            'stderr': rb.stderr.strip(),
            'journal_finished': readback_journal_clean,
        },
        'judge_boot': {
            'exit_code': judge_proc.returncode,
            'stdout': judge_proc.stdout.strip(),
            'stderr': judge_proc.stderr.strip(),
            'reasons': reasons_lines,
            'critical_faults': critical_faults,
            'warning_faults': warning_faults,
            'handover_integrity_ok': handover_integrity_ok,
            'strict_zero_warnings_required': require_zero_judge_warnings,
        },
        'probe': probe_data,
        'serial_txt_path': str(serial_txt),
    }


def _scan_dir_for_crypt_leaks(directory: Path) -> list[str]:
    leaks: list[str] = []
    for p in sorted(directory.rglob('*')):
        if not p.is_file() or p.is_symlink():
            continue
        fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                continue
            if rb_mod.scan_fd_for_needles(fd, [], regex=_CRYPT_HASH_RE, skip_holes=False):
                leaks.append(str(p.relative_to(directory)))
        finally:
            os.close(fd)
    return leaks


def _verify_probe_kernel_out(repo_root: Path, kernel_out: Path, env: dict[str, str]) -> dict[str, Any]:
    """Verify an optional guest-built WayLinux kernel read-only via tools/kernel-guest-verify.sh."""
    _require(kernel_out.is_dir() and not kernel_out.is_symlink(), 'probe_kernel', f'invalid --probe-kernel-out: {kernel_out}')
    v_env = dict(env)
    v_env['WL_KERNEL_REQUIRE_GUEST_BOOT'] = '1'
    proc = subprocess.run(
        ['sh', str(repo_root / 'tools/kernel-guest-verify.sh'), '--boot', str(kernel_out)],
        env=v_env,
        capture_output=True,
        text=True,
        check=False,
    )
    _require(
        proc.returncode == 0,
        'probe_kernel',
        f'kernel-guest-verify.sh --boot refused {kernel_out}: {(proc.stderr or proc.stdout).strip()}',
    )
    bzimage = kernel_out / 'arch/x86/boot/bzImage'
    _require(bzimage.is_file() and not bzimage.is_symlink(), 'probe_kernel', f'missing {bzimage}')
    rel = (kernel_out / 'include/config/kernel.release').read_text(encoding='utf-8').strip()
    scopes: list[str] = []
    frags = kernel_out / '.way-fragments'
    if frags.is_file():
        for ln in frags.read_text(encoding='utf-8').splitlines():
            s = ln.strip()
            if s:
                stem = Path(s).name
                if stem.endswith('.config'):
                    stem = stem[:-len('.config')]
                safe = re.sub(r'[^A-Za-z0-9._+-]', '_', stem)
                scopes.append(f'config:{safe}')
    return {
        'kernel_out': str(kernel_out),
        'bzimage': str(bzimage),
        'bzimage_sha256': layer_mod.sha256_and_sha512_file(bzimage)[0],
        'kernel_release': rel,
        'config_scopes': scopes,
    }


def _collect_sidecar_snapshots(pristine_path: Path) -> dict[str, dict[str, Any]]:
    snaps: dict[str, dict[str, Any]] = {}
    for suffix in ('.record', '.installed-packages.tsv', '.proof.json'):
        p = pristine_path.with_name(pristine_path.name + suffix)
        if p.exists() and not p.is_symlink():
            snaps[p.name] = layer_mod.stat_snapshot(p)
    return snaps


def cmd_preflight(args: argparse.Namespace) -> int:
    repo_root = _REPO_ROOT
    shared_root = admission.shared_root(repo_root, args.resource_root)
    toolroot = resolve_toolroot(repo_root, shared_root, args.toolroot)
    bins = resolve_tool_bins(
        repo_root,
        qemu_system=args.qemu_system,
        qemu_img=args.qemu_img,
        mke2fs=args.mke2fs,
        cc_bin=args.cc,
    )

    pristine_path = args.pristine.resolve()
    blockers: list[str] = []

    for label, path in bins.items():
        if not path.is_file():
            blockers.append(f'missing tool binary {label}: {path}')

    archive_policy = iso_mod.load_archive_policy(repo_root)
    guest_digests = layer_mod.tracked_guest_file_digests(repo_root)

    with tempfile.TemporaryDirectory(prefix='way-layer-preflight-') as td_s:
        td = Path(td_s)
        env = build_toolroot_env(repo_root, td, toolroot=toolroot)
        pristine_info = layer_mod.validate_pristine_input(
            pristine_path,
            qemu_img=bins['qemu_img'],
            env=env,
            expected_sha256=args.expected_pristine_sha256,
            pristine_record_path=args.pristine_record,
        )
        pristine_rec = pristine_info.get('record') or {}
        v_fd, i_fd, pristine_facts = layer_mod.extract_pristine_boot_artifacts_and_facts(
            pristine_path,
            repo_root=repo_root,
            qemu_img=bins['qemu_img'],
            env=env,
            tmp_dir=td,
            expected_vmlinuz_sha256=pristine_rec.get('vmlinuz_sha256'),
            expected_manifest_sha256=pristine_rec.get('installed_manifest_sha256'),
            expected_package_count=pristine_rec.get('installed_package_count'),
            expected_root_partuuid=pristine_rec.get('root_partuuid'),
        )
        os.close(v_fd)
        os.close(i_fd)

        probe_kernel_info = None
        if args.probe_kernel_out is not None:
            probe_kernel_info = _verify_probe_kernel_out(repo_root, args.probe_kernel_out.resolve(), env)

    host_res = measure_host_resources(
        args.output.parent if args.output else shared_root,
        max_disk_percent=args.max_disk_percent,
        min_mem_gib=args.min_mem_gib,
    )
    if not args.offline_only:
        if not host_res['kvm_device_writable']:
            blockers.append('/dev/kvm is not readable/writable')
        if not host_res['disk_admitted']:
            blockers.append(
                f'disk used {host_res["used_percent"]:.3f}% exceeds {host_res["max_disk_percent"]:.1f}% ceiling'
            )
        if not host_res['min_memory_ok']:
            blockers.append(
                f'available memory {host_res["available_memory_gib"]:.3f} GiB < required {args.min_mem_gib:.1f} GiB'
            )

    if args.output is not None:
        out_p = args.output.resolve()
        targets = (
            out_p,
            out_p.with_name(out_p.name + '.record'),
            out_p.with_name(out_p.name + '.proof.json'),
        )
        for t in targets:
            if os.path.lexists(t):
                blockers.append(f'output path already exists: {t}')

    layer_tag = layer_mod.compute_prepared_layer_tag(pristine_info['snapshot']['sha256'], repo_root)
    verdict = 'PASS' if not blockers else 'FAIL'
    payload = {
        'schema_version': SCHEMA_VERSION,
        'tool': 'prepare-debian-builder',
        'subcommand': 'preflight',
        'verdict': verdict,
        'recorded_at_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'guests_launched': 0,
        'source_revision': _git_head(repo_root),
        'shared_resource_root': str(shared_root),
        'toolroot': str(toolroot) if toolroot else None,
        'computed_layer_tag': layer_tag,
        'archive_policy': archive_policy,
        'tracked_guest_files_sha256': guest_digests,
        'pristine': pristine_info,
        'pristine_facts': pristine_facts,
        'probe_kernel': probe_kernel_info,
        'host_admission': host_res,
        'offline_only': bool(args.offline_only),
        'blockers': blockers,
    }
    if args.json_out:
        write_json_atomic(args.json_out, payload)
    print(
        f'prepare-debian-builder: preflight {verdict} '
        f'pristine_sha256={pristine_info["snapshot"]["sha256"][:12]} '
        f'layer_tag={layer_tag} pkgs={pristine_facts["installed_package_count"]} '
        f'blockers={len(blockers)}'
    )
    for b in blockers:
        print(f'prepare-debian-builder: BLOCKER: {b}', file=sys.stderr)
    return 0 if verdict == 'PASS' else 1


def cmd_prepare(args: argparse.Namespace) -> int:
    repo_root = _REPO_ROOT
    shared_root = admission.shared_root(repo_root, args.resource_root)
    toolroot = resolve_toolroot(repo_root, shared_root, args.toolroot)
    bins = resolve_tool_bins(
        repo_root,
        qemu_system=args.qemu_system,
        qemu_img=args.qemu_img,
        mke2fs=args.mke2fs,
        cc_bin=args.cc,
    )
    for label, path in bins.items():
        _require(path.is_file(), 'tools', f'missing required toolroot binary {label}: {path}')

    _require(bool(DISK_SIZE_RE.fullmatch(args.forecast_disk_size)), 'admission', f'invalid --forecast-disk-size: {args.forecast_disk_size!r}')

    pristine_path = args.pristine.resolve()
    output_path = args.output.resolve()
    record_path = output_path.with_name(output_path.name + '.record')
    proof_path = output_path.with_name(output_path.name + '.proof.json')
    _require_outputs_absent((output_path, record_path, proof_path))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _require(not output_path.parent.is_symlink(), 'output', f'output directory must not be a symlink: {output_path.parent}')

    run_id = f'signed-layer-{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}-{os.getpid()}'
    source_rev = _git_head(repo_root)
    signed_lock_path = shared_root / 'local/locks/signed-installer.lock'

    admission_samples: dict[str, list[dict[str, Any]]] = {
        'before_reclaim': [],
        'before_staging': [],
        'prepare_boot': [],
        'return_grub_boot': [],
        'return_payload_boot': [],
        'return_waykernel_boot': [],
    }

    def _check_launch_admission(bucket: str) -> None:
        m = measure_host_resources(
            output_path.parent,
            max_disk_percent=args.max_disk_percent,
            min_mem_gib=args.min_mem_gib,
        )
        admission_samples[bucket].append(m)
        _require(m['kvm_device_writable'], 'admission', '/dev/kvm is not readable/writable')
        _require(
            m['disk_admitted'],
            'admission',
            f'physical disk {m["used_percent"]:.3f}% exceeds {m["max_disk_percent"]:.1f}% ceiling',
        )
        _require(
            m['min_memory_ok'],
            'admission',
            f'available memory {m["available_memory_gib"]:.3f} GiB < required {args.min_mem_gib:.1f} GiB',
        )

    with admission.heavy_lane(shared_root) as heavy_lock_fd, _exclusive_lock(signed_lock_path):
        admission_samples['before_reclaim'].append(
            measure_host_resources(output_path.parent, max_disk_percent=args.max_disk_percent, min_mem_gib=args.min_mem_gib)
        )
        prep_admission = admission.prepare(
            shared_root,
            output_path.parent,
            args.forecast_disk_size,
            args.max_disk_percent,
            heavy_lock_fd,
        )
        _check_launch_admission('before_staging')

        work_dir = Path(tempfile.mkdtemp(prefix=f'.layer-work-{os.getpid()}-', dir=str(output_path.parent)))
        os.chmod(work_dir, 0o700)
        staged_overlay = output_path.parent / f'.{output_path.name}.{os.getpid()}.staged'
        staged_record = output_path.parent / f'.{record_path.name}.{os.getpid()}.staged'
        staged_proof = output_path.parent / f'.{proof_path.name}.{os.getpid()}.staged'

        vmlinuz_fd = -1
        initrd_fd = -1
        try:
            env = build_toolroot_env(repo_root, work_dir / 'tmp', toolroot=toolroot)

            # 1. Verify original pristine Layer 0 disk and capture pre-run immutable snapshots.
            pristine_info = layer_mod.validate_pristine_input(
                pristine_path,
                qemu_img=bins['qemu_img'],
                env=env,
                expected_sha256=args.expected_pristine_sha256,
                pristine_record_path=args.pristine_record,
            )
            pristine_snap_before = pristine_info['snapshot']
            sidecars_before = _collect_sidecar_snapshots(pristine_path)
            pristine_rec = pristine_info.get('record') or {}

            vmlinuz_fd, initrd_fd, pristine_facts = layer_mod.extract_pristine_boot_artifacts_and_facts(
                pristine_path,
                repo_root=repo_root,
                qemu_img=bins['qemu_img'],
                env=env,
                tmp_dir=work_dir / 'tmp',
                expected_vmlinuz_sha256=pristine_rec.get('vmlinuz_sha256'),
                expected_manifest_sha256=pristine_rec.get('installed_manifest_sha256'),
                expected_package_count=pristine_rec.get('installed_package_count'),
                expected_root_partuuid=pristine_rec.get('root_partuuid'),
            )

            probe_kernel_info = None
            probe_modules_info = None
            if args.probe_kernel_out is not None:
                probe_kernel_info = _verify_probe_kernel_out(repo_root, args.probe_kernel_out.resolve(), env)
                probe_modules_info = layer_mod.build_probe_modules_ext4(
                    work_dir / 'way-modules.img',
                    kernel_out=args.probe_kernel_out.resolve(),
                    mke2fs=bins['mke2fs'],
                    env=env,
                    tmp_dir=work_dir / 'tmp',
                )

            # 2. Pack read-only LABEL=way-prep ext4 seed.
            seed_img = work_dir / 'way-prep.img'
            seed_info = layer_mod.build_prepare_seed_ext4(
                seed_img,
                repo_root=repo_root,
                mke2fs=bins['mke2fs'],
                env=env,
                tmp_dir=work_dir / 'tmp',
            )

            # 3. Create thin CoW Layer 1 overlay referencing pristine Layer 0 disk.
            if args.backing_path_mode == 'relative':
                backing_ref = os.path.relpath(pristine_path, start=output_path.parent)
            else:
                backing_ref = str(pristine_path)

            subprocess.run(
                [
                    str(bins['qemu_img']), 'create', '-q',
                    '-f', 'qcow2', '-F', 'qcow2',
                    '-b', backing_ref,
                    str(staged_overlay),
                ],
                cwd=str(output_path.parent),
                env=env,
                check=True,
            )
            os.chmod(staged_overlay, 0o600)

            # 4. Run Preparation Boot offline (-nic none) using verified pristine kernel/initrd + systemd-run-generator.
            prep_serial_log = work_dir / 'prepare-serial.log'
            prep_stderr_log = work_dir / 'prepare-qemu.stderr'
            prep_argv = build_stage2_prepare_argv(
                qemu_bin=bins['qemu_system'],
                vmlinuz_path=f'/proc/{os.getpid()}/fd/{vmlinuz_fd}',
                initrd_path=f'/proc/{os.getpid()}/fd/{initrd_fd}',
                root_partuuid=pristine_facts['root_partuuid'],
                overlay_qcow2=staged_overlay,
                prep_seed_img=seed_img,
                memory_mib=args.memory_mib,
                cpus=args.cpus,
            )
            prep_vm = _run_serial_vm(
                argv=prep_argv,
                env=env,
                serial_log_path=prep_serial_log,
                stderr_log_path=prep_stderr_log,
                timeout_seconds=args.prepare_timeout,
                memory_mib=args.memory_mib,
                cpus=args.cpus,
                before_launch=lambda: _check_launch_admission('prepare_boot'),
                use_systemd_scope=not args.no_systemd_scope,
            )
            prep_norm = normalize_terminal_stream(prep_serial_log.read_text(encoding='utf-8', errors='replace'))
            saw_prepared = bool(re.search(r'(?:^|\n)WAY-PREPARED(?:\n|$)', prep_norm))
            saw_prepare_failed = ('WAY-PREPARE FAILED' in prep_norm) or ('Kernel panic' in prep_norm)
            saw_prep_powerdown = bool(_POWER_DOWN_RE.search(prep_norm)) and not prep_vm['terminated_by_signal']
            prep_boot_ok = (
                prep_vm['qemu_exit'] == 0
                and not prep_vm['timed_out']
                and not prep_vm['terminated_by_signal']
                and saw_prepared
                and not saw_prepare_failed
                and saw_prep_powerdown
            )
            prep_boot_report = {
                **prep_vm,
                'saw_way_prepared': saw_prepared,
                'saw_prepare_failed': saw_prepare_failed,
                'saw_kernel_power_down': saw_prep_powerdown,
                'clean_prepare_succeeded': prep_boot_ok,
            }
            _require(prep_boot_ok, 'prepare_boot', f'Layer 1 preparation boot failed: {prep_boot_report}')

            # Freeze staged Layer 1 read-only 0400 and verify chain + qcow2 check + stopped readback.
            os.chmod(staged_overlay, 0o400)
            _fsync_file(staged_overlay)
            layer1_chain = layer_mod.read_qcow2_backing_chain(staged_overlay, qemu_img=bins['qemu_img'], env=env)
            _require(len(layer1_chain) == 2, 'layer_chain', f'expected chain len 2, got {len(layer1_chain)}')
            _require(
                layer1_chain[0].get('backing-filename') == backing_ref,
                'layer_chain',
                f'unexpected backing-filename {layer1_chain[0].get("backing-filename")!r}',
            )
            _require(
                Path(layer1_chain[1]['filename']).resolve() == pristine_path,
                'layer_chain',
                'layer backing chain bottom does not resolve to pristine disk',
            )
            layer1_qcow2_check = layer_mod.check_qcow2_integrity(staged_overlay, qemu_img=bins['qemu_img'], env=env)
            layer1_snap_before_val = layer_mod.stat_snapshot(staged_overlay)

            stopped_rb = layer_mod.inspect_prepared_layer_qcow2(
                staged_overlay,
                repo_root=repo_root,
                qemu_img=bins['qemu_img'],
                env=env,
                tmp_dir=work_dir / 'tmp',
                expected_digests=seed_info['guest_files_sha256'],
                expected_pristine_manifest_sha256=pristine_facts['installed_manifest_sha256'],
                expected_pristine_package_count=pristine_facts['installed_package_count'],
                expected_root_partuuid=pristine_facts['root_partuuid'],
            )
            _require(stopped_rb['ok'], 'stopped_readback', f'Layer 1 stopped readback failed: {stopped_rb["errors"]}')

            # 5. Validation Boot A: Returning normal SeaBIOS/GRUB offline boot on throwaway Layer 2 overlay.
            boot_a_dir = work_dir / 'boot-a'
            boot_a_dir.mkdir(mode=0o700)
            boot_a_overlay = boot_a_dir / 'throwaway-layer2-grub.qcow2'
            subprocess.run(
                [
                    str(bins['qemu_img']), 'create', '-q',
                    '-f', 'qcow2', '-F', 'qcow2',
                    '-b', str(staged_overlay),
                    str(boot_a_overlay),
                ],
                env=env,
                check=True,
            )
            qmp_sock_rel = 'qmp.sock'
            boot_a_argv = build_normal_grub_return_boot_argv(
                qemu_bin=bins['qemu_system'],
                overlay_qcow2=boot_a_overlay,
                qmp_sock_rel=qmp_sock_rel,
                memory_mib=args.memory_mib,
                cpus=args.cpus,
            )
            boot_a_vm = _run_normal_grub_return_boot(
                argv=boot_a_argv,
                env=env,
                sock_dir=boot_a_dir,
                qmp_sock_rel=qmp_sock_rel,
                serial_log_path=boot_a_dir / 'return-grub-serial.log',
                stderr_log_path=boot_a_dir / 'return-grub-qemu.stderr',
                timeout_seconds=args.boot_timeout,
                memory_mib=args.memory_mib,
                cpus=args.cpus,
                before_launch=lambda: _check_launch_admission('return_grub_boot'),
                use_systemd_scope=not args.no_systemd_scope,
            )
            _require(
                boot_a_vm['clean_normal_return_boot'],
                'return_grub_boot',
                f'returning normal GRUB offline boot failed: {boot_a_vm}',
            )
            boot_a_journal = _inspect_boot_a_stopped_journal(
                repo_root=repo_root,
                qemu_img=bins['qemu_img'],
                disk_qcow2=boot_a_overlay,
                work_dir=boot_a_dir,
                env=env,
            )
            os.chmod(boot_a_overlay, 0o600)
            boot_a_overlay.unlink()
            _require(
                boot_a_journal['ok'],
                'return_grub_journal',
                f'returning normal GRUB stopped journal check failed: {boot_a_journal}',
            )

            # 6. Validation Boot B: Returning offline WayLinux payload-contract boot on pristine Debian kernel.
            probe_payload_img = work_dir / 'probe-payload.img'
            probe_payload_info = layer_mod.build_probe_payload_ext4(
                probe_payload_img,
                repo_root=repo_root,
                cc_bin=bins['cc'],
                mke2fs=bins['mke2fs'],
                env=env,
                tmp_dir=work_dir / 'tmp',
            )
            boot_b_res = _run_payload_probe_boot(
                label='layer-probe-debian',
                repo_root=repo_root,
                qemu_bin=bins['qemu_system'],
                qemu_img=bins['qemu_img'],
                mke2fs=bins['mke2fs'],
                kernel_path=f'/proc/{os.getpid()}/fd/{vmlinuz_fd}',
                initrd_path=f'/proc/{os.getpid()}/fd/{initrd_fd}',
                root_partuuid=pristine_facts['root_partuuid'],
                backing_layer_qcow2=staged_overlay,
                payload_img=probe_payload_img,
                modules_img=None,
                extra_judge_scopes=['kernel:debian-image'],
                require_zero_judge_warnings=False,
                work_dir=work_dir / 'boot-b',
                env=env,
                timeout_seconds=args.boot_timeout,
                memory_mib=args.memory_mib,
                cpus=args.cpus,
                before_launch=lambda: _check_launch_admission('return_payload_boot'),
                use_systemd_scope=not args.no_systemd_scope,
                )
            _require(boot_b_res['ok'], 'return_payload_boot', f'offline WayLinux payload probe failed: {boot_b_res}')

            # Close pristine boot memfds now that Debian kernel boots are finished.
            os.close(vmlinuz_fd); vmlinuz_fd = -1
            os.close(initrd_fd); initrd_fd = -1

            # 7. Optional Validation Boot C: Returning offline WayLinux payload+modules boot under verified guest kernel.
            boot_c_res: dict[str, Any] | None = None
            if probe_kernel_info is not None and probe_modules_info is not None:
                boot_c_res = _run_payload_probe_boot(
                    label='layer-probe-waykernel',
                    repo_root=repo_root,
                    qemu_bin=bins['qemu_system'],
                    qemu_img=bins['qemu_img'],
                    mke2fs=bins['mke2fs'],
                    kernel_path=probe_kernel_info['bzimage'],
                    initrd_path=None,
                    root_partuuid=pristine_facts['root_partuuid'],
                    backing_layer_qcow2=staged_overlay,
                    payload_img=probe_payload_img,
                    modules_img=Path(probe_modules_info['path']),
                    extra_judge_scopes=probe_kernel_info['config_scopes'],
                    require_zero_judge_warnings=True,
                    work_dir=work_dir / 'boot-c',
                    env=env,
                    timeout_seconds=args.boot_timeout,
                    memory_mib=args.memory_mib,
                    cpus=args.cpus,
                    before_launch=lambda: _check_launch_admission('return_waykernel_boot'),
                    use_systemd_scope=not args.no_systemd_scope,
                )
                _require(
                    boot_c_res['ok'],
                    'return_waykernel_boot',
                    f'offline WayLinux guest-kernel payload+modules probe failed: {boot_c_res}',
                )

            # 8. Verify original pristine disk + sidecars AND frozen staged Layer 1 remained 100% unchanged!
            pristine_snap_after = layer_mod.stat_snapshot(pristine_path)
            sidecars_after = _collect_sidecar_snapshots(pristine_path)
            _require(
                pristine_snap_after == pristine_snap_before,
                'immutability',
                'original pristine disk changed during Layer 1 preparation!',
            )
            _require(
                sidecars_after == sidecars_before,
                'immutability',
                'original pristine disk sidecar(s) changed during Layer 1 preparation!',
            )
            layer1_snap_after_val = layer_mod.stat_snapshot(staged_overlay)
            _require(
                layer1_snap_after_val == layer1_snap_before_val,
                'immutability',
                'frozen Layer 1 overlay changed during returning validation boots!',
            )

            # 9. Audit logs and work dir for any unexpected crypt hashes before publication.
            if args.keep_logs_dir is not None:
                logs_dst = args.keep_logs_dir.resolve()
                logs_dst.mkdir(parents=True, mode=0o700, exist_ok=True)
                for src_f, dst_name in (
                    (prep_serial_log, 'prepare-serial.log'),
                    (prep_stderr_log, 'prepare-qemu.stderr'),
                    (boot_a_dir / 'return-grub-serial.log', 'return-grub-serial.log'),
                    (boot_a_dir / 'return-grub-qemu.stderr', 'return-grub-qemu.stderr'),
                    (boot_a_dir / 'boot-a-journal.txt', 'return-grub-journal.txt'),
                    (work_dir / 'boot-b/serial.txt', 'return-payload-debian-serial.txt'),
                    (work_dir / 'boot-b/judge-reasons.txt', 'return-payload-debian-judge-reasons.txt'),
                    (work_dir / 'boot-b/results/builder-probe.json', 'return-payload-debian-probe.json'),
                    (work_dir / 'boot-c/serial.txt', 'return-payload-waykernel-serial.txt'),
                    (work_dir / 'boot-c/judge-reasons.txt', 'return-payload-waykernel-judge-reasons.txt'),
                    (work_dir / 'boot-c/results/builder-probe.json', 'return-payload-waykernel-probe.json'),
                ):
                    if src_f.is_file():
                        shutil.copyfile(src_f, logs_dst / dst_name)
                        os.chmod(logs_dst / dst_name, 0o600)
                kept_leaks = _scan_dir_for_crypt_leaks(logs_dst)
                _require(not kept_leaks, 'secret_hygiene', f'unexpected crypt hash pattern in kept logs: {kept_leaks}')

            # 10. Assemble .record and .proof.json, scan for crypt leaks, and publish atomically no-clobber.
            rec_payload = layer_mod.build_prepared_record_payload(
                prepared_qcow2=staged_overlay,
                backing_filename_recorded=backing_ref,
                pristine_info=pristine_info,
                pristine_facts=pristine_facts,
                guest_digests=seed_info['guest_files_sha256'],
                run_id=run_id,
                source_revision=source_rev,
            )
            rec_payload['filename'] = output_path.name

            proof_payload = {
                'schema_version': SCHEMA_VERSION,
                'tool': 'prepare-debian-builder',
                'subcommand': 'prepare',
                'verdict': 'PASS',
                'recorded_at_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'run_id': run_id,
                'source_revision': source_rev,
                'storage_admission': {
                    'preparation': prep_admission,
                    'samples': admission_samples,
                },
                'pristine_immutability': {
                    'unchanged': True,
                    'before': pristine_snap_before,
                    'after': pristine_snap_after,
                    'sidecars_before': sidecars_before,
                    'sidecars_after': sidecars_after,
                },
                'pristine_facts': pristine_facts,
                'prepared_record': rec_payload,
                'prepared_qcow2_check': layer1_qcow2_check,
                'prepared_layer_unchanged_after_validation': True,
                'prep_seed': {
                    'bytes': seed_info['bytes'],
                    'sha256': seed_info['sha256'],
                    'guest_files_sha256': seed_info['guest_files_sha256'],
                },
                'stage2_prepare_boot': prep_boot_report,
                'stopped_disk_readback': stopped_rb,
                'validation_boot_a_normal_grub': {
                    'boot': boot_a_vm,
                    'stopped_journal': boot_a_journal,
                },
                'validation_boot_b_debian_payload': {
                    'payload_pack': {
                        'bytes': probe_payload_info['bytes'],
                        'sha256': probe_payload_info['sha256'],
                        'handover_cc_sha256': probe_payload_info['handover_cc_sha256'],
                        'handover_binary_sha256': probe_payload_info['handover_binary_sha256'],
                    },
                    'result': {k: v for k, v in boot_b_res.items() if k != 'serial_txt_path'},
                },
                'validation_boot_c_waykernel_payload': (
                    {
                        'kernel': probe_kernel_info,
                        'modules_pack': {
                            'bytes': probe_modules_info['bytes'],
                            'sha256': probe_modules_info['sha256'],
                            'kernel_release': probe_modules_info['kernel_release'],
                            'module_count': probe_modules_info['module_count'],
                        },
                        'result': {k: v for k, v in boot_c_res.items() if k != 'serial_txt_path'},
                    }
                    if boot_c_res is not None and probe_modules_info is not None
                    else None
                ),
                'secret_hygiene': {
                    'prior_password_accessed_or_recovered': False,
                    'shadow_never_read': True,
                    'plaintext_credentials_in_deliverables': False,
                    'crypt_hash_leaks_in_sidecars': [],
                },
                'provenance_claims': {
                    'pristine_disk_verified_and_unchanged': True,
                    'builder_layer_prepared_and_verified': True,
                    'returning_normal_offline_boot_verified': True,
                    'returning_waylinux_payload_contract_verified': True,
                    'waylinux_guest_kernel_modules_verified': bool(boot_c_res and boot_c_res['ok']),
                    'waylinux_product_image_built': False,
                },
            }

            rec_text = json.dumps(rec_payload, indent=2, sort_keys=True) + '\n'
            proof_text = json.dumps(proof_payload, indent=2, sort_keys=True) + '\n'
            _require(
                not _CRYPT_HASH_RE.search(rec_text.encode('utf-8'))
                and not _CRYPT_HASH_RE.search(proof_text.encode('utf-8')),
                'secret_hygiene',
                'crypt hash pattern unexpectedly detected in staged record/proof',
            )
            _stage_text_file(staged_record, rec_text, mode=0o444)
            _stage_text_file(staged_proof, proof_text, mode=0o444)

            _publish_artifacts_no_clobber([
                (staged_overlay, output_path),
                (staged_record, record_path),
                (staged_proof, proof_path),
            ])
        finally:
            if vmlinuz_fd >= 0:
                os.close(vmlinuz_fd)
            if initrd_fd >= 0:
                os.close(initrd_fd)
            for p in (staged_overlay, staged_record, staged_proof):
                if os.path.lexists(p):
                    try:
                        os.chmod(p, 0o600)
                    except OSError:
                        pass
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
            if work_dir.exists():
                shutil.rmtree(work_dir, ignore_errors=True)

    if args.json_out:
        write_json_atomic(args.json_out, proof_payload)
    print(
        f'prepare-debian-builder: PASS output={output_path.name} '
        f'bytes={rec_payload["bytes"]} sha256={rec_payload["sha256"]} '
        f'pristine_sha256={rec_payload["pristine_sha256"][:12]} '
        f'pkgs={rec_payload["installed_package_count"]}'
    )
    return 0


def cmd_verify_layer(args: argparse.Namespace) -> int:
    repo_root = _REPO_ROOT
    shared_root = admission.shared_root(repo_root, args.resource_root)
    toolroot = resolve_toolroot(repo_root, shared_root, args.toolroot)
    bins = resolve_tool_bins(repo_root, qemu_img=args.qemu_img)
    _require(bins['qemu_img'].is_file(), 'tools', f'missing qemu-img: {bins["qemu_img"]}')

    layer_path = args.layer.resolve()
    with tempfile.TemporaryDirectory(prefix='way-layer-verify-') as td_s:
        td = Path(td_s)
        env = build_toolroot_env(repo_root, td, toolroot=toolroot)
        res = layer_mod.verify_prepared_layer_chain(
            layer_path,
            repo_root=repo_root,
            qemu_img=bins['qemu_img'],
            env=env,
            tmp_dir=td,
            record_path=args.record.resolve() if args.record else None,
            expected_pristine_sha256=args.expected_pristine_sha256,
        )

    out = {
        'schema_version': SCHEMA_VERSION,
        'tool': 'prepare-debian-builder',
        'subcommand': 'verify-layer',
        'verdict': 'PASS',
        'recorded_at_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'guests_launched': 0,
        'source_revision': _git_head(repo_root),
        'verification': res,
    }
    if args.json_out:
        write_json_atomic(args.json_out, out)
    print(
        f'prepare-debian-builder: verify-layer PASS '
        f'layer={layer_path.name} sha256={res["prepared_snapshot"]["sha256"]} '
        f'pristine_sha256={res["pristine_snapshot"]["sha256"]} '
        f'pkgs={res["stopped_readback"]["installed_package_count"]}'
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='prepare-debian-builder.py',
        description='Opt-in Layer 1 WayLinux Debian 13 builder preparation and verification CLI.',
    )
    sub = p.add_subparsers(dest='subcommand', required=True)

    def _add_common_tool_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument('--toolroot', type=Path, default=None, help='Path to pinned Debian toolroot')
        sp.add_argument('--resource-root', type=Path, default=None, help='Canonical owning WayLinux root for shared locks/admission')
        sp.add_argument('--qemu-system', type=Path, default=None, help='Override qemu-system-x86_64 wrapper path')
        sp.add_argument('--qemu-img', type=Path, default=None, help='Override qemu-img wrapper path')
        sp.add_argument('--mke2fs', type=Path, default=None, help='Override mke2fs wrapper path')
        sp.add_argument('--cc', type=Path, default=None, help='Override C compiler wrapper path')
        sp.add_argument('--json-out', type=Path, default=None, help='Write JSON receipt/report atomically')

    sp_pre = sub.add_parser('preflight', help='Offline preflight of pristine disk, tracked inputs, and host admission (0 VMs)')
    sp_pre.add_argument('--pristine', type=Path, required=True, help='Existing verified 0400 pristine Layer 0 .qcow2 disk')
    sp_pre.add_argument('--expected-pristine-sha256', default=None, help='Expected SHA-256 of pristine Layer 0 disk')
    sp_pre.add_argument('--pristine-record', type=Path, default=None, help='Optional pristine .record path')
    sp_pre.add_argument('--output', type=Path, default=None, help='Optional planned output .qcow2 path to verify absent')
    sp_pre.add_argument('--probe-kernel-out', type=Path, default=None, help='Optional verified guest-built WayLinux kernel dir')
    sp_pre.add_argument('--max-disk-percent', type=float, default=DEFAULT_MAX_DISK_PERCENT)
    sp_pre.add_argument('--min-mem-gib', type=float, default=DEFAULT_MIN_MEM_GIB)
    sp_pre.add_argument('--offline-only', action='store_true', help='Skip live /dev/kvm and host headroom checks')
    _add_common_tool_args(sp_pre)

    sp_prep = sub.add_parser('prepare', help='Prepare and validate reusable 0400 Layer 1 overlay over pristine Layer 0 disk')
    sp_prep.add_argument('--pristine', type=Path, required=True, help='Existing verified 0400 pristine Layer 0 .qcow2 disk')
    sp_prep.add_argument('--output', type=Path, required=True, help='Destination path for frozen 0400 Layer 1 .qcow2 overlay')
    sp_prep.add_argument('--expected-pristine-sha256', default=None, help='Expected SHA-256 of pristine Layer 0 disk')
    sp_prep.add_argument('--pristine-record', type=Path, default=None, help='Optional pristine .record path')
    sp_prep.add_argument('--backing-path-mode', choices=('relative', 'absolute'), default='relative')
    sp_prep.add_argument('--probe-kernel-out', type=Path, default=None, help='Optional verified guest-built WayLinux kernel dir for Boot C modules/handover validation')
    sp_prep.add_argument('--forecast-disk-size', default=DEFAULT_FORECAST_DISK_SIZE, help='Conservative storage forecast for preflight admission (default 2048M)')
    sp_prep.add_argument('--max-disk-percent', type=float, default=DEFAULT_MAX_DISK_PERCENT)
    sp_prep.add_argument('--min-mem-gib', type=float, default=DEFAULT_MIN_MEM_GIB)
    sp_prep.add_argument('--memory-mib', type=int, default=2048)
    sp_prep.add_argument('--cpus', type=int, default=4)
    sp_prep.add_argument('--prepare-timeout', type=int, default=300)
    sp_prep.add_argument('--boot-timeout', type=int, default=180)
    sp_prep.add_argument('--no-systemd-scope', action='store_true')
    sp_prep.add_argument('--keep-logs-dir', type=Path, default=None, help='Optional directory to preserve sanitized run logs and probe results')
    _add_common_tool_args(sp_prep)

    sp_ver = sub.add_parser('verify-layer', help='Independently verify an existing 0400 prepared Layer 1 .qcow2 and backing chain (0 VMs)')
    sp_ver.add_argument('--layer', type=Path, required=True, help='Prepared Layer 1 .qcow2 path')
    sp_ver.add_argument('--record', type=Path, default=None, help='Optional prepared .record path')
    sp_ver.add_argument('--expected-pristine-sha256', default=None, help='Optional expected pristine Layer 0 SHA-256')
    _add_common_tool_args(sp_ver)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.subcommand == 'preflight':
            return cmd_preflight(args)
        if args.subcommand == 'prepare':
            return cmd_prepare(args)
        if args.subcommand == 'verify-layer':
            return cmd_verify_layer(args)
        raise Refusal('cli', f'unknown subcommand: {args.subcommand}')
    except (Refusal, layer_mod.LayerError, iso_mod.ProvenanceError, rb_mod.DiskVerifyError, admission.guard.GuardError) as exc:
        stage = getattr(exc, 'stage', 'refused')
        print(f'prepare-debian-builder: REFUSED [{stage}]: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
