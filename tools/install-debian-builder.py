#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in signed Debian 13 ISO installer -> pristine builder disk invocation and proof.

Reuses tools/verify-debian-installer.py, tools/instance/debian/{image.env,archive-pins,
keyring.py}, tools/readback.py, tools/release/ext4.py, and tools/toolroot-bin/ without
altering the default Debian cloud engineering builder (docs/DECISIONS.md, Decision 17).

Subcommands:
  preflight    Validate pin, preseed (hygiene + cdebconf 0.280 lint), signed archive
               policy, optional verify-debian-installer receipt or live verifier inputs,
               optional ISO provenance/closure, toolroot binaries, and host admission.
               Never starts a virtual machine.
  install      Install a pristine standalone Debian 13 builder disk offline from an
               authenticated signed netinst ISO (Boot 1 offline installer + Boot 2
               normal SeaBIOS/GRUB boot + independent stopped-disk readback proof),
               atomically publishing <output>, <output>.record,
               <output>.installed-packages.tsv, and <output>.proof.json only on PASS.
  verify-disk  Independently verify an existing pristine builder disk (.qcow2) and
               optional .record / verify receipt offline against a verified ISO or
               verified ISO main packages TSV without starting a virtual machine.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import resource
import select
import shutil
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
import preseed as preseed_mod  # noqa: E402
import iso as iso_mod  # noqa: E402
import readback_check as rb_mod  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_PIN_REL = Path('tools/signed-installer/debian-13.7.0-amd64-netinst.pin.json')
DEFAULT_PRESEED_REL = Path('tools/signed-installer/debian-13-builder.preseed')
DEFAULT_MAX_DISK_PERCENT = 70.0
DEFAULT_MIN_MEM_GIB = 4.0
DISK_SIZE_RE = re.compile(r'^[1-9][0-9]*[MG]$')

# Complete ECMA-48 CSI (including ESC[?2004h, ESC[!p, ESC[6n), OSC, and 2-byte ESC.
_TERMINAL_ESC_RE = re.compile(
    r'\x1b\[[0-?]*[ -/]*[@-~]'
    r'|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)'
    r'|\x1b[\(\)][0-9A-Za-z]'
    r'|\x1b[=>78cDEHM]'
)
_SIGNAL_TERMINATION_RE = re.compile(r'terminating on signal\s+\d+|received signal', re.I)
_CRYPT_HASH_RE = re.compile(rb'\$(?:1|5|6|y|2[aby])\$[A-Za-z0-9./$]{12,}')
_PASSWD_DEBCONF_RE = re.compile(rb'(?i)(passwd/(?:user|root)-password(?:-crypted)?\s+)\S+')

_BOOT1_KERNEL_POWER_DOWN_RE = re.compile(
    r'(?:reboot:\s*Power down|Power down|System halted|Requesting system poweroff|acpi_power_off)'
)
_BOOT1_STALL_TRIGGERS = (
    "Prompt: '?' for help>",
    "Prompt: '?' for help",
    'Installation step failed',
    'An installation step failed',
    'Failed to run preseeded command',
    'Kernel panic',
)
_BOOT1_ERROR_MARKERS = (
    'Kernel panic',
    'Installation step failed',
    'An installation step failed',
    'Failed to run preseeded command',
    'Debian installer main menu',
    "Prompt: '?' for help",
)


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


def load_verifier_module(repo_root: Path):
    """Load tools/verify-debian-installer.py so pin parsing shares one implementation."""
    path = repo_root / 'tools/verify-debian-installer.py'
    _require(path.is_file() and not path.is_symlink(), 'pin_schema', f'missing verifier: {path}')
    spec = importlib.util.spec_from_file_location('way_verify_debian_installer', path)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def load_verified_pin(repo_root: Path, pin_path: Path) -> tuple[dict[str, Any], str]:
    """Validate --pin strictly via tools/verify-debian-installer.py:load_pin."""
    vmod = load_verifier_module(repo_root)
    cs = iso_mod.load_check_sources(repo_root)
    try:
        return vmod.load_pin(cs, pin_path)
    except vmod.Refusal as exc:
        raise Refusal(exc.stage, exc.message) from exc


def normalize_terminal_stream(text: str) -> str:
    """Strip ANSI CSI/OSC/2-byte ESC sequences and normalize CR/LF on a whole stream."""
    return _TERMINAL_ESC_RE.sub('', text).replace('\r\n', '\n').replace('\r', '')


def _trim_raw_buffer_at_newline(buf: bytearray, max_bytes: int = 524288, keep_bytes: int = 262144) -> None:
    """Trim a raw PTY bytearray at a newline boundary so escape/UTF-8 sequences stay intact."""
    if len(buf) <= max_bytes:
        return
    cut = len(buf) - keep_bytes
    nl = buf.find(b'\n', cut)
    if nl != -1 and nl + 1 < len(buf):
        del buf[:nl + 1]
    else:
        del buf[:cut]


def scrub_bytes(data: bytes, needles: list[bytes]) -> bytes:
    """Scrub disposable runtime secrets plus generic crypt-hash and passwd debconf lines."""
    out = data
    for needle in needles:
        if needle:
            out = out.replace(needle, b'[REDACTED]')
    out = _CRYPT_HASH_RE.sub(b'[REDACTED_HASH]', out)
    out = _PASSWD_DEBCONF_RE.sub(rb'\1[REDACTED]', out)
    return out


def rescrub_file(path: Path, needles: list[bytes]) -> None:
    """Whole-file defense-in-depth scrub in case a secret crossed a PTY read boundary."""
    if not path.is_file():
        return
    raw = path.read_bytes()
    cleaned = scrub_bytes(raw, needles)
    if cleaned != raw:
        path.write_bytes(cleaned)
    os.chmod(path, 0o600)


def scan_file_for_secrets(
    path: Path,
    needles: list[bytes],
    *,
    include_crypt_hash_regex: bool = True,
    chunk_bytes: int = rb_mod.DEFAULT_SCAN_CHUNK_BYTES,
) -> bool:
    """Stream a regular non-symlink file in bounded memory to detect leaked secrets/hashes."""
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        return rb_mod.scan_fd_for_needles(
            fd,
            needles,
            chunk_bytes=chunk_bytes,
            regex=_CRYPT_HASH_RE if include_crypt_hash_regex else None,
            skip_holes=not include_crypt_hash_regex,
        )
    finally:
        os.close(fd)


def scan_dir_for_secrets(
    directory: Path,
    needles: list[bytes],
    *,
    exclude_paths: set[Path] | None = None,
    chunk_bytes: int = rb_mod.DEFAULT_SCAN_CHUNK_BYTES,
) -> list[str]:
    """Return relative paths of any files containing runtime secrets or crypt hashes."""
    excluded = {p.resolve() for p in (exclude_paths or ())}
    leaks: list[str] = []
    for p in sorted(directory.rglob('*')):
        if not p.is_file() or p.is_symlink():
            continue
        if p.resolve() in excluded:
            continue
        if scan_file_for_secrets(p, needles, include_crypt_hash_regex=True, chunk_bytes=chunk_bytes):
            leaks.append(str(p.relative_to(directory)))
    return leaks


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
    """Write and fsync a staged regular file inside private run_dir before publication."""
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
    """Refuse overwriting any preexisting output or partial output set."""
    existing = [t for t in targets if os.path.lexists(t)]
    if not existing:
        return
    names = ', '.join(str(p) for p in existing)
    if len(existing) < len(targets):
        raise Refusal(
            'output',
            f'refusing to overwrite partial existing output set ({len(existing)}/{len(targets)} present): '
            f'{names}; inspect or remove incomplete outputs before retrying or choose a new --output path',
        )
    raise Refusal('output', f'refusing to overwrite existing path(s): {names}')


def _publish_artifacts_no_clobber(pairs: list[tuple[Path, Path]]) -> None:
    """Publish staged artifacts via atomic no-clobber links with rollback on partial failure."""
    published: list[Path] = []
    try:
        for src, dst in pairs:
            try:
                os.link(src, dst)
            except FileExistsError as exc:
                raise Refusal(
                    'output',
                    f'refusing to overwrite existing path during publication: {dst}',
                ) from exc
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
    """Write JSON atomically into a non-symlink target path."""
    _require(not path.is_symlink(), 'output', f'refusing symlink output path: {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    _require(not tmp.is_symlink(), 'output', f'refusing symlink staging path: {tmp}')
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def build_toolroot_env(repo_root: Path, tmp_dir: Path, *, toolroot: Path | None = None) -> dict[str, str]:
    """Construct clean environment for pinned tools/toolroot-bin wrappers."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    toolroot_bin = repo_root / 'tools/toolroot-bin'
    env = {
        'PATH': f'{toolroot_bin}:/usr/bin:/bin',
        'LANG': 'C.UTF-8',
        'LC_ALL': 'C.UTF-8',
        'TMPDIR': str(tmp_dir),
        'HOME': str(tmp_dir),
    }
    if toolroot is not None:
        env['WL_TOOLROOT'] = str(toolroot)
    elif os.environ.get('WL_TOOLROOT'):
        env['WL_TOOLROOT'] = os.environ['WL_TOOLROOT']
    for key in ('XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS'):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def resolve_tool_bins(
    repo_root: Path,
    *,
    qemu_system: Path | None = None,
    qemu_img: Path | None = None,
) -> tuple[Path, Path]:
    qsys = qemu_system or (repo_root / 'tools/toolroot-bin/qemu-system-x86_64')
    qimg = qemu_img or (repo_root / 'tools/toolroot-bin/qemu-img')
    return qsys, qimg


def measure_host_resources(target_dir: Path, *, max_disk_percent: float, min_mem_gib: float) -> dict[str, Any]:
    """Measure filesystem usage, MemAvailable, and /dev/kvm writability without mutating host."""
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


def validate_media_verify_receipt(
    receipt_path: Path,
    *,
    pin: dict[str, Any],
    pin_sha256: str,
) -> tuple[dict[str, Any], str]:
    """Fail-closed validation of a tools/verify-debian-installer.py full-ISO receipt."""
    stage = 'media_verification'
    try:
        raw = iso_mod.read_regular_bytes(receipt_path, iso_mod.MAX_POLICY_BYTES, 'verify-receipt')
    except iso_mod.ProvenanceError as exc:
        raise Refusal(stage, str(exc)) from exc
    receipt_sha256 = iso_mod.sha256_bytes(raw)
    try:
        rec = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Refusal(stage, f'verify-receipt is not valid UTF-8 JSON: {exc}') from exc

    _require(isinstance(rec, dict), stage, 'verify-receipt must be a JSON object')
    _require(rec.get('schema_version') == 1, stage, f'unsupported verify-receipt schema_version: {rec.get("schema_version")!r}')
    _require(rec.get('tool') == 'verify-debian-installer', stage, f'unexpected verify-receipt tool: {rec.get("tool")!r}')
    _require(rec.get('verdict') == 'PASS', stage, f'verify-receipt verdict is not PASS: {rec.get("verdict")!r}')
    _require(
        rec.get('mode') == 'full-iso',
        stage,
        f'verify-receipt mode must be full-iso (metadata-only receipts are refused): {rec.get("mode")!r}',
    )
    _require(
        rec.get('pin_sha256') == pin_sha256,
        stage,
        f'verify-receipt pin_sha256 {rec.get("pin_sha256")!r} != supplied pin {pin_sha256!r}',
    )

    claims = rec.get('provenance_claims') or {}
    for key in ('signed_checksums_verified', 'release_media_selection_verified', 'iso_bytes_verified'):
        _require(claims.get(key) is True, stage, f'verify-receipt claim {key} is not true')

    stages = rec.get('stages') or {}
    s1 = stages.get('keyring_and_signer_trust') or {}
    s2 = stages.get('signed_checksums') or {}
    s3 = stages.get('release_media_selection') or {}
    s4 = stages.get('iso_bytes_validation') or {}
    for name, sec in (
        ('keyring_and_signer_trust', s1),
        ('signed_checksums', s2),
        ('release_media_selection', s3),
        ('iso_bytes_validation', s4),
    ):
        _require(sec.get('status') == 'VERIFIED', stage, f'verify-receipt stage {name} status != VERIFIED')

    rel, art, signer = pin['release'], pin['artifact'], pin['signer']
    _require(
        (s1.get('keyring') or {}).get('fingerprint') == signer['fingerprint'],
        stage,
        'verify-receipt signer fingerprint disagrees with pin',
    )
    for k in ('distribution', 'major', 'codename', 'version', 'architecture', 'media_type'):
        _require(s3.get(k) == rel[k], stage, f'verify-receipt release.{k} disagrees with pin')
    _require(s3.get('canonical_filename') == art['filename'], stage, 'verify-receipt filename disagrees with pin')
    _require(s3.get('signed_sha512') == art['sha512'], stage, 'verify-receipt signed_sha512 disagrees with pin')

    _require(s4.get('iso_bytes_verified') is True, stage, 'verify-receipt iso_bytes_verified != true')
    _require(s4.get('iso9660_pvd_verified') is True, stage, 'verify-receipt iso9660_pvd_verified != true')
    _require(s4.get('sha512') == art['sha512'], stage, 'verify-receipt ISO sha512 disagrees with pin')
    if 'sha256' in art:
        _require(s4.get('sha256') == art['sha256'], stage, 'verify-receipt ISO sha256 disagrees with pin')
    if 'size_bytes' in art:
        _require(s4.get('size_bytes') == art['size_bytes'], stage, 'verify-receipt ISO size_bytes disagrees with pin')
    if 'iso_volume_id' in art:
        _require(
            s4.get('iso9660_volume_id') == art['iso_volume_id'],
            stage,
            'verify-receipt ISO volume_id disagrees with pin',
        )

    return rec, receipt_sha256


def run_verify_debian_installer(
    *,
    repo_root: Path,
    pin_path: Path,
    iso_path: Path,
    keyring: Path,
    checksums: Path,
    signature: Path,
    receipt_out: Path,
    checksums_sha256: Path | None = None,
    signature_sha256: Path | None = None,
    verifier: str = 'auto',
    archive_inrelease: Path | None = None,
    archive_keyring_src: Path | None = None,
    archive_packages_xz: Path | None = None,
    debian_keyring_deb: Path | None = None,
    archive_installer_sha256sums: Path | None = None,
    archive_pins: Path | None = None,
    image_env: Path | None = None,
) -> None:
    """Invoke unmodified tools/verify-debian-installer.py in full-ISO mode."""
    tool = repo_root / 'tools/verify-debian-installer.py'
    _require(tool.is_file() and not tool.is_symlink(), 'media_verification', f'missing {tool}')
    cmd = [
        sys.executable, '-I', '-B', str(tool),
        '--pin', str(pin_path),
        '--keyring', str(keyring),
        '--checksums', str(checksums),
        '--signature', str(signature),
        '--iso', str(iso_path),
        '--verifier', verifier,
        '--json-out', str(receipt_out),
    ]
    opt_pairs = (
        ('--checksums-sha256', checksums_sha256),
        ('--signature-sha256', signature_sha256),
        ('--archive-inrelease', archive_inrelease),
        ('--archive-keyring-src', archive_keyring_src),
        ('--archive-packages-xz', archive_packages_xz),
        ('--debian-keyring-deb', debian_keyring_deb),
        ('--archive-installer-sha256sums', archive_installer_sha256sums),
        ('--archive-pins', archive_pins),
        ('--image-env', image_env),
    )
    for flag, val in opt_pairs:
        if val is not None:
            cmd.extend([flag, str(val)])

    done = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=300,
        preexec_fn=_limit_core,
        check=False,
    )
    if done.returncode != 0:
        detail = done.stderr.strip() or done.stdout.strip() or f'exit {done.returncode}'
        raise Refusal('media_verification', f'tools/verify-debian-installer.py refused media: {detail}')


def obtain_verified_media_receipt(
    args: argparse.Namespace,
    *,
    repo_root: Path,
    pin: dict[str, Any],
    pin_sha256: str,
    pin_path: Path,
    work_dir: Path,
    required: bool,
) -> tuple[dict[str, Any] | None, str | None]:
    """Authenticate media via either --verify-receipt or live tools/verify-debian-installer.py."""
    has_live = any(getattr(args, k, None) is not None for k in ('keyring', 'checksums', 'signature'))
    has_receipt = getattr(args, 'verify_receipt', None) is not None
    if has_live and has_receipt:
        raise Refusal(
            'media_verification',
            'provide either --verify-receipt or --keyring/--checksums/--signature, not both',
        )
    if has_receipt:
        return validate_media_verify_receipt(args.verify_receipt, pin=pin, pin_sha256=pin_sha256)
    if has_live:
        for req_k in ('keyring', 'checksums', 'signature'):
            _require(
                getattr(args, req_k, None) is not None,
                'media_verification',
                f'--{req_k} is required when invoking tools/verify-debian-installer.py directly',
            )
        _require(
            getattr(args, 'iso', None) is not None,
            'media_verification',
            'direct --keyring/--checksums/--signature verification requires --iso <path>',
        )
        staged_verify_receipt = work_dir / 'verify-debian-installer.receipt.json'
        run_verify_debian_installer(
            repo_root=repo_root,
            pin_path=pin_path,
            iso_path=args.iso,
            keyring=args.keyring,
            checksums=args.checksums,
            signature=args.signature,
            receipt_out=staged_verify_receipt,
            checksums_sha256=getattr(args, 'checksums_sha256', None),
            signature_sha256=getattr(args, 'signature_sha256', None),
            verifier=getattr(args, 'verifier', 'auto'),
            archive_inrelease=getattr(args, 'archive_inrelease', None),
            archive_keyring_src=getattr(args, 'archive_keyring_src', None),
            archive_packages_xz=getattr(args, 'archive_packages_xz', None),
            debian_keyring_deb=getattr(args, 'debian_keyring_deb', None),
            archive_installer_sha256sums=getattr(args, 'archive_installer_sha256sums', None),
            archive_pins=getattr(args, 'archive_pins', None),
            image_env=getattr(args, 'image_env', None),
        )
        return validate_media_verify_receipt(staged_verify_receipt, pin=pin, pin_sha256=pin_sha256)
    if required:
        raise Refusal(
            'media_verification',
            'unverified ISO refused: supply --verify-receipt or --keyring + --checksums + --signature',
        )
    return None, None


def build_boot1_installer_argv(
    *,
    qemu_bin: Path,
    vmlinuz_path: str,
    initrd_path: str,
    iso_path: str,
    target_qcow2_path: str,
    memory_mib: int = 2048,
    cpus: int = 4,
    hostname: str = 'way-instance',
) -> list[str]:
    """Build strict offline Debian 13 text-installer QEMU argv (Boot 1)."""
    cmdline = (
        'auto=true priority=critical DEBIAN_FRONTEND=text fb=false '
        f'interface=none hostname={hostname} domain=localdomain firmware=never '
        '--- console=ttyS0,115200n8'
    )
    return [
        str(qemu_bin),
        '-name', 'waylinux-instance-netinst-install',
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
        '-drive', f'file={target_qcow2_path},id=hd0,if=none,format=qcow2,cache=writeback,discard=unmap',
        '-device', 'virtio-blk-pci,drive=hd0,bootindex=1',
        '-drive', f'file={iso_path},id=cd0,if=none,format=raw,readonly=on,media=cdrom',
        '-device', 'ide-cd,drive=cd0,bus=ide.0',
        '-chardev', 'stdio,id=console,signal=off',
        '-serial', 'chardev:console',
        '-monitor', 'none',
    ]


def build_boot2_normal_argv(
    *,
    qemu_bin: Path,
    target_qcow2_path: str,
    memory_mib: int = 2048,
    cpus: int = 4,
) -> list[str]:
    """Build strict offline normal SeaBIOS/GRUB disk-boot QEMU argv (Boot 2)."""
    return [
        str(qemu_bin),
        '-name', 'waylinux-instance-netinst-boot',
        '-machine', 'q35,accel=kvm',
        '-cpu', 'host',
        '-smp', str(cpus),
        '-m', f'{memory_mib}M',
        '-nodefaults',
        '-no-reboot',
        '-display', 'none',
        '-nic', 'none',
        '-device', 'virtio-rng-pci',
        '-drive', f'file={target_qcow2_path},id=hd0,if=none,format=qcow2,cache=writeback,discard=unmap',
        '-device', 'virtio-blk-pci,drive=hd0,bootindex=1',
        '-chardev', 'stdio,id=console,signal=off',
        '-serial', 'chardev:console',
        '-monitor', 'none',
    ]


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


def extract_finish_install_max_pct(norm_text: str) -> int | None:
    max_pct: int | None = None
    for line in norm_text.splitlines():
        if 'Finishing the installation' in line:
            for m in re.finditer(r'(\d{1,3})%', line):
                val = int(m.group(1))
                if 0 <= val <= 100 and (max_pct is None or val > max_pct):
                    max_pct = val
    return max_pct


def judge_boot1_output(
    *,
    argv: list[str],
    qemu_exit: int | None,
    timed_out: bool,
    runner_sent_sigterm: bool,
    stall_detected: bool,
    stall_trigger_matched: str | None,
    stall_syslog_captured: bool,
    stall_syslog_file: str | None,
    serial_text: str,
    stderr_text: str,
    duration_seconds: float,
    serial_log_bytes: int,
) -> dict[str, Any]:
    """Judge Boot 1 installer completion; host SIGTERM never counts as guest poweroff."""
    sig_match = _SIGNAL_TERMINATION_RE.search(stderr_text)
    terminated_by_signal = bool(sig_match) or runner_sent_sigterm or (qemu_exit is not None and qemu_exit < 0)
    norm_full = normalize_terminal_stream(serial_text)
    di_errors = [m for m in _BOOT1_ERROR_MARKERS if m in norm_full]
    saw_finish_install = 'Finishing the installation' in norm_full
    finish_max_pct = extract_finish_install_max_pct(norm_full)
    saw_kernel_power_down = bool(_BOOT1_KERNEL_POWER_DOWN_RE.search(norm_full))
    saw_power_down = saw_kernel_power_down and not terminated_by_signal
    clean_guest_poweroff = (
        qemu_exit == 0
        and not timed_out
        and not terminated_by_signal
        and not stall_detected
        and not di_errors
        and saw_finish_install
        and saw_kernel_power_down
    )
    return {
        'qemu_argv': argv,
        'qemu_exit': qemu_exit,
        'timed_out': timed_out,
        'terminated_by_signal': terminated_by_signal,
        'signal_notice': sig_match.group(0) if sig_match else None,
        'stall_detected': stall_detected,
        'stall_trigger_matched': stall_trigger_matched,
        'stall_syslog_captured': stall_syslog_captured,
        'stall_syslog_file': stall_syslog_file,
        'duration_seconds': duration_seconds,
        'serial_log_bytes': serial_log_bytes,
        'di_error_markers': di_errors,
        'saw_finish_install': saw_finish_install,
        'finish_install_max_percent': finish_max_pct,
        'saw_kernel_power_down': saw_kernel_power_down,
        'saw_power_down': saw_power_down,
        'clean_guest_poweroff': clean_guest_poweroff,
    }


def _launch_guest(argv, env, master_fd, slave_fd, before_launch):
    """Make the final measurement after scope setup, while the parent holds the lane."""
    try:
        before_launch()
        return subprocess.Popen(argv, stdin=slave_fd, stdout=slave_fd, stderr=subprocess.PIPE,
                                env=env, close_fds=True)
    except BaseException:
        os.close(master_fd)
        raise
    finally:
        os.close(slave_fd)


def _run_boot1_installer(
    *,
    argv: list[str],
    env: dict[str, str],
    serial_log_path: Path,
    timeout_seconds: int,
    memory_mib: int,
    cpus: int,
    secret_needles: list[bytes],
    before_launch: Callable[[], None],
    use_systemd_scope: bool = True,
    stall_settle_seconds: float = 1.5,
    stall_syslog_capture_seconds: float = 3.0,
) -> dict[str, Any]:
    """Run Boot 1 offline Debian 13 installer with host-SIGTERM rejection and stall capture."""
    wrapped = _wrap_systemd_scope(argv, memory_mib=memory_mib, headroom_mib=1024, cpus=cpus) if use_systemd_scope else argv
    started = time.monotonic()
    master_fd, slave_fd = pty.openpty()
    attrs = termios.tcgetattr(slave_fd)
    attrs[0] &= ~(termios.IXON | termios.IXOFF)
    attrs[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

    proc = _launch_guest(wrapped, env, master_fd, slave_fd, before_launch)

    raw_accum = bytearray()
    timed_out = False
    stall_first_seen_at: float | None = None
    stall_trigger_matched: str | None = None
    stall_detected = False
    stall_syslog_captured = False
    stall_syslog_path = serial_log_path.parent / 'boot1-stall-syslog.log'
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
                        clean = scrub_bytes(chunk, secret_needles)
                        log_fh.write(clean)
                        log_fh.flush()
                        raw_accum.extend(clean)
                        _trim_raw_buffer_at_newline(raw_accum)
                        if stall_first_seen_at is None:
                            norm = normalize_terminal_stream(raw_accum.decode('utf-8', 'replace'))
                            for trig in _BOOT1_STALL_TRIGGERS:
                                if trig in norm:
                                    stall_first_seen_at = time.monotonic()
                                    stall_trigger_matched = trig
                                    break

                if (
                    stall_first_seen_at is not None
                    and not stall_detected
                    and proc.poll() is None
                    and (time.monotonic() - stall_first_seen_at) >= stall_settle_seconds
                ):
                    stall_detected = True
                    syslog_raw = bytearray()
                    try:
                        os.write(master_fd, b'\x014')  # GNU screen Window 4 (4- log)
                    except OSError:
                        pass
                    cap_deadline = time.monotonic() + stall_syslog_capture_seconds
                    while time.monotonic() < cap_deadline:
                        rem = max(0.05, cap_deadline - time.monotonic())
                        r_cap, _, _ = select.select([master_fd], [], [], min(0.25, rem))
                        if master_fd in r_cap:
                            try:
                                c = os.read(master_fd, 65536)
                            except OSError:
                                break
                            if not c:
                                break
                            sc = scrub_bytes(c, secret_needles)
                            log_fh.write(sc)
                            log_fh.flush()
                            syslog_raw.extend(sc)
                        if proc.poll() is not None:
                            break
                    if syslog_raw:
                        norm_syslog = normalize_terminal_stream(
                            scrub_bytes(bytes(syslog_raw), secret_needles).decode('utf-8', 'replace')
                        )
                        stall_syslog_path.write_text(norm_syslog, encoding='utf-8')
                        os.chmod(stall_syslog_path, 0o600)
                        stall_syslog_captured = True
                    runner_sent_sigterm = True
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=10)
                    break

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
                        clean = scrub_bytes(chunk, secret_needles)
                        log_fh.write(clean)
                        raw_accum.extend(clean)
                    break
    finally:
        os.close(master_fd)

    rescrub_file(serial_log_path, secret_needles)
    if stall_syslog_path.is_file():
        rescrub_file(stall_syslog_path, secret_needles)

    stderr_bytes = scrub_bytes(proc.stderr.read() if proc.stderr else b'', secret_needles)
    if proc.stderr:
        proc.stderr.close()
    stderr_path = serial_log_path.parent / 'boot1-qemu.stderr'
    stderr_path.write_bytes(stderr_bytes)
    os.chmod(stderr_path, 0o600)

    return judge_boot1_output(
        argv=argv,
        qemu_exit=proc.returncode,
        timed_out=timed_out,
        runner_sent_sigterm=runner_sent_sigterm,
        stall_detected=stall_detected,
        stall_trigger_matched=stall_trigger_matched,
        stall_syslog_captured=stall_syslog_captured,
        stall_syslog_file=stall_syslog_path.name if stall_syslog_captured else None,
        serial_text=serial_log_path.read_text(encoding='utf-8', errors='replace'),
        stderr_text=stderr_bytes.decode('utf-8', 'replace'),
        duration_seconds=round(time.monotonic() - started, 2),
        serial_log_bytes=serial_log_path.stat().st_size,
    )


def build_boot2_probe_command() -> str:
    """Build read-only Boot 2 ordinary-user guest probe with split-quoted sentinels."""
    return (
        "printf '%s\\n' 'WAY-PROBE-''BEGIN'; "
        "printf 'WAY_DEBIAN_VERSION=%s\\n' \"$(cat /etc/debian_version)\"; "
        "printf 'WAY_OS_PRETTY_NAME=%s\\n' \"$(. /usr/lib/os-release && printf '%s' \"$PRETTY_NAME\")\"; "
        "printf 'WAY_UNAME_R=%s\\n' \"$(uname -r)\"; "
        "printf 'WAY_HOSTNAME=%s\\n' \"$(hostname)\"; "
        "printf 'WAY_ID=%s\\n' \"$(id)\"; "
        "printf 'WAY_ROOT_SOURCE=%s\\n' \"$(findmnt -n -o SOURCE /)\"; "
        "printf 'WAY_ROOT_FSTYPE=%s\\n' \"$(findmnt -n -o FSTYPE /)\"; "
        "printf 'WAY_PYTHON3=%s\\n' \"$(python3 --version 2>&1)\"; "
        "printf 'WAY_SQV=%s\\n' \"$(sqv --version 2>&1 | head -n 1)\"; "
        "printf 'WAY_SYSTEMD_STATE=%s\\n' \"$(systemctl is-system-running 2>&1 || true)\"; "
        "if grep -q 'binfmt_misc' /proc/mounts; then echo WAY_BINFMT_MISC=yes; else echo WAY_BINFMT_MISC=no; fi; "
        "printf 'WAY_KEYRING_SHA256=%s\\n' \"$(sha256sum /usr/share/keyrings/debian-archive-keyring.pgp | cut -d' ' -f1)\"; "
        "printf 'WAY_SRC_ACTIVE_COUNT=%s\\n' \"$(grep -hEv '^[[:space:]]*(#|$)' /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null | wc -l)\"; "
        "printf 'WAY_DPKG_COUNT=%s\\n' \"$(dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\n' | wc -l)\"; "
        "printf 'WAY_DPKG_SHA256=%s\\n' \"$(dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\n' | LC_ALL=C sort | sha256sum | cut -d' ' -f1)\"; "
        "printf 'WAY_IP_LINKS=%s\\n' \"$(ip -br link 2>/dev/null | tr '\\n' ';')\"; "
        "printf '%s\\n' 'WAY-PROBE-''END'\n"
    )


def parse_boot2_probe(output: str) -> dict[str, Any]:
    """Parse normalized Boot 2 serial output using complete-line sentinel anchors."""
    norm = normalize_terminal_stream(output)
    m = re.search(r'(?:^|\n)WAY-PROBE-BEGIN\n(.*?)\nWAY-PROBE-END(?:\n|$)', norm, re.S)
    if not m:
        return {}
    obs: dict[str, str] = {}
    for line in m.group(1).splitlines():
        line = line.strip()
        if '=' in line and line.startswith('WAY_'):
            k, v = line.split('=', 1)
            obs[k] = v
    active_raw = obs.get('WAY_SRC_ACTIVE_COUNT', obs.get('WAY_APT_ACTIVE_COUNT', ''))
    return {
        'raw_probe_captured': True,
        'debian_version': obs.get('WAY_DEBIAN_VERSION'),
        'os_pretty_name': obs.get('WAY_OS_PRETTY_NAME'),
        'kernel_release': obs.get('WAY_UNAME_R'),
        'hostname': obs.get('WAY_HOSTNAME'),
        'user_id': obs.get('WAY_ID'),
        'root_source': obs.get('WAY_ROOT_SOURCE'),
        'root_fstype': obs.get('WAY_ROOT_FSTYPE'),
        'python3_version': obs.get('WAY_PYTHON3'),
        'sqv_version': obs.get('WAY_SQV'),
        'systemd_state': obs.get('WAY_SYSTEMD_STATE'),
        'binfmt_misc_mounted': obs.get('WAY_BINFMT_MISC') == 'yes',
        'keyring_sha256': obs.get('WAY_KEYRING_SHA256'),
        'package_sources_active_count': int(active_raw) if active_raw.isdigit() else None,
        'installed_package_count': int(obs['WAY_DPKG_COUNT']) if obs.get('WAY_DPKG_COUNT', '').isdigit() else None,
        'installed_manifest_sha256': obs.get('WAY_DPKG_SHA256'),
        'network_links': obs.get('WAY_IP_LINKS'),
    }


def _run_boot2_normal_check(
    *,
    argv: list[str],
    env: dict[str, str],
    serial_log_path: Path,
    username: str,
    disposable_password: str,
    timeout_seconds: int,
    memory_mib: int,
    cpus: int,
    secret_needles: list[bytes],
    before_launch: Callable[[], None],
    use_systemd_scope: bool = True,
) -> dict[str, Any]:
    """Run Boot 2 normal SeaBIOS/GRUB boot with whole-stream CSI normalization and PAM auth."""
    wrapped = _wrap_systemd_scope(argv, memory_mib=memory_mib, headroom_mib=1024, cpus=cpus) if use_systemd_scope else argv
    started = time.monotonic()
    master_fd, slave_fd = pty.openpty()

    proc = _launch_guest(wrapped, env, master_fd, slave_fd, before_launch)

    probe_cmd = build_boot2_probe_command()
    sudo_poweroff_cmd = b"sudo -k -p 'WAY_SUDO_''PROMPT:' /usr/sbin/poweroff\n"

    login_re = re.compile(r'(?:^|\n)[^\n]*login:\s*$')
    password_re = re.compile(r'(?:^|\n)Password:\s*$')
    shell_prompt_re = re.compile(rf'(?:^|\n){re.escape(username)}@[^\n]*\$\s*$')
    probe_end_line_re = re.compile(r'(?:^|\n)WAY-PROBE-END\n')
    sudo_prompt_re = re.compile(r'(?:^|\n)WAY_SUDO_PROMPT:\s*$')

    state = 'wait_login'
    login_ok = False
    probe_completed = False
    poweroff_sent = False
    timed_out = False
    runner_sent_sigterm = False
    raw_accum = bytearray()
    state_pos = 0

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
                        clean = scrub_bytes(chunk, secret_needles)
                        log_fh.write(clean)
                        log_fh.flush()
                        raw_accum.extend(clean)
                        before_len = len(raw_accum)
                        _trim_raw_buffer_at_newline(raw_accum)
                        if len(raw_accum) < before_len:
                            state_pos = 0

                        norm = normalize_terminal_stream(raw_accum.decode('utf-8', 'replace'))
                        if state_pos > len(norm):
                            state_pos = 0
                        window = norm[state_pos:]

                        if state == 'wait_login' and login_re.search(window):
                            os.write(master_fd, (username + '\n').encode('ascii'))
                            state_pos = len(norm)
                            state = 'wait_password'
                        elif state == 'wait_password' and password_re.search(window):
                            os.write(master_fd, (disposable_password + '\n').encode('utf-8'))
                            state_pos = len(norm)
                            state = 'wait_shell'
                        elif state == 'wait_shell' and shell_prompt_re.search(window):
                            login_ok = True
                            os.write(master_fd, probe_cmd.encode('utf-8'))
                            state_pos = len(norm)
                            state = 'wait_probe_end'
                        elif state == 'wait_probe_end':
                            m_end = probe_end_line_re.search(window)
                            if m_end and shell_prompt_re.search(window[m_end.end():]):
                                probe_completed = True
                                os.write(master_fd, sudo_poweroff_cmd)
                                state_pos = len(norm)
                                state = 'wait_sudo_prompt'
                        elif state == 'wait_sudo_prompt' and sudo_prompt_re.search(window):
                            os.write(master_fd, (disposable_password + '\n').encode('utf-8'))
                            poweroff_sent = True
                            state_pos = len(norm)
                            state = 'wait_exit'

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
                        log_fh.write(scrub_bytes(chunk, secret_needles))
                    break
    finally:
        os.close(master_fd)

    rescrub_file(serial_log_path, secret_needles)
    stderr_bytes = scrub_bytes(proc.stderr.read() if proc.stderr else b'', secret_needles)
    if proc.stderr:
        proc.stderr.close()
    stderr_path = serial_log_path.parent / 'boot2-qemu.stderr'
    stderr_path.write_bytes(stderr_bytes)
    os.chmod(stderr_path, 0o600)

    stderr_text = stderr_bytes.decode('utf-8', 'replace')
    sig_match = _SIGNAL_TERMINATION_RE.search(stderr_text)
    terminated_by_signal = bool(sig_match) or runner_sent_sigterm or (proc.returncode is not None and proc.returncode < 0)
    obs = parse_boot2_probe(serial_log_path.read_text(encoding='utf-8', errors='replace'))

    return {
        'qemu_argv': argv,
        'qemu_exit': proc.returncode,
        'timed_out': timed_out,
        'terminated_by_signal': terminated_by_signal,
        'signal_notice': sig_match.group(0) if sig_match else None,
        'duration_seconds': round(time.monotonic() - started, 2),
        'serial_log_bytes': serial_log_path.stat().st_size,
        'final_state': state,
        'ordinary_login_succeeded': login_ok,
        'probe_completed': probe_completed,
        'poweroff_command_sent': poweroff_sent,
        'clean_poweroff_succeeded': (
            poweroff_sent and proc.returncode == 0 and not timed_out and not terminated_by_signal
        ),
        'guest_observations': obs,
    }


def validate_install_results(
    *,
    b1_res: dict[str, Any],
    b2_res: dict[str, Any],
    stopped_res: dict[str, Any],
    expected_point_version: str,
    expected_kernel_release: str,
    expected_keyring_sha256: str,
    expected_iso_sha256: str,
    iso_sha256_after: str | None,
    secret_leaks: list[str],
    qcow2_plaintext_leaked: bool = False,
) -> list[str]:
    """Cross-check Boot 1, Boot 2, stopped-disk readback, post-run ISO, and secret hygiene."""
    errors: list[str] = []
    if iso_sha256_after != expected_iso_sha256:
        errors.append('post-run ISO SHA-256 reverification failed')
    if secret_leaks:
        errors.append(f'disposable secret or crypt hash persisted in log/diagnostic files: {secret_leaks}')
    if qcow2_plaintext_leaked:
        errors.append('disposable plaintext secret persisted in staged qcow2 disk image')
    pt_scan = stopped_res.get('plaintext_secret_scan') or {}
    if pt_scan.get('plaintext_secret_found') is True:
        errors.append('disposable plaintext secret persisted in stopped raw disk stream')

    # Boot 1 checks
    if b1_res.get('clean_guest_poweroff') is not True:
        errors.append(f'Boot 1 did not achieve clean guest poweroff: exit={b1_res.get("qemu_exit")}')
    b1_argv = b1_res.get('qemu_argv') or []
    if '-nic' not in b1_argv or 'none' not in b1_argv or '-no-reboot' not in b1_argv:
        errors.append('Boot 1 argv missing -nic none or -no-reboot')

    # Boot 2 checks
    if b2_res.get('ordinary_login_succeeded') is not True:
        errors.append('Boot 2 ordinary user login did not succeed')
    if b2_res.get('clean_poweroff_succeeded') is not True:
        errors.append('Boot 2 clean poweroff did not succeed')
    b2_argv = b2_res.get('qemu_argv') or []
    if '-nic' not in b2_argv or 'none' not in b2_argv or '-kernel' in b2_argv or '-initrd' in b2_argv:
        errors.append('Boot 2 must boot offline via installed GRUB without -kernel/-initrd')

    obs = b2_res.get('guest_observations') or {}
    if obs.get('debian_version') != expected_point_version:
        errors.append(f'Boot 2 debian_version {obs.get("debian_version")!r} != {expected_point_version!r}')
    if obs.get('root_source') != '/dev/vda1':
        errors.append(f'Boot 2 root_source {obs.get("root_source")!r} != /dev/vda1')
    if obs.get('kernel_release') != expected_kernel_release:
        errors.append(f'Boot 2 kernel_release {obs.get("kernel_release")!r} != {expected_kernel_release!r}')
    if obs.get('keyring_sha256') != expected_keyring_sha256:
        errors.append('Boot 2 debian-archive-keyring.pgp sha256 mismatch')
    if obs.get('binfmt_misc_mounted') is not True:
        errors.append('Boot 2 /proc/sys/fs/binfmt_misc not mounted')
    if obs.get('package_sources_active_count') != 0:
        errors.append(f'Boot 2 active package sources count {obs.get("package_sources_active_count")!r} != 0')

    # Stopped-disk checks + Boot 2 cross-check
    if stopped_res.get('ok') is not True:
        errors.append(f'stopped-disk readback failed: {stopped_res.get("errors")}')
    if stopped_res.get('shadow_read_performed') is not False:
        errors.append('stopped-disk shadow_read_performed must be false')
    sr_pkgs = stopped_res.get('packages') or {}
    if obs.get('installed_package_count') != sr_pkgs.get('installed_count'):
        errors.append(
            f'Boot 2 installed_package_count ({obs.get("installed_package_count")}) '
            f'!= stopped-disk ({sr_pkgs.get("installed_count")})'
        )
    if obs.get('installed_manifest_sha256') != sr_pkgs.get('manifest_sha256'):
        errors.append('Boot 2 installed_manifest_sha256 disagrees with stopped-disk readback')

    return errors


def _ingest_iso_for_pin(
    *,
    iso_path: Path | None,
    iso_fd_arg: int | None,
    pin: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    art = pin['artifact']
    if iso_path is not None and iso_fd_arg is not None:
        raise Refusal('iso_ingest', 'provide either --iso or --iso-fd, not both')
    if iso_path is not None:
        return iso_mod.ingest_local_iso_to_sealed_memfd(
            iso_path,
            expected_sha512=art['sha512'],
            expected_sha256=art.get('sha256'),
            expected_size=art.get('size_bytes'),
            expected_volume_id=art.get('iso_volume_id'),
        )
    if iso_fd_arg is not None:
        return iso_mod.verify_inherited_iso_memfd(
            iso_fd_arg,
            expected_sha512=art['sha512'],
            expected_sha256=art.get('sha256'),
            expected_size=art.get('size_bytes'),
            expected_volume_id=art.get('iso_volume_id'),
        )
    raise Refusal('iso_ingest', 'either --iso or --iso-fd is required')


def cmd_preflight(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else _REPO_ROOT
    pin_path = Path(args.pin) if args.pin else (repo_root / DEFAULT_PIN_REL)
    preseed_path = Path(args.preseed) if args.preseed else (repo_root / DEFAULT_PRESEED_REL)
    qsys_bin, qimg_bin = resolve_tool_bins(repo_root, qemu_system=args.qemu_system, qemu_img=args.qemu_img)

    pin, pin_sha256 = load_verified_pin(repo_root, pin_path)
    archive_policy = iso_mod.load_archive_policy(
        repo_root, image_env=args.image_env, archive_pins=args.archive_pins
    )
    preseed_report = preseed_mod.validate_preseed_template(preseed_path)

    blockers: list[str] = []
    if not preseed_report['ok']:
        blockers.append('preseed template hygiene or cdebconf 0.280 lint failed')

    for label, p in (('qemu_system', qsys_bin), ('qemu_img', qimg_bin)):
        if not p.is_file() or not os.access(str(p), os.X_OK):
            blockers.append(f'tool binary missing or non-executable: {label} ({p})')

    receipt_info: dict[str, Any] | None = None
    iso_summary: dict[str, Any] | None = None
    with tempfile.TemporaryDirectory(prefix='way-signed-preflight-') as td:
        work_dir = Path(td)
        os.chmod(work_dir, 0o700)
        receipt, receipt_sha256 = obtain_verified_media_receipt(
            args,
            repo_root=repo_root,
            pin=pin,
            pin_sha256=pin_sha256,
            pin_path=pin_path,
            work_dir=work_dir,
            required=False,
        )
        if receipt is not None:
            receipt_info = {
                'verified': True,
                'receipt_sha256': receipt_sha256,
                'mode': receipt['mode'],
                'archive_trust_chain_verified': bool(
                    (receipt.get('provenance_claims') or {}).get('archive_trust_chain_verified')
                ),
            }

        if args.iso is not None or args.iso_fd is not None:
            iso_fd = -1
            try:
                iso_fd, ingest_meta = _ingest_iso_for_pin(
                    iso_path=args.iso, iso_fd_arg=args.iso_fd, pin=pin
                )
                iso_prov = iso_mod.inspect_verified_iso_fd(
                    iso_fd,
                    pin=pin,
                    repo_root=repo_root,
                    archive_policy=archive_policy,
                    verify_all_main_debs=not args.closure_debs_only,
                    archive_installer_sha256sums=args.archive_installer_sha256sums,
                    tmp_dir=work_dir,
                )
                iso_prov.pop('main_packages_index', None)
                iso_summary = {'ingest': ingest_meta, 'provenance': iso_prov}
            finally:
                if iso_fd >= 0:
                    os.close(iso_fd)

    target_dir = Path(args.target_dir) if args.target_dir else repo_root
    host_res = measure_host_resources(
        target_dir, max_disk_percent=args.max_disk_percent, min_mem_gib=args.min_mem_gib
    )
    if not args.offline_only:
        if not host_res['kvm_device_writable']:
            blockers.append('/dev/kvm is not readable/writable')
        if not host_res['disk_admitted']:
            blockers.append(
                f'disk usage {host_res["used_percent"]:.3f}% exceeds ceiling {args.max_disk_percent:.1f}%'
            )
        if not host_res['min_memory_ok']:
            blockers.append(
                f'MemAvailable {host_res["available_memory_gib"]:.2f} GiB < {args.min_mem_gib:.2f} GiB'
            )

    out = {
        'schema_version': SCHEMA_VERSION,
        'tool': 'install-debian-builder',
        'subcommand': 'preflight',
        'verdict': 'PASS' if not blockers else 'FAIL',
        'guests_launched': 0,
        'pin_sha256': pin_sha256,
        'release': pin['release'],
        'archive_policy': archive_policy,
        'preseed': preseed_report,
        'media_verification': receipt_info or {'verified': False, 'reason': 'not requested in preflight'},
        'iso_inspection': iso_summary or {'checked': False},
        'host_resources': host_res,
        'offline_only': bool(args.offline_only),
        'blockers': blockers,
    }
    if args.json_out is not None:
        write_json_atomic(args.json_out, out, mode=0o644)
    print(
        f'install-debian-builder: preflight {out["verdict"]} '
        f'release={pin["release"]["version"]} preseed_entries={preseed_report["cdebconf_lint"]["entry_count"]} '
        f'blockers={len(blockers)}'
    )
    if blockers:
        for b in blockers:
            print(f'install-debian-builder: BLOCKER: {b}', file=sys.stderr)
        return 1
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else _REPO_ROOT
    pin_path = Path(args.pin) if args.pin else (repo_root / DEFAULT_PIN_REL)
    preseed_path = Path(args.preseed) if args.preseed else (repo_root / DEFAULT_PRESEED_REL)
    output_path = Path(args.output)
    _require(DISK_SIZE_RE.fullmatch(args.disk_size) is not None, 'args', f'invalid --disk-size: {args.disk_size!r}')
    _require(output_path.name.endswith('.qcow2'), 'output', f'--output must end with .qcow2: {output_path}')

    record_path = output_path.with_name(output_path.name + '.record')
    pkg_tsv_path = output_path.with_name(output_path.name + '.installed-packages.tsv')
    proof_path = output_path.with_name(output_path.name + '.proof.json')
    output_targets = (output_path, record_path, pkg_tsv_path, proof_path)
    _require_outputs_absent(output_targets)

    pin, pin_sha256 = load_verified_pin(repo_root, pin_path)
    archive_policy = iso_mod.load_archive_policy(
        repo_root, image_env=args.image_env, archive_pins=args.archive_pins
    )
    preseed_report = preseed_mod.validate_preseed_template(preseed_path)
    _require(preseed_report['ok'], 'preseed', 'preseed template hygiene or cdebconf 0.280 lint failed')

    qsys_bin, qimg_bin = resolve_tool_bins(repo_root, qemu_system=args.qemu_system, qemu_img=args.qemu_img)
    for label, p in (('qemu_system', qsys_bin), ('qemu_img', qimg_bin)):
        _require(p.is_file() and os.access(str(p), os.X_OK), 'toolroot', f'{label} missing or not executable: {p}')

    output_path.parent.mkdir(parents=True, exist_ok=True)
    work_parent = Path(args.work_dir) if args.work_dir else output_path.parent
    work_parent.mkdir(parents=True, exist_ok=True)
    # Final publication uses atomic no-clobber links, which require a single filesystem.
    _require(work_parent.stat().st_dev == output_path.parent.stat().st_dev,
             'output', 'work and output directories must share a filesystem')
    root = admission.shared_root(repo_root, args.resource_root)
    shared_lock = root / 'local/locks/lane-heavy.lock'
    extra_lock = Path(args.lock_file).absolute() if args.lock_file else None
    run_id = f'signed-install-{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}-{os.getpid()}'
    starts = {}

    def check_start(phase, *, require_space=True):
        samples = []
        for volume in (root, work_parent) if root.stat().st_dev != work_parent.stat().st_dev else (root,):
            sample = measure_host_resources(volume, max_disk_percent=args.max_disk_percent,
                                            min_mem_gib=args.min_mem_gib)
            _require(sample['kvm_device_writable'], 'admission', '/dev/kvm is not readable/writable')
            _require(sample['min_memory_ok'], 'admission', f'{phase}: insufficient available memory')
            if require_space:
                _require(sample['disk_admitted'], 'admission', f'{phase}: physical VM start ceiling reached')
            samples.append(sample)
        starts[phase] = samples

    # Descendants of one external flock can legitimately reuse it. Serialize sibling
    # installer processes too, even when they target different output directories.
    installer_lock = shared_lock.with_name('signed-installer.lock')
    with (admission.heavy_lane(root, args.held_lock_fd) as lock_fd,
          _exclusive_lock(installer_lock),
          _exclusive_lock(extra_lock) if extra_lock and extra_lock not in (shared_lock, installer_lock) else nullcontext()):
        # A competing run may have published while this caller was validating its inputs.
        _require_outputs_absent(output_targets)
        check_start('before_reclaim', require_space=False)
        prepared = admission.prepare(root, work_parent, args.disk_size, args.max_disk_percent, lock_fd)
        check_start('before_staging')
        with tempfile.TemporaryDirectory(prefix=f'.{run_id}-', dir=str(work_parent)) as td:
            run_dir = Path(td)
            os.chmod(run_dir, 0o700)
            tmp_dir = run_dir / 'tmp'
            tmp_dir.mkdir(mode=0o700)
            env = build_toolroot_env(repo_root, tmp_dir, toolroot=args.toolroot)

            verify_receipt, verify_receipt_sha256 = obtain_verified_media_receipt(
                args,
                repo_root=repo_root,
                pin=pin,
                pin_sha256=pin_sha256,
                pin_path=pin_path,
                work_dir=run_dir,
                required=True,
            )
            assert verify_receipt is not None and verify_receipt_sha256 is not None

            iso_fd = -1
            vmlinuz_fd = -1
            initrd_fd = -1
            disk_memfd = -1
            iso_sha256_after: str | None = None
            iso_size = 0
            b1_res: dict[str, Any] = {}
            b2_res: dict[str, Any] = {}
            stopped_res: dict[str, Any] = {}
            top_errors: list[str] = []

            disposable_pw = preseed_mod.generate_disposable_password()
            disposable_crypt = preseed_mod.sha512_crypt(disposable_pw)
            plaintext_needles = [disposable_pw.encode('utf-8')]
            secret_needles = [disposable_pw.encode('utf-8'), disposable_crypt.encode('utf-8')]
            chain_info: dict[str, Any] = {}
            disk_sha256 = ''
            disk_sha512 = ''
            disk_bytes = 0
            staged_qcow2_plaintext_leaked = False
            qcow2_plaintext_scan_performed = False

            rel = pin['release']
            point_version = '.'.join(rel['version'].split('.')[:2])
            staged_qcow2 = run_dir / f'{output_path.name}.staging'

            try:
                iso_fd, ingest_meta = _ingest_iso_for_pin(
                    iso_path=args.iso, iso_fd_arg=args.iso_fd, pin=pin
                )
                iso_size = ingest_meta['bytes']
                s4 = verify_receipt['stages']['iso_bytes_validation']
                _require(ingest_meta['sha512'] == s4['sha512'], 'iso_ingest', 'ISO SHA-512 disagrees with verify receipt')
                _require(ingest_meta['sha256'] == s4['sha256'], 'iso_ingest', 'ISO SHA-256 disagrees with verify receipt')
                _require(ingest_meta['bytes'] == s4['size_bytes'], 'iso_ingest', 'ISO byte size disagrees with verify receipt')

                iso_prov = iso_mod.inspect_verified_iso_fd(
                    iso_fd,
                    pin=pin,
                    repo_root=repo_root,
                    archive_policy=archive_policy,
                    verify_all_main_debs=not args.closure_debs_only,
                    archive_installer_sha256sums=args.archive_installer_sha256sums,
                    tmp_dir=tmp_dir,
                )
                iso_main_pkgs = iso_prov.pop('main_packages_index')
                inst_media = iso_prov['installer_media']
                pkg_prov = iso_prov['package_provenance']

                vmlinuz_fd, initrd_fd, _boot_meta = iso_mod.build_installer_boot_memfds(
                    iso_fd,
                    disposable_crypt,
                    expected_vmlinuz_sha256=inst_media['vmlinuz_sha256'],
                    expected_initrd_sha256=inst_media['initrd_sha256'],
                    template_path=preseed_path,
                    arch=rel['architecture'],
                )

                if args.stage_in_memory:
                    disk_memfd = os.memfd_create(f'way-signed-target-{os.getpid()}', os.MFD_CLOEXEC)
                    disk_target = f'/proc/{os.getpid()}/fd/{disk_memfd}'
                else:
                    disk_target = str(staged_qcow2)

                proc_create = subprocess.run(
                    [str(qimg_bin), 'create', '-q', '-f', 'qcow2', disk_target, args.disk_size],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                _require(
                    proc_create.returncode == 0,
                    'disk_create',
                    f'qemu-img create failed: {proc_create.stderr.strip()}',
                )
                if not args.stage_in_memory:
                    os.chmod(staged_qcow2, 0o600)

                b1_argv = build_boot1_installer_argv(
                    qemu_bin=qsys_bin,
                    vmlinuz_path=f'/proc/{os.getpid()}/fd/{vmlinuz_fd}',
                    initrd_path=f'/proc/{os.getpid()}/fd/{initrd_fd}',
                    iso_path=f'/proc/{os.getpid()}/fd/{iso_fd}',
                    target_qcow2_path=disk_target,
                    memory_mib=args.memory_mib,
                    cpus=args.cpus,
                    hostname=args.hostname,
                )
                b1_res = _run_boot1_installer(
                    before_launch=lambda: check_start('boot1'),
                    argv=b1_argv,
                    env=env,
                    serial_log_path=run_dir / 'boot1-installer-serial.log',
                    timeout_seconds=args.install_timeout,
                    memory_mib=args.memory_mib,
                    cpus=args.cpus,
                    secret_needles=secret_needles,
                    use_systemd_scope=not args.no_systemd_scope,
                )

                os.close(vmlinuz_fd)
                vmlinuz_fd = -1
                os.close(initrd_fd)
                initrd_fd = -1

                _require(
                    b1_res.get('clean_guest_poweroff') is True,
                    'boot1_installer',
                    f'Boot 1 installer did not complete with genuine guest poweroff '
                    f'(exit={b1_res.get("qemu_exit")}, signal={b1_res.get("terminated_by_signal")}, '
                    f'stall={b1_res.get("stall_detected")})',
                )

                b2_argv = build_boot2_normal_argv(
                    qemu_bin=qsys_bin,
                    target_qcow2_path=disk_target,
                    memory_mib=args.memory_mib,
                    cpus=args.cpus,
                )
                b2_res = _run_boot2_normal_check(
                    before_launch=lambda: check_start('boot2'),
                    argv=b2_argv,
                    env=env,
                    serial_log_path=run_dir / 'boot2-normal-serial.log',
                    username=args.user,
                    disposable_password=disposable_pw,
                    timeout_seconds=args.boot_timeout,
                    memory_mib=args.memory_mib,
                    cpus=args.cpus,
                    secret_needles=secret_needles,
                    use_systemd_scope=not args.no_systemd_scope,
                )

                stopped_res = rb_mod.inspect_stopped_builder_qcow2_in_memory(
                    disk_target,
                    iso_main_packages=iso_main_pkgs,
                    archive_policy=archive_policy,
                    repo_root=repo_root,
                    qemu_img_bin=qimg_bin,
                    env=env,
                    expected_debian_point_version=point_version,
                    expected_major=rel['major'],
                    expected_codename=rel['codename'],
                    expected_arch=rel['architecture'],
                    expected_kernel_package=pkg_prov['installed_kernel_package'],
                    expected_kernel_release=pkg_prov['installed_kernel_release'],
                    expected_vmlinuz_sha256=pkg_prov['installed_kernel_vmlinuz_sha256'],
                    expected_vmlinuz_md5=pkg_prov['installed_kernel_vmlinuz_md5'],
                    expected_keyring_pgp_sha256=pkg_prov['debian_archive_keyring_pgp_sha256'],
                    expected_user=args.user,
                    expected_hostname=args.hostname,
                    tmp_dir=tmp_dir,
                    forbidden_plaintext_needles=plaintext_needles,
                    installer_log_secret_needles=secret_needles,
                )
                manifest_text = (stopped_res.get('packages') or {}).pop('installed_manifest_text', '')

                if args.stage_in_memory:
                    memfd_plaintext_leaked = rb_mod.scan_fd_for_needles(
                        disk_memfd,
                        plaintext_needles,
                        regex=None,
                        skip_holes=True,
                    )
                    staged_qcow2_plaintext_leaked = memfd_plaintext_leaked
                    qcow2_plaintext_scan_performed = True
                    if stopped_res.get('ok') is True and not memfd_plaintext_leaked:
                        os.lseek(disk_memfd, 0, os.SEEK_SET)
                        dst_fd = os.open(
                            str(staged_qcow2),
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                            0o600,
                        )
                        try:
                            while True:
                                chunk = os.read(disk_memfd, 4 * 1024 * 1024)
                                if not chunk:
                                    break
                                view = memoryview(chunk)
                                while view:
                                    written = os.write(dst_fd, view)
                                    view = view[written:]
                            os.fsync(dst_fd)
                            os.fchmod(dst_fd, 0o400)
                        finally:
                            os.close(dst_fd)
                else:
                    _fsync_file(staged_qcow2)
                    os.chmod(staged_qcow2, 0o400)

                if staged_qcow2.is_file():
                    chain_info = rb_mod.verify_standalone_qcow2(staged_qcow2, qemu_img_bin=qimg_bin, env=env)
                    disk_sha256, disk_sha512, disk_bytes = iso_mod.sha256_and_sha512_file(staged_qcow2)
                    staged_qcow2_plaintext_leaked = (
                        staged_qcow2_plaintext_leaked
                        or scan_file_for_secrets(
                            staged_qcow2,
                            plaintext_needles,
                            include_crypt_hash_regex=False,
                        )
                    )
                    qcow2_plaintext_scan_performed = True
            finally:
                if iso_fd >= 0 and iso_size > 0:
                    try:
                        iso_sha256_after = iso_mod.hash_iso_fd_sha256(iso_fd, iso_size)
                    except Exception as exc:
                        top_errors.append(f'post-run ISO sha256 reverification error: {exc}')
                        iso_sha256_after = None
                for fd in (disk_memfd, initrd_fd, vmlinuz_fd, iso_fd):
                    if fd >= 0:
                        os.close(fd)

            # Audit all diagnostic logs and temporary artifacts for plaintext secrets or crypt hashes,
            # excluding only the private guest qcow2 whose /etc/shadow necessarily holds the guest's
            # own password verifier (and which is separately scanned for disposable plaintext above).
            leaks = scan_dir_for_secrets(run_dir, secret_needles, exclude_paths={staged_qcow2})
            val_errors = validate_install_results(
                b1_res=b1_res,
                b2_res=b2_res,
                stopped_res=stopped_res,
                expected_point_version=point_version,
                expected_kernel_release=pkg_prov['installed_kernel_release'],
                expected_keyring_sha256=pkg_prov['debian_archive_keyring_pgp_sha256'],
                expected_iso_sha256=ingest_meta['sha256'],
                iso_sha256_after=iso_sha256_after,
                secret_leaks=leaks,
                qcow2_plaintext_leaked=staged_qcow2_plaintext_leaked,
            )
            val_errors.extend(top_errors)
            _require(not val_errors, 'validation', '; '.join(val_errors))
            _require(staged_qcow2.is_file() and 'virtual-size' in chain_info, 'validation', 'staged qcow2 missing')

            raw_pt_scan = stopped_res.get('plaintext_secret_scan') or {}
            raw_pt_leaked = bool(raw_pt_scan.get('plaintext_secret_found'))

            record = rb_mod.build_pristine_record(
                filename=output_path.name,
                disk_bytes=disk_bytes,
                virtual_size=int(chain_info['virtual-size']),
                disk_sha256=disk_sha256,
                disk_sha512=disk_sha512,
                iso_sha256=ingest_meta['sha256'],
                iso_sha512=ingest_meta['sha512'],
                preseed_template_sha256=preseed_report['template_sha256'],
                root_partuuid=stopped_res['gpt']['root_part_guid'],
                vmlinuz_sha256=stopped_res['kernel']['vmlinuz_sha256'],
                installed_manifest_sha256=stopped_res['packages']['manifest_sha256'],
                installed_package_count=stopped_res['packages']['installed_count'],
                run_id=run_id,
                verify_receipt_sha256=verify_receipt_sha256,
            )

            proof = {
                'schema_version': SCHEMA_VERSION,
                'tool': 'install-debian-builder',
                'subcommand': 'install',
                'verdict': 'PASS',
                'run_id': run_id,
                'recorded_at_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                'pin_sha256': pin_sha256,
                'verify_receipt_sha256': verify_receipt_sha256,
                'archive_policy': {
                    'image_env_sha256': archive_policy['image_env_sha256'],
                    'archive_pins_sha256': archive_policy['archive_pins_sha256'],
                    'snapshot': archive_policy['snapshot'],
                    'archive_key_fingerprint': archive_policy['archive_key_fingerprint'],
                    'archive_security_key_fingerprint': archive_policy['archive_security_key_fingerprint'],
                },
                'iso_provenance': {
                    'mode': ingest_meta['mode'],
                    'bytes': ingest_meta['bytes'],
                    'sha256': ingest_meta['sha256'],
                    'sha256_after': iso_sha256_after,
                    'sha512': ingest_meta['sha512'],
                    'iso_modified': False,
                    'preseed_template_sha256': preseed_report['template_sha256'],
                    'cdebconf_lint_ok': True,
                    'installer_media': inst_media,
                    'package_provenance': pkg_prov,
                },
                'storage_admission': {'preparation': prepared, 'samples': starts},
                'boot1_installer': b1_res,
                'boot2_normal_boot': b2_res,
                'stopped_disk_readback': stopped_res,
                'pristine_record': record,
                'secret_hygiene': {
                    'disposable_credentials_in_memory_only': True,
                    'shadow_never_read': True,
                    'secret_leak_files': leaks,
                    'secret_absent_from_all_persisted_files': (
                        not leaks and not raw_pt_leaked and not staged_qcow2_plaintext_leaked
                    ),
                    'log_and_sidecar_secret_or_hash_leaks': leaks,
                    'raw_disk_plaintext_secret_scan_performed': bool(raw_pt_scan.get('performed')),
                    'raw_disk_plaintext_secret_found': raw_pt_leaked,
                    'qcow2_plaintext_secret_scan_performed': qcow2_plaintext_scan_performed,
                    'qcow2_plaintext_secret_found': staged_qcow2_plaintext_leaked,
                    'guest_shadow_verifier_isolated_to_owner_only_disk': True,
                    'disk_file_mode': '0400',
                },
                'provenance_claims': {
                    'signed_media_verified': True,
                    'iso_bytes_verified': True,
                    'archive_trust_chain_verified': bool(
                        (verify_receipt.get('provenance_claims') or {}).get('archive_trust_chain_verified')
                    ),
                    'offline_installer_completed': True,
                    'normal_grub_boot_verified': True,
                    'stopped_disk_readback_verified': True,
                    'all_installed_packages_pinned_to_iso_main': True,
                    'builder_root_installed_and_verified': True,
                    'builder_layer_prepared': False,
                    'waylinux_product_image_built': False,
                },
            }

            # Stage all sidecars privately in run_dir, scan them for secrets/hashes, and publish
            # atomically without clobbering preexisting paths (product output followed by sidecars).
            staged_tsv = run_dir / f'{pkg_tsv_path.name}.staging'
            staged_record = run_dir / f'{record_path.name}.staging'
            staged_proof = run_dir / f'{proof_path.name}.staging'
            _stage_text_file(staged_tsv, manifest_text, mode=0o444)
            _stage_text_file(staged_record, json.dumps(record, indent=2, sort_keys=True) + '\n', mode=0o444)
            _stage_text_file(staged_proof, json.dumps(proof, indent=2, sort_keys=True) + '\n', mode=0o444)

            sidecar_leaks = [
                p.name for p in (staged_tsv, staged_record, staged_proof)
                if scan_file_for_secrets(p, secret_needles, include_crypt_hash_regex=True)
            ]
            _require(
                not sidecar_leaks,
                'validation',
                f'disposable secret or crypt hash persisted in staged sidecars: {sidecar_leaks}',
            )

            _require_outputs_absent(output_targets)
            os.chmod(staged_qcow2, 0o400)
            _publish_artifacts_no_clobber([
                (staged_qcow2, output_path),
                (staged_tsv, pkg_tsv_path),
                (staged_record, record_path),
                (staged_proof, proof_path),
            ])

    print(
        f'install-debian-builder: PASS output={output_path.name} '
        f'sha256={record["sha256"][:16]} packages={record["installed_package_count"]} '
        f'root_partuuid={record["root_partuuid"]}'
    )
    return 0


def cmd_verify_disk(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else _REPO_ROOT
    pin_path = Path(args.pin) if args.pin else (repo_root / DEFAULT_PIN_REL)
    disk_path = Path(args.disk)
    _qsys_bin, qimg_bin = resolve_tool_bins(repo_root, qemu_img=args.qemu_img)
    _require(qimg_bin.is_file() and os.access(str(qimg_bin), os.X_OK), 'toolroot', f'qemu-img missing: {qimg_bin}')
    source_count = sum(x is not None for x in (args.iso, args.iso_fd, args.iso_packages_tsv))
    _require(
        source_count == 1,
        'args',
        'verify-disk requires exactly one of --iso, --iso-fd, or --iso-packages-tsv',
    )

    pin, pin_sha256 = load_verified_pin(repo_root, pin_path)
    archive_policy = iso_mod.load_archive_policy(
        repo_root, image_env=args.image_env, archive_pins=args.archive_pins
    )
    rel = pin['release']
    point_version = '.'.join(rel['version'].split('.')[:2])

    record_path: Path | None = None
    if not args.no_record:
        if args.record is not None:
            record_path = Path(args.record)
            _require(
                record_path.is_file() and not record_path.is_symlink(),
                'record',
                f'pristine record missing or not a regular file: {record_path}',
            )
        else:
            default_rec = disk_path.with_name(disk_path.name + '.record')
            if default_rec.exists() or default_rec.is_symlink():
                record_path = default_rec

    with tempfile.TemporaryDirectory(prefix='way-signed-verify-disk-') as td:
        work_dir = Path(td)
        os.chmod(work_dir, 0o700)
        env = build_toolroot_env(repo_root, work_dir, toolroot=args.toolroot)

        verify_receipt, verify_receipt_sha256 = obtain_verified_media_receipt(
            args,
            repo_root=repo_root,
            pin=pin,
            pin_sha256=pin_sha256,
            pin_path=pin_path,
            work_dir=work_dir,
            required=False,
        )

        derived_from_iso = args.iso is not None or args.iso_fd is not None
        unauthenticated_reasons: list[str] = []
        if not derived_from_iso:
            unauthenticated_reasons.append('unauthenticated_package_table_tsv')
        if verify_receipt is None:
            unauthenticated_reasons.append('missing_media_signature_verification')
        if record_path is None:
            unauthenticated_reasons.append('missing_pristine_record')

        if unauthenticated_reasons and not args.allow_unauthenticated_diagnostic:
            raise Refusal(
                'verification_trust',
                'authenticated release-eligible verify-disk requires --iso/--iso-fd, '
                'media verification (--verify-receipt or --keyring/--checksums/--signature), '
                'and a verified .qcow2.record; missing/unauthenticated: '
                f'{", ".join(unauthenticated_reasons)} '
                '(pass --allow-unauthenticated-diagnostic for a non-release diagnostic check)',
            )

        expected_kpkg = None
        expected_krel = None
        expected_vmlinuz_sha256 = None
        expected_vmlinuz_md5 = None
        expected_keyring_sha256 = None
        package_source_info: dict[str, Any] = {}

        if derived_from_iso:
            iso_fd = -1
            try:
                iso_fd, ingest_meta = _ingest_iso_for_pin(
                    iso_path=args.iso, iso_fd_arg=args.iso_fd, pin=pin
                )
                if verify_receipt is not None:
                    s4 = verify_receipt['stages']['iso_bytes_validation']
                    _require(ingest_meta['sha512'] == s4['sha512'], 'iso_ingest', 'ISO SHA-512 disagrees with verify receipt')
                    _require(ingest_meta['sha256'] == s4['sha256'], 'iso_ingest', 'ISO SHA-256 disagrees with verify receipt')
                    _require(ingest_meta['bytes'] == s4['size_bytes'], 'iso_ingest', 'ISO byte size disagrees with verify receipt')
                iso_prov = iso_mod.inspect_verified_iso_fd(
                    iso_fd,
                    pin=pin,
                    repo_root=repo_root,
                    archive_policy=archive_policy,
                    verify_all_main_debs=not args.closure_debs_only,
                    archive_installer_sha256sums=args.archive_installer_sha256sums,
                    tmp_dir=work_dir,
                )
                iso_main_pkgs = iso_prov.pop('main_packages_index')
                pkg_prov = iso_prov['package_provenance']
                expected_kpkg = pkg_prov['installed_kernel_package']
                expected_krel = pkg_prov['installed_kernel_release']
                expected_vmlinuz_sha256 = pkg_prov['installed_kernel_vmlinuz_sha256']
                expected_vmlinuz_md5 = pkg_prov['installed_kernel_vmlinuz_md5']
                expected_keyring_sha256 = pkg_prov['debian_archive_keyring_pgp_sha256']
                package_source_info = {
                    'kind': 'verified-iso',
                    'ingest_mode': ingest_meta['mode'],
                    'authenticated_from_iso': True,
                    'iso_sha256': ingest_meta['sha256'],
                    'iso_sha512': ingest_meta['sha512'],
                    'main_package_count': len(iso_main_pkgs),
                    'table_sha256': pkg_prov['main_packages_tsv_sha256'],
                    'archive_installer_crosscheck': iso_prov['installer_media']['archive_installer_crosscheck'],
                }
            finally:
                if iso_fd >= 0:
                    os.close(iso_fd)
        else:
            iso_main_pkgs, tsv_sha256 = iso_mod.load_iso_main_packages_tsv(args.iso_packages_tsv)
            package_source_info = {
                'kind': 'iso-main-packages-tsv',
                'authenticated_from_iso': False,
                'tsv_sha256': tsv_sha256,
                'main_package_count': len(iso_main_pkgs),
            }

        chain_info = rb_mod.verify_standalone_qcow2(disk_path, qemu_img_bin=qimg_bin, env=env)
        disk_sha256, disk_sha512, disk_bytes = iso_mod.sha256_and_sha512_file(disk_path)

        stopped_res = rb_mod.inspect_stopped_builder_qcow2_in_memory(
            disk_path,
            iso_main_packages=iso_main_pkgs,
            archive_policy=archive_policy,
            repo_root=repo_root,
            qemu_img_bin=qimg_bin,
            env=env,
            expected_debian_point_version=point_version,
            expected_major=rel['major'],
            expected_codename=rel['codename'],
            expected_arch=rel['architecture'],
            expected_kernel_package=expected_kpkg,
            expected_kernel_release=expected_krel,
            expected_vmlinuz_sha256=expected_vmlinuz_sha256,
            expected_vmlinuz_md5=expected_vmlinuz_md5,
            expected_keyring_pgp_sha256=expected_keyring_sha256,
            expected_user=args.user,
            expected_hostname=args.hostname,
            tmp_dir=work_dir,
        )
        stopped_res['packages'].pop('installed_manifest_text', None)

        errors: list[str] = list(stopped_res.get('errors') or [])
        record_checked = False
        record_obj: dict[str, Any] | None = None
        if record_path is not None:
            record_obj, rec_errors = rb_mod.validate_pristine_record(
                record_path,
                disk_path=disk_path,
                disk_bytes=disk_bytes,
                virtual_size=int(chain_info['virtual-size']),
                disk_sha256=disk_sha256,
                disk_sha512=disk_sha512,
                pin=pin,
                stopped_readback=stopped_res,
                expected_verify_receipt_sha256=verify_receipt_sha256,
            )
            errors.extend(rec_errors)
            record_checked = True

    authenticated_route = not unauthenticated_reasons
    checks_ok = not errors and stopped_res.get('ok') is True
    if not checks_ok:
        verdict = 'FAIL'
    elif authenticated_route:
        verdict = 'PASS'
    else:
        verdict = 'DIAGNOSTIC_PASS'
    verification_tier = (
        'authenticated-release-eligible' if authenticated_route else 'unauthenticated-diagnostic'
    )
    report = {
        'schema_version': SCHEMA_VERSION,
        'tool': 'install-debian-builder',
        'subcommand': 'verify-disk',
        'verdict': verdict,
        'verification_tier': verification_tier,
        'unauthenticated_reasons': unauthenticated_reasons,
        'guests_launched': 0,
        'pin_sha256': pin_sha256,
        'verify_receipt_sha256': verify_receipt_sha256,
        'package_source': package_source_info,
        'disk': {
            'filename': disk_path.name,
            'bytes': disk_bytes,
            'virtual_size': int(chain_info['virtual-size']),
            'backing_chain_length': 1,
            'sha256': disk_sha256,
            'sha512': disk_sha512,
        },
        'record_checked': record_checked,
        'record': record_obj,
        'stopped_disk_readback': stopped_res,
        'errors': errors,
        'provenance_claims': {
            'authenticated_origin_verified': authenticated_route and checks_ok,
            'release_eligible': authenticated_route and checks_ok,
            'signed_media_receipt_verified': verify_receipt is not None,
            'package_table_derived_from_authenticated_iso': derived_from_iso,
            'kernel_and_keyring_pinned_to_authenticated_iso': derived_from_iso,
            'record_verified': record_checked and checks_ok,
            'stopped_disk_readback_verified': checks_ok,
            'all_installed_packages_pinned_to_iso_main': bool(
                derived_from_iso and stopped_res['packages']['all_installed_pinned_to_verified_iso_main']
            ),
            'all_installed_packages_matched_supplied_table': bool(
                stopped_res['packages']['all_installed_pinned_to_verified_iso_main']
            ),
            'builder_root_installed_and_verified': authenticated_route and checks_ok,
            'builder_layer_prepared': False,
            'waylinux_product_image_built': False,
        },
    }
    if args.json_out is not None:
        write_json_atomic(args.json_out, report, mode=0o644)
    tier_note = '' if authenticated_route else ' (unauthenticated; NOT release-eligible)'
    print(
        f'install-debian-builder: verify-disk {verdict}{tier_note} '
        f'disk={disk_path.name} packages={stopped_res["packages"]["installed_count"]} '
        f'manifest={stopped_res["packages"]["manifest_sha256"][:16]} '
        f'record_checked={str(record_checked).lower()} tier={verification_tier}'
    )
    if verdict == 'FAIL':
        for err in errors:
            print(f'install-debian-builder: ERROR: {err}', file=sys.stderr)
        return 1
    return 0


def _add_common_media_args(sp: argparse.ArgumentParser) -> None:
    sp.add_argument('--repo-root', type=Path, default=None, help='Override WayLinux repository root.')
    sp.add_argument('--pin', type=Path, default=None, help='Signed-installer JSON pin (default: tracked Debian 13.7.0 pin).')
    sp.add_argument('--verify-receipt', type=Path, default=None, help='Full-ISO JSON receipt from tools/verify-debian-installer.py.')
    sp.add_argument('--keyring', type=Path, default=None, help='External authenticated Debian OpenPGP keyring.')
    sp.add_argument('--checksums', type=Path, default=None, help='Debian SHA512SUMS file.')
    sp.add_argument('--signature', type=Path, default=None, help='Detached signature for SHA512SUMS.')
    sp.add_argument('--checksums-sha256', type=Path, default=None, help='Optional Debian SHA256SUMS file.')
    sp.add_argument('--signature-sha256', type=Path, default=None, help='Detached signature for SHA256SUMS.')
    sp.add_argument('--verifier', choices=('auto', 'gpgv', 'sqv'), default='auto')
    sp.add_argument('--archive-inrelease', type=Path, default=None)
    sp.add_argument('--archive-keyring-src', type=Path, default=None)
    sp.add_argument('--archive-packages-xz', type=Path, default=None)
    sp.add_argument('--debian-keyring-deb', type=Path, default=None)
    sp.add_argument('--archive-installer-sha256sums', type=Path, default=None)
    sp.add_argument('--archive-pins', type=Path, default=None)
    sp.add_argument('--image-env', type=Path, default=None)
    sp.add_argument('--toolroot', type=Path, default=None, help='Override WL_TOOLROOT for toolroot-bin wrappers.')
    sp.add_argument('--qemu-img', type=Path, default=None, help='Override qemu-img binary path.')
    sp.add_argument('--closure-debs-only', action='store_true', help='Verify only closure .debs instead of all ISO pool/main .debs.')


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Install or independently verify a pristine Debian 13 builder disk from signed netinst media.',
    )
    sub = parser.add_subparsers(dest='cmd', required=True)

    sp_pre = sub.add_parser('preflight', help='Offline preflight of pin, preseed, archive policy, tools, and host admission (0 VMs).')
    _add_common_media_args(sp_pre)
    sp_pre.add_argument('--preseed', type=Path, default=None, help='Preseed template (default: tracked Debian 13 builder preseed).')
    sp_pre.add_argument('--iso', type=Path, default=None, help='Optional local verified ISO to inspect offline.')
    sp_pre.add_argument('--iso-fd', type=int, default=None, help='Optional already-open sealed read-only ISO memfd.')
    sp_pre.add_argument('--qemu-system', type=Path, default=None, help='Override qemu-system-x86_64 binary path.')
    sp_pre.add_argument('--target-dir', type=Path, default=None, help='Directory whose filesystem headroom is checked.')
    sp_pre.add_argument('--max-disk-percent', type=float, default=DEFAULT_MAX_DISK_PERCENT)
    sp_pre.add_argument('--min-mem-gib', type=float, default=DEFAULT_MIN_MEM_GIB)
    sp_pre.add_argument('--offline-only', action='store_true', help='Check pin, preseed, archive policy, and optional media without requiring /dev/kvm or disk headroom.')
    sp_pre.add_argument('--json-out', type=Path, default=None, help='Optional JSON preflight receipt path.')
    sp_pre.set_defaults(func=cmd_preflight)

    sp_inst = sub.add_parser('install', help='Install and verify a pristine Debian 13 builder disk offline from authenticated signed ISO.')
    _add_common_media_args(sp_inst)
    sp_inst.add_argument('--preseed', type=Path, default=None, help='Preseed template (default: tracked Debian 13 builder preseed).')
    sp_inst.add_argument('--iso', type=Path, default=None, help='Local Debian 13 netinst ISO file.')
    sp_inst.add_argument('--iso-fd', type=int, default=None, help='Already-open kernel-sealed read-only ISO memfd (requires --verify-receipt).')
    sp_inst.add_argument('--output', required=True, type=Path, help='Destination pristine .qcow2 path (must not exist).')
    sp_inst.add_argument('--work-dir', type=Path, default=None, help='Private staging directory (defaults to output parent).')
    sp_inst.add_argument('--resource-root', type=Path, help='Shared project root for an independent checkout.')
    sp_inst.add_argument('--held-lock-fd', type=int, help='Verified inherited exclusive VM lane descriptor.')
    sp_inst.add_argument('--lock-file', type=Path, help='Optional additional lock; the shared VM lane is always required.')
    sp_inst.add_argument('--qemu-system', type=Path, default=None, help='Override qemu-system-x86_64 binary path.')
    sp_inst.add_argument('--disk-size', default='12G', help='Virtual disk size (default: 12G).')
    sp_inst.add_argument('--memory-mib', type=int, default=2048)
    sp_inst.add_argument('--cpus', type=int, default=4)
    sp_inst.add_argument('--install-timeout', type=int, default=1200)
    sp_inst.add_argument('--boot-timeout', type=int, default=300)
    sp_inst.add_argument('--max-disk-percent', type=float, default=DEFAULT_MAX_DISK_PERCENT)
    sp_inst.add_argument('--min-mem-gib', type=float, default=DEFAULT_MIN_MEM_GIB)
    sp_inst.add_argument('--user', default='debian')
    sp_inst.add_argument('--hostname', default='way-instance')
    sp_inst.add_argument('--stage-in-memory', action='store_true', help='Stage transient qcow2 in an anonymous memfd until readback passes.')
    sp_inst.add_argument('--no-systemd-scope', action='store_true', help='Do not wrap QEMU in systemd-run --user --scope.')
    sp_inst.set_defaults(func=cmd_install)

    sp_ver = sub.add_parser('verify-disk', help='Offline stopped-disk readback verification of an existing pristine builder disk (0 VMs).')
    _add_common_media_args(sp_ver)
    sp_ver.add_argument('--disk', required=True, type=Path, help='Pristine builder .qcow2 disk to verify.')
    sp_ver.add_argument('--record', type=Path, default=None, help='Explicit .qcow2.record path (defaults to <disk>.record if present).')
    sp_ver.add_argument('--no-record', action='store_true', help='Skip .qcow2.record verification (diagnostic only; requires --allow-unauthenticated-diagnostic).')
    sp_ver.add_argument('--iso', type=Path, default=None, help='Verified Debian 13 netinst ISO providing pool/main package, kernel, and keyring pins.')
    sp_ver.add_argument('--iso-fd', type=int, default=None, help='Already-open kernel-sealed read-only ISO memfd (requires --verify-receipt).')
    sp_ver.add_argument('--iso-packages-tsv', type=Path, default=None, help='Unauthenticated 7-column ISO main packages TSV (diagnostic only; requires --allow-unauthenticated-diagnostic).')
    sp_ver.add_argument('--allow-unauthenticated-diagnostic', action='store_true', help='Explicitly permit non-release diagnostic verification when TSV-only, media verification, or .record is absent.')
    sp_ver.add_argument('--user', default='debian')
    sp_ver.add_argument('--hostname', default='way-instance')
    sp_ver.add_argument('--json-out', type=Path, default=None, help='Optional JSON verification report path.')
    sp_ver.set_defaults(func=cmd_verify_disk)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (Refusal, admission.guard.GuardError, preseed_mod.PreseedError, iso_mod.ProvenanceError, rb_mod.DiskVerifyError) as exc:
        stage = getattr(exc, 'stage', type(exc).__name__)
        msg = getattr(exc, 'message', str(exc))
        print(f'install-debian-builder: REFUSED [{stage}]: {msg}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
