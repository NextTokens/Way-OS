#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent stopped-disk GPT + ext4 readback verifier for pristine Debian 13 builders.

Reuses unmodified tools/readback.py, tools/release/ext4.py, and
tools/instance/debian/keyring.py without mounting filesystems or launching guests.
Never reads /etc/shadow or /etc/gshadow.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import uuid
import zlib
from typing import Any, Iterator

_HERE = Path(__file__).resolve().parent
_TOOLS_DIR = _HERE.parent
for _p in (str(_TOOLS_DIR), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import readback  # noqa: E402  (unmodified tools/readback.py)
import iso as iso_mod  # noqa: E402

BIOS_GRUB_TYPE_UUID = uuid.UUID('21686148-6449-6E6F-744E-656564454649')
LINUX_FS_TYPE_UUID = uuid.UUID('0FC63DAF-8483-4772-8E79-3D69D8477DE4')
LINUX_ROOT_X86_64_TYPE_UUID = uuid.UUID('4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709')
ALLOWED_ROOT_GPT_TYPES = frozenset({LINUX_FS_TYPE_UUID, LINUX_ROOT_X86_64_TYPE_UUID})

FORBIDDEN_PATHS = frozenset({'/etc/shadow', '/etc/gshadow'})
PRISTINE_RECORD_KIND = 'pristine-debian-netinst-basis'
CRYPT_HASH_RE = re.compile(rb'\$(?:1|5|6|y|2[aby])\$[A-Za-z0-9./$]{12,}')
DEFAULT_SCAN_CHUNK_BYTES = 4 * 1024 * 1024

BUILDER_READBACK_BOUNDS = readback.Bounds(
    entries=20_000,
    depth=10,
    file_bytes=64 * 1024 * 1024,
    total_bytes=160 * 1024 * 1024,
    seconds=120,
)


class DiskVerifyError(RuntimeError):
    """Fail-closed pristine builder disk or record verification error."""


def _iter_scan_ranges(fd: int, total_size: int, *, skip_holes: bool) -> Iterator[tuple[int, int]]:
    """Yield [start, end) byte ranges, skipping sparse zero holes when safe."""
    if total_size <= 0:
        return
    if not skip_holes or not hasattr(os, 'SEEK_DATA') or not hasattr(os, 'SEEK_HOLE'):
        yield (0, total_size)
        return
    orig_pos = os.lseek(fd, 0, os.SEEK_CUR)
    pos = 0
    try:
        while pos < total_size:
            try:
                data_start = os.lseek(fd, pos, os.SEEK_DATA)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    return
                yield (pos, total_size)
                return
            if data_start >= total_size:
                return
            try:
                hole_start = os.lseek(fd, data_start, os.SEEK_HOLE)
            except OSError:
                yield (data_start, total_size)
                return
            end = min(hole_start, total_size)
            if end > data_start:
                yield (data_start, end)
            pos = max(end, data_start + 1)
    finally:
        try:
            os.lseek(fd, orig_pos, os.SEEK_SET)
        except OSError:
            pass


def scan_fd_for_needles(
    fd: int,
    needles: list[bytes],
    *,
    chunk_bytes: int = DEFAULT_SCAN_CHUNK_BYTES,
    regex: re.Pattern[bytes] | None = None,
    regex_overlap: int = 4096,
    skip_holes: bool = True,
) -> bool:
    """Scan an open fd in bounded memory with chunk overlap; returns boolean only."""
    active_needles = [n for n in needles if n]
    if not active_needles and regex is None:
        return False
    total_size = os.fstat(fd).st_size
    if total_size <= 0:
        return False
    max_needle = max((len(n) for n in active_needles), default=0)
    overlap = max(max_needle - 1, regex_overlap if regex is not None else 0)
    read_size = max(int(chunk_bytes), overlap + 1, 4096)
    can_skip_holes = (
        skip_holes
        and regex is None
        and all(b'\x00' not in n for n in active_needles)
    )
    for range_start, range_end in _iter_scan_ranges(fd, total_size, skip_holes=can_skip_holes):
        cur = range_start
        tail = b''
        while cur < range_end:
            to_read = min(read_size, range_end - cur)
            buf = os.pread(fd, to_read, cur)
            if not buf:
                break
            window = tail + buf
            for needle in active_needles:
                if needle in window:
                    return True
            if regex is not None and regex.search(window):
                return True
            if overlap > 0:
                tail = window[-overlap:] if len(window) > overlap else window
            cur += len(buf)
    return False


def parse_gpt_from_fd(fd: int, *, require_sealed: bool = True) -> list[dict[str, Any]]:
    """Parse and CRC32-verify the GPT header and partition entry array via os.pread."""
    st = iso_mod.verify_sealed_fd(fd, require_sealed=require_sealed)
    if st.st_size < 34 * 512:
        raise readback.Refused('disk too small for GPT')
    hdr = os.pread(fd, 512, 512)
    if len(hdr) != 512 or hdr[:8] != b'EFI PART':
        raise readback.Refused('missing EFI PART GPT header at LBA 1')
    hdr_size = struct.unpack_from('<I', hdr, 12)[0]
    if hdr_size < 92 or hdr_size > 512:
        raise readback.Refused(f'invalid GPT header size {hdr_size}')
    hdr_crc_stored = struct.unpack_from('<I', hdr, 16)[0]
    hdr_for_crc = bytearray(hdr[:hdr_size])
    hdr_for_crc[16:20] = b'\x00\x00\x00\x00'
    if (zlib.crc32(hdr_for_crc) & 0xFFFFFFFF) != hdr_crc_stored:
        raise readback.Refused('GPT header CRC32 mismatch')
    part_lba = struct.unpack_from('<Q', hdr, 72)[0]
    part_count = struct.unpack_from('<I', hdr, 80)[0]
    part_entry_size = struct.unpack_from('<I', hdr, 84)[0]
    part_crc_stored = struct.unpack_from('<I', hdr, 88)[0]
    if part_count == 0 or part_count > 1024 or part_entry_size < 128 or part_entry_size > 1024:
        raise readback.Refused(f'unsupported GPT entry geometry ({part_count} x {part_entry_size})')
    table_bytes = part_count * part_entry_size
    table_off = part_lba * 512
    if table_off + table_bytes > st.st_size:
        raise readback.Refused('GPT partition entry array extends beyond image')
    table = os.pread(fd, table_bytes, table_off)
    if (zlib.crc32(table) & 0xFFFFFFFF) != part_crc_stored:
        raise readback.Refused('GPT partition entry array CRC32 mismatch')

    partitions: list[dict[str, Any]] = []
    for idx in range(part_count):
        rec = table[idx * part_entry_size:(idx + 1) * part_entry_size]
        if rec[:16] == bytes(16):
            continue
        type_guid = uuid.UUID(bytes_le=rec[:16])
        part_guid = uuid.UUID(bytes_le=rec[16:32])
        first_lba, last_lba = struct.unpack_from('<QQ', rec, 32)
        if last_lba < first_lba or (last_lba + 1) * 512 > st.st_size:
            raise readback.Refused(f'GPT partition {idx + 1} outside disk bounds')
        name_raw = rec[56:128]
        part_name = name_raw.decode('utf-16le', 'replace').split('\x00', 1)[0]
        partitions.append({
            'number': idx + 1,
            'type_guid': str(type_guid),
            'part_guid': str(part_guid),
            'first_lba': first_lba,
            'last_lba': last_lba,
            'offset_bytes': first_lba * 512,
            'size_bytes': (last_lba + 1 - first_lba) * 512,
            'name': part_name,
        })
    return partitions


def _read_regular_file(img: readback.Image, abs_path: str, *, limit: int = 32 * 1024 * 1024) -> bytes:
    """Read a regular file from readback.Image while strictly enforcing FORBIDDEN_PATHS."""
    if abs_path in FORBIDDEN_PATHS:
        raise readback.Refused(f'forbidden credential file access refused: {abs_path}')
    node = img.lookup(abs_path)
    if not stat.S_ISREG(node.mode):
        raise readback.Refused(f'{abs_path} is not a regular file')
    buf = bytearray(node.size)
    for offset, chunk in img.runs(node, limit=limit):
        buf[offset:offset + len(chunk)] = chunk
    return bytes(buf)


def _read_optional_file(img: readback.Image, abs_path: str, *, limit: int = 4 * 1024 * 1024) -> bytes | None:
    try:
        return _read_regular_file(img, abs_path, limit=limit)
    except readback.Absent:
        return None


def _inspect_inode_kind(img: readback.Image, abs_path: str) -> str:
    """Return inode kind without following symlinks."""
    if abs_path in FORBIDDEN_PATHS:
        raise readback.Refused(f'forbidden credential file access refused: {abs_path}')
    try:
        node = img.lookup(abs_path)
    except readback.Absent:
        return 'absent'
    if stat.S_ISREG(node.mode):
        return 'regular'
    if stat.S_ISLNK(node.mode):
        return 'symlink'
    if stat.S_ISDIR(node.mode):
        return 'dir'
    return 'other'


def _list_optional_dir(img: readback.Image, abs_path: str) -> list[str] | None:
    try:
        node = img.lookup(abs_path)
    except readback.Absent:
        return None
    if not stat.S_ISDIR(node.mode):
        return None
    return sorted(raw_name.decode('utf-8', 'replace') for raw_name, _child in img.children(node))


def parse_dpkg_installed_packages(status_text: str) -> dict[str, dict[str, str]]:
    """Return {Package: {version, architecture, status}} for every installed package."""
    stanzas = iso_mod.parse_debian_packages_stanzas(status_text)
    installed: dict[str, dict[str, str]] = {}
    for pkg, fields in stanzas.items():
        if fields.get('Status') == 'install ok installed':
            installed[pkg] = {
                'version': fields.get('Version', ''),
                'architecture': fields.get('Architecture', ''),
                'status': fields.get('Status', ''),
            }
    return installed


def check_package_sources_clean(sources_list_text: str, sources_d_files: dict[str, str]) -> dict[str, Any]:
    """Verify zero active external network mirrors and zero active cdrom sources remain."""
    active_lines: list[dict[str, str]] = []
    external_urls: list[str] = []
    active_cdroms: list[str] = []

    def _scan(label: str, text: str) -> None:
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            active_lines.append({'file': label, 'line': line})
            if re.search(r'(?:https?|ftp)://', line):
                external_urls.append(f'{label}: {line}')
            if 'cdrom:' in line:
                active_cdroms.append(f'{label}: {line}')

    _scan('/etc/apt/sources.list', sources_list_text)
    for fname, content in sorted(sources_d_files.items()):
        _scan(f'/etc/apt/sources.list.d/{fname}', content)

    return {
        'ok': not external_urls and not active_cdroms,
        'active_line_count': len(active_lines),
        'active_lines': active_lines,
        'external_urls': external_urls,
        'active_cdroms': active_cdroms,
    }


def _resolve_installed_kernel(
    installed_pkgs: dict[str, dict[str, str]],
    *,
    arch: str,
    expected_kernel_package: str | None,
    expected_kernel_release: str | None,
) -> tuple[str | None, str | None, str | None]:
    """Determine (kernel_package, kernel_release, error) from installed packages."""
    if expected_kernel_package and expected_kernel_release:
        return expected_kernel_package, expected_kernel_release, None
    meta = f'linux-image-{arch}'
    matches = sorted(
        p for p in installed_pkgs
        if p.startswith('linux-image-') and p.endswith(f'-{arch}') and p != meta
    )
    if len(matches) != 1:
        return None, None, f'expected exactly 1 concrete installed kernel package, found {matches}'
    pkg = matches[0]
    return pkg, pkg[len('linux-image-'):], None


def inspect_stopped_builder_raw_fd(
    raw_fd: int,
    *,
    iso_main_packages: dict[str, dict[str, Any]],
    archive_policy: dict[str, Any],
    repo_root: Path,
    expected_debian_point_version: str = '13.7',
    expected_major: str = '13',
    expected_codename: str = 'trixie',
    expected_arch: str = 'amd64',
    expected_kernel_package: str | None = None,
    expected_kernel_release: str | None = None,
    expected_vmlinuz_sha256: str | None = None,
    expected_vmlinuz_md5: str | None = None,
    expected_keyring_pgp_sha256: str | None = None,
    expected_user: str = 'debian',
    expected_hostname: str = 'way-instance',
    keyring_py: Path | None = None,
    require_sealed: bool = True,
    tmp_dir: Path | None = None,
    forbidden_plaintext_needles: list[bytes] | None = None,
    installer_log_secret_needles: list[bytes] | None = None,
    plaintext_scan_chunk_bytes: int = DEFAULT_SCAN_CHUNK_BYTES,
) -> dict[str, Any]:
    """Independently inspect a stopped Debian 13 builder disk from a raw fd."""
    errors: list[str] = []
    kr_tool = keyring_py or (repo_root / 'tools/instance/debian/keyring.py')

    partitions = parse_gpt_from_fd(raw_fd, require_sealed=require_sealed)
    part_by_num = {p['number']: p for p in partitions}
    if 1 not in part_by_num:
        raise readback.Refused('GPT partition 1 (/dev/vda1) missing')
    root_part = part_by_num[1]
    if uuid.UUID(root_part['type_guid']) not in ALLOWED_ROOT_GPT_TYPES:
        errors.append(f'partition 1 has unexpected GPT type GUID: {root_part["type_guid"]}')
    bios_parts = [p for p in partitions if uuid.UUID(p['type_guid']) == BIOS_GRUB_TYPE_UUID]
    if not bios_parts:
        errors.append('no GPT bios_grub partition (21686148-6449-6E6F-744E-656564454649) found')

    orig_pos = os.lseek(raw_fd, 0, os.SEEK_CUR)
    dup_fd = os.dup(raw_fd)
    try:
        with readback.guarded():
            img = readback.Image(dup_fd, root_part['offset_bytes'], BUILDER_READBACK_BOUNDS)
            dup_fd = -1
            try:
                journal_clean = not img.unfinished
                if not journal_clean:
                    errors.append('ext4 journal was not cleanly unmounted')

                # Stock Debian 13 places canonical regular file at /usr/lib/os-release
                # while /etc/os-release is a symlink. Read canonical path directly.
                os_release_b = _read_regular_file(img, '/usr/lib/os-release', limit=65536)
                etc_os_release_kind = _inspect_inode_kind(img, '/etc/os-release')
                if etc_os_release_kind not in ('symlink', 'regular'):
                    errors.append(f'/etc/os-release unexpected inode kind: {etc_os_release_kind}')
                os_release: dict[str, str] = {}
                for line in os_release_b.decode('utf-8', 'replace').splitlines():
                    if '=' in line and not line.startswith('#'):
                        k, v = line.split('=', 1)
                        os_release[k.strip()] = v.strip().strip('"')
                if (
                    os_release.get('ID') != 'debian'
                    or os_release.get('VERSION_ID') != expected_major
                    or os_release.get('VERSION_CODENAME') != expected_codename
                ):
                    errors.append(f'unexpected /usr/lib/os-release: {os_release}')

                deb_ver = _read_regular_file(img, '/etc/debian_version', limit=1024).decode('utf-8', 'replace').strip()
                if deb_ver != expected_debian_point_version:
                    errors.append(
                        f'unexpected /etc/debian_version: {deb_ver!r} (expected {expected_debian_point_version!r})'
                    )

                hostname_txt = (_read_optional_file(img, '/etc/hostname', limit=1024) or b'').decode('utf-8', 'replace').strip()
                if hostname_txt != expected_hostname:
                    errors.append(f'unexpected /etc/hostname: {hostname_txt!r} (expected {expected_hostname!r})')

                hosts_txt = (_read_optional_file(img, '/etc/hosts', limit=65536) or b'').decode('utf-8', 'replace')
                hosts_has_expected = (expected_hostname in hosts_txt) and ('127.0.0.1' in hosts_txt)
                fstab_txt = (_read_optional_file(img, '/etc/fstab', limit=65536) or b'').decode('utf-8', 'replace')

                # Inspect optional installer logs strictly in memory (never /etc/shadow)
                # for benign late_command marker and absence of leaked secrets/hashes.
                installer_syslog_kind = _inspect_inode_kind(img, '/var/log/installer/syslog')
                installer_late_marker_seen = False
                if installer_syslog_kind == 'regular':
                    try:
                        syslog_b = _read_regular_file(img, '/var/log/installer/syslog', limit=16 * 1024 * 1024)
                        installer_late_marker_seen = b'way-late-command-ok' in syslog_b
                    except readback.Refused:
                        installer_late_marker_seen = False

                passwords_dat_absent = (
                    _inspect_inode_kind(img, '/var/log/installer/cdebconf/passwords.dat') == 'absent'
                )
                if not passwords_dat_absent:
                    errors.append('installer cdebconf passwords.dat persisted on installed disk')
                installer_log_leaks: list[str] = []
                checked_installer_logs: list[str] = []
                inst_log_needles = [n for n in (installer_log_secret_needles or ()) if n]
                for log_dir in ('/var/log/installer', '/var/log/installer/cdebconf'):
                    for fname in (_list_optional_dir(img, log_dir) or []):
                        ap = f'{log_dir}/{fname}'
                        if _inspect_inode_kind(img, ap) != 'regular':
                            continue
                        checked_installer_logs.append(ap)
                        try:
                            data_b = _read_regular_file(img, ap, limit=16 * 1024 * 1024)
                        except readback.Refused:
                            continue
                        if any(n in data_b for n in inst_log_needles) or CRYPT_HASH_RE.search(data_b):
                            installer_log_leaks.append(ap)
                if installer_log_leaks:
                    errors.append(
                        f'credential or crypt hash persisted in guest installer logs: {installer_log_leaks}'
                    )

                sources_list_txt = (_read_optional_file(img, '/etc/apt/sources.list', limit=65536) or b'').decode('utf-8', 'replace')
                sources_d_names = _list_optional_dir(img, '/etc/apt/sources.list.d') or []
                sources_d_contents: dict[str, str] = {}
                for fname in sources_d_names:
                    if fname.endswith(('.list', '.sources')):
                        entry_path = f'/etc/apt/sources.list.d/{fname}'
                        kind = _inspect_inode_kind(img, entry_path)
                        if kind != 'regular':
                            errors.append(f'unexpected non-regular package source entry {entry_path} ({kind})')
                            continue
                        b = _read_optional_file(img, entry_path, limit=65536)
                        if b is not None:
                            sources_d_contents[fname] = b.decode('utf-8', 'replace')
                pkg_sources_check = check_package_sources_clean(sources_list_txt, sources_d_contents)
                if not pkg_sources_check['ok']:
                    errors.append(f'package sources not clean/offline: {pkg_sources_check}')

                # Ordinary user & sudo group check (never reading /etc/shadow).
                passwd_txt = _read_regular_file(img, '/etc/passwd', limit=262144).decode('utf-8', 'replace')
                group_txt = _read_regular_file(img, '/etc/group', limit=262144).decode('utf-8', 'replace')
                user_entry = None
                for line in passwd_txt.splitlines():
                    parts = line.split(':')
                    if len(parts) >= 7 and parts[0] == expected_user:
                        user_entry = {
                            'username': parts[0],
                            'uid': int(parts[2]),
                            'gid': int(parts[3]),
                            'home': parts[5],
                            'shell': parts[6],
                        }
                        break
                if user_entry is None or user_entry['uid'] < 1000:
                    errors.append(f'ordinary user {expected_user!r} missing or invalid in /etc/passwd')
                sudo_members: list[str] = []
                for line in group_txt.splitlines():
                    parts = line.split(':')
                    if len(parts) >= 4 and parts[0] == 'sudo':
                        sudo_members = [m for m in parts[3].split(',') if m]
                        break
                if expected_user not in sudo_members:
                    errors.append(f'ordinary user {expected_user!r} not in sudo group ({sudo_members})')

                serial_dropin = _list_optional_dir(img, '/etc/systemd/system/serial-getty@ttyS0.service.d') or []
                autologin_present = False
                for fname in serial_dropin:
                    entry_path = f'/etc/systemd/system/serial-getty@ttyS0.service.d/{fname}'
                    if _inspect_inode_kind(img, entry_path) != 'regular':
                        errors.append(f'unexpected non-regular serial-getty drop-in {entry_path}')
                        continue
                    b = _read_optional_file(img, entry_path, limit=16384)
                    if b and b'autologin' in b:
                        autologin_present = True
                if autologin_present:
                    errors.append('passwordless serial autologin drop-in found on installed builder disk')

                ssh_entries = _list_optional_dir(img, '/etc/ssh') or []
                ssh_host_keys = [n for n in ssh_entries if n.startswith('ssh_host_') and n.endswith('_key')]
                if ssh_host_keys:
                    errors.append(f'SSH host private keys present in /etc/ssh: {ssh_host_keys}')

                binfmt_b = _read_optional_file(img, '/usr/lib/binfmt.d/python3.13.conf', limit=4096)
                binfmt_present = bool(binfmt_b and binfmt_b.strip())
                if not binfmt_present:
                    errors.append('/usr/lib/binfmt.d/python3.13.conf missing (required by tools/builder_guest.py)')

                kr_b = _read_regular_file(img, '/usr/share/keyrings/debian-archive-keyring.pgp', limit=4 * 1024 * 1024)
                kr_sha = iso_mod.sha256_bytes(kr_b)
                if expected_keyring_pgp_sha256 is not None and kr_sha != expected_keyring_pgp_sha256:
                    errors.append(
                        f'installed debian-archive-keyring.pgp sha256 {kr_sha} != expected {expected_keyring_pgp_sha256}'
                    )
                extracted_keys: dict[str, str] = {}
                try:
                    extracted_keys = iso_mod.verify_keyring_extracts_policy_keys(
                        kr_b, archive_policy, kr_tool, tmp_dir=tmp_dir
                    )
                except iso_mod.ProvenanceError as exc:
                    errors.append(str(exc))

                # Full installed package provenance check against verified ISO main Packages.
                status_b = _read_regular_file(img, '/var/lib/dpkg/status', limit=16 * 1024 * 1024)
                installed_pkgs = parse_dpkg_installed_packages(status_b.decode('utf-8', 'replace'))
                unpinned_pkgs: list[dict[str, str]] = []
                version_mismatches: list[dict[str, str]] = []
                for pkg, info in sorted(installed_pkgs.items()):
                    iso_entry = iso_main_packages.get(pkg)
                    if iso_entry is None:
                        unpinned_pkgs.append({'package': pkg, 'installed_version': info['version']})
                    elif iso_entry['version'] != info['version']:
                        version_mismatches.append({
                            'package': pkg,
                            'installed_version': info['version'],
                            'iso_version': iso_entry['version'],
                        })

                kpkg, krel, kerr = _resolve_installed_kernel(
                    installed_pkgs,
                    arch=expected_arch,
                    expected_kernel_package=expected_kernel_package,
                    expected_kernel_release=expected_kernel_release,
                )
                if kerr:
                    errors.append(kerr)

                required_set = list(iso_mod.BUILDER_REQUIRED_PACKAGES)
                if kpkg and kpkg not in required_set:
                    required_set.append(kpkg)
                missing_required_pkgs = [p for p in sorted(required_set) if p not in installed_pkgs]
                present_forbidden_pkgs = [p for p in iso_mod.BUILDER_FORBIDDEN_PACKAGES if p in installed_pkgs]
                if unpinned_pkgs:
                    errors.append(f'{len(unpinned_pkgs)} installed package(s) absent from verified ISO pool/main')
                if version_mismatches:
                    errors.append(f'{len(version_mismatches)} installed package version mismatch(es) vs verified ISO')
                if missing_required_pkgs:
                    errors.append(f'missing required builder package(s): {missing_required_pkgs}')
                if present_forbidden_pkgs:
                    errors.append(f'forbidden package(s) installed: {present_forbidden_pkgs}')

                # Installed kernel vmlinuz + initrd + GRUB serial verification.
                vmlinuz_bytes_len = 0
                vmlinuz_sha = None
                vmlinuz_md5 = None
                kmd5_match = False
                initrd_present = False
                initrd_size = 0
                if kpkg and krel:
                    vmlinuz_path = f'/boot/vmlinuz-{krel}'
                    vmlinuz_b = _read_regular_file(img, vmlinuz_path, limit=32 * 1024 * 1024)
                    vmlinuz_bytes_len = len(vmlinuz_b)
                    vmlinuz_sha = iso_mod.sha256_bytes(vmlinuz_b)
                    vmlinuz_md5 = hashlib.md5(vmlinuz_b).hexdigest()
                    if expected_vmlinuz_sha256 is not None and vmlinuz_sha != expected_vmlinuz_sha256:
                        errors.append(f'{vmlinuz_path} sha256 {vmlinuz_sha} != expected {expected_vmlinuz_sha256}')
                    if expected_vmlinuz_md5 is not None and vmlinuz_md5 != expected_vmlinuz_md5:
                        errors.append(f'{vmlinuz_path} md5 {vmlinuz_md5} != expected {expected_vmlinuz_md5}')

                    kmd5_b = _read_optional_file(img, f'/var/lib/dpkg/info/{kpkg}.md5sums', limit=2 * 1024 * 1024)
                    kmd5_match = bool(
                        kmd5_b and f'{vmlinuz_md5}  boot/vmlinuz-{krel}'.encode('ascii') in kmd5_b
                    )
                    if not kmd5_match:
                        errors.append(f'installed kernel {krel} md5 does not match dpkg .md5sums')

                    initrd_path = f'/boot/initrd.img-{krel}'
                    try:
                        inod = img.lookup(initrd_path)
                        if stat.S_ISREG(inod.mode) and inod.size > 0:
                            initrd_present = True
                            initrd_size = inod.size
                    except readback.Absent:
                        pass
                    if not initrd_present:
                        errors.append(f'{initrd_path} missing on installed disk')

                default_grub_txt = (_read_optional_file(img, '/etc/default/grub', limit=65536) or b'').decode('utf-8', 'replace')
                grub_cfg_txt = (_read_optional_file(img, '/boot/grub/grub.cfg', limit=2 * 1024 * 1024) or b'').decode('utf-8', 'replace')
                grub_serial_configured = ('ttyS0' in grub_cfg_txt) and (
                    'GRUB_TERMINAL=serial' in default_grub_txt or 'serial' in grub_cfg_txt
                )
                if not grub_serial_configured:
                    errors.append('GRUB serial console (ttyS0) not configured in /etc/default/grub or /boot/grub/grub.cfg')

                manifest_text = ''.join(
                    f'{pkg}\t{info["version"]}\t{info["architecture"]}\n'
                    for pkg, info in sorted(installed_pkgs.items())
                )
                manifest_sha256 = iso_mod.sha256_bytes(manifest_text.encode('utf-8'))

                plaintext_scan: dict[str, Any] = {
                    'performed': False,
                    'needle_count': 0,
                    'plaintext_secret_found': False,
                }
                if forbidden_plaintext_needles is not None:
                    active_plain = [n for n in forbidden_plaintext_needles if n]
                    overlap_bytes = max((len(n) - 1 for n in active_plain), default=0)
                    plaintext_found = scan_fd_for_needles(
                        raw_fd,
                        active_plain,
                        chunk_bytes=plaintext_scan_chunk_bytes,
                        regex=None,
                        skip_holes=True,
                    )
                    if plaintext_found:
                        errors.append('disposable plaintext secret persisted in stopped raw disk stream')
                    plaintext_scan = {
                        'performed': True,
                        'needle_count': len(active_plain),
                        'plaintext_secret_found': plaintext_found,
                        'chunk_bytes': max(int(plaintext_scan_chunk_bytes), overlap_bytes + 1, 4096),
                        'overlap_bytes': overlap_bytes,
                    }

                return {
                    'ok': not errors and journal_clean,
                    'errors': errors,
                    'shadow_read_performed': False,
                    'ext4_journal_clean': journal_clean,
                    'plaintext_secret_scan': plaintext_scan,
                    'installer_log_hygiene': {
                        'cdebconf_passwords_dat_absent': passwords_dat_absent,
                        'installer_logs_checked': checked_installer_logs,
                        'installer_log_secret_or_hash_leaks': installer_log_leaks,
                    },
                    'gpt': {
                        'partition_count': len(partitions),
                        'partitions': partitions,
                        'root_partition_number': root_part['number'],
                        'root_part_guid': root_part['part_guid'],
                        'root_type_guid': root_part['type_guid'],
                        'bios_grub_partition_numbers': [p['number'] for p in bios_parts],
                    },
                    'distro': {
                        'os_release_source': '/usr/lib/os-release',
                        'etc_os_release_kind': etc_os_release_kind,
                        'os_release': os_release,
                        'debian_version': deb_ver,
                        'hostname': hostname_txt,
                        'hosts_has_expected_hostname': hosts_has_expected,
                        'fstab_has_ext4_root': 'ext4' in fstab_txt,
                        'installer_syslog_present': installer_syslog_kind == 'regular',
                        'installer_late_command_marker_seen': installer_late_marker_seen,
                    },
                    'package_sources': pkg_sources_check,
                    'auth_and_exposure': {
                        'ordinary_user': user_entry,
                        'sudo_group_members': sudo_members,
                        'passwordless_serial_autologin_present': autologin_present,
                        'ssh_host_private_keys': ssh_host_keys,
                    },
                    'waylinux_builder_readiness': {
                        'root_is_vda1_gpt_entry_1': root_part['number'] == 1,
                        'python313_binfmt_rule_present': binfmt_present,
                        'debian_archive_keyring_pgp_sha256': kr_sha,
                        'debian_archive_keyring_matches_expected': (
                            expected_keyring_pgp_sha256 is None or kr_sha == expected_keyring_pgp_sha256
                        ),
                        'keyring_py_extracted_waylinux_keys': extracted_keys,
                        'grub_serial_configured': grub_serial_configured,
                    },
                    'kernel': {
                        'package': kpkg,
                        'release': krel,
                        'vmlinuz_bytes': vmlinuz_bytes_len,
                        'vmlinuz_sha256': vmlinuz_sha,
                        'vmlinuz_md5': vmlinuz_md5,
                        'vmlinuz_matches_expected_sha256': (
                            expected_vmlinuz_sha256 is None or vmlinuz_sha == expected_vmlinuz_sha256
                        ),
                        'vmlinuz_matches_dpkg_md5sums': kmd5_match,
                        'initrd_present': initrd_present,
                        'initrd_bytes': initrd_size,
                    },
                    'packages': {
                        'installed_count': len(installed_pkgs),
                        'manifest_sha256': manifest_sha256,
                        'all_installed_pinned_to_verified_iso_main': not unpinned_pkgs and not version_mismatches,
                        'unpinned_packages': unpinned_pkgs,
                        'version_mismatches': version_mismatches,
                        'missing_required_packages': missing_required_pkgs,
                        'present_forbidden_packages': present_forbidden_pkgs,
                        'installed_manifest_text': manifest_text,
                    },
                }
            finally:
                img.close()
    finally:
        if dup_fd >= 0:
            os.close(dup_fd)
        try:
            os.lseek(raw_fd, orig_pos, os.SEEK_SET)
        except OSError:
            pass


def read_qcow2_backing_chain(disk_path: Path, *, qemu_img_bin: Path, env: dict[str, str]) -> list[dict[str, Any]]:
    """Inspect a non-symlink qcow2 backing chain safely via qemu-img info -U."""
    try:
        st = disk_path.lstat()
    except OSError as exc:
        raise DiskVerifyError(f'cannot stat qcow2 disk {disk_path}: {exc.strerror or exc}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise DiskVerifyError(f'qcow2 disk is not a regular file (symlinks refused): {disk_path}')
    proc = subprocess.run(
        [str(qemu_img_bin), 'info', '-U', '--backing-chain', '--output=json', str(disk_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise DiskVerifyError(f'qemu-img info failed on {disk_path}: {proc.stderr.strip()}')
    data = json.loads(proc.stdout)
    if not isinstance(data, list) or not data:
        raise DiskVerifyError(f'unexpected qemu-img backing-chain output for {disk_path}')
    return data


def verify_standalone_qcow2(disk_path: Path, *, qemu_img_bin: Path, env: dict[str, str]) -> dict[str, Any]:
    """Require a standalone qcow2 image with backing_chain_length == 1."""
    chain = read_qcow2_backing_chain(disk_path, qemu_img_bin=qemu_img_bin, env=env)
    if len(chain) != 1 or chain[0].get('backing-filename') is not None:
        raise DiskVerifyError(
            f'pristine builder disk must be standalone (backing_chain_length={len(chain)}, '
            f'backing={chain[0].get("backing-filename")!r})'
        )
    if chain[0].get('format') != 'qcow2':
        raise DiskVerifyError(f'pristine builder disk format must be qcow2, got {chain[0].get("format")!r}')
    return chain[0]


def inspect_stopped_builder_qcow2_in_memory(
    qcow2_path: str | Path,
    *,
    iso_main_packages: dict[str, dict[str, Any]],
    archive_policy: dict[str, Any],
    repo_root: Path,
    qemu_img_bin: Path,
    env: dict[str, str],
    expected_debian_point_version: str = '13.7',
    expected_major: str = '13',
    expected_codename: str = 'trixie',
    expected_arch: str = 'amd64',
    expected_kernel_package: str | None = None,
    expected_kernel_release: str | None = None,
    expected_vmlinuz_sha256: str | None = None,
    expected_vmlinuz_md5: str | None = None,
    expected_keyring_pgp_sha256: str | None = None,
    expected_user: str = 'debian',
    expected_hostname: str = 'way-instance',
    keyring_py: Path | None = None,
    tmp_dir: Path | None = None,
    forbidden_plaintext_needles: list[bytes] | None = None,
    installer_log_secret_needles: list[bytes] | None = None,
    plaintext_scan_chunk_bytes: int = DEFAULT_SCAN_CHUNK_BYTES,
) -> dict[str, Any]:
    """Convert stopped qcow2 into a transient sealed raw memfd and verify it rootlessly."""
    raw_fd = os.memfd_create('way-signed-builder-stopped-raw', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        raw_path = f'/proc/{os.getpid()}/fd/{raw_fd}'
        proc = subprocess.run(
            [str(qemu_img_bin), 'convert', '-f', 'qcow2', '-O', 'raw', '-S', '4k', str(qcow2_path), raw_path],
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        if proc.returncode != 0:
            raise DiskVerifyError(f'qemu-img convert failed: {proc.stderr.strip()}')
        os.lseek(raw_fd, 0, os.SEEK_SET)
        os.fchmod(raw_fd, 0o400)
        fcntl.fcntl(raw_fd, fcntl.F_ADD_SEALS, iso_mod.REQUIRED_MEMFD_SEALS)
        iso_mod.verify_sealed_fd(raw_fd, require_sealed=True)
        res = inspect_stopped_builder_raw_fd(
            raw_fd,
            iso_main_packages=iso_main_packages,
            archive_policy=archive_policy,
            repo_root=repo_root,
            expected_debian_point_version=expected_debian_point_version,
            expected_major=expected_major,
            expected_codename=expected_codename,
            expected_arch=expected_arch,
            expected_kernel_package=expected_kernel_package,
            expected_kernel_release=expected_kernel_release,
            expected_vmlinuz_sha256=expected_vmlinuz_sha256,
            expected_vmlinuz_md5=expected_vmlinuz_md5,
            expected_keyring_pgp_sha256=expected_keyring_pgp_sha256,
            expected_user=expected_user,
            expected_hostname=expected_hostname,
            keyring_py=keyring_py,
            require_sealed=True,
            tmp_dir=tmp_dir,
            forbidden_plaintext_needles=forbidden_plaintext_needles,
            installer_log_secret_needles=installer_log_secret_needles,
            plaintext_scan_chunk_bytes=plaintext_scan_chunk_bytes,
        )
        res['raw_disk_materialized_on_physical_storage'] = False
        res['raw_memfd_sealed'] = True
        return res
    finally:
        os.close(raw_fd)


def build_pristine_record(
    *,
    filename: str,
    disk_bytes: int,
    virtual_size: int,
    disk_sha256: str,
    disk_sha512: str,
    iso_sha256: str,
    iso_sha512: str,
    preseed_template_sha256: str,
    root_partuuid: str,
    vmlinuz_sha256: str,
    installed_manifest_sha256: str,
    installed_package_count: int,
    run_id: str,
    verify_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Construct canonical pristine-debian-netinst-basis record JSON."""
    rec: dict[str, Any] = {
        'schema_version': 1,
        'kind': PRISTINE_RECORD_KIND,
        'run_id': run_id,
        'filename': filename,
        'bytes': disk_bytes,
        'virtual_size': virtual_size,
        'backing_chain_length': 1,
        'sha256': disk_sha256,
        'sha512': disk_sha512,
        'iso_sha256': iso_sha256,
        'iso_sha512': iso_sha512,
        'preseed_template_sha256': preseed_template_sha256,
        'root_partuuid': root_partuuid,
        'vmlinuz_sha256': vmlinuz_sha256,
        'installed_package_count': installed_package_count,
        'installed_manifest_sha256': installed_manifest_sha256,
    }
    if verify_receipt_sha256 is not None:
        rec['verify_receipt_sha256'] = verify_receipt_sha256
    return rec


def validate_pristine_record(
    record_path: Path,
    *,
    disk_path: Path,
    disk_bytes: int,
    virtual_size: int,
    disk_sha256: str,
    disk_sha512: str,
    pin: dict[str, Any],
    stopped_readback: dict[str, Any],
    expected_verify_receipt_sha256: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Validate an existing pristine .qcow2.record against disk bytes, pin, and readback."""
    raw = iso_mod.read_regular_bytes(record_path, iso_mod.MAX_POLICY_BYTES, 'pristine record')
    try:
        rec = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DiskVerifyError(f'pristine record is not valid JSON: {exc}') from exc
    if not isinstance(rec, dict):
        raise DiskVerifyError('pristine record must be a JSON object')

    errors: list[str] = []
    if rec.get('schema_version') != 1:
        errors.append(f'unsupported record schema_version: {rec.get("schema_version")!r}')
    if rec.get('kind') != PRISTINE_RECORD_KIND:
        errors.append(f'unexpected record kind: {rec.get("kind")!r}')
    if rec.get('filename') != disk_path.name:
        errors.append(f'record filename {rec.get("filename")!r} != {disk_path.name!r}')
    if rec.get('backing_chain_length') != 1:
        errors.append(f'record backing_chain_length {rec.get("backing_chain_length")!r} != 1')
    if rec.get('bytes') != disk_bytes:
        errors.append(f'record bytes {rec.get("bytes")} != actual {disk_bytes}')
    if rec.get('virtual_size') != virtual_size:
        errors.append(f'record virtual_size {rec.get("virtual_size")} != actual {virtual_size}')
    if rec.get('sha256') != disk_sha256:
        errors.append('record disk sha256 mismatch')
    if rec.get('sha512') != disk_sha512:
        errors.append('record disk sha512 mismatch')

    art = pin['artifact']
    if rec.get('iso_sha512') != art['sha512']:
        errors.append('record iso_sha512 disagrees with pin')
    if 'sha256' in art and rec.get('iso_sha256') != art['sha256']:
        errors.append('record iso_sha256 disagrees with pin')

    if expected_verify_receipt_sha256 is not None and 'verify_receipt_sha256' in rec:
        if rec['verify_receipt_sha256'] != expected_verify_receipt_sha256:
            errors.append('record verify_receipt_sha256 disagrees with supplied verify receipt')

    gpt = stopped_readback.get('gpt') or {}
    kern = stopped_readback.get('kernel') or {}
    pkgs = stopped_readback.get('packages') or {}
    if rec.get('root_partuuid') != gpt.get('root_part_guid'):
        errors.append(f'record root_partuuid {rec.get("root_partuuid")!r} != disk {gpt.get("root_part_guid")!r}')
    if rec.get('vmlinuz_sha256') != kern.get('vmlinuz_sha256'):
        errors.append('record vmlinuz_sha256 disagrees with stopped-disk /boot/vmlinuz')
    if rec.get('installed_package_count') != pkgs.get('installed_count'):
        errors.append(
            f'record installed_package_count {rec.get("installed_package_count")} != disk {pkgs.get("installed_count")}'
        )
    if rec.get('installed_manifest_sha256') != pkgs.get('manifest_sha256'):
        errors.append('record installed_manifest_sha256 disagrees with stopped-disk dpkg manifest')
    return rec, errors
