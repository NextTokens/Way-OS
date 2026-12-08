#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline ISO-9660/Rock Ridge inspection, archive-policy binding, and sealed initrd builder.

Operates strictly offline and read-only on authenticated local Debian 13 installation
media or kernel-sealed anonymous memfds. Never performs network downloads and never
modifies ISO bytes.
"""
from __future__ import annotations

import fcntl
import gzip
import hashlib
import importlib.util
import io
import lzma
import os
from pathlib import Path
import re
import resource
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, BinaryIO

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import preseed  # noqa: E402

MIN_ISO_BYTES = 17 * 2048
MAX_ISO_BYTES = 4 * 1024 * 1024 * 1024
MAX_POLICY_BYTES = 256 * 1024
MAX_TSV_BYTES = 8 * 1024 * 1024
SUBPROCESS_TIMEOUT = 60

REQUIRED_MEMFD_SEALS = (
    fcntl.F_SEAL_WRITE
    | fcntl.F_SEAL_GROW
    | fcntl.F_SEAL_SHRINK
    | fcntl.F_SEAL_SEAL
)

ARCH_INSTALL_DIR = {
    'amd64': 'install.amd',
}

# Packages required on a minimal offline Debian 13 builder disk for WayLinux image builds.
BUILDER_REQUIRED_PACKAGES = (
    'apparmor',
    'base-files',
    'ca-certificates',
    'dbus',
    'debian-archive-keyring',
    'dhcpcd-base',
    'dosfstools',
    'dpkg',
    'e2fsprogs',
    'grub-pc',
    'ifupdown',
    'iproute2',
    'kmod',
    'linux-image-amd64',
    'python3',
    'python3.13-minimal',
    'sqv',
    'sudo',
    'systemd',
    'systemd-sysv',
    'util-linux',
)

BUILDER_FORBIDDEN_PACKAGES = (
    'openssh-server',
    'telnetd',
    'rsh-server',
)

ENV_VAL_RE = re.compile(r'^([A-Z0-9_]+)="([^"\n]*)"$')
FPR_RE = re.compile(r'^[0-9A-F]{40}$|^[0-9A-F]{64}$')
HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
HEX128_RE = re.compile(r'^[0-9a-f]{128}$')
PKG_TSV_HEADER = ('package', 'version', 'architecture', 'priority', 'size', 'sha256', 'filename')


class ProvenanceError(RuntimeError):
    """Fail-closed ISO, archive-policy, or package provenance refusal."""


def _limit_core() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_and_sha512_file(path: Path) -> tuple[str, str, int]:
    """Stream a regular non-symlink file and return (sha256, sha512, byte_count)."""
    try:
        st = path.lstat()
    except OSError as exc:
        raise ProvenanceError(f'cannot stat {path}: {exc.strerror or exc}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise ProvenanceError(f'not a regular file (symlinks refused): {path}')
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    total = 0
    with path.open('rb') as fh:
        while True:
            chunk = fh.read(4 * 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            h256.update(chunk)
            h512.update(chunk)
    return h256.hexdigest(), h512.hexdigest(), total


def read_regular_bytes(path: Path, limit: int, label: str) -> bytes:
    """Read a regular non-symlink file strictly within limit."""
    try:
        st = path.lstat()
    except OSError as exc:
        raise ProvenanceError(f'{label}: cannot stat {path}: {exc.strerror or exc}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise ProvenanceError(f'{label}: not a regular file (symlinks refused): {path}')
    if st.st_size > limit:
        raise ProvenanceError(f'{label}: size {st.st_size} exceeds limit {limit}: {path}')
    raw = path.read_bytes()
    if len(raw) > limit:
        raise ProvenanceError(f'{label}: grew past limit {limit}: {path}')
    return raw


def load_check_sources(repo_root: Path):
    """Load tools/check-sources.py parser primitives."""
    path = repo_root / 'tools/check-sources.py'
    if not path.is_file() or path.is_symlink():
        raise ProvenanceError(f'cannot locate tools/check-sources.py under {repo_root}')
    spec = importlib.util.spec_from_file_location('way_signed_check_sources', path)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def load_archive_policy(
    repo_root: Path,
    *,
    image_env: Path | None = None,
    archive_pins: Path | None = None,
) -> dict[str, Any]:
    """Read WayLinux's tracked Debian archive signing keys and snapshot pins."""
    env_path = image_env or (repo_root / 'tools/instance/debian/image.env')
    pins_path = archive_pins or (repo_root / 'tools/instance/debian/archive-pins')

    env_raw = read_regular_bytes(env_path, MAX_POLICY_BYTES, 'image.env')
    try:
        env_text = env_raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ProvenanceError(f'image.env is not valid UTF-8: {env_path}') from exc

    vals: dict[str, str] = {}
    for line in env_text.splitlines():
        m = ENV_VAL_RE.fullmatch(line.strip())
        if m:
            vals[m.group(1)] = m.group(2)

    archive_key = vals.get('WL_ARCHIVE_KEY', '')
    security_key = vals.get('WL_ARCHIVE_SECURITY_KEY', '')
    if not FPR_RE.fullmatch(archive_key):
        raise ProvenanceError(f'image.env missing valid WL_ARCHIVE_KEY: {env_path}')
    if not FPR_RE.fullmatch(security_key):
        raise ProvenanceError(f'image.env missing valid WL_ARCHIVE_SECURITY_KEY: {env_path}')

    cs = load_check_sources(repo_root)
    read_regular_bytes(pins_path, MAX_POLICY_BYTES, 'archive-pins')
    try:
        snapshot, indexes = cs.pins(pins_path)
    except Exception as exc:
        raise ProvenanceError(f'archive-pins rejected by check-sources.pins: {exc}') from exc

    return {
        'image_env_path': str(env_path),
        'image_env_sha256': sha256_bytes(env_raw),
        'archive_pins_path': str(pins_path),
        'archive_pins_sha256': sha256_bytes(pins_path.read_bytes()),
        'archive_key_fingerprint': archive_key,
        'archive_security_key_fingerprint': security_key,
        'archive_components': vals.get('WL_ARCHIVE_COMPONENTS', ''),
        'snapshot': snapshot,
        'indexes': {k: {'import': v[0], 'sha256': v[1]} for k, v in sorted(indexes.items())},
    }


def verify_keyring_extracts_policy_keys(
    keyring_pgp_bytes: bytes,
    archive_policy: dict[str, Any],
    keyring_py: Path,
    *,
    tmp_dir: Path | None = None,
) -> dict[str, str]:
    """Prove tools/instance/debian/keyring.py extracts both pinned archive keys."""
    if not keyring_py.is_file() or keyring_py.is_symlink():
        raise ProvenanceError(f'keyring tool missing or symlink: {keyring_py}')
    if tmp_dir is not None:
        tmp_dir.mkdir(parents=True, exist_ok=True)
    extracted: dict[str, str] = {}
    with tempfile.TemporaryDirectory(
        dir=str(tmp_dir) if tmp_dir is not None else None,
        prefix='way-kr-check-',
    ) as td:
        os.chmod(td, 0o700)
        kr_file = Path(td) / 'debian-archive-keyring.pgp'
        kr_file.write_bytes(keyring_pgp_bytes)
        for label, fpr in (
            ('archive', archive_policy['archive_key_fingerprint']),
            ('security', archive_policy['archive_security_key_fingerprint']),
        ):
            out_pgp = Path(td) / f'{label}.pgp'
            proc = subprocess.run(
                [sys.executable, '-I', '-B', str(keyring_py), fpr, str(out_pgp), str(kr_file)],
                capture_output=True,
                text=True,
                timeout=SUBPROCESS_TIMEOUT,
                preexec_fn=_limit_core,
                check=False,
            )
            if proc.returncode != 0 or not out_pgp.is_file() or out_pgp.stat().st_size == 0:
                detail = proc.stderr.strip() or proc.stdout.strip() or f'exit {proc.returncode}'
                raise ProvenanceError(f'keyring.py failed to extract {label} key {fpr}: {detail}')
            extracted[label] = proc.stdout.strip()
    return extracted


def create_sealed_memfd(name: str, data: bytes) -> int:
    """Write bytes into an anonymous Linux memfd with full kernel immutability seals."""
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError('short write to memfd')
            total += written
        os.lseek(fd, 0, os.SEEK_SET)
        os.fchmod(fd, 0o400)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, REQUIRED_MEMFD_SEALS)
        got = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        if (got & REQUIRED_MEMFD_SEALS) != REQUIRED_MEMFD_SEALS:
            raise ProvenanceError(f'memfd {name} failed to seal ({got:#x})')
        return fd
    except Exception:
        os.close(fd)
        raise


def verify_sealed_fd(fd: int, *, require_sealed: bool = True) -> os.stat_result:
    """Validate an open regular file descriptor (and optional full kernel memfd seals)."""
    if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
        raise ProvenanceError(f'invalid file descriptor: {fd!r}')
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ProvenanceError('descriptor is not a regular file')
    if st.st_size <= 0:
        raise ProvenanceError('descriptor is empty')
    if require_sealed:
        try:
            seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        except OSError as exc:
            raise ProvenanceError(f'descriptor does not support memfd seals: {exc}') from exc
        if (seals & REQUIRED_MEMFD_SEALS) != REQUIRED_MEMFD_SEALS:
            raise ProvenanceError(f'descriptor missing required immutability seals ({seals:#x})')
    return st


def parse_iso9660_pvd_from_fd(fd: int) -> dict[str, Any]:
    """Read and validate ISO-9660 Primary Volume Descriptor (sector 16) via pread."""
    st = os.fstat(fd)
    if st.st_size < MIN_ISO_BYTES:
        raise ProvenanceError('ISO too short to contain Primary Volume Descriptor')
    pvd = os.pread(fd, 2048, 16 * 2048)
    if len(pvd) != 2048 or pvd[0] != 1 or pvd[1:6] != b'CD001' or pvd[6] != 1:
        raise ProvenanceError('invalid ISO-9660 Primary Volume Descriptor header')
    try:
        vol_id = pvd[40:72].decode('ascii').rstrip(' ')
    except UnicodeDecodeError as exc:
        raise ProvenanceError('non-ASCII ISO-9660 volume identifier') from exc
    if not vol_id or not all(32 <= ord(c) < 127 for c in vol_id):
        raise ProvenanceError('invalid ISO-9660 volume identifier')
    vol_blocks_le = struct.unpack_from('<I', pvd, 80)[0]
    vol_blocks_be = struct.unpack_from('>I', pvd, 84)[0]
    if vol_blocks_le != vol_blocks_be or vol_blocks_le == 0:
        raise ProvenanceError('ISO-9660 PVD volume space size LE/BE mismatch')
    block_le = struct.unpack_from('<H', pvd, 128)[0]
    block_be = struct.unpack_from('>H', pvd, 130)[0]
    if block_le != block_be or block_le != 2048:
        raise ProvenanceError(f'unexpected ISO-9660 logical block size: {block_le}/{block_be}')
    if vol_blocks_le * 2048 > st.st_size:
        raise ProvenanceError('ISO-9660 image truncated relative to PVD volume space size')
    root_rec = pvd[156:190]
    if root_rec[0] < 34:
        raise ProvenanceError('invalid ISO-9660 root directory record')
    root_extent = struct.unpack_from('<I', root_rec, 2)[0]
    root_size = struct.unpack_from('<I', root_rec, 10)[0]
    max_sec = min(49, st.st_size // 2048)
    term_sector = None
    for sec in range(17, max_sec):
        hdr = os.pread(fd, 7, sec * 2048)
        if len(hdr) == 7 and hdr[1:6] == b'CD001' and hdr[6] == 1 and hdr[0] == 255:
            term_sector = sec
            break
    if term_sector is None:
        raise ProvenanceError('missing ISO-9660 Volume Descriptor Set Terminator')
    return {
        'volume_id': vol_id,
        'volume_space_blocks': vol_blocks_le,
        'logical_block_size': block_le,
        'terminator_sector': term_sector,
        'root_extent': root_extent,
        'root_size': root_size,
    }


def _parse_susp_rock_ridge(
    fd: int, su_bytes: bytes, block_size: int
) -> tuple[str | None, bool]:
    """Parse Rock Ridge NM (alternate name), PX (symlink mode), and CE continuations."""
    nm_parts: list[bytes] = []
    is_symlink = False

    def _walk(buf: bytes, depth: int = 0) -> None:
        nonlocal is_symlink
        if depth > 8:
            return
        pos = 0
        n = len(buf)
        while pos + 4 <= n:
            sig = buf[pos:pos + 2]
            length = buf[pos + 2]
            if length < 4 or pos + length > n:
                break
            entry = buf[pos:pos + length]
            if sig == b'NM' and length >= 5:
                flags = entry[4]
                if not (flags & 0x06):
                    nm_parts.append(entry[5:])
            elif sig == b'PX' and length >= 12:
                mode = struct.unpack_from('<I', entry, 4)[0]
                if stat.S_ISLNK(mode):
                    is_symlink = True
            elif sig == b'CE' and length >= 28:
                ce_block = struct.unpack_from('<I', entry, 4)[0]
                ce_off = struct.unpack_from('<I', entry, 12)[0]
                ce_len = struct.unpack_from('<I', entry, 20)[0]
                if ce_len <= 65536:
                    ce_buf = os.pread(fd, ce_len, ce_block * block_size + ce_off)
                    _walk(ce_buf, depth + 1)
            elif sig == b'ST':
                break
            pos += length

    _walk(su_bytes)
    if nm_parts:
        return b''.join(nm_parts).decode('utf-8', 'surrogateescape'), is_symlink
    return None, is_symlink


class ISO9660Reader:
    """Strictly read-only pure-Python ISO-9660 + Rock Ridge reader over an open fd."""

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.size = os.fstat(fd).st_size
        self.pvd = parse_iso9660_pvd_from_fd(fd)
        self.block_size = self.pvd['logical_block_size']
        self._dir_cache: dict[tuple[int, int], dict[str, dict[str, Any]]] = {}

    def _read_dir(self, extent: int, size: int) -> dict[str, dict[str, Any]]:
        key = (extent, size)
        cached = self._dir_cache.get(key)
        if cached is not None:
            return cached
        if size > 16 * 1024 * 1024:
            raise ProvenanceError(f'ISO directory too large: {size}')
        data = os.pread(self.fd, size, extent * self.block_size)
        entries: dict[str, dict[str, Any]] = {}
        pos = 0
        while pos < len(data):
            rec_len = data[pos]
            if rec_len == 0:
                next_sec = ((pos // self.block_size) + 1) * self.block_size
                if next_sec <= pos:
                    break
                pos = next_sec
                continue
            if rec_len < 34 or pos + rec_len > len(data):
                break
            rec = data[pos:pos + rec_len]
            ext = struct.unpack_from('<I', rec, 2)[0]
            data_len = struct.unpack_from('<I', rec, 10)[0]
            flags = rec[25]
            name_len = rec[32]
            raw_name = rec[33:33 + name_len]
            su_start = 33 + name_len + (0 if (name_len % 2 == 1) else 1)
            su_bytes = rec[su_start:] if su_start < rec_len else b''
            is_dir = bool(flags & 0x02)
            pos += rec_len
            if raw_name in (b'\x00', b'\x01'):
                continue
            rr_name, is_symlink = _parse_susp_rock_ridge(self.fd, su_bytes, self.block_size)
            if rr_name is not None:
                name = rr_name
            else:
                name = raw_name.decode('ascii', 'replace')
                if ';1' in name:
                    name = name.split(';1', 1)[0]
                if not is_dir and name.endswith('.'):
                    name = name[:-1]
            entries[name] = {
                'name': name,
                'extent': ext,
                'size': data_len,
                'is_dir': is_dir,
                'is_symlink': is_symlink,
            }
        self._dir_cache[key] = entries
        return entries

    def lookup(self, iso_path: str) -> dict[str, Any]:
        parts = [p for p in iso_path.strip('/').split('/') if p and p != '.']
        cur = {
            'name': '/',
            'extent': self.pvd['root_extent'],
            'size': self.pvd['root_size'],
            'is_dir': True,
            'is_symlink': False,
        }
        for part in parts:
            if not cur['is_dir']:
                raise FileNotFoundError(f'not a directory along {iso_path}')
            entries = self._read_dir(cur['extent'], cur['size'])
            if part not in entries:
                raise FileNotFoundError(f'ISO path not found: {iso_path}')
            cur = entries[part]
        return cur

    def read_bytes(self, iso_path: str, *, max_bytes: int = 160 * 1024 * 1024) -> bytes:
        node = self.lookup(iso_path)
        if node['is_dir'] or node['is_symlink']:
            raise ProvenanceError(f'{iso_path} is not a regular ISO file')
        size = node['size']
        if size > max_bytes:
            raise ProvenanceError(f'{iso_path} exceeds read limit ({size} > {max_bytes})')
        off = node['extent'] * self.block_size
        if off + size > self.size:
            raise ProvenanceError(f'{iso_path} extends past end of ISO')
        out = bytearray()
        remaining = size
        cursor = off
        while remaining > 0:
            chunk = os.pread(self.fd, min(remaining, 4 * 1024 * 1024), cursor)
            if not chunk:
                raise ProvenanceError(f'unexpected EOF reading {iso_path}')
            out.extend(chunk)
            cursor += len(chunk)
            remaining -= len(chunk)
        return bytes(out)

    def hash_file(self, iso_path: str) -> tuple[int, str, str]:
        """Return (size, sha256_hex, md5_hex) by streaming from the ISO fd."""
        node = self.lookup(iso_path)
        if node['is_dir'] or node['is_symlink']:
            raise ProvenanceError(f'{iso_path} is not a regular ISO file')
        size = node['size']
        off = node['extent'] * self.block_size
        if off + size > self.size:
            raise ProvenanceError(f'{iso_path} extends past end of ISO')
        h256 = hashlib.sha256()
        hmd5 = hashlib.md5()
        remaining = size
        cursor = off
        while remaining > 0:
            chunk = os.pread(self.fd, min(remaining, 4 * 1024 * 1024), cursor)
            if not chunk:
                raise ProvenanceError(f'unexpected EOF hashing {iso_path}')
            h256.update(chunk)
            hmd5.update(chunk)
            cursor += len(chunk)
            remaining -= len(chunk)
        return size, h256.hexdigest(), hmd5.hexdigest()


def extract_deb_member(deb_bytes: bytes, *, section: str, member_path: str) -> bytes:
    """Extract one regular file from an in-memory Debian .deb archive."""
    if not deb_bytes.startswith(b'!<arch>\n'):
        raise ProvenanceError('not a valid ar/.deb archive')
    pos = 8
    tar_name = None
    tar_bytes = None
    while pos + 60 <= len(deb_bytes):
        hdr = deb_bytes[pos:pos + 60]
        pos += 60
        if hdr[58:60] != b'`\n':
            raise ProvenanceError(f'malformed ar header at offset {pos - 60}')
        name = hdr[0:16].decode('ascii', 'replace').strip().rstrip('/')
        size = int(hdr[48:58].decode('ascii').strip())
        if pos + size > len(deb_bytes):
            raise ProvenanceError(f'truncated ar member {name}')
        payload = deb_bytes[pos:pos + size]
        pos += size + (size & 1)
        if name.startswith(f'{section}.tar'):
            tar_name = name
            tar_bytes = payload
            break
    if tar_bytes is None or tar_name is None:
        raise ProvenanceError(f'{section}.tar.* not found in .deb')

    target_norm = member_path.lstrip('./')
    raw_stream: BinaryIO
    if tar_name.endswith('.xz'):
        raw_stream = lzma.LZMAFile(io.BytesIO(tar_bytes), mode='rb')
    elif tar_name.endswith('.gz'):
        raw_stream = gzip.GzipFile(fileobj=io.BytesIO(tar_bytes), mode='rb')
    elif tar_name.endswith('.tar'):
        raw_stream = io.BytesIO(tar_bytes)
    else:
        raise ProvenanceError(f'unsupported .deb tar compression: {tar_name}')

    with raw_stream:
        with tarfile.open(fileobj=raw_stream, mode='r|') as tf:
            for info in tf:
                if info.name.lstrip('./') == target_norm:
                    if not info.isfile():
                        raise ProvenanceError(f'member {member_path} is not a regular file')
                    extracted = tf.extractfile(info)
                    if extracted is None:
                        raise ProvenanceError(f'member {member_path} cannot be extracted')
                    return extracted.read()
    raise ProvenanceError(f'member {member_path} not found in {tar_name}')


def parse_debian_packages_stanzas(text: str) -> dict[str, dict[str, str]]:
    """Parse Debian Packages or dpkg status stanzas into {Package: {field: value}}."""
    pkgs: dict[str, dict[str, str]] = {}
    for stanza in text.strip().split('\n\n'):
        entry: dict[str, str] = {}
        cur_key: str | None = None
        for line in stanza.splitlines():
            if not line:
                continue
            if line[0].isspace():
                if cur_key is not None:
                    entry[cur_key] += '\n' + line
                continue
            if ': ' in line:
                k, v = line.split(': ', 1)
                entry[k] = v
                cur_key = k
            elif line.endswith(':'):
                k = line[:-1]
                entry[k] = ''
                cur_key = k
        if 'Package' in entry:
            pkgs[entry['Package']] = entry
    return pkgs


def resolve_kernel_package(main_pkgs: dict[str, dict[str, str]], arch: str = 'amd64') -> tuple[str, str]:
    """Resolve concrete linux-image-<release> package from linux-image-<arch> Depends."""
    meta_name = f'linux-image-{arch}'
    meta = main_pkgs.get(meta_name)
    if meta is None:
        raise ProvenanceError(f'ISO main Packages missing {meta_name}')
    deps = meta.get('Depends', '')
    candidates: list[str] = []
    for group in deps.split(','):
        for alt in group.split('|'):
            tok = alt.strip().split()[0].split(':')[0] if alt.strip() else ''
            if tok.startswith('linux-image-') and tok.endswith(f'-{arch}') and tok != meta_name:
                if tok in main_pkgs and tok not in candidates:
                    candidates.append(tok)
    if len(candidates) != 1:
        raise ProvenanceError(
            f'expected 1 concrete kernel package under {meta_name} Depends, found {candidates}'
        )
    pkg = candidates[0]
    release = pkg[len('linux-image-'):]
    return pkg, release


def verify_offline_dependency_closure(
    main_pkgs: dict[str, dict[str, str]],
    required_pkgs: tuple[str, ...] = BUILDER_REQUIRED_PACKAGES,
) -> dict[str, Any]:
    """Verify 100% offline Pre-Depends + Depends closure inside ISO pool/main."""
    provides: dict[str, list[str]] = {}
    for name, d in main_pkgs.items():
        for prov_item in d.get('Provides', '').split(','):
            tok = prov_item.strip().split()[0].split(':')[0] if prov_item.strip() else ''
            if tok:
                provides.setdefault(tok, []).append(name)

    closure: set[str] = set(required_pkgs)
    for name, d in main_pkgs.items():
        if d.get('Priority') in ('required', 'important'):
            closure.add(name)

    missing_packages: list[str] = []
    missing_deps: dict[str, list[str]] = {}
    changed = True
    while changed:
        changed = False
        for pkg_name in sorted(closure):
            if pkg_name not in main_pkgs:
                if pkg_name not in missing_packages:
                    missing_packages.append(pkg_name)
                continue
            stanza = main_pkgs[pkg_name]
            for field in ('Pre-Depends', 'Depends'):
                dep_str = stanza.get(field, '')
                if not dep_str:
                    continue
                for group in dep_str.split(','):
                    group = group.strip()
                    if not group:
                        continue
                    alts = [a.strip().split()[0].split(':')[0] for a in group.split('|')]
                    chosen = None
                    for alt in alts:
                        if alt in closure:
                            chosen = alt
                            break
                    if chosen is None:
                        for alt in alts:
                            if alt in main_pkgs:
                                chosen = alt
                                if chosen not in closure:
                                    closure.add(chosen)
                                    changed = True
                                break
                    if chosen is None:
                        for alt in alts:
                            if alt in provides:
                                already = [p for p in provides[alt] if p in closure]
                                chosen = already[0] if already else provides[alt][0]
                                if chosen not in closure:
                                    closure.add(chosen)
                                    changed = True
                                break
                    if chosen is None:
                        missing_deps.setdefault(pkg_name, []).append(group)

    return {
        'ok': not missing_packages and not missing_deps,
        'required_packages': sorted(required_pkgs),
        'closure_package_count': len(closure),
        'closure_packages': sorted(closure),
        'missing_packages': missing_packages,
        'missing_dependencies': missing_deps,
    }


def ingest_local_iso_to_sealed_memfd(
    iso_path: Path,
    *,
    expected_sha512: str,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
    expected_volume_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Stream a regular local ISO into a kernel-sealed read-only memfd and verify digests."""
    try:
        st = iso_path.lstat()
    except OSError as exc:
        raise ProvenanceError(f'cannot stat ISO {iso_path}: {exc.strerror or exc}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise ProvenanceError(f'ISO path is not a regular file (symlinks refused): {iso_path}')
    if st.st_size < MIN_ISO_BYTES or st.st_size > MAX_ISO_BYTES:
        raise ProvenanceError(f'ISO size {st.st_size} outside valid ISO-9660 bounds')
    if expected_size is not None and st.st_size != expected_size:
        raise ProvenanceError(f'ISO size {st.st_size} != pinned {expected_size}')

    fd = os.memfd_create('way-debian-netinst-iso', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    total = 0
    try:
        with iso_path.open('rb') as src:
            while True:
                chunk = src.read(4 * 1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ISO_BYTES or (expected_size is not None and total > expected_size):
                    raise ProvenanceError('ISO stream grew past expected byte length')
                h256.update(chunk)
                h512.update(chunk)
                view = memoryview(chunk)
                off = 0
                while off < len(view):
                    w = os.write(fd, view[off:])
                    if w <= 0:
                        raise OSError('short write to ISO memfd')
                    off += w

        if expected_size is not None and total != expected_size:
            raise ProvenanceError(f'ISO byte count {total} != pinned {expected_size}')
        got256 = h256.hexdigest()
        got512 = h512.hexdigest()
        if got512 != expected_sha512:
            raise ProvenanceError(f'ISO SHA-512 mismatch: {got512} != {expected_sha512}')
        if expected_sha256 is not None and got256 != expected_sha256:
            raise ProvenanceError(f'ISO SHA-256 mismatch: {got256} != {expected_sha256}')

        os.lseek(fd, 0, os.SEEK_SET)
        os.fchmod(fd, 0o400)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, REQUIRED_MEMFD_SEALS)
        verify_sealed_fd(fd, require_sealed=True)
        pvd = parse_iso9660_pvd_from_fd(fd)
        if expected_volume_id is not None and pvd['volume_id'] != expected_volume_id:
            raise ProvenanceError(f'ISO volume ID {pvd["volume_id"]!r} != pinned {expected_volume_id!r}')
        return fd, {
            'mode': 'local-iso-memfd',
            'bytes': total,
            'sha256': got256,
            'sha512': got512,
            'pvd': pvd,
            'sealed_memfd': True,
        }
    except Exception:
        os.close(fd)
        raise


def verify_inherited_iso_memfd(
    inherited_fd: int,
    *,
    expected_sha512: str,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
    expected_volume_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Verify an already-open kernel-sealed read-only ISO memfd and return a private dup."""
    st = verify_sealed_fd(inherited_fd, require_sealed=True)
    if st.st_size < MIN_ISO_BYTES or st.st_size > MAX_ISO_BYTES:
        raise ProvenanceError(f'inherited ISO fd size {st.st_size} outside valid ISO-9660 bounds')
    if expected_size is not None and st.st_size != expected_size:
        raise ProvenanceError(f'inherited ISO fd size {st.st_size} != pinned {expected_size}')

    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    cursor = 0
    while cursor < st.st_size:
        chunk = os.pread(inherited_fd, 4 * 1024 * 1024, cursor)
        if not chunk:
            break
        h256.update(chunk)
        h512.update(chunk)
        cursor += len(chunk)
    if cursor != st.st_size:
        raise ProvenanceError(f'short read on inherited ISO fd ({cursor} != {st.st_size})')

    got256 = h256.hexdigest()
    got512 = h512.hexdigest()
    if got512 != expected_sha512:
        raise ProvenanceError(f'inherited ISO fd SHA-512 mismatch: {got512}')
    if expected_sha256 is not None and got256 != expected_sha256:
        raise ProvenanceError(f'inherited ISO fd SHA-256 mismatch: {got256}')
    pvd = parse_iso9660_pvd_from_fd(inherited_fd)
    if expected_volume_id is not None and pvd['volume_id'] != expected_volume_id:
        raise ProvenanceError(f'inherited ISO fd volume ID {pvd["volume_id"]!r} != pinned {expected_volume_id!r}')

    dup_fd = os.dup(inherited_fd)
    os.set_inheritable(dup_fd, False)
    return dup_fd, {
        'mode': 'inherited-memfd',
        'bytes': st.st_size,
        'sha256': got256,
        'sha512': got512,
        'pvd': pvd,
        'sealed_memfd': True,
    }


def hash_iso_fd_sha256(iso_fd: int, expected_size: int) -> str:
    """Recompute SHA-256 of an open ISO fd via os.pread."""
    h = hashlib.sha256()
    cursor = 0
    while cursor < expected_size:
        chunk = os.pread(iso_fd, 4 * 1024 * 1024, cursor)
        if not chunk:
            break
        h.update(chunk)
        cursor += len(chunk)
    if cursor != expected_size:
        raise ProvenanceError(f'short read during ISO sha256 verification ({cursor} != {expected_size})')
    return h.hexdigest()


def inspect_verified_iso_fd(
    fd: int,
    *,
    pin: dict[str, Any],
    repo_root: Path,
    archive_policy: dict[str, Any],
    verify_all_main_debs: bool = True,
    archive_installer_sha256sums: Path | None = None,
    keyring_py: Path | None = None,
    tmp_dir: Path | None = None,
) -> dict[str, Any]:
    """Inspect an authenticated Debian 13 netinst ISO fd for builder readiness and package provenance."""
    rel = pin['release']
    art = pin['artifact']
    arch = rel['architecture']
    codename = rel['codename']
    version = rel['version']
    point_version = '.'.join(version.split('.')[:2])
    install_dir = ARCH_INSTALL_DIR.get(arch)
    if install_dir is None:
        raise ProvenanceError(f'unsupported architecture for signed-installer builder: {arch!r}')

    st = os.fstat(fd)
    if 'size_bytes' in art and st.st_size != art['size_bytes']:
        raise ProvenanceError(f'ISO size {st.st_size} != pinned {art["size_bytes"]}')

    reader = ISO9660Reader(fd)
    pvd = reader.pvd
    if 'iso_volume_id' in art and pvd['volume_id'] != art['iso_volume_id']:
        raise ProvenanceError(f'ISO volume ID {pvd["volume_id"]!r} != pinned {art["iso_volume_id"]!r}')

    disk_info = reader.read_bytes('/.disk/info', max_bytes=4096).decode('utf-8').strip()
    disk_cd_type = reader.read_bytes('/.disk/cd_type', max_bytes=256).decode('utf-8').strip()
    disk_base_components = reader.read_bytes('/.disk/base_components', max_bytes=256).decode('utf-8').strip()
    reader.lookup('/.disk/base_installable')
    if f'Debian GNU/Linux {version}' not in disk_info:
        raise ProvenanceError(f'/.disk/info does not match pinned version {version}: {disk_info!r}')
    if disk_cd_type != 'not_complete':
        raise ProvenanceError(f'unexpected /.disk/cd_type: {disk_cd_type!r}')
    if disk_base_components != 'main':
        raise ProvenanceError(f'unexpected /.disk/base_components: {disk_base_components!r}')

    vmlinuz_rel = f'{install_dir}/vmlinuz'
    initrd_rel = f'{install_dir}/initrd.gz'
    vmlinuz_size, vmlinuz_sha256, vmlinuz_md5 = reader.hash_file('/' + vmlinuz_rel)
    initrd_size, initrd_sha256, initrd_md5 = reader.hash_file('/' + initrd_rel)

    archive_crosscheck: dict[str, Any] = {'checked': False}
    if archive_installer_sha256sums is not None:
        sums_raw = read_regular_bytes(
            archive_installer_sha256sums, MAX_POLICY_BYTES, 'archive-installer-sha256sums'
        )
        sums_sha = sha256_bytes(sums_raw)
        at_pin = pin.get('archive_trust') or {}
        pinned_sums_sha = at_pin.get('installer_sha256sums_sha256')
        if pinned_sums_sha and sums_sha != pinned_sums_sha:
            raise ProvenanceError(
                f'archive installer SHA256SUMS digest {sums_sha} != pinned {pinned_sums_sha}'
            )
        archive_map: dict[str, str] = {}
        for line in sums_raw.decode('ascii').splitlines():
            parts = line.split()
            if len(parts) == 2:
                archive_map[parts[1]] = parts[0]
        if archive_map.get('./cdrom/vmlinuz') != vmlinuz_sha256 or archive_map.get('./cdrom/initrd.gz') != initrd_sha256:
            raise ProvenanceError(
                'ISO installer vmlinuz/initrd.gz disagree with archive-signed ./cdrom/{vmlinuz,initrd.gz}'
            )
        archive_crosscheck = {
            'checked': True,
            'archive_sums_sha256': sums_sha,
            'cdrom_vmlinuz_matches_iso': True,
            'cdrom_initrd_matches_iso': True,
        }

    md5sum_txt = reader.read_bytes('/md5sum.txt', max_bytes=4 * 1024 * 1024).decode('utf-8')
    md5_entries: dict[str, str] = {}
    for line in md5sum_txt.splitlines():
        m = re.match(r'^([0-9a-f]{32})\s+\./(.+)$', line.strip())
        if m:
            md5_entries[m.group(2)] = m.group(1)
    if md5_entries.get(vmlinuz_rel) != vmlinuz_md5:
        raise ProvenanceError(f'/md5sum.txt mismatch for {vmlinuz_rel}')
    if md5_entries.get(initrd_rel) != initrd_md5:
        raise ProvenanceError(f'/md5sum.txt mismatch for {initrd_rel}')

    release_bytes = reader.read_bytes(f'/dists/{codename}/Release', max_bytes=1024 * 1024)
    release_text = release_bytes.decode('utf-8')
    release_meta: dict[str, str] = {}
    release_sha256: dict[str, tuple[str, int]] = {}
    in_sha256 = False
    for line in release_text.splitlines():
        if line == 'SHA256:':
            in_sha256 = True
            continue
        if in_sha256:
            if line.startswith(' '):
                parts = line.split()
                if len(parts) == 3:
                    release_sha256[parts[2]] = (parts[0], int(parts[1]))
            else:
                in_sha256 = False
        elif ': ' in line and not line[0].isspace():
            k, v = line.split(': ', 1)
            release_meta[k] = v

    if release_meta.get('Codename') != codename or release_meta.get('Version') != point_version:
        raise ProvenanceError(
            f'ISO Release metadata ({release_meta.get("Codename")}, {release_meta.get("Version")}) '
            f'!= pinned ({codename}, {point_version})'
        )

    main_pkg_rel = f'main/binary-{arch}/Packages.gz'
    main_pkgs_gz = reader.read_bytes(f'/dists/{codename}/{main_pkg_rel}', max_bytes=8 * 1024 * 1024)
    exp_pkg_sha, exp_pkg_sz = release_sha256.get(main_pkg_rel, ('', -1))
    if sha256_bytes(main_pkgs_gz) != exp_pkg_sha or len(main_pkgs_gz) != exp_pkg_sz:
        raise ProvenanceError(f'{main_pkg_rel} does not match ISO Release SHA256')
    main_pkgs = parse_debian_packages_stanzas(gzip.decompress(main_pkgs_gz).decode('utf-8'))

    di_pkg_rel = f'main/debian-installer/binary-{arch}/Packages.gz'
    di_pkgs_gz = reader.read_bytes(f'/dists/{codename}/{di_pkg_rel}', max_bytes=4 * 1024 * 1024)
    exp_di_sha, exp_di_sz = release_sha256.get(di_pkg_rel, ('', -1))
    if sha256_bytes(di_pkgs_gz) != exp_di_sha or len(di_pkgs_gz) != exp_di_sz:
        raise ProvenanceError(f'{di_pkg_rel} does not match ISO Release SHA256')
    di_pkgs = parse_debian_packages_stanzas(gzip.decompress(di_pkgs_gz).decode('utf-8'))

    kernel_pkg, kernel_release = resolve_kernel_package(main_pkgs, arch=arch)
    required_with_kernel = tuple(sorted(set(BUILDER_REQUIRED_PACKAGES) | {kernel_pkg}))
    closure = verify_offline_dependency_closure(main_pkgs, required_pkgs=required_with_kernel)
    if not closure['ok']:
        raise ProvenanceError(f'offline builder dependency closure failed: {closure}')

    check_targets = sorted(main_pkgs.keys()) if verify_all_main_debs else closure['closure_packages']
    debs_verified = 0
    for pkg_name in check_targets:
        stanza = main_pkgs[pkg_name]
        rel_deb = stanza['Filename']
        exp_sz = int(stanza['Size'])
        exp_sha = stanza['SHA256']
        got_sz, got_sha, got_md5 = reader.hash_file('/' + rel_deb)
        if got_sz != exp_sz or got_sha != exp_sha:
            raise ProvenanceError(f'ISO package digest mismatch for {pkg_name} ({rel_deb})')
        if rel_deb in md5_entries and md5_entries[rel_deb] != got_md5:
            raise ProvenanceError(f'ISO /md5sum.txt mismatch for {rel_deb}')
        debs_verified += 1

    # Verify debian-archive-keyring.pgp extracts both WayLinux archive policy keys via keyring.py.
    kr_stanza = main_pkgs.get('debian-archive-keyring')
    if kr_stanza is None:
        raise ProvenanceError('ISO main Packages missing debian-archive-keyring')
    kr_deb = reader.read_bytes('/' + kr_stanza['Filename'])
    kr_pgp = extract_deb_member(kr_deb, section='data', member_path='./usr/share/keyrings/debian-archive-keyring.pgp')
    kr_pgp_sha256 = sha256_bytes(kr_pgp)
    kr_tool = keyring_py or (repo_root / 'tools/instance/debian/keyring.py')
    extracted_keys = verify_keyring_extracts_policy_keys(
        kr_pgp, archive_policy, kr_tool, tmp_dir=tmp_dir
    )

    # Verify python3.13-minimal ships /usr/lib/binfmt.d/python3.13.conf (tools/builder_guest.py).
    py_stanza = main_pkgs.get('python3.13-minimal')
    if py_stanza is None:
        raise ProvenanceError('ISO main Packages missing python3.13-minimal')
    py_deb = reader.read_bytes('/' + py_stanza['Filename'])
    binfmt_bytes = extract_deb_member(py_deb, section='data', member_path='./usr/lib/binfmt.d/python3.13.conf')
    if not binfmt_bytes.strip():
        raise ProvenanceError('python3.13.conf binfmt rule empty inside python3.13-minimal')

    # Verify installed kernel .deb vmlinuz matches /install.amd/vmlinuz and control/md5sums.
    kern_stanza = main_pkgs[kernel_pkg]
    kern_deb = reader.read_bytes('/' + kern_stanza['Filename'])
    inst_vmlinuz = extract_deb_member(kern_deb, section='data', member_path=f'./boot/vmlinuz-{kernel_release}')
    inst_vmlinuz_sha = sha256_bytes(inst_vmlinuz)
    inst_vmlinuz_md5 = hashlib.md5(inst_vmlinuz).hexdigest()
    if inst_vmlinuz_sha != vmlinuz_sha256:
        raise ProvenanceError(
            f'installed kernel {kernel_pkg} vmlinuz SHA-256 {inst_vmlinuz_sha} != ISO {vmlinuz_rel} {vmlinuz_sha256}'
        )
    kern_md5sums = extract_deb_member(kern_deb, section='control', member_path='./md5sums').decode('utf-8')
    if f'{inst_vmlinuz_md5}  boot/vmlinuz-{kernel_release}' not in kern_md5sums:
        raise ProvenanceError(f'{kernel_pkg} control md5sums does not match vmlinuz-{kernel_release}')

    # Verify initrd.gz carries official S30initrd-preseed and required storage/CD drivers.
    initrd_bytes = reader.read_bytes('/' + initrd_rel)
    initrd_members = preseed.list_cpio_newc_names(gzip.decompress(initrd_bytes))
    mod_prefix = f'usr/lib/modules/{kernel_release}/kernel'
    required_initrd_paths = (
        'usr/lib/debian-installer-startup.d/S30initrd-preseed',
        'usr/lib/preseed/preseed.sh',
        'usr/lib/finish-install.d/07preseed',
        f'{mod_prefix}/drivers/ata/ahci.ko.xz',
        f'{mod_prefix}/drivers/scsi/sr_mod.ko.xz',
        f'{mod_prefix}/drivers/cdrom/cdrom.ko.xz',
        f'{mod_prefix}/fs/isofs/isofs.ko.xz',
        f'{mod_prefix}/drivers/block/virtio_blk.ko.xz',
    )
    missing_initrd = [p for p in required_initrd_paths if p not in initrd_members]
    if missing_initrd:
        raise ProvenanceError(f'initrd.gz missing expected installer paths: {missing_initrd}')

    pinned_main_packages = {
        name: {
            'version': d['Version'],
            'architecture': d.get('Architecture', ''),
            'sha256': d['SHA256'],
            'size': int(d['Size']),
            'filename': d['Filename'],
            'priority': d.get('Priority', ''),
        }
        for name, d in sorted(main_pkgs.items())
    }
    main_packages_tsv_sha256 = sha256_bytes(format_iso_main_packages_tsv(pinned_main_packages).encode('utf-8'))

    return {
        'ok': True,
        'iso_bytes': st.st_size,
        'pvd': pvd,
        'disk_metadata': {
            'info': disk_info,
            'cd_type': disk_cd_type,
            'base_components': disk_base_components,
            'base_installable': True,
        },
        'release_metadata': {
            'origin': release_meta.get('Origin'),
            'suite': release_meta.get('Suite'),
            'version': release_meta.get('Version'),
            'codename': release_meta.get('Codename'),
            'date': release_meta.get('Date'),
            'release_sha256': sha256_bytes(release_bytes),
            'main_packages_gz_sha256': exp_pkg_sha,
            'di_packages_gz_sha256': exp_di_sha,
        },
        'installer_media': {
            'vmlinuz_bytes': vmlinuz_size,
            'vmlinuz_sha256': vmlinuz_sha256,
            'vmlinuz_md5': vmlinuz_md5,
            'initrd_bytes': initrd_size,
            'initrd_sha256': initrd_sha256,
            'initrd_md5': initrd_md5,
            'initrd_member_count': len(initrd_members),
            'initrd_required_paths_present': True,
            'archive_installer_crosscheck': archive_crosscheck,
        },
        'package_provenance': {
            'main_package_count': len(main_pkgs),
            'main_packages_tsv_sha256': main_packages_tsv_sha256,
            'di_udeb_count': len(di_pkgs),
            'md5sum_txt_entry_count': len(md5_entries),
            'main_debs_sha256_verified_count': debs_verified,
            'all_main_debs_verified': verify_all_main_debs and debs_verified == len(main_pkgs),
            'offline_builder_closure': closure,
            'debian_archive_keyring_pgp_sha256': kr_pgp_sha256,
            'keyring_py_extracted_keys': extracted_keys,
            'python313_binfmt_rule': binfmt_bytes.decode('utf-8').strip(),
            'installed_kernel_package': kernel_pkg,
            'installed_kernel_release': kernel_release,
            'installed_kernel_version': kern_stanza['Version'],
            'installed_kernel_vmlinuz_sha256': inst_vmlinuz_sha,
            'installed_kernel_vmlinuz_md5': inst_vmlinuz_md5,
            'installed_kernel_matches_installer_vmlinuz': inst_vmlinuz_sha == vmlinuz_sha256,
        },
        'main_packages_index': pinned_main_packages,
    }


def build_installer_boot_memfds(
    iso_fd: int,
    disposable_password_crypt: str,
    *,
    expected_vmlinuz_sha256: str,
    expected_initrd_sha256: str,
    template_path: Path,
    arch: str = 'amd64',
) -> tuple[int, int, dict[str, Any]]:
    """Build sealed read-only vmlinuz and initrd.gz+preseed.cpio.gz memfds from iso_fd."""
    install_dir = ARCH_INSTALL_DIR.get(arch)
    if install_dir is None:
        raise ProvenanceError(f'unsupported architecture: {arch!r}')
    reader = ISO9660Reader(iso_fd)
    vmlinuz = reader.read_bytes(f'/{install_dir}/vmlinuz')
    stock_initrd_gz = reader.read_bytes(f'/{install_dir}/initrd.gz')

    vmlinuz_sha = sha256_bytes(vmlinuz)
    stock_initrd_sha = sha256_bytes(stock_initrd_gz)
    if vmlinuz_sha != expected_vmlinuz_sha256:
        raise ProvenanceError(f'vmlinuz digest mismatch: {vmlinuz_sha} != {expected_vmlinuz_sha256}')
    if stock_initrd_sha != expected_initrd_sha256:
        raise ProvenanceError(f'stock initrd.gz digest mismatch: {stock_initrd_sha} != {expected_initrd_sha256}')

    preseed_bytes = preseed.render_preseed_cfg(disposable_password_crypt, template_path)
    preseed_cpio = preseed.build_cpio_newc_single_file('preseed.cfg', preseed_bytes, mode=0o100600)
    preseed_cpio_gz = gzip.compress(preseed_cpio, compresslevel=6, mtime=0)

    # Linux initramfs unpacker reads concatenated gzip streams when 4-byte aligned.
    pad = (-len(stock_initrd_gz)) % 4
    combined_initrd = stock_initrd_gz + (b'\x00' * pad) + preseed_cpio_gz

    vmlinuz_fd = create_sealed_memfd('way-di-vmlinuz', vmlinuz)
    try:
        initrd_fd = create_sealed_memfd('way-di-initrd-preseed', combined_initrd)
    except Exception:
        os.close(vmlinuz_fd)
        raise

    _, template_sha = preseed.read_regular_text(template_path)
    return vmlinuz_fd, initrd_fd, {
        'vmlinuz_bytes': len(vmlinuz),
        'vmlinuz_sha256': vmlinuz_sha,
        'stock_initrd_gz_bytes': len(stock_initrd_gz),
        'stock_initrd_gz_sha256': stock_initrd_sha,
        'preseed_template_sha256': template_sha,
        'preseed_cpio_gz_bytes': len(preseed_cpio_gz),
        'combined_initrd_bytes': len(combined_initrd),
        'alignment_pad_bytes': pad,
        'iso_modified': False,
    }


def format_iso_main_packages_tsv(main_packages_index: dict[str, dict[str, Any]]) -> str:
    """Serialize ISO main package table to canonical 7-column TSV."""
    lines = ['\t'.join(PKG_TSV_HEADER) + '\n']
    for pkg, info in sorted(main_packages_index.items()):
        lines.append(
            f'{pkg}\t{info["version"]}\t{info["architecture"]}\t{info["priority"]}\t'
            f'{info["size"]}\t{info["sha256"]}\t{info["filename"]}\n'
        )
    return ''.join(lines)


def load_iso_main_packages_tsv(path: Path) -> tuple[dict[str, dict[str, Any]], str]:
    """Load and validate a 7-column ISO main packages TSV file."""
    raw = read_regular_bytes(path, MAX_TSV_BYTES, 'iso-main-packages.tsv')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ProvenanceError(f'iso-main-packages.tsv is not valid UTF-8: {path}') from exc
    lines = text.splitlines()
    if not lines or tuple(lines[0].split('\t')) != PKG_TSV_HEADER:
        raise ProvenanceError(f'iso-main-packages.tsv missing expected header: {path}')
    pkgs: dict[str, dict[str, Any]] = {}
    for lineno, line in enumerate(lines[1:], 2):
        if not line.strip():
            continue
        parts = line.split('\t')
        if len(parts) != 7:
            raise ProvenanceError(f'iso-main-packages.tsv:{lineno}: expected 7 tab-separated columns')
        pkg, ver, arch, prio, size_s, sha, fname = parts
        if not pkg or not ver or not size_s.isdigit() or not HEX64_RE.fullmatch(sha):
            raise ProvenanceError(f'iso-main-packages.tsv:{lineno}: malformed package row for {pkg!r}')
        if pkg in pkgs:
            raise ProvenanceError(f'iso-main-packages.tsv:{lineno}: duplicate package {pkg!r}')
        pkgs[pkg] = {
            'version': ver,
            'architecture': arch,
            'priority': prio,
            'size': int(size_s),
            'sha256': sha,
            'filename': fname,
        }
    if not pkgs:
        raise ProvenanceError(f'iso-main-packages.tsv contains no package rows: {path}')
    return pkgs, sha256_bytes(raw)
