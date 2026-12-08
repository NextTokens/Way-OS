#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline host unit, integration, and negative-control tests for signed-installer builder.

Exercises tools/install-debian-builder.py, tools/signed-installer/{preseed,iso,readback_check}.py,
tools/verify-debian-installer.py, tools/readback.py, tools/release/ext4.py, and
tools/instance/debian/keyring.py completely offline with ZERO real VM launches.
"""
from __future__ import annotations

import errno
import fcntl
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import uuid
import zlib

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / 'tools'
SIGNED_DIR = TOOLS_DIR / 'signed-installer'
INSTALL_TOOL = TOOLS_DIR / 'install-debian-builder.py'
VERIFY_TOOL = TOOLS_DIR / 'verify-debian-installer.py'
KEYRING_PY = TOOLS_DIR / 'instance/debian/keyring.py'
TRACKED_PIN = SIGNED_DIR / 'debian-13.7.0-amd64-netinst.pin.json'
TRACKED_PRESEED = SIGNED_DIR / 'debian-13-builder.preseed'

for _p in (str(SIGNED_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import preseed as preseed_mod  # noqa: E402
import iso as iso_mod  # noqa: E402
import readback_check as rb_mod  # noqa: E402
import readback  # noqa: E402


def _load_install_module():
    spec = importlib.util.spec_from_file_location('way_install_debian_builder', INSTALL_TOOL)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


INSTALL_MOD = _load_install_module()


def _find_host_bin(toolroot_name: str, fallback_names: tuple[str, ...]) -> Path | None:
    """Prefer pinned tools/toolroot-bin when usable; fall back to host binary in unit tests."""
    cand = TOOLS_DIR / 'toolroot-bin' / toolroot_name
    if cand.is_file() and os.access(str(cand), os.X_OK):
        probe = subprocess.run([str(cand), '--version'], capture_output=True, check=False)
        if probe.returncode == 0:
            return cand
    for name in fallback_names:
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def _primary_key_packet_body(binary_keyring: bytes, want_fpr: str) -> bytes:
    i = 0
    total = len(binary_keyring)
    while i < total:
        lead = binary_keyring[i]
        if lead & 0x40:
            tag = lead & 0x3F
            first = binary_keyring[i + 1]
            if first < 192:
                length, i = first, i + 2
            elif first < 224:
                length, i = ((first - 192) << 8) + binary_keyring[i + 2] + 192, i + 3
            else:
                length, i = int.from_bytes(binary_keyring[i + 2:i + 6], 'big'), i + 6
        else:
            tag = (lead >> 2) & 0x0F
            size_octets = (1, 2, 4)[lead & 3]
            length = int.from_bytes(binary_keyring[i + 1:i + 1 + size_octets], 'big')
            i += 1 + size_octets
        body = binary_keyring[i:i + length]
        i += length
        if tag == 6 and body and body[0] == 4:
            fpr = hashlib.sha1(b'\x99' + len(body).to_bytes(2, 'big') + body).hexdigest().upper()
            if fpr == want_fpr:
                return body
    raise AssertionError(f'primary key packet for {want_fpr} not found')


def _make_ar_member(name: str, payload: bytes) -> bytes:
    hdr = (
        f'{name:<16}'
        f'{"0":<12}'
        f'{"0":<6}'
        f'{"0":<6}'
        f'{"100644":<8}'
        f'{len(payload):<10}'
        '`\n'
    ).encode('ascii')
    out = bytearray(hdr)
    out.extend(payload)
    if len(payload) & 1:
        out.append(ord('\n'))
    return bytes(out)


def _make_tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.GNU_FORMAT) as tf:
        for path, content in sorted(files.items()):
            info = tarfile.TarInfo(name=path)
            info.size = len(content)
            info.mode = 0o644
            info.mtime = 0
            tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _make_synthetic_deb(control_files: dict[str, bytes], data_files: dict[str, bytes]) -> bytes:
    out = bytearray(b'!<arch>\n')
    out.extend(_make_ar_member('debian-binary', b'2.0\n'))
    out.extend(_make_ar_member('control.tar.gz', _make_tar_gz(control_files)))
    out.extend(_make_ar_member('data.tar.gz', _make_tar_gz(data_files)))
    return bytes(out)


def _make_cpio_multi(files: dict[str, bytes]) -> bytes:
    archive = bytearray()
    for ino, (name, data) in enumerate(sorted(files.items()), 1):
        name_b = name.encode('ascii') + b'\x00'
        hdr = (
            b'070701'
            + f'{ino:08x}'.encode('ascii')
            + f'{0o100644:08x}'.encode('ascii')
            + b'00000000' * 2
            + b'00000001'
            + b'00000000'
            + f'{len(data):08x}'.encode('ascii')
            + b'00000000' * 4
            + f'{len(name_b):08x}'.encode('ascii')
            + b'00000000'
        )
        archive.extend(hdr)
        archive.extend(name_b)
        while len(archive) % 4:
            archive.append(0)
        archive.extend(data)
        while len(archive) % 4:
            archive.append(0)
    trailer_name = b'TRAILER!!!\x00'
    archive.extend(
        b'070701' + b'00000000' * 11 + f'{len(trailer_name):08x}'.encode('ascii') + b'00000000'
    )
    archive.extend(trailer_name)
    while len(archive) % 512:
        archive.append(0)
    return bytes(archive)


def _build_iso9660_rock_ridge(files: dict[str, bytes], *, volume_id: str) -> bytes:
    """Build a minimal valid ISO-9660 + Rock Ridge (NM) image from {path: bytes}."""
    block_size = 2048
    tree: dict[str, Any] = {}
    for raw_path, content in sorted(files.items()):
        parts = [p for p in raw_path.strip('/').split('/') if p]
        cur = tree
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        cur[parts[-1]] = content

    # Allocate sectors starting at sector 18 (16=PVD, 17=Terminator).
    sectors: list[bytearray] = [bytearray(block_size) for _ in range(18)]

    def _alloc(data: bytes) -> tuple[int, int]:
        start = len(sectors)
        size = len(data)
        nblocks = max(1, (size + block_size - 1) // block_size)
        for idx in range(nblocks):
            chunk = data[idx * block_size:(idx + 1) * block_size]
            blk = bytearray(block_size)
            blk[:len(chunk)] = chunk
            sectors.append(blk)
        return start, size

    def _make_dir_record(raw_id: bytes, extent: int, size: int, is_dir: bool, rr_name: str | None) -> bytes:
        su = b''
        if rr_name is not None:
            nm_b = rr_name.encode('utf-8')
            su = b'NM' + bytes([5 + len(nm_b), 1, 0]) + nm_b
        pad = 0 if (len(raw_id) % 2 == 1) else 1
        rec_len = 33 + len(raw_id) + pad + len(su)
        if rec_len % 2 == 1:
            su += b'\x00'
            rec_len += 1
        assert rec_len <= 254, f'dir record too long for {rr_name}'
        rec = bytearray(rec_len)
        rec[0] = rec_len
        struct.pack_into('<I', rec, 2, extent)
        struct.pack_into('>I', rec, 6, extent)
        struct.pack_into('<I', rec, 10, size)
        struct.pack_into('>I', rec, 14, size)
        rec[25] = 0x02 if is_dir else 0x00
        struct.pack_into('<H', rec, 28, 1)
        struct.pack_into('>H', rec, 30, 1)
        rec[32] = len(raw_id)
        rec[33:33 + len(raw_id)] = raw_id
        su_off = 33 + len(raw_id) + pad
        rec[su_off:su_off + len(su)] = su
        return bytes(rec)

    def _pack_dir(node: dict[str, Any], parent_extent: int, parent_size: int) -> tuple[int, int]:
        child_meta: list[tuple[str, int, int, bool]] = []
        for idx, (name, val) in enumerate(sorted(node.items())):
            if isinstance(val, dict):
                cext, csz = _pack_dir(val, 0, block_size)
                child_meta.append((name, cext, csz, True))
            else:
                fext, fsz = _alloc(val)
                child_meta.append((name, fext, fsz, False))

        # Two-pass directory extent sizing so self-record holds real extent & size.
        dir_buf = bytearray()

        def _append_rec(buf: bytearray, rec: bytes) -> None:
            rem = block_size - (len(buf) % block_size)
            if len(rec) > rem:
                buf.extend(bytes(rem))
            buf.extend(rec)

        def _render(self_ext: int, self_sz: int) -> bytes:
            buf = bytearray()
            _append_rec(buf, _make_dir_record(b'\x00', self_ext, self_sz, True, None))
            _append_rec(buf, _make_dir_record(b'\x01', parent_extent or self_ext, parent_size or self_sz, True, None))
            for idx, (name, cext, csz, is_dir) in enumerate(child_meta):
                short = f'F{idx:05d}'.encode('ascii') if is_dir else f'F{idx:05d}.BIN;1'.encode('ascii')
                _append_rec(buf, _make_dir_record(short, cext, csz, is_dir, name))
            if len(buf) % block_size:
                buf.extend(bytes(block_size - (len(buf) % block_size)))
            return bytes(buf)

        probe = _render(0, block_size)
        self_ext = len(sectors)
        self_sz = len(probe)
        rendered = _render(self_ext, self_sz)
        assert len(rendered) == self_sz
        _alloc(rendered)
        return self_ext, self_sz

    root_ext, root_sz = _pack_dir(tree, 0, 0)
    total_blocks = len(sectors)

    # Primary Volume Descriptor at sector 16.
    pvd = sectors[16]
    pvd[0] = 1
    pvd[1:6] = b'CD001'
    pvd[6] = 1
    pvd[8:40] = b'LINUX'.ljust(32, b' ')
    pvd[40:72] = volume_id.encode('ascii').ljust(32, b' ')[:32]
    struct.pack_into('<I', pvd, 80, total_blocks)
    struct.pack_into('>I', pvd, 84, total_blocks)
    struct.pack_into('<H', pvd, 120, 1)
    struct.pack_into('>H', pvd, 122, 1)
    struct.pack_into('<H', pvd, 124, 1)
    struct.pack_into('>H', pvd, 126, 1)
    struct.pack_into('<H', pvd, 128, block_size)
    struct.pack_into('>H', pvd, 130, block_size)
    root_rec = _make_dir_record(b'\x00', root_ext, root_sz, True, None)
    pvd[156:156 + len(root_rec)] = root_rec

    # Volume Descriptor Set Terminator at sector 17.
    term = sectors[17]
    term[0] = 255
    term[1:6] = b'CD001'
    term[6] = 1

    return b''.join(sectors)


def _write_gpt_raw_disk(raw_path: Path, ext4_path: Path, *, include_bios_grub: bool = True) -> uuid.UUID:
    """Assemble a real GPT raw disk image with partition 1 = ext4 and optional bios_grub."""
    ext4_bytes = ext4_path.read_bytes()
    p1_first_lba = 2048
    p1_sectors = (len(ext4_bytes) + 511) // 512
    p1_last_lba = p1_first_lba + p1_sectors - 1
    p2_first_lba = p1_last_lba + 1
    p2_last_lba = p2_first_lba + 2047  # 1 MiB bios_grub
    total_lba = p2_last_lba + 64
    disk_size = total_lba * 512

    root_part_guid = uuid.uuid4()
    bios_part_guid = uuid.uuid4()
    disk_guid = uuid.uuid4()

    entries = bytearray(128 * 128)
    # Partition 1: Linux filesystem root
    struct.pack_into('<16s16sQQQ', entries, 0,
                     rb_mod.LINUX_FS_TYPE_UUID.bytes_le, root_part_guid.bytes_le,
                     p1_first_lba, p1_last_lba, 0)
    if include_bios_grub:
        struct.pack_into('<16s16sQQQ', entries, 128,
                         rb_mod.BIOS_GRUB_TYPE_UUID.bytes_le, bios_part_guid.bytes_le,
                         p2_first_lba, p2_last_lba, 0)

    hdr = bytearray(92)
    hdr[0:8] = b'EFI PART'
    struct.pack_into('<I', hdr, 8, 0x00010000)
    struct.pack_into('<I', hdr, 12, 92)
    struct.pack_into('<Q', hdr, 24, 1)  # current LBA
    struct.pack_into('<Q', hdr, 32, total_lba - 1)  # backup LBA
    struct.pack_into('<Q', hdr, 40, 34)  # first usable LBA
    struct.pack_into('<Q', hdr, 48, total_lba - 34)  # last usable LBA
    hdr[56:72] = disk_guid.bytes_le
    struct.pack_into('<Q', hdr, 72, 2)  # partition entry array LBA
    struct.pack_into('<I', hdr, 80, 128)
    struct.pack_into('<I', hdr, 84, 128)
    struct.pack_into('<I', hdr, 88, zlib.crc32(entries) & 0xFFFFFFFF)
    struct.pack_into('<I', hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)

    with raw_path.open('wb') as fh:
        fh.truncate(disk_size)
        fh.seek(512)
        fh.write(hdr)
        fh.seek(2 * 512)
        fh.write(entries)
        fh.seek(p1_first_lba * 512)
        fh.write(ext4_bytes)
    return root_part_guid


class SignedInstallerBuilderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which('gpg') is None or shutil.which('gpgv') is None:
            raise unittest.SkipTest('gpg and gpgv are required for offline signed-installer tests')
        cls.qemu_img = _find_host_bin('qemu-img', ('qemu-img',))
        cls.mke2fs = _find_host_bin('mke2fs', ('mke2fs', '/sbin/mke2fs', '/usr/sbin/mke2fs'))
        if cls.qemu_img is None or cls.mke2fs is None:
            raise unittest.SkipTest('qemu-img and mke2fs are required for stopped-disk readback tests')

        scratch_root = Path(
            os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-signed-installer-builder-test')
        )
        scratch_root.mkdir(parents=True, exist_ok=True)
        cls._class_tmp = tempfile.TemporaryDirectory(prefix='sb-', dir=scratch_root)
        cls.base_dir = Path(cls._class_tmp.name)

        # Keep GNUPGHOME relative ('.' with cwd=cls.gnupg) so gpg-agent's UNIX socket stays
        # well below the 108-byte sun_path limit even inside deeply nested scratch paths.
        cls._gpg_tmp = None
        cls.gnupg = cls.base_dir / 'g'
        cls.gnupg.mkdir(mode=0o700)

        cls.gpg_env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'LC_ALL': 'C',
            'LANG': 'C',
            'GNUPGHOME': '.',
        }
        cls.cd_key = cls._create_key('Synthetic Debian CD Key <cd-test@example.invalid>')
        cls.archive_key = cls._create_key('Synthetic Archive Key <archive-test@example.invalid>')
        cls.security_key = cls._create_key('Synthetic Security Key <security-test@example.invalid>')
        cls.combined_archive_keyring = cls.archive_key['pgp'] + cls.security_key['pgp']

        cls.synthetic_policy = {
            'image_env_path': str(cls.base_dir / 'synthetic-image.env'),
            'image_env_sha256': '0' * 64,
            'archive_pins_path': str(ROOT / 'tools/instance/debian/archive-pins'),
            'archive_pins_sha256': iso_mod.sha256_bytes((ROOT / 'tools/instance/debian/archive-pins').read_bytes()),
            'archive_key_fingerprint': cls.archive_key['fpr'],
            'archive_security_key_fingerprint': cls.security_key['fpr'],
            'archive_components': 'main',
            'snapshot': iso_mod.load_archive_policy(ROOT)['snapshot'],
            'indexes': {},
        }
        cls.synthetic_image_env = cls.base_dir / 'synthetic-image.env'
        cls.synthetic_image_env.write_text(
            f'WL_ARCHIVE_KEY="{cls.archive_key["fpr"]}"\n'
            f'WL_ARCHIVE_SECURITY_KEY="{cls.security_key["fpr"]}"\n'
            'WL_ARCHIVE_COMPONENTS="main"\n',
            encoding='utf-8',
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, 'gpg_env') and hasattr(cls, 'gnupg') and cls.gnupg.is_dir() and shutil.which('gpgconf'):
            subprocess.run(['gpgconf', '--kill', 'gpg-agent'],
                           cwd=cls.gnupg, env=cls.gpg_env, capture_output=True, check=False)
        if getattr(cls, '_gpg_tmp', None) is not None:
            cls._gpg_tmp.cleanup()
        if hasattr(cls, '_class_tmp'):
            cls._class_tmp.cleanup()

    @classmethod
    def _create_key(cls, uid: str) -> dict[str, Any]:
        batch = (
            '%no-protection\n'
            'Key-Type: EDDSA\n'
            'Key-Curve: ed25519\n'
            'Key-Usage: sign\n'
            f'Name-Real: {uid.split(" <")[0]}\n'
            f'Name-Email: {uid.split("<")[1].rstrip(">")}\n'
            'Expire-Date: 0\n'
            '%commit\n'
        )
        subprocess.run(
            ['gpg', '--batch', '--quiet', '--gen-key'],
            input=batch.encode('utf-8'), cwd=cls.gnupg, env=cls.gpg_env, capture_output=True, check=True,
        )
        colons = subprocess.run(
            ['gpg', '--batch', '--with-colons', '--fingerprint', uid],
            cwd=cls.gnupg, env=cls.gpg_env, capture_output=True, text=True, check=True,
        ).stdout
        fpr = None
        for line in colons.splitlines():
            parts = line.split(':')
            if parts[0] == 'fpr':
                fpr = parts[9].upper()
                break
        assert fpr is not None
        pgp = subprocess.run(
            ['gpg', '--batch', '--export', fpr],
            cwd=cls.gnupg, env=cls.gpg_env, capture_output=True, check=True,
        ).stdout
        pkt_sha = hashlib.sha256(_primary_key_packet_body(pgp, fpr)).hexdigest()
        return {'uid': uid, 'fpr': fpr, 'pgp': pgp, 'pkt_sha256': pkt_sha}

    @classmethod
    def _sign_detached(cls, data_path: Path, sig_path: Path, fpr: str) -> None:
        subprocess.run(
            ['gpg', '--batch', '--yes', '--digest-algo', 'SHA256', '--local-user', fpr,
             '--detach-sign', '--output', str(sig_path.resolve()), str(data_path.resolve())],
            cwd=cls.gnupg, env=cls.gpg_env, capture_output=True, check=True,
        )

    def _build_synthetic_signed_iso_fixture(self, td: Path, *, tamper_deb: bool = False, omit_preseed_initrd: bool = False) -> dict[str, Any]:
        """Build a complete synthetic signed Debian 13.7.0 ISO, pin, checksums, and signatures."""
        krel = '6.12.107+deb13-amd64'
        kpkg = f'linux-image-{krel}'
        vmlinuz_bytes = b'SYNTHETIC-VMLINUZ-DEBIAN-13.7.0' + (b'\x00' * 128)
        vmlinuz_sha = hashlib.sha256(vmlinuz_bytes).hexdigest()
        vmlinuz_md5 = hashlib.md5(vmlinuz_bytes).hexdigest()

        initrd_files = {
            'usr/lib/preseed/preseed.sh': b'#!/bin/sh\n',
            'usr/lib/finish-install.d/07preseed': b'#!/bin/sh\n',
            f'usr/lib/modules/{krel}/kernel/drivers/ata/ahci.ko.xz': b'k',
            f'usr/lib/modules/{krel}/kernel/drivers/scsi/sr_mod.ko.xz': b'k',
            f'usr/lib/modules/{krel}/kernel/drivers/cdrom/cdrom.ko.xz': b'k',
            f'usr/lib/modules/{krel}/kernel/fs/isofs/isofs.ko.xz': b'k',
            f'usr/lib/modules/{krel}/kernel/drivers/block/virtio_blk.ko.xz': b'k',
        }
        if not omit_preseed_initrd:
            initrd_files['usr/lib/debian-installer-startup.d/S30initrd-preseed'] = b'#!/bin/sh\n'
        initrd_gz = gzip.compress(_make_cpio_multi(initrd_files), compresslevel=6, mtime=0)
        initrd_md5 = hashlib.md5(initrd_gz).hexdigest()

        iso_files: dict[str, bytes] = {
            '.disk/info': b'Debian GNU/Linux 13.7.0 "Trixie" - Synthetic amd64 NETINST\n',
            '.disk/cd_type': b'not_complete\n',
            '.disk/base_components': b'main\n',
            '.disk/base_installable': b'',
            'install.amd/vmlinuz': vmlinuz_bytes,
            'install.amd/initrd.gz': initrd_gz,
        }

        all_pkgs = sorted(set(iso_mod.BUILDER_REQUIRED_PACKAGES) | {kpkg})
        stanzas: list[str] = []
        md5_lines = [
            f'{vmlinuz_md5}  ./install.amd/vmlinuz\n',
            f'{initrd_md5}  ./install.amd/initrd.gz\n',
        ]
        pkg_versions: dict[str, tuple[str, str]] = {}

        for pkg in all_pkgs:
            ver = '6.12.107-1' if pkg == kpkg else '1.0-1'
            arch = 'all' if pkg in ('ca-certificates', 'debian-archive-keyring') else 'amd64'
            pkg_versions[pkg] = (ver, arch)
            ctrl = {'control': f'Package: {pkg}\nVersion: {ver}\nArchitecture: {arch}\n'.encode('utf-8')}
            data: dict[str, bytes] = {}
            if pkg == 'debian-archive-keyring':
                data['./usr/share/keyrings/debian-archive-keyring.pgp'] = self.combined_archive_keyring
            elif pkg == 'python3.13-minimal':
                data['./usr/lib/binfmt.d/python3.13.conf'] = b':python3.13:M::\\x0d\\x0a::/usr/bin/python3.13:\n'
            elif pkg == kpkg:
                data[f'./boot/vmlinuz-{krel}'] = vmlinuz_bytes
                ctrl['md5sums'] = f'{vmlinuz_md5}  boot/vmlinuz-{krel}\n'.encode('ascii')
            else:
                data[f'./usr/share/doc/{pkg}/README'] = f'{pkg}\n'.encode('utf-8')
            deb_bytes = _make_synthetic_deb(ctrl, data)
            rel_deb = f'pool/main/{pkg[0]}/{pkg}/{pkg}_{ver}_{arch}.deb'
            deb_sha = hashlib.sha256(deb_bytes).hexdigest()
            deb_md5 = hashlib.md5(deb_bytes).hexdigest()
            iso_files[rel_deb] = (deb_bytes[:-1] + bytes([deb_bytes[-1] ^ 0xFF])) if (tamper_deb and pkg == 'apparmor') else deb_bytes
            md5_lines.append(f'{deb_md5}  ./{rel_deb}\n')
            depends_line = f'Depends: {kpkg}\n' if pkg == 'linux-image-amd64' else ''
            stanzas.append(
                f'Package: {pkg}\n'
                f'Version: {ver}\n'
                f'Architecture: {arch}\n'
                f'Priority: required\n'
                f'{depends_line}'
                f'Filename: {rel_deb}\n'
                f'Size: {len(deb_bytes)}\n'
                f'SHA256: {deb_sha}\n'
            )

        main_pkgs_gz = gzip.compress(('\n'.join(stanzas) + '\n').encode('utf-8'), compresslevel=6, mtime=0)
        di_pkgs_gz = gzip.compress(
            b'Package: preseed-common\nVersion: 1.120\nArchitecture: all\n\n', compresslevel=6, mtime=0
        )
        iso_files['dists/trixie/main/binary-amd64/Packages.gz'] = main_pkgs_gz
        iso_files['dists/trixie/main/debian-installer/binary-amd64/Packages.gz'] = di_pkgs_gz
        release_txt = (
            'Origin: Debian\n'
            'Suite: stable\n'
            'Version: 13.7\n'
            'Codename: trixie\n'
            'Date: Sat, 12 Sep 2026 07:55:41 UTC\n'
            'SHA256:\n'
            f' {hashlib.sha256(main_pkgs_gz).hexdigest()} {len(main_pkgs_gz)} main/binary-amd64/Packages.gz\n'
            f' {hashlib.sha256(di_pkgs_gz).hexdigest()} {len(di_pkgs_gz)} main/debian-installer/binary-amd64/Packages.gz\n'
        ).encode('utf-8')
        iso_files['dists/trixie/Release'] = release_txt
        iso_files['md5sum.txt'] = ''.join(md5_lines).encode('ascii')

        vol_id = 'Debian 13.7.0 amd64 n'
        iso_bytes = _build_iso9660_rock_ridge(iso_files, volume_id=vol_id)
        iso_path = td / 'debian-13.7.0-amd64-netinst.iso'
        iso_path.write_bytes(iso_bytes)
        iso_sha512 = hashlib.sha512(iso_bytes).hexdigest()
        iso_sha256 = hashlib.sha256(iso_bytes).hexdigest()

        sums512 = td / 'SHA512SUMS'
        sums512.write_text(f'{iso_sha512}  debian-13.7.0-amd64-netinst.iso\n', encoding='ascii')
        sig512 = td / 'SHA512SUMS.sign'
        self._sign_detached(sums512, sig512, self.cd_key['fpr'])

        sums256 = td / 'SHA256SUMS'
        sums256.write_text(f'{iso_sha256}  debian-13.7.0-amd64-netinst.iso\n', encoding='ascii')
        sig256 = td / 'SHA256SUMS.sign'
        self._sign_detached(sums256, sig256, self.cd_key['fpr'])

        keyring_path = td / 'cd-role-keys.pgp'
        keyring_path.write_bytes(self.cd_key['pgp'])

        pin = {
            'schema_version': 1,
            'kind': 'debian-signed-installer-pin',
            'release': {
                'distribution': 'debian',
                'major': '13',
                'codename': 'trixie',
                'version': '13.7.0',
                'architecture': 'amd64',
                'media_type': 'netinst',
            },
            'signer': {
                'fingerprint': self.cd_key['fpr'],
                'allowed_signing_subkeys': [],
                'primary_key_packet_sha256': self.cd_key['pkt_sha256'],
                'uid': self.cd_key['uid'],
            },
            'artifact': {
                'filename': 'debian-13.7.0-amd64-netinst.iso',
                'sha512': iso_sha512,
                'sha256': iso_sha256,
                'size_bytes': len(iso_bytes),
                'iso_volume_id': vol_id,
            },
            'checksums': {
                'sha512sums_sha256': hashlib.sha256(sums512.read_bytes()).hexdigest(),
                'sha256sums_sha256': hashlib.sha256(sums256.read_bytes()).hexdigest(),
            },
        }
        pin_path = td / 'synthetic.pin.json'
        pin_path.write_text(json.dumps(pin, indent=2) + '\n', encoding='utf-8')
        return {
            'iso_path': iso_path,
            'pin_path': pin_path,
            'pin': pin,
            'keyring_path': keyring_path,
            'sums512': sums512,
            'sig512': sig512,
            'sums256': sums256,
            'sig256': sig256,
            'krel': krel,
            'kpkg': kpkg,
            'vmlinuz_bytes': vmlinuz_bytes,
            'vmlinuz_sha256': vmlinuz_sha,
            'vmlinuz_md5': vmlinuz_md5,
            'pkg_versions': pkg_versions,
        }

    def _build_synthetic_builder_qcow2(
        self,
        td: Path,
        *,
        pkg_versions: dict[str, tuple[str, str]],
        kpkg: str,
        krel: str,
        vmlinuz_bytes: bytes,
        vmlinuz_md5: str,
        keyring_bytes: bytes,
        extra_status: str = '',
        drop_pkg: str | None = None,
        external_mirror: bool = False,
        active_cdrom: bool = False,
        add_autologin: bool = False,
        add_ssh_key: bool = False,
        include_bios_grub: bool = True,
        bad_os_release: bool = False,
        tamper_vmlinuz: bool = False,
        shadow_crypt: str | None = None,
        extra_root_file: tuple[str, bytes] | None = None,
    ) -> tuple[Path, str, int, str]:
        """Build a real GPT + ext4 + qcow2 disk using stock Debian 13 layout."""
        root_dir = td / 'rootfs'
        for sub in (
            'etc/apt/sources.list.d',
            'etc/default',
            'etc/systemd/system',
            'etc/ssh',
            'boot/grub',
            'usr/lib/binfmt.d',
            'usr/share/keyrings',
            'var/lib/dpkg/info',
            'var/log/installer',
        ):
            (root_dir / sub).mkdir(parents=True, exist_ok=True)

        os_rel = (
            'PRETTY_NAME="Other"\nID=other\nVERSION_ID="99"\nVERSION_CODENAME=other\n'
            if bad_os_release
            else 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n'
        )
        (root_dir / 'usr/lib/os-release').write_text(os_rel, encoding='utf-8')
        os.symlink('../usr/lib/os-release', root_dir / 'etc/os-release')
        (root_dir / 'etc/debian_version').write_text('13.7\n', encoding='utf-8')
        (root_dir / 'etc/hostname').write_text('way-instance\n', encoding='utf-8')
        (root_dir / 'etc/hosts').write_text(
            '127.0.0.1 localhost\n127.0.1.1 way-instance.localdomain way-instance\n', encoding='utf-8'
        )
        (root_dir / 'etc/fstab').write_text('/dev/vda1 / ext4 errors=remount-ro 0 1\n', encoding='utf-8')
        user_home = '/' + 'home/debian'
        (root_dir / 'etc/passwd').write_text(
            f'root:x:0:0:root:/root:/bin/bash\ndebian:x:1000:1000:WayLinux Builder:{user_home}:/bin/bash\n',
            encoding='utf-8',
        )
        (root_dir / 'etc/group').write_text('root:x:0:\nsudo:x:27:debian\ndebian:x:1000:\n', encoding='utf-8')
        shadow_lines = ['root:*:19000:0:99999:7:::\n']
        if shadow_crypt:
            shadow_lines.append(f'debian:{shadow_crypt}:19000:0:99999:7:::\n')
        (root_dir / 'etc/shadow').write_text(''.join(shadow_lines), encoding='utf-8')

        src_lines = ['# disabled\n']
        if external_mirror:
            src_lines.append('deb https://deb.debian.org/debian trixie main\n')
        if active_cdrom:
            src_lines.append('deb cdrom:[Debian 13.7.0]/ trixie main\n')
        (root_dir / 'etc/apt/sources.list').write_text(''.join(src_lines), encoding='utf-8')

        if add_autologin:
            dropin = root_dir / 'etc/systemd/system/serial-getty@ttyS0.service.d'
            dropin.mkdir(parents=True, exist_ok=True)
            (dropin / 'autologin.conf').write_text('[Service]\nExecStart=-/sbin/agetty --autologin root\n', encoding='utf-8')
        if add_ssh_key:
            (root_dir / 'etc/ssh/ssh_host_ed25519_key').write_text('synthetic-host-key\n', encoding='utf-8')

        (root_dir / 'usr/lib/binfmt.d/python3.13.conf').write_text(
            ':python3.13:M::\\x0d\\x0a::/usr/bin/python3.13:\n', encoding='utf-8'
        )
        (root_dir / 'usr/share/keyrings/debian-archive-keyring.pgp').write_bytes(keyring_bytes)
        (root_dir / f'boot/vmlinuz-{krel}').write_bytes(
            (vmlinuz_bytes + b'X') if tamper_vmlinuz else vmlinuz_bytes
        )
        (root_dir / f'boot/initrd.img-{krel}').write_bytes(b'synthetic-initrd' * 16)
        (root_dir / f'var/lib/dpkg/info/{kpkg}.md5sums').write_text(
            f'{vmlinuz_md5}  boot/vmlinuz-{krel}\n', encoding='ascii'
        )
        (root_dir / 'etc/default/grub').write_text('GRUB_TERMINAL=serial\n', encoding='utf-8')
        (root_dir / 'boot/grub/grub.cfg').write_text(
            'serial --unit=0 --speed=115200\nlinux /boot/vmlinuz console=ttyS0,115200n8\n', encoding='utf-8'
        )
        (root_dir / 'var/log/installer/syslog').write_text('way-preseed: way-late-command-ok\n', encoding='utf-8')

        status_chunks = []
        manifest_rows = []
        for pkg, (ver, arch) in sorted(pkg_versions.items()):
            if pkg == drop_pkg:
                continue
            status_chunks.append(
                f'Package: {pkg}\nStatus: install ok installed\nArchitecture: {arch}\nVersion: {ver}\n\n'
            )
            manifest_rows.append(f'{pkg}\t{ver}\t{arch}\n')
        if extra_status:
            status_chunks.append(extra_status)
        (root_dir / 'var/lib/dpkg/status').write_text(''.join(status_chunks), encoding='utf-8')

        if extra_root_file is not None:
            rel_p, content_b = extra_root_file
            target_f = root_dir / rel_p.lstrip('/')
            target_f.parent.mkdir(parents=True, exist_ok=True)
            target_f.write_bytes(content_b)

        ext4_img = td / 'root.ext4'
        env = dict(os.environ)
        env['MKE2FS_CONFIG'] = str(ROOT / 'image/mke2fs.conf')
        subprocess.run(
            [str(self.mke2fs), '-q', '-F', '-t', 'ext4', '-d', str(root_dir), str(ext4_img), '8M'],
            env=env, capture_output=True, check=True,
        )
        raw_disk = td / 'disk.raw'
        root_guid = _write_gpt_raw_disk(raw_disk, ext4_img, include_bios_grub=include_bios_grub)
        qcow2_disk = td / 'disk.qcow2'
        subprocess.run(
            [str(self.qemu_img), 'convert', '-f', 'raw', '-O', 'qcow2', str(raw_disk), str(qcow2_disk)],
            env=env, capture_output=True, check=True,
        )
        manifest_sha = hashlib.sha256(''.join(manifest_rows).encode('utf-8')).hexdigest()
        return qcow2_disk, str(root_guid), len(manifest_rows), manifest_sha

    def test_01_tracked_pin_preseed_lint_and_negative_controls(self) -> None:
        pin, pin_sha = INSTALL_MOD.load_verified_pin(ROOT, TRACKED_PIN)
        self.assertEqual(len(pin_sha), 64)
        self.assertEqual(pin['release']['version'], '13.7.0')
        self.assertEqual(pin['artifact']['filename'], 'debian-13.7.0-amd64-netinst.iso')

        policy = iso_mod.load_archive_policy(ROOT)
        self.assertEqual(policy['archive_key_fingerprint'], pin['archive_trust']['archive_key_fingerprint'])
        self.assertEqual(policy['snapshot'], pin['archive_trust']['snapshot'])
        self.assertEqual(
            policy['indexes']['debian/trixie']['sha256'],
            pin['archive_trust']['trixie_inrelease_sha256'],
        )

        report = preseed_mod.validate_preseed_template(TRACKED_PRESEED)
        self.assertTrue(report['ok'], f'tracked preseed failed validation: {report}')
        self.assertGreaterEqual(report['cdebconf_lint']['entry_count'], 50)

        # Tracked template keeps git clean of trailing whitespace while rendering the exact
        # trailing-space empty values required by cdebconf 0.280.
        tpl_lines = TRACKED_PRESEED.read_text(encoding='utf-8').splitlines()
        self.assertEqual([i + 1 for i, ln in enumerate(tpl_lines) if ln.endswith((' ', '\t'))], [])
        rendered = preseed_mod.render_preseed_cfg(
            preseed_mod.sha512_crypt('test-only-render-check', salt='RenderCheckSalt1'),
            TRACKED_PRESEED,
        ).decode('utf-8')
        self.assertIn('d-i apt-setup/services-select multiselect \n', rendered)
        self.assertIn('d-i finish-install/reboot_in_progress note \n', rendered)

        # Positive control: execute reloaded preseed/late_command in real /bin/sh.
        parsed = preseed_mod.parse_cdebconf_preseed(rendered)
        self.assertTrue(parsed['ok'], f'rendered preseed failed cdebconf parse: {parsed}')
        by_label = {e['label']: e for e in parsed['entries']}
        self.assertEqual(by_label['apt-setup/services-select']['reloaded'], '')
        self.assertEqual(by_label['finish-install/reboot_in_progress']['reloaded'], '')
        self.assertEqual(by_label['hw-detect/firmware-lookup']['reloaded'], 'never')
        late_cmd = by_label['preseed/late_command']['reloaded']
        self.assertNotIn('\\', late_cmd)
        self.assertNotIn('\n', late_cmd)

        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='late-') as td_s:
            td = Path(td_s)
            target = td / 'target'
            (target / 'etc').mkdir(parents=True)
            fake_bin = td / 'bin'
            fake_bin.mkdir()
            log_file = td / 'logger.out'
            logger = fake_bin / 'logger'
            logger.write_text(f'#!/bin/sh\necho "$@" >> "{log_file}"\n', encoding='utf-8')
            os.chmod(logger, 0o755)
            proc = subprocess.run(
                ['/bin/sh', '-c', late_cmd.replace('/target', str(target))],
                env={'PATH': f'{fake_bin}:/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'},
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual((target / 'etc/hostname').read_text(encoding='utf-8'), 'way-instance\n')
            self.assertIn('way-late-command-ok', log_file.read_text(encoding='utf-8'))

        # Negative controls: cdebconf 0.280 defects and hygiene violations.
        bad_cdebconf = (
            'd-i apt-setup/services-select multiselect\n'
            'd-i finish-install/reboot_in_progress note\n'
            'd-i foo/bar bogus_type value\n'
            'd-i preseed/late_command string printf "a\\nb" > /target/x\n'
        )
        bad_parsed = preseed_mod.parse_cdebconf_preseed(bad_cdebconf)
        self.assertFalse(bad_parsed['ok'])
        codes = {e['code'] for e in bad_parsed['errors']}
        self.assertIn('cdebconf_silently_dropped_line', codes)
        self.assertIn('cdebconf_unknown_type', codes)
        self.assertIn('cdebconf_rfc822db_newline_corruption', codes)
        self.assertIn('command_contains_backslash', codes)

        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='hyg-') as td_s:
            td = Path(td_s)
            bad_tpl = td / 'bad.preseed'
            bad_tpl.write_text(
                TRACKED_PRESEED.read_text(encoding='utf-8') + '\n# https://example.invalid/bad\n',
                encoding='utf-8',
            )
            hyg = preseed_mod.check_preseed_hygiene(bad_tpl)
            self.assertFalse(hyg['ok'])
            self.assertIn('external_http_url', hyg['violations'])

            sym = td / 'sym.preseed'
            os.symlink(TRACKED_PRESEED, sym)
            with self.assertRaises(preseed_mod.PreseedError):
                preseed_mod.validate_preseed_template(sym)

    def test_02_sha512_crypt_and_initrd_preseed_cpio(self) -> None:
        # Ulrich Drepper RFC reference vector for SHA-512 crypt ($6$).
        vec = preseed_mod.sha512_crypt('Hello world!', salt='saltstring', rounds=5000)
        self.assertEqual(
            vec,
            '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJu'
            'esI68u4OTLiBFdcbYEdFCoEOfaS35inz1',
        )

        # Cross-check against pinned toolroot openssl when available.
        openssl_bin = _find_host_bin('openssl', ())
        if openssl_bin is not None:
            pw = preseed_mod.generate_disposable_password()
            got = preseed_mod.sha512_crypt(pw, salt='WayLinuxSalt1234', rounds=5000)
            proc = subprocess.run(
                [str(openssl_bin), 'passwd', '-6', '-salt', 'WayLinuxSalt1234', '-stdin'],
                input=pw + '\n', capture_output=True, text=True, check=True,
            )
            self.assertEqual(got, proc.stdout.strip())

        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='initrd-') as td_s:
            td = Path(td_s)
            fx = self._build_synthetic_signed_iso_fixture(td)
            iso_fd, meta = iso_mod.ingest_local_iso_to_sealed_memfd(
                fx['iso_path'],
                expected_sha512=fx['pin']['artifact']['sha512'],
                expected_sha256=fx['pin']['artifact']['sha256'],
                expected_size=fx['pin']['artifact']['size_bytes'],
                expected_volume_id=fx['pin']['artifact']['iso_volume_id'],
            )
            try:
                insp = iso_mod.inspect_verified_iso_fd(
                    iso_fd, pin=fx['pin'], repo_root=ROOT,
                    archive_policy=self.synthetic_policy, tmp_dir=td,
                )
                vfd, ifd, bmeta = iso_mod.build_installer_boot_memfds(
                    iso_fd,
                    preseed_mod.sha512_crypt('SyntheticRunPass1'),
                    expected_vmlinuz_sha256=insp['installer_media']['vmlinuz_sha256'],
                    expected_initrd_sha256=insp['installer_media']['initrd_sha256'],
                    template_path=TRACKED_PRESEED,
                )
                try:
                    self.assertFalse(bmeta['iso_modified'])
                    combined = os.pread(ifd, os.fstat(ifd).st_size, 0)
                    stock_len = bmeta['stock_initrd_gz_bytes']
                    pad = bmeta['alignment_pad_bytes']
                    overlay_cpio = gzip.decompress(combined[stock_len + pad:])
                    self.assertEqual(preseed_mod.list_cpio_newc_names(overlay_cpio), {'preseed.cfg'})
                finally:
                    os.close(vfd)
                    os.close(ifd)
                self.assertEqual(iso_mod.hash_iso_fd_sha256(iso_fd, meta['bytes']), meta['sha256'])
            finally:
                os.close(iso_fd)

    def test_03_synthetic_signed_iso_verify_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='iso-') as td_s:
            td = Path(td_s)
            fx = self._build_synthetic_signed_iso_fixture(td)
            full_receipt = td / 'full-receipt.json'
            meta_receipt = td / 'meta-receipt.json'

            # Unmodified tools/verify-debian-installer.py verifies the synthetic signed ISO.
            for mode_args, out_json in (
                (['--iso', str(fx['iso_path'])], full_receipt),
                (['--metadata-only'], meta_receipt),
            ):
                done = subprocess.run(
                    [
                        sys.executable, '-I', '-B', str(VERIFY_TOOL),
                        '--pin', str(fx['pin_path']),
                        '--keyring', str(fx['keyring_path']),
                        '--checksums', str(fx['sums512']),
                        '--signature', str(fx['sig512']),
                        '--checksums-sha256', str(fx['sums256']),
                        '--signature-sha256', str(fx['sig256']),
                        *mode_args,
                        '--json-out', str(out_json),
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(done.returncode, 0, done.stderr)

            pin, pin_sha = INSTALL_MOD.load_verified_pin(ROOT, fx['pin_path'])
            rec, rec_sha = INSTALL_MOD.validate_media_verify_receipt(full_receipt, pin=pin, pin_sha256=pin_sha)
            self.assertEqual(rec['mode'], 'full-iso')
            self.assertEqual(len(rec_sha), 64)

            # Metadata-only receipt MUST be refused!
            with self.assertRaises(INSTALL_MOD.Refusal) as ctx:
                INSTALL_MOD.validate_media_verify_receipt(meta_receipt, pin=pin, pin_sha256=pin_sha)
            self.assertIn('metadata-only', ctx.exception.message)

            # Tampered .deb inside ISO MUST fail closed.
            td_bad1 = td / 'bad-deb'
            td_bad1.mkdir()
            fx_bad1 = self._build_synthetic_signed_iso_fixture(td_bad1, tamper_deb=True)
            fd1, _ = iso_mod.ingest_local_iso_to_sealed_memfd(
                fx_bad1['iso_path'],
                expected_sha512=fx_bad1['pin']['artifact']['sha512'],
                expected_sha256=fx_bad1['pin']['artifact']['sha256'],
                expected_size=fx_bad1['pin']['artifact']['size_bytes'],
            )
            try:
                with self.assertRaises(iso_mod.ProvenanceError):
                    iso_mod.inspect_verified_iso_fd(
                        fd1, pin=fx_bad1['pin'], repo_root=ROOT,
                        archive_policy=self.synthetic_policy, tmp_dir=td_bad1,
                    )
            finally:
                os.close(fd1)

            # Missing S30initrd-preseed inside initrd.gz MUST fail closed.
            td_bad2 = td / 'bad-initrd'
            td_bad2.mkdir()
            fx_bad2 = self._build_synthetic_signed_iso_fixture(td_bad2, omit_preseed_initrd=True)
            fd2, _ = iso_mod.ingest_local_iso_to_sealed_memfd(
                fx_bad2['iso_path'],
                expected_sha512=fx_bad2['pin']['artifact']['sha512'],
                expected_sha256=fx_bad2['pin']['artifact']['sha256'],
                expected_size=fx_bad2['pin']['artifact']['size_bytes'],
            )
            try:
                with self.assertRaises(iso_mod.ProvenanceError):
                    iso_mod.inspect_verified_iso_fd(
                        fd2, pin=fx_bad2['pin'], repo_root=ROOT,
                        archive_policy=self.synthetic_policy, tmp_dir=td_bad2,
                    )
            finally:
                os.close(fd2)

    def test_04_boot1_boot2_pty_handling_and_secret_scrubbing(self) -> None:
        pw = 'WayTmp-SyntheticPass99887766'
        pw_crypt = preseed_mod.sha512_crypt(pw)
        needles = [pw.encode('utf-8'), pw_crypt.encode('utf-8')]
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'}

        # Verify Boot 2 probe shell syntax via bash -n when bash is available.
        if shutil.which('bash'):
            syn = subprocess.run(
                ['bash', '-n', '-c', INSTALL_MOD.build_boot2_probe_command()],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(syn.returncode, 0, syn.stderr)

        # Boot 1: host SIGTERM with exit 0 MUST NOT count as clean guest poweroff.
        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='b1-sig-') as td_s:
            rd = Path(td_s)
            fake = rd / 'fake_b1.py'
            fake.write_text(
                'import sys\n'
                'sys.stdout.write("Finishing the installation ... 10%\\r\\n")\n'
                'sys.stdout.flush()\n'
                'sys.stderr.write("qemu-system-x86_64: terminating on signal 15 from pid 12345 (python3)\\n")\n'
                'sys.exit(0)\n',
                encoding='utf-8',
            )
            res = INSTALL_MOD._run_boot1_installer(
                before_launch=lambda: None,
                argv=[sys.executable, '-I', '-B', str(fake)],
                env=env, serial_log_path=rd / 'boot1-installer-serial.log',
                timeout_seconds=15, memory_mib=512, cpus=1,
                secret_needles=needles, use_systemd_scope=False,
            )
            self.assertTrue(res['terminated_by_signal'])
            self.assertFalse(res['clean_guest_poweroff'])

        # Boot 1: stall triggers GNU screen Ctrl-A 4 syslog capture, scrubs secrets/hashes, aborts.
        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='b1-stall-') as td_s:
            td = Path(td_s)
            rd = td / 'run'
            rd.mkdir()
            fake = td / 'fake_b1_stall.py'
            fake.write_text(
                'import os, select, sys, time\n'
                'os.write(1, b"Debian installer main menu\\r\\nPrompt: \'?\' for help> ")\n'
                'r, _, _ = select.select([0], [], [], 5.0)\n'
                'if r:\n'
                '    got = os.read(0, 16)\n'
                '    if b"\\x014" in got:\n'
                f'        os.write(1, b"syslog: failed step secret={pw} hash={pw_crypt}\\r\\n")\n'
                'time.sleep(10)\n',
                encoding='utf-8',
            )
            res = INSTALL_MOD._run_boot1_installer(
                before_launch=lambda: None,
                argv=[sys.executable, '-I', '-B', str(fake)],
                env=env, serial_log_path=rd / 'boot1-installer-serial.log',
                timeout_seconds=15, memory_mib=512, cpus=1,
                secret_needles=needles, use_systemd_scope=False,
                stall_settle_seconds=0.2, stall_syslog_capture_seconds=0.4,
            )
            self.assertTrue(res['stall_detected'])
            self.assertTrue(res['stall_syslog_captured'])
            self.assertFalse(res['clean_guest_poweroff'])
            self.assertEqual(INSTALL_MOD.scan_dir_for_secrets(rd, needles), [])
            syslog_txt = (rd / 'boot1-stall-syslog.log').read_text(encoding='utf-8')
            self.assertIn('[REDACTED]', syslog_txt)
            self.assertNotIn(pw, syslog_txt)
            self.assertNotIn(pw_crypt, syslog_txt)

        # Boot 2: split-CSI prompt + echoed command resistance + secret scrubbing.
        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='b2-ok-') as td_s:
            td = Path(td_s)
            rd = td / 'run'
            rd.mkdir()
            fake = td / 'fake_b2.py'
            kr_sha = 'a' * 64
            man_sha = 'b' * 64
            fake.write_text(
                'import os, sys, time\n'
                'def emit(chunks):\n'
                '    for c in chunks:\n'
                '        os.write(1, c); time.sleep(0.02)\n'
                'emit([b"Debian GNU/Linux 13 way-instance ttyS0\\r\\nway-instance login: "])\n'
                'u = sys.stdin.readline().strip()\n'
                'assert u == "debian"\n'
                'emit([b"Password: "])\n'
                'p = sys.stdin.readline().strip()\n'
                f'assert p == {pw!r}\n'
                'emit([b"\\r\\n\\x1b[?20", b"04hdebian@way-instance:~$ "])\n'
                'cmd = sys.stdin.readline()\n'
                'emit([cmd.encode("utf-8")])\n'
                'out = (\n'
                '    "WAY-PROBE-BEGIN\\r\\n"\n'
                '    "WAY_DEBIAN_VERSION=13.7\\r\\n"\n'
                '    "WAY_UNAME_R=6.12.107+deb13-amd64\\r\\n"\n'
                '    "WAY_ROOT_SOURCE=/dev/vda1\\r\\n"\n'
                '    "WAY_BINFMT_MISC=yes\\r\\n"\n'
                f'    "WAY_KEYRING_SHA256={kr_sha}\\r\\n"\n'
                '    "WAY_SRC_ACTIVE_COUNT=0\\r\\n"\n'
                '    "WAY_DPKG_COUNT=22\\r\\n"\n'
                f'    "WAY_DPKG_SHA256={man_sha}\\r\\n"\n'
                '    "WAY-PROBE-END\\r\\n"\n'
                ')\n'
                'emit([out.encode("utf-8"), b"\\x1b[?20", b"04hdebian@way-instance:~$ "])\n'
                'scmd = sys.stdin.readline()\n'
                'emit([scmd.encode("utf-8"), b"WAY_SUDO_", b"PROMPT:"])\n'
                'sp = sys.stdin.readline().strip()\n'
                f'assert sp == {pw!r}\n'
                'emit([b"\\r\\n[ 10.0] reboot: Power down\\r\\n"])\n'
                'sys.exit(0)\n',
                encoding='utf-8',
            )
            res = INSTALL_MOD._run_boot2_normal_check(
                before_launch=lambda: None,
                argv=[sys.executable, '-I', '-B', str(fake)],
                env=env, serial_log_path=rd / 'boot2-normal-serial.log',
                username='debian', disposable_password=pw,
                timeout_seconds=20, memory_mib=512, cpus=1,
                secret_needles=needles, use_systemd_scope=False,
            )
            self.assertTrue(res['ordinary_login_succeeded'])
            self.assertTrue(res['clean_poweroff_succeeded'])
            self.assertEqual(res['guest_observations']['debian_version'], '13.7')
            self.assertEqual(res['guest_observations']['package_sources_active_count'], 0)
            self.assertEqual(INSTALL_MOD.scan_dir_for_secrets(rd, needles), [])

    def test_05_stopped_disk_readback_positive_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='rb-') as td_s:
            td = Path(td_s)
            fx = self._build_synthetic_signed_iso_fixture(td / 'iso' if (td / 'iso').mkdir() is None else td)
            iso_main_pkgs = {
                pkg: {'version': ver, 'architecture': arch}
                for pkg, (ver, arch) in fx['pkg_versions'].items()
            }
            env = INSTALL_MOD.build_toolroot_env(ROOT, td / 'tmp')

            ok_dir = td / 'ok'
            ok_dir.mkdir()
            qcow2_ok, root_guid, pkg_count, manifest_sha = self._build_synthetic_builder_qcow2(
                ok_dir,
                pkg_versions=fx['pkg_versions'],
                kpkg=fx['kpkg'],
                krel=fx['krel'],
                vmlinuz_bytes=fx['vmlinuz_bytes'],
                vmlinuz_md5=fx['vmlinuz_md5'],
                keyring_bytes=self.combined_archive_keyring,
            )
            res = rb_mod.inspect_stopped_builder_qcow2_in_memory(
                qcow2_ok,
                iso_main_packages=iso_main_pkgs,
                archive_policy=self.synthetic_policy,
                repo_root=ROOT,
                qemu_img_bin=self.qemu_img,
                env=env,
                expected_kernel_package=fx['kpkg'],
                expected_kernel_release=fx['krel'],
                expected_vmlinuz_sha256=fx['vmlinuz_sha256'],
                expected_vmlinuz_md5=fx['vmlinuz_md5'],
                expected_keyring_pgp_sha256=iso_mod.sha256_bytes(self.combined_archive_keyring),
                tmp_dir=td / 'tmp',
            )
            self.assertTrue(res['ok'], f'positive stopped-disk readback failed: {res["errors"]}')
            self.assertFalse(res['shadow_read_performed'])
            self.assertEqual(res['distro']['os_release_source'], '/usr/lib/os-release')
            self.assertEqual(res['distro']['etc_os_release_kind'], 'symlink')
            self.assertEqual(res['gpt']['root_part_guid'], root_guid)
            self.assertEqual(res['packages']['installed_count'], pkg_count)
            self.assertEqual(res['packages']['manifest_sha256'], manifest_sha)

            # Direct /etc/shadow read MUST raise readback.Refused.
            raw_fd = os.open(str(ok_dir / 'disk.raw'), os.O_RDONLY)
            try:
                parts = rb_mod.parse_gpt_from_fd(raw_fd, require_sealed=False)
                dup = os.dup(raw_fd)
                with readback.guarded():
                    img = readback.Image(dup, parts[0]['offset_bytes'], rb_mod.BUILDER_READBACK_BOUNDS)
                    try:
                        with self.assertRaises(readback.Refused):
                            rb_mod._read_regular_file(img, '/etc/shadow')
                    finally:
                        img.close()
            finally:
                os.close(raw_fd)

            # Negative controls on real GPT + ext4 + qcow2 images.
            cases = (
                ('unpinned_pkg', {'extra_status': 'Package: rogue-pkg\nStatus: install ok installed\nArchitecture: amd64\nVersion: 9.9\n\n'}),
                ('forbidden_ssh', {'extra_status': 'Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n'}),
                ('missing_req', {'drop_pkg': 'sqv'}),
                ('external_mirror', {'external_mirror': True}),
                ('active_cdrom', {'active_cdrom': True}),
                ('autologin', {'add_autologin': True}),
                ('ssh_host_key', {'add_ssh_key': True}),
                ('no_bios_grub', {'include_bios_grub': False}),
                ('bad_os_release', {'bad_os_release': True}),
                ('tampered_vmlinuz', {'tamper_vmlinuz': True}),
            )
            for label, kwargs in cases:
                cdir = td / f'neg-{label}'
                cdir.mkdir()
                qpath, _, _, _ = self._build_synthetic_builder_qcow2(
                    cdir,
                    pkg_versions=fx['pkg_versions'],
                    kpkg=fx['kpkg'],
                    krel=fx['krel'],
                    vmlinuz_bytes=fx['vmlinuz_bytes'],
                    vmlinuz_md5=fx['vmlinuz_md5'],
                    keyring_bytes=self.combined_archive_keyring,
                    **kwargs,
                )
                bad_pkgs = dict(iso_main_pkgs)
                if label == 'forbidden_ssh':
                    bad_pkgs['openssh-server'] = {'version': '1.0', 'architecture': 'amd64'}
                nres = rb_mod.inspect_stopped_builder_qcow2_in_memory(
                    qpath,
                    iso_main_packages=bad_pkgs,
                    archive_policy=self.synthetic_policy,
                    repo_root=ROOT,
                    qemu_img_bin=self.qemu_img,
                    env=env,
                    expected_kernel_package=fx['kpkg'],
                    expected_kernel_release=fx['krel'],
                    expected_vmlinuz_sha256=fx['vmlinuz_sha256'],
                    expected_vmlinuz_md5=fx['vmlinuz_md5'],
                    expected_keyring_pgp_sha256=iso_mod.sha256_bytes(self.combined_archive_keyring),
                    tmp_dir=td / 'tmp',
                )
                self.assertFalse(nres['ok'], f'negative control {label} unexpectedly passed')

    def test_06_cli_preflight_install_and_verify_disk_with_mocked_vms(self) -> None:
        # The fixture owns its own physical lane; authenticated native runs use the real guard.
        lane = mock.patch.object(INSTALL_MOD.admission, 'shared_root', return_value=self.base_dir)
        forecast = mock.patch.object(INSTALL_MOD.admission, 'prepare', return_value={'action': 'fixture'})
        lane.start()
        forecast.start()
        self.addCleanup(lane.stop)
        self.addCleanup(forecast.stop)
        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='cli-') as td_s:
            td = Path(td_s)
            iso_dir = td / 'iso'
            iso_dir.mkdir()
            fx = self._build_synthetic_signed_iso_fixture(iso_dir)

            # Build real GPT + ext4 + qcow2 disk that mocked Boot 1 writes to the target path.
            disk_src_dir = td / 'disk-src'
            disk_src_dir.mkdir()
            built_qcow2, _root_guid, pkg_count, manifest_sha = self._build_synthetic_builder_qcow2(
                disk_src_dir,
                pkg_versions=fx['pkg_versions'],
                kpkg=fx['kpkg'],
                krel=fx['krel'],
                vmlinuz_bytes=fx['vmlinuz_bytes'],
                vmlinuz_md5=fx['vmlinuz_md5'],
                keyring_bytes=self.combined_archive_keyring,
            )

            fake_qemu = td / 'fake-qemu-system-x86_64'
            fake_qemu.write_text('#!/bin/sh\necho "KILL-SWITCH: real QEMU must not run" >&2\nexit 99\n', encoding='utf-8')
            os.chmod(fake_qemu, 0o755)

            # 1. Real subprocess CLI preflight --offline-only with live verify-debian-installer.py!
            pre_json = td / 'preflight.json'
            pre = subprocess.run(
                [
                    sys.executable, '-I', '-B', str(INSTALL_TOOL), 'preflight',
                    '--offline-only',
                    '--pin', str(fx['pin_path']),
                    '--keyring', str(fx['keyring_path']),
                    '--checksums', str(fx['sums512']),
                    '--signature', str(fx['sig512']),
                    '--checksums-sha256', str(fx['sums256']),
                    '--signature-sha256', str(fx['sig256']),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--json-out', str(pre_json),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(pre.returncode, 0, pre.stdout + pre.stderr)
            pre_doc = json.loads(pre_json.read_text(encoding='utf-8'))
            self.assertEqual(pre_doc['verdict'], 'PASS')
            self.assertEqual(pre_doc['guests_launched'], 0)
            self.assertTrue(pre_doc['media_verification']['verified'])

            # 2. Generate verified full-ISO receipt via tools/verify-debian-installer.py.
            full_receipt = td / 'verify-receipt.json'
            subprocess.run(
                [
                    sys.executable, '-I', '-B', str(VERIFY_TOOL),
                    '--pin', str(fx['pin_path']),
                    '--keyring', str(fx['keyring_path']),
                    '--checksums', str(fx['sums512']),
                    '--signature', str(fx['sig512']),
                    '--checksums-sha256', str(fx['sums256']),
                    '--signature-sha256', str(fx['sig256']),
                    '--iso', str(fx['iso_path']),
                    '--json-out', str(full_receipt),
                ],
                capture_output=True, text=True, check=True,
            )

            # 3. End-to-end in-process `install` with ONLY Boot 1 & Boot 2 VM calls mocked
            #    and hard kill-switch blocking subprocess.Popen from ever launching QEMU!
            out_dir = td / 'out'
            out_dir.mkdir()
            out_qcow2 = out_dir / 'pristine-debian-13.7.0.qcow2'
            kr_sha = iso_mod.sha256_bytes(self.combined_archive_keyring)
            recorded_b1_argv: list[str] = []
            recorded_b2_argv: list[str] = []

            def _mock_boot1(*, argv, serial_log_path, secret_needles, **kwargs):
                kwargs['before_launch']()
                recorded_b1_argv.extend(argv)
                # Build disk containing the run's real $6$ shadow verifier inside /etc/shadow,
                # mirroring an authentic Debian 13 install.
                run_crypt = next((n.decode('utf-8') for n in secret_needles if n.startswith(b'$6$')), None)
                self.assertIsNotNone(run_crypt)
                b1_disk_dir = td / f'disk-b1-{len(recorded_b1_argv)}'
                b1_disk_dir.mkdir(exist_ok=True)
                run_qcow2, _, _, _ = self._build_synthetic_builder_qcow2(
                    b1_disk_dir,
                    pkg_versions=fx['pkg_versions'],
                    kpkg=fx['kpkg'],
                    krel=fx['krel'],
                    vmlinuz_bytes=fx['vmlinuz_bytes'],
                    vmlinuz_md5=fx['vmlinuz_md5'],
                    keyring_bytes=self.combined_archive_keyring,
                    shadow_crypt=run_crypt,
                )
                # Extract target disk path from -drive file=<path>,id=hd0,...
                hd_arg = [a for a in argv if 'id=hd0' in a][0]
                target_file = hd_arg.split('file=', 1)[1].split(',', 1)[0]
                shutil.copyfile(run_qcow2, target_file)
                serial_log_path.write_text('Finishing the installation ... 100%\nreboot: Power down\n', encoding='utf-8')
                return INSTALL_MOD.judge_boot1_output(
                    argv=argv, qemu_exit=0, timed_out=False, runner_sent_sigterm=False,
                    stall_detected=False, stall_trigger_matched=None,
                    stall_syslog_captured=False, stall_syslog_file=None,
                    serial_text=serial_log_path.read_text(encoding='utf-8'),
                    stderr_text='', duration_seconds=0.1, serial_log_bytes=56,
                )

            def _mock_boot2(*, argv, serial_log_path, **kwargs):
                kwargs['before_launch']()
                recorded_b2_argv.extend(argv)
                serial_log_path.write_text('Boot 2 normal GRUB log\n', encoding='utf-8')
                return {
                    'qemu_argv': argv,
                    'qemu_exit': 0,
                    'timed_out': False,
                    'terminated_by_signal': False,
                    'signal_notice': None,
                    'duration_seconds': 0.1,
                    'serial_log_bytes': 23,
                    'final_state': 'wait_exit',
                    'ordinary_login_succeeded': True,
                    'probe_completed': True,
                    'poweroff_command_sent': True,
                    'clean_poweroff_succeeded': True,
                    'guest_observations': {
                        'raw_probe_captured': True,
                        'debian_version': '13.7',
                        'root_source': '/dev/vda1',
                        'kernel_release': fx['krel'],
                        'keyring_sha256': kr_sha,
                        'binfmt_misc_mounted': True,
                        'package_sources_active_count': 0,
                        'installed_package_count': pkg_count,
                        'installed_manifest_sha256': manifest_sha,
                    },
                }

            fake_host_ok = {
                'measured_at_utc': '2026-12-08T00:00:00Z',
                'kvm_device_writable': True,
                'total_bytes': 100 * (1024 ** 3),
                'used_bytes': 50 * (1024 ** 3),
                'free_bytes': 50 * (1024 ** 3),
                'used_percent': 50.0,
                'max_disk_percent': 70.0,
                'disk_limit_bytes': 70 * (1024 ** 3) - 1,
                'disk_admitted': True,
                'headroom_bytes': 20 * (1024 ** 3),
                'total_memory_bytes': 32 * (1024 ** 3),
                'available_memory_bytes': 24 * (1024 ** 3),
                'available_memory_gib': 24.0,
                'required_memory_bytes': 4 * (1024 ** 3),
                'min_memory_ok': True,
            }

            real_popen = subprocess.Popen

            def _vm_popen_guard(cmd, *args, **kwargs):
                joined = ' '.join(str(x) for x in (cmd if isinstance(cmd, (list, tuple)) else [cmd]))
                if 'qemu-system' in joined or 'systemd-run' in joined:
                    raise AssertionError(f'unexpected VM launch during mocked install: {joined}')
                return real_popen(cmd, *args, **kwargs)

            def _vm_helper_kill_switch(*args, **kwargs):
                raise AssertionError(f'unexpected VM helper call during refusal test: {args}')

            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_mock_boot1), \
                 mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_mock_boot2), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok), \
                 mock.patch.object(subprocess, 'Popen', side_effect=_vm_popen_guard):
                rc = INSTALL_MOD.main([
                    'install',
                    '--pin', str(fx['pin_path']),
                    '--verify-receipt', str(full_receipt),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--output', str(out_qcow2),
                    '--no-systemd-scope',
                ])
            self.assertEqual(rc, 0)
            self.assertIn('-nic', recorded_b1_argv)
            self.assertIn('none', recorded_b1_argv)
            self.assertIn('firmware=never', ' '.join(recorded_b1_argv))
            self.assertNotIn('-kernel', recorded_b2_argv)
            self.assertNotIn('-initrd', recorded_b2_argv)

            rec_file = out_qcow2.with_name(out_qcow2.name + '.record')
            tsv_file = out_qcow2.with_name(out_qcow2.name + '.installed-packages.tsv')
            proof_file = out_qcow2.with_name(out_qcow2.name + '.proof.json')
            for p in (out_qcow2, rec_file, tsv_file, proof_file):
                self.assertTrue(p.is_file(), f'missing output artifact {p}')
                self.assertEqual(p.stat().st_nlink, 1, f'unexpected hardlink count on {p}')
            self.assertEqual(stat.S_IMODE(out_qcow2.stat().st_mode), 0o400)
            for sc in (rec_file, tsv_file, proof_file):
                self.assertEqual(stat.S_IMODE(sc.stat().st_mode), 0o444)
                self.assertFalse(INSTALL_MOD.scan_file_for_secrets(sc, [], include_crypt_hash_regex=True))
            proof = json.loads(proof_file.read_text(encoding='utf-8'))
            self.assertEqual(proof['verdict'], 'PASS')
            self.assertTrue(proof['secret_hygiene']['raw_disk_plaintext_secret_scan_performed'])
            self.assertFalse(proof['secret_hygiene']['raw_disk_plaintext_secret_found'])
            self.assertTrue(proof['secret_hygiene']['qcow2_plaintext_secret_scan_performed'])
            self.assertFalse(proof['secret_hygiene']['qcow2_plaintext_secret_found'])
            self.assertTrue(proof['secret_hygiene']['guest_shadow_verifier_isolated_to_owner_only_disk'])
            self.assertEqual(proof['secret_hygiene']['disk_file_mode'], '0400')
            self.assertTrue(proof['provenance_claims']['builder_root_installed_and_verified'])
            self.assertFalse(proof['provenance_claims']['builder_layer_prepared'])
            self.assertFalse(proof['provenance_claims']['waylinux_product_image_built'])

            # 4. Real subprocess CLI `verify-disk`:
            #    (a) Authenticated release-eligible via --iso + --verify-receipt + .record -> PASS.
            vjson = td / 'verify-disk.json'
            ver = subprocess.run(
                [
                    sys.executable, '-I', '-B', str(INSTALL_TOOL), 'verify-disk',
                    '--disk', str(out_qcow2),
                    '--pin', str(fx['pin_path']),
                    '--iso', str(fx['iso_path']),
                    '--verify-receipt', str(full_receipt),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-img', str(self.qemu_img),
                    '--json-out', str(vjson),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ver.returncode, 0, ver.stdout + ver.stderr)
            vdoc = json.loads(vjson.read_text(encoding='utf-8'))
            self.assertEqual(vdoc['verdict'], 'PASS')
            self.assertEqual(vdoc['verification_tier'], 'authenticated-release-eligible')
            self.assertEqual(vdoc['unauthenticated_reasons'], [])
            self.assertTrue(vdoc['record_checked'])
            self.assertTrue(vdoc['provenance_claims']['release_eligible'])
            self.assertTrue(vdoc['provenance_claims']['authenticated_origin_verified'])
            self.assertTrue(vdoc['provenance_claims']['builder_root_installed_and_verified'])
            self.assertEqual(len(vdoc['package_source']['table_sha256']), 64)

            #    (b) Authenticated release-eligible via sealed --iso-fd + --verify-receipt + .record -> PASS.
            iso_fd_tmp, _ = iso_mod.ingest_local_iso_to_sealed_memfd(
                fx['iso_path'],
                expected_sha512=fx['pin']['artifact']['sha512'],
                expected_sha256=fx['pin']['artifact']['sha256'],
                expected_size=fx['pin']['artifact']['size_bytes'],
            )
            try:
                vfd_json = td / 'verify-disk-fd.json'
                ver_fd = subprocess.run(
                    [
                        sys.executable, '-I', '-B', str(INSTALL_TOOL), 'verify-disk',
                        '--disk', str(out_qcow2),
                        '--pin', str(fx['pin_path']),
                        '--iso-fd', str(iso_fd_tmp),
                        '--verify-receipt', str(full_receipt),
                        '--image-env', str(self.synthetic_image_env),
                        '--qemu-img', str(self.qemu_img),
                        '--json-out', str(vfd_json),
                    ],
                    pass_fds=(iso_fd_tmp,),
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(ver_fd.returncode, 0, ver_fd.stdout + ver_fd.stderr)
                vfdoc = json.loads(vfd_json.read_text(encoding='utf-8'))
                self.assertEqual(vfdoc['verdict'], 'PASS')
                self.assertEqual(vfdoc['verification_tier'], 'authenticated-release-eligible')
                self.assertTrue(vfdoc['provenance_claims']['release_eligible'])

                insp_tmp = iso_mod.inspect_verified_iso_fd(
                    iso_fd_tmp, pin=fx['pin'], repo_root=ROOT,
                    archive_policy=self.synthetic_policy, tmp_dir=td,
                )
            finally:
                os.close(iso_fd_tmp)

            #    (c) Trust-boundary enforcement on verify-disk:
            #        TSV-only, missing media verification, or --no-record MUST REFUSE by default!
            iso_tsv = td / 'iso-main-packages.tsv'
            iso_tsv.write_text(iso_mod.format_iso_main_packages_tsv(insp_tmp['main_packages_index']), encoding='utf-8')
            for bad_label, extra_vargs in (
                ('tsv_without_opt_in', ['--iso-packages-tsv', str(iso_tsv), '--verify-receipt', str(full_receipt)]),
                ('tsv_bare_no_record', ['--iso-packages-tsv', str(iso_tsv), '--no-record']),
                ('iso_without_receipt', ['--iso', str(fx['iso_path'])]),
                ('iso_no_record', ['--iso', str(fx['iso_path']), '--verify-receipt', str(full_receipt), '--no-record']),
            ):
                ref_v = subprocess.run(
                    [
                        sys.executable, '-I', '-B', str(INSTALL_TOOL), 'verify-disk',
                        '--disk', str(out_qcow2),
                        '--pin', str(fx['pin_path']),
                        '--image-env', str(self.synthetic_image_env),
                        '--qemu-img', str(self.qemu_img),
                        *extra_vargs,
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(ref_v.returncode, 0, f'verify-disk {bad_label} unexpectedly passed')
                self.assertIn('verification_trust', ref_v.stderr)

            #    (d) Explicit --allow-unauthenticated-diagnostic marks DIAGNOSTIC_PASS (NOT release-eligible).
            vdiag_json = td / 'verify-disk-diag.json'
            ver_tsv = subprocess.run(
                [
                    sys.executable, '-I', '-B', str(INSTALL_TOOL), 'verify-disk',
                    '--disk', str(out_qcow2),
                    '--pin', str(fx['pin_path']),
                    '--iso-packages-tsv', str(iso_tsv),
                    '--no-record',
                    '--allow-unauthenticated-diagnostic',
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-img', str(self.qemu_img),
                    '--json-out', str(vdiag_json),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ver_tsv.returncode, 0, ver_tsv.stdout + ver_tsv.stderr)
            self.assertIn('DIAGNOSTIC_PASS', ver_tsv.stdout)
            vdiag = json.loads(vdiag_json.read_text(encoding='utf-8'))
            self.assertEqual(vdiag['verdict'], 'DIAGNOSTIC_PASS')
            self.assertEqual(vdiag['verification_tier'], 'unauthenticated-diagnostic')
            self.assertFalse(vdiag['provenance_claims']['release_eligible'])
            self.assertFalse(vdiag['provenance_claims']['authenticated_origin_verified'])
            self.assertFalse(vdiag['provenance_claims']['builder_root_installed_and_verified'])
            self.assertFalse(vdiag['provenance_claims']['all_installed_packages_pinned_to_iso_main'])
            self.assertEqual(
                set(vdiag['unauthenticated_reasons']),
                {'unauthenticated_package_table_tsv', 'missing_media_signature_verification', 'missing_pristine_record'},
            )

            # 4B. Live --keyring/--checksums/--signature + --stage-in-memory install path (with $6$ shadow).
            out_mem_qcow2 = out_dir / 'pristine-memfd.qcow2'
            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_mock_boot1), \
                 mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_mock_boot2), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok), \
                 mock.patch.object(subprocess, 'Popen', side_effect=_vm_popen_guard):
                rc_live = INSTALL_MOD.main([
                    'install',
                    '--pin', str(fx['pin_path']),
                    '--keyring', str(fx['keyring_path']),
                    '--checksums', str(fx['sums512']),
                    '--signature', str(fx['sig512']),
                    '--checksums-sha256', str(fx['sums256']),
                    '--signature-sha256', str(fx['sig256']),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--output', str(out_mem_qcow2),
                    '--stage-in-memory',
                    '--no-systemd-scope',
                ])
            self.assertEqual(rc_live, 0)
            self.assertTrue(out_mem_qcow2.is_file())
            self.assertEqual(stat.S_IMODE(out_mem_qcow2.stat().st_mode), 0o400)
            self.assertEqual(out_mem_qcow2.stat().st_nlink, 1)

            # 5. Negative controls on `verify-disk`: backed overlay, tampered .record, truncated ISO MUST fail closed!
            overlay = td / 'overlay.qcow2'
            subprocess.run(
                [str(self.qemu_img), 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(out_qcow2), str(overlay)],
                capture_output=True, check=True,
            )
            bad_overlay = subprocess.run(
                [
                    sys.executable, '-I', '-B', str(INSTALL_TOOL), 'verify-disk',
                    '--disk', str(overlay), '--no-record', '--allow-unauthenticated-diagnostic',
                    '--pin', str(fx['pin_path']), '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env), '--qemu-img', str(self.qemu_img),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad_overlay.returncode, 0)
            self.assertIn('standalone', bad_overlay.stderr)

            bad_rec = td / 'tampered.record'
            rec_obj = json.loads(rec_file.read_text(encoding='utf-8'))
            rec_obj['root_partuuid'] = '00000000-0000-0000-0000-000000000000'
            bad_rec.write_text(json.dumps(rec_obj) + '\n', encoding='utf-8')
            bad_rec_run = subprocess.run(
                [
                    sys.executable, '-I', '-B', str(INSTALL_TOOL), 'verify-disk',
                    '--disk', str(out_qcow2), '--record', str(bad_rec),
                    '--verify-receipt', str(full_receipt),
                    '--pin', str(fx['pin_path']), '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env), '--qemu-img', str(self.qemu_img),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad_rec_run.returncode, 0)
            self.assertIn('root_partuuid', bad_rec_run.stderr)

            trunc_iso = td / 'truncated.iso'
            trunc_iso.write_bytes(fx['iso_path'].read_bytes()[:-4096])
            bad_iso_run = subprocess.run(
                [
                    sys.executable, '-I', '-B', str(INSTALL_TOOL), 'verify-disk',
                    '--disk', str(out_qcow2),
                    '--verify-receipt', str(full_receipt),
                    '--pin', str(fx['pin_path']), '--iso', str(trunc_iso),
                    '--image-env', str(self.synthetic_image_env), '--qemu-img', str(self.qemu_img),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad_iso_run.returncode, 0)

            # 6. Pre-launch and Boot 1 fail-closed refusals on `install` (kill-switches block real VMs).
            meta_receipt = td / 'meta-receipt.json'
            subprocess.run(
                [
                    sys.executable, '-I', '-B', str(VERIFY_TOOL),
                    '--pin', str(fx['pin_path']),
                    '--keyring', str(fx['keyring_path']),
                    '--checksums', str(fx['sums512']),
                    '--signature', str(fx['sig512']),
                    '--metadata-only', '--json-out', str(meta_receipt),
                ],
                capture_output=True, text=True, check=True,
            )
            for label, host_patch, target_out, extra_args in (
                ('no_kvm', dict(fake_host_ok, kvm_device_writable=False), out_dir / 'ref-nokvm.qcow2', ['--verify-receipt', str(full_receipt)]),
                ('disk_over_limit', dict(fake_host_ok, disk_admitted=False, used_percent=75.0), out_dir / 'ref-disk.qcow2', ['--verify-receipt', str(full_receipt)]),
                ('low_mem', dict(fake_host_ok, min_memory_ok=False, available_memory_gib=1.0), out_dir / 'ref-mem.qcow2', ['--verify-receipt', str(full_receipt)]),
                ('unverified_iso', fake_host_ok, out_dir / 'ref-unver.qcow2', []),
                ('metadata_only', fake_host_ok, out_dir / 'ref-meta.qcow2', ['--verify-receipt', str(meta_receipt)]),
                ('existing_output', fake_host_ok, out_qcow2, ['--verify-receipt', str(full_receipt)]),
            ):
                with mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=host_patch), \
                     mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_vm_helper_kill_switch), \
                     mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_vm_helper_kill_switch), \
                     mock.patch.object(subprocess, 'Popen', side_effect=_vm_popen_guard):
                    bad_rc = INSTALL_MOD.main([
                        'install',
                        '--pin', str(fx['pin_path']),
                        '--iso', str(fx['iso_path']),
                        '--image-env', str(self.synthetic_image_env),
                        '--qemu-system', str(fake_qemu),
                        '--qemu-img', str(self.qemu_img),
                        '--output', str(target_out),
                        *extra_args,
                    ])
                self.assertNotEqual(bad_rc, 0, f'refusal case {label} unexpectedly exited 0')
                if target_out != out_qcow2:
                    self.assertFalse(target_out.exists(), f'refusal case {label} left output behind')

            # Boot 1 stall/failure MUST abort before Boot 2 and leave no output behind.
            def _mock_boot1_fail(*, argv, serial_log_path, **kwargs):
                kwargs['before_launch']()
                serial_log_path.write_text('Debian installer main menu\n', encoding='utf-8')
                return INSTALL_MOD.judge_boot1_output(
                    argv=argv, qemu_exit=0, timed_out=False, runner_sent_sigterm=True,
                    stall_detected=True, stall_trigger_matched='Debian installer main menu',
                    stall_syslog_captured=False, stall_syslog_file=None,
                    serial_text='Debian installer main menu\n',
                    stderr_text='terminating on signal 15\n', duration_seconds=0.1, serial_log_bytes=27,
                )

            ref_b1 = out_dir / 'ref-boot1-fail.qcow2'
            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_mock_boot1_fail), \
                 mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_vm_helper_kill_switch), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok), \
                 mock.patch.object(subprocess, 'Popen', side_effect=_vm_popen_guard):
                rc_b1 = INSTALL_MOD.main([
                    'install',
                    '--pin', str(fx['pin_path']),
                    '--verify-receipt', str(full_receipt),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--output', str(ref_b1),
                ])
            self.assertNotEqual(rc_b1, 0)
            self.assertFalse(ref_b1.exists())

    def test_07_cloud_engineering_defaults_preserved(self) -> None:
        # Decision 17: existing Debian cloud engineering builder defaults stay untouched.
        img_env = (ROOT / 'tools/instance/debian/image.env').read_text(encoding='utf-8')
        base_sh = (ROOT / 'tools/instance/base.sh').read_text(encoding='utf-8')
        self.assertIn('WL_INSTANCE_IMAGE="debian-13-genericcloud-amd64-', img_env)
        self.assertIn('WL_INSTANCE_SITE="https://cloud.debian.org/images/cloud/trixie/', img_env)
        self.assertIn('case "${WL_INSTANCE_DIST:-debian}" in', base_sh)
        self.assertIn('INSTANCE_ENV="$WL/tools/instance/debian/image.env"', base_sh)

    def test_08_streaming_plaintext_scanner_and_secret_hygiene_controls(self) -> None:
        pw = b'WayTmp-BoundaryOverlap98765432'
        pw_hash = preseed_mod.sha512_crypt(pw.decode('ascii')).encode('ascii')

        # 1. Bounded chunked scanner catches plaintext across chunk boundaries & sparse holes,
        #    while ignoring $6$ crypt hashes when scanning plaintext-only.
        mfd = os.memfd_create('test-scan-overlap', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            os.ftruncate(mfd, 32 * 1024)
            os.pwrite(mfd, pw_hash, 128)
            # Place plaintext straddling the 8192-byte chunk boundary after a sparse zero gap.
            os.pwrite(mfd, pw, 8192 - 7)
            os.fchmod(mfd, 0o400)
            fcntl.fcntl(mfd, fcntl.F_ADD_SEALS, iso_mod.REQUIRED_MEMFD_SEALS)
            self.assertTrue(
                rb_mod.scan_fd_for_needles(mfd, [pw], chunk_bytes=4096, regex=None, skip_holes=True)
            )
            self.assertFalse(
                rb_mod.scan_fd_for_needles(mfd, [b'WayTmp-AbsentNeedle00000000'], chunk_bytes=4096, regex=None, skip_holes=True)
            )
        finally:
            os.close(mfd)

        # Clean sparse memfd containing ONLY a $6$ crypt verifier (like /etc/shadow) has zero plaintext hits,
        # but is detected by log-mode crypt-hash regex scanning across chunk boundaries.
        mfd2 = os.memfd_create('test-scan-hash-only', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            os.ftruncate(mfd2, 16 * 1024)
            os.pwrite(mfd2, pw_hash, 4096 - 10)
            os.fchmod(mfd2, 0o400)
            fcntl.fcntl(mfd2, fcntl.F_ADD_SEALS, iso_mod.REQUIRED_MEMFD_SEALS)
            self.assertFalse(
                rb_mod.scan_fd_for_needles(mfd2, [pw], chunk_bytes=4096, regex=None, skip_holes=True)
            )
            self.assertTrue(
                rb_mod.scan_fd_for_needles(
                    mfd2, [pw], chunk_bytes=4096, regex=INSTALL_MOD._CRYPT_HASH_RE, skip_holes=False
                )
            )
        finally:
            os.close(mfd2)

        # 2. End-to-end mocked install negative controls for secret leaks:
        #    plaintext on disk, passwords.dat on disk, crypt hash in guest installer syslog,
        #    secret/crypt hash in host diagnostic log, and crypt hash in staged sidecar.
        lane = mock.patch.object(INSTALL_MOD.admission, 'shared_root', return_value=self.base_dir)
        forecast = mock.patch.object(INSTALL_MOD.admission, 'prepare', return_value={'action': 'fixture'})
        lane.start()
        forecast.start()
        self.addCleanup(lane.stop)
        self.addCleanup(forecast.stop)

        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='sec-neg-') as td_s:
            td = Path(td_s)
            iso_dir = td / 'iso'
            iso_dir.mkdir()
            fx = self._build_synthetic_signed_iso_fixture(iso_dir)
            full_receipt = td / 'verify-receipt.json'
            subprocess.run(
                [
                    sys.executable, '-I', '-B', str(VERIFY_TOOL),
                    '--pin', str(fx['pin_path']),
                    '--keyring', str(fx['keyring_path']),
                    '--checksums', str(fx['sums512']),
                    '--signature', str(fx['sig512']),
                    '--checksums-sha256', str(fx['sums256']),
                    '--signature-sha256', str(fx['sig256']),
                    '--iso', str(fx['iso_path']),
                    '--json-out', str(full_receipt),
                ],
                capture_output=True, text=True, check=True,
            )
            fake_qemu = td / 'fake-qemu'
            fake_qemu.write_text('#!/bin/sh\nexit 99\n', encoding='utf-8')
            os.chmod(fake_qemu, 0o755)
            kr_sha = iso_mod.sha256_bytes(self.combined_archive_keyring)
            fake_host_ok = {
                'measured_at_utc': '2026-12-08T00:00:00Z',
                'kvm_device_writable': True,
                'total_bytes': 100 * (1024 ** 3),
                'used_bytes': 50 * (1024 ** 3),
                'free_bytes': 50 * (1024 ** 3),
                'used_percent': 50.0,
                'max_disk_percent': 70.0,
                'disk_limit_bytes': 70 * (1024 ** 3) - 1,
                'disk_admitted': True,
                'headroom_bytes': 20 * (1024 ** 3),
                'total_memory_bytes': 32 * (1024 ** 3),
                'available_memory_bytes': 24 * (1024 ** 3),
                'available_memory_gib': 24.0,
                'required_memory_bytes': 4 * (1024 ** 3),
                'min_memory_ok': True,
            }

            for mode_label, extra_flags in (
                ('plaintext_in_raw_disk_memfd', ['--stage-in-memory']),
                ('plaintext_in_raw_disk_file', []),
                ('passwords_dat_on_disk', ['--stage-in-memory']),
                ('crypt_in_guest_installer_log', ['--stage-in-memory']),
                ('crypt_in_host_serial_log', ['--stage-in-memory']),
                ('plaintext_in_host_serial_log', ['--stage-in-memory']),
            ):
                out_dir = td / f'out-{mode_label}'
                out_dir.mkdir()
                out_q = out_dir / 'pristine.qcow2'
                captured_manifest: list[tuple[int, str]] = []

                def _b1(*, argv, serial_log_path, secret_needles, _label=mode_label, _dir=out_dir, **kwargs):
                    kwargs['before_launch']()
                    run_pw = next(n for n in secret_needles if n.startswith(b'WayTmp-'))
                    run_crypt = next(n for n in secret_needles if n.startswith(b'$6$')).decode('ascii')
                    extra_f = None
                    if _label.startswith('plaintext_in_raw_disk'):
                        extra_f = ('/var/tmp/leaked.txt', b'oops=' + run_pw + b'\n')
                    elif _label == 'passwords_dat_on_disk':
                        extra_f = ('/var/log/installer/cdebconf/passwords.dat', b'Name: passwd/user-password\n')
                    elif _label == 'crypt_in_guest_installer_log':
                        extra_f = ('/var/log/installer/syslog', b'way-late-command-ok ' + run_crypt.encode('ascii') + b'\n')
                    dsub = td / f'disk-{_label}'
                    dsub.mkdir()
                    q, _, pcnt, msha = self._build_synthetic_builder_qcow2(
                        dsub,
                        pkg_versions=fx['pkg_versions'],
                        kpkg=fx['kpkg'],
                        krel=fx['krel'],
                        vmlinuz_bytes=fx['vmlinuz_bytes'],
                        vmlinuz_md5=fx['vmlinuz_md5'],
                        keyring_bytes=self.combined_archive_keyring,
                        shadow_crypt=run_crypt,
                        extra_root_file=extra_f,
                    )
                    captured_manifest.append((pcnt, msha))
                    hd_arg = [a for a in argv if 'id=hd0' in a][0]
                    target_file = hd_arg.split('file=', 1)[1].split(',', 1)[0]
                    shutil.copyfile(q, target_file)
                    log_text = 'Finishing the installation ... 100%\nreboot: Power down\n'
                    if _label == 'crypt_in_host_serial_log':
                        log_text += f'leaked_hash={run_crypt}\n'
                    elif _label == 'plaintext_in_host_serial_log':
                        log_text += f'leaked_pw={run_pw.decode("ascii")}\n'
                    serial_log_path.write_text(log_text, encoding='utf-8')
                    return INSTALL_MOD.judge_boot1_output(
                        argv=argv, qemu_exit=0, timed_out=False, runner_sent_sigterm=False,
                        stall_detected=False, stall_trigger_matched=None,
                        stall_syslog_captured=False, stall_syslog_file=None,
                        serial_text=log_text, stderr_text='', duration_seconds=0.1,
                        serial_log_bytes=len(log_text),
                    )

                def _b2(*, argv, serial_log_path, **kwargs):
                    kwargs['before_launch']()
                    serial_log_path.write_text('Boot 2 normal GRUB log\n', encoding='utf-8')
                    pcnt, msha = captured_manifest[-1]
                    return {
                        'qemu_argv': argv, 'qemu_exit': 0, 'timed_out': False,
                        'terminated_by_signal': False, 'signal_notice': None,
                        'duration_seconds': 0.1, 'serial_log_bytes': 23,
                        'final_state': 'wait_exit', 'ordinary_login_succeeded': True,
                        'probe_completed': True, 'poweroff_command_sent': True,
                        'clean_poweroff_succeeded': True,
                        'guest_observations': {
                            'raw_probe_captured': True, 'debian_version': '13.7',
                            'root_source': '/dev/vda1', 'kernel_release': fx['krel'],
                            'keyring_sha256': kr_sha, 'binfmt_misc_mounted': True,
                            'package_sources_active_count': 0,
                            'installed_package_count': pcnt,
                            'installed_manifest_sha256': msha,
                        },
                    }

                with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_b1), \
                     mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_b2), \
                     mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok):
                    rc = INSTALL_MOD.main([
                        'install',
                        '--pin', str(fx['pin_path']),
                        '--verify-receipt', str(full_receipt),
                        '--iso', str(fx['iso_path']),
                        '--image-env', str(self.synthetic_image_env),
                        '--qemu-system', str(fake_qemu),
                        '--qemu-img', str(self.qemu_img),
                        '--output', str(out_q),
                        '--no-systemd-scope',
                        *extra_flags,
                    ])
                self.assertNotEqual(rc, 0, f'secret-hygiene negative control {mode_label} unexpectedly passed')
                self.assertEqual(list(out_dir.iterdir()), [], f'{mode_label} left files behind in output dir')

            # 3. Staged sidecar containing a crypt hash MUST be refused before publication.
            out_dir_sc = td / 'out-sidecar-leak'
            out_dir_sc.mkdir()
            out_q_sc = out_dir_sc / 'pristine.qcow2'
            sc_hash = preseed_mod.sha512_crypt('SyntheticSidecarLeak1')

            def _b1_clean(*, argv, serial_log_path, secret_needles, **kwargs):
                kwargs['before_launch']()
                run_crypt = next(n for n in secret_needles if n.startswith(b'$6$')).decode('ascii')
                dsub = td / 'disk-sidecar-leak'
                dsub.mkdir()
                q, _, pcnt, msha = self._build_synthetic_builder_qcow2(
                    dsub,
                    pkg_versions=fx['pkg_versions'],
                    kpkg=fx['kpkg'],
                    krel=fx['krel'],
                    vmlinuz_bytes=fx['vmlinuz_bytes'],
                    vmlinuz_md5=fx['vmlinuz_md5'],
                    keyring_bytes=self.combined_archive_keyring,
                    shadow_crypt=run_crypt,
                )
                captured_manifest.append((pcnt, msha))
                hd_arg = [a for a in argv if 'id=hd0' in a][0]
                shutil.copyfile(q, hd_arg.split('file=', 1)[1].split(',', 1)[0])
                log_text = 'Finishing the installation ... 100%\nreboot: Power down\n'
                serial_log_path.write_text(log_text, encoding='utf-8')
                return INSTALL_MOD.judge_boot1_output(
                    argv=argv, qemu_exit=0, timed_out=False, runner_sent_sigterm=False,
                    stall_detected=False, stall_trigger_matched=None,
                    stall_syslog_captured=False, stall_syslog_file=None,
                    serial_text=log_text, stderr_text='', duration_seconds=0.1,
                    serial_log_bytes=len(log_text),
                )

            def _b2_sidecar_hash(*, argv, serial_log_path, **kwargs):
                kwargs['before_launch']()
                serial_log_path.write_text('Boot 2 normal GRUB log\n', encoding='utf-8')
                pcnt, msha = captured_manifest[-1]
                return {
                    'qemu_argv': argv, 'qemu_exit': 0, 'timed_out': False,
                    'terminated_by_signal': False, 'signal_notice': None,
                    'duration_seconds': 0.1, 'serial_log_bytes': 23,
                    'final_state': 'wait_exit', 'ordinary_login_succeeded': True,
                    'probe_completed': True, 'poweroff_command_sent': True,
                    'clean_poweroff_succeeded': True,
                    'guest_observations': {
                        'raw_probe_captured': True, 'debian_version': '13.7',
                        'root_source': '/dev/vda1', 'kernel_release': fx['krel'],
                        'keyring_sha256': kr_sha, 'binfmt_misc_mounted': True,
                        'package_sources_active_count': 0,
                        'installed_package_count': pcnt,
                        'installed_manifest_sha256': msha,
                        'unexpected_diagnostic': sc_hash,
                    },
                }

            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_b1_clean), \
                 mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_b2_sidecar_hash), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok):
                rc_sc = INSTALL_MOD.main([
                    'install',
                    '--pin', str(fx['pin_path']),
                    '--verify-receipt', str(full_receipt),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--output', str(out_q_sc),
                    '--stage-in-memory',
                    '--no-systemd-scope',
                ])
            self.assertNotEqual(rc_sc, 0, 'crypt hash inside staged proof.json unexpectedly passed')
            self.assertEqual(list(out_dir_sc.iterdir()), [], 'sidecar leak left files behind in output dir')

    def test_09_output_publication_no_clobber_and_partial_recovery(self) -> None:
        lane = mock.patch.object(INSTALL_MOD.admission, 'shared_root', return_value=self.base_dir)
        forecast = mock.patch.object(INSTALL_MOD.admission, 'prepare', return_value={'action': 'fixture'})
        lane.start()
        forecast.start()
        self.addCleanup(lane.stop)
        self.addCleanup(forecast.stop)

        with tempfile.TemporaryDirectory(dir=self.base_dir, prefix='pub-ctrl-') as td_s:
            td = Path(td_s)
            iso_dir = td / 'iso'
            iso_dir.mkdir()
            fx = self._build_synthetic_signed_iso_fixture(iso_dir)
            full_receipt = td / 'verify-receipt.json'
            subprocess.run(
                [
                    sys.executable, '-I', '-B', str(VERIFY_TOOL),
                    '--pin', str(fx['pin_path']),
                    '--keyring', str(fx['keyring_path']),
                    '--checksums', str(fx['sums512']),
                    '--signature', str(fx['sig512']),
                    '--checksums-sha256', str(fx['sums256']),
                    '--signature-sha256', str(fx['sig256']),
                    '--iso', str(fx['iso_path']),
                    '--json-out', str(full_receipt),
                ],
                capture_output=True, text=True, check=True,
            )
            fake_qemu = td / 'fake-qemu'
            fake_qemu.write_text('#!/bin/sh\nexit 99\n', encoding='utf-8')
            os.chmod(fake_qemu, 0o755)
            kr_sha = iso_mod.sha256_bytes(self.combined_archive_keyring)
            fake_host_ok = {
                'measured_at_utc': '2026-12-08T00:00:00Z',
                'kvm_device_writable': True,
                'total_bytes': 100 * (1024 ** 3),
                'used_bytes': 50 * (1024 ** 3),
                'free_bytes': 50 * (1024 ** 3),
                'used_percent': 50.0,
                'max_disk_percent': 70.0,
                'disk_limit_bytes': 70 * (1024 ** 3) - 1,
                'disk_admitted': True,
                'headroom_bytes': 20 * (1024 ** 3),
                'total_memory_bytes': 32 * (1024 ** 3),
                'available_memory_bytes': 24 * (1024 ** 3),
                'available_memory_gib': 24.0,
                'required_memory_bytes': 4 * (1024 ** 3),
                'min_memory_ok': True,
            }

            # 1. Direct rollback unit test: collision on late destination (file or dangling symlink)
            #    preserves preexisting path and unlinks earlier published destinations cleanly.
            stage_d = td / 'stage-unit'
            dest_d = td / 'dest-unit'
            stage_d.mkdir()
            dest_d.mkdir()
            s1, s2, s3 = stage_d / 'a', stage_d / 'b', stage_d / 'c'
            for s in (s1, s2, s3):
                s.write_text(s.name, encoding='utf-8')
            d1, d2, d3 = dest_d / 'a', dest_d / 'b', dest_d / 'c'
            d3.write_text('USER-DATA-KEEP', encoding='utf-8')
            with self.assertRaises(INSTALL_MOD.Refusal):
                INSTALL_MOD._publish_artifacts_no_clobber([(s1, d1), (s2, d2), (s3, d3)])
            self.assertFalse(os.path.lexists(d1))
            self.assertFalse(os.path.lexists(d2))
            self.assertEqual(d3.read_text(encoding='utf-8'), 'USER-DATA-KEEP')

            d3.unlink()
            d3.symlink_to('/nonexistent/user-target')
            with self.assertRaises(INSTALL_MOD.Refusal):
                INSTALL_MOD._publish_artifacts_no_clobber([(s1, d1), (s2, d2), (s3, d3)])
            self.assertFalse(os.path.lexists(d1))
            self.assertFalse(os.path.lexists(d2))
            self.assertTrue(d3.is_symlink())
            self.assertEqual(os.readlink(d3), '/nonexistent/user-target')

            # 2. Mid-publication ENOSPC on the 3rd link rolls back completely and allows clean retry!
            out_dir = td / 'out-retry'
            out_dir.mkdir()
            out_q = out_dir / 'pristine.qcow2'
            rec_q = out_q.with_name(out_q.name + '.record')
            tsv_q = out_q.with_name(out_q.name + '.installed-packages.tsv')
            proof_q = out_q.with_name(out_q.name + '.proof.json')
            disk_dir = td / 'disk-ok'
            disk_dir.mkdir()
            base_q, _, pcnt, msha = self._build_synthetic_builder_qcow2(
                disk_dir,
                pkg_versions=fx['pkg_versions'],
                kpkg=fx['kpkg'],
                krel=fx['krel'],
                vmlinuz_bytes=fx['vmlinuz_bytes'],
                vmlinuz_md5=fx['vmlinuz_md5'],
                keyring_bytes=self.combined_archive_keyring,
                shadow_crypt=preseed_mod.sha512_crypt('SyntheticRetryPass1'),
            )

            def _b1(*, argv, serial_log_path, **kwargs):
                kwargs['before_launch']()
                hd_arg = [a for a in argv if 'id=hd0' in a][0]
                shutil.copyfile(base_q, hd_arg.split('file=', 1)[1].split(',', 1)[0])
                serial_log_path.write_text('Finishing the installation ... 100%\nreboot: Power down\n', encoding='utf-8')
                return INSTALL_MOD.judge_boot1_output(
                    argv=argv, qemu_exit=0, timed_out=False, runner_sent_sigterm=False,
                    stall_detected=False, stall_trigger_matched=None,
                    stall_syslog_captured=False, stall_syslog_file=None,
                    serial_text='Finishing the installation ... 100%\nreboot: Power down\n',
                    stderr_text='', duration_seconds=0.1, serial_log_bytes=56,
                )

            def _make_b2(side_effect_fn=None):
                def _b2(*, argv, serial_log_path, **kwargs):
                    kwargs['before_launch']()
                    if side_effect_fn is not None:
                        side_effect_fn()
                    serial_log_path.write_text('Boot 2 normal GRUB log\n', encoding='utf-8')
                    return {
                        'qemu_argv': argv, 'qemu_exit': 0, 'timed_out': False,
                        'terminated_by_signal': False, 'signal_notice': None,
                        'duration_seconds': 0.1, 'serial_log_bytes': 23,
                        'final_state': 'wait_exit', 'ordinary_login_succeeded': True,
                        'probe_completed': True, 'poweroff_command_sent': True,
                        'clean_poweroff_succeeded': True,
                        'guest_observations': {
                            'raw_probe_captured': True, 'debian_version': '13.7',
                            'root_source': '/dev/vda1', 'kernel_release': fx['krel'],
                            'keyring_sha256': kr_sha, 'binfmt_misc_mounted': True,
                            'package_sources_active_count': 0,
                            'installed_package_count': pcnt,
                            'installed_manifest_sha256': msha,
                        },
                    }
                return _b2

            # Concurrent user creates proof_q DURING Boot 2 -> must NOT clobber proof_q or leave partial outputs!
            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_b1), \
                 mock.patch.object(
                     INSTALL_MOD, '_run_boot2_normal_check',
                     side_effect=_make_b2(lambda: proof_q.write_text('PREEXISTING-USER-PROOF\n', encoding='utf-8')),
                 ), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok):
                rc_conc = INSTALL_MOD.main([
                    'install',
                    '--pin', str(fx['pin_path']),
                    '--verify-receipt', str(full_receipt),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--output', str(out_q),
                    '--stage-in-memory',
                    '--no-systemd-scope',
                ])
            self.assertNotEqual(rc_conc, 0)
            self.assertEqual(proof_q.read_text(encoding='utf-8'), 'PREEXISTING-USER-PROOF\n')
            for p in (out_q, rec_q, tsv_q):
                self.assertFalse(os.path.lexists(p), f'concurrent collision left {p} behind')

            # Retry while preexisting partial file (proof_q alone) exists MUST refuse before launching VM!
            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=AssertionError('VM must not start')), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok):
                with self.assertRaises(INSTALL_MOD.Refusal) as ctx:
                    INSTALL_MOD._require_outputs_absent((out_q, rec_q, tsv_q, proof_q))
                self.assertIn('partial existing output set (1/4 present)', ctx.exception.message)
                rc_partial = INSTALL_MOD.main([
                    'install',
                    '--pin', str(fx['pin_path']),
                    '--verify-receipt', str(full_receipt),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--output', str(out_q),
                    '--no-systemd-scope',
                ])
            self.assertNotEqual(rc_partial, 0)
            self.assertEqual(proof_q.read_text(encoding='utf-8'), 'PREEXISTING-USER-PROOF\n')

            # Remove the conflicting partial file, then simulate mid-publication ENOSPC on the 3rd link -> clean rollback!
            proof_q.unlink()
            real_link = os.link
            link_calls = {'n': 0}

            def _flaky_link(src, dst):
                link_calls['n'] += 1
                if link_calls['n'] == 3:
                    raise OSError(errno.ENOSPC, 'simulated no space during publication')
                return real_link(src, dst)

            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_b1), \
                 mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_make_b2()), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok), \
                 mock.patch.object(os, 'link', side_effect=_flaky_link):
                with self.assertRaises(OSError):
                    INSTALL_MOD.main([
                        'install',
                        '--pin', str(fx['pin_path']),
                        '--verify-receipt', str(full_receipt),
                        '--iso', str(fx['iso_path']),
                        '--image-env', str(self.synthetic_image_env),
                        '--qemu-system', str(fake_qemu),
                        '--qemu-img', str(self.qemu_img),
                        '--output', str(out_q),
                        '--stage-in-memory',
                        '--no-systemd-scope',
                    ])
            self.assertEqual(list(out_dir.iterdir()), [], 'mid-publication failure was not rolled back')

            # Clean retry after rollback MUST succeed with all 4 artifacts and 0o400 disk mode!
            with mock.patch.object(INSTALL_MOD, '_run_boot1_installer', side_effect=_b1), \
                 mock.patch.object(INSTALL_MOD, '_run_boot2_normal_check', side_effect=_make_b2()), \
                 mock.patch.object(INSTALL_MOD, 'measure_host_resources', return_value=fake_host_ok):
                rc_ok = INSTALL_MOD.main([
                    'install',
                    '--pin', str(fx['pin_path']),
                    '--verify-receipt', str(full_receipt),
                    '--iso', str(fx['iso_path']),
                    '--image-env', str(self.synthetic_image_env),
                    '--qemu-system', str(fake_qemu),
                    '--qemu-img', str(self.qemu_img),
                    '--output', str(out_q),
                    '--stage-in-memory',
                    '--no-systemd-scope',
                ])
            self.assertEqual(rc_ok, 0)
            for p in (out_q, rec_q, tsv_q, proof_q):
                self.assertTrue(p.is_file())
            self.assertEqual(stat.S_IMODE(out_q.stat().st_mode), 0o400)


if __name__ == '__main__':
    unittest.main(verbosity=2)
