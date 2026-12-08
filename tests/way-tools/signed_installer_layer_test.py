#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline host unit, integration, and negative-control tests for Layer 1 builder preparation.

Exercises tools/prepare-debian-builder.py and tools/signed-installer/layer.py completely
offline with ZERO real VM launches (safe on native KVM hosts and CI containers).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid
import zlib

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / 'tools'
SIGNED_DIR = TOOLS_DIR / 'signed-installer'
PREPARE_TOOL = TOOLS_DIR / 'prepare-debian-builder.py'

for _p in (str(TOOLS_DIR), str(SIGNED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import admission  # noqa: E402
import iso as iso_mod  # noqa: E402
import layer as layer_mod  # noqa: E402
import readback_check as rb_mod  # noqa: E402


def _load_prepare_module():
    spec = importlib.util.spec_from_file_location('way_prepare_debian_builder', PREPARE_TOOL)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


PREP = _load_prepare_module()


def _resolve_test_env(work_dir: Path) -> tuple[dict[str, Path], dict[str, str]]:
    shared_root = admission.shared_root(ROOT, None)
    toolroot = PREP.resolve_toolroot(ROOT, shared_root, None)
    env = PREP.build_toolroot_env(ROOT, work_dir / 'env-tmp', toolroot=toolroot)
    bins = PREP.resolve_tool_bins(ROOT)
    # Fall back to host binaries only if toolroot wrappers cannot run in a bare container.
    for key, fallback in (
        ('qemu_img', ('qemu-img',)),
        ('mke2fs', ('mke2fs', '/usr/sbin/mke2fs', '/sbin/mke2fs')),
        ('cc', ('gcc', 'cc')),
    ):
        cand = bins[key]
        probe_flag = '--way-resolve' if key == 'cc' else ('-V' if key == 'mke2fs' else '--version')
        ok = False
        if cand.is_file():
            p = subprocess.run([str(cand), probe_flag], env=env, capture_output=True, check=False)
            ok = p.returncode == 0
        if not ok:
            for fb in fallback:
                found = shutil.which(fb)
                if found:
                    bins[key] = Path(found)
                    break
    return bins, env


def _make_synthetic_openpgp_keyring() -> tuple[bytes, dict[str, str]]:
    """Build a self-contained binary OpenPGP v4 keyring with two test certificates."""
    def _pkt(tag: int, body: bytes) -> bytes:
        assert len(body) < 192
        return bytes([0xC0 | tag, len(body)]) + body

    def _cert(seed_byte: int, uid_text: str) -> tuple[bytes, str]:
        body = bytes([4, 0x67, 0x00, 0x00, seed_byte, 22]) + bytes([seed_byte]) * 32
        fpr = hashlib.sha1(b'\x99' + len(body).to_bytes(2, 'big') + body).hexdigest().upper()
        return _pkt(6, body) + _pkt(13, uid_text.encode('utf-8')), fpr

    c1, fp1 = _cert(0x11, 'Synthetic Archive Signing Key <archive@example.invalid>')
    c2, fp2 = _cert(0x22, 'Synthetic Security Signing Key <security@example.invalid>')
    policy = {
        'archive_key_fingerprint': fp1,
        'archive_security_key_fingerprint': fp2,
    }
    return c1 + c2, policy


def _build_gpt_disk_with_ext4(
    root_dir: Path,
    out_qcow2: Path,
    *,
    root_partuuid: str,
    bins: dict[str, Path],
    env: dict[str, str],
    work_dir: Path,
) -> None:
    """Build a small valid GPT (part 1 ext4 + part 2 bios_grub) qcow2 completely rootlessly."""
    part_img = work_dir / 'root-part.ext4'
    layer_mod._pack_ext4_from_dir(
        root_dir,
        part_img,
        label='waylinux-builder',
        size_spec='8M',
        mke2fs=bins['mke2fs'],
        env=env,
    )
    os.chmod(part_img, 0o600)
    part_bytes = part_img.read_bytes()
    sector = 512
    part1_first = 2048
    part1_sectors = (len(part_bytes) + sector - 1) // sector
    part1_last = part1_first + part1_sectors - 1
    part2_first = part1_last + 1
    part2_sectors = 2048  # 1 MiB bios_grub
    part2_last = part2_first + part2_sectors - 1
    total_sectors = part2_last + 64

    raw_img = work_dir / 'disk.raw'
    with raw_img.open('wb') as fh:
        fh.truncate(total_sectors * sector)
        fh.seek(part1_first * sector)
        fh.write(part_bytes)

        # Build 128-entry GPT partition table.
        part_count = 128
        entry_size = 128
        table = bytearray(part_count * entry_size)

        def _put_entry(idx: int, type_u: uuid.UUID, part_u: uuid.UUID, first: int, last: int, name: str) -> None:
            off = idx * entry_size
            table[off:off + 16] = type_u.bytes_le
            table[off + 16:off + 32] = part_u.bytes_le
            struct.pack_into('<QQQ', table, off + 32, first, last, 0)
            name_b = name.encode('utf-16le')[:72]
            table[off + 56:off + 56 + len(name_b)] = name_b

        _put_entry(0, rb_mod.LINUX_FS_TYPE_UUID, uuid.UUID(root_partuuid), part1_first, part1_last, 'root')
        _put_entry(1, rb_mod.BIOS_GRUB_TYPE_UUID, uuid.uuid4(), part2_first, part2_last, 'bios_grub')

        table_crc = zlib.crc32(table) & 0xFFFFFFFF
        hdr = bytearray(92)
        hdr[0:8] = b'EFI PART'
        struct.pack_into('<I', hdr, 8, 0x00010000)
        struct.pack_into('<I', hdr, 12, 92)
        struct.pack_into('<QQQQ', hdr, 24, 1, total_sectors - 1, 34, total_sectors - 34)
        hdr[56:72] = uuid.uuid4().bytes_le
        struct.pack_into('<QIII', hdr, 72, 2, part_count, entry_size, table_crc)
        hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
        struct.pack_into('<I', hdr, 16, hdr_crc)

        fh.seek(sector)
        fh.write(hdr)
        fh.seek(2 * sector)
        fh.write(table)

    subprocess.run(
        [str(bins['qemu_img']), 'convert', '-f', 'raw', '-O', 'qcow2', str(raw_img), str(out_qcow2)],
        env=env,
        check=True,
    )
    raw_img.unlink()
    part_img.unlink()


def _populate_synthetic_root(root_dir: Path, *, keyring_bytes: bytes, prepared: bool = True) -> dict[str, Any]:
    """Populate a minimal synthetic Debian 13 builder root tree for offline readback tests."""
    for rel in (
        'boot',
        'etc/apt/apt.conf.d',
        'etc/apt/sources.list.d',
        'etc/ssh',
        'etc/systemd/system/multi-user.target.wants',
        'etc/systemd/system/sysinit.target.wants',
        'usr/lib/binfmt.d',
        'usr/lib/systemd/system-generators',
        'usr/local/sbin',
        'usr/share/keyrings',
        'var/lib/dpkg/info',
    ):
        (root_dir / rel).mkdir(parents=True, exist_ok=True)

    (root_dir / 'usr/lib/os-release').write_text(
        'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\nDEBIAN_VERSION_FULL=13.7\n',
        encoding='utf-8',
    )
    os.symlink('../usr/lib/os-release', root_dir / 'etc/os-release')
    (root_dir / 'etc/hostname').write_text('way-instance\n', encoding='utf-8')
    (root_dir / 'etc/fstab').write_text(
        'UUID=11111111-2222-3333-4444-555555555555 / ext4 errors=remount-ro 0 1\n',
        encoding='utf-8',
    )
    (root_dir / 'etc/apt/sources.list').write_text('# disabled cdrom\n', encoding='utf-8')
    (root_dir / 'etc/apt/apt.conf.d/00trustcdrom').write_text('APT::Authentication::TrustCDROM "true";\n', encoding='utf-8')
    (root_dir / 'etc/shadow').write_text('root:*:19000:0:99999:7:::\n', encoding='utf-8')
    (root_dir / 'usr/lib/binfmt.d/python3.13.conf').write_text(':python3.13:M::test::/usr/bin/python3.13:\n', encoding='utf-8')
    (root_dir / 'usr/lib/systemd/system-generators/systemd-run-generator').write_bytes(b'#!/bin/sh\n')
    (root_dir / 'usr/share/keyrings/debian-archive-keyring.pgp').write_bytes(keyring_bytes)

    krel = '6.12.107+deb13-amd64'
    kpkg = f'linux-image-{krel}'
    vmlinuz_b = b'SYNTHETIC-VMLINUZ-BYTES-FOR-OFFLINE-TEST'
    initrd_b = b'SYNTHETIC-INITRD-BYTES-FOR-OFFLINE-TEST'
    (root_dir / f'boot/vmlinuz-{krel}').write_bytes(vmlinuz_b)
    (root_dir / f'boot/initrd.img-{krel}').write_bytes(initrd_b)
    vmlinuz_md5 = hashlib.md5(vmlinuz_b).hexdigest()
    (root_dir / f'var/lib/dpkg/info/{kpkg}.md5sums').write_text(f'{vmlinuz_md5}  boot/vmlinuz-{krel}\n', encoding='utf-8')
    (root_dir / 'var/lib/dpkg/status').write_text(
        f'Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 13.8+deb13u7\n\n'
        f'Package: {kpkg}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.12.107-1\n\n',
        encoding='utf-8',
    )
    manifest_rows = (
        f'base-files\t13.8+deb13u7\tamd64\n'
        f'{kpkg}\t6.12.107-1\tamd64\n'
    )
    manifest_sha = hashlib.sha256(manifest_rows.encode('utf-8')).hexdigest()

    if prepared:
        guest_dir = ROOT / 'tools/instance/guest'
        shutil.copyfile(guest_dir / 'way-payload', root_dir / 'usr/local/sbin/way-payload')
        shutil.copyfile(guest_dir / 'way-payload.service', root_dir / 'etc/systemd/system/way-payload.service')
        shutil.copyfile(guest_dir / 'way-modules.service', root_dir / 'etc/systemd/system/way-modules.service')
        (root_dir / 'usr/local/sbin/way-builder-net').write_text(layer_mod.WAY_BUILDER_NET_SH, encoding='utf-8')
        (root_dir / 'etc/systemd/system/way-builder-net.service').write_text(layer_mod.WAY_BUILDER_NET_SERVICE, encoding='utf-8')
        (root_dir / 'etc/apt/apt.conf.d/99way-builder-media-trust').write_text(
            layer_mod.MEDIA_TRUST_CONF_CONTENT, encoding='utf-8'
        )
        os.symlink('/etc/systemd/system/way-payload.service', root_dir / 'etc/systemd/system/multi-user.target.wants/way-payload.service')
        os.symlink('/etc/systemd/system/way-builder-net.service', root_dir / 'etc/systemd/system/multi-user.target.wants/way-builder-net.service')
        os.symlink('/etc/systemd/system/way-modules.service', root_dir / 'etc/systemd/system/sysinit.target.wants/way-modules.service')

    return {
        'kernel_release': krel,
        'vmlinuz_sha256': hashlib.sha256(vmlinuz_b).hexdigest(),
        'initrd_sha256': hashlib.sha256(initrd_b).hexdigest(),
        'manifest_sha256': manifest_sha,
        'package_count': 2,
    }


class SignedInstallerLayerTests(unittest.TestCase):
    def setUp(self) -> None:
        base = os.environ.get('WL_TOOLS_TEST_SCRATCH')
        self.td_obj = tempfile.TemporaryDirectory(prefix='signed-layer-test-', dir=base)
        self.td = Path(self.td_obj.name)
        self.bins, self.env = _resolve_test_env(self.td)

    def tearDown(self) -> None:
        self.td_obj.cleanup()

    def test_01_tracked_digests_and_tag_determinism(self) -> None:
        digests = layer_mod.tracked_guest_file_digests(ROOT)
        for key in (
            'way-payload',
            'way-payload.service',
            'way-modules.service',
            'itables.sh',
            'way-builder-net',
            'way-builder-net.service',
            '99way-builder-media-trust',
            'prepare-fresh-builder.sh',
        ):
            self.assertIn(key, digests)
            self.assertEqual(len(digests[key]), 64)
        tag1 = layer_mod.compute_prepared_layer_tag('a' * 64, ROOT)
        tag2 = layer_mod.compute_prepared_layer_tag('a' * 64, ROOT)
        tag3 = layer_mod.compute_prepared_layer_tag('b' * 64, ROOT)
        self.assertEqual(tag1, tag2)
        self.assertNotEqual(tag1, tag3)
        self.assertEqual(len(tag1), 12)

    def test_02_prep_seed_ext4_and_prepare_script_offline(self) -> None:
        seed_img = self.td / 'way-prep.img'
        info = layer_mod.build_prepare_seed_ext4(
            seed_img,
            repo_root=ROOT,
            mke2fs=self.bins['mke2fs'],
            env=self.env,
            tmp_dir=self.td,
        )
        self.assertEqual(stat.S_IMODE(seed_img.stat().st_mode), 0o400)
        self.assertGreater(info['bytes'], 0)

        extracted = self.td / 'seed-out'
        extracted.mkdir()
        subprocess.run(
            [sys.executable, '-I', str(TOOLS_DIR / 'readback.py'), '--strict', '--into-empty', str(seed_img), str(extracted), '/', '.'],
            check=True,
            capture_output=True,
        )
        fake_root = self.td / 'fake-root'
        # Pre-seed an unwanted autologin drop-in to confirm prepare-fresh-builder.sh removes it.
        bad_dropin = fake_root / 'etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf'
        bad_dropin.parent.mkdir(parents=True)
        bad_dropin.write_text('[Service]\nExecStart=-/sbin/agetty --autologin root\n', encoding='utf-8')

        run_env = dict(os.environ)
        run_env['WAY_PREP_ROOT'] = str(fake_root)
        proc = subprocess.run(
            ['sh', str(extracted / 'prepare-fresh-builder.sh')],
            env=run_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('WAY-PREPARED', proc.stdout)
        self.assertFalse((fake_root / 'etc/systemd/system/serial-getty@ttyS0.service.d').exists())
        self.assertEqual(
            (fake_root / 'etc/apt/apt.conf.d/99way-builder-media-trust').read_text(encoding='utf-8'),
            layer_mod.MEDIA_TRUST_CONF_CONTENT,
        )
        for rel in (
            'usr/local/sbin/way-payload',
            'usr/local/sbin/way-builder-net',
            'etc/systemd/system/way-payload.service',
            'etc/systemd/system/way-modules.service',
            'etc/systemd/system/way-builder-net.service',
        ):
            self.assertTrue((fake_root / rel).is_file(), f'missing {rel}')
        for link in (
            'etc/systemd/system/multi-user.target.wants/way-payload.service',
            'etc/systemd/system/multi-user.target.wants/way-builder-net.service',
            'etc/systemd/system/sysinit.target.wants/way-modules.service',
        ):
            self.assertTrue((fake_root / link).is_symlink(), f'missing symlink {link}')

    def test_03_probe_payload_ext4_packing_and_modes(self) -> None:
        if not (TOOLS_DIR / 'toolroot-bin/cc').is_file():
            self.skipTest('toolroot-bin/cc missing')
        cc_probe = subprocess.run(['sh', str(TOOLS_DIR / 'toolroot-bin/cc'), '--way-resolve'], env=self.env, capture_output=True, check=False)
        if cc_probe.returncode != 0:
            self.skipTest('pinned toolroot C compiler unavailable')

        payload_img = self.td / 'probe-payload.img'
        info = layer_mod.build_probe_payload_ext4(
            payload_img,
            repo_root=ROOT,
            cc_bin=TOOLS_DIR / 'toolroot-bin/cc',
            mke2fs=self.bins['mke2fs'],
            env=self.env,
            tmp_dir=self.td,
        )
        self.assertEqual(len(info['handover_binary_sha256']), 64)
        self.assertEqual(stat.S_IMODE(payload_img.stat().st_mode), 0o400)

        out_dir = self.td / 'payload-readback'
        out_dir.mkdir()
        subprocess.run(
            [sys.executable, '-I', str(TOOLS_DIR / 'readback.py'), '--strict', '--into-empty', str(payload_img), str(out_dir), '/', '.'],
            check=True,
            capture_output=True,
        )
        for name in (
            'run.sh',
            '.way-run.sh',
            '.way-base',
            '.way-archive',
            '.way-apt-snapshot.sh',
            '.way-apt-keyring.py',
            'builder-guest.sh',
            'builder_guest.py',
            'scheduler.sh',
        ):
            p = out_dir / name
            self.assertTrue(p.is_file(), f'missing staged file {name}')
            self.assertEqual(stat.S_IMODE(p.stat().st_mode) & 0o022, 0, f'group/other writable: {name}')
        # Static handover binary starts with ELF magic.
        self.assertEqual((out_dir / 'run.sh').read_bytes()[:4], b'\x7fELF')

    def test_04_backing_chain_validation_and_negative_controls(self) -> None:
        keyring_bytes, fake_policy = _make_synthetic_openpgp_keyring()
        root_partuuid = '65f8b6de-8a24-4cc2-a024-503a40dd0758'

        with mock.patch.object(iso_mod, 'load_archive_policy', return_value=fake_policy):
            # Build a standalone synthetic pristine Layer 0 disk.
            pris_root = self.td / 'pris-root'
            pris_meta = _populate_synthetic_root(pris_root, keyring_bytes=keyring_bytes, prepared=False)
            pris_dir = self.td / 'pristine-dir'
            pris_dir.mkdir()
            pris_qcow2 = pris_dir / 'pristine.qcow2'
            _build_gpt_disk_with_ext4(
                pris_root,
                pris_qcow2,
                root_partuuid=root_partuuid,
                bins=self.bins,
                env=self.env,
                work_dir=self.td,
            )

            # Writable pristine disk must be refused.
            os.chmod(pris_qcow2, 0o600)
            with self.assertRaises(layer_mod.LayerError):
                layer_mod.validate_pristine_input(pris_qcow2, qemu_img=self.bins['qemu_img'], env=self.env)

            os.chmod(pris_qcow2, 0o400)
            pris_info = layer_mod.validate_pristine_input(pris_qcow2, qemu_img=self.bins['qemu_img'], env=self.env)
            self.assertTrue(pris_info['ok'])

            # Wrong expected SHA-256 must be refused.
            with self.assertRaises(layer_mod.LayerError):
                layer_mod.validate_pristine_input(
                    pris_qcow2,
                    qemu_img=self.bins['qemu_img'],
                    env=self.env,
                    expected_sha256='0' * 64,
                )

            # Symlink pristine disk must be refused.
            pris_link = self.td / 'pristine-link.qcow2'
            os.symlink(pris_qcow2, pris_link)
            with self.assertRaises(layer_mod.LayerError):
                layer_mod.validate_pristine_input(pris_link, qemu_img=self.bins['qemu_img'], env=self.env)

            # Extract sealed boot memfds and pristine facts.
            v_fd, i_fd, pris_facts = layer_mod.extract_pristine_boot_artifacts_and_facts(
                pris_qcow2,
                repo_root=ROOT,
                qemu_img=self.bins['qemu_img'],
                env=self.env,
                tmp_dir=self.td,
                expected_vmlinuz_sha256=pris_meta['vmlinuz_sha256'],
                expected_manifest_sha256=pris_meta['manifest_sha256'],
                expected_package_count=pris_meta['package_count'],
                expected_root_partuuid=root_partuuid,
            )
            try:
                self.assertFalse(pris_facts['shadow_read_performed'])
                self.assertEqual(pris_facts['vmlinuz_sha256'], pris_meta['vmlinuz_sha256'])
                self.assertEqual(pris_facts['initrd_sha256'], pris_meta['initrd_sha256'])
                self.assertTrue(pris_facts['systemd_run_generator_present'])
            finally:
                os.close(v_fd)
                os.close(i_fd)

            # Now build a synthetic prepared Layer 1 disk and test positive + negative readback controls.
            prep_root = self.td / 'prep-root'
            prep_meta = _populate_synthetic_root(prep_root, keyring_bytes=keyring_bytes, prepared=True)
            out_dir = self.td / 'layer-out'
            out_dir.mkdir()
            prep_standalone = out_dir / 'prepared-standalone.qcow2'
            _build_gpt_disk_with_ext4(
                prep_root,
                prep_standalone,
                root_partuuid=root_partuuid,
                bins=self.bins,
                env=self.env,
                work_dir=self.td,
            )
            rb_ok = layer_mod.inspect_prepared_layer_qcow2(
                prep_standalone,
                repo_root=ROOT,
                qemu_img=self.bins['qemu_img'],
                env=self.env,
                tmp_dir=self.td,
                expected_pristine_manifest_sha256=prep_meta['manifest_sha256'],
                expected_pristine_package_count=prep_meta['package_count'],
                expected_root_partuuid=root_partuuid,
            )
            self.assertTrue(rb_ok['ok'], rb_ok['errors'])
            self.assertFalse(rb_ok['shadow_read_performed'])
            self.assertTrue(rb_ok['apt_media_trust_false'])

            # Negative control 1: autologin drop-in present must FAIL readback.
            bad_auto_root = self.td / 'bad-auto-root'
            _populate_synthetic_root(bad_auto_root, keyring_bytes=keyring_bytes, prepared=True)
            auto_f = bad_auto_root / 'etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf'
            auto_f.parent.mkdir(parents=True)
            auto_f.write_text('ExecStart=-/sbin/agetty --autologin root\n', encoding='utf-8')
            bad_auto_qcow2 = self.td / 'bad-auto.qcow2'
            _build_gpt_disk_with_ext4(
                bad_auto_root, bad_auto_qcow2, root_partuuid=root_partuuid, bins=self.bins, env=self.env, work_dir=self.td
            )
            rb_auto = layer_mod.inspect_prepared_layer_qcow2(
                bad_auto_qcow2, repo_root=ROOT, qemu_img=self.bins['qemu_img'], env=self.env, tmp_dir=self.td
            )
            self.assertFalse(rb_auto['ok'])
            self.assertTrue(rb_auto['passwordless_serial_autologin_present'])

            # Negative control 2: missing TrustCDROM=false must FAIL readback.
            bad_apt_root = self.td / 'bad-apt-root'
            _populate_synthetic_root(bad_apt_root, keyring_bytes=keyring_bytes, prepared=True)
            (bad_apt_root / 'etc/apt/apt.conf.d/99way-builder-media-trust').unlink()
            bad_apt_qcow2 = self.td / 'bad-apt.qcow2'
            _build_gpt_disk_with_ext4(
                bad_apt_root, bad_apt_qcow2, root_partuuid=root_partuuid, bins=self.bins, env=self.env, work_dir=self.td
            )
            rb_apt = layer_mod.inspect_prepared_layer_qcow2(
                bad_apt_qcow2, repo_root=ROOT, qemu_img=self.bins['qemu_img'], env=self.env, tmp_dir=self.td
            )
            self.assertFalse(rb_apt['ok'])
            self.assertFalse(rb_apt['apt_media_trust_false'])

            # Negative control 3: SSH host key present must FAIL readback.
            bad_ssh_root = self.td / 'bad-ssh-root'
            _populate_synthetic_root(bad_ssh_root, keyring_bytes=keyring_bytes, prepared=True)
            (bad_ssh_root / 'etc/ssh/ssh_host_ed25519_key').write_text('dummy', encoding='utf-8')
            bad_ssh_qcow2 = self.td / 'bad-ssh.qcow2'
            _build_gpt_disk_with_ext4(
                bad_ssh_root, bad_ssh_qcow2, root_partuuid=root_partuuid, bins=self.bins, env=self.env, work_dir=self.td
            )
            rb_ssh = layer_mod.inspect_prepared_layer_qcow2(
                bad_ssh_qcow2, repo_root=ROOT, qemu_img=self.bins['qemu_img'], env=self.env, tmp_dir=self.td
            )
            self.assertFalse(rb_ssh['ok'])
            self.assertEqual(rb_ssh['ssh_host_private_keys'], ['ssh_host_ed25519_key'])

            # Build a genuine 2-layer CoW chain (relative backing -> pristine) and test verify_prepared_layer_chain + tamper refusal.
            os.chmod(prep_standalone, 0o400)
            chain_layer = out_dir / 'prepared-layer.qcow2'
            rel_back = os.path.relpath(prep_standalone, start=out_dir)
            subprocess.run(
                [str(self.bins['qemu_img']), 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', rel_back, str(chain_layer)],
                cwd=str(out_dir),
                env=self.env,
                check=True,
            )
            os.chmod(chain_layer, 0o400)
            base_info = layer_mod.validate_pristine_input(prep_standalone, qemu_img=self.bins['qemu_img'], env=self.env)
            rec_payload = layer_mod.build_prepared_record_payload(
                prepared_qcow2=chain_layer,
                backing_filename_recorded=rel_back,
                pristine_info=base_info,
                pristine_facts=pris_facts,
                guest_digests=layer_mod.tracked_guest_file_digests(ROOT),
                run_id='test-layer-chain',
                source_revision='0' * 40,
            )
            rec_path = out_dir / 'prepared-layer.qcow2.record'
            rec_path.write_text(json.dumps(rec_payload, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            os.chmod(rec_path, 0o444)

            ver = layer_mod.verify_prepared_layer_chain(
                chain_layer,
                repo_root=ROOT,
                qemu_img=self.bins['qemu_img'],
                env=self.env,
                tmp_dir=self.td,
                expected_pristine_sha256=base_info['snapshot']['sha256'],
            )
            self.assertTrue(ver['ok'])
            self.assertEqual(ver['prepared_record']['backing_chain_length'], 2)

            # Tampered record guest_files_sha256 must fail closed.
            bad_rec = dict(rec_payload)
            bad_rec['guest_files_sha256'] = dict(rec_payload['guest_files_sha256'], **{'way-payload': '0' * 64})
            bad_rec_path = out_dir / 'bad.record'
            bad_rec_path.write_text(json.dumps(bad_rec, indent=2) + '\n', encoding='utf-8')
            with self.assertRaises(layer_mod.LayerError):
                layer_mod.verify_prepared_layer_chain(
                    chain_layer,
                    repo_root=ROOT,
                    qemu_img=self.bins['qemu_img'],
                    env=self.env,
                    tmp_dir=self.td,
                    record_path=bad_rec_path,
                )

    def test_05_qemu_argv_contracts_and_no_vm_admission_refusals(self) -> None:
        prep_argv = PREP.build_stage2_prepare_argv(
            qemu_bin=Path('/fake/qemu'),
            vmlinuz_path='/proc/1/fd/7',
            initrd_path='/proc/1/fd/8',
            root_partuuid='65f8b6de-8a24-4cc2-a024-503a40dd0758',
            overlay_qcow2=Path('/fake/layer.qcow2'),
            prep_seed_img=Path('/fake/way-prep.img'),
        )
        self.assertIn('-nic', prep_argv)
        self.assertEqual(prep_argv[prep_argv.index('-nic') + 1], 'none')
        self.assertIn('-no-reboot', prep_argv)
        append_val = prep_argv[prep_argv.index('-append') + 1]
        self.assertIn('systemd.run="/usr/bin/sh /run/way-prep/prepare-fresh-builder.sh"', append_val)
        self.assertIn('systemd.run_success_action=poweroff', append_val)
        self.assertIn('systemd.run_failure_action=poweroff', append_val)
        self.assertIn('systemd.mask=serial-getty@ttyS0.service', append_val)

        grub_argv = PREP.build_normal_grub_return_boot_argv(
            qemu_bin=Path('/fake/qemu'),
            overlay_qcow2=Path('/fake/throwaway.qcow2'),
            qmp_sock_rel='qmp.sock',
        )
        self.assertNotIn('-kernel', grub_argv)
        self.assertNotIn('-initrd', grub_argv)
        self.assertEqual(grub_argv[grub_argv.index('-nic') + 1], 'none')
        self.assertIn('unix:qmp.sock,server=on,wait=off', grub_argv)

        probe_argv = PREP.build_payload_probe_argv(
            qemu_bin=Path('/fake/qemu'),
            kernel_path='/fake/bzImage',
            initrd_path=None,
            root_partuuid='65f8b6de-8a24-4cc2-a024-503a40dd0758',
            overlay_qcow2=Path('/fake/throwaway.qcow2'),
            payload_img=Path('/fake/payload.img'),
            results_img=Path('/fake/results.img'),
            modules_img=Path('/fake/modules.img'),
        )
        p_append = probe_argv[probe_argv.index('-append') + 1]
        self.assertIn('way.modules', p_append)
        self.assertIn('way.payload=120', p_append)
        self.assertIn('way.shutdown=judged', p_append)
        self.assertIn('systemd.mask=timers.target', p_append)
        self.assertEqual(probe_argv[probe_argv.index('-nic') + 1], 'none')

        # No-clobber output check must refuse preexisting output.
        existing = self.td / 'exists.qcow2'
        existing.write_bytes(b'x')
        with self.assertRaises(PREP.Refusal):
            PREP._require_outputs_absent((existing, self.td / 'exists.qcow2.record'))

        # Verify QMP reply parser skips asynchronous events before {"return": {}}.
        import io
        stream = io.BytesIO(
            b'{"timestamp":{"seconds":1},"event":"POWERDOWN"}\n'
            b'{"return":{}}\n'
        )
        self.assertEqual(PREP._read_qmp_reply(stream), {'return': {}})

        # Verify preflight refuses >70% disk or unwritable KVM cleanly in-process (0 VMs).
        fake_res = {
            'measured_at_utc': '2026-01-01T00:00:00Z',
            'kvm_device_writable': False,
            'total_bytes': 1000,
            'used_bytes': 800,
            'free_bytes': 200,
            'used_percent': 80.0,
            'max_disk_percent': 70.0,
            'disk_limit_bytes': 699,
            'disk_admitted': False,
            'headroom_bytes': 0,
            'total_memory_bytes': 8 * 1024**3,
            'available_memory_bytes': 1 * 1024**3,
            'available_memory_gib': 1.0,
            'required_memory_bytes': 4 * 1024**3,
            'min_memory_ok': False,
        }
        fake_pristine = self.td / 'p.qcow2'
        fake_pristine.write_bytes(b'dummy')
        os.chmod(fake_pristine, 0o400)
        with (
            mock.patch.object(PREP, 'measure_host_resources', return_value=fake_res),
            mock.patch.object(PREP, '_git_head', return_value='0' * 40),
            mock.patch.object(layer_mod, 'validate_pristine_input', return_value={'ok': True, 'snapshot': {'sha256': 'a' * 64}}),
            mock.patch.object(
                layer_mod,
                'extract_pristine_boot_artifacts_and_facts',
                side_effect=lambda *a, **kw: (os.memfd_create('v'), os.memfd_create('i'), {'installed_package_count': 199}),
            ),
            mock.patch.object(PREP, '_run_serial_vm', side_effect=AssertionError('VM launch forbidden in preflight')),
            mock.patch.object(PREP, '_run_normal_grub_return_boot', side_effect=AssertionError('VM launch forbidden in preflight')),
            mock.patch.object(subprocess, 'Popen', side_effect=AssertionError('subprocess Popen forbidden in mocked preflight')),
        ):
            rc = PREP.main(['preflight', '--pristine', str(fake_pristine)])
            self.assertEqual(rc, 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
