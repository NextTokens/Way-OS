#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline unit and negative-control tests for tools/verify-debian-installer.py.

Uses ephemeral synthetic OpenPGP keys and minimal synthetic ISO-9660 images inside
a private temporary scratch directory. Never accesses the network, never touches
project keys, never starts guests, and never mounts filesystems.
"""

import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOL = Path(os.environ.get('WL_VERIFY_DEBIAN_INSTALLER', ROOT / 'tools/verify-debian-installer.py'))
KEYRING_PY = Path(os.environ.get('WL_KEYRING_PY', ROOT / 'tools/instance/debian/keyring.py'))


def make_minimal_iso9660(volume_id='Debian 13.7.0 amd64 n', total_sectors=32,
                         claimed_volume_blocks=None, valid_pvd=True,
                         include_terminator=True):
    """Build a minimal deterministic ISO-9660 byte image in memory."""
    buf = bytearray(total_sectors * 2048)
    if valid_pvd:
        pvd = bytearray(2048)
        pvd[0] = 1  # Primary Volume Descriptor
        pvd[1:6] = b'CD001'
        pvd[6] = 1  # Version
        sys_id = b'LINUX'.ljust(32, b' ')
        vol_id = volume_id.encode('ascii').ljust(32, b' ')[:32]
        pvd[8:40] = sys_id
        pvd[40:72] = vol_id
        blocks = total_sectors if claimed_volume_blocks is None else claimed_volume_blocks
        pvd[80:84] = struct.pack('<I', blocks)
        pvd[84:88] = struct.pack('>I', blocks)
        pvd[120:122] = struct.pack('<H', 1)
        pvd[122:124] = struct.pack('>H', 1)
        pvd[124:126] = struct.pack('<H', 1)
        pvd[126:128] = struct.pack('>H', 1)
        pvd[128:130] = struct.pack('<H', 2048)
        pvd[130:132] = struct.pack('>H', 2048)
        buf[16 * 2048:17 * 2048] = pvd
    if include_terminator:
        term = bytearray(2048)
        term[0] = 255  # Volume Descriptor Set Terminator
        term[1:6] = b'CD001'
        term[6] = 1
        buf[17 * 2048:18 * 2048] = term
    return bytes(buf)


def primary_key_packet_body(binary_keyring, want_fpr):
    """Extract primary public-key packet body for want_fpr from binary OpenPGP data."""
    i = 0
    total = len(binary_keyring)
    while i < total:
        lead = binary_keyring[i]
        if lead & 0x40:
            tag = lead & 0x3f
            first = binary_keyring[i + 1]
            if first < 192:
                length, i = first, i + 2
            elif first < 224:
                length, i = ((first - 192) << 8) + binary_keyring[i + 2] + 192, i + 3
            else:
                length, i = int.from_bytes(binary_keyring[i + 2:i + 6], 'big'), i + 6
        else:
            tag = (lead >> 2) & 0x0f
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


class DebianInstallerVerifierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which('gpg') is None or shutil.which('gpgv') is None:
            raise unittest.SkipTest('gpg and gpgv are required for offline OpenPGP verification tests')
        scratch_root = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH',
                                           ROOT / 'local/tmp/way-debian-installer-verify-test'))
        scratch_root.mkdir(parents=True, exist_ok=True)
        cls._class_tmp = tempfile.TemporaryDirectory(prefix='gi-', dir=scratch_root)
        cls.key_root = Path(cls._class_tmp.name)
        cls._gpg_tmp = None
        # gpg-agent creates UNIX domain sockets under GNUPGHOME (108-byte sun_path limit).
        # Prefer scratch_root when short enough; otherwise pick the shortest writable temp parent.
        candidate_gnupg = cls.key_root / 'g'
        if len(str(candidate_gnupg)) + 24 <= 104:
            cls.gnupg = candidate_gnupg
            cls.gnupg.mkdir(mode=0o700)
        else:
            gpg_parent = None
            candidates = []
            if os.environ.get('WL_GPG_TMP'):
                candidates.append(Path(os.environ['WL_GPG_TMP']))
            candidates.extend([ROOT / 'local/tmp', Path(tempfile.gettempdir()), Path('/tmp')])
            for parent in candidates:
                if parent.is_dir() and not parent.is_symlink() and len(str(parent)) + 34 <= 104:
                    gpg_parent = parent
                    break
            assert gpg_parent is not None, 'no short writable directory available for gpg-agent socket'
            cls._gpg_tmp = tempfile.TemporaryDirectory(prefix='wlg-', dir=gpg_parent)
            cls.gnupg = Path(cls._gpg_tmp.name)
            os.chmod(cls.gnupg, 0o700)
        cls.gpg_env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'LC_ALL': 'C',
            'LANG': 'C',
            'GNUPGHOME': str(cls.gnupg),
        }
        cls.key_a = cls._create_key('Synthetic Debian CD Key <cd-test@example.invalid>')
        cls.key_b = cls._create_key('Synthetic Other Key <other-test@example.invalid>')
        cls.key_archive = cls._create_key('Synthetic Archive Key <archive-test@example.invalid>')

        cls.multi_keyring = cls.key_root / 'role-keys.pgp'
        cls.multi_keyring.write_bytes(cls.key_b['pgp'] + cls.key_a['pgp'])
        cls.armored_keyring = cls.key_root / 'cd-key.asc'
        cls.armored_keyring.write_bytes(cls.key_a['asc'])

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, 'gpg_env') and shutil.which('gpgconf'):
            subprocess.run(['gpgconf', '--kill', 'gpg-agent'],
                           env=cls.gpg_env, capture_output=True, check=False)
        if getattr(cls, '_gpg_tmp', None) is not None:
            cls._gpg_tmp.cleanup()
        if hasattr(cls, '_class_tmp'):
            cls._class_tmp.cleanup()

    @classmethod
    def _create_key(cls, uid):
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
            input=batch.encode('utf-8'), env=cls.gpg_env,
            capture_output=True, check=True,
        )
        listing = subprocess.run(
            ['gpg', '--batch', '--with-colons', '--fingerprint', uid],
            env=cls.gpg_env, capture_output=True, text=True, check=True,
        )
        fpr = None
        for line in listing.stdout.splitlines():
            parts = line.split(':')
            if parts[0] == 'fpr':
                fpr = parts[9].upper()
                break
        assert fpr is not None
        pgp = subprocess.run(
            ['gpg', '--batch', '--export', fpr],
            env=cls.gpg_env, capture_output=True, check=True,
        ).stdout
        asc = subprocess.run(
            ['gpg', '--batch', '--armor', '--export', fpr],
            env=cls.gpg_env, capture_output=True, check=True,
        ).stdout
        body = primary_key_packet_body(pgp, fpr)
        return {
            'uid': uid,
            'fpr': fpr,
            'pgp': pgp,
            'asc': asc,
            'body_sha256': hashlib.sha256(body).hexdigest(),
        }

    def setUp(self):
        scratch_root = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH',
                                           ROOT / 'local/tmp/way-debian-installer-verify-test'))
        scratch_root.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(prefix='way-deb-inst-case-', dir=scratch_root)
        self.addCleanup(self._tmp.cleanup)
        self.case = Path(self._tmp.name)
        self.keyrings = self.case / 'keyrings'
        self.meta = self.case / 'meta'
        self.artifacts = self.case / 'artifacts'
        for d in (self.keyrings, self.meta, self.artifacts):
            d.mkdir(mode=0o700)

        self.iso_bytes = make_minimal_iso9660(volume_id='Debian 13.7.0 amd64 n', total_sectors=32)
        self.iso_sha512 = hashlib.sha512(self.iso_bytes).hexdigest()
        self.iso_sha256 = hashlib.sha256(self.iso_bytes).hexdigest()
        self.iso_path = self.artifacts / 'debian-13.7.0-amd64-netinst.iso'
        self.iso_path.write_bytes(self.iso_bytes)

        self.sums512_path = self.meta / 'SHA512SUMS'
        self.sums512_path.write_text(
            f'{self.iso_sha512}  debian-13.7.0-amd64-netinst.iso\n'
            f'{"1" * 128}  debian-edu-13.7.0-amd64-netinst.iso\n',
            encoding='ascii',
        )
        self.sig512_path = self.meta / 'SHA512SUMS.sign'
        self._detach_sign(self.key_a['fpr'], self.sums512_path, self.sig512_path)

        self.sums256_path = self.meta / 'SHA256SUMS'
        self.sums256_path.write_text(
            f'{self.iso_sha256}  debian-13.7.0-amd64-netinst.iso\n'
            f'{"2" * 64}  debian-edu-13.7.0-amd64-netinst.iso\n',
            encoding='ascii',
        )
        self.sig256_path = self.meta / 'SHA256SUMS.sign'
        self._detach_sign(self.key_a['fpr'], self.sums256_path, self.sig256_path)

        self.keyring_path = self.keyrings / 'debian-role-keys.pgp'
        self.keyring_path.write_bytes(self.multi_keyring.read_bytes())

        self.pin_data = {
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
                'fingerprint': self.key_a['fpr'],
                'allowed_signing_subkeys': [],
                'primary_key_packet_sha256': self.key_a['body_sha256'],
                'uid': self.key_a['uid'],
            },
            'artifact': {
                'filename': 'debian-13.7.0-amd64-netinst.iso',
                'sha512': self.iso_sha512,
                'sha256': self.iso_sha256,
                'size_bytes': len(self.iso_bytes),
                'iso_volume_id': 'Debian 13.7.0 amd64 n',
            },
            'checksums': {
                'sha512sums_sha256': hashlib.sha256(self.sums512_path.read_bytes()).hexdigest(),
                'sha256sums_sha256': hashlib.sha256(self.sums256_path.read_bytes()).hexdigest(),
            },
        }
        self.pin_path = self.case / 'pin.json'
        self._write_pin(self.pin_data)

    def _write_pin(self, data, path=None):
        target = path or self.pin_path
        target.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
        return target

    def _detach_sign(self, fpr, data_path, sig_path, digest_algo='SHA256'):
        if sig_path.exists():
            sig_path.unlink()
        subprocess.run(
            ['gpg', '--batch', '--yes', '--armor', '--digest-algo', digest_algo,
             '--local-user', fpr, '--detach-sign', '--output', str(sig_path), str(data_path)],
            env=self.gpg_env, capture_output=True, check=True,
        )

    def _clearsign(self, fpr, data_path, out_path, digest_algo='SHA256'):
        if out_path.exists():
            out_path.unlink()
        subprocess.run(
            ['gpg', '--batch', '--yes', '--digest-algo', digest_algo,
             '--local-user', fpr, '--clearsign', '--output', str(out_path), str(data_path)],
            env=self.gpg_env, capture_output=True, check=True,
        )

    def _run(self, extra_args, env_override=None, include_defaults=True):
        cmd = [sys.executable, '-I', '-B', str(TOOL)]
        if include_defaults:
            cmd.extend([
                '--pin', str(self.pin_path),
                '--keyring', str(self.keyring_path),
                '--checksums', str(self.sums512_path),
                '--signature', str(self.sig512_path),
                '--verifier', 'gpgv',
            ])
            if KEYRING_PY.is_file():
                cmd.extend(['--keyring-tool', str(KEYRING_PY)])
        cmd.extend(extra_args)
        env = dict(os.environ)
        if env_override:
            env.update(env_override)
        return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)

    # --- Mode separation ---

    def test_requires_explicit_iso_or_metadata_only(self):
        r = self._run([])
        self.assertEqual(r.returncode, 2)
        self.assertIn('one of the arguments --iso --metadata-only is required', r.stderr)

    def test_iso_and_metadata_only_are_mutually_exclusive(self):
        r = self._run(['--metadata-only', '--iso', str(self.iso_path)])
        self.assertEqual(r.returncode, 2)

    def test_metadata_only_marks_iso_and_builder_unverified(self):
        receipt_path = self.case / 'receipt.json'
        r = self._run(['--metadata-only', '--json-out', str(receipt_path)])
        self.assertEqual(r.returncode, 0, r.stderr)
        rec = json.loads(receipt_path.read_text(encoding='utf-8'))
        self.assertEqual(rec['verdict'], 'PASS')
        self.assertEqual(rec['mode'], 'metadata-only')
        self.assertEqual(rec['stages']['keyring_and_signer_trust']['status'], 'VERIFIED')
        self.assertEqual(rec['stages']['signed_checksums']['status'], 'VERIFIED')
        self.assertEqual(rec['stages']['release_media_selection']['status'], 'VERIFIED')
        self.assertEqual(rec['stages']['iso_bytes_validation']['status'], 'NOT_VERIFIED_METADATA_ONLY')
        self.assertTrue(rec['provenance_claims']['signed_checksums_verified'])
        self.assertTrue(rec['provenance_claims']['release_media_selection_verified'])
        self.assertFalse(rec['provenance_claims']['iso_bytes_verified'])
        self.assertFalse(rec['provenance_claims']['builder_root_installed_and_verified'])
        self.assertTrue(rec['stages']['keyring_and_signer_trust']['keyring']['keyring_tool'].endswith('keyring.py'))

    # --- Stage 1: keyring isolation and signer trust ---

    def test_multi_key_keyring_refuses_signature_from_other_key_in_same_keyring(self):
        other_sig = self.meta / 'other.sign'
        self._detach_sign(self.key_b['fpr'], self.sums512_path, other_sig)
        r = self._run(['--signature', str(other_sig), '--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[signed_checksums]', r.stderr)

    def test_ascii_armored_keyring_passes_and_bad_armor_refused(self):
        asc = self.keyrings / 'cd.asc'
        asc.write_bytes(self.armored_keyring.read_bytes())
        r = self._run(['--keyring', str(asc), '--metadata-only'])
        self.assertEqual(r.returncode, 0, r.stderr)

        bad_header = self.keyrings / 'bad-header.asc'
        bad_header.write_text('-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----\n', encoding='ascii')
        r2 = self._run(['--keyring', str(bad_header), '--metadata-only'])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r2.stderr)

        bad_crc = self.keyrings / 'bad-crc.asc'
        bad_crc.write_text(
            self.armored_keyring.read_text(encoding='ascii').replace('-----END PGP PUBLIC KEY BLOCK-----',
                                                                     '=!!!\n-----END PGP PUBLIC KEY BLOCK-----'),
            encoding='ascii',
        )
        r3 = self._run(['--keyring', str(bad_crc), '--metadata-only'])
        self.assertEqual(r3.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r3.stderr)

    def test_refuses_primary_key_packet_sha256_and_uid_mismatch(self):
        bad_hash = json.loads(json.dumps(self.pin_data))
        bad_hash['signer']['primary_key_packet_sha256'] = '0' * 64
        self._write_pin(bad_hash)
        r = self._run(['--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r.stderr)

        bad_uid = json.loads(json.dumps(self.pin_data))
        bad_uid['signer']['uid'] = 'Impostor Signer <impostor@example.invalid>'
        self._write_pin(bad_uid)
        r2 = self._run(['--metadata-only'])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r2.stderr)

    def test_refuses_duplicate_certificate_and_corrupt_keyring(self):
        dup = self.keyrings / 'dup.pgp'
        dup.write_bytes(self.key_a['pgp'] + self.key_a['pgp'])
        r = self._run(['--keyring', str(dup), '--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r.stderr)

        trunc = self.keyrings / 'trunc.pgp'
        trunc.write_bytes(b'\xc6\x40' + b'\x04' * 10)
        r2 = self._run(['--keyring', str(trunc), '--metadata-only'])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r2.stderr)

    def test_refuses_symlink_and_aliased_keyring(self):
        sym = self.keyrings / 'sym.pgp'
        sym.symlink_to(self.keyring_path)
        r = self._run(['--keyring', str(sym), '--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('not a regular file', r.stderr)

        hardlink = self.keyrings / 'alias-sig.pgp'
        os.link(self.sig512_path, hardlink)
        r2 = self._run(['--keyring', str(hardlink), '--metadata-only'])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r2.stderr)

    # --- Stage 2: signed checksums ---

    def test_refuses_tampered_checksum_and_swapped_signature(self):
        tampered = self.meta / 'SHA512SUMS.tampered'
        tampered.write_text(self.sums512_path.read_text(encoding='ascii').replace('debian-edu', 'debian-bad'),
                            encoding='ascii')
        no_pin_cs = json.loads(json.dumps(self.pin_data))
        no_pin_cs.pop('checksums')
        self._write_pin(no_pin_cs)
        r = self._run(['--checksums', str(tampered), '--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[signed_checksums]', r.stderr)

        r2 = self._run(['--signature', str(self.sig256_path), '--metadata-only'])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[signed_checksums]', r2.stderr)

    def test_refuses_weak_sha1_signature(self):
        weak_sig = self.meta / 'weak-sha1.sign'
        self._detach_sign(self.key_a['fpr'], self.sums512_path, weak_sig, digest_algo='SHA1')
        r = self._run(['--signature', str(weak_sig), '--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[signed_checksums]', r.stderr)

    def test_refuses_malformed_checksum_grammar_even_when_validly_signed(self):
        no_pin_cs = json.loads(json.dumps(self.pin_data))
        no_pin_cs.pop('checksums')
        self._write_pin(no_pin_cs)

        bad_cases = [
            ('traversal', f'{self.iso_sha512}  ../debian-13.7.0-amd64-netinst.iso\n'),
            ('crlf', f'{self.iso_sha512}  debian-13.7.0-amd64-netinst.iso\r\n'),
            ('binary-star', f'{self.iso_sha512} *debian-13.7.0-amd64-netinst.iso\n'),
            ('duplicate', f'{self.iso_sha512}  debian-13.7.0-amd64-netinst.iso\n'
                          f'{self.iso_sha512}  debian-13.7.0-amd64-netinst.iso\n'),
            ('no-trailing-lf', f'{self.iso_sha512}  debian-13.7.0-amd64-netinst.iso'),
        ]
        for label, content in bad_cases:
            with self.subTest(label=label):
                cs = self.meta / f'bad-{label}.sums'
                sig = self.meta / f'bad-{label}.sign'
                cs.write_bytes(content.encode('ascii'))
                self._detach_sign(self.key_a['fpr'], cs, sig)
                r = self._run(['--checksums', str(cs), '--signature', str(sig), '--metadata-only'])
                self.assertEqual(r.returncode, 1)
                self.assertIn('[signed_checksums]', r.stderr)

    def test_refuses_clearsigned_checksum_file(self):
        no_pin_cs = json.loads(json.dumps(self.pin_data))
        no_pin_cs.pop('checksums')
        self._write_pin(no_pin_cs)
        clear = self.meta / 'SHA512SUMS.clear'
        sig = self.meta / 'SHA512SUMS.clear.sign'
        self._clearsign(self.key_a['fpr'], self.sums512_path, clear)
        self._detach_sign(self.key_a['fpr'], clear, sig)
        r = self._run(['--checksums', str(clear), '--signature', str(sig), '--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('inline PGP armor', r.stderr)

    def test_dual_digest_passes_and_catches_sha256_mismatch(self):
        receipt_path = self.case / 'dual.json'
        r = self._run([
            '--checksums-sha256', str(self.sums256_path),
            '--signature-sha256', str(self.sig256_path),
            '--metadata-only', '--json-out', str(receipt_path),
        ])
        self.assertEqual(r.returncode, 0, r.stderr)
        rec = json.loads(receipt_path.read_text(encoding='utf-8'))
        self.assertEqual(rec['stages']['signed_checksums']['sha256sums']['status'], 'VERIFIED')
        self.assertEqual(rec['stages']['release_media_selection']['signed_sha256'], self.iso_sha256)

        bad256 = self.meta / 'bad256.sums'
        bad256_sig = self.meta / 'bad256.sign'
        bad256.write_text(f'{"f" * 64}  debian-13.7.0-amd64-netinst.iso\n', encoding='ascii')
        self._detach_sign(self.key_a['fpr'], bad256, bad256_sig)
        no_pin_cs = json.loads(json.dumps(self.pin_data))
        no_pin_cs.pop('checksums')
        self._write_pin(no_pin_cs)
        r2 = self._run([
            '--checksums-sha256', str(bad256),
            '--signature-sha256', str(bad256_sig),
            '--metadata-only',
        ])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[release_media_selection]', r2.stderr)

    # --- Stage 3: release / architecture / media selection ---

    def test_refuses_wrong_arch_or_flavor_even_with_valid_signature(self):
        no_pin_cs = json.loads(json.dumps(self.pin_data))
        no_pin_cs.pop('checksums')
        self._write_pin(no_pin_cs)
        arm_sums = self.meta / 'arm64.sums'
        arm_sig = self.meta / 'arm64.sign'
        arm_sums.write_text(f'{self.iso_sha512}  debian-13.7.0-arm64-netinst.iso\n', encoding='ascii')
        self._detach_sign(self.key_a['fpr'], arm_sums, arm_sig)
        r = self._run(['--checksums', str(arm_sums), '--signature', str(arm_sig), '--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[release_media_selection]', r.stderr)

        edu_pin = json.loads(json.dumps(no_pin_cs))
        edu_pin['artifact']['filename'] = 'debian-edu-13.7.0-amd64-netinst.iso'
        self._write_pin(edu_pin)
        r2 = self._run(['--metadata-only'])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[release_media_selection]', r2.stderr)

    def test_refuses_pin_digest_mismatch_and_unknown_pin_fields(self):
        bad_digest = json.loads(json.dumps(self.pin_data))
        bad_digest['artifact']['sha512'] = '9' * 128
        self._write_pin(bad_digest)
        r = self._run(['--metadata-only'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[release_media_selection]', r.stderr)

        extra_field = json.loads(json.dumps(self.pin_data))
        extra_field['unofficial_override'] = True
        self._write_pin(extra_field)
        r2 = self._run(['--metadata-only'])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[pin_schema]', r2.stderr)

    # --- Stage 4: ISO bytes and ISO-9660 validation ---

    def test_full_iso_mode_passes_and_never_claims_installed_builder_root(self):
        receipt_path = self.case / 'full-iso.json'
        r = self._run([
            '--checksums-sha256', str(self.sums256_path),
            '--signature-sha256', str(self.sig256_path),
            '--iso', str(self.iso_path),
            '--json-out', str(receipt_path),
        ])
        self.assertEqual(r.returncode, 0, r.stderr)
        rec = json.loads(receipt_path.read_text(encoding='utf-8'))
        self.assertEqual(rec['mode'], 'full-iso')
        self.assertEqual(rec['stages']['iso_bytes_validation']['status'], 'VERIFIED')
        self.assertTrue(rec['stages']['iso_bytes_validation']['iso9660_pvd_verified'])
        self.assertEqual(rec['stages']['iso_bytes_validation']['iso9660_volume_id'], 'Debian 13.7.0 amd64 n')
        self.assertTrue(rec['provenance_claims']['iso_bytes_verified'])
        self.assertFalse(rec['provenance_claims']['builder_root_installed_and_verified'])

    def test_full_iso_mode_refuses_tampered_bytes_and_wrong_size(self):
        bad_iso = self.artifacts / 'tampered.iso'
        mutated = bytearray(self.iso_bytes)
        mutated[-1] ^= 0xFF
        bad_iso.write_bytes(bytes(mutated))
        r = self._run(['--iso', str(bad_iso)])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[iso_bytes_validation]', r.stderr)

        big_iso = self.artifacts / 'big.iso'
        big_iso.write_bytes(self.iso_bytes + b'\0' * 2048)
        r2 = self._run(['--iso', str(big_iso)])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[iso_bytes_validation]', r2.stderr)

    def test_full_iso_mode_refuses_non_iso9660_even_when_signed_and_pinned(self):
        non_iso = self.artifacts / 'not-an-iso.bin'
        raw = b'NOT AN ISO9660 IMAGE' * 4000
        non_iso.write_bytes(raw)
        s512 = hashlib.sha512(raw).hexdigest()
        s256 = hashlib.sha256(raw).hexdigest()
        cs = self.meta / 'noniso.sums'
        sig = self.meta / 'noniso.sign'
        cs.write_text(f'{s512}  debian-13.7.0-amd64-netinst.iso\n', encoding='ascii')
        self._detach_sign(self.key_a['fpr'], cs, sig)
        pin = json.loads(json.dumps(self.pin_data))
        pin.pop('checksums')
        pin['artifact']['sha512'] = s512
        pin['artifact']['sha256'] = s256
        pin['artifact']['size_bytes'] = len(raw)
        pin['artifact'].pop('iso_volume_id')
        self._write_pin(pin)
        r = self._run(['--checksums', str(cs), '--signature', str(sig), '--iso', str(non_iso)])
        self.assertEqual(r.returncode, 1)
        self.assertIn('[iso_bytes_validation]', r.stderr)
        self.assertIn('CD001', r.stderr)

    def test_full_iso_mode_refuses_truncated_pvd_space_and_symlink_iso(self):
        bad_pvd = make_minimal_iso9660(total_sectors=32, claimed_volume_blocks=64)
        bad_iso = self.artifacts / 'trunc-pvd.iso'
        bad_iso.write_bytes(bad_pvd)
        s512 = hashlib.sha512(bad_pvd).hexdigest()
        s256 = hashlib.sha256(bad_pvd).hexdigest()
        cs = self.meta / 'truncpvd.sums'
        sig = self.meta / 'truncpvd.sign'
        cs.write_text(f'{s512}  debian-13.7.0-amd64-netinst.iso\n', encoding='ascii')
        self._detach_sign(self.key_a['fpr'], cs, sig)
        pin = json.loads(json.dumps(self.pin_data))
        pin.pop('checksums')
        pin['artifact']['sha512'] = s512
        pin['artifact']['sha256'] = s256
        pin['artifact']['size_bytes'] = len(bad_pvd)
        self._write_pin(pin)
        r = self._run(['--checksums', str(cs), '--signature', str(sig), '--iso', str(bad_iso)])
        self.assertEqual(r.returncode, 1)
        self.assertIn('truncated ISO-9660', r.stderr)

        sym_iso = self.artifacts / 'sym.iso'
        sym_iso.symlink_to(self.iso_path)
        self._write_pin(self.pin_data)
        r2 = self._run(['--iso', str(sym_iso)])
        self.assertEqual(r2.returncode, 1)
        self.assertIn('not a regular file', r2.stderr)

        # Missing ISO-9660 Volume Descriptor Set Terminator must fail closed.
        no_term_bytes = make_minimal_iso9660(total_sectors=32, include_terminator=False)
        no_term_iso = self.artifacts / 'no-term.iso'
        no_term_iso.write_bytes(no_term_bytes)
        s512_nt = hashlib.sha512(no_term_bytes).hexdigest()
        s256_nt = hashlib.sha256(no_term_bytes).hexdigest()
        cs_nt = self.meta / 'noterm.sums'
        sig_nt = self.meta / 'noterm.sign'
        cs_nt.write_text(f'{s512_nt}  debian-13.7.0-amd64-netinst.iso\n', encoding='ascii')
        self._detach_sign(self.key_a['fpr'], cs_nt, sig_nt)
        pin_nt = json.loads(json.dumps(self.pin_data))
        pin_nt.pop('checksums')
        pin_nt['artifact']['sha512'] = s512_nt
        pin_nt['artifact']['sha256'] = s256_nt
        pin_nt['artifact']['size_bytes'] = len(no_term_bytes)
        self._write_pin(pin_nt)
        r3 = self._run(['--checksums', str(cs_nt), '--signature', str(sig_nt), '--iso', str(no_term_iso)])
        self.assertEqual(r3.returncode, 1)
        self.assertIn('Terminator', r3.stderr)

        # Wrong ISO-9660 volume ID must fail closed.
        self._write_pin(self.pin_data)
        bad_vol_pin = json.loads(json.dumps(self.pin_data))
        bad_vol_pin['artifact']['iso_volume_id'] = 'Debian 13.7.0 arm64 n'
        self._write_pin(bad_vol_pin)
        r4 = self._run(['--iso', str(self.iso_path)])
        self.assertEqual(r4.returncode, 1)
        self.assertIn('volume identifier', r4.stderr)

        # Keyring hardlinked to ISO artifact must be refused.
        self._write_pin(self.pin_data)
        iso_alias = self.keyrings / 'iso-alias.pgp'
        os.link(self.iso_path, iso_alias)
        r5 = self._run(['--keyring', str(iso_alias), '--iso', str(self.iso_path)])
        self.assertEqual(r5.returncode, 1)
        self.assertIn('[keyring_and_signer_trust]', r5.stderr)

        # Symlink --json-out must be refused without following the link.
        target_out = self.case / 'do-not-overwrite.txt'
        target_out.write_text('keep', encoding='utf-8')
        sym_out = self.case / 'out-link.json'
        sym_out.symlink_to(target_out)
        r6 = self._run(['--metadata-only', '--json-out', str(sym_out)])
        self.assertEqual(r6.returncode, 1)
        self.assertEqual(target_out.read_text(encoding='utf-8'), 'keep')

    # --- Optional archive trust chain verification ---

    def test_archive_trust_chain_verifies_and_catches_mismatch(self):
        arc = self.case / 'archive'
        arc.mkdir(mode=0o700)
        dk_stanza = (
            'Package: debian-keyring\n'
            'Version: 2025.07.26\n'
            'Architecture: all\n'
            'Filename: pool/main/d/debian-keyring/debian-keyring_2025.07.26_all.deb\n'
            'Size: 12345\n'
            f'SHA256: {"a" * 64}\n\n'
        ).encode('utf-8')
        pkg_xz_bytes = lzma.compress(dk_stanza)
        pkg_xz_path = arc / 'Packages.xz'
        pkg_xz_path.write_bytes(pkg_xz_bytes)
        pkg_xz_sha = hashlib.sha256(pkg_xz_bytes).hexdigest()

        di_sums_bytes = f'{"b" * 64}  ./netboot/mini.iso\n'.encode('ascii')
        di_sums_path = arc / 'installer-SHA256SUMS'
        di_sums_path.write_bytes(di_sums_bytes)
        di_sums_sha = hashlib.sha256(di_sums_bytes).hexdigest()

        rel_plain = arc / 'Release.plain'
        rel_plain.write_text(
            'Origin: Debian\n'
            'Codename: trixie\n'
            'Version: 13.7\n'
            'Date: Sat, 12 Sep 2026 07:55:41 UTC\n'
            'SHA256:\n'
            f' {pkg_xz_sha} {len(pkg_xz_bytes):8d} main/binary-all/Packages.xz\n'
            f' {di_sums_sha} {len(di_sums_bytes):8d} main/installer-amd64/20250803+deb13u7/images/SHA256SUMS\n',
            encoding='utf-8',
        )
        inrel_path = arc / 'InRelease'
        self._clearsign(self.key_archive['fpr'], rel_plain, inrel_path)
        inrel_sha = hashlib.sha256(inrel_path.read_bytes()).hexdigest()

        arc_key_asc = arc / 'trixie-archive.asc'
        arc_key_asc.write_bytes(self.key_archive['asc'])
        arc_key_asc_sha = hashlib.sha256(self.key_archive['asc']).hexdigest()

        image_env = arc / 'image.env'
        image_env.write_text(f'WL_ARCHIVE_KEY="{self.key_archive["fpr"]}"\n', encoding='utf-8')
        repo_pins = KEYRING_PY.with_name('archive-pins').read_text(encoding='ascii').splitlines()
        snap_ts = next(ln.split()[1] for ln in repo_pins if ln.startswith('snapshot '))
        trixie_ts = next(ln.split()[2] for ln in repo_pins if ln.startswith('index debian/trixie '))
        archive_pins = arc / 'archive-pins'
        archive_pins.write_text(
            f'snapshot {snap_ts}\n'
            f'index debian/trixie {trixie_ts} {inrel_sha}\n'
            f'index debian/trixie-updates {trixie_ts} {"1" * 64}\n'
            f'index debian-security/trixie-security {trixie_ts} {"2" * 64}\n',
            encoding='ascii',
        )

        pin = json.loads(json.dumps(self.pin_data))
        pin['signer']['debian_keyring_package'] = {
            'package': 'debian-keyring',
            'version': '2025.07.26',
            'size': 12345,
            'sha256': 'a' * 64,
            'keyring_member': 'usr/share/keyrings/debian-role-keys.pgp',
            'keyring_member_sha256': hashlib.sha256(self.keyring_path.read_bytes()).hexdigest(),
        }
        pin['archive_trust'] = {
            'snapshot': snap_ts,
            'trixie_import': trixie_ts,
            'archive_key_fingerprint': self.key_archive['fpr'],
            'archive_key_signing_subkey': self.key_archive['fpr'],
            'archive_key_asc_sha256': arc_key_asc_sha,
            'trixie_inrelease_sha256': inrel_sha,
            'trixie_version': '13.7',
            'installer_sha256sums_relpath': 'main/installer-amd64/20250803+deb13u7/images/SHA256SUMS',
            'installer_sha256sums_size': len(di_sums_bytes),
            'installer_sha256sums_sha256': di_sums_sha,
        }
        self._write_pin(pin)

        receipt_path = self.case / 'arc-receipt.json'
        base_arc_args = [
            '--archive-inrelease', str(inrel_path),
            '--archive-keyring-src', str(arc_key_asc),
            '--archive-packages-xz', str(pkg_xz_path),
            '--archive-installer-sha256sums', str(di_sums_path),
            '--archive-pins', str(archive_pins),
            '--image-env', str(image_env),
            '--metadata-only',
        ]
        r = self._run(base_arc_args + ['--json-out', str(receipt_path)])
        self.assertEqual(r.returncode, 0, r.stderr)
        rec = json.loads(receipt_path.read_text(encoding='utf-8'))
        self.assertTrue(rec['provenance_claims']['archive_trust_chain_verified'])
        self.assertEqual(rec['stages']['keyring_and_signer_trust']['archive_trust_chain']['status'], 'VERIFIED')

        # Negative control: incomplete archive-pins (missing security suite) fails closed via check-sources.pins.
        bad_pins = arc / 'archive-pins-incomplete'
        bad_pins.write_text(f'snapshot {snap_ts}\nindex debian/trixie {trixie_ts} {inrel_sha}\n', encoding='ascii')
        r_pins = self._run([
            '--archive-inrelease', str(inrel_path),
            '--archive-keyring-src', str(arc_key_asc),
            '--archive-pins', str(bad_pins),
            '--metadata-only',
        ])
        self.assertEqual(r_pins.returncode, 1)
        self.assertIn('archive-pins', r_pins.stderr)

        # Negative control: mismatched WL_ARCHIVE_KEY in image.env fails closed.
        image_env.write_text(f'WL_ARCHIVE_KEY="{self.key_b["fpr"]}"\n', encoding='utf-8')
        r2 = self._run(base_arc_args)
        self.assertEqual(r2.returncode, 1)
        self.assertIn('WL_ARCHIVE_KEY', r2.stderr)
        image_env.write_text(f'WL_ARCHIVE_KEY="{self.key_archive["fpr"]}"\n', encoding='utf-8')

        # Negative control: tampered Packages.xz fails closed against signed InRelease.
        bad_pkg = arc / 'Packages.bad.xz'
        bad_pkg.write_bytes(lzma.compress(b'Package: debian-keyring\nVersion: 0.0\n\n'))
        r3 = self._run([
            '--archive-inrelease', str(inrel_path),
            '--archive-keyring-src', str(arc_key_asc),
            '--archive-packages-xz', str(bad_pkg),
            '--metadata-only',
        ])
        self.assertEqual(r3.returncode, 1)
        self.assertIn('Packages.xz', r3.stderr)

        # Negative control: tampered archive installer SHA256SUMS fails closed.
        bad_di = arc / 'installer-bad.SHA256SUMS'
        bad_di.write_text(f'{"c" * 64}  ./netboot/mini.iso\n', encoding='ascii')
        r4 = self._run([
            '--archive-inrelease', str(inrel_path),
            '--archive-keyring-src', str(arc_key_asc),
            '--archive-installer-sha256sums', str(bad_di),
            '--metadata-only',
        ])
        self.assertEqual(r4.returncode, 1)
        self.assertIn('archive installer SHA256SUMS', r4.stderr)

        # Negative control: archive InRelease Version 13.6 disagrees with 13.7.0 pin.
        wrong_ver_plain = arc / 'Release-13.6.plain'
        wrong_ver_plain.write_text(
            rel_plain.read_text(encoding='utf-8').replace('Version: 13.7\n', 'Version: 13.6\n'),
            encoding='utf-8',
        )
        wrong_ver_inrel = arc / 'InRelease-13.6'
        self._clearsign(self.key_archive['fpr'], wrong_ver_plain, wrong_ver_inrel)
        pin_v = json.loads(json.dumps(pin))
        pin_v['archive_trust']['trixie_inrelease_sha256'] = hashlib.sha256(
            wrong_ver_inrel.read_bytes()).hexdigest()
        pin_v['archive_trust']['trixie_version'] = '13.6'
        self._write_pin(pin_v)
        r5 = self._run([
            '--archive-inrelease', str(wrong_ver_inrel),
            '--archive-keyring-src', str(arc_key_asc),
            '--metadata-only',
        ])
        self.assertEqual(r5.returncode, 1)
        self.assertIn('does not match verified InRelease Version', r5.stderr)

    # --- sqv verifier contract ---

    def test_sqv_verifier_contract_passes_and_refuses_wrong_signer(self):
        # verify-debian-installer.py scrubs subprocess environments, so each stub hardcodes its output.
        ok_bin = self.case / 'bin-ok'
        bad_bin = self.case / 'bin-bad'
        fail_bin = self.case / 'bin-fail'
        for d in (ok_bin, bad_bin, fail_bin):
            d.mkdir(mode=0o700)
        (ok_bin / 'sqv').write_text(f'#!/bin/sh\nprintf "%s\\n" "{self.key_a["fpr"]}"\n', encoding='ascii')
        (bad_bin / 'sqv').write_text(f'#!/bin/sh\nprintf "%s\\n" "{self.key_b["fpr"]}"\n', encoding='ascii')
        (fail_bin / 'sqv').write_text('#!/bin/sh\necho "bad sig" >&2; exit 1\n', encoding='ascii')
        for d in (ok_bin, bad_bin, fail_bin):
            (d / 'sqv').chmod(0o755)

        base_path = os.environ.get('PATH', '/usr/bin:/bin')
        r = self._run(['--verifier', 'sqv', '--metadata-only'],
                      env_override={'PATH': f'{ok_bin}:{base_path}'})
        self.assertEqual(r.returncode, 0, r.stderr)

        r2 = self._run(['--verifier', 'sqv', '--metadata-only'],
                       env_override={'PATH': f'{bad_bin}:{base_path}'})
        self.assertEqual(r2.returncode, 1)
        self.assertIn('[signed_checksums]', r2.stderr)

        r3 = self._run(['--verifier', 'sqv', '--metadata-only'],
                       env_override={'PATH': f'{fail_bin}:{base_path}'})
        self.assertEqual(r3.returncode, 1)
        self.assertIn('[signed_checksums]', r3.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
