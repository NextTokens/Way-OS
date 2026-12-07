#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail-closed offline verifier for pinned Debian 13 signed installation media.

Reuses tools/instance/debian/keyring.py, tools/check-sources.py, and system
sqv/gpgv to verify four separated stages offline:
  1. keyring_and_signer_trust: isolates one OpenPGP certificate from an external
     Debian keyring via keyring.py, checks its fingerprint, primary public-key
     packet body SHA-256, and User ID against an explicit pin file, and
     optionally verifies the local pinned Debian archive trust chain.
  2. signed_checksums: verifies detached OpenPGP signature(s) over SHA512SUMS
     (and optional SHA256SUMS) against that isolated single-key keyring alone.
  3. release_media_selection: checks Debian 13 (trixie) release/architecture/
     media selection, canonical filename, and exact pinned digest agreement.
  4. iso_bytes_validation: either hashes and structurally validates the ISO-9660
     bytes (--iso), or explicitly records non-verification (--metadata-only).
     Never claims an installed builder root.
"""

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile

SCHEMA_VERSION = 1
PIN_KIND = 'debian-signed-installer-pin'

MAX_PIN_BYTES = 64 * 1024
MAX_KEYRING_BYTES = 4 * 1024 * 1024
MAX_CHECKSUMS_BYTES = 256 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_INRELEASE_BYTES = 512 * 1024
MAX_PACKAGES_XZ_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_KEYRING_SRC_BYTES = 4 * 1024 * 1024
MAX_DEBIAN_KEYRING_DEB_BYTES = 128 * 1024 * 1024
MAX_ISO_BYTES = 4 * 1024 * 1024 * 1024
MIN_ISO_BYTES = 17 * 2048
SUBPROCESS_TIMEOUT = 60

FPR_RE = re.compile(r'^[0-9A-F]{40}$|^[0-9A-F]{64}$')
SHA512_RE = re.compile(r'^[0-9a-f]{128}$')
VERSION_RE = re.compile(r'^13\.[0-9]+\.[0-9]+$')
POINT_PREFIX_RE = re.compile(r'^13\.[0-9]+$')
ARCH_RE = re.compile(r'^[a-z0-9]+$')
MEDIA_RE = re.compile(r'^[a-z0-9-]+$')
PLAIN_FILE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}$')
SHA512_LINE_RE = re.compile(r'^([0-9a-f]{128})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,254})$')
SHA256_LINE_RE = re.compile(r'^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,254})$')
SNAPSHOT_RE = re.compile(r'^20[0-9]{6}T[0-9]{6}Z$')
ENV_VAL_RE = re.compile(r'^([A-Z0-9_]+)="([^"\n]*)"$')

ALLOWED_PK_ALGOS = frozenset({'1', '19', '22'})  # RSA, ECDSA, EdDSA
ALLOWED_HASH_ALGOS = frozenset({'8', '9', '10'})  # SHA-256, SHA-384, SHA-512
ALLOWED_SIG_CLASSES = frozenset({'00', '01'})  # Binary / canonical text document
ALWAYS_BAD_GPGV = frozenset({
    'BADSIG', 'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG',
    'KEYEXPIRED', 'KEYREVOKED', 'NODATA', 'FAILURE', 'UNEXPECTED',
})

ROOT_KEYS = frozenset({'schema_version', 'kind', 'release', 'signer', 'artifact', 'checksums', 'archive_trust'})
RELEASE_KEYS = frozenset({'distribution', 'major', 'codename', 'version', 'architecture', 'media_type'})
SIGNER_KEYS = frozenset({'fingerprint', 'allowed_signing_subkeys', 'primary_key_packet_sha256', 'uid', 'debian_keyring_package'})
DK_PKG_KEYS = frozenset({'package', 'version', 'size', 'sha256', 'keyring_member', 'keyring_member_sha256'})
ARTIFACT_KEYS = frozenset({'filename', 'sha512', 'sha256', 'size_bytes', 'iso_volume_id'})
CHECKSUMS_KEYS = frozenset({'sha512sums_sha256', 'sha256sums_sha256'})
ARCHIVE_TRUST_KEYS = frozenset({
    'snapshot', 'trixie_import', 'archive_key_fingerprint', 'archive_key_signing_subkey',
    'archive_key_asc_sha256', 'trixie_inrelease_sha256', 'trixie_version',
    'installer_sha256sums_relpath', 'installer_sha256sums_size', 'installer_sha256sums_sha256',
})


class Refusal(ValueError):
    def __init__(self, stage, message):
        super().__init__(message)
        self.stage = stage
        self.message = message


def require(ok, stage, message):
    if not ok:
        raise Refusal(stage, message)


def limit_core():
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))


def load_check_sources(keyring_py=None):
    """Load the repository's tools/check-sources.py parser primitives."""
    candidates = [Path(__file__).resolve().with_name('check-sources.py')]
    if keyring_py is not None:
        resolved = Path(keyring_py).resolve()
        if len(resolved.parents) >= 3:
            candidates.append(resolved.parents[2] / 'check-sources.py')
    for path in candidates:
        if path.is_file() and not path.is_symlink():
            spec = importlib.util.spec_from_file_location('way_check_sources', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise Refusal('pin_schema', 'cannot locate tools/check-sources.py')


def read_regular(cs, path, limit, stage, label):
    """Delegate symlink/regular/size-bounded reading to tools/check-sources.py."""
    try:
        info = path.lstat()
    except OSError as exc:
        raise Refusal(stage, f'{label}: cannot stat {path}: {exc.strerror or exc}') from exc
    require(stat.S_ISREG(info.st_mode), stage,
            f'{label}: not a regular file (symlinks and special files are refused): {path}')
    try:
        return cs.small(path, limit)
    except (cs.Refusal, OSError) as exc:
        raise Refusal(stage, f'{label}: {exc}: {path}') from exc


def check_exact_keys(obj, allowed, required, stage, label):
    require(isinstance(obj, dict), stage, f'{label}: expected JSON object')
    unknown = sorted(set(obj) - allowed)
    require(not unknown, stage, f'{label}: unknown field(s): {", ".join(unknown)}')
    missing = sorted(required - set(obj))
    require(not missing, stage, f'{label}: missing required field(s): {", ".join(missing)}')


def req_str(obj, key, rx, label):
    val = obj[key]
    require(isinstance(val, str) and rx.fullmatch(val) is not None, 'pin_schema', f'invalid {label}.{key}: {val!r}')
    return val


def opt_str(obj, key, rx, label):
    if key in obj:
        req_str(obj, key, rx, label)


def check_relpath(cs, val, label):
    try:
        require(isinstance(val, str), 'pin_schema', f'invalid {label}')
        cs.name(val)
    except cs.Refusal as exc:
        raise Refusal('pin_schema', f'invalid {label}: {exc}') from exc


def load_pin(cs, path):
    raw = read_regular(cs, path, MAX_PIN_BYTES, 'pin_schema', 'pin file')
    pin_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        pin = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Refusal('pin_schema', f'pin file is not valid UTF-8 JSON: {exc}') from exc

    check_exact_keys(pin, ROOT_KEYS, {'schema_version', 'kind', 'release', 'signer', 'artifact'}, 'pin_schema', 'pin')
    require(pin['schema_version'] == SCHEMA_VERSION, 'pin_schema', f'unsupported schema_version: {pin["schema_version"]!r}')
    require(pin['kind'] == PIN_KIND, 'pin_schema', f'unexpected pin kind: {pin["kind"]!r}')

    rel = pin['release']
    check_exact_keys(rel, RELEASE_KEYS, RELEASE_KEYS, 'pin_schema', 'pin.release')
    require(rel['distribution'] == 'debian' and rel['major'] == '13' and rel['codename'] == 'trixie',
            'pin_schema', 'pin.release must target debian 13 (trixie)')
    req_str(rel, 'version', VERSION_RE, 'pin.release')
    req_str(rel, 'architecture', ARCH_RE, 'pin.release')
    req_str(rel, 'media_type', MEDIA_RE, 'pin.release')

    signer = pin['signer']
    check_exact_keys(signer, SIGNER_KEYS, {'fingerprint', 'primary_key_packet_sha256', 'uid'}, 'pin_schema', 'pin.signer')
    req_str(signer, 'fingerprint', FPR_RE, 'pin.signer')
    req_str(signer, 'primary_key_packet_sha256', cs.HEX, 'pin.signer')
    require(isinstance(signer['uid'], str) and bool(signer['uid'].strip()) and '\n' not in signer['uid'],
            'pin_schema', 'invalid pin.signer.uid')
    subkeys = signer.get('allowed_signing_subkeys', [])
    require(isinstance(subkeys, list) and all(isinstance(s, str) and FPR_RE.fullmatch(s) for s in subkeys),
            'pin_schema', 'invalid pin.signer.allowed_signing_subkeys')
    if 'debian_keyring_package' in signer:
        dk = signer['debian_keyring_package']
        check_exact_keys(dk, DK_PKG_KEYS, DK_PKG_KEYS, 'pin_schema', 'pin.signer.debian_keyring_package')
        require(dk['package'] == 'debian-keyring', 'pin_schema', 'debian_keyring_package.package must be debian-keyring')
        req_str(dk, 'version', cs.ATOM, 'debian_keyring_package')
        require(isinstance(dk['size'], int) and not isinstance(dk['size'], bool) and 0 < dk['size'] <= MAX_DEBIAN_KEYRING_DEB_BYTES,
                'pin_schema', 'invalid debian_keyring_package.size')
        req_str(dk, 'sha256', cs.HEX, 'debian_keyring_package')
        check_relpath(cs, dk['keyring_member'], 'debian_keyring_package.keyring_member')
        req_str(dk, 'keyring_member_sha256', cs.HEX, 'debian_keyring_package')

    art = pin['artifact']
    check_exact_keys(art, ARTIFACT_KEYS, {'filename', 'sha512'}, 'pin_schema', 'pin.artifact')
    req_str(art, 'filename', PLAIN_FILE_RE, 'pin.artifact')
    req_str(art, 'sha512', SHA512_RE, 'pin.artifact')
    opt_str(art, 'sha256', cs.HEX, 'pin.artifact')
    if 'size_bytes' in art:
        require(isinstance(art['size_bytes'], int) and not isinstance(art['size_bytes'], bool) and
                MIN_ISO_BYTES <= art['size_bytes'] <= MAX_ISO_BYTES,
                'pin_schema', 'invalid pin.artifact.size_bytes')
    if 'iso_volume_id' in art:
        require(isinstance(art['iso_volume_id'], str) and 1 <= len(art['iso_volume_id']) <= 32 and
                all(32 <= ord(c) < 127 for c in art['iso_volume_id']),
                'pin_schema', 'invalid pin.artifact.iso_volume_id')

    if 'checksums' in pin:
        cs_pin = pin['checksums']
        check_exact_keys(cs_pin, CHECKSUMS_KEYS, set(), 'pin_schema', 'pin.checksums')
        opt_str(cs_pin, 'sha512sums_sha256', cs.HEX, 'pin.checksums')
        opt_str(cs_pin, 'sha256sums_sha256', cs.HEX, 'pin.checksums')

    if 'archive_trust' in pin:
        at = pin['archive_trust']
        check_exact_keys(
            at, ARCHIVE_TRUST_KEYS,
            {'snapshot', 'trixie_import', 'archive_key_fingerprint', 'archive_key_signing_subkey',
             'archive_key_asc_sha256', 'trixie_inrelease_sha256', 'trixie_version'},
            'pin_schema', 'pin.archive_trust',
        )
        for k in ('snapshot', 'trixie_import'):
            req_str(at, k, SNAPSHOT_RE, 'archive_trust')
        for k in ('archive_key_fingerprint', 'archive_key_signing_subkey'):
            req_str(at, k, FPR_RE, 'archive_trust')
        for k in ('archive_key_asc_sha256', 'trixie_inrelease_sha256'):
            req_str(at, k, cs.HEX, 'archive_trust')
        req_str(at, 'trixie_version', POINT_PREFIX_RE, 'archive_trust')
        di_keys = ('installer_sha256sums_relpath', 'installer_sha256sums_size', 'installer_sha256sums_sha256')
        if any(k in at for k in di_keys):
            for k in di_keys:
                require(k in at, 'pin_schema', f'incomplete installer_sha256sums pin: missing {k}')
            check_relpath(cs, at['installer_sha256sums_relpath'], 'archive_trust.installer_sha256sums_relpath')
            require(isinstance(at['installer_sha256sums_size'], int) and
                    not isinstance(at['installer_sha256sums_size'], bool) and
                    0 < at['installer_sha256sums_size'] <= MAX_CHECKSUMS_BYTES,
                    'pin_schema', 'invalid archive_trust.installer_sha256sums_size')
            req_str(at, 'installer_sha256sums_sha256', cs.HEX, 'archive_trust')

    return pin, pin_sha256


def validate_armor_framing(raw, stage):
    """Fail closed on malformed ASCII armor before handing an armored keyring to keyring.py."""
    if not raw.lstrip().startswith(b'-----BEGIN PGP'):
        return
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError as exc:
        raise Refusal(stage, 'ASCII-armored keyring contains non-ASCII bytes') from exc
    started, in_body, b64_lines, blocks = False, False, [], 0
    for line in text.splitlines():
        s = line.strip()
        if line.startswith('-----BEGIN PGP '):
            require(not started and s == '-----BEGIN PGP PUBLIC KEY BLOCK-----', stage,
                    f'unexpected armor header in keyring: {s}')
            started, in_body, b64_lines = True, False, []
        elif line.startswith('-----END PGP '):
            require(started and s == '-----END PGP PUBLIC KEY BLOCK-----' and in_body and bool(b64_lines),
                    stage, f'malformed armor block footer: {s}')
            try:
                base64.b64decode(''.join(b64_lines), validate=True)
            except ValueError as exc:
                raise Refusal(stage, f'invalid base64 in armored keyring: {exc}') from exc
            started, blocks = False, blocks + 1
        elif not started:
            require(not s, stage, 'unexpected text outside PGP public key armor block')
        elif not in_body:
            if s == '':
                in_body = True
            else:
                require(':' in line, stage, 'malformed PGP armor header line')
        elif line.startswith('='):
            require(len(s) == 5, stage, 'malformed PGP armor CRC24 line')
            try:
                base64.b64decode(s[1:], validate=True)
            except ValueError as exc:
                raise Refusal(stage, 'invalid base64 in PGP armor CRC24 line') from exc
        else:
            b64_lines.append(s)
    require(not started and blocks > 0, stage, 'unterminated or empty PGP public key armor block')


def first_primary_key_packet(cert_bytes, stage):
    """Read packet 0 (tag 6 primary public key) of a single binary cert cut by keyring.py."""
    require(len(cert_bytes) >= 3 and (cert_bytes[0] & 0x80) != 0, stage, 'isolated cert is not an OpenPGP packet')
    lead = cert_bytes[0]
    if lead & 0x40:
        tag, first = lead & 0x3f, cert_bytes[1]
        if first < 192:
            length, offset = first, 2
        elif first < 224:
            require(len(cert_bytes) >= 3, stage, 'truncated 2-octet packet header')
            length, offset = ((first - 192) << 8) + cert_bytes[2] + 192, 3
        elif first == 255:
            require(len(cert_bytes) >= 6, stage, 'truncated 5-octet packet header')
            length, offset = int.from_bytes(cert_bytes[2:6], 'big'), 6
        else:
            raise Refusal(stage, 'partial body length unsupported in isolated certificate')
    else:
        tag, kind = (lead >> 2) & 0x0f, lead & 3
        require(kind != 3, stage, 'indeterminate length unsupported in isolated certificate')
        size_octets = (1, 2, 4)[kind]
        require(len(cert_bytes) >= 1 + size_octets, stage, 'truncated legacy packet header')
        length = int.from_bytes(cert_bytes[1:1 + size_octets], 'big')
        offset = 1 + size_octets
    require(tag == 6 and offset + length <= len(cert_bytes), stage, 'isolated cert missing primary key packet')
    body = cert_bytes[offset:offset + length]
    require(bool(body), stage, 'empty primary key packet body')
    if body[0] == 4:
        fpr = hashlib.sha1(b'\x99' + len(body).to_bytes(2, 'big') + body).hexdigest().upper()
    elif body[0] == 6:
        fpr = hashlib.sha256(b'\x9b' + len(body).to_bytes(4, 'big') + body).hexdigest().upper()
    else:
        raise Refusal(stage, f'unsupported OpenPGP key version {body[0]}')
    return fpr, body, hashlib.sha256(body).hexdigest()


def isolate_certificate(cs, keyring_path, want_fpr, want_body_sha256, want_uid, output_path, keyring_py, stage):
    """Reuse tools/instance/debian/keyring.py to validate uniqueness and isolate one certificate."""
    raw = read_regular(cs, keyring_path, MAX_KEYRING_BYTES, stage, 'keyring')
    require(len(raw) > 0, stage, 'empty keyring file')
    validate_armor_framing(raw, stage)
    keyring_sha256 = hashlib.sha256(raw).hexdigest()

    listed = subprocess.run(
        [sys.executable, '-I', str(keyring_py), '--list', str(keyring_path)],
        capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
        preexec_fn=limit_core, check=False,
    )
    require(listed.returncode == 0 and not listed.stderr.strip(), stage,
            f'keyring.py rejected keyring {keyring_path}: {listed.stderr.strip() or listed.stdout.strip()}')
    prefix = f'{keyring_path} '
    entries = []
    for line in listed.stdout.splitlines():
        require(line.startswith(prefix), stage, f'unexpected keyring.py --list output: {line!r}')
        fpr, _, uid = line[len(prefix):].partition(' ')
        entries.append((fpr.upper(), uid))
    require(bool(entries), stage, 'keyring holds no OpenPGP certificates')
    matches = [entry for entry in entries if entry[0] == want_fpr]
    require(len(matches) == 1, stage,
            f'keyring holds {len(matches)} certificate(s) with fingerprint {want_fpr} (expected exactly 1)')
    got_uid = matches[0][1]
    if want_uid is not None:
        require(got_uid == want_uid, stage, f'signer User ID mismatch: have {got_uid!r}, pinned {want_uid!r}')

    cut = subprocess.run(
        [sys.executable, '-I', str(keyring_py), want_fpr, str(output_path), str(keyring_path)],
        capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
        preexec_fn=limit_core, check=False,
    )
    require(cut.returncode == 0 and output_path.is_file(), stage,
            f'keyring.py failed to isolate {want_fpr}: {cut.stderr.strip() or cut.stdout.strip()}')
    os.chmod(output_path, 0o600)
    cert_bytes = output_path.read_bytes()

    pkt_fpr, pkt_body, pkt_sha256 = first_primary_key_packet(cert_bytes, stage)
    require(pkt_fpr == want_fpr, stage, f'isolated cert fingerprint {pkt_fpr} != {want_fpr}')
    if want_body_sha256 is not None:
        require(pkt_sha256 == want_body_sha256, stage,
                f'primary key packet SHA-256 mismatch: have {pkt_sha256}, pinned {want_body_sha256}')

    return {
        'keyring_path': str(keyring_path),
        'keyring_bytes': len(raw),
        'keyring_sha256': keyring_sha256,
        'certificates_in_input_keyring': len(entries),
        'isolated_certificate_bytes': len(cert_bytes),
        'isolated_certificate_sha256': hashlib.sha256(cert_bytes).hexdigest(),
        'fingerprint': pkt_fpr,
        'primary_key_packet_bytes': len(pkt_body),
        'primary_key_packet_sha256': pkt_sha256,
        'uid': got_uid,
        'keyring_tool': str(keyring_py),
    }


def scrubbed_env(gnupghome=None):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C', 'LANG': 'C'}
    if gnupghome is not None:
        env['GNUPGHOME'] = str(gnupghome)
    return env


def select_verifier(choice, stage):
    if choice == 'auto':
        for candidate in ('sqv', 'gpgv'):
            found = shutil.which(candidate)
            if found:
                return candidate, found
        raise Refusal(stage, 'neither sqv nor gpgv is available on PATH')
    found = shutil.which(choice)
    require(found is not None, stage, f'requested verifier {choice} is not available on PATH')
    return choice, found


def parse_gpgv_status(stdout, expected_primary_fpr, allowed_signers, stage, allow_unknown_cosigners=False):
    goodsig, validsig, errsig, nopub = [], [], [], []
    for line in stdout.splitlines():
        if not line.startswith('[GNUPG:] '):
            continue
        parts = line[9:].split()
        if not parts:
            continue
        tag = parts[0]
        require(tag not in ALWAYS_BAD_GPGV, stage, f'gpgv reported disallowed status {tag}')
        if tag in ('ERRSIG', 'NO_PUBKEY'):
            require(allow_unknown_cosigners and len(parts) >= 2, stage, f'gpgv reported disallowed status {tag}')
            (errsig if tag == 'ERRSIG' else nopub).append(parts[1].upper())
        elif tag == 'GOODSIG':
            goodsig.append(parts[1:])
        elif tag == 'VALIDSIG':
            validsig.append(parts[1:])
    if allow_unknown_cosigners:
        require(sorted(errsig) == sorted(nopub), stage, 'InRelease had unexpected ERRSIG')
    else:
        require(len(goodsig) == 1, stage, f'expected 1 GOODSIG, got {len(goodsig)}')
    require(len(validsig) == 1 and len(validsig[0]) >= 10, stage,
            f'expected 1 valid VALIDSIG, got {len(validsig)}')
    f = validsig[0]
    sig_fpr, sig_date, sig_ts, pk_algo, hash_algo, sig_class, primary_fpr = (
        f[0].upper(), f[1], f[2], f[6], f[7], f[8], f[9].upper()
    )
    require(primary_fpr == expected_primary_fpr and sig_fpr in allowed_signers, stage,
            f'signature signer ({primary_fpr}/{sig_fpr}) does not match pinned {expected_primary_fpr}')
    require(pk_algo in ALLOWED_PK_ALGOS, stage, f'disallowed public-key algorithm id {pk_algo}')
    require(hash_algo in ALLOWED_HASH_ALGOS, stage, f'weak or disallowed signature hash algorithm id {hash_algo}')
    require(sig_class in ALLOWED_SIG_CLASSES, stage, f'disallowed OpenPGP signature class {sig_class}')
    info = {
        'verifier': 'gpgv',
        'primary_fingerprint': primary_fpr,
        'signing_fingerprint': sig_fpr,
        'signature_date': sig_date,
        'signature_timestamp': int(sig_ts) if sig_ts.isdigit() else sig_ts,
        'pk_algo': pk_algo,
        'hash_algo': hash_algo,
        'sig_class': sig_class,
    }
    if allow_unknown_cosigners:
        info['ignored_unknown_cosigners'] = len(nopub)
    return info


def verify_detached_signature(verifier_name, verifier_bin, single_keyring, sig_path, data_path,
                              expected_primary_fpr, allowed_subkeys, work_dir, stage):
    allowed_signers = frozenset({expected_primary_fpr, *allowed_subkeys})
    if verifier_name == 'gpgv':
        gnupg_dir = work_dir / ('gnupg-' + os.urandom(6).hex())
        gnupg_dir.mkdir(mode=0o700)
        done = subprocess.run(
            [verifier_bin, '--status-fd', '1', '--keyring', str(single_keyring), str(sig_path), str(data_path)],
            capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
            env=scrubbed_env(gnupg_dir), preexec_fn=limit_core, check=False,
        )
        require(done.returncode == 0, stage,
                f'gpgv rejected signature on {data_path.name} (exit {done.returncode}): '
                f'{done.stderr.strip() or done.stdout.strip()}')
        return parse_gpgv_status(done.stdout, expected_primary_fpr, allowed_signers, stage)

    done = subprocess.run(
        [verifier_bin, f'--keyring={single_keyring}', str(sig_path), str(data_path)],
        capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
        env=scrubbed_env(), preexec_fn=limit_core, check=False,
    )
    require(done.returncode == 0, stage,
            f'sqv rejected signature on {data_path.name} (exit {done.returncode}): '
            f'{done.stderr.strip() or done.stdout.strip()}')
    signers = [line.strip().upper() for line in done.stdout.splitlines() if line.strip()]
    require(len(signers) == 1 and signers[0] in allowed_signers, stage,
            f'sqv signer {signers!r} does not match pinned signer set')
    return {'verifier': 'sqv', 'primary_fingerprint': expected_primary_fpr, 'signing_fingerprint': signers[0]}


def verify_clearsigned_inrelease(verifier_name, verifier_bin, single_keyring, inrelease_path,
                                 expected_primary_fpr, expected_subkey, work_dir, stage):
    out_text = work_dir / ('inrelease-' + os.urandom(6).hex() + '.txt')
    allowed_signers = frozenset({expected_primary_fpr} | ({expected_subkey} if expected_subkey else set()))
    if verifier_name == 'sqv':
        done = subprocess.run(
            [verifier_bin, f'--keyring={single_keyring}', f'--output={out_text}', '--cleartext', str(inrelease_path)],
            capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
            env=scrubbed_env(), preexec_fn=limit_core, check=False,
        )
        require(done.returncode == 0, stage, f'sqv rejected InRelease: {done.stderr.strip() or done.stdout.strip()}')
        signers = [line.strip().upper() for line in done.stdout.splitlines() if line.strip()]
        require(any(s in allowed_signers for s in signers), stage, f'sqv InRelease signer {signers} mismatch')
        return out_text.read_bytes(), {'verifier': 'sqv', 'signers': signers}

    gnupg_dir = work_dir / ('gnupg-inrel-' + os.urandom(6).hex())
    gnupg_dir.mkdir(mode=0o700)
    done = subprocess.run(
        [verifier_bin, '--status-fd', '1', '--keyring', str(single_keyring), '--output', str(out_text), str(inrelease_path)],
        capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
        env=scrubbed_env(gnupg_dir), preexec_fn=limit_core, check=False,
    )
    require(done.returncode in (0, 2), stage, f'gpgv failed on InRelease (exit {done.returncode}): {done.stderr.strip()}')
    info = parse_gpgv_status(done.stdout, expected_primary_fpr, allowed_signers, stage, allow_unknown_cosigners=True)
    require(out_text.is_file() and out_text.stat().st_size > 0, stage, 'gpgv produced no InRelease cleartext output')
    return out_text.read_bytes(), info


def parse_inrelease_cleartext(cs, cleartext_bytes, stage):
    """Parse verified cleartext emitted by gpgv/sqv --output (never unverified input)."""
    try:
        text = cleartext_bytes.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise Refusal(stage, f'InRelease cleartext is not valid UTF-8: {exc}') from exc
    headers, sha256_entries, in_sha256 = {}, {}, False
    for line in text.splitlines():
        if not line:
            in_sha256 = False
        elif line.startswith(' '):
            if in_sha256:
                parts = line.split()
                require(len(parts) == 3 and cs.HEX.fullmatch(parts[0]) and parts[1].isdigit(),
                        stage, f'malformed InRelease SHA256 entry: {line!r}')
                require(parts[2] not in sha256_entries, stage, f'duplicate InRelease SHA256 entry: {parts[2]}')
                sha256_entries[parts[2]] = (int(parts[1]), parts[0])
        else:
            in_sha256 = False
            if ':' in line:
                k, v = line.split(':', 1)
                if k == 'SHA256':
                    in_sha256 = True
                else:
                    headers[k] = v.strip()
    require('Codename' in headers and 'Version' in headers and bool(sha256_entries),
            stage, 'verified InRelease missing Codename, Version, or SHA256 index')
    return headers, sha256_entries


def parse_checksum_file(data, kind, stage):
    require(len(data) > 0, stage, f'{kind} file is empty')
    require(b'\r' not in data, stage, f'{kind} contains CR bytes (LF-only canonical text required)')
    require(data.endswith(b'\n'), stage, f'{kind} does not end with LF newline')
    require(b'-----BEGIN PGP' not in data, stage,
            f'{kind} must be plain checksum text with a detached signature, not inline PGP armor')
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError as exc:
        raise Refusal(stage, f'{kind} contains non-ASCII bytes') from exc
    line_re = SHA512_LINE_RE if kind == 'SHA512SUMS' else SHA256_LINE_RE
    entries = {}
    for lineno, raw_line in enumerate(text.split('\n')[:-1], 1):
        match = line_re.fullmatch(raw_line)
        require(match is not None, stage,
                f'{kind}:{lineno}: malformed checksum line (expected lowercase digest, two spaces, plain filename)')
        digest, fname = match.group(1), match.group(2)
        require(fname not in entries, stage, f'{kind}:{lineno}: duplicate filename {fname!r}')
        entries[fname] = digest
    require(bool(entries), stage, f'{kind} contains no checksum entries')
    return entries


def verify_archive_trust_chain(cs, pin, args, verifier_name, verifier_bin, keyring_py, work_dir):
    stage = 'keyring_and_signer_trust'
    at = pin.get('archive_trust')
    require(at is not None, stage, 'archive trust verification requested but pin has no archive_trust section')

    image_env_checked = False
    if args.image_env is not None:
        raw_env = read_regular(cs, args.image_env, MAX_PIN_BYTES, stage, 'image.env').decode('utf-8')
        env_vals = {m.group(1): m.group(2) for ln in raw_env.splitlines() if (m := ENV_VAL_RE.fullmatch(ln.strip()))}
        require(env_vals.get('WL_ARCHIVE_KEY') == at['archive_key_fingerprint'], stage,
                f'image.env WL_ARCHIVE_KEY {env_vals.get("WL_ARCHIVE_KEY")!r} != pin {at["archive_key_fingerprint"]!r}')
        image_env_checked = True

    archive_pins_checked = False
    if args.archive_pins is not None:
        try:
            snap, idx = cs.pins(args.archive_pins)
        except (cs.Refusal, OSError, UnicodeError) as exc:
            raise Refusal(stage, f'archive-pins rejected by check-sources.pins: {exc}') from exc
        require(snap == at['snapshot'] and idx.get('debian/trixie') == (at['trixie_import'], at['trixie_inrelease_sha256']),
                stage, 'archive-pins does not match pin.archive_trust')
        archive_pins_checked = True

    src_raw = read_regular(cs, args.archive_keyring_src, MAX_ARCHIVE_KEYRING_SRC_BYTES, stage, 'archive-keyring-src')
    if args.archive_keyring_src.name.endswith('.tar.xz'):
        try:
            with tarfile.open(fileobj=io.BytesIO(src_raw), mode='r:xz') as tf:
                member = tf.getmember('debian-archive-keyring/apt-trusted-asc/debian-archive-trixie-automatic.asc')
                require(member.isfile() and member.size <= MAX_KEYRING_BYTES, stage, 'unexpected archive key member')
                archive_key_asc_bytes = tf.extractfile(member).read()
        except (tarfile.TarError, lzma.LZMAError, KeyError) as exc:
            raise Refusal(stage, f'cannot read trixie archive key: {exc}') from exc
    else:
        archive_key_asc_bytes = src_raw

    asc_sha = hashlib.sha256(archive_key_asc_bytes).hexdigest()
    require(asc_sha == at['archive_key_asc_sha256'], stage, f'archive key .asc SHA-256 {asc_sha} != pinned')
    asc_tmp = work_dir / 'archive-trixie-automatic.asc'
    asc_tmp.write_bytes(archive_key_asc_bytes)
    single_archive_key = work_dir / 'archive-trixie-automatic.pgp'
    archive_key_info = isolate_certificate(
        cs, asc_tmp, at['archive_key_fingerprint'], None, None, single_archive_key, keyring_py, stage,
    )

    inrel_raw = read_regular(cs, args.archive_inrelease, MAX_INRELEASE_BYTES, stage, 'archive-inrelease')
    inrel_sha = hashlib.sha256(inrel_raw).hexdigest()
    require(inrel_sha == at['trixie_inrelease_sha256'], stage, f'InRelease SHA-256 {inrel_sha} != pinned')
    cleartext, inrel_sig_info = verify_clearsigned_inrelease(
        verifier_name, verifier_bin, single_archive_key, args.archive_inrelease,
        at['archive_key_fingerprint'], at['archive_key_signing_subkey'], work_dir, stage,
    )
    inrel_headers, inrel_sha256_map = parse_inrelease_cleartext(cs, cleartext, stage)
    require(inrel_headers.get('Codename') == pin['release']['codename'] and
            inrel_headers.get('Version') == at['trixie_version'] and
            pin['release']['version'].startswith(inrel_headers['Version'] + '.'),
            stage, f'release version {pin["release"]["version"]} does not match verified InRelease Version {inrel_headers.get("Version")}')

    pkg_info = None
    if args.archive_packages_xz is not None:
        require('main/binary-all/Packages.xz' in inrel_sha256_map, stage, 'verified InRelease missing main/binary-all/Packages.xz')
        want_pkg_size, want_pkg_sha = inrel_sha256_map['main/binary-all/Packages.xz']
        pkg_raw = read_regular(cs, args.archive_packages_xz, MAX_PACKAGES_XZ_BYTES, stage, 'archive-packages-xz')
        pkg_sha = hashlib.sha256(pkg_raw).hexdigest()
        require(len(pkg_raw) == want_pkg_size and pkg_sha == want_pkg_sha, stage, 'Packages.xz does not match verified InRelease')
        try:
            stanzas = cs.stanzas(cs.xz(args.archive_packages_xz, compressed=MAX_PACKAGES_XZ_BYTES), cs.MAX_ENTRIES)
        except (cs.Refusal, OSError, lzma.LZMAError, UnicodeError) as exc:
            raise Refusal(stage, f'Packages.xz parse failed: {exc}') from exc
        dk_stanzas = [s for s in stanzas if s.get('Package') == 'debian-keyring']
        require(len(dk_stanzas) == 1, stage, f'expected 1 debian-keyring stanza in Packages.xz, found {len(dk_stanzas)}')
        stanza, dk_pin = dk_stanzas[0], pin['signer'].get('debian_keyring_package')
        require(dk_pin is not None and stanza.get('Version') == dk_pin['version'] and
                stanza.get('Size') == str(dk_pin['size']) and stanza.get('SHA256') == dk_pin['sha256'],
                stage, 'debian-keyring stanza in verified Packages.xz does not match pin')
        pkg_info = {
            'packages_xz_size': len(pkg_raw),
            'packages_xz_sha256': pkg_sha,
            'debian_keyring_version': stanza['Version'],
            'debian_keyring_filename': stanza.get('Filename', ''),
            'debian_keyring_size': int(stanza['Size']),
            'debian_keyring_sha256': stanza['SHA256'],
        }

    deb_verified = False
    if args.debian_keyring_deb is not None:
        dk_pin = pin['signer'].get('debian_keyring_package')
        require(dk_pin is not None, stage, '--debian-keyring-deb requires pin.signer.debian_keyring_package')
        deb_raw = read_regular(cs, args.debian_keyring_deb, MAX_DEBIAN_KEYRING_DEB_BYTES, stage, 'debian-keyring-deb')
        require(len(deb_raw) == dk_pin['size'] and hashlib.sha256(deb_raw).hexdigest() == dk_pin['sha256'],
                stage, 'debian-keyring .deb does not match pinned size/SHA-256')
        dpkg_deb = shutil.which('dpkg-deb')
        require(dpkg_deb is not None, stage, 'dpkg-deb required to extract --debian-keyring-deb')
        done = subprocess.run([dpkg_deb, '--fsys-tarfile', str(args.debian_keyring_deb)],
                              capture_output=True, timeout=SUBPROCESS_TIMEOUT, preexec_fn=limit_core, check=False)
        require(done.returncode == 0, stage, 'dpkg-deb failed on debian-keyring .deb')
        wanted_member = dk_pin['keyring_member'].lstrip('./')
        extracted = None
        with tarfile.open(fileobj=io.BytesIO(done.stdout), mode='r:') as tf:
            for member in tf.getmembers():
                if member.name.lstrip('./') == wanted_member:
                    require(member.isfile() and member.size <= MAX_KEYRING_BYTES, stage, 'unexpected keyring member')
                    extracted = tf.extractfile(member).read()
                    break
        require(extracted is not None and hashlib.sha256(extracted).hexdigest() == dk_pin['keyring_member_sha256'],
                stage, 'extracted debian-role-keys member missing or digest mismatch')
        require(read_regular(cs, args.keyring, MAX_KEYRING_BYTES, stage, 'keyring') == extracted,
                stage, '--keyring bytes do not match extracted debian-keyring package member')
        deb_verified = True

    installer_manifest_info = None
    if args.archive_installer_sha256sums is not None:
        relpath = at.get('installer_sha256sums_relpath')
        require(relpath is not None and relpath in inrel_sha256_map, stage, 'archive installer SHA256SUMS missing from InRelease')
        want_size, want_sha = inrel_sha256_map[relpath]
        require(want_size == at['installer_sha256sums_size'] and want_sha == at['installer_sha256sums_sha256'],
                stage, 'InRelease installer SHA256SUMS entry disagrees with pin')
        di_raw = read_regular(cs, args.archive_installer_sha256sums, MAX_CHECKSUMS_BYTES, stage, 'archive-installer-sha256sums')
        di_sha = hashlib.sha256(di_raw).hexdigest()
        require(len(di_raw) == want_size and di_sha == want_sha, stage,
                'archive installer SHA256SUMS does not match verified InRelease')
        installer_manifest_info = {
            'relpath': relpath,
            'size_bytes': len(di_raw),
            'sha256': di_sha,
            'entry_count': sum(1 for ln in di_raw.decode('ascii').splitlines() if ln.strip()),
        }

    return {
        'status': 'VERIFIED',
        'image_env_checked': image_env_checked,
        'archive_pins_checked': archive_pins_checked,
        'archive_key_fingerprint': archive_key_info['fingerprint'],
        'archive_key_asc_sha256': asc_sha,
        'inrelease_sha256': inrel_sha,
        'inrelease_codename': inrel_headers['Codename'],
        'inrelease_version': inrel_headers['Version'],
        'inrelease_date': inrel_headers.get('Date', ''),
        'inrelease_signature': inrel_sig_info,
        'packages_xz_debian_keyring': pkg_info,
        'debian_keyring_deb_verified': deb_verified,
        'archive_installer_sha256sums': installer_manifest_info,
    }


def validate_iso_file(cs, iso_path, expected_sha512, expected_sha256, expected_size, expected_vol_id):
    stage = 'iso_bytes_validation'
    try:
        info = iso_path.lstat()
    except OSError as exc:
        raise Refusal(stage, f'iso: cannot stat {iso_path}: {exc.strerror or exc}') from exc
    require(stat.S_ISREG(info.st_mode), stage,
            f'iso: not a regular file (symlinks and special files are refused): {iso_path}')
    try:
        size = cs.regular(iso_path, MAX_ISO_BYTES)
    except (cs.Refusal, OSError) as exc:
        raise Refusal(stage, f'iso: {exc}: {iso_path}') from exc
    require(MIN_ISO_BYTES <= size <= MAX_ISO_BYTES, stage,
            f'iso: size {size} outside valid ISO-9660 bounds [{MIN_ISO_BYTES}, {MAX_ISO_BYTES}]')
    if expected_size is not None:
        require(size == expected_size, stage, f'iso: size {size} does not match pinned size_bytes {expected_size}')

    h512, h256, got = hashlib.sha512(), hashlib.sha256(), 0
    header_window, header_limit = bytearray(), 49 * 2048
    try:
        with iso_path.open('rb') as handle:
            while chunk := handle.read(1024 * 1024):
                if len(header_window) < header_limit:
                    header_window.extend(chunk[:header_limit - len(header_window)])
                got += len(chunk)
                require(got <= size, stage, 'iso: file grew while reading')
                h512.update(chunk)
                h256.update(chunk)
    except OSError as exc:
        raise Refusal(stage, f'iso: read error: {exc.strerror or exc}') from exc
    require(got == size, stage, f'iso: short read ({got} != {size})')

    actual_sha512, actual_sha256 = h512.hexdigest(), h256.hexdigest()
    require(actual_sha512 == expected_sha512, stage, f'iso: SHA-512 mismatch: have {actual_sha512}, expected {expected_sha512}')
    if expected_sha256 is not None:
        require(actual_sha256 == expected_sha256, stage, f'iso: SHA-256 mismatch: have {actual_sha256}, expected {expected_sha256}')

    pvd = bytes(header_window[16 * 2048:17 * 2048])
    require(len(pvd) == 2048 and pvd[0] == 1 and pvd[1:6] == b'CD001' and pvd[6] == 1, stage,
            'iso: missing ISO-9660 Primary Volume Descriptor (CD001) at sector 16')
    vol_space_le, vol_space_be = struct.unpack('<I', pvd[80:84])[0], struct.unpack('>I', pvd[84:88])[0]
    require(vol_space_le == vol_space_be and vol_space_le > 0, stage, 'iso: inconsistent ISO-9660 volume space size')
    block_le, block_be = struct.unpack('<H', pvd[128:130])[0], struct.unpack('>H', pvd[130:132])[0]
    require(block_le == block_be == 2048, stage, f'iso: unexpected ISO-9660 logical block size ({block_le}, {block_be})')
    require(vol_space_le * 2048 <= size, stage,
            f'iso: truncated ISO-9660 image (volume claims {vol_space_le * 2048} bytes, file has {size})')
    try:
        volume_id = pvd[40:72].decode('ascii').rstrip(' ')
    except UnicodeDecodeError as exc:
        raise Refusal(stage, 'iso: non-ASCII ISO-9660 volume identifier') from exc
    require(bool(volume_id) and all(32 <= ord(c) < 127 for c in volume_id), stage, 'iso: invalid ISO-9660 volume identifier')
    if expected_vol_id is not None:
        require(volume_id == expected_vol_id, stage, f'iso: volume identifier {volume_id!r} != pinned {expected_vol_id!r}')

    terminator_sector = None
    for sec in range(17, min(len(header_window) // 2048, 49)):
        desc = header_window[sec * 2048:(sec + 1) * 2048]
        if desc[1:6] == b'CD001' and desc[6] == 1 and desc[0] == 255:
            terminator_sector = sec
            break
    require(terminator_sector is not None, stage, 'iso: missing ISO-9660 Volume Descriptor Set Terminator within sectors 17..48')

    return {
        'status': 'VERIFIED',
        'iso_path': str(iso_path),
        'size_bytes': size,
        'sha512': actual_sha512,
        'sha256': actual_sha256,
        'iso9660_pvd_verified': True,
        'iso9660_volume_id': volume_id,
        'iso9660_volume_space_blocks': vol_space_le,
        'iso9660_logical_block_size': block_le,
        'iso9660_terminator_sector': terminator_sector,
        'iso_bytes_verified': True,
    }


def verify(args):
    repo_root = Path(__file__).resolve().parents[1]
    keyring_py = Path(args.keyring_tool) if args.keyring_tool is not None else (repo_root / 'tools/instance/debian/keyring.py')
    cs = load_check_sources(keyring_py)
    read_regular(cs, keyring_py, MAX_PIN_BYTES, 'keyring_and_signer_trust', 'keyring tool (tools/instance/debian/keyring.py)')

    pin_path, keyring_path = Path(args.pin), Path(args.keyring)
    checksums_path, signature_path = Path(args.checksums), Path(args.signature)
    pin, pin_sha256 = load_pin(cs, pin_path)

    def not_aliased(a, b, stage, message):
        require(a.resolve(strict=False) != b.resolve(strict=False), stage, message)
        if a.exists() and b.exists():
            try:
                require(not os.path.samefile(a, b), stage, message)
            except OSError:
                pass

    not_aliased(keyring_path, checksums_path, 'keyring_and_signer_trust', 'keyring path must be distinct from checksums path')
    not_aliased(keyring_path, signature_path, 'keyring_and_signer_trust', 'keyring path must be distinct from signature path')
    not_aliased(checksums_path, signature_path, 'signed_checksums', 'checksums and signature paths must be distinct')

    if args.iso is not None:
        iso_path = Path(args.iso)
        not_aliased(keyring_path, iso_path, 'keyring_and_signer_trust', 'keyring cannot be the ISO artifact being verified')
        if iso_path.is_dir():
            raise Refusal('iso_bytes_validation', 'iso path is a directory, not a regular file')
        require(iso_path.resolve(strict=False) not in keyring_path.resolve(strict=False).parents,
                'keyring_and_signer_trust', 'keyring cannot reside inside the artifact being verified')

    require((args.checksums_sha256 is None) == (args.signature_sha256 is None), 'signed_checksums',
            '--checksums-sha256 and --signature-sha256 must be provided together')
    verifier_name, verifier_bin = select_verifier(args.verifier, 'signed_checksums')

    with tempfile.TemporaryDirectory(prefix='way-deb-installer-verify-') as td:
        work_dir = Path(td)
        os.chmod(work_dir, 0o700)

        # Stage 1: Single-key isolation via tools/instance/debian/keyring.py + optional archive chain.
        single_keyring = work_dir / 'isolated-cd-signer.pgp'
        signer = pin['signer']
        keyring_info = isolate_certificate(
            cs, keyring_path, signer['fingerprint'], signer['primary_key_packet_sha256'],
            signer['uid'], single_keyring, keyring_py, 'keyring_and_signer_trust',
        )
        if 'debian_keyring_package' in signer:
            keyring_info['matches_pinned_package_member_sha256'] = (
                keyring_info['keyring_sha256'] == signer['debian_keyring_package']['keyring_member_sha256']
            )

        archive_chain_info = None
        if args.archive_inrelease is not None:
            require(args.archive_keyring_src is not None, 'keyring_and_signer_trust',
                    '--archive-inrelease requires --archive-keyring-src')
            archive_chain_info = verify_archive_trust_chain(cs, pin, args, verifier_name, verifier_bin, keyring_py, work_dir)
        else:
            for opt, val in (
                ('--archive-packages-xz', args.archive_packages_xz),
                ('--archive-keyring-src', args.archive_keyring_src),
                ('--archive-installer-sha256sums', args.archive_installer_sha256sums),
                ('--debian-keyring-deb', args.debian_keyring_deb),
            ):
                require(val is None, 'keyring_and_signer_trust', f'{opt} requires --archive-inrelease')

        stage1 = {
            'status': 'VERIFIED',
            'keyring': keyring_info,
            'archive_trust_chain': archive_chain_info if archive_chain_info is not None else {'status': 'NOT_REQUESTED'},
        }

        # Stage 2: Detached OpenPGP signature verification on SHA512SUMS (and optional SHA256SUMS).
        sums512_raw = read_regular(cs, checksums_path, MAX_CHECKSUMS_BYTES, 'signed_checksums', 'SHA512SUMS')
        sig512_raw = read_regular(cs, signature_path, MAX_SIGNATURE_BYTES, 'signed_checksums', 'SHA512SUMS.sign')
        sums512_sha256 = hashlib.sha256(sums512_raw).hexdigest()
        pinned_cs = pin.get('checksums', {})
        if 'sha512sums_sha256' in pinned_cs:
            require(sums512_sha256 == pinned_cs['sha512sums_sha256'], 'signed_checksums',
                    f'SHA512SUMS digest {sums512_sha256} != pinned {pinned_cs["sha512sums_sha256"]}')
        sig512_info = verify_detached_signature(
            verifier_name, verifier_bin, single_keyring, signature_path, checksums_path,
            signer['fingerprint'], signer.get('allowed_signing_subkeys', []), work_dir, 'signed_checksums',
        )
        entries512 = parse_checksum_file(sums512_raw, 'SHA512SUMS', 'signed_checksums')

        sha256sums_info, entries256 = None, None
        if args.checksums_sha256 is not None:
            cs256_path, sig256_path = Path(args.checksums_sha256), Path(args.signature_sha256)
            not_aliased(cs256_path, sig256_path, 'signed_checksums', 'SHA256SUMS and SHA256SUMS.sign paths must be distinct')
            sums256_raw = read_regular(cs, cs256_path, MAX_CHECKSUMS_BYTES, 'signed_checksums', 'SHA256SUMS')
            sig256_raw = read_regular(cs, sig256_path, MAX_SIGNATURE_BYTES, 'signed_checksums', 'SHA256SUMS.sign')
            sums256_sha256 = hashlib.sha256(sums256_raw).hexdigest()
            if 'sha256sums_sha256' in pinned_cs:
                require(sums256_sha256 == pinned_cs['sha256sums_sha256'], 'signed_checksums',
                        f'SHA256SUMS digest {sums256_sha256} != pinned {pinned_cs["sha256sums_sha256"]}')
            sig256_info = verify_detached_signature(
                verifier_name, verifier_bin, single_keyring, sig256_path, cs256_path,
                signer['fingerprint'], signer.get('allowed_signing_subkeys', []), work_dir, 'signed_checksums',
            )
            entries256 = parse_checksum_file(sums256_raw, 'SHA256SUMS', 'signed_checksums')
            sha256sums_info = {
                'status': 'VERIFIED',
                'file_bytes': len(sums256_raw),
                'file_sha256': sums256_sha256,
                'signature_bytes': len(sig256_raw),
                'signature_sha256': hashlib.sha256(sig256_raw).hexdigest(),
                'signature': sig256_info,
                'entry_count': len(entries256),
            }

        stage2 = {
            'status': 'VERIFIED',
            'sha512sums': {
                'file_bytes': len(sums512_raw),
                'file_sha256': sums512_sha256,
                'signature_bytes': len(sig512_raw),
                'signature_sha256': hashlib.sha256(sig512_raw).hexdigest(),
                'signature': sig512_info,
                'entry_count': len(entries512),
                'listed_filenames': sorted(entries512.keys()),
            },
            'sha256sums': sha256sums_info if sha256sums_info is not None else {'status': 'NOT_PROVIDED'},
        }

        # Stage 3: Release / architecture / media selection and pin match.
        rel, art = pin['release'], pin['artifact']
        canonical_filename = f'debian-{rel["version"]}-{rel["architecture"]}-{rel["media_type"]}.iso'
        require(art['filename'] == canonical_filename, 'release_media_selection',
                f'pin.artifact.filename {art["filename"]!r} != canonical {canonical_filename!r}')
        require(canonical_filename in entries512, 'release_media_selection',
                f'selected artifact {canonical_filename!r} is absent from signed SHA512SUMS')
        signed_sha512 = entries512[canonical_filename]
        require(signed_sha512 == art['sha512'], 'release_media_selection',
                f'signed SHA512SUMS digest for {canonical_filename} disagrees with pinned sha512')

        signed_sha256 = None
        if entries256 is not None:
            require(canonical_filename in entries256, 'release_media_selection',
                    f'selected artifact {canonical_filename!r} is absent from signed SHA256SUMS')
            signed_sha256 = entries256[canonical_filename]
            if 'sha256' in art:
                require(signed_sha256 == art['sha256'], 'release_media_selection',
                        f'signed SHA256SUMS digest for {canonical_filename} disagrees with pinned sha256')

        stage3 = {
            'status': 'VERIFIED',
            'distribution': rel['distribution'],
            'major': rel['major'],
            'codename': rel['codename'],
            'version': rel['version'],
            'architecture': rel['architecture'],
            'media_type': rel['media_type'],
            'canonical_filename': canonical_filename,
            'signed_sha512': signed_sha512,
            'signed_sha256': signed_sha256,
            'pinned_sha256': art.get('sha256'),
            'pinned_size_bytes': art.get('size_bytes'),
        }

        # Stage 4: Actual ISO artifact byte validation (strictly separated from metadata stages).
        if args.metadata_only:
            stage4 = {
                'status': 'NOT_VERIFIED_METADATA_ONLY',
                'iso_bytes_verified': False,
                'reason': 'Explicit --metadata-only mode: signed checksums and selection were verified, '
                          'but no ISO artifact bytes were hashed or structurally inspected.',
            }
            iso_verified = False
        else:
            expected_sha256 = signed_sha256 if signed_sha256 is not None else art.get('sha256')
            stage4 = validate_iso_file(cs, Path(args.iso), signed_sha512, expected_sha256,
                                       art.get('size_bytes'), art.get('iso_volume_id'))
            iso_verified = True

    return {
        'schema_version': SCHEMA_VERSION,
        'tool': 'verify-debian-installer',
        'verdict': 'PASS',
        'mode': 'metadata-only' if args.metadata_only else 'full-iso',
        'pin_sha256': pin_sha256,
        'stages': {
            'keyring_and_signer_trust': stage1,
            'signed_checksums': stage2,
            'release_media_selection': stage3,
            'iso_bytes_validation': stage4,
        },
        'provenance_claims': {
            'signed_checksums_verified': True,
            'release_media_selection_verified': True,
            'iso_bytes_verified': iso_verified,
            'archive_trust_chain_verified': archive_chain_info is not None,
            'builder_root_installed_and_verified': False,
        },
    }


def build_parser():
    parser = argparse.ArgumentParser(
        description='Fail-closed offline verifier for pinned Debian 13 signed installation media.',
    )
    parser.add_argument('--pin', required=True, type=Path, help='Explicit JSON pin file.')
    parser.add_argument('--keyring', required=True, type=Path, help='External authenticated Debian OpenPGP keyring.')
    parser.add_argument('--checksums', required=True, type=Path, help='Debian SHA512SUMS file.')
    parser.add_argument('--signature', required=True, type=Path, help='Detached OpenPGP signature (SHA512SUMS.sign).')
    parser.add_argument('--checksums-sha256', type=Path, default=None, help='Optional Debian SHA256SUMS file.')
    parser.add_argument('--signature-sha256', type=Path, default=None, help='Detached signature for --checksums-sha256.')

    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument('--iso', type=Path, default=None, help='Path to downloaded ISO for full byte + ISO-9660 verification.')
    mode_group.add_argument('--metadata-only', action='store_true', help='Verify stages 1-3 only; marks iso_bytes_verified=false.')

    parser.add_argument('--verifier', choices=('auto', 'gpgv', 'sqv'), default='auto',
                        help='OpenPGP signature verifier binary (default: auto, prefers sqv then gpgv).')
    parser.add_argument('--keyring-tool', type=Path, default=None,
                        help='Optional path to tools/instance/debian/keyring.py (defaults to repo tools/instance/debian/keyring.py).')
    parser.add_argument('--archive-inrelease', type=Path, default=None, help='Optional local pinned debian/trixie InRelease.')
    parser.add_argument('--archive-keyring-src', type=Path, default=None, help='Optional local debian-archive-keyring tar.xz or .asc key.')
    parser.add_argument('--archive-packages-xz', type=Path, default=None, help='Optional local main/binary-all/Packages.xz.')
    parser.add_argument('--debian-keyring-deb', type=Path, default=None, help='Optional local debian-keyring .deb.')
    parser.add_argument('--archive-installer-sha256sums', type=Path, default=None, help='Optional local installer-amd64 SHA256SUMS.')
    parser.add_argument('--archive-pins', type=Path, default=None, help='Optional path to tools/instance/debian/archive-pins.')
    parser.add_argument('--image-env', type=Path, default=None, help='Optional path to tools/instance/debian/image.env.')
    parser.add_argument('--json-out', type=Path, default=None, help='Optional path to write structured JSON receipt.')
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        receipt = verify(args)
    except Refusal as refusal:
        print(f'verify-debian-installer: REFUSED [{refusal.stage}]: {refusal.message}', file=sys.stderr)
        return 1
    rendered = json.dumps(receipt, indent=2, sort_keys=True) + '\n'
    if args.json_out is not None:
        if args.json_out.is_symlink():
            print(f'verify-debian-installer: REFUSED [output]: refusing symlink output path {args.json_out}', file=sys.stderr)
            return 1
        args.json_out.write_text(rendered, encoding='utf-8')
    s3 = receipt['stages']['release_media_selection']
    s4 = receipt['stages']['iso_bytes_validation']
    print(
        f'verify-debian-installer: PASS mode={receipt["mode"]} '
        f'artifact={s3["canonical_filename"]} '
        f'signer={receipt["stages"]["keyring_and_signer_trust"]["keyring"]["fingerprint"]} '
        f'iso_bytes_verified={str(receipt["provenance_claims"]["iso_bytes_verified"]).lower()} '
        f'stage4={s4["status"]}'
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
