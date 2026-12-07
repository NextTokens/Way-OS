#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate or verify an offline SPDX 2.3 JSON inventory of a Debian preview image.

Input may be an extracted metadata directory (paths below its root match the image),
or a standalone qcow2 read with the repository's existing image reader. The optional
SOURCES-INDEX.tsv is produced by bundle-sources.py and supplies exact source paths.
Signed Secure Boot images (image=secureboot in etc/way/image-manifest) require an
explicit public verification input (--kernel-cert and/or --firmware-vars) in --image
mode to verify /boot/vmlinuz-<release> via tools/release/signatures.py and bind its
stripped unsigned payload to kernel/bzImage.
"""
import argparse
import array
import configparser
import contextlib
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
sys.path.append(str(Path(__file__).resolve().parent))
import toolroot_path  # noqa: E402,F401  select the tool root before running qemu-img

ROOT = Path(__file__).resolve().parents[1]
ATOM = re.compile(r'[A-Za-z0-9][A-Za-z0-9+._:~-]*\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
PROGRAM = re.compile(r'([0-9a-f]{64})  (/[A-Za-z0-9._+/-]+)\Z')
MANIFEST_FILE = re.compile(r'([0-9a-f]{64})  ([A-Za-z0-9._+/-]+)\Z')
SOURCE = re.compile(r'([A-Za-z0-9+._-]+)(?: \(([^() ]+)\))?\Z')
LIMIT = 16 * 1024 * 1024
CERT_LIMIT = 1024 * 1024
PROGRAM_LIMIT = 256 * 1024 * 1024
MAX_DIAGNOSTICS = 5
MAX_PATH_DISPLAY = 200
EFI_CERT_X509_GUID = 'a5c059a1-94e4-4aa7-87b5-ab155c2bf072'
EFI_CERT_SHA256_GUID = 'c1c41626-504c-4092-aca9-41f936934328'
EFI_CERT_X509_SHA256_GUID = '3bd2a492-96c0-4079-b420-fcf98ef103ed'
SOURCE_DIR = {'w1': 'services/', 'auditlog': 'services/auditlog/',
              'ask': 'services/', 'agentic': 'services/agentic/',
              'desktop': 'desktop/', 'prompt': 'desktop/prompt/', 'image': 'image/'}
STAGED_INSTALLED = {
    'bin/way-agent-run': '/usr/lib/way-w1/way-agent-run',
    'bin/way-desktop-presenter': '/usr/lib/way-w1/way-desktop-presenter',
    'prompt/pam_way_rights.so': '/usr/lib/security/pam_way_rights.so',
}


class Refusal(ValueError):
    """An input or SBOM failed the inventory contract."""


def need(ok, message):
    if not ok:
        raise Refusal(message)


def read(path, limit=LIMIT):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
         f'missing or oversized input: {path.name}')
    data = path.read_bytes()
    need(len(data) <= limit, f'oversized input: {path.name}')
    return data


def stanzas(data):
    result = []
    for block in data.decode('utf-8').split('\n\n'):
        if not block.strip():
            continue
        item = {}
        for line in block.splitlines():
            if line.startswith((' ', '\t')):
                need(bool(item), 'orphan status continuation')
                item[next(reversed(item))] += '\n' + line[1:]
                continue
            key, sep, value = line.partition(':')
            need(bool(sep) and (not value or value.startswith(' ')) and key not in item,
                 'malformed status stanza')
            item[key] = value.lstrip(' ')
        result.append(item)
    return result


def manifest(data):
    fields = {}
    for line in data.decode('utf-8').splitlines():
        if '=' not in line:
            continue
        key, value = line.split('=', 1)
        need(key not in fields, 'duplicate image manifest field')
        fields[key] = value
    need(fields.get('dist') == 'debian' and fields.get('format') == '1',
         'not a Debian image manifest')
    need(re.fullmatch(r'20[0-9]{6}T[0-9]{6}Z', fields.get('archive_snapshot', '')),
         'image snapshot missing')
    need(re.fullmatch(r'[0-9a-f]{40}', fields.get('kernel_commit', '')) and
         ATOM.fullmatch(fields.get('kernel_release', '')) and
         re.fullmatch(r'[0-9a-f]{40}', fields.get('outer_commit', '')),
         'image build identity missing')
    return fields


def staged_programs(data):
    result = {}
    for line in data.decode('utf-8').splitlines():
        match = MANIFEST_FILE.fullmatch(line)
        if not match:
            continue
        path = match[2]
        if not (path.startswith('bin/') and '/' not in path[4:] or
                path == 'prompt/pam_way_rights.so'):
            continue
        need(path not in result and all(part not in ('', '.', '..') for part in path.split('/')),
             'invalid or duplicate image program manifest row')
        result[path] = match[1]
    return result


def manifest_digest(data, path):
    rows = [match[1] for line in data.decode('utf-8').splitlines()
            if (match := MANIFEST_FILE.fullmatch(line)) and match[2] == path]
    need(len(rows) == 1, f'image manifest lacks exactly one {path} row')
    return rows[0]


def optional_manifest_digest(data, path):
    rows = [match[1] for line in data.decode('utf-8').splitlines()
            if (match := MANIFEST_FILE.fullmatch(line)) and match[2] == path]
    need(len(rows) <= 1, f'image manifest has duplicate {path} rows')
    return rows[0] if rows else None


def pinned_indexes(data):
    rows = [line.split() for line in data.decode('ascii').splitlines()
            if line and not line.startswith('#')]
    snapshots = [row[1] for row in rows if row[0] == 'snapshot' and len(row) == 2]
    entries = [row for row in rows if row[0] == 'index']
    need(len(snapshots) == 1 and len(entries) == 3,
         'pinned archive metadata incomplete')
    env = read(ROOT / 'tools/instance/debian/image.env', 8192).decode('utf-8')
    addresses = {}
    for key in ('WL_ARCHIVE_URL', 'WL_ARCHIVE_SECURITY_URL'):
        match = re.search(r'^' + key + r'="([^"]+)"$', env, re.M)
        need(match is not None, 'archive address missing')
        address = match[1].rstrip('/')
        addresses[address.rsplit('/', 1)[-1]] = address.removeprefix('https://')
    found = {}
    for row in entries:
        need(len(row) == 4 and SHA.fullmatch(row[3]), 'pinned index row')
        archive, sep, suite = row[1].partition('/')
        need(sep and archive in addresses and suite, 'pinned index address')
        name = f'{addresses[archive]}/{snapshots[0]}/dists/{suite}/InRelease'.replace('/', '_')
        need(name not in found, 'duplicate pinned index')
        found[name] = row[3]
    return snapshots[0], found


def sealed_indexes(data, snapshot, count, expected):
    recorded, fields, own = {}, {}, {}
    for line in data.decode('utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (\S+)', line)
        if match:
            need(match[2] not in recorded, 'duplicate sealed index')
            recorded[match[2]] = match[1]
        elif '=' in line:
            key, value = line.split('=', 1)
            if key == 'own':
                name, sep, version = value.partition('=')
                need(sep and ATOM.fullmatch(name) and ATOM.fullmatch(version)
                     and name not in own, 'own package record')
                own[name] = version
                continue
            need(key not in fields, 'duplicate archive record field')
            fields[key] = value
        else:
            raise Refusal('malformed archive record')
    need(fields.get('snapshot') == snapshot, 'image sealed snapshot differs from pins')
    need(fields.get('packages') == str(count), 'image sealed package count differs from installed database')
    need(recorded == expected, 'image sealed indexes differ from pins')
    return own


def source_pair(item):
    match = SOURCE.fullmatch(item.get('Source', item['Package']))
    need(match is not None, 'malformed source field')
    return match[1], match[2] or re.sub(r'\+b[0-9]+$', '', item['Version'])


def source_index(data):
    lines = data.decode('utf-8').splitlines()
    need(lines and lines[0] == 'kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\tshard\tpath\tbytes\tsha256',
         'source index header')
    result = {}
    for line in lines[1:]:
        row = line.split('\t')
        need(len(row) == 9 and SHA.fullmatch(row[8]) is not None, 'source index row')
        if row[0] == 'installed':
            key = (row[1], row[2])
            result.setdefault(key, set()).add((row[3], row[4], row[5], row[6]))
    return result


def clean_abs_path(path):
    return (re.fullmatch(r'/[A-Za-z0-9._+/-]+', path) is not None and
            all(part not in ('', '.', '..') for part in path[1:].split('/')))


def clean_rel_path(path):
    return (re.fullmatch(r'[A-Za-z0-9._+/-]+', path) is not None and
            all(part not in ('', '.', '..') for part in path.split('/')))


def policy_paths(data):
    policy = configparser.ConfigParser(interpolation=None, strict=True)
    policy.read_string(data.decode('utf-8'))
    standard, agentic, recipes, built, build_names = set(), set(), {}, {}, set()
    for section in policy.sections():
        path = policy.get(section, 'path')
        recipe = policy.get(section, 'recipe')
        build_path = policy.get(section, 'built')
        need(clean_abs_path(path) and recipe in SOURCE_DIR and
             clean_rel_path(build_path), 'program policy row')
        target = agentic if recipe == 'agentic' else standard
        need(path not in standard and path not in agentic, 'duplicate program policy path')
        build_name = build_path.rsplit('/', 1)[-1]
        need(build_name not in build_names, 'duplicate program policy build name')
        build_names.add(build_name)
        target.add(path)
        recipes[path] = recipe
        built[path] = build_name
    need(standard, 'program policy empty')
    return standard, agentic, recipes, built


def inventory_licenses():
    rows = read(ROOT / 'docs/LICENSING.md', 1024 * 1024).decode('utf-8').splitlines()
    def row(prefix, expression):
        matches = [re.search(expression, line.split('|')[2]) for line in rows
                   if line.startswith(prefix) and len(line.split('|')) >= 4]
        need(len(matches) == 1 and matches[0] is not None,
             f'licence inventory row missing: {prefix}')
        return matches[0][1]
    brand_rows = [line for line in rows if line.startswith('| `brand/`:')]
    need(len(brand_rows) == 1 and 'LicenseRef-waylinux-brand-proposed' in brand_rows[0]
         and 'terms are not settled' in brand_rows[0], 'brand licence inventory row missing')
    return dict(kernel=row('| Linux base and this project', r'Kernel as a whole (GPL-[0-9.]+-only)'),
                program=row('| `services/`, `desktop/`', r'(GPL-[0-9.]+-or-later) for separate'),
                base=row('| `brand/`:', r'`waylinux-base-files` package \(the identity files\): (GPL-[0-9.]+-or-later)'),
                interface=row('| The interface headers of the services:', r'(Apache-[0-9.]+),'))


def installed_program_path(path, installed_path_by_build):
    if path.startswith('/'):
        return path
    return installed_path_by_build.get(path.rsplit('/', 1)[-1]) or STAGED_INSTALLED.get(path)


def short_path(path):
    return path if len(path) <= MAX_PATH_DISPLAY else path[:MAX_PATH_DISPLAY - 3] + '...'


def image_tree_for(root_tree, boot_tree, installed_path):
    rel = installed_path.lstrip('/')
    if boot_tree is not root_tree and (rel == 'boot' or rel.startswith('boot/')):
        return boot_tree, rel, rel.removeprefix('boot/')
    return root_tree, rel, rel


def image_has(root_tree, boot_tree, installed_path):
    tree, rel, _ = image_tree_for(root_tree, boot_tree, installed_path)
    return rel in tree.files


def describe_unavailable(system, rel):
    parts = [part for part in rel.split('/') if part]
    if not parts:
        return 'not a regular file'
    number, kind = 2, stat.S_IFDIR
    for index, name in enumerate(parts):
        for child, child_kind, entry in system.entries(system.inode(number)):
            if entry == name:
                number, kind = child, child_kind
                break
        else:
            return 'missing'
        if index < len(parts) - 1:
            if kind == stat.S_IFLNK:
                return 'symlink in path'
            if kind != stat.S_IFDIR:
                return 'non-directory in path'
        else:
            if kind == stat.S_IFLNK:
                return 'symlink'
            if kind == stat.S_IFDIR:
                return 'directory'
            if kind != stat.S_IFREG:
                return 'not a regular file'
    return 'unavailable'


def verify_image_programs(root_tree, boot_tree, programs, installed_path_by_build):
    issues = []
    actual_digests = {}
    for record_path, expected_digest in sorted(programs.items()):
        installed_path = installed_program_path(record_path, installed_path_by_build)
        if installed_path is None:
            issues.append(f'no known installed path for staged program {short_path(record_path)}')
            continue
        label = (short_path(installed_path) if record_path == installed_path else
                 f'{short_path(installed_path)} (staged {short_path(record_path)})')
        target_tree, rel, fs_rel = image_tree_for(root_tree, boot_tree, installed_path)
        if rel not in target_tree.files:
            reason = describe_unavailable(target_tree.system, fs_rel)
            issues.append(f'{label}: {reason}')
            continue
        inode = target_tree.files[rel]
        if inode.size > PROGRAM_LIMIT:
            issues.append(f'{label}: exceeds {PROGRAM_LIMIT}-byte limit ({inode.size} bytes)')
            continue
        actual = actual_digests.get(installed_path)
        if actual is None:
            actual = hashlib.sha256(target_tree.read(rel, PROGRAM_LIMIT)).hexdigest()
            actual_digests[installed_path] = actual
        if actual != expected_digest:
            issues.append(f'{label}: SHA-256 mismatch (recorded {expected_digest}, actual {actual})')
    if issues:
        shown = '; '.join(issues[:MAX_DIAGNOSTICS])
        extra = f'; (+{len(issues) - MAX_DIAGNOSTICS} more)' if len(issues) > MAX_DIAGNOSTICS else ''
        raise Refusal(f'image program verification failed: {shown}{extra}')


def load_signatures():
    """Import the repository's read-only PE/PKCS#7 verifier only when needed."""
    release_dir = str(ROOT / 'tools/release')
    if release_dir not in sys.path:
        sys.path.insert(0, release_dir)
    try:
        import compression.zstd  # noqa: F401
    except ImportError:
        py313_dir = str(ROOT / 'tools/py313')
        if py313_dir not in sys.path:
            sys.path.insert(0, py313_dir)
    try:
        import signatures
    except ImportError as error:
        raise Refusal(
            f'python3-cryptography is required to verify signed kernels ({error})'
        ) from None
    return signatures


def load_kernel_cert_file(path, signatures):
    raw = read(path, CERT_LIMIT)
    need(b'PRIVATE KEY-----' not in raw,
         'kernel certificate file must contain public certificates only, not a private key')
    try:
        certs = signatures.x509.load_pem_x509_certificates(raw)
    except ValueError as error:
        raise Refusal(f'invalid kernel certificate file: {error}') from None
    need(bool(certs), 'kernel certificate file contains no certificate')
    return certs


def load_firmware_vars_file(path, signatures, scratch):
    raw = read(path, LIMIT)
    try:
        from virt.firmware.varstore import edk2
    except ImportError as error:
        raise Refusal(
            'python3-virt-firmware is required to read --firmware-vars '
            f'(use toolroot_python --site or pass --kernel-cert with a PEM certificate: {error})'
        ) from None
    with tempfile.TemporaryDirectory(prefix='way-sbom-vars-', dir=scratch) as folder:
        snap = Path(folder) / 'vars.fd'
        snap.write_bytes(raw)
        try:
            need(edk2.Edk2VarStore.probe(str(snap)),
                 'firmware variable store is not a valid OVMF EDK2 variable store')
            variables = edk2.Edk2VarStore(str(snap)).get_varlist()
        except Refusal:
            raise
        except (ValueError, RuntimeError, OSError, struct.error, KeyError, SystemExit) as error:
            raise Refusal(f'firmware variable store unreadable: {error}') from None
    sb_enable = variables.get('SecureBootEnable')
    need(sb_enable is not None and sb_enable.data == b'\x01',
         'firmware variable store does not have Secure Boot enabled')
    db_var = variables.get('db')
    need(db_var is not None and getattr(db_var, 'sigdb', None) is not None,
         'firmware variable store lacks Secure Boot db')
    db_certs = []
    for entry in db_var.sigdb:
        if str(entry.guid).lower() == EFI_CERT_X509_GUID:
            for item in entry:
                try:
                    db_certs.append(signatures.x509.load_der_x509_certificate(item['data']))
                except ValueError as error:
                    raise Refusal(f'invalid X.509 certificate in firmware db: {error}') from None
    need(bool(db_certs), 'firmware variable store has no X.509 certificate in db')
    dbx_ders, dbx_sha256, dbx_tbs_sha256 = set(), set(), set()
    dbx_var = variables.get('dbx')
    if dbx_var is not None and getattr(dbx_var, 'sigdb', None) is not None:
        for entry in dbx_var.sigdb:
            guid = str(entry.guid).lower()
            if guid == EFI_CERT_X509_GUID:
                for item in entry:
                    try:
                        cert = signatures.x509.load_der_x509_certificate(item['data'])
                    except ValueError as error:
                        raise Refusal(f'invalid X.509 certificate in firmware dbx: {error}') from None
                    dbx_ders.add(signatures.der(cert))
            elif guid == EFI_CERT_SHA256_GUID:
                for item in entry:
                    if len(item['data']) == 32:
                        dbx_sha256.add(bytes(item['data']))
            elif guid == EFI_CERT_X509_SHA256_GUID:
                for item in entry:
                    if len(item['data']) >= 32:
                        dbx_tbs_sha256.add(bytes(item['data'][:32]))
    return dict(db_certs=db_certs, dbx_ders=dbx_ders,
                dbx_sha256=dbx_sha256, dbx_tbs_sha256=dbx_tbs_sha256)


def load_kernel_trust(kernel_cert, firmware_vars, scratch):
    if kernel_cert is None and firmware_vars is None:
        return None
    signatures = load_signatures()
    return dict(
        signatures=signatures,
        cert_anchors=(load_kernel_cert_file(kernel_cert, signatures)
                      if kernel_cert is not None else None),
        firmware_vars=(load_firmware_vars_file(firmware_vars, signatures, scratch)
                       if firmware_vars is not None else None),
    )


def pe_checksum(data, checksum_offset):
    """Standard PE checksum: folded 16-bit one's-complement sum without CheckSum field, plus size."""
    buf = bytearray(data)
    buf[checksum_offset:checksum_offset + 4] = b'\x00\x00\x00\x00'
    if len(buf) % 2:
        buf.append(0)
    words = array.array('H')
    words.frombytes(buf)
    if sys.byteorder != 'little':
        words.byteswap()
    total = sum(words)
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (total + len(data)) & 0xffffffff


def verify_signed_kernel(kernel_bytes, expected_build_sha, manifest_project_crt_sha, trust):
    """Verify a signed PE kernel's sole Authenticode signature, explicit trust, and build binding."""
    signatures = trust['signatures']
    try:
        layout = signatures.Layout(kernel_bytes, require_directory=True)
    except ValueError as error:
        raise Refusal(f'image kernel PE layout invalid: {error}') from None
    need(layout.table_size > 0, 'image kernel carries no PE signature')
    offset, end, count = layout.table_offset, layout.table_offset + layout.table_size, 0
    while offset < end:
        count += 1
        need(count <= signatures.MAX_SIGNATURES, 'image kernel carries too many PE signatures')
        need(offset + 8 <= end, 'truncated PE certificate table')
        length, _, _ = struct.unpack_from('<IHH', kernel_bytes, offset)
        need(8 < length <= end - offset, 'invalid PE certificate entry')
        aligned = (length + 7) & ~7
        pad_end = min(offset + aligned, end)
        need(not any(kernel_bytes[offset + length:pad_end]),
             'non-zero padding in PE certificate table')
        offset += aligned
    checksum_offset = layout.optional + 64
    stated_checksum, = struct.unpack_from('<I', kernel_bytes, checksum_offset)
    expected_checksum = pe_checksum(kernel_bytes, checksum_offset)
    need(stated_checksum == expected_checksum,
         f'signed image kernel PE checksum mismatch (stated {stated_checksum:#x}, '
         f'expected {expected_checksum:#x})')
    try:
        signers = signatures.pe_signers(kernel_bytes)
    except (ValueError, LookupError) as error:
        raise Refusal(f'image kernel PE signature invalid: {error}') from None
    need(len(signers) == 1,
         f'image kernel must carry exactly one PE signature (found {len(signers)})')
    signer_cert, embedded_pool = signers[0]
    signer_der = signatures.der(signer_cert)
    signer_der_sha256 = hashlib.sha256(signer_der).hexdigest()
    authenticode_bytes = layout.digest(kernel_bytes, 'sha256')
    authenticode_sha256 = authenticode_bytes.hex()

    # Certificate trust is verified against caller-supplied public inputs only.
    if trust['cert_anchors'] is not None:
        anchor = signatures.anchor_of(signer_cert, embedded_pool, trust['cert_anchors'])
        need(anchor is not None,
             f'image kernel signature is not trusted by --kernel-cert '
             f'(signer cert sha256 {signer_der_sha256})')
    if trust['firmware_vars'] is not None:
        fvars = trust['firmware_vars']
        need(authenticode_bytes not in fvars['dbx_sha256'],
             f'image kernel Authenticode digest is revoked by --firmware-vars dbx '
             f'({authenticode_sha256})')

        def is_revoked(cert):
            if signatures.der(cert) in fvars['dbx_ders']:
                return True
            if fvars['dbx_tbs_sha256']:
                tbs_sha = hashlib.sha256(cert.tbs_certificate_bytes).digest()
                if tbs_sha in fvars['dbx_tbs_sha256']:
                    return True
            return False

        need(not is_revoked(signer_cert),
             f'image kernel signer certificate is revoked by --firmware-vars dbx '
             f'({signer_der_sha256})')
        unrevoked_pool = [c for c in embedded_pool if not is_revoked(c)]
        unrevoked_db = [c for c in fvars['db_certs'] if not is_revoked(c)]
        if signatures.anchor_of(signer_cert, unrevoked_pool, unrevoked_db) is None:
            if signatures.anchor_of(signer_cert, embedded_pool, fvars['db_certs']) is not None:
                raise Refusal(
                    f'image kernel certificate chain is revoked by --firmware-vars dbx '
                    f'(signer cert sha256 {signer_der_sha256})'
                )
            raise Refusal(
                f'image kernel signature is not trusted by --firmware-vars db '
                f'(signer cert sha256 {signer_der_sha256})'
            )

    # Build identity: bind the stripped unsigned kernel bytes strictly to manifest kernel/bzImage.
    stripped = bytearray(kernel_bytes[:layout.table_offset])
    struct.pack_into('<II', stripped, layout.entry, 0, 0)
    struct.pack_into('<I', stripped, checksum_offset, 0)
    unsigned_bytes = bytes(stripped)
    try:
        stripped_layout = signatures.Layout(unsigned_bytes, require_directory=True)
    except ValueError as error:
        raise Refusal(f'signed image kernel stripping failed: {error}') from None
    need(stripped_layout.table_size == 0 and stripped_layout.table_offset == 0,
         'signed image kernel stripping left a certificate table')
    stripped_sha256 = hashlib.sha256(unsigned_bytes).hexdigest()
    need(stripped_sha256 == expected_build_sha,
         f'signed image kernel underlying bytes differ from manifest kernel/bzImage '
         f'(recorded {expected_build_sha}, stripped {stripped_sha256})')

    installed_sha256 = hashlib.sha256(kernel_bytes).hexdigest()
    signer_pem_sha256 = hashlib.sha256(
        signer_cert.public_bytes(signatures.Encoding.PEM)
    ).hexdigest()
    if manifest_project_crt_sha is None:
        manifest_cert_status = 'no manifest secureboot/project.crt row'
    elif signer_pem_sha256 == manifest_project_crt_sha:
        manifest_cert_status = 'matches manifest secureboot/project.crt'
    else:
        manifest_cert_status = 'external signer; differs from manifest secureboot/project.crt'
    return dict(
        installed_sha256=installed_sha256,
        build_sha256=stripped_sha256,
        authenticode_sha256=authenticode_sha256,
        signer_cert_sha256=signer_der_sha256,
        manifest_cert_status=manifest_cert_status,
    )


@contextlib.contextmanager
def image_inputs(image, kernel_cert=None, firmware_vars=None):
    """Read the root and boot partitions as image/packages/check.py does."""
    spec = importlib.util.spec_from_file_location('way_package_check', ROOT / 'image/packages/check.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    reader = module.load_reader()
    try:
        scratch = reader.scratch_dir()
        trust = load_kernel_trust(kernel_cert, firmware_vars, scratch)
        info = json.loads(subprocess.check_output(
            ['qemu-img', 'info', '--output=json', str(image)], timeout=30))
        need(info.get('format') == 'qcow2' and not info.get('backing-filename'),
             'image must be standalone qcow2')
        partitions, _ = module.gpt(reader, image, scratch, info['virtual-size'])
        roots = [(start, length) for kind, _, _, start, length in partitions
                 if kind == module.reproducible.ROOT_TYPE]
        boots = [(start, length) for kind, _, _, start, length in partitions
                 if kind == module.reproducible.BOOT_TYPE]
        need(len(roots) == 1 and len(boots) <= 1,
             'one image root and at most one boot partition required')
        with tempfile.TemporaryDirectory(prefix='way-sbom-', dir=scratch) as folder:
            tree = None
            boot_tree = None
            try:
                root_partition = Path(folder) / 'root'
                reader.ext4_partition(image, scratch, *roots[0], root_partition, [0])
                tree = module.Tree(root_partition)
                if boots:
                    boot_partition = Path(folder) / 'boot'
                    reader.ext4_partition(image, scratch, *boots[0], boot_partition, [0])
                    boot_tree = module.Tree(boot_partition, 'boot/')
                else:
                    boot_tree = tree
                for name in INPUTS:
                    need(name in tree.files and tree.files[name].size <= LIMIT,
                         f'image metadata absent or oversized: {name}')
                data = {name: tree.read(name, LIMIT) for name in INPUTS}
                fields = manifest(data['etc/way/image-manifest'])
                release = fields['kernel_release']
                boot = f'boot/vmlinuz-{release}'
                modules = f'usr/lib/modules/{release}/'
                expected_kernel = manifest_digest(data['etc/way/image-manifest'], 'kernel/bzImage')
                signed_kernel = None
                if fields.get('image') == 'secureboot':
                    need(boot in boot_tree.files and boot_tree.files[boot].size <= PROGRAM_LIMIT,
                         'image kernel absent or oversized')
                    kernel_bytes = boot_tree.read(boot, PROGRAM_LIMIT)
                    if trust is None:
                        if hashlib.sha256(kernel_bytes).hexdigest() == expected_kernel:
                            raise Refusal(
                                'Secure Boot image kernel is unsigned; signed kernel '
                                'verification requires --kernel-cert or --firmware-vars'
                            )
                        raise Refusal(
                            'signed Secure Boot image kernel differs from unsigned manifest '
                            'kernel/bzImage; supply --kernel-cert or --firmware-vars to verify '
                            'the kernel signature and bind it to kernel/bzImage'
                        )
                    signed_kernel = verify_signed_kernel(
                        kernel_bytes,
                        expected_kernel,
                        optional_manifest_digest(data['etc/way/image-manifest'],
                                                 'secureboot/project.crt'),
                        trust,
                    )
                else:
                    need(trust is None,
                         'signed kernel verification inputs apply only to image=secureboot images')
                    need(boot in boot_tree.files and boot_tree.files[boot].size <= PROGRAM_LIMIT and
                         hashlib.sha256(boot_tree.read(boot, PROGRAM_LIMIT)).hexdigest() ==
                         expected_kernel,
                         'image kernel differs from manifest')
                need(any(path.startswith(modules) for path in tree.files),
                     'image kernel modules directory absent')
                yield data, (tree, boot_tree), signed_kernel
            finally:
                if boot_tree is not None and boot_tree is not tree:
                    boot_tree.system.close()
                if tree is not None:
                    tree.system.close()
    except module.ext4.Unsupported as error:
        raise Refusal(f'image filesystem unreadable: {error}') from None
    except RuntimeError as error:
        raise Refusal(str(error)) from None


INPUTS = ('var/lib/dpkg/status', 'etc/way/distribution-packages',
          'etc/way/image-manifest', 'etc/way/archive-snapshot', 'etc/way/guest-built')


@contextlib.contextmanager
def inputs(args):
    kernel_cert = getattr(args, 'kernel_cert', None)
    firmware_vars = getattr(args, 'firmware_vars', None)
    if args.image:
        with image_inputs(args.image, kernel_cert=kernel_cert,
                          firmware_vars=firmware_vars) as opened:
            yield opened
        return
    need(kernel_cert is None and firmware_vars is None,
         'signed kernel verification inputs require --image')
    yield {name: read(args.metadata_dir / name) for name in INPUTS}, None, None


def components(args):
    with inputs(args) as (data, image_trees, signed_kernel):
        image_manifest = manifest(data['etc/way/image-manifest'])
        kernel_digest = manifest_digest(data['etc/way/image-manifest'], 'kernel/bzImage')
        licenses = inventory_licenses()
        snapshot, expected_indexes = pinned_indexes(read(args.pins, 8192))
        need(image_manifest['archive_snapshot'] == snapshot, 'image snapshot differs from pins')
        recorded = {}
        for line in data['etc/way/distribution-packages'].decode('utf-8').splitlines():
            parts = line.split('\t')
            need(len(parts) == 2 and all(ATOM.fullmatch(x) for x in parts)
                 and parts[0] not in recorded, 'distribution package row')
            recorded[parts[0]] = parts[1]
        installed = {}
        for item in stanzas(data['var/lib/dpkg/status']):
            if item.get('Status') != 'install ok installed':
                continue
            name, version = item.get('Package', ''), item.get('Version', '')
            need(ATOM.fullmatch(name) and ATOM.fullmatch(version) and
                 name not in installed and item.get('Architecture'), 'installed package stanza')
            installed[name] = item
        need(recorded == {name: item['Version'] for name, item in installed.items()},
             'distribution package list differs from installed database')
        own_versions = sealed_indexes(data['etc/way/archive-snapshot'], snapshot,
                                      len(installed), expected_indexes)
        need(all(name in installed and installed[name]['Version'] == version
                 for name, version in own_versions.items()), 'own package record differs from image')
        own = set(own_versions)
        indexed = source_index(read(args.source_index)) if args.source_index else {}
        programs = {}
        for line in data['etc/way/guest-built'].decode('utf-8').splitlines():
            if not line or line.startswith('#'):
                continue
            match = PROGRAM.fullmatch(line)
            need(match is not None and clean_abs_path(match[2]) and
                 match[2] not in programs, 'guest-built program row')
            programs[match[2]] = match[1]
        need(programs, 'guest-built programs absent')
        standard, agentic, recipes, built = policy_paths(read(args.programs_policy, 1024 * 1024))
        staged = staged_programs(data['etc/way/image-manifest'])
        staged_names = {path.rsplit('/', 1)[-1] for path in staged}
        active = standard | (agentic if set(programs) & agentic or
                             any(built[path] in staged_names for path in agentic) or
                             (image_trees is not None and
                              (any(image_has(*image_trees, path) for path in agentic) or
                               image_has(*image_trees, '/etc/way/agentic-manifest'))) else set())
        expected_guest = {path for path in active if built[path] not in staged_names}
        need(expected_guest <= set(programs),
             'guest-built record lacks programs required by image policy: ' +
             ', '.join(sorted(expected_guest - set(programs))))
        if args.strict_policy:
            need(set(programs) == expected_guest,
                 'guest-built programs differ from image policy')
        programs.update(staged)
        recipe_by_build = {built[path]: recipes[path] for path in active}
        installed_by_build = {built[path]: path.rsplit('/', 1)[-1] for path in active}
        installed_path_by_build = {built[path]: path for path in active}
        if image_trees is not None:
            verify_image_programs(*image_trees, programs, installed_path_by_build)
    packages = []
    for name, item in sorted(installed.items()):
        source, source_version = source_pair(item)
        refs = indexed.get((name, item['Version']), set())
        if args.source_index and name not in own:
            need(refs and {(row[0], row[1]) for row in refs} == {(source, source_version)},
                 f'package lacks matching pinned source row: {name}')
        notice = f'usr/share/doc/{name}/copyright'
        license_id = licenses['base'] if name == 'waylinux-base-files' else 'NOASSERTION'
        source_info = (f'Debian source {source} {source_version}; snapshot {snapshot}; '
                       f'notice {notice}')
        if name in own:
            source_info = f'Project source brand/; docs/LICENSING.md; notice {notice}'
        elif refs:
            source_info += '; source index ' + ', '.join(
                f'{shard}:{path}' for _, _, shard, path in sorted(refs))
        else:
            source_info += '; exact source archive reference not supplied'
        packages.append(dict(SPDXID=f'SPDXRef-Debian-{len(packages)+1}', name=name,
                             versionInfo=item['Version'], filesAnalyzed=False,
                             downloadLocation='NOASSERTION', licenseConcluded='NOASSERTION',
                             licenseDeclared=license_id, copyrightText='NOASSERTION',
                             sourceInfo=source_info))
        if name == 'waylinux-brand':
            packages[-1]['licenseComments'] = ('Licence not settled; see docs/LICENSING.md and '
                                               'LICENSES/other/LicenseRef-waylinux-brand-proposed')
    for path, digest in sorted(programs.items()):
        build_name = path.rsplit('/', 1)[-1]
        installed_path = installed_program_path(path, installed_path_by_build)
        if path.startswith('/'):
            name = build_name
            source_dir = SOURCE_DIR.get(recipes.get(path), '')
        else:
            name = installed_by_build.get(build_name, build_name)
            if path.startswith('bin/'):
                source_dir = ('services/tools/' if build_name == 'way-agent-run' else
                              'tests/way-audit/verify/' if build_name == 'way-audit-verify' else
                              'image/' if build_name == 'way-ai-setup-client' else
                              'desktop/' if build_name == 'way-desktop-presenter' else
                              SOURCE_DIR.get(recipe_by_build.get(build_name), ''))
            elif path == 'prompt/pam_way_rights.so':
                source_dir = 'desktop/prompt/'
            else:
                source_dir = ''
        packages.append(dict(SPDXID=f'SPDXRef-Program-{len(packages)+1}',
                             name=name, versionInfo=image_manifest['outer_commit'],
                             filesAnalyzed=False, downloadLocation='NOASSERTION',
                             licenseConcluded='NOASSERTION', licenseDeclared=licenses['program'],
                             copyrightText='NOASSERTION',
                             checksums=[dict(algorithm='SHA256', checksumValue=digest)],
                             sourceInfo=f'Project source sources-project.tar.zst:project/{source_dir}; '
                                        f'notice NOTICE; docs/LICENSING.md; image program {path}' +
                                        (f'; installed path {installed_path}'
                                         if installed_path else '')))
        if name in ('wayllm-broker', 'way-askd', 'ai'):
            packages[-1]['licenseComments'] = (
                f'Includes {licenses["interface"]} interface header services/broker/protocol.h; '
                'see docs/LICENSING.md and NOTICE')
    release = image_manifest['kernel_release']
    if signed_kernel is not None:
        kernel_checksum = signed_kernel['installed_sha256']
        kernel_source_info = (
            'Project kernel source kernel/series/; '
            f'kernel commit {image_manifest["kernel_commit"]}; '
            f'image path /boot/vmlinuz-{release}; '
            'checksum is installed signed artifact; '
            f'build kernel/bzImage sha256 {signed_kernel["build_sha256"]}; '
            f'PE Authenticode sha256 {signed_kernel["authenticode_sha256"]}; '
            f'verified sole PE signer cert sha256 {signed_kernel["signer_cert_sha256"]} '
            f'({signed_kernel["manifest_cert_status"]}); '
            'notice NOTICE; docs/LICENSING.md'
        )
    else:
        kernel_checksum = kernel_digest
        kernel_source_info = ('Project kernel source kernel/series/; '
                              f'kernel commit {image_manifest["kernel_commit"]}; '
                              f'image path /boot/vmlinuz-{release}; notice NOTICE; docs/LICENSING.md')
    kernel = dict(SPDXID='SPDXRef-Project-Kernel', name='linux', versionInfo=release,
                  filesAnalyzed=False, downloadLocation='NOASSERTION',
                  licenseConcluded='NOASSERTION', licenseDeclared=licenses['kernel'],
                  copyrightText='NOASSERTION',
                  checksums=[dict(algorithm='SHA256', checksumValue=kernel_checksum)],
                  sourceInfo=kernel_source_info)
    modules = dict(SPDXID='SPDXRef-Project-Kernel-Modules', name='linux-modules',
                   versionInfo=release, filesAnalyzed=False,
                   downloadLocation='NOASSERTION', licenseConcluded='NOASSERTION',
                   licenseDeclared=licenses['kernel'], copyrightText='NOASSERTION',
                   sourceInfo=(f'Kernel module subtree /usr/lib/modules/{release}/; '
                               f'kernel commit {image_manifest["kernel_commit"]}; '
                               'source kernel/series/; notice NOTICE; docs/LICENSING.md'))
    packages.extend((kernel, modules))
    image_package = dict(SPDXID='SPDXRef-Preview-Image', name='way-os-preview-image',
                         versionInfo=image_manifest['outer_commit'], filesAnalyzed=False,
                         downloadLocation='NOASSERTION', licenseConcluded='NOASSERTION',
                         licenseDeclared='NOASSERTION', copyrightText='NOASSERTION',
                         sourceInfo=('Preview image assembled by image/build.sh; '
                                     'identity etc/way/image-manifest; notice NOTICE; docs/LICENSING.md'))
    if args.image:
        digest = hashlib.sha256()
        with args.image.open('rb') as stream:
            for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b''):
                digest.update(chunk)
        image_package['checksums'] = [dict(algorithm='SHA256', checksumValue=digest.hexdigest())]
    return image_package, packages


def document(args):
    image_package, components_list = components(args)
    packages = [image_package, *components_list]
    epoch = args.epoch
    need(epoch is not None and epoch >= 0, 'SOURCE_DATE_EPOCH required')
    created = datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    digest = hashlib.sha256(json.dumps(packages, sort_keys=True).encode()).hexdigest()
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name='Way-OS Debian preview image',
                documentNamespace=f'https://spdx.org/spdxdocs/way-os-preview-{digest}',
                creationInfo=dict(created=created, creators=['Tool: way-sbom-2.0']),
                packages=packages,
                relationships=[dict(spdxElementId='SPDXRef-DOCUMENT',
                                    relationshipType='DESCRIBES',
                                    relatedSpdxElement=image_package['SPDXID'])] +
                              [dict(spdxElementId=image_package['SPDXID'],
                                    relationshipType='CONTAINS', relatedSpdxElement=p['SPDXID'])
                               for p in components_list] +
                              [dict(spdxElementId='SPDXRef-Project-Kernel',
                                    relationshipType='CONTAINS',
                                    relatedSpdxElement='SPDXRef-Project-Kernel-Modules')])


def encoded(args):
    return (json.dumps(document(args), sort_keys=True, ensure_ascii=False,
                       separators=(',', ':')) + '\n').encode('utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('generate', 'verify'))
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--metadata-dir', type=Path)
    source.add_argument('--image', type=Path)
    parser.add_argument('--source-index', type=Path)
    parser.add_argument('--kernel-cert', type=Path,
                        help='public X.509 PEM certificate(s) trusted to verify a signed '
                             'Secure Boot kernel in --image mode')
    parser.add_argument('--firmware-vars', type=Path,
                        help='enrolled OVMF variable store (vars.fd) trusted to verify a signed '
                             'Secure Boot kernel in --image mode')
    parser.add_argument('--pins', type=Path, default=ROOT / 'tools/instance/debian/archive-pins')
    parser.add_argument('--programs-policy', type=Path, default=ROOT / 'image/programs.policy')
    parser.add_argument('--strict-policy', action='store_true',
                        help='require guest-built paths to match the supplied program policy')
    parser.add_argument('--epoch', type=int, default=os.environ.get('SOURCE_DATE_EPOCH'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = encoded(args)
        if args.command == 'generate':
            args.output.write_bytes(result)
        else:
            need(read(args.output, 64 * 1024 * 1024) == result,
                 'SBOM differs from complete image inventory')
    except (Refusal, OSError, UnicodeError, OverflowError, configparser.Error,
            subprocess.TimeoutExpired, subprocess.CalledProcessError, KeyError) as error:
        print(f'way-sbom: refused: {error}', file=sys.stderr)
        return 1
    print(f'way-sbom: {args.command} passed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
