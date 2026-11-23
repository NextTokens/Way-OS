#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline release signing fixture. All private keys stay in a caller-owned directory."""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

ROLES = ('kernel', 'module', 'model', 'boot', 'approval')
PCRS = (0, 2, 4, 7, 8, 9, 11, 12)
SUBJECT = 'Way test release '
REPO = Path(__file__).resolve().parents[2]
# What a kernel release may be called: the UKI's .uname and the name of its module tree.
RELEASE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}')
# A subkey signs artifacts; it never issues certificates.
LEAF = 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'


def run(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def capture(*args, **kwargs):
    return subprocess.check_output([str(arg) for arg in args], **kwargs)


def selected_measure_tool():
    root = Path(os.environ.get('WL_TOOLROOT') or REPO / 'local/toolroot-debian')
    if not root.is_absolute():
        root = REPO / root
    return root / 'usr/lib/systemd/systemd-measure'


def private(path):
    path = Path(path).resolve()
    if not path.is_relative_to(Path.cwd() / 'local/tmp/way-releasekeys'):
        raise ValueError('private material must be under local/tmp/way-releasekeys')
    return path


def strict():
    """The strict signature reader; it needs python3-cryptography."""
    # tools/release/signatures.py reads zstd with compression.zstd (Python 3.14); on Debian 13's
    # Python 3.13 the shared stand-in (tools/py313) is put on the path, only then.
    try:
        import compression.zstd  # noqa: F401
    except ImportError:
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
    try:
        import signatures
    except ImportError as error:
        raise ValueError('python3-cryptography is required to check signatures '
                         f'({error})') from error
    return signatures


def issue_leaf(out, name):
    if not re.fullmatch(r'(kernel|module|model|boot|approval)(-[a-z0-9]+)?', name):
        raise ValueError('invalid subkey name')
    key, cert, csr, extensions = (out / (name + suffix)
                                  for suffix in ('.key', '.crt', '.csr', '.ext'))
    if key.exists() or cert.exists():
        raise ValueError('subkey already exists')
    extensions.write_text(LEAF)
    try:
        run('openssl', 'req', '-new', '-newkey', 'rsa:3072', '-nodes',
            '-sha256', '-subj', '/CN=' + SUBJECT + name,
            '-keyout', key, '-out', csr, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        run('openssl', 'x509', '-req', '-sha256', '-days', '7', '-in', csr,
            '-CA', out / 'root.crt', '-CAkey', out / 'root.key',
            '-set_serial', str(int.from_bytes(os.urandom(16), 'big')),
            '-extfile', extensions, '-out', cert, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
    finally:
        csr.unlink(missing_ok=True)
        extensions.unlink(missing_ok=True)
    run('openssl', 'verify', '-CAfile', out / 'root.crt', cert, stdout=subprocess.DEVNULL)
    key.chmod(0o600)


def new_keys(out):
    out = private(out)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    run('openssl', 'req', '-new', '-newkey', 'rsa:3072', '-nodes', '-x509',
        '-sha256', '-days', '7', '-subj', '/CN=' + SUBJECT + 'root',
        '-keyout', out / 'root.key', '-out', out / 'root.crt',
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (out / 'root.key').chmod(0o600)
    for name in ROLES:
        issue_leaf(out, name)
    print('created test release hierarchy in', out)


def role_certificate(keys, role, name=None):
    """The certificate for a role, checked without any private key.

    The root signs the subject, so the subject is what binds a certificate to
    its role: another subkey's certificate under this file name is refused.
    """
    keys = private(keys)
    name = name or role
    cert = keys / (name + '.crt')
    if role not in ROLES or not re.fullmatch(re.escape(role) + r'(-[a-z0-9]+)?', name):
        raise ValueError('invalid release signing role')
    if cert.is_symlink() or not cert.is_file():
        raise ValueError('missing release certificate for ' + name)
    if subprocess.run(['openssl', 'verify', '-CAfile', str(keys / 'root.crt'), str(cert)],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        raise ValueError(f'{name} certificate is not issued by the release root')
    subject = capture('openssl', 'x509', '-in', cert, '-noout', '-subject',
                     '-nameopt', 'RFC2253', text=True).strip()
    if subject != 'subject=CN=' + SUBJECT + name:
        raise ValueError(f'{name}.crt does not carry the {name} role')
    return cert


def public_key(path):
    """The public key of a PEM private key or certificate, as DER."""
    if b'PRIVATE KEY-----' in Path(path).read_bytes():
        return capture('openssl', 'pkey', '-in', path, '-pubout', '-outform', 'DER',
                      stderr=subprocess.DEVNULL)
    pem = capture('openssl', 'x509', '-in', path, '-pubkey', '-noout',
                 stderr=subprocess.DEVNULL)
    return capture('openssl', 'pkey', '-pubin', '-outform', 'DER', input=pem,
                  stderr=subprocess.DEVNULL)


def require_role(keys, role, name=None):
    cert = role_certificate(keys, role, name)
    key = cert.with_suffix('.key')
    if key.is_symlink() or not key.is_file():
        raise ValueError('missing release signing role')
    if public_key(key) != public_key(cert):
        raise ValueError(f'{key.name} does not match its certificate')
    return key, cert


def check_project_key(keys, project):
    """Refuse a staging identity that is also a release identity.

    Certificates are compared, so this works after the private keys are retired;
    a private key still present must match its certificate.
    """
    if Path(project).is_symlink():
        raise ValueError('staging project identity must be a regular file')
    keys, project = private(keys), private(project)
    if not project.is_file():
        raise ValueError('staging project identity is missing')
    certificates = sorted(keys.glob('*.crt'))
    if not (keys / 'root.crt').is_file() or len(certificates) < 2:
        raise ValueError('release certificates are missing')
    staging = public_key(project)
    for certificate in certificates:
        release = public_key(certificate)
        key = certificate.with_suffix('.key')
        if key.is_file() and public_key(key) != release:
            raise ValueError(f'{key.name} does not match its certificate')
        if staging == release:
            raise ValueError('staging project key equals a release key')
    if any(not key.with_suffix('.crt').is_file() for key in keys.glob('*.key')):
        raise ValueError('release key without a certificate')


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def make_manifest(args):
    key, _ = require_role(args.keys, 'approval')
    manifest = private(args.manifest)
    if not args.artifacts or manifest.exists() or Path(str(manifest) + '.sig').exists():
        raise ValueError('manifest needs artifacts and a fresh destination')
    entries = {}
    for artifact in args.artifacts:
        path = Path(artifact).absolute()
        if not path.is_file() or path.is_symlink() or path.name in entries:
            raise ValueError('manifest artifact must be a unique regular file')
        entries[path.name] = file_hash(path)
    manifest.write_text(json.dumps({'format': 'WAYRELEASE01', 'files': entries},
                                   sort_keys=True) + '\n')
    run('openssl', 'dgst', '-sha256', '-sign', key, '-out', str(manifest) + '.sig', manifest)


def approved_manifest(keys, manifest):
    """The artifact hashes of a manifest, read from the very bytes whose approval was verified."""
    approval = role_certificate(keys, 'approval')
    manifest = private(manifest)
    data = manifest.read_bytes()
    signature = Path(str(manifest) + '.sig').read_bytes()
    if len(data) > 1024 * 1024 or len(signature) > 4096:
        raise ValueError('invalid release manifest')
    with tempfile.TemporaryDirectory(dir=manifest.parent) as directory:
        folder = Path(directory)
        (folder / 'manifest').write_bytes(data)
        (folder / 'signature').write_bytes(signature)
        with (folder / 'approval.pub').open('wb') as public:
            run('openssl', 'x509', '-pubkey', '-noout', '-in', approval, stdout=public)
        if subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(folder / 'approval.pub'),
                           '-signature', str(folder / 'signature'), str(folder / 'manifest')],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            raise ValueError('release manifest is not signed by the approval role')
    try:
        record = json.loads(data)
    except ValueError as error:
        raise ValueError('invalid release manifest') from error
    files = record.get('files') if isinstance(record, dict) else None
    if (record.get('format') != 'WAYRELEASE01' or not isinstance(files, dict) or not files or
            any(not isinstance(name, str) or not isinstance(value, str) or
                not re.fullmatch(r'[0-9a-f]{64}', value) for name, value in files.items())):
        raise ValueError('invalid release manifest')
    return files


def check_manifest(keys, manifest, artifact, artifact_name=None):
    artifact = Path(artifact).absolute()
    if artifact.is_symlink() or not artifact.is_file():
        raise ValueError('manifest artifact must be a regular file')
    expected = approved_manifest(keys, manifest).get(artifact_name or artifact.name)
    if expected is None or expected != file_hash(artifact):
        raise ValueError('release manifest artifact hash mismatch')


def record_signing(manifest, artifact, signer, unsigned, signed):
    """Note what the gate signed, beside the manifest that allowed it."""
    line = json.dumps({'artifact': artifact, 'signer': signer, 'unsigned': unsigned,
                       'signed': file_hash(signed)}, sort_keys=True)
    with open(str(private(manifest)) + '.signed', 'a') as record:
        record.write(line + '\n')


def signature_count(path):
    listed = subprocess.run(['sbverify', '--list', str(path)], capture_output=True, text=True)
    text = listed.stdout + listed.stderr
    if 'No signature table present' in text:
        return 0
    count = len(re.findall(r'^signature \d+$', text, re.M))
    if listed.returncode or not count:
        raise ValueError('cannot list EFI signatures')
    return count


def sole_signer(path, cert):
    """Require exactly one signature on a PE file, made by this certificate."""
    signatures = strict()
    signers = signatures.pe_signers(Path(path).read_bytes())
    expected, = signatures.load_certificates(cert)
    if (len(signers) != 1 or signature_count(path) != 1 or
            signatures.der(signers[0][0]) != signatures.der(expected)):
        raise ValueError('EFI image must carry exactly one signature, by ' + Path(cert).stem)


def sign_efi(args):
    name = args.name or args.role
    key, cert = require_role(args.keys, args.role, name)
    if args.role not in ('kernel', 'boot'):
        raise ValueError('EFI signing needs kernel or boot role')
    source = Path(args.input).absolute()
    if source.is_symlink() or not source.is_file():
        raise ValueError('signing input must be a regular file')
    with tempfile.TemporaryDirectory(dir=private(args.manifest).parent) as folder:
        snapshot = Path(folder) / source.name
        shutil.copyfile(source, snapshot)
        check_manifest(args.keys, args.manifest, snapshot)
        if signature_count(snapshot):
            raise ValueError('signing input already carries a signature')
        # A UKI is tied to its modules by the release it names; one that names none is not signed.
        parts = strict().pe_sections(snapshot.read_bytes())
        if b'.linux' in parts and not RELEASE_NAME.fullmatch(
                parts.get(b'.uname', b'').decode('ascii', 'replace').strip('\0\n ')):
            raise ValueError('UKI does not name its kernel release')
        unsigned = file_hash(snapshot)
        run('sbsign', '--key', key, '--cert', cert, '--output', args.output, snapshot)
    sole_signer(args.output, cert)
    record_signing(args.manifest, source.name, name, unsigned, args.output)


def sign_module(args):
    key, cert = require_role(args.keys, 'module')
    signatures = strict()
    source = Path(args.module).absolute()
    if source.is_symlink() or not source.is_file():
        raise ValueError('signing input must be a regular file')
    with tempfile.TemporaryDirectory(dir=private(args.manifest).parent) as folder:
        snapshot = Path(folder) / source.name
        shutil.copy2(source, snapshot)
        check_manifest(args.keys, args.manifest, snapshot)
        body = snapshot.read_bytes()
        if signatures.module_parts(body)[1]:
            raise ValueError('signing input already carries a signature')
        unsigned = file_hash(snapshot)
        run(args.sign_file, 'sha256', key, cert, snapshot)
        signed, blocks = signatures.module_parts(snapshot.read_bytes())
        expected, = signatures.load_certificates(cert)
        if (signed != body or len(blocks) != 1 or signatures.der(
                signatures.module_signer(body, blocks[0], [expected])) != signatures.der(expected)):
            raise ValueError('module must carry exactly one signature, by the module role')
        os.replace(snapshot, source)
    record_signing(args.manifest, source.name, 'module', unsigned, source)


def record_guest_modules(args):
    """The gate's manifest and signing record for modules a guest kernel build signed itself.

    Each module must carry exactly one signature, valid over its body and made by the module role;
    the approval role then signs a manifest of the bodies (the bytes the guest signed), and each
    module is recorded as the gate records its own signatures, marked as signed in the guest. The
    gate approves after the signing here, not before it: the record says so."""
    _, cert = require_role(args.keys, 'module')
    signatures = strict()
    expected, = signatures.load_certificates(cert)
    manifest = private(args.manifest)
    with tempfile.TemporaryDirectory(dir=manifest.parent) as folder:
        bodies = []
        for module in args.modules:
            source = Path(module).absolute()
            if source.is_symlink() or not source.is_file():
                raise ValueError('module must be a regular file')
            body, blocks = signatures.module_parts(source.read_bytes())
            try:
                good = len(blocks) == 1 and signatures.der(
                    signatures.module_signer(body, blocks[0], [expected])) == signatures.der(expected)
            except (LookupError, ValueError):
                good = False
            if not good:
                raise ValueError(f'{source.name} must carry exactly one signature, by the module role')
            copy = Path(folder) / source.name
            if copy.exists():
                raise ValueError(f'two modules named {source.name}')
            copy.write_bytes(body)
            bodies.append((source, copy))
        make_manifest(argparse.Namespace(keys=args.keys, manifest=str(manifest),
                                         artifacts=[str(copy) for _, copy in bodies]))
        files = approved_manifest(args.keys, manifest)
        with open(str(manifest) + '.signed', 'a') as record:
            for source, copy in bodies:
                unsigned = file_hash(copy)
                if files.get(source.name) != unsigned:
                    raise ValueError('manifest disagrees with the module bodies')
                record.write(json.dumps({'artifact': source.name, 'signer': 'module', 'unsigned': unsigned,
                                         'signed': file_hash(source), 'signed-in': 'guest'},
                                        sort_keys=True) + '\n')


def unsign_module(args):
    """Drop signatures a reused build folder still carries, so the gate signs once."""
    path = Path(args.module).absolute()
    if path.is_symlink() or not path.is_file():
        raise ValueError('module must be a regular file')
    body, blocks = strict().module_parts(path.read_bytes())
    if blocks:
        path.write_bytes(body)
    print(f'removed {len(blocks)} module signature(s) from {path.name}')


def verity_digest(data):
    if not data:
        raise ValueError('model must not be empty')
    hashes = [hashlib.sha256(data[i:i+4096].ljust(4096, b'\0')).digest()
              for i in range(0, len(data), 4096)]
    while len(hashes) > 1:
        packed = b''.join(hashes)
        hashes = [hashlib.sha256(packed[i:i+4096].ljust(4096, b'\0')).digest()
                  for i in range(0, len(packed), 4096)]
    descriptor = struct.pack('<BBBBIQ', 1, 1, 12, 0, 0, len(data))
    descriptor += hashes[0].ljust(64, b'\0') + bytes(176)
    return b'FSVerity' + struct.pack('<HH', 1, 32) + hashlib.sha256(descriptor).digest()


def sign_model(args):
    key, cert = require_role(args.keys, 'model')
    source = Path(args.model).absolute()
    if source.is_symlink() or not source.is_file():
        raise ValueError('signing input must be a regular file')
    model = source.read_bytes()
    with tempfile.TemporaryDirectory(dir=private(args.manifest).parent) as folder:
        snapshot = Path(folder) / source.name
        snapshot.write_bytes(model)
        check_manifest(args.keys, args.manifest, snapshot)
    formatted = private(args.work) / 'model-digest.bin'
    formatted.write_bytes(verity_digest(model))
    try:
        run('openssl', 'smime', '-sign', '-binary', '-noattr', '-in', formatted,
            '-signer', cert, '-inkey', key, '-outform', 'DER', '-md', 'sha256',
            '-out', args.output)
        run('openssl', 'smime', '-verify', '-binary', '-inform', 'DER',
            '-in', args.output, '-content', formatted, '-CAfile',
            Path(args.keys) / 'root.crt', '-out', os.devnull,
            stdout=subprocess.DEVNULL)
    finally:
        formatted.unlink(missing_ok=True)


def sections(path):
    """Return authenticated PE section payloads, excluding alignment padding."""
    data = Path(path).read_bytes()
    if data[:2] != b'MZ':
        raise ValueError('not a PE image')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe+4] != b'PE\0\0':
        raise ValueError('not a PE image')
    count, optional = struct.unpack_from('<H', data, pe+6)[0], struct.unpack_from('<H', data, pe+20)[0]
    result = {}
    for i in range(count):
        off = pe + 24 + optional + 40*i
        name = data[off:off+8].rstrip(b'\0').decode('ascii')
        size, _, raw_size, start = struct.unpack_from('<IIII', data, off+8)
        if start + raw_size > len(data) or size > raw_size or name in result:
            raise ValueError('invalid PE section')
        result[name] = data[start:start+size]
    for name in ('.linux', '.initrd', '.cmdline', '.osrel'):
        if name not in result:
            raise ValueError('UKI missing ' + name)
    return result


def clear_checksum(data, pe):
    """State no PE checksum (zero) in an unsigned image that was just edited.

    The field would otherwise keep the sum of the bytes before the edit. Nothing in
    the boot path reads it and the Authenticode digest leaves it out; sbsign writes
    the right sum into the signed file, and sbattach --remove, which the audit uses
    to get back the approved bytes, leaves zero. An edited input therefore has to
    carry zero for the audit to find it again.
    """
    struct.pack_into('<I', data, pe + 24 + 64, 0)


def zero_checksum(path):
    """The gate's canonical unsigned bytes: the PE checksum field zero.

    sbattach --remove leaves zero in one build of sbsigntool and the computed sum in another
    (Debian's 0.9.4-3.2+deb13u1); the field is outside the Authenticode digest. The gate approves
    every input with it zero, and the audit zeroes it in what it strips, so that both agree
    whichever build removed the signature.
    """
    data = bytearray(Path(path).read_bytes())
    if len(data) < 0x40 or data[:2] != b'MZ':
        raise ValueError('not a PE image')
    pe, = struct.unpack_from('<I', data, 0x3c)
    if pe + 24 + 68 > len(data) or data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('not a PE image')
    clear_checksum(data, pe)
    Path(path).write_bytes(bytes(data))


def embed_kernel(args):
    """Put a signed kernel in an unsigned UKI's .linux section.

    The kernel it replaces was signed by another key and can be a little
    smaller. The section then grows: later sections move in the file by whole
    file blocks and, when the next section's address is reached, in memory by
    whole pages. The stub finds its sections through this table, wherever they are.
    """
    uki = Path(args.uki)
    data = bytearray(uki.read_bytes())
    kernel = Path(args.kernel).read_bytes()
    before = sections(uki)
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count, optional = struct.unpack_from('<H', data, pe+6)[0], struct.unpack_from('<H', data, pe+20)[0]
    header = pe + 24
    memory_unit, file_unit = struct.unpack_from('<II', data, header + 32)
    directories = header + (112 if struct.unpack_from('<H', data, header)[0] == 0x20b else 96)
    entries = [header + optional + 40*i for i in range(count)]
    found = [entry for entry in entries if data[entry:entry+8].rstrip(b'\0') == b'.linux']
    if len(found) != 1 or kernel[:2] != b'MZ' or signature_count(uki):
        raise ValueError('need an unsigned UKI with one .linux section and a PE kernel')
    _, address, capacity, start = struct.unpack_from('<IIII', data, found[0] + 8)
    if (start + capacity > len(data) or file_unit < 512 or file_unit & (file_unit - 1) or
            memory_unit < file_unit or memory_unit & (memory_unit - 1)):
        raise ValueError('unsupported UKI layout')
    grow = max(0, -(-len(kernel) // file_unit) * file_unit - capacity)
    following = min((struct.unpack_from('<I', data, entry + 12)[0] for entry in entries
                     if struct.unpack_from('<I', data, entry + 12)[0] > address), default=None)
    move = 0
    if following is not None and address + len(kernel) > following:
        move = -(-(address + len(kernel)) // memory_unit) * memory_unit - following
    if move:
        # Nothing else may point at what moves.
        if (struct.unpack_from('<I', data, pe + 12)[0] or any(
                struct.unpack_from('<I', data, directories + 8*i)[0] > address
                for i in range(struct.unpack_from('<I', data, directories - 4)[0]))):
            raise ValueError('UKI has tables behind its kernel; cannot make room')
        struct.pack_into('<I', data, header + 56,
                         struct.unpack_from('<I', data, header + 56)[0] + move)
    for entry in entries:
        _, place, size, pointer = struct.unpack_from('<IIII', data, entry + 8)
        if place > address:
            struct.pack_into('<I', data, entry + 12, place + move)
        if size and pointer >= start + capacity:
            struct.pack_into('<I', data, entry + 20, pointer + grow)
    data[start:start+capacity] = kernel.ljust(capacity + grow, b'\0')
    struct.pack_into('<I', data, found[0] + 8, len(kernel))
    struct.pack_into('<I', data, found[0] + 16, capacity + grow)
    clear_checksum(data, pe)
    uki.write_bytes(data)
    after = sections(uki)
    if after.pop('.linux') != kernel or any(after[name] != before[name] for name in after) or \
            set(after) != set(before) - {'.linux'}:
        raise ValueError('embedded release kernel mismatch')
    print(f'kernel embedded in UKI: section grew {grow} file bytes, later sections moved '
          f'{move} bytes in memory')


def sbat_rows(data):
    """SBAT rows; blank lines carry nothing and are dropped."""
    if isinstance(data, bytes):
        data = data.rstrip(b'\0').decode('utf-8')
    return [row for row in csv.reader(io.StringIO(data)) if any(field.strip() for field in row)]


def way_generation(data):
    """The generation of the one `way` component in SBAT text or section bytes."""
    rows = [row for row in sbat_rows(data) if row[0] == 'way']
    if len(rows) != 1 or len(rows[0]) < 2 or not rows[0][1].isdigit():
        raise ValueError('SBAT must name the way component exactly once')
    return int(rows[0][1])


def set_sbat(args):
    """Put the release component generation in an unsigned UKI's SBAT section."""
    source = Path(args.input)
    data = bytearray(source.read_bytes())
    if data[:2] != b'MZ':
        raise ValueError('not a PE image')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe+4] != b'PE\0\0':
        raise ValueError('not a PE image')
    count, optional = struct.unpack_from('<H', data, pe+6)[0], struct.unpack_from('<H', data, pe+20)[0]
    if args.generation < 1:
        raise ValueError('SBAT generation must be positive')
    for i in range(count):
        header = pe + 24 + optional + 40*i
        if data[header:header+8].rstrip(b'\0') != b'.sbat':
            continue
        size, _, capacity, start = struct.unpack_from('<IIII', data, header+8)
        if size > capacity or start + capacity > len(data):
            raise ValueError('invalid SBAT section')
        rows = sbat_rows(bytes(data[start:start+size]))
        if not rows or len(rows[0]) < 2 or rows[0][0] != 'sbat':
            raise ValueError('invalid SBAT header')
        if any(row[0] == 'way' for row in rows) and args.generation < way_generation(
                bytes(data[start:start+size])):
            raise ValueError('SBAT generation cannot decrease')
        rows = [row for row in rows if row[0] != 'way']
        rows.append(['way', str(args.generation), 'Way test release', 'way',
                     str(args.generation), 'https://example.invalid/way'])
        output = io.StringIO()
        csv.writer(output, lineterminator='\n').writerows(rows)
        new = output.getvalue().encode('utf-8')
        if len(new) > capacity:
            raise ValueError('SBAT section has no room for release component')
        data[start:start+capacity] = new.ljust(capacity, b'\0')
        struct.pack_into('<I', data, header+8, len(new))
        clear_checksum(data, pe)
        Path(args.output).write_bytes(data)
        if sbat_rows(sections(args.output)['.sbat']) != rows:
            raise ValueError('SBAT component verification failed')
        return
    raise ValueError('UKI lacks SBAT section')


def enrol(args):
    cert = role_certificate(args.keys, 'kernel', args.name)
    sole_signer(args.uki, cert)
    parts = sections(args.uki)
    measured = {name: parts[name] for name in
                ('.osrel', '.cmdline', '.uname', '.sbat', '.linux', '.initrd')
                if name in parts}
    with tempfile.TemporaryDirectory(dir=private(args.work)) as directory:
        folder = Path(directory)
        measure_args = []
        for name, value in measured.items():
            path = folder / name[1:]
            path.write_bytes(value)
            measure_args.append('--' + ('osrel' if name == '.osrel' else name[1:]) + '=' + str(path))
        measure_env = dict(os.environ)
        tool_path = Path(args.measure_tool).resolve()
        if len(tool_path.parents) >= 4:
            tool_root = tool_path.parents[3]
            lib_dirs = [str(p) for p in (
                tool_root / 'usr/lib/x86_64-linux-gnu/systemd',
                tool_root / 'usr/lib/x86_64-linux-gnu',
            ) if p.is_dir()]
            if lib_dirs:
                existing = measure_env.get('LD_LIBRARY_PATH')
                measure_env['LD_LIBRARY_PATH'] = os.pathsep.join(
                    lib_dirs + ([existing] if existing else []))
        output = subprocess.check_output([str(args.measure_tool), 'calculate',
                                          '--bank=sha256', *measure_args], text=True,
                                         env=measure_env)
    predicted = re.findall(r'^11:sha256=([0-9a-f]{64})$', output, re.M)
    if not predicted:
        raise ValueError('systemd-measure did not calculate PCR 11')
    # The complete PCR values must come from an independently checked boot.
    raw = Path(args.trusted_pcrs).read_bytes()
    if len(raw) != len(PCRS) * 32:
        raise ValueError('expected 256 raw bytes for PCRs 0,2,4,7,8,9,11,12')
    if raw == bytes(256):
        raise ValueError('empty boot measurements')
    if args.event_log:
        from eventlog import replay
        replay(Path(args.event_log).read_text(errors='replace').replace('\r', ''),
               raw, args.uki)
    elif not args.test_only_unverified:
        raise ValueError('measured event log is required for release enrolment')
    digest = hashlib.sha256(raw).hexdigest()
    Path(args.output).write_text('WAYBOOT01\n' + digest + '\n')
    Path(args.output).chmod(0o600)
    report = {'boot_pcr_sha256': digest, 'pcr_order': PCRS,
              'uki_sha256': hashlib.sha256(Path(args.uki).read_bytes()).hexdigest(),
              'measured_uki_sections_sha256': {
                  name: hashlib.sha256(value).hexdigest() for name, value in parts.items()
                  if name in ('.osrel', '.cmdline', '.uname', '.sbat', '.linux', '.initrd')},
              'predicted_pcr11_enter_initrd': predicted[0],
              'observed_pcr11': raw[PCRS.index(11)*32:(PCRS.index(11)+1)*32].hex(),
              'platform_required': [0, 2],
              'replayed_from_full_boot_event_log': [4, 7, 8, 9, 11, 12] if args.event_log else [],
              'test_only_unverified': args.test_only_unverified,
              'reason': 'The event log is replayed against all eight PCRs and its UKI load and section events are checked against the signed UKI. PCRs 4,7,8,9,11,12 can be derived from complete release inputs and load events; 0 and 2 depend on platform firmware. The operator must still verify firmware policy, the complete loader path, and trusted provenance of the PCR read and event log.'}
    Path(args.report).write_text(json.dumps(report, indent=2) + '\n')
    print('release boot enrolment', digest)


def revoke(args):
    cert = role_certificate(args.keys, 'kernel', args.name)
    # A revocation that leaves the generation where the revoked image has it
    # would let that image's SBAT level pass again under the next key.
    sole_signer(args.uki, cert)
    current = way_generation(sections(args.uki)['.sbat'])
    if args.generation <= current:
        raise ValueError(f'revocation must raise the SBAT generation above {current}')
    # This is a *template* for an offline authenticated dbx update. The VM test
    # applies it only to a copy of the variable store, never to host firmware.
    out = private(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    if str(args.virt_fw_vars) != 'library':
        run(args.virt_fw_vars, '-i', args.vars, '--add-dbx-cert', args.owner_guid,
            cert, '-o', out)
    else:
        # 'library' in place of the tool: Debian 13's virt-fw-vars (24.11) has no --add-dbx-cert,
        # so the same edit through the library it ships (python3-virt-firmware), the certificate
        # added to dbx of a copy of the variable store.
        from virt.firmware.varstore import autodetect
        store = autodetect.open_varstore(str(args.vars))
        if store is None:
            raise ValueError('the variable store is not one virt-firmware reads')
        variables = store.get_varlist()
        variables.add_cert('dbx', args.owner_guid, str(cert))
        store.write_varstore(str(out), variables)
    Path(args.sbat).write_text('sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim\n'
                                f'way,{args.generation},Way test release,way,{args.generation},https://example.invalid/way\n')
    print('private dbx revocation and next SBAT generation prepared')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init'); init.add_argument('out'); init.set_defaults(func=lambda a: new_keys(a.out))
    issue = sub.add_parser('issue'); issue.add_argument('keys'); issue.add_argument('name'); issue.set_defaults(func=lambda a: issue_leaf(private(a.keys), a.name))
    project = sub.add_parser('check-project-key'); project.add_argument('keys'); project.add_argument('project_key'); project.set_defaults(func=lambda a: check_project_key(a.keys, a.project_key))
    manifest = sub.add_parser('manifest-create'); manifest.add_argument('keys'); manifest.add_argument('manifest'); manifest.add_argument('artifacts', nargs='+'); manifest.set_defaults(func=make_manifest)
    check = sub.add_parser('manifest-check'); check.add_argument('keys'); check.add_argument('manifest'); check.add_argument('artifact'); check.add_argument('--name'); check.set_defaults(func=lambda a: check_manifest(a.keys, a.manifest, a.artifact, a.name))
    efi = sub.add_parser('sign-efi'); efi.add_argument('keys'); efi.add_argument('role', choices=('kernel', 'boot')); efi.add_argument('input'); efi.add_argument('output'); efi.add_argument('--manifest', required=True); efi.add_argument('--name'); efi.set_defaults(func=sign_efi)
    module = sub.add_parser('sign-module'); module.add_argument('keys'); module.add_argument('sign_file'); module.add_argument('module'); module.add_argument('--manifest', required=True); module.set_defaults(func=sign_module)
    guest = sub.add_parser('record-guest-modules'); guest.add_argument('keys'); guest.add_argument('manifest'); guest.add_argument('modules', nargs='+'); guest.set_defaults(func=record_guest_modules)
    unsign = sub.add_parser('module-unsign'); unsign.add_argument('module'); unsign.set_defaults(func=unsign_module)
    model = sub.add_parser('sign-model'); model.add_argument('keys'); model.add_argument('model'); model.add_argument('output'); model.add_argument('--work', required=True); model.add_argument('--manifest', required=True); model.set_defaults(func=sign_model)
    boot = sub.add_parser('enrol'); boot.add_argument('keys'); boot.add_argument('uki'); boot.add_argument('trusted_pcrs'); boot.add_argument('output'); boot.add_argument('report'); boot.add_argument('--work', required=True); boot.add_argument('--event-log'); boot.add_argument('--test-only-unverified', action='store_true'); boot.add_argument('--measure-tool', default=str(selected_measure_tool())); boot.add_argument('--name'); boot.set_defaults(func=enrol)
    rev = sub.add_parser('revoke'); rev.add_argument('keys'); rev.add_argument('vars'); rev.add_argument('output'); rev.add_argument('sbat'); rev.add_argument('virt_fw_vars'); rev.add_argument('--uki', required=True); rev.add_argument('--name'); rev.add_argument('--generation', type=int, required=True); rev.add_argument('--owner-guid', default='9ee20b23-c64d-4cdb-a0b1-6db8c8510aad'); rev.set_defaults(func=revoke)
    embed = sub.add_parser('embed-kernel'); embed.add_argument('uki'); embed.add_argument('kernel'); embed.set_defaults(func=embed_kernel)
    sbat = sub.add_parser('sbat-set'); sbat.add_argument('input'); sbat.add_argument('output'); sbat.add_argument('--generation', type=int, required=True); sbat.set_defaults(func=set_sbat)
    try:
        args = p.parse_args()
        args.func(args)
    except (ValueError, LookupError, OSError, subprocess.CalledProcessError) as e:
        p.exit(1, f'release: {e}\n')


if __name__ == '__main__':
    main()
