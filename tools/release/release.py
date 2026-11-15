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
import sys
import tempfile

ROLES = ('kernel', 'module', 'model', 'boot', 'approval')
PCRS = (0, 2, 4, 7, 8, 9, 11, 12)


def run(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def private(path):
    path = Path(path).resolve()
    if not path.is_relative_to(Path.cwd() / 'local/tmp/way-releasekeys'):
        raise ValueError('private material must be under local/tmp/way-releasekeys')
    return path


def issue_leaf(out, name):
    if not re.fullmatch(r'(kernel|module|model|boot|approval)(-[a-z0-9]+)?', name):
        raise ValueError('invalid subkey name')
    key, cert, csr = (out / (name + suffix) for suffix in ('.key', '.crt', '.csr'))
    if key.exists() or cert.exists():
        raise ValueError('subkey already exists')
    run('openssl', 'req', '-new', '-newkey', 'rsa:3072', '-nodes',
        '-sha256', '-subj', '/CN=Way test release ' + name,
        '-keyout', key, '-out', csr, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)
    run('openssl', 'x509', '-req', '-sha256', '-days', '7', '-in', csr,
        '-CA', out / 'root.crt', '-CAkey', out / 'root.key',
        '-set_serial', str(int.from_bytes(os.urandom(16), 'big')),
        '-out', cert, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    csr.unlink()
    run('openssl', 'verify', '-CAfile', out / 'root.crt', cert)
    key.chmod(0o600)


def new_keys(out):
    out = private(out)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    run('openssl', 'req', '-new', '-newkey', 'rsa:3072', '-nodes', '-x509',
        '-sha256', '-days', '7', '-subj', '/CN=Way test release root',
        '-keyout', out / 'root.key', '-out', out / 'root.crt',
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (out / 'root.key').chmod(0o600)
    for name in ROLES:
        issue_leaf(out, name)
    (out / 'module.pem').write_bytes((out / 'module.key').read_bytes() +
                                     (out / 'module.crt').read_bytes())
    (out / 'module.pem').chmod(0o600)
    print('created test release hierarchy in', out)


def require_role(keys, role, name=None):
    keys = private(keys)
    name = name or role
    if role not in ROLES or not re.fullmatch(re.escape(role) + r'(-[a-z0-9]+)?', name) or not (keys / (name + '.key')).is_file():
        raise ValueError('missing release signing role')
    return keys / (name + '.key'), keys / (name + '.crt')


def check_project_key(keys, project_key):
    if Path(project_key).is_symlink():
        raise ValueError('staging project key must be a regular file')
    keys, project_key = private(keys), private(project_key)
    if not project_key.is_file():
        raise ValueError('staging project key is missing')
    project_public = subprocess.check_output(
        ['openssl', 'pkey', '-in', str(project_key), '-pubout', '-outform', 'DER'])
    release_keys = sorted(keys.glob('*.key'))
    if not release_keys:
        raise ValueError('release keys are missing')
    for release_key in release_keys:
        release_public = subprocess.check_output(
            ['openssl', 'pkey', '-in', str(release_key), '-pubout', '-outform', 'DER'])
        if project_public == release_public:
            raise ValueError('staging project key equals a release key')


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def make_manifest(args):
    keys = private(args.keys)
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
    run('openssl', 'dgst', '-sha256', '-sign', keys / 'approval.key',
        '-out', str(manifest) + '.sig', manifest)


def check_manifest(keys, manifest, artifact, artifact_name=None):
    keys = private(keys)
    manifest = private(manifest)
    artifact = Path(artifact).absolute()
    if artifact.is_symlink() or not artifact.is_file():
        raise ValueError('manifest artifact must be a regular file')
    run('openssl', 'verify', '-CAfile', keys / 'root.crt',
        keys / 'approval.crt', stdout=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(dir=manifest.parent) as directory:
        public = Path(directory) / 'approval.pub'
        with public.open('wb') as output:
            run('openssl', 'x509', '-pubkey', '-noout', '-in', keys / 'approval.crt',
                stdout=output)
        run('openssl', 'dgst', '-sha256', '-verify', public, '-signature',
            str(manifest) + '.sig', manifest, stdout=subprocess.DEVNULL)
    record = json.loads(manifest.read_text())
    if record.get('format') != 'WAYRELEASE01' or not isinstance(record.get('files'), dict):
        raise ValueError('invalid release manifest')
    expected = record['files'].get(artifact_name or artifact.name)
    if expected is None or expected != file_hash(artifact):
        raise ValueError('release manifest artifact hash mismatch')


def sign_efi(args):
    key, cert = require_role(args.keys, args.role, args.name)
    if args.role not in ('kernel', 'boot'):
        raise ValueError('EFI signing needs kernel or boot role')
    source = Path(args.input).absolute()
    if source.is_symlink() or not source.is_file():
        raise ValueError('signing input must be a regular file')
    with tempfile.TemporaryDirectory(dir=private(args.manifest).parent) as folder:
        snapshot = Path(folder) / source.name
        shutil.copyfile(source, snapshot)
        check_manifest(args.keys, args.manifest, snapshot)
        run('sbsign', '--key', key, '--cert', cert, '--output', args.output, snapshot)
    run('sbverify', '--cert', cert, args.output)


def sign_module(args):
    key, cert = require_role(args.keys, 'module')
    source = Path(args.module).absolute()
    if source.is_symlink() or not source.is_file():
        raise ValueError('signing input must be a regular file')
    with tempfile.TemporaryDirectory(dir=private(args.manifest).parent) as folder:
        snapshot = Path(folder) / source.name
        shutil.copy2(source, snapshot)
        check_manifest(args.keys, args.manifest, snapshot)
        run(args.sign_file, 'sha256', key, cert, snapshot)
        os.replace(snapshot, source)
    # modinfo's signer field names the certificate issuer for a CA-issued
    # subkey; its sig_key field carries the leaf certificate's serial.
    serial = subprocess.check_output(['openssl', 'x509', '-in', str(cert),
                                      '-noout', '-serial'], text=True).strip().split('=', 1)[1]
    signed_serial = subprocess.check_output(['modinfo', '-F', 'sig_key',
                                             str(args.module)], text=True).strip().replace(':', '')
    if serial.lower() != signed_serial.lower():
        raise ValueError('module signer serial verification failed')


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
        old = bytes(data[start:start+size]).rstrip(b'\0')
        rows = list(csv.reader(io.StringIO(old.decode('utf-8'))))
        if not rows or len(rows[0]) < 2 or rows[0][0] != 'sbat':
            raise ValueError('invalid SBAT header')
        old_generation = [int(row[1]) for row in rows if len(row) >= 2 and row[0] == 'way']
        if len(old_generation) > 1 or (old_generation and args.generation < old_generation[0]):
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
        Path(args.output).write_bytes(data)
        if list(csv.reader(io.StringIO(sections(args.output)['.sbat'].decode('utf-8')))) != rows:
            raise ValueError('SBAT component verification failed')
        return
    raise ValueError('UKI lacks SBAT section')


def enrol(args):
    _, cert = require_role(args.keys, 'kernel', args.name)
    run('sbverify', '--cert', cert, args.uki, stdout=subprocess.DEVNULL)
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
        output = subprocess.check_output([str(args.measure_tool), 'calculate',
                                          '--bank=sha256', *measure_args], text=True)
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
    _, cert = require_role(args.keys, 'kernel', args.name)
    if args.generation < 2:
        raise ValueError('new SBAT generation must be at least 2')
    # This is a *template* for an offline authenticated dbx update. The VM test
    # applies it only to a copy of the variable store, never to host firmware.
    out = private(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    run(args.virt_fw_vars, '-i', args.vars, '--add-dbx-cert', args.owner_guid,
        cert, '-o', out)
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
    efi = sub.add_parser('sign-efi'); efi.add_argument('keys'); efi.add_argument('role', choices=('kernel', 'boot')); efi.add_argument('input'); efi.add_argument('output'); efi.add_argument('--manifest', required=True); efi.add_argument('--name'); efi.set_defaults(func=sign_efi)
    module = sub.add_parser('sign-module'); module.add_argument('keys'); module.add_argument('sign_file'); module.add_argument('module'); module.add_argument('--manifest', required=True); module.set_defaults(func=sign_module)
    model = sub.add_parser('sign-model'); model.add_argument('keys'); model.add_argument('model'); model.add_argument('output'); model.add_argument('--work', required=True); model.add_argument('--manifest', required=True); model.set_defaults(func=sign_model)
    boot = sub.add_parser('enrol'); boot.add_argument('keys'); boot.add_argument('uki'); boot.add_argument('trusted_pcrs'); boot.add_argument('output'); boot.add_argument('report'); boot.add_argument('--work', required=True); boot.add_argument('--event-log'); boot.add_argument('--test-only-unverified', action='store_true'); boot.add_argument('--measure-tool', default='local/toolroot/usr/lib/systemd/systemd-measure'); boot.add_argument('--name'); boot.set_defaults(func=enrol)
    rev = sub.add_parser('revoke'); rev.add_argument('keys'); rev.add_argument('vars'); rev.add_argument('output'); rev.add_argument('sbat'); rev.add_argument('virt_fw_vars'); rev.add_argument('--name'); rev.add_argument('--generation', type=int, required=True); rev.add_argument('--owner-guid', default='9ee20b23-c64d-4cdb-a0b1-6db8c8510aad'); rev.set_defaults(func=revoke)
    sbat = sub.add_parser('sbat-set'); sbat.add_argument('input'); sbat.add_argument('output'); sbat.add_argument('--generation', type=int, required=True); sbat.set_defaults(func=set_sbat)
    try:
        args = p.parse_args()
        args.func(args)
    except (ValueError, subprocess.CalledProcessError) as e:
        p.exit(1, f'release: {e}\n')


if __name__ == '__main__':
    main()
