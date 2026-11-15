#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline release signing fixture. All private keys stay in a caller-owned directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROLES = ('kernel', 'module', 'model', 'boot')
PCRS = (0, 2, 4, 7, 8, 9, 11, 12)


def run(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def private(path):
    path = Path(path).resolve()
    if not path.is_relative_to(Path.cwd() / 'local/tmp/way-releasekeys'):
        raise ValueError('private material must be under local/tmp/way-releasekeys')
    return path


def issue_leaf(out, name):
    if not re.fullmatch(r'(kernel|module|model|boot)(-[a-z0-9]+)?', name):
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


def sign_efi(args):
    key, cert = require_role(args.keys, args.role, args.name)
    if args.role not in ('kernel', 'boot'):
        raise ValueError('EFI signing needs kernel or boot role')
    run('sbsign', '--key', key, '--cert', cert, '--output', args.output, args.input)
    run('sbverify', '--cert', cert, args.output)


def sign_module(args):
    key, cert = require_role(args.keys, 'module')
    run(args.sign_file, 'sha256', key, cert, args.module)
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
    formatted = private(args.work) / 'model-digest.bin'
    formatted.write_bytes(verity_digest(Path(args.model).read_bytes()))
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
              'offline_unknown': [0, 2, 4, 7, 8, 9, 12],
              'reason': 'firmware, Secure Boot policy, shim, GRUB and load events depend on the boot path; PCR 11 can gain later phase measurements'}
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
                                f'way,1,Way test release,way,{args.generation},https://example.invalid/way\n')
    print('private dbx revocation and next SBAT generation prepared')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init'); init.add_argument('out'); init.set_defaults(func=lambda a: new_keys(a.out))
    issue = sub.add_parser('issue'); issue.add_argument('keys'); issue.add_argument('name'); issue.set_defaults(func=lambda a: issue_leaf(private(a.keys), a.name))
    efi = sub.add_parser('sign-efi'); efi.add_argument('keys'); efi.add_argument('role', choices=('kernel', 'boot')); efi.add_argument('input'); efi.add_argument('output'); efi.add_argument('--name'); efi.set_defaults(func=sign_efi)
    module = sub.add_parser('sign-module'); module.add_argument('keys'); module.add_argument('sign_file'); module.add_argument('module'); module.set_defaults(func=sign_module)
    model = sub.add_parser('sign-model'); model.add_argument('keys'); model.add_argument('model'); model.add_argument('output'); model.add_argument('--work', required=True); model.set_defaults(func=sign_model)
    boot = sub.add_parser('enrol'); boot.add_argument('keys'); boot.add_argument('uki'); boot.add_argument('trusted_pcrs'); boot.add_argument('output'); boot.add_argument('report'); boot.add_argument('--work', required=True); boot.add_argument('--measure-tool', default='local/toolroot/usr/lib/systemd/systemd-measure'); boot.add_argument('--name'); boot.set_defaults(func=enrol)
    rev = sub.add_parser('revoke'); rev.add_argument('keys'); rev.add_argument('vars'); rev.add_argument('output'); rev.add_argument('sbat'); rev.add_argument('virt_fw_vars'); rev.add_argument('--name'); rev.add_argument('--generation', type=int, required=True); rev.add_argument('--owner-guid', default='9ee20b23-c64d-4cdb-a0b1-6db8c8510aad'); rev.set_defaults(func=revoke)
    try:
        args = p.parse_args()
        args.func(args)
    except (ValueError, subprocess.CalledProcessError) as e:
        p.exit(1, f'release: {e}\n')


if __name__ == '__main__':
    main()
