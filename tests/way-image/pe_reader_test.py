#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: ONE reader of signed programs, and what it cannot read is refused.

A file with the program markers (an MZ header pointing to a PE signature) is parsed whole by the
release tools' reader, tools/release/signatures.py (Layout): headers, the data directories within
the optional header, the section table within the file, every section within the file and none
overlapping, the certificate table at the file's end. Its two users outside the release audit
call that same code with require_directory=False:
  - tools/preview-kernels.py (distributor_signer): what the reader cannot parse is FOREIGN
    ('unreadable');
  - the boot-packages derivation (tools/instance/payloads/boot-packages/derive.py, judge_file,
    with the reader loaded as tools/boot-packages.sh stages it: the same file): its package is
    'unexamined', never examined.
"No certificate directory" is an answer only for a file that parsed whole. Each case goes
through BOTH users: a valid program without a certificate directory (unsigned, accepted as
such), and as unreadable: zero sections, a section table running past the end, a PE header
pointing past the end of the file, overlapping sections, a certificate table past the end, and
a file cut short at each header boundary. The release audit's form (require_directory) refuses
every one of them, the valid unsigned file included, as before.
"""
import importlib.util
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'tools/release'), str(ROOT / 'tests/way-release')]
import fixtures  # noqa: E402
# tools/release/signatures.py reads zstd with compression.zstd (Python 3.14); on Debian 13's Python
# 3.13 the shared stand-in (tools/py313) is put on the path, only then.
try:
    import compression.zstd  # noqa: F401
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
import signatures  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def offsets(data):
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    optional = pe + 24
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    magic = struct.unpack_from('<H', data, optional)[0]
    directories = optional + (112 if magic == 0x20b else 96)
    return pe, optional, directories, optional + optional_size


def patched(data, at, form, value):
    data = bytearray(data)
    struct.pack_into(form, data, at, value)
    return bytes(data)


def cases(work):
    """{name: bytes}: the valid unsigned program first, then each unreadable one."""
    plain = fixtures.pe_image({'.text': b'loader code', '.data': b'loader data'})
    pe, optional, directories, table = offsets(plain)
    found = {'valid, no certificate directory': patched(plain, directories - 4, '<I', 4)}
    # The reviewer's file: 512 bytes, the two markers, the 64-bit magic, zero sections, no
    # certificate directory.
    zero = bytearray(512)
    zero[:2] = b'MZ'
    struct.pack_into('<I', zero, 0x3c, 0x40)
    zero[0x40:0x44] = b'PE\0\0'
    struct.pack_into('<HH', zero, 0x44, 0x8664, 0)
    struct.pack_into('<H', zero, 0x54, 0xf0)
    struct.pack_into('<H', zero, 0x58, 0x20b)
    found['zero sections, no certificate directory'] = bytes(zero)
    found['a section table running past the end'] = patched(plain, pe + 6, '<H', 96)
    found['a PE header pointing past the end'] = patched(plain[:len(plain) - 4] + b'PE\0\0', 0x3c, '<I',
                                                         len(plain) - 4)
    second = table + 40
    first_start = struct.unpack_from('<I', plain, table + 20)[0]
    found['overlapping sections'] = patched(plain, second + 20, '<I', first_start)
    key, cert = fixtures.identity(work / 'reader-key', 'Way reader fixture key')
    source, target = work / 'in.efi', work / 'out.efi'
    source.write_bytes(plain)
    subprocess.run(['sbsign', '--key', str(key), '--cert', str(cert), '--output', str(target), str(source)],
                   check=True, capture_output=True)
    signed = target.read_bytes()
    found['a certificate table past the end'] = signed[:-16]
    for label, end in (('after the PE signature', pe + 4), ('after the file header', pe + 24),
                       ('after the optional header magic', optional + 2),
                       ('inside the data directories', directories + 8),
                       ('after the optional header', table), ('inside the section table', table + 20)):
        found[f'cut short {label}'] = plain[:end]
    return signed, found


def section_cases(work):
    """Two valid programs without a certificate directory whose sections decide what they are:
    {name: (bytes, what the image check refuses, what the derivation finds)}."""
    uki = fixtures.pe_image({'.text': b'stub', '.linux': fixtures.kernel(), '.uname': b'9.9.9-other'})
    key, cert = fixtures.identity(work / 'vendor-fixture', 'Way reader vendor fixture')
    shim = fixtures.shim(fixtures.der(cert))
    found = {}
    for name, data, refused, finding in (('an unsigned unified kernel image', uki, 'FOREIGN uki', 'kernel'),
                                         ('an unsigned shim-shaped program', shim, 'FOREIGN shim', 'shim')):
        _, _, directories, _ = offsets(data)
        found[name] = (patched(data, directories - 4, '<I', 4), refused, finding)
    return found


def main():
    work = ROOT / 'local/tmp' / ('pe-reader-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    failures = 0
    try:
        kernels = load('preview_kernels', ROOT / 'tools/preview-kernels.py')
        derive = load('derive', ROOT / 'tools/instance/payloads/boot-packages/derive.py')
        # The derivation loads the reader from beside itself; tools/boot-packages.sh stages the
        # tracked file there, byte for byte (cmp), so the tracked module is the one it runs.
        derive.SIGNATURES = signatures
        stage = (ROOT / 'tools/boot-packages.sh').read_text()
        staged = 'cp -- tools/release/signatures.py "$stage/boot-packages/signatures.py"' in stage and \
            'cmp -s tools/release/signatures.py' in stage
        signed, found = cases(work)
        signers = kernels.load_signers()

        def result(label, good, detail):
            nonlocal failures
            failures += not good
            print(f"pe-reader test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

        result('the derivation is staged with the tracked reader, compared byte for byte', staged, 'stage step')
        for name, data in found.items():
            valid = name.startswith('valid')
            assert signatures.pe_image(data), f'{name}: the fixture has no program markers'
            who, unreadable = kernels.distributor_signer(data, signers)
            rows = []
            judged = derive.judge_file(work, 'fixture', '1', 'usr/lib/fixture/loader.efi', data[:65536],
                                       lambda data=data: data, rows, [], {})
            examined = not any(item.startswith('unexamined') for item in judged)
            try:
                signatures.Layout(data)
                audit = 'accepted'
            except ValueError as error:
                audit = f'refused ({error})'
            if valid:
                result(f'{name}: the image check reads it as unsigned', who is None and unreadable is None,
                       (who, unreadable))
                result(f'{name}: the derivation examines it, unsigned', examined and rows and
                       rows[-1][3] == 'unsigned', (judged, rows))
            else:
                result(f'{name}: FOREIGN to the image check', bool(unreadable) and who is None, (who, unreadable))
                result(f'{name}: unexamined by the derivation', not examined and rows and
                       rows[-1][3].startswith('unreadable'), (judged, rows))
            result(f'{name}: the release audit\'s form refuses it', audit.startswith('refused'), audit)
        # Every decision on a program's sections reads them through the one unsigned-mode layout: a
        # kernel in .linux and a vendor certificate in .vendor_cert of an unsigned program are seen
        # by both users.
        for name, (data, refused, finding) in section_cases(work).items():
            assert signatures.Layout(data, require_directory=False).directory is False, name
            check = kernels.Check('7.3.4-way+', 'grub', None)
            check.program('p3:/opt/unknown.efi', data, False, False)
            rows = [f'{verdict} {kind}' for verdict, kind, _, _ in check.rows]
            result(f'{name}: refused by the image check ({refused})', refused in rows, rows)
            judged = derive.judge_file(work, 'fixture', '1', 'usr/lib/fixture/loader.efi', data[:65536],
                                       lambda data=data: data, [], [], {})
            result(f'{name}: the derivation finds a {finding}', finding in judged, judged)
        # A well-formed signed program still reads, through both users.
        who, unreadable = kernels.distributor_signer(signed, signers)
        rows = []
        judged = derive.judge_file(work, 'fixture', '1', 'usr/lib/fixture/loader.efi', signed[:65536],
                                   lambda: signed, rows, [], {})
        result('a well-formed signed program reads through both', unreadable is None and who is None and
               not judged and rows and rows[-1][3].startswith('signed (1 signature)'), (unreadable, judged, rows))
    finally:
        shutil.rmtree(work)
    print('pe-reader test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
