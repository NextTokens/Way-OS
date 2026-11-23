#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Checks of the release tooling. They need no private key of the build.

RUNS IN A BUILDER GUEST ON DEBIAN: there this script re-runs itself whole in a builder guest
(in_builder_guest, owner decision 10); the earlier base runs it here.

A throwaway hierarchy made here exercises the gate and makes each refusal
happen on purpose. The built image is then audited from certificates alone,
as it is and after staging, unknown and unsigned files were planted in a copy.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import time
import uuid
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.dont_write_bytecode = True
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
SCRATCH = Path(os.environ.get('WL_SECUREBOOT_SCRATCH', ROOT / 'local/tmp/way-releasekeys/build'))
OUT = Path(os.environ.get('WL_SECUREBOOT_OUT', ROOT / 'local/build/way-releasekeys'))
KERNEL = Path(os.environ.get('WL_KERNEL_OUT', ROOT / 'local/build/kernel-release'))
# A guest build's output is read only when it passes the shared check (tools/kernel-guest-verify.sh;
# a host build's passes): this script reads the output directly, not through tools/kernel-out.sh.
if KERNEL.is_dir() and subprocess.run(['sh', str(ROOT / 'tools/kernel-guest-verify.sh'), '--boot', str(KERNEL)], stdout=subprocess.DEVNULL).returncode != 0:
    sys.exit(f'way-release: {KERNEL} does not pass the boot check (tools/kernel-guest-verify.sh --boot)')
TOOLS = SCRATCH / 'tools/usr/lib/python3/dist-packages'
TOOL = ROOT / 'tools/release/release.py'
AUDIT = ROOT / 'tools/release/audit.py'
ROLES = ('kernel', 'module', 'model', 'boot', 'approval')
sys.path[:0] = [str(ROOT / 'tools/release'), str(ROOT / 'image/secureboot')]
import audit  # noqa: E402
# tools/release/signatures.py reads zstd with compression.zstd (Python 3.14); on Debian 13's Python
# 3.13 the shared stand-in (tools/py313) is put on the path, only then.
try:
    import compression.zstd  # noqa: F401
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
import signatures  # noqa: E402
from disk import copy_in, copy_out  # noqa: E402
from release import sections, way_generation  # noqa: E402
import guest_step  # noqa: E402

work = ROOT / 'local/tmp/way-releasekeys' / ('host-' + secrets.token_hex(4))
keys = work / 'keys'


def retire(folder):
    """Remove every private key below a folder, however this run ends."""
    for path in folder.rglob('*'):
        if path.is_file() and not path.is_symlink():
            with path.open('rb') as stream:
                if b'PRIVATE KEY-----' in stream.read(65536):
                    path.unlink()


def command(*args, success=True, env=None):
    result = subprocess.run([str(arg) for arg in args], capture_output=True,
                            text=True, env=env)
    assert (result.returncode == 0) == success, result.stdout + result.stderr
    return result


def tool(*args, refused=None, env=None):
    """Run the release tool; with `refused`, it must fail with that reason."""
    result = command('python3', TOOL, *args, success=refused is None, env=env)
    assert refused is None or refused in result.stderr, result.stderr
    return result


def identity(prefix, name, issuer=None, authority=False):
    """A throwaway key and certificate that the release root never issued."""
    key, cert = Path(str(prefix) + '.key'), Path(str(prefix) + '.crt')
    extensions = Path(str(prefix) + '.ext')
    extensions.write_text('basicConstraints=critical,CA:' + ('TRUE' if authority else 'FALSE') + '\n')
    request = ['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-sha256',
               '-subj', '/CN=' + name, '-keyout', key]
    if issuer is None:
        command(*request, '-x509', '-days', '2', '-out', cert)
    else:
        csr = Path(str(prefix) + '.csr')
        command(*request, '-out', csr)
        command('openssl', 'x509', '-req', '-sha256', '-days', '2', '-in', csr,
                '-CA', str(issuer) + '.crt', '-CAkey', str(issuer) + '.key',
                '-set_serial', str(secrets.randbits(64)), '-extfile', extensions, '-out', cert)
        csr.unlink()
    extensions.unlink()
    return key, cert


def rewrite_section(path, name, change):
    data = bytearray(path.read_bytes())
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
    for index in range(count):
        header = pe + 24 + optional + 40 * index
        if data[header:header + 8].rstrip(b'\0') == name:
            size, _, capacity, start = struct.unpack_from('<IIII', data, header + 8)
            new = change(bytes(data[start:start + size]))
            assert len(new) <= capacity
            data[start:start + capacity] = new.ljust(capacity, b'\0')
            struct.pack_into('<I', data, header + 8, len(new))
            path.write_bytes(data)
            return
    raise AssertionError('section not found')


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def hierarchy():
    tool('init', keys)
    tool('issue', keys, 'kernel-next')
    tool('issue', keys, 'kernel-next', refused='subkey already exists')
    for role in ROLES:
        command('openssl', 'verify', '-CAfile', keys / 'root.crt', keys / (role + '.crt'))
        text = command('openssl', 'x509', '-in', keys / (role + '.crt'), '-noout', '-text').stdout
        assert 'CA:FALSE' in text and 'Digital Signature' in text
    # Kbuild's key file was the one copy of a private key outside its own file.
    assert sorted(path.name for path in keys.iterdir() if path.suffix != '.crt') == sorted(
        name + '.key' for name in (*ROLES, 'root', 'kernel-next'))


def approval():
    """A manifest is approved only by the certificate the root issued for that role."""
    artifact = work / 'artifact.bin'
    artifact.write_bytes(b'approved bytes\n')
    manifest = work / 'artifact.manifest'
    tool('manifest-create', keys, manifest, artifact)
    tool('manifest-check', keys, manifest, artifact)

    def resigned(name, key):
        copy = work / (name + '.manifest')
        shutil.copyfile(manifest, copy)
        command('openssl', 'dgst', '-sha256', '-sign', key, '-out', str(copy) + '.sig', copy)
        return copy

    def verifier(name, approval_cert):
        folder = work / name
        folder.mkdir()
        for cert in keys.glob('*.crt'):
            shutil.copyfile(cert, folder / cert.name)
        shutil.copyfile(approval_cert, folder / 'approval.crt')
        return folder

    # Another subkey's certificate under the approval file name.
    tool('manifest-check', verifier('swapped', keys / 'kernel.crt'),
         resigned('by-kernel', keys / 'kernel.key'), artifact, '--name', 'artifact.bin',
         refused='approval.crt does not carry the approval role')
    # A certificate that states the role but was not issued by the release root.
    outsider = identity(work / 'outsider', 'Way test release approval')
    tool('manifest-check', verifier('outside', outsider[1]),
         resigned('by-outsider', outsider[0]), artifact, '--name', 'artifact.bin',
         refused='approval certificate is not issued by the release root')
    # The root certifies subkeys; it does not approve artifacts.
    tool('manifest-check', keys, resigned('by-root', keys / 'root.key'), artifact,
         '--name', 'artifact.bin', refused='not signed by the approval role')
    # No list of retired approval certificates exists: a verifier trusts the one
    # approval certificate it holds, so replacing that certificate retires the old one.
    rotated = work / 'rotated'
    shutil.copytree(keys, rotated)
    (rotated / 'approval.key').unlink()
    (rotated / 'approval.crt').unlink()
    tool('issue', rotated, 'approval')
    tool('manifest-check', rotated, manifest, artifact, refused='not signed by the approval role')
    tool('manifest-create', rotated, work / 'rotated.manifest', artifact)
    tool('manifest-check', rotated, work / 'rotated.manifest', artifact, '--name', 'artifact.bin')
    tool('manifest-check', keys, work / 'rotated.manifest', artifact, '--name', 'artifact.bin',
         refused='not signed by the approval role')
    # The bytes that were approved are the bytes that are read.
    changed = work / 'changed.manifest'
    changed.write_bytes(manifest.read_bytes().replace(b'artifact.bin', b'artifact.bim'))
    shutil.copyfile(str(manifest) + '.sig', str(changed) + '.sig')
    tool('manifest-check', keys, changed, artifact, '--name', 'artifact.bim',
         refused='not signed by the approval role')
    artifact.write_bytes(b'other bytes\n')
    tool('manifest-check', keys, manifest, artifact, refused='artifact hash mismatch')
    return rotated


def model():
    sample = work / 'sample.waym'
    sample.write_bytes(b'WAYM test release model\n' * 400)
    signature = work / 'sample.waym.sig'
    manifest = work / 'model.manifest'
    tool('manifest-create', keys, manifest, sample)
    tool('sign-model', keys, sample, signature, '--work', work, '--manifest', manifest)
    assert signature.stat().st_size > 100
    raw_tr = os.environ.get('WL_TOOLROOT')
    tr_root = Path(raw_tr) if raw_tr and Path(raw_tr).is_absolute() else ROOT / (raw_tr or 'local/toolroot-debian')
    fsverity = tr_root / 'usr/bin/fsverity'
    if not fsverity.exists():
        command('sh', ROOT / 'tools/fetch-toolroot.sh')
    env = dict(os.environ, LD_LIBRARY_PATH=str(fsverity.parents[1] / 'lib/x86_64-linux-gnu'))
    external = subprocess.check_output([str(fsverity), 'digest', '--for-builtin-sig',
                                        str(sample)], text=True, env=env).split()[0]
    (work / 'verified-digest.bin').write_bytes(bytes.fromhex(external))
    command('openssl', 'smime', '-verify', '-binary', '-inform', 'DER', '-in', signature,
            '-content', work / 'verified-digest.bin', '-CAfile', keys / 'root.crt',
            '-out', work / 'verified-content')
    sample.write_bytes(sample.read_bytes() + b'altered')
    tool('sign-model', keys, sample, work / 'tampered.sig', '--work', work,
         '--manifest', manifest, refused='artifact hash mismatch')


def uki(gate):
    source = SCRATCH / 'gate/kernel.unsigned.efi'
    assert source.is_file(), 'signed test UKI is required; build the release image first'
    unsigned = work / 'unsigned.efi'
    shutil.copyfile(source, unsigned)
    tool('sbat-set', unsigned, unsigned, '--generation', '1')
    assert way_generation(sections(unsigned)['.sbat']) == 1
    # Blank rows are not components.
    blank = work / 'blank.efi'
    shutil.copyfile(unsigned, blank)
    rewrite_section(blank, b'.sbat', lambda old: old.replace(b'\n', b'\n\n', 1) + b'\n')
    assert b'\n\n' in sections(blank)['.sbat']
    tool('sbat-set', blank, blank, '--generation', '1')
    assert b'\n\n' not in sections(blank)['.sbat'] and way_generation(sections(blank)['.sbat']) == 1
    doubled = work / 'doubled.efi'
    shutil.copyfile(unsigned, doubled)
    rewrite_section(doubled, b'.sbat', lambda old: old + b'way,1,x,way,1,https://example.invalid/way\n')
    tool('sbat-set', doubled, doubled, '--generation', '2', refused='exactly once')

    # A larger kernel makes its section grow: by file blocks, then by pages.
    inner = sections(unsigned)['.linux']
    for extra in (0, 600, 9000):
        grown, kernel = work / 'grown.efi', work / 'grown-kernel.efi'
        shutil.copyfile(unsigned, grown)
        kernel.write_bytes(inner + bytes(extra))
        said = tool('embed-kernel', grown, kernel).stdout
        assert ('grew 0 file bytes' in said) == (extra == 0), said
        assert ('moved 0 bytes in memory' in said) == (extra < 9000), said
        after = sections(grown)
        assert after['.linux'] == inner + bytes(extra)
        assert all(after[name] == value for name, value in sections(unsigned).items()
                   if name != '.linux')
        signatures.Layout(grown.read_bytes())

    manifest = gate / 'uki.manifest'
    tool('manifest-create', keys, manifest, unsigned)
    signed = work / 'kernel.efi'
    tool('sign-efi', keys, 'kernel', unsigned, signed, '--manifest', manifest)
    record = json.loads(Path(str(manifest) + '.signed').read_text())
    assert record == {'artifact': 'unsigned.efi', 'signer': 'kernel',
                      'unsigned': sha256(unsigned), 'signed': sha256(signed)}
    command('sbverify', '--cert', keys / 'kernel.crt', signed)
    command('sbverify', '--cert', keys / 'boot.crt', signed, success=False)
    # One signature per file: the gate does not add a second one.
    tool('embed-kernel', signed, work / 'grown-kernel.efi', refused='need an unsigned UKI')
    again = work / 'again.manifest'
    tool('manifest-create', keys, again, signed)
    tool('sign-efi', keys, 'kernel', signed, work / 'twice.efi', '--manifest', again,
         refused='already carries a signature')
    data = unsigned.read_bytes()
    unsigned.write_bytes(data + b'changed')
    tool('sign-efi', keys, 'kernel', unsigned, work / 'changed.efi', '--manifest', manifest,
         refused='artifact hash mismatch')
    unsigned.write_bytes(data)
    corrupt = work / 'corrupt.manifest'
    shutil.copyfile(manifest, corrupt)
    Path(str(corrupt) + '.sig').write_bytes(b'corrupt')
    tool('sign-efi', keys, 'kernel', unsigned, work / 'bad-manifest.efi', '--manifest', corrupt,
         refused='not signed by the approval role')
    rooted = work / 'rooted.manifest'
    shutil.copyfile(manifest, rooted)
    command('openssl', 'dgst', '-sha256', '-sign', keys / 'root.key',
            '-out', str(rooted) + '.sig', rooted)
    tool('sign-efi', keys, 'kernel', unsigned, work / 'root-approved.efi', '--manifest', rooted,
         refused='not signed by the approval role')
    # A subkey signs only under its own certificate.
    shutil.copyfile(keys / 'boot.crt', work / 'rotated/kernel.crt')
    tool('sign-efi', work / 'rotated', 'kernel', unsigned, work / 'wrong-role.efi',
         '--manifest', manifest, refused='kernel.crt does not carry the kernel role')

    pcrs = work / 'synthetic-pcrs.bin'
    pcrs.write_bytes(bytes(range(256)))
    enrolment, report = work / 'boot.enrolment', work / 'report.json'
    tool('enrol', keys, signed, pcrs, enrolment, report, '--work', work,
         refused='measured event log is required')
    tool('enrol', keys, signed, pcrs, enrolment, report, '--work', work, '--test-only-unverified')
    assert enrolment.read_text() == 'WAYBOOT01\n' + hashlib.sha256(pcrs.read_bytes()).hexdigest() + '\n'
    data = json.loads(report.read_text())
    assert len(data['predicted_pcr11_enter_initrd']) == 64
    assert '.linux' in data['measured_uki_sections_sha256']
    pcrs.write_bytes(bytes(256))
    tool('enrol', keys, signed, pcrs, enrolment, report, '--work', work,
         '--test-only-unverified', refused='empty boot measurements')

    # Revocation raises the generation above the image it revokes.
    variables = SCRATCH / 'firmware/enrolled.fd'
    assert variables.is_file(), 'build the release image first'
    if os.environ.get('WL_IN_BUILDER_GUEST') == '1':
        # In the builder guest (on Debian this script runs there whole): Debian's virt-firmware library.
        virt_fw_vars, env = 'library', None
    else:
        # <earlier-base> the earlier base only (unit B10 removes it): the scratch's copy.
        virt_fw_vars, env = SCRATCH / 'tools/usr/bin/virt-fw-vars', {**os.environ, 'PYTHONPATH': str(TOOLS)}
        # </earlier-base>

    def revoke(image, generation, *more, refused=None):
        return tool('revoke', keys, variables, work / 'revoked.fd', work / 'next.sbat',
                    virt_fw_vars, '--uki', image,
                    '--generation', generation, *more, refused=refused, env=env)

    revoke(signed, 1, refused='must raise the SBAT generation above 1')
    revoke(signed, 2)
    assert way_generation((work / 'next.sbat').read_text()) == 2
    rotated = work / 'rotated.efi'
    tool('sbat-set', unsigned, rotated, '--generation', '2')
    assert way_generation(sections(rotated)['.sbat']) == 2
    tool('sbat-set', rotated, work / 'downgrade.efi', '--generation', '1',
         refused='SBAT generation cannot decrease')
    following = gate / 'next.manifest'
    tool('manifest-create', keys, following, rotated)
    tool('sign-efi', keys, 'kernel', rotated, work / 'next.efi', '--name', 'kernel-next',
         '--manifest', following)
    revoke(work / 'next.efi', 2, '--name', 'kernel-next',
           refused='must raise the SBAT generation above 2')
    revoke(work / 'next.efi', 3, '--name', 'kernel-next')
    revoke(work / 'next.efi', 3, refused='exactly one signature, by kernel')
    return unsigned, signed, rotated


def classification(gate, unsigned, signed, rotated):
    """The audit's verdict on one file at a time, each refusal made on purpose."""
    staging = identity(work / 'staging', 'Way host staging')
    foreign_root = work / 'foreign-root'
    identity(foreign_root, 'Way host foreign root', authority=True)
    foreign_ca = work / 'foreign-ca'
    identity(foreign_ca, 'Way host foreign authority', issuer=foreign_root, authority=True)
    foreign = identity(work / 'foreign', 'Way host foreign signer', issuer=foreign_ca)

    def judge(kind, data, expected, policy=None):
        judged = audit.Audit(policy or audit.Policy(keys, gate, [staging[1]]), work)
        verdict = getattr(judged, kind)('file', data)
        if expected == 'gated-release':
            assert verdict == expected and not judged.refusals, judged.refusals
        else:
            assert verdict == 'REFUSED' and expected in judged.refusals[0], (verdict, judged.refusals)

    def sbsign(pair, source, name, *more):
        target = work / name
        command('sbsign', '--key', pair[0], '--cert', pair[1], *more, '--output', target, source)
        return target.read_bytes()

    release_kernel = (keys / 'kernel.key', keys / 'kernel.crt')
    judge('pe', signed.read_bytes(), 'gated-release')
    # The same approved bytes, signed with the release key but not by the gate.
    time.sleep(1.1)
    judge('pe', sbsign(release_kernel, unsigned, 'direct.efi'),
          'kernel signature was not made by the manifest gate')
    judge('pe', sbsign(release_kernel, rotated, 'unapproved.efi'),
          'kernel signature was not made by the manifest gate')
    judge('pe', sbsign(staging, signed, 'staged.efi'), 'staging signature ships')
    judge('pe', sbsign(staging, unsigned, 'staging-only.efi'), 'staging signature ships')
    chain = ('--addcert', str(foreign_ca) + '.crt')
    judge('pe', sbsign(foreign, signed, 'second.efi', *chain), 'signature by an unknown signer')
    sbsign(foreign, unsigned, 'foreign.efi', *chain)
    judge('pe', (work / 'foreign.efi').read_bytes(), 'signature by an unknown signer')
    # Why the audit does not ask sbverify who signed: with two embedded
    # certificates and no root it reports success for any certificate.
    trap = subprocess.run(['sbverify', '--cert', str(keys / 'kernel.crt'), str(work / 'foreign.efi')],
                          capture_output=True).returncode == 0
    print('way-release host: sbverify accepts a foreign two-certificate chain as kernel.crt:', trap)
    judge('pe', sbsign((keys / 'module.key', keys / 'module.crt'), unsigned, 'module-role.efi'),
          'the module role signed a PE file')
    judge('pe', unsigned.read_bytes(), 'unsigned PE file')
    altered = bytearray(signed.read_bytes())
    altered[struct.unpack_from('<I', altered, 0x3c)[0] + 0x400] ^= 1
    judge('pe', bytes(altered), 'signature is not valid')
    # A certificate the root issued but the release does not list (a retired subkey).
    tool('issue', work / 'rotated', 'kernel-old')
    judge('pe', sbsign((work / 'rotated/kernel-old.key', work / 'rotated/kernel-old.crt'),
                       unsigned, 'old.efi'), 'an unlisted certificate under the release root')

    sign_file = KERNEL / 'scripts/sign-file'
    first = KERNEL / (KERNEL / 'modules.order').read_text().split()[0].removesuffix('.o')
    body = signatures.module_parts(first.with_suffix('.ko').read_bytes())[0]
    module = work / 'sample.ko'
    module.write_bytes(body)
    manifest = gate / 'module.manifest'
    tool('manifest-create', keys, manifest, module)
    tool('sign-module', keys, sign_file, module, '--manifest', manifest)
    gated = module.read_bytes()
    assert signatures.module_parts(gated) == (body, signatures.module_parts(gated)[1])
    tool('sign-module', keys, sign_file, module, '--manifest', manifest,
         refused='artifact hash mismatch')
    again = gate / 'module-again.manifest'
    tool('manifest-create', keys, again, module)
    tool('sign-module', keys, sign_file, module, '--manifest', again,
         refused='already carries a signature')

    def signed_module(pair, data, name):
        target = work / name
        target.write_bytes(data)
        command(sign_file, 'sha256', pair[0], pair[1], target)
        return target.read_bytes()

    release_module = (keys / 'module.key', keys / 'module.crt')
    judge('module', gated, 'gated-release')
    judge('module', gzip.compress(gated), 'gated-release')
    judge('module', signed_module(staging, gated, 'twice.ko'), 'more than one signature')
    judge('module', signed_module(staging, body, 'staged.ko'), 'staging signature ships')
    judge('module', signed_module(foreign, body, 'foreign.ko'), 'signature by an unknown signer')
    judge('module', signed_module(release_kernel, body, 'kernel-role.ko'),
          'the kernel role signed a module')
    judge('module', signed_module(release_module, body + b'\0', 'unapproved.ko'),
          'module signature was not made by the manifest gate')
    judge('module', body[:64] + bytes([body[64] ^ 1]) + gated[65:], 'signature is not valid')
    judge('module', body, 'unsigned module')
    judged = audit.Audit(audit.Policy(keys, gate, [staging[1]]), work)
    assert judged.module('file', body, 'vendor') == 'vendor-unsigned'
    assert judged.module('file', signed_module(staging, body, 'staged-vendor.ko'), 'vendor') == 'REFUSED'
    tool('module-unsign', module)
    assert module.read_bytes() == body

    # A release kernel must trust the release module certificate and no staging key.
    kernel = (KERNEL / 'arch/x86/boot/bzImage').read_bytes()
    judged = audit.Audit(audit.Policy(keys, gate, [staging[1]]), work)
    assert judged.kernel_trust('kernel', kernel, 'gated-release') == 'REFUSED'
    assert 'does not carry the release module certificate' in judged.refusals[0]
    judged = audit.Audit(audit.Policy(keys, gate, [SCRATCH / 'release/module.crt']), work)
    assert judged.kernel_trust('kernel', kernel, 'gated-release') == 'REFUSED'
    assert 'trusts a staging key for modules' in judged.refusals[0]

    facts = {'uid': 0, 'gid': 0, 'mode': 0o644, 'ctime': (0, 0), 'atime': (0, 0),
             'mtime': (1700000000, 0), 'crtime': (1700000000, 0)}
    for change, expected in (({}, None), ({'uid': 1000}, 'not root-owned'),
                             ({'mode': 0o664}, 'not root-owned'),
                             ({'mtime': (1700000001, 0)}, 'not from the source date'),
                             ({'ctime': (1700000500, 0)}, 'not from the source date'),
                             ({'crtime': (1700000000, 4)}, 'not from the source date')):
        judged = audit.Audit(None, work)
        verdict = judged.inode('kernel', {**facts, **change}, 1700000000)
        assert (verdict == 'deterministic') if expected is None else (
            verdict == 'REFUSED' and expected in judged.refusals[0]), (change, judged.refusals)
    return staging, foreign, chain


def cpio(members):
    archive = b''
    for name, data, mode in (*members, ('TRAILER!!!', b'', 0)):
        archive += b'070701' + b''.join(b'%08X' % value for value in (
            0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0))
        archive += name.encode() + b'\0'
        archive += bytes(-len(archive) % 4) + data
        archive += bytes(-len(archive) % 4)
    return archive


def initrd():
    """Modules are found in every archive of an initrd, compressed or not."""
    try:
        from compression import zstd  # Python 3.14 and later
    except ImportError:  # Debian 13's Python 3.13: the shared stand-in, on the path only now
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
        from compression import zstd
    early = cpio([('kernel/early.ko', b'A' * 10, 0o100644)])
    early += bytes(-len(early) % 512)
    middle = zstd.compress(cpio([('usr/lib/modules/r/main.ko.zst', b'B' * 7, 0o100644),
                                 ('usr/lib/modules/r/folder.ko', b'', 0o040755),
                                 ('usr/lib/modules/r/link.ko', b'', 0o100644),
                                 ('notes.txt', b'no', 0o100644)]))
    late = gzip.compress(cpio([('late.ko', b'C' * 3, 0o100644)]))
    found = list(audit.cpio_modules(early + middle + late))
    assert found == [('kernel/early.ko', b'A' * 10), ('usr/lib/modules/r/main.ko.zst', b'B' * 7),
                     ('late.ko', b'C' * 3)], found
    for damaged in (early + b'garbage', early + middle[:-4], early[:60]):
        try:
            list(audit.cpio_modules(damaged))
        except ValueError:
            continue
        raise AssertionError('damaged initrd was read without complaint')


def partition(raw, kind):
    with raw.open('rb') as image:
        image.seek(512)
        table, count, size = struct.unpack_from('<QII', image.read(512), 72)
        image.seek(table * 512)
        for _ in range(count):
            entry = image.read(size)
            if uuid.UUID(bytes_le=entry[:16]) == uuid.UUID(kind):
                return f'{raw}?offset={struct.unpack_from("<Q", entry, 32)[0] * 512}'
    raise AssertionError('partition not found')


def run_audit(image, public, report, *staging, success=True):
    epoch = (SCRATCH / 'builder/kernel/source-date-epoch').read_text().strip()
    return command('python3', AUDIT, image, '--keys', public, '--gate', SCRATCH / 'gate',
                   '--staging', *sorted((SCRATCH / 'keys').glob('*.crt')), *staging,
                   '--source-date-epoch', epoch,
                   '--report', report, '--preview', success=success, env={**os.environ, 'TMPDIR': str(work)})


def image(staging, foreign, chain):
    medium = OUT / 'way-release.qcow2'
    assert medium.is_file(), 'release image is required for the host signature audit'
    # Certificates only: the private keys of the build may be retired by now.
    public = work / 'release-public'
    public.mkdir()
    for cert in (SCRATCH / 'release').glob('*.crt'):
        shutil.copyfile(cert, public / cert.name)
    tool('check-project-key', public, SCRATCH / 'keys/project.crt')
    shutil.copyfile(public / 'kernel.crt', work / 'project.crt')
    tool('check-project-key', public, work / 'project.crt',
         refused='staging project key equals a release key')
    shutil.copyfile(keys / 'boot.key', work / 'project.key')
    tool('check-project-key', keys, work / 'project.key',
         refused='staging project key equals a release key')

    report = work / 'audit.tsv'
    passed = run_audit(medium, public, report)
    rows = [line.split('\t') for line in report.read_text().splitlines()]
    release = sections(SCRATCH / 'gate/kernel.signed.efi')['.uname'].decode().strip('\0\n ')

    def count(verdict, kind, tail=''):
        # FAT names compare without case: a short name is read back in capitals.
        return sum(1 for row in rows if row[0] == verdict and row[1] == kind and
                   row[2].casefold().endswith(tail.casefold()))

    assert not count('REFUSED', 'pe') and 'way-release audit: PASS' in passed.stdout
    # Owner decision 9: the signed loader and the two UKI slots, no shim, GRUB or MOK manager.
    for tail in ('/EFI/BOOT/BOOTX64.EFI', '/EFI/Linux/way.efi', '/EFI/Linux/way.efi .linux',
                 '/EFI/Linux/way-previous.efi', '/EFI/Linux/way-previous.efi .linux',
                 '/vmlinuz-' + release):
        assert count('gated-release', 'pe', tail) == 1, tail
    assert count('gated-release', 'pe') == 6 and count('vendor-only', 'pe') == 0
    assert count('deterministic', 'inode', '/vmlinuz-' + release) == 1
    assert count('clean', 'disk') == 1
    ours = [row for row in rows if row[:2] == ['gated-release', 'module']]
    in_root = [row for row in ours if ' : ' not in row[2]]
    in_uki = [row for row in ours if '/efi/linux/way.efi .initrd : ' in row[2].casefold()]
    # The UKI's initrd is read in both slots. The earlier base's (dracut) carries modules of the
    # release kernel; Debian's (initramfs-tools, the product kernel's early drivers built in)
    # carries none: then every module the audit found is in the root, gated.
    uki_initrds = [row for row in rows if row[:2] == ['read', 'initrd'] and
                   row[2].casefold().endswith(('/efi/linux/way.efi .initrd', '/efi/linux/way-previous.efi .initrd'))]
    assert len(uki_initrds) == 2, uki_initrds
    if os.environ.get('WL_INSTANCE_DIST', 'debian') == 'ubuntu':
        assert len(in_root) >= 10 and len(in_uki) >= 2, (len(in_root), len(in_uki))
    else:
        assert len(in_root) >= 10 and len(ours) == len(in_root) + len(in_uki), (len(in_root), len(in_uki), len(ours))
    assert all(f'/usr/lib/modules/{release}/' in row[2] for row in in_root)
    # No distribution kernel, so no module of one (the preview profile refuses them).
    assert count('vendor-only', 'module') == 0 and count('vendor-unsigned', 'module') == 0
    print('way-release host:', passed.stdout.strip().splitlines()[-1])

    # Plant what must never ship, in a private copy, and expect each to be named.
    raw, altered = work / 'planted.raw', work / 'planted.qcow2'
    try:
        command('python3', ROOT / 'image/reproducible.py', 'convert-raw', medium, raw)

        def sbsign(pair, source, name, *more):
            command('sbsign', '--key', pair[0], '--cert', pair[1], *more,
                    '--output', work / name, source)
            return work / name

        # The loader without its signature, and staging-signed, beside the release-signed one.
        copy_out(raw, '/EFI/BOOT/BOOTX64.EFI', work / 'plain.efi')
        command('sbattach', '--remove', work / 'plain.efi')
        copy_in(raw, sbsign(staging, work / 'plain.efi', 'loader-staged.efi'), '/EFI/BOOT/staged.efi')
        copy_in(raw, work / 'plain.efi', '/EFI/BOOT/plain.efi')
        copy_in(raw, sbsign(foreign, work / 'plain.efi', 'other.efi', *chain), '/EFI/Linux/other.efi')
        (work / 'broken.efi').write_bytes(b'not a program\n')
        copy_in(raw, work / 'broken.efi', '/EFI/BOOT/broken.efi')
        boot = partition(raw, 'bc13c2ff-59e6-4262-a352-b275fd6f7172')
        root = partition(raw, '4f68bce3-e8cd-4db1-96e7-fbcaf984b709')
        kernel = work / 'shipped-kernel.efi'
        command('debugfs', '-R', f'dump /vmlinuz-{release} {kernel}', boot)
        sbsign(staging, kernel, 'planted-kernel.efi')
        command('debugfs', '-w', '-R', f'write {work / "planted-kernel.efi"} /vmlinuz-planted', boot)
        command('debugfs', '-w', '-R', f'set_inode_field /vmlinuz-{release} uid 1000', boot)
        body = signatures.module_parts((KERNEL / (KERNEL / 'modules.order').read_text()
                                        .split()[0].removesuffix('.o')).with_suffix('.ko')
                                       .read_bytes())[0]
        (work / 'bare.ko').write_bytes(body)
        (work / 'unknown.ko').write_bytes(body)
        command(KERNEL / 'scripts/sign-file', 'sha256', foreign[0], foreign[1], work / 'unknown.ko')
        for name in ('bare.ko', 'unknown.ko'):
            command('debugfs', '-w', '-R',
                    f'write {work / name} /usr/lib/modules/{release}/kernel/{name}', root)
        command('qemu-img', 'convert', '-O', 'qcow2', raw, altered)
        raw.unlink()
        failed = run_audit(altered, public, work / 'planted.tsv', staging[1], success=False)
        assert failed.returncode == 1, failed.stderr
        refused = {(row[2].split(':', 1)[1].casefold(), row[3]) for row in
                   (line.split('\t') for line in (work / 'planted.tsv').read_text().splitlines())
                   if row[0] == 'REFUSED' and row[1] != 'disk'}
        expected = {
            '/EFI/BOOT/staged.efi': 'staging signature ships',
            '/EFI/BOOT/plain.efi': 'unsigned PE file',
            '/EFI/Linux/other.efi': 'signature by an unknown signer',
            '/EFI/BOOT/broken.efi': 'EFI program is not a PE image',
            '/vmlinuz-planted': 'staging signature ships',
            '/vmlinuz-' + release: 'kernel inode is not root-owned',
            f'/usr/lib/modules/{release}/kernel/bare.ko': 'unsigned module',
            f'/usr/lib/modules/{release}/kernel/unknown.ko': 'signature by an unknown signer',
        }
        expected = {label.casefold(): reason for label, reason in expected.items()}
        assert {label for label, _ in refused} == set(expected), sorted(refused)
        assert all(expected[label] in reason for label, reason in refused), sorted(refused)
        assert 'staging certificate remains on the disk (CN=Way host staging)' in failed.stderr
    finally:
        raw.unlink(missing_ok=True)
        altered.unlink(missing_ok=True)


def main():
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda received, frame: sys.exit(128 + received))
    usage = shutil.disk_usage(ROOT)
    assert usage.used * 100 <= usage.total * 85, 'drive above 85%; stopping'
    work.mkdir(mode=0o700)
    gate = work / 'gate'
    gate.mkdir()
    try:
        hierarchy()
        approval()
        model()
        parts = uki(gate)
        planted = classification(gate, *parts)
        initrd()
        image(*planted)
    finally:
        retire(work)
    shutil.rmtree(work)
    print('way-release host: PASS (roles, manifests and approval, one signature per file, SBAT and '
          'revocation generations, fsverity digest, enrolment, every audit refusal, image audit '
          'from certificates alone)')


IN_GUEST = r'''set -eu
mkdir -p local/tmp/way-releasekeys local/build/way-releasekeys local/build/kernel-release
cp -a "$IN/scratch" local/tmp/way-releasekeys/build
cp "$IN/way-release.qcow2" local/build/way-releasekeys/way-release.qcow2
cp -a "$IN/kernel/." local/build/kernel-release/
status=0
WL_IN_BUILDER_GUEST=1 WL_TOOLROOT=/ WL_SECUREBOOT_SCRATCH="$PWD/local/tmp/way-releasekeys/build" \
    WL_SECUREBOOT_OUT="$PWD/local/build/way-releasekeys" WL_KERNEL_OUT="$PWD/local/build/kernel-release" \
    python3 tests/way-release/host.py > "$OUT/host.log" 2>&1 || status=$?
echo "$status" > "$OUT/host.status"
'''


def in_builder_guest():
    """On Debian (owner decision 10) this whole script runs in a builder guest: its own throwaway
    hierarchy is issued there and every fixture signed there. It is given the release image, the
    release kernel output and the scratch's public material only (its certificates, the gate's
    records and files, the variable store, the source date); no private key of the build."""
    staged = ROOT / 'local/tmp/way-releasekeys' / ('host-guest-' + secrets.token_hex(4))
    try:
        public = staged / 'scratch'
        (public / 'builder/kernel').mkdir(parents=True)
        shutil.copyfile(SCRATCH / 'builder/kernel/source-date-epoch', public / 'builder/kernel/source-date-epoch')
        (public / 'firmware').mkdir()
        shutil.copyfile(SCRATCH / 'firmware/enrolled.fd', public / 'firmware/enrolled.fd')
        shutil.copytree(SCRATCH / 'gate', public / 'gate')
        for folder in ('keys', 'release'):
            (public / folder).mkdir()
            for cert in (SCRATCH / folder).glob('*.crt'):
                shutil.copyfile(cert, public / folder / cert.name)
        assert not [path for path in public.rglob('*') if path.suffix == '.key' or
                    (path.is_file() and b'PRIVATE KEY' in path.read_bytes()[:65536])], 'a private key among the public material'
        out = guest_step.run('release-host-checks', staged / 'step', IN_GUEST,
                             {'scratch': public, 'way-release.qcow2': OUT / 'way-release.qcow2', 'kernel': KERNEL},
                             scratch='24G')
        sys.stdout.write((out / 'host.log').read_text())
        return int((out / 'host.status').read_text())
    finally:
        if staged.exists():
            shutil.rmtree(staged)


if __name__ == '__main__':
    if os.environ.get('WL_INSTANCE_DIST', 'debian') == 'debian' and os.environ.get('WL_IN_BUILDER_GUEST') != '1':
        sys.exit(in_builder_guest())
    main()
