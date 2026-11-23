#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the release gate. Needs no built image, no kernel build and no guest.

A throwaway hierarchy under local/tmp/way-releasekeys signs stand-in files
(tests/way-release/fixtures.py): the roles and the approval certificate, the manifest
that is verified and parsed, one signature per file, SBAT rows and generations, the
kernel embedded in a UKI and the PE checksum it leaves, revocation, module signing,
and what the audit says of each file. The private keys are removed however it ends.
"""
import gzip
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import sys

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.dont_write_bytecode = True
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.path[:0] = [str(ROOT / 'tools/release'), str(ROOT / 'tests/way-release')]
import audit  # noqa: E402
import fixtures  # noqa: E402
import host  # noqa: E402
# tools/release/signatures.py reads zstd with compression.zstd (Python 3.14); on Debian 13's Python
# 3.13 the shared stand-in (tools/py313) is put on the path, only then.
try:
    import compression.zstd  # noqa: F401
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
import signatures  # noqa: E402
from release import sections, way_generation  # noqa: E402

work = ROOT / 'local/tmp/way-releasekeys' / ('gate-test-' + secrets.token_hex(4))
keys = work / 'keys'
gate = work / 'gate'
host.work, host.keys = work, keys
tool, command = host.tool, host.command
RELEASE = '9.9.9-way-test'
state = {}


def unsigned_uki(name, checksum=True):
    """An unsigned stand-in UKI; with `checksum` it states the right PE checksum, as a linker does."""
    data = fixtures.uki(RELEASE, fixtures.kernel(filler=b'first kernel'), b'initrd bytes' * 300)
    path = work / name
    path.write_bytes(fixtures.with_checksum(data) if checksum else data)
    return path


def sbat():
    uki = unsigned_uki('sbat.efi')
    tool('sbat-set', uki, uki, '--generation', '1')
    assert way_generation(sections(uki)['.sbat']) == 1
    # Blank rows are not components.
    blank = work / 'blank.efi'
    shutil.copyfile(uki, blank)
    host.rewrite_section(blank, b'.sbat', lambda old: old.replace(b'\n', b'\n\n', 1) + b'\n')
    assert b'\n\n' in sections(blank)['.sbat']
    tool('sbat-set', blank, blank, '--generation', '1')
    assert b'\n\n' not in sections(blank)['.sbat'] and way_generation(sections(blank)['.sbat']) == 1
    doubled = work / 'doubled.efi'
    shutil.copyfile(uki, doubled)
    host.rewrite_section(doubled, b'.sbat', lambda old: old + b'way,1,x,way,1,https://example.invalid/way\n')
    tool('sbat-set', doubled, doubled, '--generation', '2', refused='exactly once')
    raised = work / 'raised.efi'
    tool('sbat-set', uki, raised, '--generation', '2')
    tool('sbat-set', raised, work / 'lowered.efi', '--generation', '1',
         refused='SBAT generation cannot decrease')


def embed():
    """A larger kernel makes its section grow: by file blocks, then by pages."""
    plain = unsigned_uki('embed.efi')
    inner = sections(plain)['.linux']
    for extra in (0, 600, 9000):
        grown, kernel = work / 'grown.efi', work / 'grown-kernel.efi'
        shutil.copyfile(plain, grown)
        kernel.write_bytes(inner + bytes(extra))
        said = tool('embed-kernel', grown, kernel).stdout
        assert ('grew 0 file bytes' in said) == (extra == 0), said
        assert ('moved 0 bytes in memory' in said) == (extra < 9000), said
        after = sections(grown)
        assert after['.linux'] == inner + bytes(extra)
        assert all(after[name] == value for name, value in sections(plain).items() if name != '.linux')
        signatures.Layout(grown.read_bytes())


def checksum():
    """An unsigned image that was edited states no PE checksum, not the one of the old bytes."""
    plain = unsigned_uki('sum.efi')
    before = fixtures.stated_checksum(plain.read_bytes())
    assert before and before == fixtures.pe_checksum(plain.read_bytes())
    kernel = work / 'sum-kernel.efi'
    kernel.write_bytes(fixtures.kernel(filler=b'second kernel, a little longer'))
    for step, request in (('embed-kernel', ('embed-kernel', plain, kernel)),
                          ('sbat-set', ('sbat-set', plain, plain, '--generation', '1'))):
        copy = work / 'sum-step.efi'
        shutil.copyfile(plain, copy)
        tool(*(copy if part == plain else part for part in request))
        stated = fixtures.stated_checksum(copy.read_bytes())
        assert stated == 0, (f'{step} left the PE checksum of the bytes before its edit: '
                             f'{stated:#x}, the file sums to {fixtures.pe_checksum(copy.read_bytes()):#x}')


def approved_again():
    """The signed file states the right checksum and the audit finds the approved bytes under it."""
    plain = unsigned_uki('found.efi')
    kernel = work / 'found-kernel.efi'
    kernel.write_bytes(fixtures.kernel(filler=b'third kernel, longer again'))
    tool('embed-kernel', plain, kernel)
    tool('sbat-set', plain, plain, '--generation', '1')
    manifest = gate / 'found.manifest'
    tool('manifest-create', keys, manifest, plain)
    signed = work / 'found.signed.efi'
    tool('sign-efi', keys, 'kernel', plain, signed, '--manifest', manifest)
    data = signed.read_bytes()
    assert fixtures.stated_checksum(data) == fixtures.pe_checksum(data) != 0
    # The audit finds the approved bytes again under the signature.
    judged = audit.Audit(audit.Policy(keys, gate, [state['staging'][1]]), work)
    assert judged.pe('file', data) == 'gated-release', judged.refusals


def signing():
    """One signature per file, by the role's own certificate, recorded beside the manifest."""
    plain = unsigned_uki('one.efi', checksum=False)
    tool('sbat-set', plain, plain, '--generation', '1')
    manifest = gate / 'one.manifest'
    tool('manifest-create', keys, manifest, plain)
    signed = work / 'one.signed.efi'
    tool('sign-efi', keys, 'kernel', plain, signed, '--manifest', manifest)
    record = json.loads(Path(str(manifest) + '.signed').read_text())
    assert record == {'artifact': 'one.efi', 'signer': 'kernel',
                      'unsigned': host.sha256(plain), 'signed': host.sha256(signed)}
    signers = signatures.pe_signers(signed.read_bytes())
    kernel, = signatures.load_certificates(keys / 'kernel.crt')
    assert len(signers) == 1 and signatures.der(signers[0][0]) == signatures.der(kernel)
    (work / 'other-kernel.efi').write_bytes(fixtures.kernel(filler=b'another kernel'))
    tool('embed-kernel', signed, work / 'other-kernel.efi', refused='need an unsigned UKI')
    again = gate / 'again.manifest'
    tool('manifest-create', keys, again, signed)
    tool('sign-efi', keys, 'kernel', signed, work / 'twice.efi', '--manifest', again,
         refused='already carries a signature')
    data = plain.read_bytes()
    plain.write_bytes(data + b'changed')
    tool('sign-efi', keys, 'kernel', plain, work / 'changed.efi', '--manifest', manifest,
         refused='artifact hash mismatch')
    plain.write_bytes(data)
    rooted = work / 'rooted.manifest'
    shutil.copyfile(manifest, rooted)
    command('openssl', 'dgst', '-sha256', '-sign', keys / 'root.key', '-out', str(rooted) + '.sig', rooted)
    tool('sign-efi', keys, 'kernel', plain, work / 'root-approved.efi', '--manifest', rooted,
         refused='not signed by the approval role')
    # A UKI is signed only when it names its kernel release: the audit holds modules to that name.
    nameless = work / 'nameless.efi'
    nameless.write_bytes(fixtures.uki('', fixtures.kernel(filler=b'nameless'), b'initrd'))
    unnamed = gate / 'nameless.manifest'
    tool('manifest-create', keys, unnamed, nameless)
    tool('sign-efi', keys, 'kernel', nameless, work / 'nameless.signed.efi', '--manifest', unnamed,
         refused='UKI does not name its kernel release')
    assert not (work / 'nameless.signed.efi').exists() and not Path(str(unnamed) + '.signed').exists()
    for stale in (unnamed, Path(str(unnamed) + '.sig')):
        stale.unlink()
    # A subkey signs only under its own certificate.
    swapped = work / 'swapped-keys'
    shutil.copytree(keys, swapped)
    shutil.copyfile(keys / 'boot.crt', swapped / 'kernel.crt')
    tool('sign-efi', swapped, 'kernel', plain, work / 'wrong-role.efi', '--manifest', manifest,
         refused='kernel.crt does not carry the kernel role')
    state.update(plain=plain, signed=signed)


def revocation():
    """Revocation raises the generation above the image it revokes."""
    plain, signed = state['plain'], state['signed']
    variables = work / 'variables.fd'
    variables.write_bytes(b'stand-in variable store')
    # The firmware tool is not what is tested here: a stand-in that writes its output.
    stand_in = work / 'virt-fw-vars'
    stand_in.write_text('#!/bin/sh\nwhile [ $# -gt 1 ]; do shift; done\nprintf revoked > "$1"\n')
    stand_in.chmod(0o700)

    def revoke(image, generation, *more, refused=None):
        return tool('revoke', keys, variables, work / 'revoked.fd', work / 'next.sbat', stand_in,
                    '--uki', image, '--generation', generation, *more, refused=refused)

    revoke(signed, 1, refused='must raise the SBAT generation above 1')
    assert not (work / 'next.sbat').exists() and not (work / 'revoked.fd').exists()
    revoke(signed, 2)
    assert way_generation((work / 'next.sbat').read_text()) == 2
    raised = work / 'next.efi'
    tool('sbat-set', plain, raised, '--generation', '2')
    following = gate / 'next.manifest'
    tool('manifest-create', keys, following, raised)
    tool('sign-efi', keys, 'kernel', raised, work / 'next.signed.efi', '--name', 'kernel-next',
         '--manifest', following)
    revoke(work / 'next.signed.efi', 2, '--name', 'kernel-next',
           refused='must raise the SBAT generation above 2')
    revoke(work / 'next.signed.efi', 3, '--name', 'kernel-next')
    revoke(work / 'next.signed.efi', 3, refused='exactly one signature, by kernel')


def programs():
    """The audit's verdict on one PE file at a time."""
    plain, signed, staging = state['plain'], state['signed'], state['staging']
    foreign, chain = state['foreign'], state['chain']

    def judge(data, expected, **more):
        judged = audit.Audit(audit.Policy(keys, gate, [staging[1]]), work)
        verdict = judged.pe('file', data, **more)
        if expected in ('gated-release', 'unsigned'):
            assert verdict == expected and not judged.refusals, (verdict, judged.refusals)
        else:
            assert verdict == 'REFUSED' and expected in judged.refusals[0], (verdict, judged.refusals)

    def sbsign(pair, source, name, *more):
        command('sbsign', '--key', pair[0], '--cert', pair[1], *more, '--output', work / name, source)
        return (work / name).read_bytes()

    release_kernel = (keys / 'kernel.key', keys / 'kernel.crt')
    judge(signed.read_bytes(), 'gated-release')
    judge(sbsign(release_kernel, work / 'next.efi', 'unapproved.efi'),
          'kernel signature was not made by the manifest gate')
    judge(sbsign(staging, signed, 'staged.efi'), 'staging signature ships')
    judge(sbsign(staging, plain, 'staging-only.efi'), 'staging signature ships')
    judge(sbsign(foreign, signed, 'second.efi', *chain), 'signature by an unknown signer')
    judge(sbsign(foreign, plain, 'foreign.efi', *chain), 'signature by an unknown signer')
    judge(sbsign((keys / 'module.key', keys / 'module.crt'), plain, 'module-role.efi'),
          'the module role signed a PE file')
    judge(plain.read_bytes(), 'unsigned PE file')
    # Where no signature is required a file without one is counted apart; a wrong one is still refused.
    judge(plain.read_bytes(), 'unsigned', required=False)
    judge((work / 'staging-only.efi').read_bytes(), 'staging signature ships', required=False)
    judge((work / 'unapproved.efi').read_bytes(),
          'kernel signature was not made by the manifest gate', required=False)
    altered = bytearray(signed.read_bytes())
    altered[0x400] ^= 1
    judge(bytes(altered), 'signature is not valid')


def modules():
    """Module signing through the gate, and the audit's verdict on one module at a time."""
    staging, foreign = state['staging'], state['foreign']
    sign_file = fixtures.sign_file(work)
    body = fixtures.module()
    assert signatures.module_object(body) and not signatures.module_object(fixtures.module(this_module=False))
    assert not signatures.module_object(fixtures.small_object())
    module = work / 'sample.ko'
    module.write_bytes(body)
    manifest = gate / 'module.manifest'
    tool('manifest-create', keys, manifest, module)
    tool('sign-module', keys, sign_file, module, '--manifest', manifest)
    gated = module.read_bytes()
    assert signatures.module_parts(gated)[0] == body and len(signatures.module_parts(gated)[1]) == 1
    tool('sign-module', keys, sign_file, module, '--manifest', manifest, refused='artifact hash mismatch')
    again = gate / 'module-again.manifest'
    tool('manifest-create', keys, again, module)
    tool('sign-module', keys, sign_file, module, '--manifest', again, refused='already carries a signature')
    # A signer that signs with another key than the module role's is caught by the gate itself.
    other = work / 'other.ko'
    other.write_bytes(body + b'\0')
    wrong = work / 'wrong-sign-file'
    wrong.write_text(f'#!/bin/sh\nexec {sign_file} "$1" {staging[0]} {staging[1]} "$4"\n')
    wrong.chmod(0o700)
    stray = gate / 'stray.manifest'
    tool('manifest-create', keys, stray, other)
    command('python3', host.TOOL, 'sign-module', keys, wrong, other, '--manifest', stray, success=False)
    assert other.read_bytes() == body + b'\0', 'a module signed by another key replaced its input'
    Path(str(stray)).unlink()
    Path(str(stray) + '.sig').unlink()

    def signed_module(pair, data, name):
        target = work / name
        target.write_bytes(data)
        command(sign_file, 'sha256', pair[0], pair[1], target)
        return target.read_bytes()

    def judge(data, expected, tree='release'):
        judged = audit.Audit(audit.Policy(keys, gate, [staging[1]]), work)
        verdict = judged.module('file', data, tree)
        if expected in ('gated-release', 'vendor-unsigned', 'unsigned'):
            assert verdict == expected and not judged.refusals, (verdict, judged.refusals)
        else:
            assert verdict == 'REFUSED' and expected in judged.refusals[0], (verdict, judged.refusals)

    release_module = (keys / 'module.key', keys / 'module.crt')
    judge(gated, 'gated-release')
    judge(gzip.compress(gated), 'gated-release')
    judge(gated, 'gated-release', 'none')
    judge(signed_module(staging, gated, 'twice.ko'), 'more than one signature')
    judge(signed_module(foreign, body, 'foreign.ko'), 'signature by an unknown signer')
    judge(signed_module((keys / 'kernel.key', keys / 'kernel.crt'), body, 'kernel-role.ko'),
          'the kernel role signed a module')
    judge(body[:64] + bytes([body[64] ^ 1]) + gated[65:], 'signature is not valid')
    outside = signed_module(release_module, body + b'\0', 'unapproved.ko')
    staged = signed_module(staging, body, 'staged.ko')
    for tree in ('release', 'vendor', 'none'):
        judge(outside, 'module signature was not made by the manifest gate', tree)
        judge(staged, 'staging signature ships', tree)
    judge(body, 'unsigned module')
    judge(body, 'vendor-unsigned', 'vendor')
    judge(body, 'unsigned', 'none')
    # Modules a guest kernel build signed itself (release.py record-guest-modules): one valid
    # signature by the module role each; the approval role's manifest of their bodies; each
    # recorded as signed in the guest, which the audit then accepts as the gate's.
    guest_body = fixtures.module(b'way_guest')
    guest_signed = signed_module(release_module, guest_body, 'guest.ko')
    tool('record-guest-modules', keys, gate / 'guest.manifest', work / 'guest.ko')
    assert json.loads((gate / 'guest.manifest.signed').read_text())['signed-in'] == 'guest'
    judge(guest_signed, 'gated-release')
    signed_module(staging, guest_body, 'guest-staged.ko')
    tool('record-guest-modules', keys, gate / 'guest-staged.manifest', work / 'guest-staged.ko',
         refused='must carry exactly one signature, by the module role')
    (work / 'guest-plain.ko').write_bytes(guest_body)
    tool('record-guest-modules', keys, gate / 'guest-plain.manifest', work / 'guest-plain.ko',
         refused='must carry exactly one signature, by the module role')
    assert not (gate / 'guest-staged.manifest').exists() and not (gate / 'guest-plain.manifest').exists()
    tool('module-unsign', module)
    assert module.read_bytes() == body
    state.update(gated=gated, staged=staged, body=body)


def kernels():
    """A release kernel must trust the release module certificate and no staging key."""
    staging = state['staging']
    module, kernel = fixtures.der(keys / 'module.crt'), fixtures.der(keys / 'kernel.crt')
    for certificates, expected in (((module,), None), ((kernel,), 'does not carry the release module certificate'),
                                   ((module, fixtures.der(staging[1])), 'trusts a staging key for modules')):
        judged = audit.Audit(audit.Policy(keys, gate, [staging[1]]), work)
        verdict = judged.kernel_trust('kernel', fixtures.kernel(certificates), 'gated-release')
        assert (verdict == 'gated-release') if expected is None else (
            verdict == 'REFUSED' and expected in judged.refusals[0]), (expected, judged.refusals)
    tool('check-project-key', keys, staging[1])
    shutil.copyfile(keys / 'boot.key', work / 'project.key')
    tool('check-project-key', keys, work / 'project.key', refused='staging project key equals a release key')


def main():
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda received, frame: sys.exit(128 + received))
    usage = shutil.disk_usage(ROOT)
    assert usage.used * 100 <= usage.total * 85, 'drive above 85%; stopping'
    work.mkdir(mode=0o700, parents=True)
    gate.mkdir()
    cases = fixtures.Cases('way-release gate')
    try:
        cases.run('the root issues leaf subkeys, one per role', host.hierarchy)
        cases.run('only the certificate the root issued for approval approves a manifest; '
                  'the verified bytes are the parsed bytes', host.approval)
        state['staging'] = fixtures.identity(work / 'staging', 'Way host staging')
        fixtures.identity(work / 'foreign-root', 'Way host foreign root', authority=True)
        fixtures.identity(work / 'foreign-ca', 'Way host foreign authority',
                          issuer=work / 'foreign-root', authority=True)
        state['foreign'] = fixtures.identity(work / 'foreign', 'Way host foreign signer',
                                             issuer=work / 'foreign-ca')
        state['chain'] = ('--addcert', str(work / 'foreign-ca.crt'))
        cases.run('SBAT: blank rows skipped, one way row, no lower generation', sbat)
        cases.run('embed-kernel: the section grows by file blocks, then by pages', embed)
        cases.run('one signature per file, recorded beside its manifest', signing)
        cases.run('embed-kernel and sbat-set leave no stale PE checksum', checksum)
        cases.run('a UKI whose input stated a checksum: the signed file states the right one and '
                  'the audit finds the approved bytes', approved_again)
        cases.run('revoke raises the SBAT generation', revocation)
        cases.run('audit of one PE file: gate, staging, unknown, wrong role, unsigned', programs)
        cases.run('module signing through the gate; audit of one module by whose tree it is in', modules)
        cases.run('a release kernel carries the module certificate and no staging key', kernels)
    finally:
        host.retire(work)
        left = [str(path) for path in work.rglob('*') if path.is_file() and
                b'PRIVATE KEY-----' in path.read_bytes()[:65536]]
        shutil.rmtree(work)
    assert not left, f'private keys outlived the test: {left}'
    return cases.finish()


if __name__ == '__main__':
    sys.exit(main())
