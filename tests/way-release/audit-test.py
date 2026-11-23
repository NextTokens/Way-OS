#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the signature audit on stand-in images. Needs no built image and no guest.

Small disks made here (tests/way-release/fixtures.py) carry an EFI, a boot and a root
filesystem with release-signed, vendor-signed, unsigned and wrongly signed files. One
is what a release may ship and must pass; the other has a file planted for each thing
the audit must find: a module under a name that says nothing, in a hard-link set of an
initrd, in the initrd of a release kernel under another kernel's tree, a module and a
PE file anywhere in the root, an unsigned module in a tree that names no kernel and
in a tree of a filesystem that is no root, a partition it cannot read. The vendor anchors are held
to pins. The ext4 reader is compared with the files it was given, and the kernel that
resign-image.py swaps in is checked for the owner and times of the source date.

Hand-made filesystems, initrds and signed files that no tool would write show that no
size, count or pointer of an image bounds the work (red-team finding RT3-1 and its
kind): every such part runs under an alarm, so a walk that goes on fails the test
instead of holding it, and the audit command is run on two disks with a hostile
filesystem and must answer in time.

`--keep` leaves the two images and the public material (no private key) in the work
folder, for running another version of the audit on them.
"""
import gzip
import hashlib
import importlib.util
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

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.dont_write_bytecode = True
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.path[:0] = [str(ROOT / 'tools/release'), str(ROOT / 'tests/way-release'),
                str(ROOT / 'image/secureboot')]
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
try:
    from compression import zstd  # Python 3.14 and later
except ImportError:  # Debian 13's Python 3.13: the shared stand-in, on the path only now
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
    from compression import zstd  # noqa: E402

work = ROOT / 'local/tmp/way-releasekeys' / ('audit-test-' + secrets.token_hex(4))
keys, gate, public = work / 'keys', work / 'gate', work / 'public'
host.work, host.keys = work, keys
tool, command = host.tool, host.command
RELEASE, VENDOR, EPOCH = '9.9.9-way-test', '9.0.0-vendor', 1700000000
REG, DIR = 0o100644, 0o040755
made = {}


def sbsign(pair, data, *more):
    source, target = work / 'sbsign.in', work / 'sbsign.out'
    source.write_bytes(data)
    command('sbsign', '--key', pair[0], '--cert', pair[1], *more, '--output', target, source)
    return target.read_bytes()


def signed_module(pair, data):
    target = work / 'module.in'
    target.write_bytes(data)
    command(made['sign-file'], 'sha256', pair[0], pair[1], target)
    return target.read_bytes()


def quietly(call, *args):
    """Run a call whose child processes write progress lines, without those lines."""
    sys.stdout.flush()
    saved = os.dup(1), os.dup(2)
    null = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(null, 1)
        os.dup2(null, 2)
        return call(*args)
    finally:
        os.dup2(saved[0], 1)
        os.dup2(saved[1], 2)
        for descriptor in (*saved, null):
            os.close(descriptor)


def gated(name, role, data, prepare=None):
    """Sign bytes through the manifest gate, as tools/release/resign-image.py does."""
    unsigned, signed, manifest = (gate / (name + suffix) for suffix in
                                  ('.unsigned.efi', '.signed.efi', '.manifest'))
    unsigned.write_bytes(data)
    if prepare:
        prepare(unsigned)
    tool('manifest-create', keys, manifest, unsigned)
    tool('sign-efi', keys, role, unsigned, signed, '--manifest', manifest)
    return signed.read_bytes()


def gated_module(name, data):
    module = gate / name
    module.write_bytes(data)
    tool('manifest-create', keys, gate / (name + '.manifest'), module)
    tool('sign-module', keys, made['sign-file'], module, '--manifest', gate / (name + '.manifest'))
    return module.read_bytes()


def material():
    """The keys, the gate's signatures and the files both images are made of."""
    tool('init', keys)
    made['sign-file'] = fixtures.sign_file(work)
    staging = made['staging'] = fixtures.identity(work / 'staging', 'Way host staging')
    fixtures.identity(work / 'vendor-ca', 'Way host vendor authority', authority=True)
    vendor = made['vendor'] = fixtures.identity(work / 'vendor', 'Way host vendor signer',
                                                issuer=work / 'vendor-ca')
    vendor_module = fixtures.identity(work / 'vendor-module', 'Way host vendor modules')
    fixtures.identity(work / 'foreign-root', 'Way host foreign root', authority=True)
    foreign = made['foreign'] = fixtures.identity(work / 'foreign', 'Way host foreign signer',
                                                  issuer=work / 'foreign-root')
    fixtures.identity(work / 'unpinned-ca', 'Way host unpinned authority', authority=True)
    anchor, = signatures.load_certificates(work / 'vendor-ca.crt')
    (work / 'pins').write_text(f'{audit.fingerprint(anchor)}  {audit.subject(anchor)}\n')
    public.mkdir()
    for certificate in keys.glob('*.crt'):
        shutil.copyfile(certificate, public / certificate.name)

    body = fixtures.module()
    made['body'] = body
    made['module'] = gated_module('a.ko', body)
    made['vendor-module'] = signed_module(vendor_module, fixtures.module(b'vendor_driver'))
    made['staged-module'] = signed_module(staging, fixtures.module(b'staged'))
    made['foreign-module'] = signed_module(foreign, fixtures.module(b'foreign'))
    made['outside-module'] = signed_module((keys / 'module.key', keys / 'module.crt'),
                                           fixtures.module(b'outside'))
    made['plain-pe'] = fixtures.pe_image({'.text': b'a boot loader image that nobody signed'})
    made['vendor-pe'] = sbsign(vendor, fixtures.pe_image({'.text': b'the vendor second stage'}))
    made['shim'] = gated('boot', 'boot', fixtures.shim(fixtures.der(work / 'vendor-ca.crt')))
    kernel = fixtures.kernel((fixtures.der(keys / 'module.crt'),))
    made['staged-kernel'] = sbsign(staging, kernel)
    made['kernel'] = gated('vmlinuz', 'kernel', kernel)
    made['vendor-kernel'] = sbsign(vendor, fixtures.kernel((fixtures.der(work / 'vendor-module.crt'),),
                                                           b'the vendor kernel'))
    release_tree = f'usr/lib/modules/{RELEASE}/kernel/'
    made['initrd'] = zstd.compress(fixtures.cpio([
        ('usr', b'', DIR), (release_tree + 'a.ko', made['module'], REG),
        ('usr/bin/tool', b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x03\x00' + bytes(46), REG)]))
    # The vendor's own initrd: its unsigned modules are the vendor's whatever tree they name.
    made['vendor-initrd'] = gzip.compress(fixtures.cpio([
        (f'usr/lib/modules/{VENDOR}/kernel/v.ko', made['vendor-module'], REG),
        ('usr/lib/modules/other-1.0/x.ko', fixtures.module(b'early'), REG),
        ('kernel/early.ko', fixtures.module(b'early'), REG)]), mtime=0)

    def release_uki(name, initrd):
        def prepare(unsigned):
            (work / 'inner.efi').write_bytes(made['kernel'])
            tool('embed-kernel', unsigned, work / 'inner.efi')
            tool('sbat-set', unsigned, unsigned, '--generation', '1')
        return gated(name, 'kernel', fixtures.with_checksum(
            fixtures.uki(RELEASE, fixtures.kernel(filler=b'placeholder'), initrd)), prepare)

    made['uki'] = release_uki('kernel', made['initrd'])
    # A release UKI whose initrd carries an unsigned module under another kernel's tree.
    made['bad-uki'] = release_uki('bad', fixtures.cpio([
        ('usr/lib/modules/other-1.0/y.ko', fixtures.module(b'other'), REG)]))
    made['planted-initrd'] = zstd.compress(fixtures.cpio([
        (release_tree + 'a.ko', made['module'], REG),
        ('usr/lib/modules/other-1.0/x.ko', fixtures.module(b'other'), REG),
        # One file under two names: the module name states no data, the other carries it.
        (release_tree + 'h.ko', b'', REG, 7, 2),
        ('usr/share/notes.txt', made['staged-module'], REG, 7, 2),
        ('usr/bin/helper', zstd.compress(fixtures.module(b'helper')), REG)]))


def image(name, planted):
    """A disk a release may ship; with `planted`, the same with what it must never ship."""
    folder = work / name
    esp = {'EFI/BOOT/BOOTX64.EFI': made['shim'], 'EFI/BOOT/grubx64.efi': made['vendor-pe'],
           'EFI/Linux/way.efi': made['uki']}
    boot = {f'vmlinuz-{RELEASE}': made['staged-kernel'], f'vmlinuz-{VENDOR}': made['vendor-kernel'],
            f'initrd.img-{RELEASE}': made['initrd'], f'initrd.img-{VENDOR}': made['vendor-initrd'],
            'grub/x86_64-efi/core.efi': made['plain-pe'], 'grub/i386-pc/normal.mod': fixtures.small_object(),
            'grub/grub.cfg': b'set timeout=0\n'}
    root = {'etc/os-release': b'ID=way-test\n',
            f'usr/lib/modules/{RELEASE}/kernel/a.ko': made['module'],
            f'usr/lib/modules/{RELEASE}/kernel/b.ko.zst': zstd.compress(made['module']),
            f'usr/lib/modules/{VENDOR}/kernel/v.ko': made['vendor-module'],
            f'usr/lib/modules/{VENDOR}/kernel/staging.ko': fixtures.module(b'vendor_staging'),
            # Not modules, whatever they are called or look like.
            'usr/share/vim/tutor/tutor1.ko': 'a lesson, in Korean\n'.encode(),
            'usr/src/headers/scripts/tool.o': fixtures.module(this_module=False),
            'usr/lib/grub/i386-pc/normal.mod': fixtures.small_object(),
            'usr/share/doc/notes.gz': gzip.compress(b'notes\n' * 50, mtime=0),
            'usr/lib/firmware/blob.zst': zstd.compress(os.urandom(4096)),
            # Programs that no firmware starts from here.
            'usr/lib/shim/shimx64.efi': made['plain-pe'],
            'usr/lib/grub/grubx64.efi.signed': made['vendor-pe'],
            'opt/way/way.efi': made['uki'],
            # A module of nobody's tree, without a signature: no kernel that enforces loads it.
            'usr/src/build/driver.ko': fixtures.module(b'built_here')}
    root.update({f'usr/share/many/file-{index:04}': b'%d\n' % index for index in range(600)})
    partitions = ['esp', 'boot', 'root', 'bios']
    if planted:
        esp['EFI/Linux/bad.efi'] = made['bad-uki']
        boot[f'initrd.img-{RELEASE}'] = made['planted-initrd']
        root.update({
            'opt/hidden/driver.bin': made['staged-module'],
            'var/tmp/cache.dat': zstd.compress(made['outside-module']),
            'opt/drivers/z.ko': made['foreign-module'],
            'srv/tools/tool.efi': sbsign((keys / 'kernel.key', keys / 'kernel.crt'),
                                         fixtures.pe_image({'.text': b'signed beside the gate'})),
            'srv/unknown.efi': sbsign(made['foreign'], made['plain-pe']),
            'opt/hidden/staged.efi': sbsign(made['staging'], made['plain-pe']),
            # A module tree that names no kernel of the image: nobody's, so not the vendor's.
            'usr/lib/modules/8.8.8-nobody/kernel/n.ko': fixtures.module(b'nobody')})
        partitions += ['other', 'loose']
    files = {'esp': fixtures.fat_image(work / f'{name}.esp', esp)}
    for kind, content, size in (('boot', boot, 32), ('root', root, 48)):
        source = fixtures.tree(folder / kind, content, EPOCH)
        if planted and kind == 'root':
            # One unsigned module under two names: in the release kernel's tree and elsewhere
            # (one of the other names lies where the walk meets it before the tree's).
            for index, (tree_name, other) in enumerate((('u.ko', 'usr/alias-u'), ('w.ko', 'opt/alias-w'))):
                (source / other).parent.mkdir(parents=True, exist_ok=True)
                (source / other).write_bytes(fixtures.module(b'linked%d' % index))
                os.link(source / other, source / f'usr/lib/modules/{RELEASE}/kernel/{tree_name}')
        files[kind] = fixtures.ext4_image(work / f'{name}.{kind}', source, size * fixtures.MIB, EPOCH)
    for kind in ('bios', 'other'):
        files[kind] = work / f'{name}.{kind}'
        files[kind].write_bytes(os.urandom(fixtures.MIB))
    if planted:
        # A filesystem that is no root (no /etc) and still has a module tree.
        files['loose'] = fixtures.ext4_image(work / f'{name}.loose', fixtures.tree(folder / 'loose', {
            f'usr/lib/modules/{RELEASE}/kernel/orphan.ko': fixtures.module(b'orphan')}, EPOCH),
            16 * fixtures.MIB, EPOCH)
    # The staging kernel as the image builder leaves it, then the swap resign-image.py makes.
    guest = f'/vmlinuz-{RELEASE}'
    fixtures.set_root_owned(files['boot'], guest, EPOCH)
    (work / 'signed-kernel.efi').write_bytes(made['kernel'])
    quietly(made['resign'].replace_kernel, files['boot'], guest, work / 'signed-kernel.efi', EPOCH)
    result = fixtures.disk(work / f'{name}.qcow2', [('other' if kind == 'loose' else kind, files[kind])
                                                     for kind in partitions])
    for path in files.values():
        path.unlink()
    shutil.rmtree(folder)
    return result


def run_audit(medium, *more, vendor=(), pins=None, status=0, timeout=None):
    report = work / (medium.stem + '.tsv')
    report.unlink(missing_ok=True)
    result = subprocess.run(
        ['python3', str(ROOT / 'tools/release/audit.py'), str(medium), '--keys', str(public),
         '--gate', str(gate), '--staging', str(made['staging'][1]), '--source-date-epoch', str(EPOCH),
         '--vendor', *map(str, vendor), '--vendor-pins', str(pins or work / 'pins'),
         '--report', str(report), *more],
        capture_output=True, text=True, env={**os.environ, 'TMPDIR': str(work)}, timeout=timeout)
    assert result.returncode == status, f'audit exited {result.returncode}: {result.stderr[-1500:]}'
    rows = [line.split('\t') for line in report.read_text().splitlines()] if report.is_file() else []
    return result, rows


def verdicts(rows):
    """{(kind, path within its partition): verdict} for the files of a report."""
    return {(kind, label.split(':', 1)[1]): verdict for verdict, kind, label, _ in rows
            if kind in ('pe', 'module') and ':' in label}


def shipped():
    """Everything a release may ship is accepted, each file for the right reason."""
    result, rows = run_audit(made['clean'])
    assert 'way-release audit: PASS' in result.stdout, result.stdout
    found = verdicts(rows)
    tree, vendor = f'/usr/lib/modules/{RELEASE}/kernel/', f'/usr/lib/modules/{VENDOR}/kernel/'
    expected = {
        ('pe', '/EFI/BOOT/BOOTX64.EFI'): 'gated-release', ('pe', '/EFI/BOOT/grubx64.efi'): 'vendor-only',
        ('pe', '/EFI/Linux/way.efi'): 'gated-release', ('pe', '/EFI/Linux/way.efi .linux'): 'gated-release',
        ('pe', f'/vmlinuz-{RELEASE}'): 'gated-release', ('pe', f'/vmlinuz-{VENDOR}'): 'vendor-only',
        ('pe', '/grub/x86_64-efi/core.efi'): 'unsigned', ('pe', '/usr/lib/shim/shimx64.efi'): 'unsigned',
        ('pe', '/usr/lib/grub/grubx64.efi.signed'): 'vendor-only',
        ('pe', '/opt/way/way.efi'): 'gated-release', ('pe', '/opt/way/way.efi .linux'): 'gated-release',
        ('module', tree + 'a.ko'): 'gated-release', ('module', tree + 'b.ko.zst'): 'gated-release',
        ('module', vendor + 'v.ko'): 'vendor-only', ('module', vendor + 'staging.ko'): 'vendor-unsigned',
        ('module', '/usr/src/build/driver.ko'): 'unsigned',
        ('module', f'/initrd.img-{RELEASE} : {tree[1:]}a.ko'): 'gated-release',
        ('module', f'/EFI/Linux/way.efi .initrd : {tree[1:]}a.ko'): 'gated-release',
        ('module', f'/opt/way/way.efi .initrd : {tree[1:]}a.ko'): 'gated-release',
        ('module', f'/initrd.img-{VENDOR} : {vendor[1:]}v.ko'): 'vendor-only',
        ('module', f'/initrd.img-{VENDOR} : usr/lib/modules/other-1.0/x.ko'): 'vendor-unsigned',
        ('module', f'/initrd.img-{VENDOR} : kernel/early.ko'): 'vendor-unsigned',
    }
    # FAT names compare without case.
    fold = {(kind, label.casefold()): verdict for (kind, label), verdict in found.items()}
    wrong = {key: (fold.get((key[0], key[1].casefold())), verdict) for key, verdict in expected.items()
             if fold.get((key[0], key[1].casefold())) != verdict}
    assert not wrong, f'judged otherwise (found, expected): {wrong}'
    assert len(found) == len(expected), sorted(set(found) - set(expected))
    others = {(verdict, kind): detail for verdict, kind, label, detail in rows if kind not in ('pe', 'module')}
    assert ('deterministic', 'inode') in others and ('clean', 'disk') in others, others
    read = sorted(detail for verdict, kind, _, detail in rows if (verdict, kind) == ('read', 'partition'))
    assert len(read) == 3 and any(detail.startswith('BIOS boot code') for detail in read) and \
        any(detail.split()[0].isdigit() and int(detail.split()[0]) > 600 for detail in read), read


def preview():
    """The preview profile takes no vendor anchor, and every file a vendor signed or shipped for
    its kernel is refused there with a line that says why."""
    _, plain = run_audit(made['clean'])
    vendor = {(kind, label.split(':', 1)[1]): verdict for verdict, kind, label, _ in plain
              if verdict in ('vendor-only', 'vendor-unsigned')}
    result, rows = run_audit(made['clean'], '--preview', status=1)
    refused = {(kind, label.split(':', 1)[1]): reason for verdict, kind, label, reason in rows
               if verdict == 'REFUSED'}
    assert vendor and set(vendor) <= set(refused), (sorted(vendor), sorted(refused))
    assert not [row for row in rows if row[0] in ('vendor-only', 'vendor-unsigned')], rows
    for key, verdict in vendor.items():
        reason = refused[key]
        # Signed by the vendor: outside this project, and the profile says it has no anchor. The
        # vendor kernel's unsigned modules are held to the release rule, there being no vendor kernel.
        good = reason == 'unsigned module' if verdict == 'vendor-unsigned' else \
            reason.startswith('signature by an unknown signer') and \
            reason.endswith('; the preview profile takes no vendor anchor')
        assert good, (key, verdict, reason)
    # The release-signed shim names no anchor in the profile: it is refused itself.
    shim = ('pe', '/EFI/BOOT/BOOTX64.EFI')
    assert refused.get(shim, '').startswith('embeds a vendor certificate (a shim): the preview profile '
                                            'takes no vendor anchor'), refused
    assert set(refused) == set(vendor) | {shim}, sorted(set(refused) - set(vendor))
    assert 'way-release audit: FAIL' in result.stderr, result.stderr[-800:]
    # No vendor anchor is taken on the command line either.
    result, _ = run_audit(made['clean'], '--preview', vendor=[work / 'vendor-ca.crt'], status=2)
    assert 'the preview profile takes no vendor anchor (--vendor)' in result.stderr, result.stderr


def planted():
    """Each thing a release must never ship is found and named, and nothing else is refused."""
    result, rows = run_audit(made['planted'], status=1)
    refused = {(label.split(':', 1)[-1].casefold(), reason) for verdict, kind, label, reason in rows
               if verdict == 'REFUSED' and kind != 'disk'}
    tree = f'usr/lib/modules/{RELEASE}/kernel/'
    expected = {
        '/opt/hidden/driver.bin': 'staging signature ships',
        '/var/tmp/cache.dat': 'module signature was not made by the manifest gate',
        '/opt/drivers/z.ko': 'signature by an unknown signer',
        '/srv/tools/tool.efi': 'kernel signature was not made by the manifest gate',
        '/srv/unknown.efi': 'signature by an unknown signer',
        '/opt/hidden/staged.efi': 'staging signature ships',
        f'/{tree}u.ko': 'unsigned module', f'/{tree}w.ko': 'unsigned module',
        '/usr/lib/modules/8.8.8-nobody/kernel/n.ko': 'unsigned module',
        f'/{tree}orphan.ko': 'unsigned module',
        f'/initrd.img-{RELEASE} : usr/lib/modules/other-1.0/x.ko': 'unsigned module',
        f'/initrd.img-{RELEASE} : {tree}h.ko (data under usr/share/notes.txt)': 'staging signature ships',
        f'/initrd.img-{RELEASE} : usr/bin/helper': 'unsigned module',
        '/EFI/Linux/bad.efi .initrd : usr/lib/modules/other-1.0/y.ko': 'unsigned module',
        'p5': 'a partition the audit cannot read',
    }
    expected = {label.casefold(): reason for label, reason in expected.items()}
    labels = {label for label, _ in refused}
    assert labels == set(expected), (f'not refused: {sorted(set(expected) - labels)}; '
                                     f'refused beyond the planted: {sorted(labels - set(expected))}')
    assert all(expected[label] in reason for label, reason in refused), sorted(refused)
    assert 'staging certificate remains on the disk (CN=Way host staging)' in result.stderr


def nameless():
    """A release-signed UKI that names no kernel release is refused and is no release kernel."""
    # Signed with the release key and recorded as the gate records, by a gate that did not ask
    # for the name (today's refuses such a UKI: tests/way-release/gate-test.py).
    unsigned, manifest = gate / 'nameless.unsigned.efi', gate / 'nameless.manifest'
    unsigned.write_bytes(fixtures.uki('', made['kernel'], made['initrd']))
    tool('manifest-create', keys, manifest, unsigned)
    signed = sbsign((keys / 'kernel.key', keys / 'kernel.crt'), unsigned.read_bytes())
    Path(str(manifest) + '.signed').write_text(json.dumps({
        'artifact': unsigned.name, 'signer': 'kernel', 'unsigned': host.sha256(unsigned),
        'signed': hashlib.sha256(signed).hexdigest()}) + '\n')
    esp = fixtures.fat_image(work / 'nameless.esp', {'EFI/Linux/way.efi': signed})
    medium = fixtures.disk(work / 'nameless.qcow2', [('esp', esp)])
    esp.unlink()
    try:
        result, rows = run_audit(medium, status=1)
    finally:
        for path in (medium, unsigned, manifest, Path(str(manifest) + '.sig'), Path(str(manifest) + '.signed')):
            path.unlink()
    refused = sorted(reason for verdict, _, _, reason in rows if verdict == 'REFUSED')
    assert refused == ['UKI does not name its kernel release', 'no release-signed kernel in the image'], refused


def pins():
    """A vendor anchor counts only when it is pinned, wherever it was read from."""
    # Microsoft's four, kept for a later hardware profile; the preview profile uses none.
    assert len(audit.load_pins(audit.PINS)) == 4
    # The anchor the release-signed shim embeds, against the pins of the repository.
    result, rows = run_audit(made['clean'], pins=audit.PINS, status=1)
    refused = {label.split(':', 1)[-1].casefold(): reason for verdict, _, label, reason in rows
               if verdict == 'REFUSED'}
    assert 'embeds a vendor certificate that is not pinned' in refused.get('/efi/boot/bootx64.efi', ''), refused
    assert all('signature by an unknown signer' in refused.get(label, '') for label in
               ('/efi/boot/grubx64.efi', f'/vmlinuz-{VENDOR}'.casefold(), '/usr/lib/grub/grubx64.efi.signed')), refused
    # An anchor given on the command line.
    result, _ = run_audit(made['clean'], vendor=[work / 'unpinned-ca.crt'], status=2)
    assert 'vendor anchor is not pinned: CN=Way host unpinned authority' in result.stderr, result.stderr
    run_audit(made['clean'], vendor=[work / 'vendor-ca.crt'])
    (work / 'empty-pins').write_text('# nothing\n')
    result, _ = run_audit(made['clean'], pins=work / 'empty-pins', status=2)
    assert 'pins no vendor anchor' in result.stderr, result.stderr


def initrds():
    """The modules of an initrd by name, by content and through hard-link sets."""
    module, text = fixtures.module(), b'not a module\n'
    tree = 'usr/lib/modules/r/'

    def found(*archives):
        return list(audit.cpio_modules(b''.join(fixtures.cpio(members) for members in archives)))

    assert found([(tree + 'a.ko', module, REG)]) == [(tree + 'a.ko', module)]
    # The name that says module states no data; the data comes under another name.
    hidden = (tree + 'h.ko (data under usr/share/notes.txt)', module)
    assert found([(tree + 'h.ko', b'', REG, 7, 2), ('usr/share/notes.txt', module, REG, 7, 2)]) == [hidden]
    assert found([('usr/share/notes.txt', module, REG, 7, 2), (tree + 'h.ko', b'', REG, 7, 2)]) == [hidden]
    # Whatever the data is, it is what the module name will hold.
    assert found([(tree + 'h.ko', b'', REG, 7, 2), ('notes', text, REG, 7, 2)]) == [
        (tree + 'h.ko (data under notes)', text)]
    # Each module name of a set is given the data, under its own name: its tree decides.
    other = 'usr/lib/modules/v/b.ko'
    assert found([(tree + 'h.ko', b'', REG, 7, 3), (other, b'', REG, 7, 3), ('notes', module, REG, 7, 3)]) == [
        (tree + 'h.ko (data under notes)', module), (other + ' (data under notes)', module)]
    assert found([(tree + 'h.ko', module, REG, 7, 2), (other, b'', REG, 7, 2)]) == [
        (tree + 'h.ko', module), (f'{other} (data under {tree}h.ko)', module)]
    # A set does not reach into the next archive, and a member stating one link is alone.
    assert found([(tree + 'h.ko', b'', REG, 7, 2)], [('notes', text, REG, 7, 2)]) == []
    assert found([(tree + 'h.ko', b'', REG, 7, 1), ('notes', text, REG, 7, 1)]) == []
    assert found([(tree + 'h.ko', b'', REG, 7, 2), ('notes', text, REG, 8, 2)]) == []
    # A module by its content, plain or compressed, under any name; other objects are not.
    packed = zstd.compress(module)
    assert found([('usr/bin/helper', module, REG), ('lib/blob', packed, REG),
                  ('usr/lib/crt1.o', fixtures.module(this_module=False), REG),
                  ('boot/normal.mod', fixtures.small_object(), REG),
                  ('doc.gz', gzip.compress(text), REG), ('damaged.gz', b'\x1f\x8b\x08junk', REG),
                  ('folder.ko', b'', DIR)]) == [('usr/bin/helper', module), ('lib/blob', packed)]
    host.initrd()


def reader():
    """The ext4 reader gives every regular file, with the bytes it was made with."""
    import ext4
    files = {f'many/entry-{index:05}': hashlib.sha256(b'%d' % index).digest() * (index % 7)
             for index in range(3000)}
    files.update({'deep/' * 12 + 'file': b'deep\n', 'empty': b'', 'large': os.urandom(9 * fixtures.MIB + 123),
                  'name with spaces/and é': b'named\n', 'block': bytes(4096), 'odd': b'x' * 4097})
    source = fixtures.tree(work / 'reader', files, EPOCH)
    with (source / 'sparse').open('wb') as sparse:
        sparse.seek(3 * fixtures.MIB)
        sparse.write(b'after a hole')
        sparse.truncate(5 * fixtures.MIB)
    # Forty pieces with holes between: more extents than an inode holds, so a tree.
    with (source / 'islands').open('wb') as islands:
        for index in range(40):
            islands.seek(index * 32768)
            islands.write(hashlib.sha256(b'island %d' % index).digest() * 128)
    files['sparse'] = (source / 'sparse').read_bytes()
    files['islands'] = (source / 'islands').read_bytes()
    os.link(source / 'odd', source / 'second-name')
    os.symlink('odd', source / 'a-link')
    # The same files mapped by block pointers, as a filesystem without extents has them.
    older = fixtures.ext4_image(work / 'reader-older.ext4', source, 64 * fixtures.MIB, EPOCH,
                                ('^extent', '^64bit'))
    system = ext4.Ext4(older)
    try:
        read = {'/'.join(names): (inode, system.read(inode)) for inode, names in system.files()}
        assert not any(inode.flags & ext4.EXTENTS_FL for inode, _ in read.values())
        assert {name: data for name, (_, data) in read.items() if name in files} == \
            {name: data for name, data in files.items() if name in read}, 'contents differ (block map)'
        assert set(files) - set(read) <= {'odd'}, sorted(set(files) - set(read))
        assert system.read(read['large'][0], 5000) == files['large'][:5000]
    finally:
        system.close()
    older.unlink()
    partition = fixtures.ext4_image(work / 'reader.ext4', source, 64 * fixtures.MIB, EPOCH)
    system = ext4.Ext4(partition)
    try:
        read = {'/'.join(names): (inode, system.read(inode)) for inode, names in system.files()}
        assert struct.unpack_from('<H', read['islands'][0].block, 6)[0] >= 1, 'islands made no extent tree'
        assert system.names_of[read['odd' if 'odd' in read else 'second-name'][0].number] and \
            sorted('/'.join(names) for names in
                   system.names_of[read['odd' if 'odd' in read else 'second-name'][0].number]) == ['odd', 'second-name']
        for name in ('odd', 'second-name'):
            read.setdefault(name, read['odd' if 'odd' in read else 'second-name'])
        assert set(read) == set(files) | {'second-name'}, sorted(set(read) ^ set(files))[:8]
        assert all(read[name][1] == data for name, data in files.items()), 'contents differ'
        assert all(inode.uid == os.getuid() for inode, _ in read.values())
        assert system.read(read['large'][0], 100) == files['large'][:100]
    finally:
        system.close()
    # What it does not read is an error, never a file left out.
    damaged = bytearray(partition.read_bytes())
    struct.pack_into('<I', damaged, 1024 + 0x60, struct.unpack_from('<I', damaged, 1024 + 0x60)[0] | 0x4)
    (work / 'recover.ext4').write_bytes(damaged)
    struct.pack_into('<I', damaged, 1024 + 0x60, 0x2 | 0x40 | 0x10)
    (work / 'meta.ext4').write_bytes(damaged)
    # Read-only-compatible features change what is read too: bigalloc counts extents in
    # clusters, and a bit nobody knows may change anything. 64 KiB blocks are not read.
    plain = partition.read_bytes()
    features, = struct.unpack_from('<I', plain, 1024 + 0x64)
    for name, offset, value in (('bigalloc.ext4', 0x64, features | 0x200), ('unknown.ext4', 0x64, features | 0x80000),
                                ('blocks.ext4', 0x18, 6)):
        altered = bytearray(plain)
        struct.pack_into('<I', altered, 1024 + offset, value)
        (work / name).write_bytes(altered)
    for name, reason in (('recover.ext4', 'needs recovery'), ('meta.ext4', 'unsupported ext4 features'),
                         ('bigalloc.ext4', 'unsupported ext4 read-only features 0x200'),
                         ('unknown.ext4', 'unsupported ext4 read-only features 0x80000'),
                         ('blocks.ext4', 'ext4 block size of 64 KiB')):
        try:
            ext4.Ext4(work / name)
        except ext4.Unsupported as error:
            assert reason in str(error), error
        else:
            raise AssertionError(f'{name} was read')
    for name in ('reader.ext4', 'recover.ext4', 'meta.ext4', 'bigalloc.ext4', 'unknown.ext4', 'blocks.ext4'):
        (work / name).unlink()
    shutil.rmtree(source)


def within(seconds, call, *args):
    """The result of a call that must end by itself well inside `seconds`."""
    def late(*_):
        raise AssertionError(f'still at work after {seconds} s')
    previous = signal.signal(signal.SIGALRM, late)
    signal.alarm(seconds)
    try:
        return call(*args)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def refused(kind, reason, call, *args):
    """A call must end in time with an error of this kind that says `reason`."""
    try:
        within(20, call, *args)
    except kind as error:
        assert reason in str(error), f'{type(error).__name__}: {error}'
    else:
        raise AssertionError(f'no error; expected: {reason}')


def gives(expected, call, *args):
    """A call must end in time with this result."""
    result = within(20, call, *args)
    assert result == expected, f'{str(result)[:80]} instead of {str(expected)[:80]}'


class Parts:
    """The parts of one check, each run to its end; the check fails with all that failed."""

    def __init__(self):
        self.failed = []

    def run(self, name, check, *args):
        try:
            check(*args)
        except Exception as error:  # every part is tried, so each says what it found
            self.failed.append(name)
            print(f"way-release audit-test:      part failed: {name}: {type(error).__name__}: "
                  f"{' '.join(str(error).split())[:300]}", flush=True)

    def finish(self):
        assert not self.failed, f'{len(self.failed)} parts failed: ' + '; '.join(self.failed)


def looping(crafted):
    """A block of pointers that all lead back to itself."""
    number = crafted.block()
    crafted.image[number * crafted.size:(number + 1) * crafted.size] = \
        struct.pack('<I', number) * (crafted.size // 4)
    return number


def hostile_reader():
    """What the image says bounds no walk of the ext4 reader (red-team finding RT3-1)."""
    import ext4
    folder = work / 'hostile'
    folder.mkdir()
    block = 4096
    parts = Parts()

    def opened(crafted):
        system = ext4.Ext4(crafted.write(folder / 'crafted.ext4'))
        return system, {names[-1]: inode for inode, names in system.files()}

    # Block maps. RT3-1: a file of one byte whose third-level pointer, far past its
    # end, leads into a block of pointers to itself: a walk of 1024^3 pointers.
    crafted = fixtures.Crafted()
    loop = looping(crafted)
    first, second, third = (crafted.block(bytes([value]) * block) for value in (1, 2, 3))
    leaf = crafted.block(crafted.pointers(third))
    twice = crafted.block(crafted.pointers(leaf, leaf))
    crafted.file('past-end', 1, crafted.pointers(*[0] * 14, loop))
    crafted.file('kept', block + 5, crafted.pointers(first, second, *[0] * 10, loop, loop, loop))
    crafted.file('cycle', 8 * fixtures.MIB, crafted.pointers(*[0] * 13, loop))
    crafted.file('same-tree', 16 * fixtures.MIB, crafted.pointers(*[0] * 13, twice))
    crafted.file('same-block', 2 * block, crafted.pointers(first, first))
    system, files = opened(crafted)
    parts.run('RT3-1: the first bytes of a one-byte file with a pointer tree past its end',
              gives, b'\0', system.read, files['past-end'], 4096)
    parts.run('RT3-1: the whole of that file', gives, b'\0', system.read, files['past-end'])
    # What lies inside the file is read as before, whatever lies past it.
    parts.run('a file with pointer trees past its end keeps its bytes',
              gives, bytes([1]) * block + bytes([2]) * 5, system.read, files['kept'])
    # Inside the file's size, a map that leads back into itself or twice into one tree,
    # and a block that is two blocks of the file, are errors.
    for name, title in (('cycle', 'a block map that leads back into itself'),
                        ('same-tree', 'a block map that leads twice into one tree'),
                        ('same-block', 'one block as two blocks of a file')):
        parts.run(title, refused, ext4.Unsupported, 'ext4 block map repeats a block', system.read, files[name])
    # Time: an expired deadline stops the next read of the partition, whatever it is for.
    system.deadline = time.monotonic() - 1
    parts.run('an expired deadline stops the read of an inode',
              refused, ext4.Unsupported, 'deadline exceeded', system.inode, 2)
    parts.run('an expired deadline stops the read of a file of holes',
              refused, ext4.Unsupported, 'deadline exceeded', system.read, files['past-end'])
    system.close()

    # Extent trees. One the kernel would read, three levels deep, with an unwritten
    # extent and one past the file's end.
    crafted = fixtures.Crafted()
    data = [crafted.block(bytes([value]) * block) for value in (11, 12, 13, 14, 15, 16)]
    low = crafted.block(crafted.node(0, [crafted.extent(0, 2, data[0]),
                                         crafted.extent(2, 1, data[2], written=False)]))
    high = crafted.block(crafted.node(0, [crafted.extent(3, 2, data[3]), crafted.extent(100, 1, data[5])]))
    middle = crafted.block(crafted.node(1, [crafted.index(0, low), crafted.index(3, high)]))
    crafted.file('deep', 5 * block - 7, crafted.node(2, [crafted.index(0, middle)], 4), extents=True)
    # A tree whose nodes are each entered from every entry above: 4 * 340^3 leaves.
    wide = crafted.block(crafted.node(0, []))
    for depth in (1, 2, 3):
        wide = crafted.block(crafted.node(depth, [crafted.index(0, wide)] * 340))
    crafted.file('wide', 8 * fixtures.MIB,
                 crafted.node(4, [crafted.index(key, wide) for key in range(4)], 4), extents=True)
    shared = crafted.block(crafted.node(0, [crafted.extent(0, 1, data[0])]))
    crafted.file('same-node', 8 * fixtures.MIB,
                 crafted.node(1, [crafted.index(0, shared), crafted.index(8, shared)], 4), extents=True)
    crafted.file('unordered', 5 * block,
                 crafted.node(0, [crafted.extent(4, 1, data[0]), crafted.extent(0, 1, data[1])], 4), extents=True)
    crafted.file('overlapping', 5 * block,
                 crafted.node(0, [crafted.extent(0, 2, data[0]), crafted.extent(1, 1, data[3])], 4), extents=True)
    crafted.file('level', 5 * block, crafted.node(1, [crafted.index(0, low), crafted.index(3, middle)], 4),
                 extents=True)
    system, files = opened(crafted)
    parts.run('an extent tree of three levels, with an unwritten extent and one past the end',
              gives, bytes([11]) * block + bytes([12]) * block + bytes(block) + bytes([14]) * block +
              bytes([15]) * (block - 7), system.read, files['deep'])
    parts.run('the first bytes through that tree', gives, bytes([11]) * 100, system.read, files['deep'], 100)
    for name, title in (('wide', 'an extent tree entered again from every entry above (4 * 340^3 leaves)'),
                        ('same-node', 'an extent tree that leads twice into one node'),
                        ('unordered', 'extents out of file order'),
                        ('overlapping', 'extents that overlap'),
                        ('level', 'an extent node on the wrong level')):
        parts.run(title, refused, ext4.Unsupported, 'ext4 extent tree', system.read, files[name])
    system.close()

    # Files that share their blocks claim more than the filesystem holds.
    crafted = fixtures.Crafted()
    run = [crafted.block(b'shared') for _ in range(128)][0]
    for index in range(12):
        crafted.file(f'share-{index}', 128 * block, crafted.node(0, [crafted.extent(0, 128, run)], 4),
                     extents=True)
    system, files = opened(crafted)
    parts.run('twelve files of the same blocks, 6 MiB out of a filesystem of 1 MiB',
              refused, ext4.Unsupported, 'claim more than the filesystem can hold',
              lambda: [system.read(inode) for inode in files.values()])
    system.close()

    # A directory entry that ends where no entry fits behind it is an error of the
    # filesystem, as it is to the kernel, not a fault of the reader.
    crafted = fixtures.Crafted()
    crafted.file('entry', 0, b'')
    system = ext4.Ext4(crafted.write(folder / 'crafted.ext4', slack=4))
    parts.run('a directory entry that ends four bytes before its block does',
              refused, ext4.Unsupported, 'malformed ext4 directory entry', lambda: list(system.files()))
    system.close()

    # The superblock is held to its partition before anything is sized by it.
    for title, field, reason in (
            ('a superblock that claims more blocks than its partition has', (4, 'I', 100000),
             'larger than its partition'),
            ('a superblock with more inodes than its groups hold', (0, 'I', 64),
             'inode count does not match its groups'),
            ('a group larger than its bitmap block describes', (0x20, 'I', 8 * block + 8),
             'invalid ext4 superblock'),
            ('an inode larger than a block', (0x58, 'H', 2 * block), 'invalid ext4 superblock')):
        parts.run(title, refused, ext4.Unsupported, reason, ext4.Ext4,
                  fixtures.Crafted().write(folder / 'crafted.ext4', superblock=[field]))
    shutil.rmtree(folder)
    parts.finish()


class Counted(bytes):
    """Bytes that count what is copied out of them."""
    copied = 0

    def __getitem__(self, key):
        result = bytes.__getitem__(self, key)
        if isinstance(key, slice):
            self.copied += len(result)
        return result


def bystander(index):
    """A certificate of nobody's, in PEM: one more to carry beside a signature."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import datetime
    key = made.setdefault('bystander-key', ec.generate_private_key(ec.SECP256R1()))
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, f'Way host bystander {index}')])
    start = datetime.datetime.fromtimestamp(EPOCH, datetime.timezone.utc)
    certificate = x509.CertificateBuilder(name, name, key.public_key(), index + 1, start,
                                          start + datetime.timedelta(days=1)).sign(key, hashes.SHA256())
    return certificate.public_bytes(serialization.Encoding.PEM)


def bounded_judging():
    """Counts and sizes that a file states bound no work of the audit's own parsers."""
    module = fixtures.module()
    tree = 'usr/lib/modules/r/'
    parts = Parts()
    # An initrd member's header is hexadecimal digits and nothing else, as to the kernel.
    archive = fixtures.cpio([(tree + 'a.ko', module, REG)])
    parts.run('an initrd member is found', gives, [(tree + 'a.ko', module)],
              lambda: list(audit.cpio_modules(archive)))
    for size in (b'+%07X' % len(module), b'0x%06X' % len(module), b'%7X ' % len(module)):
        parts.run(f'an initrd member whose size is written {size.decode()!r}',
                  refused, ValueError, 'invalid initrd member',
                  lambda: list(audit.cpio_modules(archive[:54] + size + archive[62:])))

    # The compressed archives of one initrd expand to a limit together, not each.
    def together():
        saved, signatures.MAX_EXPANDED = signatures.MAX_EXPANDED, fixtures.MIB
        try:
            packed = zstd.compress(fixtures.cpio([('blob', bytes(600 * 1024), REG)]))
            assert len(list(audit.cpio_members(packed))) == 3
            refused(ValueError, 'too large', lambda: list(audit.cpio_members(packed + packed)))
        finally:
            signatures.MAX_EXPANDED = saved
    parts.run('two archives of 600 KiB each against a limit of 1 MiB for the initrd', together)
    # Thousands of small archives before a long tail: the tail is not copied for each.
    small = gzip.compress(fixtures.cpio([]), mtime=0)
    parts.run('6000 small archives before 48 MiB of padding', gives, 12000,
              lambda: sum(1 for _ in audit.cpio_members(small * 6000 + bytes(48 * fixtures.MIB))))
    # Time is asked for at every member.
    calls = []

    def check():
        calls.append(1)
        if len(calls) > 5:
            raise audit.Late('time is up')
    parts.run('time is asked for at every member of an initrd',
              lambda: refused(audit.Late, 'time is up', lambda: list(audit.cpio_modules(archive * 20, check))))

    # PE sections that all claim the same bytes are refused before any is copied.
    def sections():
        content = {'.big': os.urandom(4 * fixtures.MIB), **{f'.s{index}': b'x' for index in range(95)}}
        image = bytearray(fixtures.pe_image(content, headers=8192))
        table = 0x40 + 24 + 240
        for index in range(1, 96):
            image[table + 40 * index + 8:table + 40 * index + 24] = image[table + 8:table + 24]
        counted = Counted(image)
        refused(ValueError, 'overlapping PE sections', signatures.Layout, counted)
        assert counted.copied < len(image), f'{counted.copied} bytes copied out of a file of {len(image)}'
    parts.run('96 PE sections that each claim the same 4 MiB', sections)

    # A file carries a handful of signatures; each more is a digest and a chain to try.
    def signed_often():
        signed = made['plain-pe']
        for _ in range(16):
            signed = sbsign(made['foreign'], signed)
        assert len(signatures.pe_signers(signed)) == 16
        refused(ValueError, 'too many signatures', signatures.pe_signers, sbsign(made['foreign'], signed))
    parts.run('a PE file with 17 signatures', signed_often)
    block = b'x' + struct.pack('>BBBBB3xI', 0, 0, 2, 0, 0, 1) + signatures.MODULE_MARKER
    parts.run('a module with 16 signature blocks is taken apart', gives, (module, [b'x'] * 16),
              signatures.module_parts, module + block * 16)
    parts.run('a module with 20000 signature blocks',
              refused, ValueError, 'too many signatures', signatures.module_parts, module + block * 20000)

    # And a handful of certificates beside each signature.
    def crowded(count):
        many = work / 'many.pem'
        many.write_bytes(b''.join(bystander(index) for index in range(count)))
        signature = subprocess.check_output(
            ['openssl', 'cms', '-sign', '-binary', '-noattr', '-nosmimecap', '-outform', 'DER', '-md', 'sha256',
             '-signer', str(made['foreign'][1]), '-inkey', str(made['foreign'][0]), '-certfile', str(many)],
            input=module, stderr=subprocess.DEVNULL)
        many.unlink()
        certificate, = signatures.load_certificates(made['foreign'][1])
        if count < 64:
            assert len(signatures.SignedData(signature).certificates) == count + 1
            assert signatures.module_signer(module, signature, [certificate]) == certificate
        else:
            refused(ValueError, 'too many certificates', signatures.module_signer, module, signature, [certificate])
    parts.run('a signature that carries 64 certificates is read', crowded, 63)
    parts.run('a signature that carries 65 certificates', crowded, 64)

    # What is kept to be judged has a limit that no size in the image moves: three
    # files of holes, each of 4 MiB by its inode and of no block.
    def kept():
        crafted = fixtures.Crafted()
        for name in 'abc':
            crafted.file(f'initrd.img-{name}', 4 * fixtures.MIB, crafted.node(0, [], 4), extents=True)
        partition = crafted.write(work / 'holes.ext4')
        check = audit.reader()

        def sorted_out():
            found = {kind: [] for kind in ('kernel', 'initrd', 'module', 'elsewhere-pe', 'elsewhere-module', 'read')}
            audit.ext4_files(check, partition, check.ExpansionBudget(work), 'p1:', found, audit.Clock(), [0])
            return found
        try:
            found = sorted_out()
            assert [len(data) for _, data in found['initrd']] == [4 * fixtures.MIB] * 3 and \
                '12 MiB of them to judge' in found['read'][0][1], found['read']
            saved, audit.MAX_JUDGED = audit.MAX_JUDGED, 8 * fixtures.MIB
            try:
                refused(RuntimeError, 'together larger than the audit keeps', sorted_out)
            finally:
                audit.MAX_JUDGED = saved
        finally:
            partition.unlink()
    parts.run('three files of holes, 12 MiB by their inodes, against a limit of 8 MiB kept', kept)
    parts.run('the limits are the ones the parts above use', gives, (16, 64),
              lambda: (signatures.MAX_SIGNATURES, signatures.MAX_EMBEDDED))
    parts.finish()


def hostile_images():
    """The audit command on a disk with a hostile filesystem: an answer in time."""
    def medium(name, crafted):
        partition = crafted.write(work / f'{name}.part')
        result = fixtures.disk(work / f'{name}.qcow2', [('boot', partition)])
        partition.unlink()
        return result

    # RT3-1 itself: the pointer past the end of a one-byte file costs nothing, and the
    # audit goes on to say what the disk lacks.
    crafted = fixtures.Crafted()
    crafted.file('past-end', 1, crafted.pointers(*[0] * 14, looping(crafted)))
    started = time.monotonic()
    result, rows = run_audit(medium('past-end', crafted), status=1, timeout=120)
    assert 'no release-signed kernel in the image' in result.stderr, result.stderr
    assert any(kind == 'partition' and '1 regular files' in detail for _, kind, _, detail in rows), rows
    # A kernel whose map leads back into itself inside its size stops the audit with an error.
    crafted = fixtures.Crafted()
    crafted.file('vmlinuz-loop', 8 * fixtures.MIB, crafted.pointers(*[0] * 13, looping(crafted)))
    result, _ = run_audit(medium('loop', crafted), status=2, timeout=120)
    assert 'ERROR p1: ext4 block map repeats a block' in result.stderr, result.stderr
    assert time.monotonic() - started < 120
    # The whole audit has a deadline, and reading the disk asks it.
    result, _ = run_audit(made['clean'], '--seconds', '0', status=2, timeout=120)
    assert 'ERROR the audit exceeded its deadline' in result.stderr, result.stderr


def swapped_kernel():
    """The kernel resign-image.py swaps in is root's and carries the source date and nothing else."""
    resign = made['resign']
    source = fixtures.tree(work / 'swap', {'vmlinuz-x': made['staged-kernel'], 'other': b'kept\n'}, EPOCH)
    partition = fixtures.ext4_image(work / 'swap.ext4', source, 16 * fixtures.MIB, EPOCH)
    shutil.rmtree(source)
    fixtures.set_root_owned(partition, '/vmlinuz-x', EPOCH)
    (work / 'signed-kernel.efi').write_bytes(made['kernel'])
    try:
        resign.replace_kernel(partition, '/vmlinuz-x', work / 'signed-kernel.efi', EPOCH + 5)
    except ValueError as error:
        assert 'not root-owned at the source date' in str(error)
    else:
        raise AssertionError('a staging kernel dated otherwise was replaced')
    # Twice, at different seconds and with no source date in the environment: the same bytes.
    saved = os.environ.pop('SOURCE_DATE_EPOCH', None)
    try:
        swapped = []
        for attempt in range(2):
            copy = work / 'swap-copy.ext4'
            shutil.copyfile(partition, copy)
            quietly(resign.replace_kernel, copy, '/vmlinuz-x', work / 'signed-kernel.efi', EPOCH)
            facts = resign.inode_facts(copy, '/vmlinuz-x')
            swapped.append(copy.read_bytes())
            copy.unlink()
            time.sleep(1.1 * (1 - attempt))
    finally:
        if saved is not None:
            os.environ['SOURCE_DATE_EPOCH'] = saved
    partition.unlink()
    assert facts['uid'] == 0 and facts['gid'] == 0 and facts['mode'] == 0o644, facts
    assert all(facts[name] == (EPOCH, 0) for name in resign.TIMES), facts
    assert facts['size'] == len(made['kernel'])
    # No byte of the staging kernel's signature stays in the blocks it had.
    assert fixtures.der(made['staging'][1]) not in swapped[0], 'the staging certificate is still in the partition'
    differing = [offset for offset in range(0, len(swapped[0]), 4096)
                 if swapped[0][offset:offset + 4096] != swapped[1][offset:offset + 4096]]
    assert not differing, f'two swaps of one partition differ in the blocks at {differing[:8]}'
    judged = audit.Audit(None, work)
    assert judged.inode('kernel', facts, EPOCH) == 'deterministic', judged.refusals


def main():
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda received, frame: sys.exit(128 + received))
    usage = shutil.disk_usage(ROOT)
    assert usage.used * 100 <= usage.total * 85, 'drive above 85%; stopping'
    keep = sys.argv[1:] == ['--keep']
    work.mkdir(mode=0o700, parents=True)
    gate.mkdir()
    os.environ['TMPDIR'] = str(work)
    spec = importlib.util.spec_from_file_location('resign_image', ROOT / 'tools/release/resign-image.py')
    made['resign'] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(made['resign'])
    cases = fixtures.Cases('way-release audit-test')
    try:
        material()
        cases.run('the ext4 reader gives every regular file as it was written, or an error', reader)
        cases.run('the ext4 reader on hostile maps, trees, directories and superblocks: an answer in '
                  'time, bounded by what a file can need (RT3-1)', hostile_reader)
        cases.run('initrd: modules by name, by content, and through hard-link sets', initrds)
        cases.run('initrd archives, PE sections, signatures and kept files: no count or size of the '
                  'image bounds the work', bounded_judging)
        cases.run('the swapped-in kernel is root-owned, dated from the source date, and the same bytes '
                  'whenever the swap is made', swapped_kernel)
        made['clean'], made['planted'] = image('clean', False), image('planted', True)
        cases.run('an image a release may ship passes, each file for its reason', shipped)
        cases.run('the preview profile takes no vendor anchor and refuses every vendor-signed file and vendor kernel module, saying why',
                  preview)
        cases.run('modules and PE files anywhere in the root, hidden initrd modules, modules of a '
                  "release kernel's initrd under another tree, an unread partition: each refused", planted)
        cases.run('vendor anchors are pinned: on the command line and in the shim', pins)
        cases.run('a release UKI without a kernel release name is refused and counts as no release kernel',
                  nameless)
        cases.run('the audit command on hostile filesystems ends in time; the whole audit has a deadline',
                  hostile_images)
    finally:
        host.retire(work)
        left = [str(path) for path in work.rglob('*') if path.is_file() and
                b'PRIVATE KEY-----' in path.read_bytes()[:65536]]
        if keep and not left:
            print('way-release audit-test: images and public material kept in', work)
        else:
            shutil.rmtree(work)
    assert not left, f'private keys outlived the test: {left}'
    return cases.finish()


if __name__ == '__main__':
    sys.exit(main())
