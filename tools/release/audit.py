#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit every signature a release image ships.

Every PE file on the EFI partition, every vmlinuz-*, and every kernel module
under /usr/lib/modules and inside every initrd (the UKI's included) must be
  gated-release  one signature, by a release subkey of the right role, whose
                 signed bytes the manifest gate recorded and whose unsigned
                 bytes an approved manifest names; or
  vendor-only    every signature verifies under a vendor anchor.
Anything else is refused: unsigned, signed by a staging key, by a release key
outside the gate or by an unknown key, or carrying an extra signature. The one
exception is counted apart as vendor-unsigned: a module with no signature at
all in the module tree of a kernel that is not a release kernel, as the
distribution ships its staging drivers. No staging certificate may remain
anywhere on the disk, free space included.

The image is read through the bounded readers of tests/way-reprobuild/check.py:
no guest name becomes a host path and nothing is mounted.
"""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import release  # noqa: E402
import signatures  # noqa: E402

MAX_MODULE = 256 * 1024 ** 2
# Reading several thousand modules takes about a minute alone, more beside other guests.
READ_SECONDS = 900
MODULE_NAME = re.compile(r'\.ko(\.(zst|xz|gz|lz4))?$')
PE_ROLE = re.compile(r'(kernel|boot)(-[a-z0-9]+)?')
MODULE_ROLE = re.compile(r'module(-[a-z0-9]+)?')
MODULE_TREE = re.compile(r'(?:^|/)lib/modules/([^/]+)/')
CPIO = (b'070701', b'070702')
NONZERO = re.compile(rb'[^\0]')


def reader():
    """The bounded image readers, shared with the build-path scan."""
    spec = importlib.util.spec_from_file_location(
        'way_reprobuild_check', ROOT / 'tests/way-reprobuild/check.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def subject(certificate):
    return certificate.subject.rfc4514_string()


class Policy:
    """Who may have signed what: release subkeys, the gate's records, staging and vendor anchors."""

    def __init__(self, keys, gate, staging, vendor=()):
        keys = Path(keys)
        self.root, = signatures.load_certificates(keys / 'root.crt')
        self.release = {}
        for path in sorted(keys.glob('*.crt')):
            if path.name != 'root.crt':
                release.role_certificate(keys, path.stem.split('-')[0], path.stem)
                self.release[path.stem], = signatures.load_certificates(path)
        self.staging = [certificate for path in staging
                        for certificate in signatures.load_certificates(path)]
        if not self.staging:
            raise ValueError('the audit needs the staging certificates to look for')
        ours = {signatures.der(certificate) for certificate in (self.root, *self.release.values())}
        if any(signatures.der(certificate) in ours for certificate in self.staging):
            raise ValueError('a release certificate is listed as a staging certificate')
        self.pe_vendor = [certificate for path in vendor
                          for certificate in signatures.load_certificates(path)]
        self.module_vendor = []
        # Signed bytes the gate produced: hash -> (signer name, hash of the approved input).
        self.ledger = {}
        for manifest in sorted(Path(gate).glob('*.manifest')):
            files = release.approved_manifest(keys, manifest)
            record = Path(str(manifest) + '.signed')
            if not record.is_file():
                continue
            for line in record.read_text().splitlines():
                entry = json.loads(line)
                if files.get(entry['artifact']) != entry['unsigned']:
                    raise ValueError('signing record disagrees with its manifest: ' + manifest.name)
                self.ledger[entry['signed']] = (entry['signer'], entry['unsigned'])
        if not self.ledger:
            raise ValueError('no gate signing record found')

    def attribute(self, certificate, pool, vendor):
        """('release', name), ('staging', who), ('vendor', anchor) or ('unknown', who)."""
        blob = signatures.der(certificate)
        for name, leaf in self.release.items():
            if signatures.der(leaf) == blob:
                return 'release', name
        anchor = signatures.anchor_of(certificate, pool, self.staging)
        if anchor is not None:
            return 'staging', subject(anchor)
        if signatures.anchor_of(certificate, pool, [self.root]) is not None:
            return 'unknown', 'an unlisted certificate under the release root'
        anchor = signatures.anchor_of(certificate, pool, vendor)
        if anchor is not None:
            return 'vendor', subject(anchor)
        return 'unknown', subject(certificate)


class Audit:
    def __init__(self, policy, scratch):
        self.policy = policy
        self.scratch = Path(scratch)
        self.rows = []
        self.refusals = []

    def accept(self, verdict, kind, label, detail):
        self.rows.append((verdict, kind, label, detail))
        return verdict

    def refuse(self, kind, label, reason):
        self.rows.append(('REFUSED', kind, label, reason))
        self.refusals.append(f'{label}: {reason}')
        return 'REFUSED'

    def gated(self, kind, label, data, name, unsigned):
        record = self.policy.ledger.get(hashlib.sha256(data).hexdigest())
        if record is None or record[0] != name:
            return self.refuse(kind, label, f'{name} signature was not made by the manifest gate')
        if hashlib.sha256(unsigned).hexdigest() != record[1]:
            return self.refuse(kind, label, 'unsigned bytes are not the approved manifest entry')
        return self.accept('gated-release', kind, label, name)

    def unsigned_pe(self, data):
        """The bytes the gate was given: the file as sbattach leaves it without its signature."""
        with tempfile.TemporaryDirectory(dir=self.scratch) as folder:
            copy = Path(folder) / 'image.efi'
            copy.write_bytes(data)
            subprocess.run(['sbattach', '--remove', str(copy)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            result = copy.read_bytes()
        if signatures.Layout(result).table_size:
            raise ValueError('signature removal left a certificate table')
        return result

    def ours(self, data):
        """Whether a PE file can be judged before the vendor anchors are known."""
        try:
            signers = signatures.pe_signers(data)
        except (ValueError, LookupError):
            return True
        return not signers or any(
            self.policy.attribute(certificate, pool, [])[0] in ('release', 'staging')
            for certificate, pool in signers)

    def pe(self, label, data):
        try:
            signers = signatures.pe_signers(data)
        except (ValueError, LookupError) as error:
            return self.refuse('pe', label, f'signature is not valid: {error}')
        if not signers:
            return self.refuse('pe', label, 'unsigned PE file')
        found = [self.policy.attribute(certificate, pool, self.policy.pe_vendor)
                 for certificate, pool in signers]
        for kind, who in found:
            if kind == 'staging':
                return self.refuse('pe', label, f'staging signature ships ({who})')
            if kind == 'unknown':
                return self.refuse('pe', label, f'signature by an unknown signer ({who})')
        if all(kind == 'vendor' for kind, _ in found):
            return self.accept('vendor-only', 'pe', label,
                               '; '.join(sorted({who for _, who in found})))
        if len(found) != 1:
            return self.refuse('pe', label, 'release-signed file carries more than one signature')
        name = found[0][1]
        if not PE_ROLE.fullmatch(name):
            return self.refuse('pe', label, f'the {name} role signed a PE file')
        return self.gated('pe', label, data, name, self.unsigned_pe(data))

    def module(self, label, data, release_tree=True):
        try:
            data = signatures.expand(data, MAX_MODULE)
            body, blocks = signatures.module_parts(data)
        except ValueError as error:
            return self.refuse('module', label, f'cannot read module: {error}')
        if not blocks:
            # No release kernel loads it: they enforce signatures.
            if not release_tree:
                return self.accept('vendor-unsigned', 'module', label, 'no signature')
            return self.refuse('module', label, 'unsigned module')
        if len(blocks) != 1:
            return self.refuse('module', label, 'module carries more than one signature')
        policy = self.policy
        try:
            certificate = signatures.module_signer(
                body, blocks[0], (*policy.release.values(), *policy.staging, *policy.module_vendor))
        except LookupError as error:
            return self.refuse('module', label, f'signature by an unknown signer ({error})')
        except ValueError as error:
            return self.refuse('module', label, f'signature is not valid: {error}')
        kind, who = policy.attribute(certificate, [], policy.module_vendor)
        if kind == 'staging':
            return self.refuse('module', label, f'staging signature ships ({who})')
        if kind == 'unknown':
            return self.refuse('module', label, f'signature by an unknown signer ({who})')
        if kind == 'vendor':
            return self.accept('vendor-only', 'module', label, who)
        if not MODULE_ROLE.fullmatch(who):
            return self.refuse('module', label, f'the {who} role signed a module')
        return self.gated('module', label, data, who, body)

    def kernel_trust(self, label, data, verdict):
        """What a kernel accepts for modules follows from the certificates built into it."""
        try:
            built_in = signatures.kernel_certificates(data)
        except ValueError as error:
            return self.refuse('kernel', label, f'cannot read built-in certificates: {error}')
        blobs = {signatures.der(certificate) for certificate in built_in}
        if verdict == 'vendor-only':
            known = {signatures.der(certificate) for certificate in self.policy.module_vendor}
            self.policy.module_vendor += [certificate for certificate in built_in
                                          if signatures.der(certificate) not in known]
            return verdict
        if any(signatures.der(certificate) in blobs for certificate in self.policy.staging):
            return self.refuse('kernel', label, 'release kernel trusts a staging key for modules')
        if not any(signatures.der(leaf) in blobs for name, leaf in self.policy.release.items()
                   if MODULE_ROLE.fullmatch(name)):
            return self.refuse('kernel', label,
                               'release kernel does not carry the release module certificate')
        return verdict

    def inode(self, label, facts, epoch):
        """A re-signed kernel must not carry the builder's identity or the build's clock."""
        if facts['uid'] or facts['gid'] or facts['mode'] & 0o7022:
            return self.refuse('inode', label, 'kernel inode is not root-owned and unwritable by others: '
                               f"{facts['uid']}:{facts['gid']} mode {facts['mode']:o}")
        times = [facts[name] for name in ('ctime', 'atime', 'mtime', 'crtime')]
        if epoch is not None and (facts['mtime'] != (epoch, 0) or
                                  any(seconds > epoch or extra for seconds, extra in times)):
            return self.refuse('inode', label, f'kernel inode times are not from the source date {epoch}: '
                               + ' '.join(str(seconds) for seconds, _ in times))
        return self.accept('deterministic', 'inode', label,
                           f"0:0 mode {facts['mode']:o} mtime {facts['mtime'][0]}")


def cpio_modules(data, depth=0):
    """Yield (name, bytes) for the kernel modules in an initrd: cpio archives, compressed or not."""
    offset = 0
    while offset < len(data):
        if data[offset:offset + 6] in CPIO:
            header = data[offset:offset + 110]
            try:
                mode, size, name_size = (int(header[14:22], 16), int(header[54:62], 16),
                                         int(header[94:102], 16))
            except ValueError as error:
                raise ValueError('invalid initrd member') from error
            # Members are padded to four bytes from the start of their archive.
            start = (offset + 110 + name_size + 3) & ~3
            if len(header) != 110 or not 1 <= name_size <= 4096 or start + size > len(data):
                raise ValueError('truncated initrd member')
            name = data[offset + 110:offset + 110 + name_size].rstrip(b'\0').decode('utf-8', 'replace')
            member = data[start:start + size]
            offset = (start + size + 3) & ~3
            # A hard link repeats the name with no data; the data comes with the last link.
            if stat.S_ISREG(mode) and size and MODULE_NAME.search(name):
                yield name, member
        elif data[offset] == 0:
            following = NONZERO.search(data, offset)
            offset = following.start() if following else len(data)
        else:
            # The kernel unpacks whatever follows a compressed archive too.
            if depth:
                raise ValueError('unknown data in initrd')
            expanded, used = signatures.expand_stream(data[offset:])
            yield from cpio_modules(expanded, 1)
            offset += used


def inode_facts(check, source, inode):
    buffer = io.BytesIO()
    check.debugfs_stream(source, f'stat <{inode}>', buffer, check.MAX_INODE_STAT_OUTPUT)
    text = buffer.getvalue().decode('ascii', 'replace')
    owner = re.search(r'^User:\s+(\d+)\s+Group:\s+(\d+)', text, re.M)
    mode = re.search(r'^Inode:\s+\d+\s+Type:\s+\S+\s+Mode:\s+([0-7]+)', text, re.M)
    times = dict((name, (int(seconds, 16), int(extra, 16))) for name, seconds, extra in
                 re.findall(r'^\s*(ctime|atime|mtime|crtime): 0x([0-9a-f]+):([0-9a-f]+)', text, re.M))
    if not owner or not mode or len(times) != 4:
        raise RuntimeError(f'cannot read ext4 inode {inode}')
    return {'uid': int(owner[1]), 'gid': int(owner[2]), 'mode': int(mode[1], 8), **times}


def directory(check, source, path):
    """The inode of a directory, or None when the image has none at that path."""
    inode = 2
    for component in path:
        match = [number for number, mode, name, _ in check.directory_entries(source, inode)
                 if name == component and stat.S_ISDIR(mode)]
        if len(match) != 1:
            return None
        inode = match[0]
    return inode


def regular_files(check, source, first):
    stack, seen = [(first, ())], set()
    while stack:
        inode, names = stack.pop()
        if inode in seen:
            continue
        seen.add(inode)
        if len(seen) > 20000:
            raise RuntimeError('too many ext4 directories')
        for number, mode, name, size in check.directory_entries(source, inode):
            if name in ('.', '..'):
                continue
            if stat.S_ISDIR(mode):
                stack.append((number, names + (name,)))
            elif stat.S_ISREG(mode):
                yield number, names + (name,), size


def read_inode(check, source, work, inode, size):
    target = work / 'member'
    check.dump_inode(source, inode, target, size)
    try:
        return target.read_bytes()
    finally:
        target.unlink()


def collect(check, image, scratch):
    """Read every audited file out of the image: PE files, kernels, initrds and modules."""
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)]))
    if info.get('format') != 'qcow2' or info.get('backing-filename'):
        raise RuntimeError('image must be a standalone qcow2')
    found = {'pe': [], 'kernel': [], 'initrd': [], 'module': [], 'broken': []}
    budget = check.ExpansionBudget(scratch)
    written = [0]
    with tempfile.TemporaryDirectory(prefix='audit-', dir=scratch) as temporary:
        work = Path(temporary)
        for index, start, size, kind in check.gpt_partitions(image, scratch, info['virtual-size']):
            sector = check.nbd_bytes(image, scratch, start, 512)
            prefix = f'p{index + 1}:'
            partition = work / 'partition'
            if sector[82:90] == b'FAT32   ':
                check.ext4_partition(image, scratch, start, size, partition, written)
                source = check.VfatReader(partition, budget)
                for first, length, names in source.files():
                    target = work / 'member'
                    source.copy_file(first, length, target)
                    data = target.read_bytes()
                    target.unlink()
                    label = prefix + '/' + '/'.join(names)
                    if data[:2] == b'MZ':
                        found['pe'].append((label, data))
                    elif names[-1].lower().endswith('.efi'):
                        found['broken'].append((label, 'EFI program is not a PE image'))
            elif kind == check.EFI_PARTITION:
                raise RuntimeError('EFI partition is not FAT32')
            elif check.nbd_bytes(image, scratch, start + 1080, 2) == b'\x53\xef':
                check.ext4_partition(image, scratch, start, size, partition, written)
                source = check.Ext4Reader(partition, budget)
                source.deadline = time.monotonic() + READ_SECONDS
                top = {name for _, mode, name, _ in check.directory_entries(source, 2)
                       if stat.S_ISDIR(mode)}
                system = {'etc', 'usr'} <= top
                boot = directory(check, source, ('boot',) if system else ())
                for inode, names, length in regular_files(check, source, boot) if boot else ():
                    label = prefix + ('/boot/' if system else '/') + '/'.join(names)
                    if names[-1] == 'vmlinuz' or names[-1].startswith('vmlinuz-'):
                        found['kernel'].append((label, read_inode(check, source, work, inode, length),
                                                inode_facts(check, source, inode)))
                    elif names[-1].startswith('initrd.img-'):
                        found['initrd'].append((label, read_inode(check, source, work, inode, length)))
                for place in (('usr', 'lib', 'modules'), ('lib', 'modules')) if system else ():
                    modules = directory(check, source, place)
                    for inode, names, length in regular_files(check, source, modules) if modules else ():
                        if MODULE_NAME.search(names[-1]):
                            label = prefix + '/' + '/'.join(place + names)
                            found['module'].append((label, read_inode(check, source, work, inode, length)))
            partition.unlink(missing_ok=True)
    return found


def audit_image(image, policy, scratch, epoch=None):
    check = reader()
    scratch = Path(scratch)
    audit = Audit(policy, scratch)
    found = collect(check, image, scratch)
    for label, reason in found['broken']:
        audit.refuse('pe', label, reason)
    # A UKI carries a kernel and an initrd of its own.
    programs = [(label, data, None) for label, data in found['pe']]
    programs += [(label, data, facts) for label, data, facts in found['kernel']]
    initrds = list(found['initrd'])
    for label, data in found['pe']:
        try:
            parts = signatures.pe_sections(data)
        except ValueError as error:
            audit.refuse('pe', label, f'cannot read PE sections: {error}')
            continue
        if b'.linux' in parts:
            programs.append((label + ' .linux', parts[b'.linux'], None))
        if b'.initrd' in parts:
            initrds.append((label + ' .initrd', parts[b'.initrd']))
    # Release and staging signatures are judged first: an approved shim names the
    # vendor certificate that the vendor-signed files are then held to.
    verdicts = {}
    for label, data, _ in programs:
        if audit.ours(data):
            verdicts[label] = audit.pe(label, data)
            if verdicts[label] == 'gated-release':
                policy.pe_vendor += signatures.shim_vendor_certificates(data)
    for label, data, facts in programs:
        if label not in verdicts:
            verdicts[label] = audit.pe(label, data)
    # The module trees that belong to release kernels, by the names those kernels carry.
    releases = set()
    for label, data, facts in programs:
        if verdicts[label] != 'REFUSED' and data[0x202:0x206] == b'HdrS':
            verdicts[label] = audit.kernel_trust(label, data, verdicts[label])
        if verdicts[label] == 'gated-release' and facts is not None:
            audit.inode(label, facts, epoch)
            releases.add(label.rsplit('/vmlinuz', 1)[1].lstrip('-'))
    for label, data in found['pe']:
        parts = signatures.pe_sections(data) if verdicts.get(label) == 'gated-release' else {}
        if b'.linux' in parts:
            releases.add(parts.get(b'.uname', b'').decode('ascii', 'replace').strip('\0\n '))
    if not releases:
        audit.refuse('image', str(image.name), 'no release-signed kernel in the image')

    def release_tree(path):
        tree = MODULE_TREE.search(path)
        return tree is None or tree[1] in releases

    for label, data in found['module']:
        audit.module(label, data, release_tree(label.split(':', 1)[1]))
    for label, data in initrds:
        try:
            members = list(cpio_modules(data))
        except ValueError as error:
            audit.refuse('initrd', label, f'cannot read initrd: {error}')
            continue
        audit.accept('read', 'initrd', label, f'{len(members)} modules')
        for name, member in members:
            audit.module(f'{label} : {name}', member, release_tree(name))
    # Overwritten files leave their old bytes in free space unless it is cleaned.
    patterns = [(f'{index}: {subject(certificate)}', signatures.der(certificate), 'utf-8')
                for index, certificate in enumerate(policy.staging)]
    remains = check.hits(check.nbd_chunks(image, scratch), patterns)
    for who, offset in sorted(remains.items()):
        audit.refuse('disk', f'disk byte {offset}',
                     f'staging certificate remains on the disk ({who.split(": ", 1)[1]})')
    if not remains:
        audit.accept('clean', 'disk', 'every sector', f'{len(patterns)} staging certificates absent')
    return audit


def summary(audit):
    counts = {}
    for verdict, kind, _, _ in audit.rows:
        counts[kind, verdict] = counts.get((kind, verdict), 0) + 1
    return ' '.join(f'{kind}:{verdict}={count}' for (kind, verdict), count in sorted(counts.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('image')
    parser.add_argument('--keys', required=True, help='release certificates (no private key is read)')
    parser.add_argument('--gate', required=True, help='manifests and signing records of the gate')
    parser.add_argument('--staging', required=True, nargs='+', help='staging certificates to refuse')
    parser.add_argument('--vendor', nargs='*', default=[], help='vendor anchors for PE files (PEM)')
    parser.add_argument('--source-date-epoch', type=int)
    parser.add_argument('--report')
    args = parser.parse_args()
    check = reader()
    try:
        image = Path(args.image).resolve()
        if not image.is_relative_to(ROOT / 'local') or not image.is_file():
            raise ValueError('the image must be a file under local/')
        scratch = check.scratch_dir()
        check.check_disk_space(scratch)
        policy = Policy(args.keys, args.gate, args.staging, args.vendor)
        audit = audit_image(image, policy, scratch, args.source_date_epoch)
    except (OSError, ValueError, LookupError, RuntimeError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as error:
        print(f'way-release audit: ERROR {error}', file=sys.stderr)
        return 2
    if args.report:
        Path(args.report).write_text(''.join('\t'.join(row) + '\n' for row in audit.rows))
    for verdict, kind, label, detail in audit.rows:
        if verdict not in ('REFUSED', 'vendor-only', 'vendor-unsigned'):
            print(f'way-release audit: {verdict} {kind} {label} ({detail})')
    for refusal in audit.refusals:
        print(f'way-release audit: REFUSED {refusal}', file=sys.stderr)
    if audit.refusals:
        print(f'way-release audit: FAIL {len(audit.refusals)} refused; {summary(audit)}',
              file=sys.stderr)
        return 1
    print(f'way-release audit: PASS {summary(audit)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
