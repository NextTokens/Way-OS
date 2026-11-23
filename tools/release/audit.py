#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit every signature a release image ships.

Every PE file and every kernel module of the image is judged: the files of the
EFI partition, every vmlinuz-*, every file of every ext4 filesystem that is a
PE image or a kernel module by its content (whatever its name and wherever it
lies), and every module inside every initrd (the UKI's included). Each
signature must make its file
  gated-release  one signature, by a release subkey of the right role, whose
                 signed bytes the manifest gate recorded and whose unsigned
                 bytes an approved manifest names; or
  vendor-only    every signature verifies under a pinned vendor anchor.
Any other signature is refused: by a staging key, by a release key outside the
gate, by an unknown key, or beside a release one. With --preview (the preview
profile, owner decision 9) the audit takes no vendor anchor at all: --vendor is refused, a
release-signed file that embeds a vendor certificate (a shim) is refused instead of naming an
anchor, and so nothing can be vendor-only or vendor-unsigned; a file a vendor signed is refused
as signed outside this project, a module of a vendor kernel as unsigned or so signed, each with
its own line; every vendor-only and vendor-unsigned file would be refused too. A file with no signature is
refused where one is required: on the EFI partition, as a kernel in /boot, as
a module in the tree or the initrd of a release kernel. Elsewhere it is counted
apart: vendor-unsigned for a module in the tree or initrd of a vendor kernel,
as the distribution ships its staging drivers, and unsigned for any other file
(no firmware and no kernel that enforces signatures runs it). No staging
certificate may remain anywhere on the disk, free space included.

The image is read through the bounded readers of tests/way-reprobuild/check.py
and tools/release/ext4.py: no guest name becomes a host path and nothing is mounted.
The image's word bounds no work: one deadline covers the whole audit and every loop
over what the image holds asks it, each filesystem has a shorter one of its own, and
what is expanded or kept in memory has a limit that the image does not set.
"""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ext4  # noqa: E402
import release  # noqa: E402
# tools/release/signatures.py reads zstd with compression.zstd (Python 3.14); on Debian 13's Python
# 3.13 the shared stand-in (tools/py313) is put on the path, only then.
try:
    import compression.zstd  # noqa: F401
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
import signatures  # noqa: E402

MAX_MODULE = 256 * 1024 ** 2
# Reading several thousand modules takes about a minute alone, more beside other guests.
READ_SECONDS = 900
# The whole audit: a real image takes a few minutes beside other guests.
AUDIT_SECONDS = 3600
# The files of the ext4 filesystems that are read whole are kept until they are judged.
MAX_JUDGED = 4 * 1024 ** 3
MODULE_NAME = re.compile(r'\.ko(\.(zst|xz|gz|lz4))?$')
PE_ROLE = re.compile(r'(kernel|boot)(-[a-z0-9]+)?')
MODULE_ROLE = re.compile(r'module(-[a-z0-9]+)?')
MODULE_TREE = re.compile(r'(?:^|/)lib/modules/([^/]+)/')
CPIO = (b'070701', b'070702')
# The kernel reads the thirteen fields of a member's header as hexadecimal digits and
# nothing else (parse_header in init/initramfs.c); so does the audit.
CPIO_FIELDS = re.compile(rb'[0-9A-Fa-f]{104}')
NONZERO = re.compile(rb'[^\0]')
# GRUB's core image for BIOS boots: no Secure Boot covers it, and it is no filesystem.
BIOS_BOOT = uuid.UUID('21686148-6449-6e6f-744e-656564454649').bytes_le
# The vendor anchors a release accepts, by the SHA-256 of each certificate.
PINS = Path(__file__).with_name('vendor-anchors.sha256')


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


def fingerprint(certificate):
    return hashlib.sha256(signatures.der(certificate)).hexdigest()


def load_pins(path):
    """The pinned fingerprints of a file of `<sha256>  <subject>` lines."""
    pins = set()
    for line in Path(path).read_text().splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        value = line.split()[0].lower()
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            raise ValueError(f'invalid vendor pin in {Path(path).name}: {line}')
        pins.add(value)
    if not pins:
        raise ValueError(f'{Path(path).name} pins no vendor anchor')
    return pins


class Policy:
    """Who may have signed what: release subkeys, the gate's records, staging and vendor anchors."""

    def __init__(self, keys, gate, staging, vendor=(), pins=None):
        keys = Path(keys)
        # A vendor anchor counts only when this repository pins it: the anchors come
        # from files of the build machine and of the image, and neither decides trust.
        self.pins = load_pins(PINS) if pins is None else set(pins)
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
        for certificate in self.pe_vendor:
            if not self.pinned(certificate):
                raise ValueError('vendor anchor is not pinned: '
                                 f'{subject(certificate)} ({fingerprint(certificate)})')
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

    def pinned(self, certificate):
        return fingerprint(certificate) in self.pins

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


class Late(RuntimeError):
    """The audit ran out of time: an error of the whole audit, never one file's verdict."""


class Clock:
    """The time one audit may take; every loop over what the image holds asks it."""

    def __init__(self, seconds=AUDIT_SECONDS):
        self.deadline = time.monotonic() + seconds

    def left(self):
        return self.deadline - time.monotonic()

    def check(self):
        if time.monotonic() > self.deadline:
            raise Late('the audit exceeded its deadline')

    def through(self, items):
        """The same items, for as long as there is time."""
        try:
            for item in items:
                self.check()
                yield item
        finally:
            items.close()


class Audit:
    def __init__(self, policy, scratch, clock=None, preview=False):
        self.policy = policy
        # Said on every refusal of a signer outside this project in the preview profile.
        self.why = '; the preview profile takes no vendor anchor' if preview else ''
        self.scratch = Path(scratch)
        self.clock = clock or Clock()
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
            subprocess.run(['sbattach', '--remove', str(copy)], check=True, timeout=120,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            result = bytearray(copy.read_bytes())
        layout = signatures.Layout(bytes(result))
        if layout.table_size:
            raise ValueError('signature removal left a certificate table')
        # The gate approves its inputs with the PE checksum zero (release.py zero_checksum):
        # sbattach --remove leaves zero in one build and the computed sum in another.
        struct.pack_into('<I', result, layout.optional + 64, 0)
        return bytes(result)

    def ours(self, data):
        """Whether a PE file can be judged before the vendor anchors are known."""
        try:
            signers = signatures.pe_signers(data)
        except (ValueError, LookupError):
            return True
        return not signers or any(
            self.policy.attribute(certificate, pool, [])[0] in ('release', 'staging')
            for certificate, pool in signers)

    def pe(self, label, data, required=True):
        """Judge a PE file; `required` says whether it must carry a signature where it lies."""
        self.clock.check()
        try:
            signers = signatures.pe_signers(data)
        except (ValueError, LookupError) as error:
            return self.refuse('pe', label, f'signature is not valid: {error}')
        if not signers:
            if not required:
                # No firmware that checks signatures starts it.
                return self.accept('unsigned', 'pe', label, 'no signature')
            return self.refuse('pe', label, 'unsigned PE file')
        found = [self.policy.attribute(certificate, pool, self.policy.pe_vendor)
                 for certificate, pool in signers]
        for kind, who in found:
            if kind == 'staging':
                return self.refuse('pe', label, f'staging signature ships ({who})')
            if kind == 'unknown':
                return self.refuse('pe', label, f'signature by an unknown signer ({who}){self.why}')
        if all(kind == 'vendor' for kind, _ in found):
            return self.accept('vendor-only', 'pe', label,
                               '; '.join(sorted({who for _, who in found})))
        if len(found) != 1:
            return self.refuse('pe', label, 'release-signed file carries more than one signature')
        name = found[0][1]
        if not PE_ROLE.fullmatch(name):
            return self.refuse('pe', label, f'the {name} role signed a PE file')
        return self.gated('pe', label, data, name, self.unsigned_pe(data))

    def module(self, label, data, tree='release'):
        """Judge a module by whose it is: `release` (the tree or initrd of a release
        kernel), `vendor` (those of another kernel) or `none` (anywhere else)."""
        self.clock.check()
        try:
            data = signatures.expand(data, MAX_MODULE)
            body, blocks = signatures.module_parts(data)
        except ValueError as error:
            return self.refuse('module', label, f'cannot read module: {error}')
        if not blocks:
            # No release kernel loads it: they enforce signatures.
            if tree == 'vendor':
                return self.accept('vendor-unsigned', 'module', label, 'no signature')
            if tree == 'none':
                return self.accept('unsigned', 'module', label, 'no signature')
            return self.refuse('module', label, 'unsigned module')
        if len(blocks) != 1:
            return self.refuse('module', label, 'module carries more than one signature')
        policy = self.policy
        try:
            certificate = signatures.module_signer(
                body, blocks[0], (*policy.release.values(), *policy.staging, *policy.module_vendor))
        except LookupError as error:
            return self.refuse('module', label, f'signature by an unknown signer ({error}){self.why}')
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


def cpio_members(data, check=None, room=None, depth=0):
    """Yield the members of an initrd: cpio archives, compressed or not, one after another.

    (name, mode, links, identity, bytes) for each member, and None where an archive
    ends: the kernel forgets its hard-link sets there. `check` raises when time is up;
    `room` is what the compressed archives of this initrd may still expand to, all of
    them together.
    """
    room = [signatures.MAX_EXPANDED] if room is None else room
    offset = 0
    while offset < len(data):
        if check is not None:
            check()
        if data[offset:offset + 6] in CPIO:
            header = data[offset:offset + 110]
            if len(header) != 110 or not CPIO_FIELDS.fullmatch(header, 6):
                raise ValueError('invalid initrd member')
            fields = [int(header[6 + 8 * index:14 + 8 * index], 16) for index in range(13)]
            inode, mode, links, size, name_size = (fields[0], fields[1], fields[4], fields[6],
                                                   fields[11])
            # Members are padded to four bytes from the start of their archive.
            start = (offset + 110 + name_size + 3) & ~3
            if not 1 <= name_size <= 4096 or start + size > len(data):
                raise ValueError('truncated initrd member')
            name = data[offset + 110:offset + 110 + name_size].rstrip(b'\0').decode('utf-8', 'replace')
            member = data[start:start + size]
            offset = (start + size + 3) & ~3
            if name == 'TRAILER!!!':
                yield None
            else:
                yield name, mode, links, (fields[7], fields[8], inode), member
        elif data[offset] == 0:
            following = NONZERO.search(data, offset)
            offset = following.start() if following else len(data)
        else:
            # The kernel unpacks whatever follows a compressed archive too.
            if depth:
                raise ValueError('unknown data in initrd')
            # What follows is looked at in place: not copied once for each archive.
            expanded, used = signatures.expand_stream(memoryview(data)[offset:], room[0], check)
            room[0] -= len(expanded)
            yield from cpio_members(expanded, check, room, 1)
            yield None
            offset += used


def module_content(data):
    """Whether bytes are a kernel module, as they are or under one layer of compression."""
    if not signatures.relocatable(signatures.opening(data)):
        return False
    try:
        return signatures.module_object(signatures.expand(data, MAX_MODULE))
    except ValueError:
        return False


def cpio_modules(data, check=None):
    """Yield (label, bytes) for the kernel modules in an initrd.

    A module is a member named as one, or one whose content is a module whatever it
    is called. The kernel gives every name of a hard-link set (the members of one
    archive that share a device and inode number and state two or more links) the
    data that came with any of them, so the data of a set is judged once for each
    module name in it, as `name (data under other)` where the name is not the one the
    data came with: each name may lie in another kernel's tree.
    """
    sets = {}

    def judged():
        for names, bodies in sets.values():
            called = [name for name in names if MODULE_NAME.search(name)]
            for holder, body in bodies:
                if not called and module_content(body):
                    yield holder, body
                for name in called:
                    yield (name if name == holder else f'{name} (data under {holder})'), body
        sets.clear()

    for member in cpio_members(data, check):
        if member is None:
            yield from judged()
            continue
        name, mode, links, identity, body = member
        if not stat.S_ISREG(mode):
            continue
        # A member that states one link is a file of its own, whatever its numbers say.
        names, bodies = sets.setdefault(identity if links >= 2 else len(sets), ([], []))
        names.append(name)
        if body:
            bodies.append((name, body))
    yield from judged()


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


def ext4_files(check, partition, budget, prefix, found, clock, held):
    """Sort every regular file of an ext4 filesystem into what the audit judges.

    Kernels and initrds are known by their names in /boot, modules by their names in
    a module tree; every other file is what its content says: a PE image, a kernel
    module (also under one layer of compression), or nothing the audit judges.
    `held` counts the bytes of the files read whole, over every filesystem.
    """
    started, before = time.monotonic(), held[0]
    system = ext4.Ext4(partition, min(READ_SECONDS, clock.left()))
    facts_reader = check.Ext4Reader(partition, budget)
    facts_reader.deadline = system.deadline
    try:
        top = {name for _, kind, name in system.entries(system.inode(2)) if kind == stat.S_IFDIR}
        # A root filesystem keeps its kernels in /boot; any other filesystem is taken as all
        # /boot. A module tree is one on either: what else the top level holds does not
        # make its modules files of nobody's.
        root = {'etc', 'usr'} <= top
        count = 0
        for inode, first in system.files():
            count += 1
            # A file is judged under every name it has: a second name elsewhere must not
            # make a kernel or a module of a tree into a file of nobody's.
            named = []
            for names in system.names_of[inode.number]:
                boot = not root or names[0] == 'boot'
                tree = names[:3] == ('usr', 'lib', 'modules') or names[:2] == ('lib', 'modules')
                if boot and (names[-1] == 'vmlinuz' or names[-1].startswith('vmlinuz-')):
                    named.append(('kernel', names))
                elif boot and names[-1].startswith('initrd.img-'):
                    named.append(('initrd', names))
                elif tree and MODULE_NAME.search(names[-1]):
                    named.append(('module', names))
            if not named:
                head = system.read(inode, 4096)
                if head[:2] == b'MZ':
                    named.append(('elsewhere-pe', first))
                elif signatures.relocatable(signatures.opening(
                        system.read(inode, 65536) if signatures.packed(head) else head)):
                    named.append(('elsewhere-module', first))
                else:
                    continue
            if inode.size > check.MAX_ARTIFACT_FILE:
                # Nothing the audit judges is this large; it does not pass unjudged.
                raise RuntimeError(f"{prefix}/{'/'.join(first)} exceeds the size the audit reads")
            # A size is the image's word (a file of holes costs it nothing): what is
            # kept in memory to be judged has a limit of its own.
            held[0] += inode.size
            if held[0] > MAX_JUDGED:
                raise RuntimeError(f"{prefix}/{'/'.join(first)}: the files to judge are together "
                                   'larger than the audit keeps')
            data = system.read(inode)
            for kind, names in named:
                label = prefix + '/' + '/'.join(names)
                if kind == 'kernel':
                    found[kind].append((label, data, inode_facts(check, facts_reader, inode.number)))
                elif (kind != 'elsewhere-pe' or signatures.pe_image(data)) and \
                        (kind != 'elsewhere-module' or module_content(data)):
                    found[kind].append((label, data))
        # The walk and every read of this filesystem, against the reader's deadline.
        found['read'].append((prefix.rstrip(':'), f'{count} regular files, '
                              f'{held[0] - before >> 20} MiB of them to judge, read in '
                              f'{time.monotonic() - started:.1f} s of {READ_SECONDS} allowed'))
    except ext4.Unsupported as error:
        raise RuntimeError(f'{prefix} {error}') from error
    finally:
        system.close()


def collect(check, image, scratch, clock):
    """Read every audited file out of the image: PE files, kernels, initrds and modules."""
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)]))
    if info.get('format') != 'qcow2' or info.get('backing-filename'):
        raise RuntimeError('image must be a standalone qcow2')
    found = {'pe': [], 'kernel': [], 'initrd': [], 'module': [], 'elsewhere-pe': [],
             'elsewhere-module': [], 'broken': [], 'read': [], 'unread': []}
    budget = check.ExpansionBudget(scratch)
    written, held = [0], [0]
    with tempfile.TemporaryDirectory(prefix='audit-', dir=scratch) as temporary:
        work = Path(temporary)
        for index, start, size, kind in check.gpt_partitions(image, scratch, info['virtual-size']):
            clock.check()
            sector = check.nbd_bytes(image, scratch, start, 512)
            prefix = f'p{index + 1}:'
            partition = work / 'partition'
            if sector[82:90] == b'FAT32   ':
                check.ext4_partition(image, scratch, start, size, partition, written)
                source = check.VfatReader(partition, budget)
                source.deadline = min(source.deadline, clock.deadline)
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
                ext4_files(check, partition, budget, prefix, found, clock, held)
            elif kind == BIOS_BOOT:
                found['read'].append((prefix.rstrip(':'), 'BIOS boot code, which no Secure Boot covers: not judged'))
            else:
                found['unread'].append((prefix.rstrip(':'), 'a partition the audit cannot read'))
            partition.unlink(missing_ok=True)
    return found


def audit_image(image, policy, scratch, epoch=None, seconds=AUDIT_SECONDS, preview=False):
    check = reader()
    scratch = Path(scratch)
    clock = Clock(seconds)
    if preview and (policy.pe_vendor or policy.module_vendor):
        raise ValueError('the preview profile takes no vendor anchor (--vendor)')
    audit = Audit(policy, scratch, clock, preview)
    found = collect(check, image, scratch, clock)
    for label, reason in found['broken']:
        audit.refuse('pe', label, reason)
    for label, reason in found['unread']:
        audit.refuse('partition', label, reason)
    for label, detail in found['read']:
        audit.accept('read', 'partition', label, detail)
    # (label, bytes, kernel inode facts, whether the place requires a signature).
    programs = [(label, data, None, True) for label, data in found['pe']]
    programs += [(label, data, facts, True) for label, data, facts in found['kernel']]
    programs += [(label, data, None, False) for label, data in found['elsewhere-pe']]
    # initrd: (label, bytes, the kernel it belongs to: a UKI's label or a release name).
    initrds = [(label, data, label.rsplit('/initrd.img-', 1)[1]) for label, data in found['initrd']]
    # A UKI carries a kernel and an initrd of its own, wherever the UKI lies.
    for label, data, _, required in list(programs):
        clock.check()
        try:
            parts = signatures.pe_sections(data)
        except ValueError as error:
            if label in dict(found['pe']):
                audit.refuse('pe', label, f'cannot read PE sections: {error}')
            continue
        if b'.linux' in parts:
            programs.append((label + ' .linux', parts[b'.linux'], None, required))
        if b'.initrd' in parts:
            initrds.append((label + ' .initrd', parts[b'.initrd'], label))
    # Release and staging signatures are judged first: an approved shim names the
    # vendor certificate that the vendor-signed files are then held to.
    verdicts = {}
    for label, data, _, required in programs:
        if label not in verdicts and audit.ours(data):
            verdicts[label] = audit.pe(label, data, required)
            if verdicts[label] == 'gated-release':
                for certificate in signatures.shim_vendor_certificates(data):
                    if preview:
                        # No shim in the preview, and no anchor from one.
                        verdicts[label] = audit.refuse(
                            'pe', label, 'embeds a vendor certificate (a shim): the preview profile '
                            f'takes no vendor anchor ({subject(certificate)})')
                        break
                    if policy.pinned(certificate):
                        policy.pe_vendor.append(certificate)
                    else:
                        verdicts[label] = audit.refuse(
                            'pe', label, 'embeds a vendor certificate that is not pinned: '
                            f'{subject(certificate)} ({fingerprint(certificate)})')
    for label, data, _, required in programs:
        if label not in verdicts:
            verdicts[label] = audit.pe(label, data, required)
    # The module trees that belong to release kernels, by the names those kernels carry,
    # and the kernels that are the vendor's.
    releases, vendors = set(), set()
    for label, data, facts, _ in programs:
        clock.check()
        if verdicts[label] not in ('REFUSED', 'unsigned') and data[0x202:0x206] == b'HdrS':
            verdicts[label] = audit.kernel_trust(label, data, verdicts[label])
        # A kernel names a release by what follows `vmlinuz-`; a bare `vmlinuz` names none.
        name = label.rsplit('/vmlinuz', 1)[1].lstrip('-') if facts is not None else ''
        if facts is not None and verdicts[label] == 'gated-release':
            audit.inode(label, facts, epoch)
            releases.update({name} - {''})
        elif facts is not None and verdicts[label] == 'vendor-only':
            vendors.update({name} - {''})
    for label, data, _, _ in programs:
        parts = signatures.pe_sections(data) if verdicts.get(label) == 'gated-release' else {}
        if b'.linux' in parts:
            name = parts.get(b'.uname', b'').decode('ascii', 'replace').strip('\0\n ')
            if not release.RELEASE_NAME.fullmatch(name):
                # Without the name nothing ties modules to this kernel, and an empty one
                # must not stand for "some release kernel is there".
                verdicts[label] = audit.refuse('pe', label, 'UKI does not name its kernel release')
            else:
                releases.add(name)
    if not releases:
        audit.refuse('image', str(image.name), 'no release-signed kernel in the image')

    def tree(path, owner=None):
        """Whose a module is: by the tree its path names and, in an initrd, by the kernel
        the initrd belongs to. Only a kernel judged the vendor's makes a module the vendor's:
        a tree that names no kernel of the image is held to the release rule."""
        named = MODULE_TREE.search(path)
        if named is not None and named[1] in releases:
            return 'release'
        if owner is None:
            return 'vendor' if named is not None and named[1] in vendors else 'release'
        if owner in verdicts:
            # A UKI: its kernel is the vendor's only when both are judged vendor-only.
            theirs = verdicts[owner] == 'vendor-only' and verdicts.get(owner + ' .linux') == 'vendor-only'
        else:
            theirs = owner in vendors and owner not in releases
        return 'vendor' if theirs else 'release'

    for label, data in found['module']:
        audit.module(label, data, tree(label.split(':', 1)[1]))
    for label, data in found['elsewhere-module']:
        audit.module(label, data, 'none')
    for label, data, owner in initrds:
        try:
            members = list(cpio_modules(data, clock.check))
        except ValueError as error:
            audit.refuse('initrd', label, f'cannot read initrd: {error}')
            continue
        audit.accept('read', 'initrd', label, f'{len(members)} modules')
        for name, member in members:
            audit.module(f'{label} : {name}', member, tree(name.split(' (data under ', 1)[0], owner))
    # Overwritten files leave their old bytes in free space unless it is cleaned.
    patterns = [(f'{index}: {subject(certificate)}', signatures.der(certificate), 'utf-8')
                for index, certificate in enumerate(policy.staging)]
    remains = check.hits(clock.through(check.nbd_chunks(image, scratch)), patterns)
    for who, offset in sorted(remains.items()):
        audit.refuse('disk', f'disk byte {offset}',
                     f'staging certificate remains on the disk ({who.split(": ", 1)[1]})')
    if not remains:
        audit.accept('clean', 'disk', 'every sector', f'{len(patterns)} staging certificates absent')
    if preview:
        # The preview profile (owner decision 9): no loader, kernel or module the distributor
        # signed or shipped for its kernel. With no anchor nothing is judged vendor-only or
        # vendor-unsigned above (the vendor's PE files and modules are refused there as signed
        # by an unknown signer or as unsigned); this holds the rule should an anchor ever
        # reach the profile. Each such file is refused under its own name.
        for verdict, kind, label, _ in list(audit.rows):
            if verdict in ('vendor-only', 'vendor-unsigned'):
                audit.refuse(kind, label, f'{verdict} file in the preview profile: only this '
                             "project's signatures may ship")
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
    parser.add_argument('--vendor-pins', default=str(PINS),
                        help='the fingerprints a vendor anchor must be among')
    parser.add_argument('--source-date-epoch', type=int)
    parser.add_argument('--seconds', type=int, default=AUDIT_SECONDS,
                        help='the time the whole audit may take')
    parser.add_argument('--report')
    parser.add_argument('--preview', action='store_true',
                        help='the preview profile: no vendor anchor (--vendor is refused); refuse every '
                             'vendor-signed or vendor-kernel file')
    args = parser.parse_args()
    check = reader()
    try:
        image = Path(args.image).resolve()
        if not image.is_relative_to(ROOT / 'local') or not image.is_file():
            raise ValueError('the image must be a file under local/')
        scratch = check.scratch_dir()
        check.check_disk_space(scratch)
        policy = Policy(args.keys, args.gate, args.staging, args.vendor, load_pins(args.vendor_pins))
        audit = audit_image(image, policy, scratch, args.source_date_epoch, args.seconds, args.preview)
    except (OSError, ValueError, LookupError, RuntimeError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as error:
        print(f'way-release audit: ERROR {error}', file=sys.stderr)
        return 2
    if args.report:
        Path(args.report).write_text(''.join('\t'.join(row) + '\n' for row in audit.rows))
    for verdict, kind, label, detail in audit.rows:
        if verdict not in ('REFUSED', 'vendor-only', 'vendor-unsigned', 'unsigned'):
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
