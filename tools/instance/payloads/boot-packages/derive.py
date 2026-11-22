#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""GUEST ONLY: derive, from the pinned archive alone, the packages that carry a kernel of the
distribution, a shim, a MOK manager or an EFI program the distribution signed.

Run by run.sh after .way-apt-snapshot.sh has made the pinned snapshot the only package source
and compared its indexes with their pins, from a payload staged by tools/boot-packages.sh.
Usage: derive.py <work folder> <results folder>.

The rule: NO SILENT SKIP. Every input the derivation needs is present and parsed, or the run
fails with a line that names it. Every package version that may carry boot code is examined to
its end, or it is put in the answer under the class `unexamined`, which the purge, the pin and
the image check treat exactly as a distribution's boot package (what was not examined is not
trusted). The method, so that the list can be derived again when the pin moves:
  1. Indexes. Every InRelease APT fetched is read; each `main/binary-<arch>/Packages` it lists
     (amd64, and all where the suite declares it and does not also list its architecture-all
     packages in the amd64 index) must have been fetched, and every stanza of every fetched Packages index is
     read (a line that is neither a field nor a continuation fails the run): Package, Version,
     Architecture, Source, Section, Provides, Built-Using, SHA256. A package is a candidate by
     its name (a kernel's linux-image-*, linux-headers-*, linux-kbuild-*, linux-signed-*;
     shim*; *-signed; *mok*), by what it declares (a Source that ends in -signed, the build of
     the distribution's code-signing service; a Provides of a kernel or a loader; a Built-Using
     of a loader's or a kernel's source; Section kernel) or as the template a signed source is
     built from (*-signed-template names it).
  2. File lists. Each `main/Contents-<arch>` the InRelease lists is fetched by the SHA-256 it
     gives (a line that does not parse fails the run). A package version is covered by a file
     list when its suite's Contents file names it, or when the same file (its SHA256 in the
     index) is covered in another pinned suite. Every path that is an EFI program by its name
     (*.efi, *.efi.signed, *.efi.stub, any case) or a kernel image by its name (vmlinuz*,
     vmlinux*, bzImage*, or a file named linux, as the installer's netboot images keep theirs)
     makes its package a candidate.
  3. Examination. Every version of every candidate of step 2, every package built using a
     -signed source's output, and every package version that no file list covers (a suite whose
     Contents file is empty or absent) is downloaded through the pinned indexes (apt-get
     download checks it against them) and unpacked here, except packages that are kernels by
     their name (each in the answer by that name). Every regular file is judged by its content:
     a Linux kernel by its x86 boot header (the format known here), and, for other formats, by
     its path (a kernel image's name in an installer, netboot or boot folder); a PE file (the MZ
     header pointing to a PE signature) is parsed whole by the release tools' reader,
     tools/release/signatures.py, the one tools/preview-kernels.py uses (staged beside this file
     by tools/boot-packages.sh; the answer records its SHA-256): headers, data directories,
     section table, sections and certificate table, or the package is unexamined; a file without
     a certificate directory is unsigned only once it parsed whole. It is then judged by its
     Authenticode signatures, whose certificates are listed (openssl), and by shim's embedded
     vendor certificate. A certificate is checked against the one a Debian shim embeds (openssl
     verify), which tells a program Debian's signing service signed from one signed by someone
     else. A package that cannot be downloaded, is larger than this payload unpacks, or holds a
     PE file, a signature or a certificate that cannot be read, is `unexamined`.
The answer (answer.txt) is every package that is a kernel by its name or ships one, a shim, a
package that ships a MOK manager (mm*.efi), a package of a -signed source, a package that ships
an EFI program the distribution signed (a certificate of Debian's signing service in its
signature, or a signed shim), and every unexamined package, with its classes. Its header says
what was read; its closing line `# end rows=<n> sha256=<digest>` gives the number of rows and
the SHA-256 of every byte before that line, as does signers.txt's. info.txt lists every other
candidate and its rules.
"""
import gzip
import hashlib
import importlib.util
import os
import pwd
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

LISTS = Path('/var/lib/apt/lists')
ARCHES = ('amd64', 'all')
KERNEL = re.compile(r'linux-(image|headers|kbuild|signed|modules|unsigned)-.+')
NAME_RULES = (
    ('name-kernel', KERNEL),
    ('name-shim', re.compile(r'shim.*')),
    ('name-signed', re.compile(r'.*-signed(-.*)?')),
    ('name-mok', re.compile(r'(.*[-_])?mok.*')),
)
LOADER_SOURCES = re.compile(r'(shim|shim-signed|grub2|grub-efi-[a-z0-9]+-signed|systemd|systemd-boot-.*|'
                            r'fwupd|fwupd-efi|fwupd-[a-z0-9]+-signed|linux|linux-signed-[a-z0-9]+)')
DECLARED_PROVIDES = re.compile(r'(linux-image|linux-headers|linux-modules|shim|grub-efi|systemd-boot|'
                               r'mokmanager|fwupd-signed)[^ ]*')
EFI_PATH = re.compile(r'.*\.efi(\.signed|\.stub)?', re.I)
# A file named as a kernel image anywhere (d-i's netboot images keep theirs as .../linux).
KERNEL_PATH = re.compile(r'linux|(vmlinuz|vmlinux|bzImage)([-.][^/]*)?')
# A kernel by its path, for a format the content test does not know (arm, arm64, riscv64,
# ppc64el): a kernel image's name in a folder of an installer, a netboot image or a boot area.
KERNEL_FILE = re.compile(r'linux|vmlinuz([-.][^/]*)?|vmlinux(-[^/]*)?|bzImage(-[^/]*)?')
KERNEL_FOLDERS = {'debian-installer', 'netboot', 'boot', 'installer'}
MOK_PATH = re.compile(r'.*/mm[a-z0-9]*\.efi(\.signed)?', re.I)
MAX_DOWNLOAD = 2 * 1024 ** 3
FIELD = re.compile(r'([A-Za-z0-9][A-Za-z0-9-]*):(.*)')
CLASSES = ('kernel', 'mok-manager', 'shim', 'signed-efi', 'signed-source', 'unexamined')
SIGNATURES = None  # the shared reader, loaded by main()


def say(text):
    print(f'WAY-BOOTPACKAGES {text}', flush=True)


def fail(text):
    print(f'WAY-BOOTPACKAGES FAILED {text}', flush=True)
    sys.exit(1)


def run(*command, **more):
    return subprocess.run(command, capture_output=True, **more)


def lists(suffix):
    return sorted(path for path in LISTS.iterdir() if path.name.endswith(suffix) and path.is_file())


def read_list(path):
    result = run('/usr/lib/apt/apt-helper', 'cat-file', str(path))
    if result.returncode:
        fail(f'cannot read {path.name}')
    return result.stdout.decode('utf-8', 'replace')


def stanzas(text, label):
    for number, block in enumerate(text.split('\n\n')):
        fields, key = {}, None
        for line in block.splitlines():
            if line[:1] in (' ', '\t') and key:
                fields[key] += '\n' + line.strip()
                continue
            match = FIELD.fullmatch(line)
            if not match:
                fail(f'{label}: stanza {number} has a line that is no field: {line[:80]!r}')
            key = match[1]
            fields[key] = match[2].strip()
        if fields and 'Package' not in fields:
            fail(f'{label}: stanza {number} names no package')
        if fields:
            yield fields


def words(value):
    """Package names of a relation field (Provides, Built-Using), without versions."""
    return {part.split('(')[0].split(':')[0].strip() for chunk in value.split(',')
            for part in chunk.split('|') if part.strip()}


def release_files():
    """[(InRelease file, list prefix, {path: (sha256, size)})] of each fetched suite."""
    found = []
    for path in lists('_InRelease'):
        entries, inside, arches, merged = {}, False, None, False
        for line in path.read_text('utf-8', 'replace').splitlines():
            if line.startswith('Architectures:'):
                arches = line.split(':', 1)[1].split()
            if line.startswith('No-Support-for-Architecture-all:'):
                merged = 'Packages' in line.split(':', 1)[1].split()
            if line.startswith('SHA256:'):
                inside = True
            elif inside and line.startswith(' '):
                parts = line.split()
                if len(parts) != 3 or not re.fullmatch(r'[0-9a-f]{64}', parts[0]) or not parts[1].isdigit():
                    fail(f'{path.name}: a SHA256 line that does not parse: {line[:80]!r}')
                entries[parts[2]] = (parts[0], int(parts[1]))
            elif inside:
                inside = False
        if not entries:
            fail(f'{path.name}: no SHA256 list')
        if not arches or 'amd64' not in arches:
            fail(f'{path.name}: declares no amd64 architecture ({arches})')
        # The file lists of every architecture the suite declares (amd64, and all where declared).
        # The indexes APT fetches: amd64, and all where the suite declares it and does not also
        # list its architecture-all packages in the amd64 index (No-Support-for-Architecture-all:
        # Packages), as a suite that does not declare all does too.
        entries['.arches'] = [arch for arch in ARCHES if arch in arches]
        entries['.indexes'] = [arch for arch in entries['.arches'] if arch == 'amd64' or not merged]
        found.append((path, path.name[:-len('InRelease')], entries))
    if not found:
        fail('no InRelease file')
    return found


def index_packages(releases):
    """{name: entry} and [(suite prefix, arch, fields)] of every stanza of every fetched index."""
    packages, versions, read = {}, [], []
    for release, prefix, entries in releases:
        for arch in entries['.indexes']:
            listed = f'main/binary-{arch}/Packages'
            if not any(name == listed or name.startswith(listed + '.') for name in entries):
                fail(f'{release.name} declares {arch} and lists no {listed}')
            path = LISTS / f'{prefix}main_binary-{arch}_Packages'
            if not path.is_file():
                fail(f'{release.name} lists {listed}, and APT did not fetch it ({path.name})')
            read.append(path.name)
            for fields in stanzas(read_list(path), path.name):
                name = fields['Package']
                if fields.get('Architecture') not in (arch, 'all'):
                    fail(f'{path.name}: {name} of architecture {fields.get("Architecture")!r}')
                if not re.fullmatch(r'[0-9a-f]{64}', fields.get('SHA256', '')):
                    fail(f'{path.name}: {name} has no SHA256')
                versions.append((prefix, arch, fields))
                source = fields.get('Source', name).split(' ')[0]
                entry = packages.setdefault(name, {'versions': set(), 'source': source, 'rules': set(),
                                                   'arch': set(), 'section': fields.get('Section', ''),
                                                   'notes': set()})
                entry['versions'].add(fields.get('Version', '?'))
                entry['arch'].add(fields['Architecture'])
                for rule, pattern in NAME_RULES:
                    if pattern.fullmatch(name):
                        entry['rules'].add(rule)
                if source.endswith('-signed'):
                    entry['rules'].add('source-signed')
                    entry['notes'].add(f'source {source}')
                if name.endswith('-signed-template'):
                    entry['rules'].add('template')
                provided = {word for word in words(fields.get('Provides', '')) if DECLARED_PROVIDES.fullmatch(word)}
                if provided:
                    entry['rules'].add('provides')
                    entry['notes'].add('provides ' + ' '.join(sorted(provided)))
                built = {word for word in words(fields.get('Built-Using', '')) if LOADER_SOURCES.fullmatch(word)}
                if built:
                    entry['rules'].add('built-using')
                    entry['notes'].add('built-using ' + ' '.join(sorted(built)))
                if fields.get('Section', '').split('/')[-1] == 'kernel':
                    entry['rules'].add('section-kernel')
    unexpected = [path.name for path in lists('_Packages') if path.name not in read]
    if unexpected:
        fail(f'indexes outside main amd64 and all were fetched: {unexpected}')
    if not versions:
        fail('no Packages index was fetched')
    return packages, versions, read


def contents(work, releases, scope):
    """({package: set of candidate paths}, {(suite prefix, package): True} of the file lists)."""
    shipped, listed = {}, set()
    for release, prefix, entries in releases:
        base = 'https://' + prefix.replace('_', '/')
        for arch in entries['.arches']:
            name = f'main/Contents-{arch}.gz'
            if name not in entries:
                scope['contents-absent'].append(f'{prefix}{arch}')
                say(f'no file list {name} in {release.name}: its {arch} packages have none')
                continue
            digest, size = entries[name]
            target = work / (hashlib.sha256((base + name).encode()).hexdigest()[:16] + '.gz')
            result = run('/usr/lib/apt/apt-helper', 'download-file', base + name, str(target), f'SHA256:{digest}')
            if result.returncode or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                fail(f'{base}{name} not fetched with its pinned digest: {result.stderr[-300:]!r}')
            say(f'contents {release.name} {name} sha256={digest} size={size}')
            rows = 0
            try:
                # A path is any bytes; one that is no UTF-8 still parses (its bytes shown as U+FFFD).
                with gzip.open(target, 'rt', encoding='utf-8', errors='replace') as stream:
                    for number, line in enumerate(stream, 1):
                        parts = line.rstrip('\n').rsplit(None, 1)
                        if len(parts) != 2 or not re.fullmatch(r'[^\s,]+(,[^\s,]+)*', parts[1]):
                            fail(f'{release.name} {name} line {number} does not parse: {line[:80]!r}')
                        rows += 1
                        path, where = parts
                        owners = [item.rsplit('/', 1)[-1] for item in where.split(',')]
                        for owner in owners:
                            listed.add((prefix, owner))
                        if EFI_PATH.fullmatch(path) or KERNEL_PATH.fullmatch(path.rsplit('/', 1)[-1]):
                            for owner in owners:
                                shipped.setdefault(owner, set()).add(path)
            except (OSError, EOFError) as error:
                fail(f'{release.name} {name} cannot be read: {error}')
            scope['contents'].append(f'{prefix}{arch}:{rows}')
            if not rows:
                scope['contents-empty'].append(f'{prefix}{arch}')
                say(f'file list {name} of {release.name} is empty: its {arch} packages have none')
            target.unlink()
    return shipped, listed


def reader():
    """The release tools' reader of signed programs (tools/release/signatures.py), the one
    tools/preview-kernels.py uses: staged beside this file by tools/boot-packages.sh. Returns the
    module and the SHA-256 of the file, which the answer records."""
    path = Path(__file__).resolve().with_name('signatures.py')
    if not path.is_file():
        fail('signatures.py is not beside derive.py: stage the payload with tools/boot-packages.sh')
    spec = importlib.util.spec_from_file_location('signatures', path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except ImportError as error:
        fail(f'the reader of signed programs does not load here: {error}')
    return module, hashlib.sha256(path.read_bytes()).hexdigest()


def pe_parts(data):
    """(certificate blobs, {section name: bytes}) of a PE file, parsed whole by the shared reader;
    None if it is no PE file (no PE signature where the MZ header points); ValueError when it has
    one and the reader cannot parse it whole (a file without a certificate directory has no
    signature only once it parsed whole)."""
    if not SIGNATURES.pe_image(data):
        return None
    layout = SIGNATURES.Layout(data, require_directory=False)
    return list(layout.blobs(data)), {name.decode('ascii', 'replace'): value
                                      for name, value in layout.sections.items()}


def certificates(work, blob):
    """[(sha256, subject, issuer, pem, ski, aki)] of a PKCS#7 signature's certificates; ValueError
    when the signature or one of its certificates cannot be read."""
    source = work / 'signature.der'
    source.write_bytes(blob)
    result = run('openssl', 'pkcs7', '-inform', 'DER', '-in', str(source), '-print_certs')
    source.unlink()
    if result.returncode:
        raise ValueError('a signature openssl cannot read')
    pems = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?', result.stdout, re.S)
    if not pems:
        raise ValueError('a signature that carries no certificate')
    return [describe(work, pem) for pem in pems]


def describe(work, pem, form='PEM'):
    source = work / 'certificate'
    source.write_bytes(pem)
    result = run('openssl', 'x509', '-inform', form, '-in', str(source), '-noout', '-nameopt', 'RFC2253',
                 '-subject', '-issuer', '-fingerprint', '-sha256')
    text = run('openssl', 'x509', '-inform', form, '-in', str(source), '-outform', 'PEM').stdout
    ext = run('openssl', 'x509', '-inform', form, '-in', str(source), '-noout',
              '-ext', 'subjectKeyIdentifier,authorityKeyIdentifier').stdout.decode()
    source.unlink()
    if result.returncode or not text:
        raise ValueError('a certificate openssl cannot read')
    lines = dict(line.split('=', 1) for line in result.stdout.decode().splitlines() if '=' in line)
    digest = lines.get('sha256 Fingerprint', lines.get('SHA256 Fingerprint', '')).replace(':', '').lower()
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('a certificate without a readable fingerprint')
    ids = {}
    current = None
    for line in ext.splitlines():
        if 'Subject Key Identifier' in line:
            current = 'ski'
        elif 'Authority Key Identifier' in line:
            current = 'aki'
        elif current and line.strip():
            value = line.strip().removeprefix('keyid:').replace(':', '').lower()
            if re.fullmatch(r'[0-9a-f]+', value):
                ids[current] = value
            current = None
    return digest, lines.get('subject', '?'), lines.get('issuer', '?'), text, ids.get('ski', '-'), ids.get('aki', '-')


def issued_by(work, leaf_pem, anchor_pem):
    (work / 'anchor.pem').write_bytes(anchor_pem)
    (work / 'leaf.pem').write_bytes(leaf_pem)
    result = run('openssl', 'verify', '-partial_chain', '-no_check_time', '-purpose', 'any',
                 '-CAfile', str(work / 'anchor.pem'), str(work / 'leaf.pem'))
    return result.returncode == 0


def kernel_header(data):
    """The version a Linux boot image's setup header names ('' for none: another program behind
    a Linux boot header, as memtest86+ and iPXE are), or None for no Linux boot image."""
    if len(data) < 0x210 or data[0x202:0x206] != b'HdrS' or data[0x1fe:0x200] != b'\x55\xaa':
        return None
    pointer = int.from_bytes(data[0x20e:0x210], 'little')
    start = 0x200 + pointer
    if not pointer or start >= len(data):
        return ''
    text = data[start:data.find(b'\0', start, start + 256)].decode('ascii', 'replace')
    # A Linux kernel names its release, its builder and its build: '6.12.57+deb13-amd64 (...) #1'.
    return text if re.match(r'[0-9]+\.[0-9]+\S* \(.*\) #', text) else ''


def kernel_by_path(path):
    parts = path.split('/')
    return bool(KERNEL_FILE.fullmatch(parts[-1])) and bool(KERNEL_FOLDERS & set(parts[:-1]))


def judge_file(work, name, version, path, head, read, files, vendor, seen):
    """Judge one regular file of a package by its first bytes `head` (read() gives them all):
    the findings 'kernel' (by content, path, or a .linux section), 'shim' (a .vendor_cert section)
    and 'unexamined: <path>: <why>'; its row goes to `files`."""
    found = set()
    # A kernel by content (the x86 boot header) or, for another format, by its path; a kernel
    # that is also a PE file is judged by its signatures as well, below.
    linux = kernel_header(head)
    if linux:
        found.add('kernel')
        files.append((name, version, path, f'Linux kernel {linux.split(" ", 1)[0]}', ''))
    elif linux == '':
        files.append((name, version, path, 'a Linux boot header without a kernel version', ''))
    elif kernel_by_path(path):
        found.add('kernel')
        files.append((name, version, path, 'a kernel by its path (a format the content test does not know)', ''))
    if head[:2] != b'MZ':
        return found
    try:
        parts = pe_parts(read())
        if parts is None:
            return found
        blobs, sections = parts
        # A unified kernel image carries its kernel in .linux: the package carries a kernel,
        # signed or not (every decision on a program's sections reads them through pe_parts, the
        # shared reader's unsigned mode).
        if sections.get('.linux'):
            found.add('kernel')
            files.append((name, version, path, 'a kernel in a .linux section (a unified kernel image)', ''))
        if '.vendor_cert' in sections:
            # A shim: a program that embeds a vendor certificate for its second stage.
            found.add('shim')
            table = sections['.vendor_cert']
            if len(table) < 16:
                raise ValueError('a shim vendor table that does not parse')
            size, _, offset, _ = struct.unpack_from('<IIII', table, 0)
            if not size or offset + size > len(table):
                raise ValueError('a shim vendor table that does not parse')
            vendor.append((name, version, path, describe(work, table[offset:offset + size], 'DER')))
        if not blobs:
            files.append((name, version, path, 'unsigned', ''))
            return found
        chain = []
        for blob in blobs:
            for digest, subject, issuer, pem, ski, aki in certificates(work, blob):
                seen.setdefault(digest, (subject, issuer, pem, set(), ski, aki))[3].add(f'{name}:{path}')
                chain.append(digest)
    except ValueError as error:
        found.add(f'unexamined: {path}: {error}')
        files.append((name, version, path, f'unreadable: {error}', ''))
        return found
    shim = ' shim' if '.vendor_cert' in sections else ''
    files.append((name, version, path, f'signed ({len(blobs)} signature){shim}', ' '.join(chain)))
    return found


def examine(work, debs, name, version, files, vendor, seen):
    """Download one package version and judge every regular file it ships. Returns the set of
    its findings: 'kernel', and the reasons it is unexamined ('unexamined: ...')."""
    found = set()
    for stale in debs.iterdir():
        stale.unlink()
    result = run('apt-get', 'download', '-q', '--', f'{name}={version}', cwd=debs)
    archives = sorted(debs.glob('*.deb'))
    if result.returncode or len(archives) != 1:
        return {f'unexamined: apt-get download failed ({result.stderr.decode()[-200:].strip()!r})'}
    archive = archives[0]
    tree = work / 'x'
    if tree.exists():
        shutil.rmtree(tree)
    tree.mkdir()
    if run('dpkg-deb', '-x', str(archive), str(tree)).returncode:
        archive.unlink()
        return {'unexamined: dpkg-deb cannot unpack it'}
    for member in sorted(tree.rglob('*')):
        if member.is_symlink() or not member.is_file():
            continue
        with open(member, 'rb') as stream:
            head = stream.read(65536)
        found |= judge_file(work, name, version, str(member.relative_to(tree)), head, member.read_bytes,
                            files, vendor, seen)
    shutil.rmtree(tree)
    archive.unlink()
    return found


def closed(lines):
    """The lines with their closing line: the number of rows and the SHA-256 of every byte before."""
    body = ''.join(line + '\n' for line in lines)
    rows = sum(1 for line in lines if line and not line.startswith('#'))
    return body + f'# end rows={rows} sha256={hashlib.sha256(body.encode()).hexdigest()}\n'


def main():
    global SIGNATURES
    work, out = Path(sys.argv[1]), Path(sys.argv[2])
    SIGNATURES, reader_digest = reader()
    say(f'reader signatures.py sha256={reader_digest}')
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    os.chmod(work, 0o755)
    native = run('dpkg', '--print-architecture').stdout.decode().strip()
    foreign = run('dpkg', '--print-foreign-architectures').stdout.decode().split()
    say(f"architectures native={native} foreign={','.join(foreign) or 'none'}")
    if native != 'amd64' or foreign:
        fail(f'this derivation reads amd64 and all; the guest has {native} and {foreign}')
    scope = {'contents': [], 'contents-absent': [], 'contents-empty': []}
    releases = release_files()
    packages, versions, indexes = index_packages(releases)
    say(f'indexes={len(indexes)} stanzas={len(versions)} packages={len(packages)}')
    shipped, listed = contents(work, releases, scope)
    unknown = sorted(name for name in shipped if name not in packages)
    if unknown:
        fail(f'file lists name packages no fetched index holds: {unknown[:10]}')
    for name, paths in shipped.items():
        if any(EFI_PATH.fullmatch(path) for path in paths):
            packages[name]['rules'].add('ships-efi')
        if any(MOK_PATH.fullmatch(path) for path in paths):
            packages[name]['rules'].add('ships-mok-manager')
        if any(KERNEL_PATH.fullmatch(path.rsplit('/', 1)[-1]) for path in paths):
            packages[name]['rules'].add('ships-kernel-name')
    # Built from a signed source's output without being one (Built-Using a -signed source).
    built = {name for name, entry in packages.items()
             if any(note.startswith('built-using') and '-signed' in note for note in entry['notes'])}
    # The package versions to examine, once per file (its SHA256): every version of a candidate,
    # and every version that no file list covers.
    covered = {fields['SHA256'] for prefix, arch, fields in versions if (prefix, fields['Package']) in listed}
    todo, uncovered = {}, 0
    for prefix, arch, fields in versions:
        name, digest = fields['Package'], fields['SHA256']
        if KERNEL.fullmatch(name):
            continue
        if name in shipped or name in built:
            todo.setdefault(digest, (name, fields['Version'], int(fields.get('Size', '0') or 0), 'candidate'))
        elif digest not in covered:
            uncovered += 1
            todo.setdefault(digest, (name, fields['Version'], int(fields.get('Size', '0') or 0), 'no file list'))
    total = sum(item[2] for item in todo.values())
    say(f'examine versions={len(todo)} (no file list: {uncovered}) bytes={total}')
    debs = work / 'debs'
    debs.mkdir()
    # APT downloads as its own user into a folder that user may write.
    os.chown(debs, pwd.getpwnam('_apt').pw_uid, 0)
    files, vendor, seen, examined, denied = [], [], {}, 0, {}
    for number, (digest, (name, version, size, why)) in enumerate(sorted(todo.items(), key=lambda item: item[1]), 1):
        if size > MAX_DOWNLOAD:
            found = {f'unexamined: {size} bytes, larger than this payload unpacks'}
        else:
            found = examine(work, debs, name, version, files, vendor, seen)
        reasons = sorted(item for item in found if item.startswith('unexamined'))
        if reasons:
            denied.setdefault(name, []).extend(f'{version}: {reason}' for reason in reasons)
            packages[name]['rules'].add('unexamined')
        else:
            examined += 1
        if 'kernel' in found:
            packages[name]['rules'].add('ships-kernel')
        if 'shim' in found:
            packages[name]['rules'].add('ships-shim')
        if number % 200 == 0:
            say(f'examined {number} of {len(todo)}')
    # A certificate issued by the one a Debian shim embeds is of Debian's signing service.
    anchors = {described[0]: described[3] for _, _, _, described in vendor}
    if not anchors:
        fail('no shim vendor certificate was found: the distribution\'s signer cannot be told')
    by_anchor = {digest: sorted(anchor for anchor, anchor_pem in anchors.items()
                                if anchor != digest and issued_by(work, pem, anchor_pem))
                 for digest, (subject, issuer, pem, where, _, _) in seen.items()}
    signed, other = set(), set()
    for name, _, _, what, chain in files:
        if what.startswith('signed'):
            ours = what.endswith(' shim') or any(by_anchor.get(digest) for digest in chain.split())
            (signed if ours else other).add(name)
    for name in signed:
        packages[name]['rules'].add('ships-signed-efi')
    for name in other - signed:
        packages[name]['rules'].add('ships-efi-signed-by-another')
    with open(out / 'efi-files.tsv', 'w') as stream:
        stream.write('# package\tversion\tpath\twhat (EFI programs and kernels by content or path)\t'
                     'certificates (sha256) in its signatures\n')
        for row in files:
            stream.write('\t'.join(row) + '\n')
    with open(out / 'certificates.tsv', 'w') as stream:
        stream.write('# sha256\tsubject key id\tauthority key id\tsubject\tissuer\t'
                     'issued by a shim vendor certificate\tseen in\n')
        for digest, (subject, issuer, pem, where, ski, aki) in sorted(seen.items()):
            stream.write('\t'.join((digest, ski, aki, subject, issuer, ' '.join(by_anchor[digest]) or '-',
                                    ' '.join(sorted(where)))) + '\n')
    with open(out / 'shim-vendor.tsv', 'w') as stream:
        stream.write('# package\tversion\tpath\tsha256\tsubject key id\tsubject\tissuer\n')
        for name, version, path, described in vendor:
            digest, subject, issuer, _, ski, _ = described
            stream.write('\t'.join((name, version, path, digest, ski, subject, issuer)) + '\n')
    with open(out / 'unexamined.tsv', 'w') as stream:
        stream.write('# package\tversion: why it was not examined to its end\n')
        for name in sorted(denied):
            for reason in denied[name]:
                stream.write(f'{name}\t{reason}\n')
    with open(out / 'index-packages.tsv', 'w') as stream:
        stream.write('# package\tversions\tarchitectures\tsource\tsection\trules\tnotes\n')
        for name, entry in sorted(packages.items()):
            if entry['rules']:
                stream.write('\t'.join((name, ' '.join(sorted(entry['versions'])), ' '.join(sorted(entry['arch'])),
                                        entry['source'], entry['section'], ','.join(sorted(entry['rules'])),
                                        '; '.join(sorted(entry['notes'])))) + '\n')
    with open(out / 'efi-paths.tsv', 'w') as stream:
        stream.write('# package\tpath (an EFI program or a kernel image by its name)\n')
        for name in sorted(shipped):
            for path in sorted(shipped[name]):
                stream.write(f'{name}\t{path}\n')
    pins = out.parent / 'archive-indexes.txt'
    if not pins.is_file():
        fail('the snapshot step left no record of the pinned indexes')
    index_lines = ['# index ' + ' '.join(line.split()[:3]) for line in pins.read_text().splitlines()]
    suites = sorted({prefix.split('_dists_', 1)[1].rstrip('_') for _, prefix, _ in releases})
    header = [f'# reader signatures.py sha256={reader_digest}',
              f'# suites {" ".join(suites)}', '# components main', f'# architectures {" ".join(ARCHES)}',
              f'# dpkg native {native} foreign {",".join(foreign) or "none"}',
              f'# read indexes={len(indexes)} stanzas={len(versions)} packages={len(packages)} '
              f'file-lists={len(scope["contents"])} empty-file-lists={len(scope["contents-empty"])} '
              f'absent-file-lists={len(scope["contents-absent"])}',
              f'# examined versions={len(todo)} to-the-end={examined} denied-unexamined={len(todo) - examined} '
              f'(no file list: {uncovered})']
    # The answer: what must be purged if present and pinned out.
    must = {'name-kernel': 'kernel', 'ships-kernel': 'kernel', 'name-shim': 'shim', 'ships-shim': 'shim',
            'ships-mok-manager': 'mok-manager', 'source-signed': 'signed-source',
            'ships-signed-efi': 'signed-efi', 'unexamined': 'unexamined'}
    answer, info = [], []
    for name, entry in sorted(packages.items()):
        # A template is the signing service's input (its source and a list of files to sign),
        # no program: it is named in the report, not in the answer.
        classes = sorted({must[rule] for rule in entry['rules'] if rule in must})
        if 'template' in entry['rules'] and 'name-kernel' not in entry['rules'] and 'unexamined' not in classes:
            classes = []
        if classes:
            answer.append(f"{name}\t{','.join(classes)}\t{entry['source']}")
        elif entry['rules']:
            info.append(f"{name}\t{','.join(sorted(entry['rules']))}\t{entry['source']}\t"
                        f"{'; '.join(sorted(entry['notes']))}")
    (out / 'answer.txt').write_text(closed(
        ['# Packages of the pinned archive that carry a kernel of the distribution, a shim, a MOK',
         '# manager or an EFI program the distribution signed, or that were not examined to their end',
         '# (derive.py): name, classes, source.', *index_lines, *header, *answer]))
    signer_lines = set()
    for digest, subject, _, _, ski, _ in (described for _, _, _, described in vendor):
        signer_lines.add((ski, digest, subject))
    for digest, (subject, issuer, pem, where, ski, aki) in seen.items():
        in_shim = any(f'{name}:{path}' in where for name, _, path, what, _ in files if what.endswith(' shim'))
        if by_anchor[digest] or in_shim:
            if ski == '-':
                fail(f'a signer of the distribution without a subject key identifier: {subject}')
            signer_lines.add((ski, digest, subject))
    (out / 'signers.txt').write_text(closed(
        ['# The signers of the distribution\'s Secure Boot programs at the pinned archive, by',
         '# subject key identifier: <key id> <certificate SHA-256> <subject>. Derived by',
         '# tools/instance/payloads/boot-packages (derive.py) from:', *index_lines,
         *(f'{ski} {digest} {subject}' for ski, digest, subject in sorted(signer_lines, key=lambda line: (line[2], line[0])))]))
    with open(out / 'info.txt', 'w') as stream:
        stream.write('# Candidates by a rule that does not by itself make a package boot code: name, rules,\n'
                     '# source, notes. Left out of the answer; the report says why for each kind.\n')
        stream.write(''.join(line + '\n' for line in info))
    say(f"answer={len(answer)} kernel={sum('kernel' in line.split(chr(9))[1].split(',') for line in answer)} "
        f"signed-efi={len(signed)} unexamined={len(denied)} info={len(info)}")
    for line in answer:
        if 'kernel' not in line.split('\t')[1].split(',') or 'unexamined' in line:
            say('name ' + line.replace('\t', ' '))
    shutil.rmtree(work)
    say('done')


if __name__ == '__main__':
    main()
