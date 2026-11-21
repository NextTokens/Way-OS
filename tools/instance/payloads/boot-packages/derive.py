#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""GUEST ONLY: derive, from the pinned archive alone, the packages that carry a kernel of the
distribution, a shim, a MOK manager or an EFI program the distribution signed.

Run by run.sh after .way-apt-snapshot.sh has made the pinned snapshot the only package source
and compared its indexes with their pins. Usage: derive.py <work folder> <results folder>.

The method, so that the list can be derived again when the pin moves:
  1. Names and declarations. Every stanza of every Packages index APT fetched (main, amd64 and
     all, of each pinned suite) is read: Package, Version, Architecture, Source, Section,
     Provides, Built-Using. A package is a candidate by its name (a kernel's linux-image-*,
     linux-headers-*, linux-kbuild-*, linux-signed-*; shim*; *-signed; *mok*), by what it
     declares (a Source that ends in -signed, the build of the distribution's code-signing service; a
     Provides of a kernel or a loader; a Built-Using of a loader's or a kernel's source; Section
     kernel) or as the template a signed source is built from (*-signed-template names it).
  2. File lists. The index has none, so the Contents files of each pinned suite (main, amd64
     and all) are fetched by the SHA-256 the pinned InRelease gives them, and every path that
     is an EFI program by its name (*.efi, *.efi.signed, *.efi.stub, any case) or a kernel image
     by its name (vmlinuz*, vmlinux*, bzImage*, or a file named linux, as the installer's
     netboot images keep theirs) is kept with the packages that ship it.
  3. Contents. Every package of step 2, and every package built using a -signed source's
     output (Built-Using), is downloaded through the pinned indexes (apt-get download checks it
     against them) and unpacked here, except packages that are kernels by their name (each
     refused by its name pattern; their signed build is linux-signed-amd64). Every regular file
     it ships is judged by its content: a Linux kernel by its boot header; a PE file by its
     Authenticode signatures, whose certificates are listed (openssl), and by shim's embedded
     vendor certificate. A certificate is checked against the one a Debian shim embeds
     (openssl verify), which tells a program Debian's signing service signed from one signed
     by someone else.
The answer (answer.txt) is every package that is a kernel by its name or ships one, a shim, a
package that ships a MOK manager (mm*.efi), a package of a -signed source, and a package that
ships an EFI program the distribution signed (a certificate of Debian's signing service in its
signature, or a signed shim), with the reasons; info.txt lists every other candidate and its
rules.
"""
import gzip
import hashlib
import os
import pwd
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

LISTS = Path('/var/lib/apt/lists')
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
MOK_PATH = re.compile(r'.*/mm[a-z0-9]*\.efi(\.signed)?', re.I)
MAX_DOWNLOAD = 512 * 1024 ** 2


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


def stanzas(text):
    for block in text.split('\n\n'):
        fields, key = {}, None
        for line in block.splitlines():
            if line[:1] in (' ', '\t') and key:
                fields[key] += '\n' + line.strip()
            elif ':' in line:
                key, _, value = line.partition(':')
                fields[key] = value.strip()
        if 'Package' in fields:
            yield fields


def words(value):
    """Package names of a relation field (Provides, Built-Using), without versions."""
    return {part.split('(')[0].split(':')[0].strip() for chunk in value.split(',')
            for part in chunk.split('|') if part.strip()}


def index_packages():
    packages = {}
    for path in lists('_Packages'):
        if '_main_' not in path.name:
            fail(f'an index outside main: {path.name}')
        for fields in stanzas(read_list(path)):
            name = fields['Package']
            source = fields.get('Source', name).split(' ')[0]
            entry = packages.setdefault(name, {'versions': set(), 'source': source, 'rules': set(),
                                               'arch': set(), 'section': fields.get('Section', ''),
                                               'size': 0, 'notes': set()})
            entry['versions'].add(fields.get('Version', '?'))
            entry['arch'].add(fields.get('Architecture', '?'))
            entry['size'] = max(entry['size'], int(fields.get('Size', '0') or 0))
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
    if not packages:
        fail('no Packages index was fetched')
    return packages


def release_files():
    """{InRelease file: {path: (sha256, size)}} of each pinned suite."""
    found = {}
    for path in lists('_InRelease'):
        entries, inside = {}, False
        for line in path.read_text('utf-8', 'replace').splitlines():
            if line.startswith('SHA256:'):
                inside = True
            elif inside and line.startswith(' '):
                digest, size, name = line.split()
                entries[name] = (digest, int(size))
            elif inside:
                inside = False
        found[path] = entries
    if not found:
        fail('no InRelease file')
    return found


def contents(work):
    """{package: set of paths} for the EFI programs and /boot kernels the Contents files list."""
    shipped = {}
    for release, entries in release_files().items():
        base = 'https://' + release.name[:-len('InRelease')].replace('_', '/')
        names = [name for name in entries if re.fullmatch(r'main/Contents-(amd64|all)\.gz', name)]
        if not names:
            say(f'no Contents file in {release.name}')
        for name in sorted(names):
            digest, size = entries[name]
            target = work / (hashlib.sha256((base + name).encode()).hexdigest()[:16] + '.gz')
            result = run('/usr/lib/apt/apt-helper', 'download-file', base + name, str(target), f'SHA256:{digest}')
            if result.returncode or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                fail(f'{base}{name} not fetched with its pinned digest: {result.stderr[-300:]!r}')
            say(f'contents {release.name} {name} sha256={digest} size={size}')
            with gzip.open(target, 'rt', encoding='utf-8', errors='replace') as stream:
                for line in stream:
                    parts = line.rstrip('\n').rsplit(None, 1)
                    if len(parts) != 2:
                        continue
                    path, where = parts
                    if EFI_PATH.fullmatch(path) or KERNEL_PATH.fullmatch(path.rsplit('/', 1)[-1]):
                        for item in where.split(','):
                            shipped.setdefault(item.rsplit('/', 1)[-1], set()).add(path)
            target.unlink()
    return shipped


def pe_parts(data):
    """(certificate blobs, {section name: bytes}) of a PE file, or None if it is no PE file."""
    try:
        return _pe_parts(data)
    except struct.error:
        return None


def _pe_parts(data):
    if len(data) < 0x40 or data[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        return None
    sections, optional_size = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
    optional = pe + 24
    magic = struct.unpack_from('<H', data, optional)[0]
    directories = optional + (96 if magic == 0x10b else 112)
    count = struct.unpack_from('<I', data, directories - 4)[0]
    blobs = []
    if count > 4:
        offset, size = struct.unpack_from('<II', data, directories + 8 * 4)
        end = offset + size
        while size and offset + 8 <= end <= len(data):
            length, _, kind = struct.unpack_from('<IHH', data, offset)
            if length < 8:
                break
            if kind == 2:
                blobs.append(data[offset + 8:offset + length])
            offset += (length + 7) & ~7
    table = optional + optional_size
    symbols, symbol_count = struct.unpack_from('<II', data, pe + 12)
    parts = {}
    for index in range(sections):
        header = data[table + 40 * index:table + 40 * index + 40]
        name = header[:8].rstrip(b'\0')
        if name[:1] == b'/' and name[1:].isdigit() and symbols:
            # A long name (.vendor_cert) is an offset into the string table after the symbols.
            place = symbols + symbol_count * 18 + int(name[1:])
            name = data[place:data.find(b'\0', place, place + 64)]
        virtual, _, raw_size, raw = struct.unpack_from('<IIII', header, 8)
        parts[name.decode('ascii', 'replace')] = data[raw:raw + min(virtual, raw_size)]
    return blobs, parts


def certificates(work, blob):
    """[(sha256, subject, issuer, pem)] of a PKCS#7 signature's certificates."""
    source = work / 'signature.der'
    source.write_bytes(blob)
    result = run('openssl', 'pkcs7', '-inform', 'DER', '-in', str(source), '-print_certs')
    source.unlink()
    if result.returncode:
        return None
    pems = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?', result.stdout, re.S)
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
    if result.returncode:
        return None
    lines = dict(line.split('=', 1) for line in result.stdout.decode().splitlines() if '=' in line)
    digest = lines.get('sha256 Fingerprint', lines.get('SHA256 Fingerprint', '')).replace(':', '').lower()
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


def inspect(work, packages, wanted, out):
    """Download and read each wanted package (kernel packages by name excepted): every regular
    file it ships is judged by its content, a Linux kernel by its boot header, an EFI program by
    its signatures and by an embedded shim vendor certificate."""
    debs = work / 'debs'
    debs.mkdir()
    # APT downloads as its own user into a folder that user may write.
    os.chown(debs, pwd.getpwnam('_apt').pw_uid, 0)
    files, vendor, seen, kernels, skipped = [], [], {}, {}, set()
    say(f'inspect packages={len(wanted)}')
    for name in sorted(wanted):
        entry = packages.get(name)
        if entry is None:
            files.append((name, '-', '-', 'not in the amd64 or all index (another architecture)', ''))
            continue
        if entry['size'] > MAX_DOWNLOAD:
            # Named in the report with the paths that made it a candidate, for a reader to judge.
            files.append((name, '-', '-', f"not inspected: {entry['size']} bytes", ''))
            skipped.add(name)
            continue
        result = run('apt-get', 'download', '-q', '--', name, cwd=debs)
        archives = sorted(debs.glob(f'{name}_*.deb'))
        if result.returncode or len(archives) != 1:
            fail(f'apt-get download {name}: {result.stderr.decode()[-300:]!r}')
        archive = archives[0]
        tree = work / 'x' / name
        tree.mkdir(parents=True)
        if run('dpkg-deb', '-x', str(archive), str(tree)).returncode:
            fail(f'dpkg-deb -x {archive.name}')
        version = archive.name.split('_')[1]
        for member in sorted(tree.rglob('*')):
            if member.is_symlink() or not member.is_file():
                continue
            path = str(member.relative_to(tree))
            with open(member, 'rb') as stream:
                head = stream.read(65536)
            linux = kernel_header(head)
            if linux:
                kernels.setdefault(name, []).append(path)
                files.append((name, version, path, f'Linux kernel {linux.split(" ", 1)[0]}', ''))
                continue
            if linux == '':
                files.append((name, version, path, 'a Linux boot header without a kernel version', ''))
                continue
            if head[:2] != b'MZ':
                continue
            parts = pe_parts(member.read_bytes())
            if parts is None:
                continue
            blobs, sections = parts
            if '.vendor_cert' in sections:
                table = sections['.vendor_cert']
                size, _, offset, _ = struct.unpack_from('<IIII', table, 0)
                described = describe(work, table[offset:offset + size], 'DER') if size else None
                vendor.append((name, version, path, described))
            if not blobs:
                files.append((name, version, path, 'unsigned', ''))
                continue
            chain = []
            for blob in blobs:
                for digest, subject, issuer, pem, ski, aki in filter(None, certificates(work, blob) or []):
                    seen.setdefault(digest, (subject, issuer, pem, set(), ski, aki))[3].add(f'{name}:{path}')
                    chain.append(digest)
            shim = ' shim' if '.vendor_cert' in sections else ''
            files.append((name, version, path, f'signed ({len(blobs)} signature){shim}', ' '.join(chain)))
        shutil.rmtree(tree)
        archive.unlink()
    # A certificate issued by the one a Debian shim embeds is of Debian's signing service.
    anchors = {}
    for _, _, _, described in vendor:
        if described:
            anchors[described[0]] = described[3]
    by_anchor = {digest: sorted(anchor for anchor, anchor_pem in anchors.items()
                                if anchor != digest and issued_by(work, pem, anchor_pem))
                 for digest, (subject, issuer, pem, where, _, _) in seen.items()}
    with open(out / 'efi-files.tsv', 'w') as stream:
        stream.write('# package\tversion\tpath\twhat (EFI programs and kernels by content)\t'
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
            digest, subject, issuer, _, ski, _ = described or ('?', 'not a DER certificate', '?', '', '-', '-')
            stream.write('\t'.join((name, version, path, digest, ski, subject, issuer)) + '\n')
    with open(out / 'signers.txt', 'w') as stream:
        stream.write('# The signers of the distribution\'s Secure Boot programs at the pinned archive, by\n'
                     '# subject key identifier: <key id> <certificate SHA-256> <subject>. Derived by\n'
                     '# tools/instance/payloads/boot-packages (derive.py) from:\n')
        pins = out.parent / 'archive-indexes.txt'
        if pins.is_file():
            for line in pins.read_text().splitlines():
                stream.write('# index ' + ' '.join(line.split()[:3]) + '\n')
        lines = set()
        for digest, subject, _, ski in ((d[0], d[1], d[2], d[4]) for _, _, _, d in vendor if d):
            lines.add((ski, digest, subject))
        for digest, (subject, issuer, pem, where, ski, aki) in seen.items():
            in_shim = any(f'{name}:{path}' in where for name, _, path, what, _ in files if what.endswith(' shim'))
            if (by_anchor[digest] or in_shim) and ski != '-':
                lines.add((ski, digest, subject))
        for ski, digest, subject in sorted(lines, key=lambda line: (line[2], line[0])):
            stream.write(f'{ski} {digest} {subject}\n')
    # Signed by the distribution: a signature that carries a certificate of Debian's signing
    # service, or a signed shim (Microsoft signs Debian's shim, which embeds Debian's CA).
    signed, other = set(), set()
    for name, _, _, what, chain in files:
        if what.startswith('signed'):
            ours = what.endswith(' shim') or any(by_anchor.get(digest) for digest in chain.split())
            (signed if ours else other).add(name)
    return signed, other - signed, set(kernels), skipped


def main():
    work, out = Path(sys.argv[1]), Path(sys.argv[2])
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    os.chmod(work, 0o755)
    foreign = run('dpkg', '--print-foreign-architectures').stdout.decode().split()
    say(f'architectures native={run("dpkg", "--print-architecture").stdout.decode().strip()} '
        f"foreign={','.join(foreign) or 'none'}")
    packages = index_packages()
    say(f'index packages={len(packages)}')
    shipped = contents(work)
    wanted = set()
    for name, paths in shipped.items():
        if name in packages:
            if any(EFI_PATH.fullmatch(path) for path in paths):
                packages[name]['rules'].add('ships-efi')
            if any(MOK_PATH.fullmatch(path) for path in paths):
                packages[name]['rules'].add('ships-mok-manager')
            if any(KERNEL_PATH.fullmatch(path.rsplit('/', 1)[-1]) for path in paths):
                packages[name]['rules'].add('ships-kernel-name')
            wanted.add(name)
    # Built from a signed source's output without being one (Built-Using a -signed source).
    for name, entry in packages.items():
        if any(note.startswith('built-using') and '-signed' in note for note in entry['notes']):
            wanted.add(name)
    wanted = {name for name in wanted if not KERNEL.fullmatch(name)}
    signed, other, kernels, skipped = inspect(work, packages, wanted, out)
    for name in skipped:
        packages[name]['rules'].add('not-inspected')
        say(f'not inspected {name}: ' + ' '.join(sorted(shipped.get(name, ()))[:4]))
    for name in signed:
        packages[name]['rules'].add('ships-signed-efi')
    for name in other:
        packages[name]['rules'].add('ships-efi-signed-by-another')
    for name in kernels:
        packages[name]['rules'].add('ships-kernel')
    with open(out / 'index-packages.tsv', 'w') as stream:
        stream.write('# package\tversions\tarchitectures\tsource\tsection\trules\tnotes\n')
        for name, entry in sorted(packages.items()):
            if entry['rules']:
                stream.write('\t'.join((name, ' '.join(sorted(entry['versions'])), ' '.join(sorted(entry['arch'])),
                                        entry['source'], entry['section'], ','.join(sorted(entry['rules'])),
                                        '; '.join(sorted(entry['notes'])))) + '\n')
    with open(out / 'efi-paths.tsv', 'w') as stream:
        stream.write('# package\tpath (EFI program by name, or a kernel in /boot)\n')
        for name in sorted(shipped):
            for path in sorted(shipped[name]):
                stream.write(f'{name}\t{path}\n')
    # The answer: what must be purged if present and pinned out.
    must = {'name-kernel': 'kernel', 'ships-kernel': 'kernel', 'name-shim': 'shim',
            'ships-mok-manager': 'mok-manager', 'source-signed': 'signed-source',
            'ships-signed-efi': 'signed-efi'}
    answer, info = [], []
    for name, entry in sorted(packages.items()):
        # A template is the signing service's input (its source and a list of files to sign),
        # no program: it is named in the report, not in the answer.
        classes = sorted({must[rule] for rule in entry['rules'] if rule in must}) \
            if 'template' not in entry['rules'] or 'name-kernel' in entry['rules'] else []
        if classes:
            answer.append(f"{name}\t{','.join(classes)}\t{entry['source']}")
        elif entry['rules']:
            info.append(f"{name}\t{','.join(sorted(entry['rules']))}\t{entry['source']}\t"
                        f"{'; '.join(sorted(entry['notes']))}")
    pins = (out.parent / 'archive-indexes.txt')
    with open(out / 'answer.txt', 'w') as stream:
        stream.write('# Packages of the pinned archive that carry a kernel of the distribution, a shim, a MOK\n'
                     '# manager or an EFI program the distribution signed (derive.py): name, classes, source.\n')
        if pins.is_file():
            for line in pins.read_text().splitlines():
                stream.write('# index ' + ' '.join(line.split()[:3]) + '\n')
        stream.write(''.join(line + '\n' for line in answer))
    with open(out / 'info.txt', 'w') as stream:
        stream.write('# Candidates by a rule that does not by itself make a package boot code: name, rules,\n'
                     '# source, notes. Left out of the answer; the report says why for each kind.\n')
        stream.write(''.join(line + '\n' for line in info))
    say(f"answer={len(answer)} kernel={sum('kernel' in line.split(chr(9))[1] for line in answer)} "
        f"signed-efi={len(signed)} info={len(info)}")
    for line in answer:
        if 'kernel' not in line.split('\t')[1].split(','):
            say('name ' + line.replace('\t', ' '))
    shutil.rmtree(work)
    say('done')


if __name__ == '__main__':
    main()
