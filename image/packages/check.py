#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge a built image's root against image/packages, reading the image itself.

    python3 image/packages/check.py [--base debian] [--agentic] IMAGE.qcow2 standard|uefi MANIFEST [MANIFEST ...]
    python3 image/packages/check.py --payload FOLDER
    python3 image/packages/check.py --agentic-members

The image is the Debian base's (image/build.sh; --base debian names it, and any other base is
refused: the earlier base has left the tree), judged against that base's own files: the lists of image/packages/debian/, the APT pin of
image/debian/way-boot.pref, Debian's two archives at the snapshot of
tools/instance/debian/archive-pins (one disabled entry each, in debian.sources), and the
partitions of that base's layout (image/debian/layout: the fresh root's disk, with a boot partition).

Nothing is mounted and nothing the builder guest reported is trusted: the GPT, the file
systems and the package database are read from the image with the project's readers
(tests/way-reprobuild/check.py for the disk, tools/release/ext4.py for the files). The
image fails when

  - a partition does not carry this project's name, or the root file system its label,
    or a name or label of the distribution's cloud image is left;
  - the installed packages (dpkg's status in the image) differ from preview.list for the
    kind, a package is in another state than installed, or a refused package is there;
  - the archive entry is not the snapshot of tools/instance/debian/archive-pins, disabled, the
    refusing APT preference is missing, package indexes are shipped, or the image's
    records of the snapshot disagree;
  - on the Debian base, a file of /etc whose path names the cloud image is left, or a compiled
    Python file whose source is absent, or a regular file of /etc/apparmor.d that is neither a
    package's file nor one image/debian/root-files names, or the signed indexes the seal recorded as in use at
    its end (/etc/way/archive-snapshot) are not every pinned one, each at its pinned SHA-256
    (tools/instance/debian/archive-pins), and no other;
  - the kernel exposure settings of image/guest/99-way-kernel-exposure.conf are not
    shipped as they are, or a sysctl file read after them sets one of their keys;
  - (rule R1) ai's exact restart request has not exactly the image's one route
    (image/packages/action_route.py): ai's wrapper, /usr/local/bin/ai, is not byte for byte the
    image's (on any image but the agentic one the wrapper that names the base action client and
    then runs ai through the ordinary launcher; on the agentic image the one that names no
    client), the base action client is missing or not image/guest/way-action's bytes (on the
    agentic image: is there at all), the agentic image's client is not the bytes of the commit the
    manifests name, the desktop's Ask entry is not its bytes, any of them is not a regular file of
    one name with mode 0755 owned by root (0:0; an owner not known is refused), a folder on the
    way to any of them (the root among them) is not a real folder owned by 0:0 that neither its
    group nor others may write, an `ai` stands ahead of the wrapper in PATH, or the caller's word
    (--agentic) disagrees with the agentic manifest on the disk; the kind is never inferred from
    the wrapper, and the shipment guard judges the route by the same word and bytes;
  - a private walk probe, test key, preloaded provider file, mock marker or fault-injection
    file is shipped; the labelled restart demonstration is permitted, and the shipped
    kernel is checked again against the product test/fault options;
  - a program file (an ELF object, anywhere in the root or boot file system) is neither
    a package's file as dpkg recorded it, nor a file this project staged (its SHA-256 in
    a MANIFEST given), nor one the builder linked from staged sources against the image's
    own libraries (/etc/way/guest-built, with its loader and libraries checked here), nor
    a module of this image's kernel, nor a byte-for-byte copy of a package's file (the
    boot loader's modules); or anything is left where host libraries used to be copied.

The last rule is the check that no file of the build machine is in the image.

On the Debian base every program of ours is compiled in the builder guest (image/guest-build.sh),
so a program file is admitted as this project's only through /etc/way/guest-built and the
linkage policy (image/programs.policy, docs/interfaces/way-linkpolicy.md); a staged file's hash
admits no program file there. The image fails when

  - a program file of ours is not recorded as built in the guest, or its hash differs from
    the record (a staged program linked on the build machine is refused by name);
  - a recorded program has no row of the policy at its path, or a row of the image's programs is
    not recorded: every recipe's but the agentic image's, and on the agentic image (the caller's
    word: --agentic, its manifest the last given) that recipe's too, which no other image may
    carry; the agentic image must carry /etc/way/agentic-manifest and no other image may;
  - on the agentic image (rule A1), a file the agentic package installs differs from the bytes of
    the commit the manifest names, or a folder of the package holds a file it does not install;
  - a recorded program does not hold its row (tools/linkpolicy.py, run on the file as the image
    carries it: status 0, or 4 where the compiler writes nothing to judge a rule by, which is
    counted and said, never taken as held);
  - its compiler records (.comment) name another compiler than the one recorded, or the
    recorded C compiler is not the distribution's own at the version of the image's libgcc-s1
    (both come from one source), or a static program's C library is not the image's libc6.

--payload FOLDER is the staging check (image/build.sh on the Debian base) of the payload staged
for the builder guest. It refuses a regular file that begins as an ELF object or an object
archive (the kernel image is neither), any entry that is not a regular file or a folder (a link,
a special file), and in extension/ (the desktop extension) any member that is not one of the
tracked files of desktop/extension (git ls-files, read here), whatever its bytes, and a tracked
one that is missing (an absent folder is missing all of them). Where the agentic image's folder
agentic/ is staged, it holds exactly the runtime files of services/agentic that --agentic-members
names (services/agentic/image.sh stages that list), by the same rule. When the tracked files
cannot be listed, or none is listed, the check fails. It reads the first bytes of each file only: it does not look inside a tar,
a compressed file or a script.
The staged third-party notice index must match the Debian index blob at the outer commit
named by the staged manifest, byte for byte.

The comparison of a program's compiler records shows which toolchain made the file, not where it
was made: the place is shown by the record the guest step writes (/etc/way/guest-built).
"""
import fnmatch
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'tools/release'), str(ROOT / 'image')]
import ext4  # noqa: E402  pylint: disable=wrong-import-position
import product_ai_check  # noqa: E402  pylint: disable=wrong-import-position
import reproducible  # noqa: E402  pylint: disable=wrong-import-position
import disklayout  # noqa: E402  pylint: disable=wrong-import-position

_shipguard_spec = importlib.util.spec_from_file_location('way_shipguard', Path(__file__).with_name('shipguard.py'))
shipguard = importlib.util.module_from_spec(_shipguard_spec)
_shipguard_spec.loader.exec_module(shipguard)
# The route of ai's exact restart request (rule R1), the module the shipment guard judges it by.
action_route = shipguard.action_route

PACKAGES = ROOT / 'image/packages/debian'
KINDS = ('standard', 'uefi')
SOURCES = 'etc/apt/sources.list.d/debian.sources'
# The one base's files (the earlier base and its image/packages lists have left the tree).
BASES = {
    'debian': dict(packages=ROOT / 'image/packages/debian', sources=SOURCES,
                   pin=ROOT / 'image/debian/way-boot.pref', boot=True),
}
BASE = 'debian'
ROOT_LABEL = 'waylinux-root'
PREFERENCES = 'etc/apt/preferences.d/waylinux-refused.pref'
# The kernel unit's pin (image/debian/way-boot.pref, installed by image/debian/boot-purge.sh):
# no distribution kernel or distributor loader. tools/preview-kernels.py requires it too.
BOOT_PIN = 'etc/apt/preferences.d/way-boot.pref'
# Where the image builder once copied the build machine's libraries and TPM emulator.
FORBIDDEN = ('opt/way-ask/lib/', 'usr/lib/way-image/tpm/')
MERGED = {'bin': 'usr/bin', 'sbin': 'usr/sbin', 'lib': 'usr/lib', 'lib64': 'usr/lib64'}
LOADER = '/lib64/ld-linux-x86-64.so.2'
LIBRARY_DIRS = ('usr/lib/x86_64-linux-gnu', 'usr/lib', 'usr/lib64')
EXPOSURE = 'etc/sysctl.d/99-way-kernel-exposure.conf'
# ai's one exact request (services/ask/ai.c) and the action client its wrapper hands it to: on
# every image but the agentic one the base client (image/guest/way-action), named by the wrapper;
# on the agentic image ai's built-in default, its package's client (rule A1 judges its bytes).
# The whole route's bytes, modes, owners and names: image/packages/action_route.py (rule R1).
AI_WRAPPER = action_route.AI_WRAPPER
BASE_ACTION = action_route.BASE_ACTION
POLICY = ROOT / 'image/programs.policy'
LINKPOLICY = ROOT / 'tools/linkpolicy.py'
# The distribution that compiles our programs in the builder guest, by base (its compilers'
# own name in their version line and records).
VENDOR = {'debian': 'Debian'}
# The recipe whose programs only the agentic image carries (services/agentic/image.sh), and the
# record that image installs (its manifest), which only the agentic image (--agentic) may carry.
AGENTIC = 'agentic'
AGENTIC_RECORD = 'etc/way/agentic-manifest'
SYSCTL_DIRS = ('etc/sysctl.d/', 'run/sysctl.d/', 'usr/local/lib/sysctl.d/', 'usr/lib/sysctl.d/')
# The Debian base's fresh root (unit B3b): its disk is the tracked layout's (--layout, for the
# self-test's small one), and nothing of its builder or its bootstrap tool may be in it.
LAYOUT = ROOT / 'image/debian/layout'
RESOLVER_LINK = '../run/systemd/resolve/stub-resolv.conf'
BUILDER_LEFTOVERS = ('etc/.resolv.conf.systemd-resolved.bak', 'etc/apt/apt.conf.d/99mmdebstrap',
                     'etc/dpkg/dpkg.cfg.d/99mmdebstrap', 'etc/apt/sources.list.d/0000way-snapshot.sources',
                     'etc/apt/sources.list.d/way-snapshot.sources', 'etc/apt/apt.conf.d/50way-snapshot',
                     'etc/apt/keyrings/way-archive.pgp', 'etc/apt/keyrings/way-security.pgp',
                     'var/lib/cloud', 'etc/cloud')


def lookup(system, path):
    """(inode, kind) of a path in an ext4 file system, or None; links are not followed."""
    number, kind = 2, stat.S_IFDIR
    for name in path.strip('/').split('/'):
        if kind != stat.S_IFDIR:
            return None
        for child, child_kind, entry in system.entries(system.inode(number)):
            if entry == name:
                number, kind = child, child_kind
                break
        else:
            return None
    return system.inode(number), kind


def link_target(system, inode):
    """A symbolic link's target: in the inode itself when short, else in its data."""
    if inode.size < 60 and not inode.flags & 0x80000:
        return inode.block[:inode.size].decode('utf-8', 'surrogateescape')
    return system.read(inode, 4096).decode('utf-8', 'surrogateescape')


def manifest_commits(manifests):
    found = {}
    for manifest in manifests:
        for line in Path(manifest).read_text().splitlines():
            match = re.fullmatch(r'(outer_commit|kernel_commit)=([0-9a-f]{40})', line)
            if match:
                found[match[1]] = match[2]
    return found.get('outer_commit'), found.get('kernel_commit')


def load_policy():
    """The rows of image/programs.policy by installed path (tools/linkpolicy.py's parser)."""
    spec = importlib.util.spec_from_file_location('way_linkpolicy', LINKPOLICY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = module.parse_policy(POLICY.read_text())
    return {row['path'].lstrip('/'): row for row in rows.values()}


class Unlisted(Exception):
    """The tracked files a staged folder must hold cannot be listed: the check fails closed."""


def tracked(folder):
    """The tracked files of a folder of this repository, relative to it; never empty. Raises
    Unlisted when git cannot list them or lists none."""
    try:
        listing = subprocess.run(['git', '-C', str(ROOT / folder), 'ls-files', '-z', '.'],
                                 capture_output=True, check=True).stdout.decode()
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError) as error:
        raise Unlisted(f'the tracked files of {folder} cannot be listed: {error}') from None
    names = {name for name in listing.split('\0') if name}
    if not names:
        raise Unlisted(f'git lists no tracked file of {folder}')
    return names


def tracked_extension():
    """The tracked files of desktop/extension, relative to it (what image/build.sh stages)."""
    return tracked('desktop/extension')


# The agentic image's runtime files (services/agentic/image.sh stages exactly these, from
# services/agentic, into the payload's agentic/): the tracked files of these names and patterns.
AGENTIC_FILES = ('way-action', 'user-start', 'user-runtime-clean', 'user-failed',
                 '50-way-agentic.rules', 'install-guest.sh')


def agentic_members(names=None):
    """The tracked runtime files of services/agentic the agentic image stages: the named files,
    the unit files at the top, and every tracked file of examples/ (of the given names, by default
    the tracked ones)."""
    names = tracked('services/agentic') if names is None else names
    members = {name for name in names
               if name in AGENTIC_FILES or ('/' not in name and name.endswith('.service'))
               or name.startswith('examples/')}
    missing = [name for name in AGENTIC_FILES if name not in members]
    if missing:
        raise Unlisted(f'services/agentic does not track {missing}')
    return members


# The two drop-ins services/agentic/install-guest.sh writes (its printf lines), by installed path.
AGENTIC_DROPINS = {
    'etc/systemd/system/way-w1-harmless.service.d/agentic.conf':
        b'[Unit]\nOnFailure=way-agentic-failed@way-w1-harmless.service\n',
    'etc/systemd/system/way-firstboot.service.d/agentic-console.conf':
        b'[Service]\nExecStart=\nExecStart=/usr/lib/way-agentic/console-drain\n',
}
# The folders only the agentic package writes: no file there but the expected ones (and the two
# programs, judged by the guest build's record).
AGENTIC_FOLDERS = ('usr/lib/way-agentic/', 'etc/way-agentic/')


def committed(commit, path):
    """The bytes of a file of the commit (git show <commit>:<path>), refused unless the commit
    holds it as a regular file."""
    entry = subprocess.run(['git', '-C', str(ROOT), 'ls-tree', commit, '--', path],
                           capture_output=True, text=True, check=True).stdout.split()
    if entry[:2] not in (['100644', 'blob'], ['100755', 'blob']):
        raise Unlisted(f'{path} is not a file of the commit {commit}')
    return subprocess.run(['git', '-C', str(ROOT), 'show', f'{commit}:{path}'],
                          capture_output=True, check=True).stdout


def agentic_expected(commit):
    """The agentic image's installed text by path, from the commit's bytes of services/agentic
    as install-guest.sh --image installs them, with its manifest (/etc/way/agentic-manifest: the
    digest of every staged file, as services/agentic/image.sh lists them on Debian)."""
    listed = subprocess.run(['git', '-C', str(ROOT), 'ls-tree', '-r', '--name-only', commit, '--',
                             'services/agentic'], capture_output=True, text=True, check=True).stdout
    members = sorted(agentic_members([name[len('services/agentic/'):] for name in listed.splitlines()]))
    expected, manifest = dict(AGENTIC_DROPINS), []
    for member in members:
        data = committed(commit, f'services/agentic/{member}')
        manifest.append(f'{hashlib.sha256(data).hexdigest()}  agentic/{member}\n')
        if member.startswith('examples/'):
            expected[f'usr/lib/way-agentic/{member}'] = data
            expected[f'etc/way-agentic/{member[len("examples/"):]}'] = data
        elif member == 'way-user-failed@.service':
            expected[f'etc/systemd/user/{member}'] = data
        elif member.endswith('.service'):
            expected[f'etc/systemd/system/{member}'] = data
        elif member == '50-way-agentic.rules':
            expected[f'etc/polkit-1/rules.d/{member}'] = data
        elif member != 'install-guest.sh':
            expected[f'usr/lib/way-agentic/{member}'] = data
    expected[AGENTIC_RECORD] = ''.join(manifest).encode()
    return expected


def staged_members(root, folder, wanted, source):
    """A staged folder against the exact set of files that may be staged there: every other
    member is refused whatever its bytes, and every missing one; an absent folder holds none."""
    staged = root / folder
    present = set()
    if staged.is_symlink() or (staged.exists() and not staged.is_dir()):
        return [(folder, 'not a folder')]
    if staged.is_dir():
        present = {str(path.relative_to(staged)) for path in staged.rglob('*')
                   if not path.is_dir() or path.is_symlink()}
    return ([(f'{folder}/{name}', f'not a tracked file of {source}') for name in sorted(present - wanted)] +
            [(f'{folder}/{name}', f'a tracked file of {source} that is not staged')
             for name in sorted(wanted - present)])


def staged_compiled(folder):
    """Every entry of a staged payload that the staging check refuses, as (relative path, why):
    a file that begins as an ELF object or an object archive, an entry that is not a regular file
    or a folder, a member of extension/ that is not a tracked file of desktop/extension, a
    tracked one that is missing there, or a missing or changed third-party notice index."""
    root = Path(folder)
    found = staged_members(root, 'extension', tracked_extension(), 'desktop/extension')
    manifest = root / 'manifest'
    staged_commit = None
    if manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 1024 * 1024:
        lines = manifest.read_bytes().splitlines()
        commits = [line for line in lines if line.startswith(b'outer_commit=')]
        if len(commits) == 1:
            match = re.fullmatch(rb'outer_commit=([0-9a-f]{40})', commits[0])
            if match:
                staged_commit = match[1].decode('ascii')
    if staged_commit is None:
        found.append(('manifest', 'the staged manifest names no one outer commit'))
    notice_name = 'guest/THIRD-PARTY-NOTICES.tsv'
    notice = root / notice_name
    if not notice.is_file() or notice.is_symlink():
        found.append((notice_name, 'the tracked notice index is not staged'))
    elif staged_commit is not None:
        committed = subprocess.run(['git', 'show',
                                    staged_commit + ':image/debian/THIRD-PARTY-NOTICES.tsv'],
                                   cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   check=False)
        if committed.returncode != 0:
            found.append((notice_name, 'the committed notice index is unavailable'))
        elif notice.read_bytes() != committed.stdout:
            found.append((notice_name, 'the staged notice index differs from the committed file'))
    # The agentic image's folder, where it is staged (services/agentic/image.sh): its runtime files
    # exactly, and no program (on the Debian base the guest builds them).
    if (root / 'agentic').exists() or (root / 'agentic').is_symlink():
        found += staged_members(root, 'agentic', agentic_members(), 'services/agentic')
    for path in sorted(root.rglob('*')):
        mode = path.lstat().st_mode
        name = str(path.relative_to(root))
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            found.append((name, 'not a regular file'))
            continue
        with path.open('rb') as stream:
            head = stream.read(8)
        if head[:4] == b'\x7fELF':
            found.append((name, 'an ELF object'))
        elif head == b'!<arch>\n':
            found.append((name, 'an archive of objects'))
    return found


def load_reader():
    spec = importlib.util.spec_from_file_location('way_packages_disk',
                                                  ROOT / 'tests/way-reprobuild/check.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def entries(path):
    return [line.split() for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def listed(kind):
    names = set()
    for row in entries(PACKAGES / 'preview.list'):
        if len(row) == 1 or row[1] == kind:
            names.add(row[0])
    return names


def refused(state):
    return [row[0] for row in entries(PACKAGES / 'refused.list') if row[2] == state]


def own():
    """This project's own packages (own.list), installed from the staged brand/*.deb files."""
    return {row[0] for row in entries(PACKAGES / 'own.list')}


def archive():
    values = {}
    for line in (ROOT / 'tools/instance/debian/image.env').read_text().splitlines():
        match = re.fullmatch(r'(WL_ARCHIVE_[A-Z_]+)="([^"]*)"', line.strip())
        if match:
            values[match[1]] = match[2]
    # The snapshot time is the pin file's (tools/instance/base.sh reads it so).
    pins = (ROOT / 'tools/instance/debian/archive-pins').read_text()
    values['WL_ARCHIVE_SNAPSHOT'] = re.findall(r'^snapshot (\S+)$', pins, re.M)[0]
    return values


def pinned_indexes(values):
    """The Debian base's pinned signed indexes: APT's file name of each, at the pinned snapshot
    -> (<archive>/<suite>, its pinned SHA-256)."""
    addresses = {values[key].rstrip('/').rsplit('/', 1)[-1]: values[key].rstrip('/')
                 for key in ('WL_ARCHIVE_URL', 'WL_ARCHIVE_SECURITY_URL')}
    found = {}
    for line in (ROOT / 'tools/instance/debian/archive-pins').read_text().splitlines():
        words = line.split()
        if words[:1] == ['index'] and len(words) == 4:
            archive_name, _, suite = words[1].partition('/')
            address = re.sub(r'^https://', '', addresses.get(archive_name, 'unknown-archive/' + archive_name))
            name = f'{address}/{values["WL_ARCHIVE_SNAPSHOT"]}/dists/{suite}/InRelease'.replace('/', '_')
            found[name] = (words[1], words[3])
    return found


def archive_urls(values):
    """The address of each archive the image's entry names, at the snapshot."""
    snapshot = values['WL_ARCHIVE_SNAPSHOT']
    return [values['WL_ARCHIVE_URL'].rstrip('/') + '/' + snapshot + '/',
            values['WL_ARCHIVE_SECURITY_URL'].rstrip('/') + '/' + snapshot + '/']


def canonical(path):
    path = path.strip('/')
    head, _, rest = path.partition('/')
    if head in MERGED:
        return MERGED[head] + ('/' + rest if rest else '')
    return path


def our_hashes(manifests):
    hashes, release = set(), None
    for manifest in manifests:
        for line in Path(manifest).read_text().splitlines():
            match = re.fullmatch(r'([0-9a-f]{64})  \S+', line)
            if match:
                hashes.add(match[1])
            elif line.startswith('kernel_release='):
                release = line.split('=', 1)[1]
    return hashes, release


class Tree:
    """The regular files of one ext4 file system of the image, by path."""

    def __init__(self, partition, prefix=''):
        self.system = ext4.Ext4(partition)
        self.files = {}
        for inode, _ in self.system.files():
            for names in self.system.names_of[inode.number]:
                self.files[prefix + '/'.join(names)] = inode

    def read(self, path, limit=None):
        return self.system.read(self.files[path], limit)

    def text(self, path):
        return self.read(path).decode('utf-8', 'replace') if path in self.files else ''


def gpt(reader, image, scratch, size):
    """(type, unique GUID, name, start, length) for every partition, from the image."""
    header = reader.nbd_bytes(image, scratch, 512, 512)
    found = []
    entries_lba, count, entry_size = struct.unpack_from('<QII', header, 72)
    table = reader.nbd_bytes(image, scratch, entries_lba * 512, count * entry_size)
    for index, start, length, _ in reader.gpt_partitions(image, scratch, size):
        entry = table[index * entry_size:(index + 1) * entry_size]
        found.append((uuid.UUID(bytes_le=entry[:16]), uuid.UUID(bytes_le=entry[16:32]),
                      entry[56:128].decode('utf-16le').rstrip('\0'), start, length))
    return found, uuid.UUID(bytes_le=header[56:72])


def sysctl_key(line):
    line = line.strip()
    if not line or line[0] in '#;' or '=' not in line:
        return None
    return line.split('=', 1)[0].strip().lstrip('-').replace('/', '.')


def dpkg_status(text):
    packages = {}
    for block in text.split('\n\n'):
        fields = dict(re.findall(r'^([A-Za-z-]+): (.*)$', block, re.M))
        if 'Package' in fields:
            packages[fields['Package']] = (fields.get('Status', ''), fields.get('Version', ''))
    return packages


def elf_links(data):
    """The interpreter and needed libraries of a 64-bit little-endian ELF executable."""
    if data[4:6] != b'\x02\x01':
        raise ValueError('not a 64-bit little-endian ELF object')
    phoff, = struct.unpack_from('<Q', data, 32)
    phentsize, phnum = struct.unpack_from('<HH', data, 54)
    interpreter, dynamic, loads = None, None, []
    for index in range(phnum):
        kind, _, offset, vaddr, _, filesz, _, _ = struct.unpack_from(
            '<IIQQQQQQ', data, phoff + index * phentsize)
        if kind == 3:
            interpreter = data[offset:offset + filesz].split(b'\0', 1)[0].decode()
        elif kind == 2:
            dynamic = (offset, filesz)
        elif kind == 1:
            loads.append((vaddr, offset, filesz))
    needed, strtab = [], None
    if dynamic:
        for position in range(dynamic[0], dynamic[0] + dynamic[1], 16):
            tag, value = struct.unpack_from('<qQ', data, position)
            if tag == 0:
                break
            if tag == 1:
                needed.append(value)
            elif tag == 5:
                strtab = next(offset + value - vaddr for vaddr, offset, size in loads
                              if vaddr <= value < vaddr + size)
    names = [data[strtab + at:data.index(b'\0', strtab + at)].decode() for at in needed]
    return interpreter, names


def guest_record(text):
    """/etc/way/guest-built: path -> sha256, and the recorded tools and compilers."""
    built, tools, compilers = {}, {}, {}
    for line in text.splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  /(\S+)', line)
        if match:
            built[match[2]] = match[1]
        elif (match := re.fullmatch(r'# tool (\S+) (\S+)', line)):
            tools[match[1]] = match[2]
        elif (match := re.fullmatch(r'# compiler (gcc|rustc) (.+)', line)):
            compilers[match[1]] = match[2]
    return built, tools, compilers


class Judge:
    def __init__(self, kind, manifests, agentic=False):
        self.kind = kind
        # The agentic image, by the caller's word (--agentic), never by what the disk holds.
        self.agentic = agentic
        self.failures, self.notes = [], []
        self.ours, self.release = our_hashes(manifests)
        self.outer = manifest_commits(manifests)[0]
        self.archive = archive()
        self.work = None
        self.versions = {}
        self.unjudged = 0

    def fail(self, message):
        self.failures.append(message)

    def route_kind(self):
        """(agentic, the agentic client's expected bytes): the caller's word (--agentic) and, on
        the agentic image, the client's bytes at the commit the manifests name (as rule A1 reads
        the agentic package). Without the commit or its file the bytes are None, which the route's
        judgment refuses."""
        agentic = getattr(self, 'agentic', None)
        if agentic is not True:
            return agentic, None
        if '_agentic_client' not in self.__dict__:
            commit, self._agentic_client = getattr(self, 'outer', None), None
            if commit:
                try:
                    self._agentic_client = agentic_expected(commit).get(action_route.AGENTIC_ACTION)
                except (Unlisted, subprocess.CalledProcessError, OSError):
                    pass
        return True, self._agentic_client

    def shipment(self, trees):
        """The finished root contains no private-walk, mock, or fault-injection artifact."""
        route_kind = self.route_kind()
        for tree in trees:
            try:
                for finding in shipguard.findings(tree, route_kind=route_kind):
                    self.fail(f'shipment: {finding}')
            except Exception as error:
                detail = ' | '.join(str(error).splitlines())
                self.fail(f'shipment: guard could not judge image: {detail}')
        # The build checks its kernel before staging; check the shipped bytes too.
        kernels = [(tree, path) for tree in trees for path in tree.files
                   if path.startswith('boot/vmlinuz-')]
        for tree, path in kernels:
            kernel = self.work / 'shipment-kernel'
            kernel.write_bytes(tree.read(path))
            result = subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'tools/product-kernel.py'),
                                     str(kernel), 'shipped kernel'], capture_output=True, text=True)
            kernel.unlink()
            if result.returncode:
                self.fail(f'shipment: {path}: {result.stdout.strip() or result.stderr.strip()}')

    def layout(self, partitions, disk_guid, labels):
        names = {kind: name for kind, _, name, _, _ in partitions}
        wanted_names = reproducible.layout_names(BASES[BASE]['boot'])
        if set(names) != set(wanted_names):
            self.fail(f'partition types {sorted(map(str, names))} are not this base\'s layout')
        for kind, wanted in wanted_names.items():
            if names.get(kind) != wanted:
                self.fail(f'partition {kind} is named {names.get(kind)!r}, not {wanted!r}')
        for text in list(names.values()) + list(labels.values()):
            if 'cloudimg' in text.lower():
                self.fail(f'a name of the cloud image is left: {text!r}')
        if labels.get('root') != ROOT_LABEL:
            self.fail(f'root file system label is {labels.get("root")!r}, not {ROOT_LABEL!r}')
        if disk_guid == uuid.UUID('00000000-0000-0000-0000-000000000000'):
            self.fail('the disk has no GUID')

    def packages(self, tree):
        status = dpkg_status(tree.text('var/lib/dpkg/status'))
        odd = sorted(name for name, (state, _) in status.items() if state != 'install ok installed')
        if odd:
            self.fail(f'packages not plainly installed: {odd[:10]}')
        have = {name for name, (state, _) in status.items() if state == 'install ok installed'}
        want = listed(self.kind) | own()
        if have != want:
            self.fail(f'installed packages differ from preview.list and own.list ({self.kind}): missing '
                      f'{sorted(want - have)[:15]}, extra {sorted(have - want)[:15]}')
        bad = sorted(name for name in have
                     if any(fnmatch.fnmatchcase(name, glob) for glob in refused('refused')))
        if bad:
            self.fail(f'refused packages installed: {bad}')
        deferred = sorted(name for name in have
                          if any(fnmatch.fnmatchcase(name, glob) for glob in refused('way-brand')))
        if deferred:
            self.notes.append(f'{len(deferred)} packages wait for unit way-brand: {" ".join(deferred)}')
        recorded = dict(line.split('\t', 1) for line in
                        tree.text('etc/way/distribution-packages').splitlines() if '\t' in line)
        if recorded != {name: version for name, (_, version) in status.items()}:
            self.fail('/etc/way/distribution-packages differs from the package database')
        self.versions = {name: version for name, (state, version) in status.items()
                         if state == 'install ok installed'}
        return status

    def sources(self, tree):
        values = self.archive
        urls = archive_urls(values)
        sources_path = BASES[BASE]['sources']
        pin_file = BASES[BASE]['pin']
        others = sorted(path for path in tree.files
                        if path.startswith('etc/apt/sources.list.d/') and path != sources_path)
        if others:
            self.fail(f'other archive entries: {others}')
        stanzas = [block for block in re.split(r'\n\s*\n', tree.text(sources_path))
                   if re.search(r'^Types:', block, re.M)]
        if not stanzas:
            self.fail('no archive entry')
        named = []
        for block in stanzas:
            if not re.search(r'^Enabled: no$', block, re.M):
                self.fail('the archive entry is enabled')
            named.append(re.findall(r'^URIs: (.*)$', block, re.M))
        # One entry per archive, each naming that archive at the snapshot, in order.
        if named != [[url] for url in urls]:
            self.fail(f'the archive entry does not name the snapshot {" ".join(urls)}')
        if any(line.strip() and not line.lstrip().startswith('#')
               for line in tree.text('etc/apt/sources.list').splitlines()):
            self.fail('/etc/apt/sources.list has an entry')
        # APT preferences: this project's two files and no other (an owner for each).
        strangers = sorted(path for path in tree.files if path.startswith('etc/apt/preferences.d/')
                           and path not in (PREFERENCES, BOOT_PIN))
        if strangers or tree.text('etc/apt/preferences').strip():
            self.fail(f'APT preferences of no owner: {strangers or ["etc/apt/preferences"]}')
        if BOOT_PIN not in tree.files or tree.read(BOOT_PIN) != pin_file.read_bytes():
            self.fail(f'{BOOT_PIN} is missing or not the project\'s ({pin_file.relative_to(ROOT)})')
        preference = tree.text(PREFERENCES)
        pinned = set(re.findall(r'^Package: (.*)$', preference, re.M)[0].split()) \
            if 'Package: ' in preference else set()
        if not set(refused('refused')) <= pinned or 'Pin-Priority: -1' not in preference:
            self.fail('the APT preference that refuses the refused packages is missing or short')
        shipped = [path for path in tree.files
                   if path.startswith('var/lib/apt/lists/') and not path.endswith('/lock')]
        if shipped:
            self.fail(f'package indexes are shipped: {shipped[:3]}')
        snapshot = values['WL_ARCHIVE_SNAPSHOT']
        manifest = re.findall(r'^archive_snapshot=(.*)$', tree.text('etc/way/image-manifest'), re.M)
        record = re.findall(r'^snapshot=(.*)$', tree.text('etc/way/archive-snapshot'), re.M)
        if manifest != [snapshot] or record != [snapshot]:
            self.fail(f'the image records snapshot {manifest} / {record}, not {snapshot}')
        if f'kind={self.kind}' not in tree.text('etc/way/archive-snapshot').splitlines():
            self.fail('the image records another kind')
        self.sealed_indexes(tree.text('etc/way/archive-snapshot'))

    def sealed_indexes(self, record):
        """The Debian base: the signed indexes in use at the seal (their SHA-256, as the seal
        recorded them) are the pinned ones of tools/instance/debian/archive-pins, every one and
        no other."""
        pins, sealed = pinned_indexes(self.archive), {}
        for line in record.splitlines():
            match = re.fullmatch(r'([0-9a-f]{64})  (\S+)', line)
            if match and match[2] in sealed:
                self.fail(f'the seal records the index {match[2]} twice')
            elif match:
                sealed[match[2]] = match[1]
            elif not re.fullmatch(r'[a-z_]+=\S+(?: \S+)*', line):
                self.fail(f'the seal\'s record has a line of no known form: {line[:80]!r}')
        for name, (index, digest) in sorted(pins.items()):
            if name not in sealed:
                self.fail(f'the seal records no digest of the pinned index {index}')
            elif sealed[name] != digest:
                self.fail(f'the seal records the index {index} with sha256 {sealed[name]}, not its pin {digest}')
        extra = sorted(set(sealed) - set(pins))
        if extra:
            self.fail(f'the seal records indexes that no pin names: {extra[:3]}')

    def table(self, reader, image, scratch, size, manifests):
        """N4 (the Debian base): the disk is the tracked layout's, byte for byte: its size, the
        protective MBR record and both GPT copies as image/disklayout.py writes them from the
        layout and the manifest's commits; and nothing but zeros between and around the
        partitions (the loader's MBR code, bytes 0 to 439, and the partitions themselves aside)."""
        outer, kernel = manifest_commits(manifests)
        if not outer or not kernel:
            self.fail('the manifest names no outer and kernel commit: the layout\'s identifiers cannot be checked')
            return
        layout = disklayout.load(LAYOUT)
        if size != layout['disk']:
            self.fail(f'the disk is {size} bytes, the layout {layout["disk"]}')
            return
        record, primary, backup = disklayout.table(layout, outer, kernel)
        if reader.nbd_bytes(image, scratch, 440, 72) != b'\0' * 6 + record or \
                reader.nbd_bytes(image, scratch, 512, len(primary)) != primary or \
                reader.nbd_bytes(image, scratch, size - len(backup), len(backup)) != backup:
            self.fail('the partition table is not the one image/disklayout.py writes from the layout and the commits')
            return
        spans = sorted((part['first'] * 512, (part['last'] + 1) * 512) for part in layout['partitions'])
        cursor = 512 + len(primary)
        for start, end in spans + [(size - len(backup), size)]:
            if start > cursor and reader.nbd_bytes(image, scratch, cursor, start - cursor).count(0) != start - cursor:
                self.fail(f'data outside the partitions, between bytes {cursor} and {start}')
                return
            cursor = max(cursor, end)

    def builder_identity(self, tree, base_env):
        """N5 (the Debian base): nothing of the builder or of the bootstrap tool is in the root:
        its own host name and resolver link, an empty machine-id, no SSH host key, no cloud account,
        no file of the builder's or the tool's, no /etc file naming the builder's root partition."""
        system = tree.system
        brand = (ROOT / 'brand/brand.conf').read_text()
        host = re.findall(r'^DEFAULT_HOSTNAME="?([a-z0-9-]+)"?$', brand, re.M)
        if tree.text('etc/hostname') != f'{host[0] if host else ""}\n':
            self.fail(f'the host name is {tree.text("etc/hostname").strip()!r}, not the brand\'s')
        if 'way-instance' in tree.text('etc/hosts') or 'way-instance' in tree.text('etc/hostname'):
            self.fail('the builder\'s host name is in etc/hosts or etc/hostname')
        found = lookup(system, 'etc/resolv.conf')
        if not found or found[1] != stat.S_IFLNK or link_target(system, found[0]) != RESOLVER_LINK:
            self.fail(f'etc/resolv.conf is not the link to {RESOLVER_LINK} (the builder\'s resolver?)')
        if 'etc/machine-id' not in tree.files or tree.files['etc/machine-id'].size:
            self.fail('etc/machine-id is not there and empty')
        keys = sorted(path for path in tree.files if path.startswith('etc/ssh/ssh_host_'))
        if keys:
            self.fail(f'SSH host keys in the image: {keys[:3]}')
        account = re.findall(r'^WL_INSTANCE_USER="([a-z0-9-]+)"$', base_env, re.M)
        for path in ('etc/passwd', 'etc/group', 'etc/shadow', 'etc/gshadow'):
            if account and re.search(rf'^{account[0]}:', tree.text(path), re.M):
                self.fail(f'the cloud image\'s account {account[0]} is in {path}')
        left = [path for path in BUILDER_LEFTOVERS if lookup(system, path)]
        if left:
            self.fail(f'files of the builder or of the bootstrap tool are in the root: {left}')
        partuuid = re.findall(r'^WL_INSTANCE_ROOT_PARTUUID="([0-9a-f-]{36})"$', base_env, re.M)
        if partuuid:
            named = [path for path, inode in tree.files.items() if path.startswith('etc/') and inode.size <= 1024 * 1024
                     and partuuid[0].encode() in tree.read(path)]
            if named:
                self.fail(f'files of /etc name the builder\'s root partition: {named[:3]}')

    def package_database(self, tree):
        """N6 (the Debian base): the package database is the bootstrap's: every package in it is
        installed (the rule above) and has its file list, and no file list belongs to no package."""
        status = dpkg_status(tree.text('var/lib/dpkg/status'))
        lists = {path[len('var/lib/dpkg/info/'):-len('.list')].split(':')[0] for path in tree.files
                 if path.startswith('var/lib/dpkg/info/') and path.endswith('.list')}
        missing = sorted(set(status) - lists)
        if missing:
            self.fail(f'packages without their file list: {missing[:5]}')
        stray = sorted(lists - set(status))
        if stray:
            self.fail(f'file lists of no installed package (a purge left them): {stray[:5]}')

    def package_files(self, tree):
        """N2 (the Debian base): every file a package installed is there and is that package's
        file: its MD5 as dpkg recorded it (.md5sums), a diverted one at the place it was diverted
        to; every configuration file of a package as dpkg recorded it (Conffiles; a diverted one
        likewise at its diverted place), unless
        image/debian/conffile-edits names it, with its reason, as an edit of this project's: there,
        and only there, a configuration file may differ or be absent (one entry, one exact path)."""
        edits = {row[0] for row in entries(ROOT / 'image/debian/conffile-edits')}
        # dpkg's diversions (records of three lines: the path, where it is diverted to, the package
        # that holds the diversion). As dpkg matches them: by the literal path (a diversion of a
        # /lib path, as usr-is-merged keeps, is not one of the /usr path); a package's file at a
        # diverted path is at the diverted place unless the package holds the diversion itself.
        diverted = {}
        lines = tree.text('var/lib/dpkg/diversions').splitlines()
        for index in range(0, len(lines) - 2, 3):
            diverted[lines[index].lstrip('/')] = (lines[index + 1].lstrip('/'), lines[index + 2])
        wrong, missing, checked = [], [], 0
        for path in sorted(tree.files):
            if not (path.startswith('var/lib/dpkg/info/') and path.endswith('.md5sums')):
                continue
            package = path.removeprefix('var/lib/dpkg/info/').removesuffix('.md5sums').split(':')[0]
            for line in tree.text(path).splitlines():
                digest, _, name = line.partition('  ')
                if name in diverted and diverted[name][1] != package:
                    name = diverted[name][0]
                name = canonical(name)
                if name not in tree.files:
                    missing.append(name)
                    continue
                checked += 1
                if hashlib.md5(tree.read(name)).hexdigest() != digest:
                    wrong.append(name)
        # The removals dpkg records (remove-on-upgrade: the package declares the file must not
        # exist) are taken only as image/debian/conffile-removals names them, path and package:
        # the image's status is the image's own and authenticates nothing.
        removals = {(row[0], row[1]) for row in entries(ROOT / 'image/debian/conffile-removals')}
        flagged, installed = set(), set()
        for block in tree.text('var/lib/dpkg/status').split('\n\n'):
            package = re.search(r'^Package: (\S+)$', block, re.M)
            package = package[1] if package else '?'
            if re.search(r'^Status: install ok installed$', block, re.M):
                installed.add(package)
            conffiles = re.search(r'^Conffiles:\n((?: .*\n?)*)', block, re.M)
            for line in (conffiles[1].splitlines() if conffiles else []):
                fields = line.split()
                if len(fields) < 2:
                    continue
                if 'remove-on-upgrade' in fields[2:]:
                    flagged.add((fields[0], package))
                    name = canonical(fields[0])
                    if (fields[0], package) not in removals:
                        wrong.append(f'{name} ({package}): recorded as remove-on-upgrade, not one of '
                                     'image/debian/conffile-removals')
                    elif name in tree.files:
                        wrong.append(f'{name} ({package}): its package removes it, and it is there')
                    continue
                # obsolete: no longer shipped, kept if it is there (dpkg's own flag): a fresh root
                # installs no older version, so it has none.
                if 'obsolete' in fields[2:]:
                    wrong.append(f'{canonical(fields[0])} ({package}): an obsolete configuration file record in a fresh root')
                    continue
                if fields[0] in edits:
                    continue
                # A diverted configuration file is where dpkg put it, as for the files above: at
                # the diverted place unless the package holds the diversion itself (this project's
                # waylinux-base-files diverts base-files' /etc/issue and /etc/issue.net).
                name = fields[0].lstrip('/')
                if name in diverted and diverted[name][1] != package:
                    name = diverted[name][0]
                name = canonical(name)
                if name not in tree.files:
                    missing.append(name)
                    continue
                checked += 1
                if hashlib.md5(tree.read(name)).hexdigest() != fields[1]:
                    wrong.append(name)
        for path, package in sorted(removals):
            if package in installed and (path, package) not in flagged:
                wrong.append(f'{canonical(path)} ({package}): image/debian/conffile-removals names it, and the '
                             'installed package does not record it as remove-on-upgrade')
        if missing:
            self.fail(f'files packages installed are missing: {missing[:5]}')
        if wrong:
            self.fail(f'files that differ from what their package installed: {wrong[:5]}')
        self.notes.append(f'package files checked against dpkg\'s record: {checked}')

    def cloud_leftovers(self, tree):
        """The Debian base: no file of /etc whose path names the cloud image (its release note, a
        loader fragment: files no package owns, which the rule on program files does not see)."""
        left = sorted(path for path in tree.files if path.startswith('etc/') and 'cloud' in path.lower())
        if left:
            self.fail(f'files of the cloud image remain in /etc: {left[:5]}')

    def orphan_bytecode(self, tree):
        """The Debian base: no compiled Python file (__pycache__/<name>.<tag>.pyc) whose source
        <name>.py beside its folder is not a regular file, or a link that resolves inside the image
        to a regular file: the remains of a purged package (no Debian package
        ships compiled files; they are made at installation from the sources it ships)."""
        orphans, listed = [], {}

        def listing(number):
            if number not in listed:
                listed[number] = {name: (child, kind) for child, kind, name in
                                  tree.system.entries(tree.system.inode(number))}
            return listed[number]

        def regular(path):
            """Whether the path, its links followed inside the image (Debian ships some sources
            as links: python3.13's sitecustomize.py and _sysconfigdata__*.py), is a regular
            file of the image; a dangling link, a directory or a loop is not."""
            parts, folders, hops = [part for part in path.split('/') if part], [2], 0
            while parts:
                part = parts.pop(0)
                if part == '.':
                    continue
                if part == '..':
                    folders = folders[:-1] or [2]
                    continue
                if part not in listing(folders[-1]):
                    return False
                child, kind = listing(folders[-1])[part]
                if kind == stat.S_IFLNK:
                    hops += 1
                    inode = tree.system.inode(child)
                    if hops > 40 or inode.size > 4096:
                        return False
                    fast = inode.size < 60 and not inode.flags & (ext4.EXTENTS_FL | ext4.INLINE_FL)
                    target = (inode.block[:inode.size] if fast else tree.system.read(inode)).decode(
                        'utf-8', 'surrogateescape')
                    if target.startswith('/'):
                        folders = [2]
                    parts = [piece for piece in target.split('/') if piece] + parts
                elif kind == stat.S_IFDIR:
                    folders.append(child)
                else:
                    return kind == stat.S_IFREG and not parts
            return False
        for path in tree.files:
            parent, _, name = path.rpartition('/')
            if not parent.endswith('__pycache__') or not name.endswith('.pyc'):
                continue
            folder = parent[:-len('__pycache__')].rstrip('/')
            if not regular(f'{folder}/{name.split(".", 1)[0]}.py'):
                orphans.append(path)
        if orphans:
            self.fail(f'compiled Python files without their source: {sorted(orphans)[:5]}')

    def apparmor_files(self, tree):
        """The Debian base: every regular file of /etc/apparmor.d, where the image's AppArmor
        loads its policy at boot, is a package's file (dpkg's file lists) or one that
        image/debian/root-files names; this project stages no profile of its own there."""
        owned = set()
        for path in tree.files:
            if path.startswith('var/lib/dpkg/info/') and path.endswith('.list'):
                owned.update(canonical(line) for line in tree.text(path).splitlines() if line)
        globs = [line.split()[0] for line in (ROOT / 'image/debian/root-files').read_text().splitlines()
                 if line.strip() and not line.startswith('#')]
        unknown = sorted(path for path in tree.files if path.startswith('etc/apparmor.d/') and
                         canonical(path) not in owned and
                         not any(fnmatch.fnmatchcase(path, glob) for glob in globs))
        if unknown:
            self.fail(f'files of /etc/apparmor.d that no package owns and image/debian/root-files does not name: {unknown[:5]}')

    def exposure(self, tree):
        ours = (ROOT / 'image/guest' / Path(EXPOSURE).name).read_bytes()
        if EXPOSURE not in tree.files or tree.read(EXPOSURE) != ours:
            self.fail(f'{EXPOSURE} is missing or not the project\'s')
            return
        keys = {sysctl_key(line) for line in ours.decode().splitlines() if sysctl_key(line)}
        name = Path(EXPOSURE).name
        later = [path for path in tree.files if path.startswith(SYSCTL_DIRS) and
                 path.endswith('.conf') and Path(path).name > name]
        for path in sorted(later) + ['etc/sysctl.conf']:
            touched = {sysctl_key(line) for line in tree.text(path).splitlines()} & keys
            if touched:
                self.fail(f'{path} sets {sorted(touched)} after the image\'s own settings')

    def action_route(self, tree):
        """Rule R1: the image's one route for ai's exact restart request, by the caller's word
        (--agentic, which must agree with the agentic manifest on the disk), judged by
        image/packages/action_route.py: every file of the route by its whole bytes (the agentic
        client by the commit's, as rule A1 reads it), its mode, its owner (0:0) and its one name,
        and every folder on its way (a real folder, 0:0, no group or other write), so a wrapper
        that names the client and then runs anything but ai is refused; neither image falls back
        to the other's route."""
        entry = action_route.tree_entry(tree.system, lookup)
        for problem in action_route.findings(entry, tree.read, *self.route_kind()):
            self.fail(problem)

    def programs(self, trees):
        owned, recorded = set(), {}
        root = trees[0]
        for path in root.files:
            if path.startswith('var/lib/dpkg/info/') and path.endswith('.list'):
                owned.update(canonical(line) for line in root.text(path).splitlines() if line)
            elif path.startswith('var/lib/dpkg/info/') and path.endswith('.md5sums'):
                for line in root.text(path).splitlines():
                    digest, _, name = line.partition('  ')
                    recorded[canonical(name)] = digest
        copies = set(recorded.values())
        built, tools, compilers = guest_record(root.text('etc/way/guest-built'))
        policy = load_policy()
        expected = self.compilers(tools, compilers) if policy is not None else None
        modules = f'usr/lib/modules/{self.release}/' if self.release else None
        counts = dict(package=0, ours=0, built=0, module=0, copy=0)
        for tree in trees:
            for path in sorted(tree.files):
                if any(path.startswith(prefix) for prefix in FORBIDDEN):
                    self.fail(f'{path}: where build-machine files used to be copied')
                    continue
                inode = tree.files[path]
                if inode.size < 64 or tree.read(path, 4) != b'\x7fELF':
                    if path.startswith('opt/') and path not in built:
                        self.fail(f'{path}: neither a package\'s file nor built from staged sources')
                    continue
                data = tree.read(path)
                md5 = hashlib.md5(data).hexdigest()
                sha = hashlib.sha256(data).hexdigest()
                name = canonical(path)
                if name in owned:
                    if name in recorded and recorded[name] != md5:
                        self.fail(f'{path}: differs from the file its package installed')
                    counts['package'] += 1
                elif sha in self.ours:
                    self.fail(f'{path}: a program staged from the build machine (its hash is in a '
                              'staged manifest): on this base only programs built in the guest are admitted')
                elif built.get(path) == sha:
                    if policy is not None and not self.held(policy, expected, path, data):
                        continue
                    self.linked(root, owned, path, data)
                    # The Ask programs as the image carries them: the product, no test double
                    # and no test credential (way-aimode's rule, image/product_ai_check.py).
                    try:
                        product_ai_check.check_binary(path, data)
                    except ValueError as error:
                        self.fail(f'{path}: {error}')
                    counts['built'] += 1
                elif modules and name.startswith(modules):
                    counts['module'] += 1
                elif md5 in copies:
                    counts['copy'] += 1
                else:
                    self.fail(f'{path}: a program file of no package and not this project\'s')
        for path in built:
            if path not in root.files:
                self.fail(f'{path}: recorded as built in the guest but missing')
        if policy is not None:
            # The caller says which image this is (--agentic): the agentic one must carry its
            # manifest, both its programs and their rows; any other must carry none of them.
            agentic = self.agentic
            if agentic and AGENTIC_RECORD not in root.files:
                self.fail(f'/{AGENTIC_RECORD}: the agentic image does not carry its package\'s manifest')
            elif not agentic and AGENTIC_RECORD in root.files:
                self.fail(f'/{AGENTIC_RECORD}: the agentic package\'s manifest in an image that is not the agentic one')
            for path, row in sorted(policy.items()):
                if (row['recipe'] != AGENTIC or agentic) and path not in built:
                    self.fail(f'{row["name"]} (/{path}): a program of the policy not recorded as built in the guest')
                elif row['recipe'] == AGENTIC and not agentic and path in built:
                    self.fail(f'{row["name"]} (/{path}): a program of the agentic image in an image that is not it')
        return counts

    def agentic_text(self, tree):
        """The Debian agentic image (the one with /etc/way/agentic-manifest): its installed text
        at every path the package installs is the bytes of the commit the manifest names (rule
        A1), its manifest is the committed list, and its own folders hold no other file."""
        if not self.agentic:
            return 0
        if not self.outer:
            self.fail(f'/{AGENTIC_RECORD}: no outer commit in the manifests to judge the agentic text by')
            return 0
        try:
            expected = agentic_expected(self.outer)
        except (Unlisted, subprocess.CalledProcessError, OSError) as error:
            self.fail(f'/{AGENTIC_RECORD}: the commit {self.outer}\'s agentic files cannot be read: {error}')
            return 0
        for path, data in sorted(expected.items()):
            if path not in tree.files:
                self.fail(f'/{path}: an installed file of the agentic package is missing')
            elif tree.read(path) != data:
                self.fail(f'/{path}: differs from the commit {self.outer[:12]}\'s bytes (agentic package)')
        programs = {row_path for row_path, row in (load_policy() if POLICY.is_file() else {}).items()
                    if row['recipe'] == AGENTIC}
        for path in sorted(tree.files):
            if path.startswith(AGENTIC_FOLDERS) and path not in expected and path not in programs:
                self.fail(f'/{path}: a file in a folder of the agentic package that it does not install')
        return len(expected)

    def compilers(self, tools, compilers):
        """The compiler records a program built in the guest may carry, from the record, after
        checking that its C compiler is the distribution's own at the image's libgcc-s1 version."""
        vendor = VENDOR[BASE]
        gcc, rustc = compilers.get('gcc', ''), compilers.get('rustc', '')
        match = re.fullmatch(r'gcc \(' + vendor + r' ([^()\s]+)\) (\S+)', gcc)
        if not match:
            self.fail(f'/etc/way/guest-built: the C compiler recorded is not {vendor}\'s: {gcc[:80]!r}')
        elif match[1] != self.versions.get('libgcc-s1'):
            self.fail(f'/etc/way/guest-built: the C compiler recorded ({match[1]}) is not the version '
                      f'of the image\'s libgcc-s1 ({self.versions.get("libgcc-s1")})')
        match_rust = re.fullmatch(r'rustc (\d+\.\d+\.\d+) .*', rustc)
        if not match_rust or not tools.get('rustc', '').startswith(match_rust[1] + '+'):
            self.fail(f'/etc/way/guest-built: the Rust compiler recorded ({rustc[:80]!r}) is not '
                      f'the rustc package recorded ({tools.get("rustc")})')
        return {'c': 'GCC: ' + gcc[len('gcc '):] if gcc else None,
                'rust': 'rustc version ' + rustc[len('rustc '):] if rustc else None}

    def held(self, policy, expected, path, data):
        """A program built in the guest against its policy row (tools/linkpolicy.py on the file
        as the image carries it) and its compiler records; False when the file is refused."""
        row = policy.get(path)
        if row is None:
            self.fail(f'{path}: built in the guest but no row of image/programs.policy is installed there')
            return False
        file = Path(self.work) / 'program'
        file.write_bytes(data)
        done = subprocess.run([sys.executable, '-I', '-B', str(LINKPOLICY), '--policy', str(POLICY),
                               row['name'], str(file)], capture_output=True, text=True, check=False)
        file.unlink()
        lines = done.stdout.splitlines()
        if done.returncode not in (0, 4):
            self.fail(f'{path}: does not hold its policy row: '
                      f'{(lines or done.stderr.splitlines() or ["no verdict"])[-1][:300]}')
            return done.returncode != 3
        if done.returncode == 4:
            self.unjudged += 1
        prefix = f'linkpolicy: {row["name"]}: '
        records = [line[len(prefix + 'compiler (reported): '):] for line in lines
                   if line.startswith(prefix + 'compiler (reported): ')]
        strings = records[0].split('; ') if records and records[0] != 'none recorded' else []
        allowed = {value for value in expected.values() if value}
        if len(strings) >= 8 or not set(strings) <= allowed:
            self.fail(f'{path}: compiled by another compiler than the one recorded: '
                      f'{sorted(set(strings) - allowed)[:3]!r}'[:300])
        elif expected['c'] not in strings or (row['lang'] == 'rust' and expected['rust'] not in strings):
            self.fail(f'{path}: lacks the record of the compiler it was built with ({row["lang"]})')
        libraries = [line[len(prefix + 'static C library (reported): '):] for line in lines
                     if line.startswith(prefix + 'static C library (reported): ')]
        libc = f'{VENDOR[BASE]} GLIBC {self.versions.get("libc6")}'
        if libraries and libraries[0] not in ('none recorded', libc):
            self.fail(f'{path}: linked with another C library than the image\'s ({libc}): {libraries[0][:80]!r}')
        return True

    def linked(self, root, owned, path, data):
        interpreter, needed = elf_links(data)
        # A static program or shared object has no loader (its row, judged above, says which).
        if interpreter is not None and (
                interpreter != LOADER or canonical(interpreter) not in owned):
            self.fail(f'{path}: loader {interpreter!r} is not the image\'s')
        for library in needed:
            if not any(f'{folder}/{library}' in owned for folder in LIBRARY_DIRS):
                self.fail(f'{path}: needs {library}, which no package of the image provides')


def main():
    argv = sys.argv[1:]
    global LAYOUT  # pylint: disable=global-statement
    if argv == ['--agentic-members']:
        try:
            print('\n'.join(sorted(agentic_members())))
        except Unlisted as error:
            raise SystemExit(f'way-packages: FAIL {error}') from None
        return
    if argv[:1] == ['--payload']:
        if len(argv) != 2 or not Path(argv[1]).is_dir():
            raise SystemExit('usage: check.py --payload FOLDER')
        try:
            found = staged_compiled(argv[1])
        except Unlisted as error:
            print(f'way-packages: FAIL {error}', file=sys.stderr)
            sys.exit(1)
        for name, what in found[:20]:
            print(f'way-packages: FAIL staged {name}: {what}', file=sys.stderr)
        if found:
            print(f'way-packages: FAIL {len(found)} staged entries refused for the builder guest, '
                  'which builds from sources alone', file=sys.stderr)
            sys.exit(1)
        print('way-packages: PASS the staged payload: no file begins as an ELF object or an object '
              'archive, no link or special file, the extension holds its tracked files only; '
              'the notice index matches the payload\'s outer commit')
        return
    if argv[:1] == ['--base']:
        if argv[1:2] != ['debian']:
            raise SystemExit(f'way-packages: refused: no base {(argv[1:2] or [""])[0]!r}: the earlier base and its '
                             'image/packages lists have left the tree (slice C); only --base debian is judged')
        argv = argv[2:]
    # The disk layout the table is judged against (rule N4), image/debian/layout unless given
    # (the self-test's small one); the Debian base is the default.
    if argv[:1] == ['--layout'] and len(argv) > 1:
        LAYOUT, argv = Path(argv[1]), argv[2:]
    # --agentic: the agentic image (services/agentic/image.sh), its manifest the last one given.
    agentic = argv[:1] == ['--agentic']
    if agentic:
        argv = argv[1:]
    if len(argv) < 3 + agentic or argv[1] not in KINDS:
        raise SystemExit('usage: check.py [--base debian] [--layout LAYOUT] [--agentic] IMAGE.qcow2 standard|uefi '
                         'MANIFEST [MANIFEST ...] (with --agentic, the agentic manifest last)')
    image, kind, manifests = Path(argv[0]).resolve(), argv[1], argv[2:]
    reader = load_reader()
    scratch = reader.scratch_dir()
    reader.check_disk_space(scratch)
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)]))
    if info.get('format') != 'qcow2' or info.get('backing-filename'):
        raise SystemExit('check.py: the image must be a standalone qcow2')
    judge = Judge(kind, manifests, agentic)
    partitions, disk_guid = gpt(reader, image, scratch, info['virtual-size'])
    trees, labels = [], {}
    with tempfile.TemporaryDirectory(prefix='packages-', dir=scratch) as temporary:
        work = Path(temporary)
        for kind_guid, _, _, start, length in partitions:
            label = {reproducible.ROOT_TYPE: 'root', reproducible.BOOT_TYPE: 'boot'}.get(kind_guid)
            if not label:
                continue
            partition = work / label
            reader.ext4_partition(image, scratch, start, length, partition, [0])
            with partition.open('rb') as stream:
                stream.seek(1024 + 0x78)
                labels[label] = stream.read(16).split(b'\0', 1)[0].decode('ascii', 'replace')
            trees.append(Tree(partition, '' if label == 'root' else 'boot/'))
        if [tree for tree in trees if 'var/lib/dpkg/status' in tree.files] != trees[:1]:
            raise SystemExit('check.py: no root file system first in the image')
        judge.layout(partitions, disk_guid, labels)
        judge.table(reader, image, scratch, info['virtual-size'], manifests)
        status = judge.packages(trees[0])
        judge.builder_identity(trees[0], (ROOT / 'tools/instance/debian/image.env').read_text())
        judge.package_database(trees[0])
        judge.package_files(trees[0])
        judge.sources(trees[0])
        judge.exposure(trees[0])
        judge.action_route(trees[0])
        judge.cloud_leftovers(trees[0])
        judge.orphan_bytecode(trees[0])
        judge.apparmor_files(trees[0])
        judge.work = work
        try:
            judge.shipment(trees)
        except ValueError as error:
            judge.fail(f'shipment source rule: {error}')
        counts = judge.programs(trees)
        agentic_files = judge.agentic_text(trees[0])
        if agentic_files:
            judge.notes.append(f'agentic package: {agentic_files} installed files are the commit\'s bytes')
        for tree in trees:
            tree.system.close()
    for note in judge.notes:
        print(f'way-packages: note: {note}')
    if judge.failures:
        for failure in judge.failures[:40]:
            print(f'way-packages: FAIL {failure}', file=sys.stderr)
        print(f'way-packages: FAIL {len(judge.failures)} findings in {image.name}', file=sys.stderr)
        sys.exit(1)
    print(f'way-packages: PASS {image.name} base={BASE} kind={kind} packages={len(status)} '
          f'snapshot={judge.archive["WL_ARCHIVE_SNAPSHOT"]} elf: ' +
          ' '.join(f'{key}={value}' for key, value in counts.items()) +
          f' policy: {counts["built"]} held, {judge.unjudged} with a rule not judged on this compiler')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
