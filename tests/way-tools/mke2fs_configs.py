# SPDX-License-Identifier: GPL-3.0-or-later
"""mke2fs configurations a machine may hold, for the cases that show tools/toolroot-bin/mke2fs
(and mkfs.ext4) ignores them, and the geometry of an ext4 file system to compare what it made.

The hostile one is Debian's own /etc/mke2fs.conf, the file a clean Debian 13 machine has: it is
read out of the e2fsprogs package of the tool root's fetch cache (local/downloads/debian-toolroot,
the .deb whose version and SHA-256 the root's MANIFEST records), never from this machine's /etc.
It gives a file system below 512 MiB 1 KiB blocks, where Ubuntu's gives 4 KiB. Read with Python's
own ar and tar readers: no dpkg-deb, nothing unpacked but that one file."""

import hashlib
import io
import os
from pathlib import Path
import struct
import tarfile

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / 'local/downloads/debian-toolroot'
TOOLROOT = ROOT / 'local/toolroot-debian'
LIMIT = 64 * 1024 * 1024


def _manifest_entry(root, package):
    for line in (root / 'MANIFEST').read_text(encoding='ascii').splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[0] == package:
            return fields[1], fields[3]
    raise AssertionError(f'the tool root {root} lists no {package} in its MANIFEST: run sh tools/fetch-toolroot.sh')


def _ar_member(data, prefix):
    """The bytes of the first member of the ar archive data whose name starts with prefix."""
    if not data.startswith(b'!<arch>\n'):
        raise AssertionError('not a Debian package (no ar header)')
    place = 8
    while place + 60 <= len(data):
        header = data[place:place + 60]
        name = header[:16].decode('ascii').strip().rstrip('/')
        size = int(header[48:58].decode('ascii').strip())
        body = data[place + 60:place + 60 + size]
        if name.startswith(prefix):
            return body
        place += 60 + size + (size & 1)
    raise AssertionError(f'the package has no {prefix}* member')


def debian_config(dest, root=TOOLROOT, cache=CACHE):
    """Write Debian's etc/mke2fs.conf of the root's e2fsprogs package to dest; returns dest."""
    version, sha256 = _manifest_entry(root, 'e2fsprogs')
    name = f'e2fsprogs_{version.split(":", 1)[-1]}_amd64.deb'
    found = sorted(cache.glob(f'pool/*/*/e2fsprogs/{name}'))
    if not found:
        raise AssertionError(f'the fetch cache {cache} has no {name}: run sh tools/fetch-toolroot.sh')
    data = found[0].read_bytes()
    if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != sha256:
        raise AssertionError(f'{found[0]} is not the package the MANIFEST records ({sha256})')
    with tarfile.open(fileobj=io.BytesIO(_ar_member(data, 'data.tar')), mode='r:*') as archive:
        member = archive.getmember('./etc/mke2fs.conf')
        text = archive.extractfile(member).read(LIMIT)
    if b'blocksize = 1024' not in text:
        raise AssertionError("Debian's mke2fs.conf gives no 'small' type 1 KiB blocks: the case shows nothing")
    dest = Path(dest)
    dest.write_bytes(text)
    return dest


def hostile_configs(work):
    """[(what, path)]: Debian's file, the machine's own when it has one, and a file that does not
    exist (mke2fs then takes its built-in defaults)."""
    work = Path(work)
    found = [("Debian's /etc/mke2fs.conf", debian_config(work / 'debian-mke2fs.conf'))]
    if os.path.isfile('/etc/mke2fs.conf'):
        found.append(("this machine's /etc/mke2fs.conf", Path('/etc/mke2fs.conf')))
    found.append(('no file', work / 'no-such-mke2fs.conf'))
    return found


def geometry(image, offset=0):
    """What a configuration can change of an ext4 file system, from its superblock."""
    with open(image, 'rb') as stream:
        stream.seek(offset + 1024)
        block = stream.read(1024)
    if struct.unpack_from('<H', block, 0x38)[0] != 0xEF53:
        raise AssertionError(f'{image}: no ext4 superblock')
    u32 = lambda at: struct.unpack_from('<I', block, at)[0]  # noqa: E731
    u16 = lambda at: struct.unpack_from('<H', block, at)[0]  # noqa: E731
    return {
        'block size': 1024 << u32(0x18), 'blocks': u32(0x04), 'inodes': u32(0x00),
        'first data block': u32(0x14), 'blocks per group': u32(0x20), 'inodes per group': u32(0x28),
        'inode size': u16(0x58), 'compatible': hex(u32(0x5C)), 'incompatible': hex(u32(0x60)),
        'read-only compatible': hex(u32(0x64)), 'reserved descriptor blocks': u16(0xCE),
        'descriptor size': u16(0xFE), 'groups per flex group': 1 << block[0x174],
        'reserved blocks': u32(0x08), 'journal inode': u32(0xE0),
    }
