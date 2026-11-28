#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-ins for the host tests of the release tools that need no built image.

Small files with the structure the tools read and nothing that runs: a PE image, a
UKI, a kernel image with built-in certificates, a kernel module object, an initrd
archive and a GPT disk with an EFI, a boot and a root filesystem. Everything is
made by an ordinary user: nothing is mounted and no device is opened.
"""
import gzip
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 * 1024
TYPES = {'esp': 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b',
         'boot': 'bc13c2ff-59e6-4262-a352-b275fd6f7172',
         'root': '4f68bce3-e8cd-4db1-96e7-fbcaf984b709',
         'bios': '21686148-6449-6e6f-744e-656564454649',
         'other': '0fc63daf-8483-4772-8e79-3d69d8477de4'}
SBAT = b'sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim\n'


def run(*args, env=None, **kwargs):
    # A program by name may be one of the machine's file system tools the clean Debian VM installs
    # (sgdisk of gdisk: tools/debvm/packages.list), last on PATH, where Debian puts them (/usr/sbin,
    # which an ordinary user's PATH does not hold), as tests/way-tools/run.sh adds them. mke2fs is
    # tools/toolroot-bin's, first on PATH (tools/toolroot_path.py): the tool root's, with the tree's
    # pinned configuration. Those the VM does not install are taken from the tool root by path
    # (fat_image).
    env = dict(os.environ if env is None else env)
    env['PATH'] = os.pathsep.join(part for part in (env.get('PATH', os.defpath), '/usr/sbin', '/sbin') if part)
    result = subprocess.run([str(arg) for arg in args], capture_output=True, text=True, env=env, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{args[0]} failed: {result.stdout}{result.stderr}')
    return result


def pe_image(parts, headers=512, file_unit=512, memory_unit=4096):
    """A PE32+ image with these sections, in this order; `parts` maps names to bytes.

    A name longer than eight bytes goes to a string table after the sections, as a
    linker puts it.
    """
    size = 0x40 + 24 + 240 + 40 * len(parts)
    headers = max(headers, -(-size // file_unit) * file_unit)
    table, body, strings, pointer, address = b'', b'', b'', headers, memory_unit
    for name, data in parts.items():
        raw = -(-max(len(data), 1) // file_unit) * file_unit
        label = name.encode()
        if len(label) > 8:
            label, strings = b'/%d' % (4 + len(strings)), strings + label + b'\0'
        table += struct.pack('<8sIIIIIIHHI', label, len(data), address, raw, pointer,
                             0, 0, 0, 0, 0x40000040)
        body += data.ljust(raw, b'\0')
        pointer += raw
        address += -(-raw // memory_unit) * memory_unit
    if strings:
        strings = (struct.pack('<I', 4 + len(strings)) + strings).ljust(file_unit, b'\0')
    dos = b'MZ' + bytes(58) + struct.pack('<I', 0x40)
    coff = b'PE\0\0' + struct.pack('<HHIIIHH', 0x8664, len(parts), 0, pointer if strings else 0,
                                   0, 240, 0x0206)
    optional = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 0x20b, 14, 0, 0, len(body), 0,
                           memory_unit, memory_unit, 0x100000, memory_unit, file_unit,
                           0, 0, 0, 0, 0, 0, 0, address, headers, 0, 10, 0, 0, 0, 0, 0, 0, 16)
    return (dos + coff + optional + bytes(16 * 8) + table).ljust(headers, b'\0') + body + strings


def pe_checksum(data):
    """The PE checksum of a file: the folded 16-bit sum without the field, plus the length."""
    field = struct.unpack_from('<I', data, 0x3c)[0] + 24 + 64
    summed = data[:field] + bytes(4) + data[field + 4:] + bytes(len(data) % 2)
    total = 0
    for (word,) in struct.iter_unpack('<H', summed):
        total += word
        total = (total & 0xffff) + (total >> 16)
    return (((total & 0xffff) + (total >> 16)) + len(data)) & 0xffffffff


def stated_checksum(data):
    return struct.unpack_from('<I', data, struct.unpack_from('<I', data, 0x3c)[0] + 24 + 64)[0]


def with_checksum(data, value=None):
    data = bytearray(data)
    struct.pack_into('<I', data, struct.unpack_from('<I', data, 0x3c)[0] + 24 + 64,
                     pe_checksum(bytes(data)) if value is None else value)
    return bytes(data)


def kernel(certificates=(), filler=b'way test kernel'):
    """A PE image that is also a bzImage whose payload holds these certificates (DER)."""
    payload = gzip.compress(filler + b'\0' + b''.join(certificates), mtime=0)
    image = bytearray(pe_image({'.text': payload}, headers=1024))
    image[0x1f1] = 1
    image[0x1fe:0x200] = b'\x55\xaa'
    image[0x202:0x206] = b'HdrS'
    struct.pack_into('<II', image, 0x248, 0, len(payload))
    return bytes(image)


def uki(release, linux, initrd=b'', sbat=SBAT):
    return pe_image({'.osrel': b'ID=way-test\n', '.cmdline': b'quiet', '.uname': release.encode(),
                     '.sbat': sbat, '.linux': linux, '.initrd': initrd or b'\0'})


def shim(vendor):
    """A PE image that embeds a vendor certificate (DER) the way shim does."""
    return pe_image({'.text': b'way test shim',
                     '.vendor_cert': struct.pack('<IIII', len(vendor), 0, 16, 16 + len(vendor)) + vendor})


def module(name=b'way_test', this_module=True):
    """A relocatable ELF object; with `this_module` it has the section that makes it a module."""
    sections = [(b'', b'')]
    if this_module:
        sections.append((b'.gnu.linkonce.this_module', name.ljust(64, b'\0')))
    sections += [(b'.modinfo', b'name=' + name + b'\0license=GPL\0'), (b'.shstrtab', None)]
    strings = b''.join(section[0] + b'\0' for section in sections)
    body, table, offset = b'', b'', 64
    for label, data in sections:
        data = strings if data is None else data
        table += struct.pack('<IIQQQQIIQQ', strings.index(label + b'\0') if label else 0,
                             1 if label else 0, 0, 0, offset if label else 0, len(data), 0, 0, 1, 0)
        body += data
        offset += len(data)
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + bytes(9), 1, 62, 1, 0, 0,
                         offset, 0, 64, 0, 0, 64, len(sections), len(sections) - 1)
    return header + body + table


def small_object():
    """A 32-bit relocatable ELF object with no sections, as a boot loader module is to the audit."""
    return struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01' + bytes(9), 1, 3, 1, 0, 0, 0, 0,
                       52, 0, 0, 40, 0, 0)


SIGN_FILE = '''#!/usr/bin/env python3
# Stand-in for the kernel's scripts/sign-file: sign-file HASH KEY CERTIFICATE MODULE.
import struct, subprocess, sys
digest, key, certificate, module = sys.argv[1:5]
signature = subprocess.check_output(
    ['openssl', 'cms', '-sign', '-binary', '-noattr', '-nocerts', '-nosmimecap', '-outform', 'DER',
     '-md', digest, '-signer', certificate, '-inkey', key, '-in', module])
with open(module, 'ab') as target:
    target.write(signature + struct.pack('>BBBBB3xI', 0, 0, 2, 0, 0, len(signature)) +
                 b'~Module signature appended~\\n')
'''


def sign_file(folder):
    """An executable that signs a module as the kernel's sign-file does, in `folder`."""
    path = Path(folder) / 'sign-file'
    path.write_text(SIGN_FILE)
    path.chmod(0o700)
    return path


def cpio(members):
    """A newc archive of (name, bytes, mode[, inode, links]) members, with its trailer."""
    archive = b''
    for name, data, mode, *link in (*members, ('TRAILER!!!', b'', 0)):
        inode, links = link or (0, 1)
        archive += b'070701' + b''.join(b'%08X' % value for value in (
            inode, mode, 0, 0, links, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0))
        archive += name.encode() + b'\0'
        archive += bytes(-len(archive) % 4) + data
        archive += bytes(-len(archive) % 4)
    return archive


def identity(prefix, name, issuer=None, authority=False):
    """A throwaway key and certificate: self-signed, or issued by another one made here."""
    key, cert = Path(str(prefix) + '.key'), Path(str(prefix) + '.crt')
    extensions = Path(str(prefix) + '.ext')
    extensions.write_text('basicConstraints=critical,CA:' + ('TRUE' if authority else 'FALSE') + '\n')
    request = ['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-sha256',
               '-subj', '/CN=' + name, '-keyout', key]
    if issuer is None:
        run(*request, '-x509', '-days', '2', '-out', cert,
            *(('-addext', 'basicConstraints=critical,CA:TRUE') if authority else ()))
    else:
        csr = Path(str(prefix) + '.csr')
        run(*request, '-out', csr)
        run('openssl', 'x509', '-req', '-sha256', '-days', '2', '-in', csr,
            '-CA', str(issuer) + '.crt', '-CAkey', str(issuer) + '.key',
            '-set_serial', str(int.from_bytes(os.urandom(8), 'big')), '-extfile', extensions,
            '-out', cert)
        csr.unlink()
    extensions.unlink()
    return key, cert


def der(certificate):
    return subprocess.check_output(['openssl', 'x509', '-in', str(certificate), '-outform', 'DER'])


def tree(folder, files, epoch):
    """Write {path: bytes} below a folder, every file and directory dated `epoch`."""
    folder = Path(folder)
    folder.mkdir(parents=True)
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o644)
    for path in (folder, *folder.rglob('*')):
        os.utime(path, (epoch, epoch))
    return folder


def ext4_image(path, source, size, epoch, features=()):
    """An ext4 filesystem holding a folder's files, owned by root and dated `epoch`."""
    with open(path, 'wb') as target:
        target.truncate(size)
    run('mke2fs', '-q', '-F', '-t', 'ext4', *(('-O', ','.join(features)) if features else ()),
        '-E', 'root_owner=0:0', '-d', source, path,
        env={**os.environ, 'SOURCE_DATE_EPOCH': str(epoch)})
    return Path(path)


def set_root_owned(partition, guest, epoch):
    """Make one file root's, dated `epoch` in every time, as the image builder leaves a kernel."""
    fields = ['uid 0', 'gid 0']
    for name in ('ctime', 'atime', 'mtime', 'crtime'):
        fields += [f'{name} @{epoch}', f'{name}_extra 0']
    for field in fields:
        run('debugfs', '-w', '-R', f'set_inode_field {guest} {field}', partition)


def fat_image(path, files, size=40 * MIB):
    """A FAT32 filesystem holding {path: bytes}, made by the selected tool root's mkfs.vfat, mmd
    and mcopy (tools/toolroot_select.py), by path: a clean Debian machine has no dosfstools and
    no mtools."""
    with open(path, 'wb') as target:
        target.truncate(size)
    import toolroot_select  # pylint: disable=import-outside-toplevel
    # The root's character set modules (codepage 850) for its dosfstools and mtools.
    host = toolroot_select.host_env()
    run(toolroot_select.program('usr/sbin/mkfs.vfat', 'mkfs.vfat (dosfstools)'),
        '-F', '32', '-s', '1', '-S', '512', '-i', '57415931', path, env=host)
    mmd = toolroot_select.program('usr/bin/mmd', 'mmd (mtools)')
    mcopy = toolroot_select.program('usr/bin/mcopy', 'mcopy (mtools)')
    made = set()
    holder = Path(str(path) + '.member')
    for name, data in files.items():
        parts = name.strip('/').split('/')
        for depth in range(1, len(parts)):
            folder = '/'.join(parts[:depth])
            if folder not in made:
                run(mmd, '-i', path, '::/' + folder, env=host)
                made.add(folder)
        holder.write_bytes(data)
        run(mcopy, '-o', '-i', path, holder, '::/' + '/'.join(parts), env=host)
    holder.unlink(missing_ok=True)
    return Path(path)


def disk(target, partitions):
    """A qcow2 GPT disk; `partitions` is a list of (kind, file holding the partition's bytes)."""
    raw = Path(str(target) + '.raw')
    sizes = [-(-Path(source).stat().st_size // MIB) for _, source in partitions]
    with raw.open('wb') as image:
        image.truncate((2 + sum(sizes)) * MIB)
    request, start = ['sgdisk', '-o'], MIB // 512
    for index, ((kind, _), size) in enumerate(zip(partitions, sizes), 1):
        request += ['-n', f'{index}:{start}:{start + size * MIB // 512 - 1}', '-t', f'{index}:{TYPES[kind]}']
        start += size * MIB // 512
    run(*request, raw)
    with raw.open('r+b') as image:
        offset = MIB
        for (_, source), size in zip(partitions, sizes):
            image.seek(offset)
            with open(source, 'rb') as part:
                shutil.copyfileobj(part, image)
            offset += size * MIB
    run('qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', raw, target)
    raw.unlink()
    return Path(target)


class Crafted:
    """A hand-made ext4 filesystem of one group, for what no tool would write.

    A file is given as the sixty bytes of its inode that map it (block pointers or
    the root of an extent tree); `block` hands out the blocks behind them in order.
    """

    def __init__(self, block=4096, blocks=256, inodes=32):
        self.size, self.blocks = block, blocks
        self.image = bytearray(block * blocks)
        first = 1 if block == 1024 else 0
        self.table = first + 2
        self.free = self.table + -(-inodes * 128 // block)
        self.names, self.number = [], 10
        for offset, layout, value in (
                (0, 'I', inodes), (4, 'I', blocks), (0x14, 'I', first),
                (0x18, 'I', (block // 1024).bit_length() - 1), (0x20, 'I', 8 * block),
                (0x28, 'I', inodes), (0x38, 'H', 0xef53), (0x4c, 'I', 1), (0x58, 'H', 128),
                (0x60, 'I', 0x2 | 0x40)):
            self.put(1024 + offset, layout, value)
        self.put((first + 1) * block + 8, 'I', self.table)

    def put(self, offset, layout, *values):
        struct.pack_into('<' + layout, self.image, offset, *values)

    def block(self, data=b''):
        """The number of a new block holding `data`."""
        number, self.free = self.free, self.free + 1
        assert self.free <= self.blocks and len(data) <= self.size
        self.image[number * self.size:number * self.size + len(data)] = data
        return number

    def inode(self, number, mode, size, mapping, flags=0):
        place = self.table * self.size + (number - 1) * 128
        self.put(place, 'HHI', mode, 0, size & 0xffffffff)
        self.put(place + 26, 'H', 1)
        self.put(place + 32, 'I', flags)
        self.image[place + 40:place + 100] = mapping.ljust(60, b'\0')
        self.put(place + 108, 'I', size >> 32)

    def file(self, name, size, mapping, extents=False):
        """A regular file in the root directory; its inode."""
        self.number += 1
        self.inode(self.number, 0o100644, size, mapping, 0x80000 if extents else 0)
        self.names.append((self.number, name.encode(), 1))
        return self.number

    def pointers(self, *numbers):
        """A block map: twelve blocks, then one, two and three levels of pointer blocks."""
        return struct.pack(f'<{len(numbers)}I', *numbers)

    def node(self, depth, entries, most=None):
        """An extent node; the root in an inode holds four entries, a block what fits."""
        return struct.pack('<HHHHI', 0xf30a, len(entries), most or (self.size - 12) // 12, depth, 0) + \
            b''.join(entries)

    @staticmethod
    def index(first, child):
        return struct.pack('<IIHH', first, child & 0xffffffff, child >> 32, 0)

    @staticmethod
    def extent(first, count, where, written=True):
        return struct.pack('<IHHI', first, count if written else count + 32768, where >> 32,
                           where & 0xffffffff)

    def write(self, path, slack=0, superblock=()):
        """Write the partition; `slack` bytes are left behind the last directory entry
        and `superblock` is (offset, layout, value) fields to set after all else."""
        entries = [(2, b'.', 2), (2, b'..', 2), *self.names]
        data, offset = bytearray(self.size), 0
        for position, (number, name, kind) in enumerate(entries):
            length = len(name) + 11 & ~3
            if position == len(entries) - 1:
                length = self.size - offset - slack
            struct.pack_into('<IHBB', data, offset, number, length, len(name), kind)
            data[offset + 8:offset + 8 + len(name)] = name
            offset += length
        self.inode(2, 0o40755, self.size, self.pointers(self.block(bytes(data))))
        for offset, layout, value in superblock:
            self.put(1024 + offset, layout, value)
        Path(path).write_bytes(self.image)
        return Path(path)


class Cases:
    """Run named checks, each to its end, and say which failed."""

    def __init__(self, title):
        self.title, self.failed, self.count = title, [], 0

    def run(self, name, check, *args):
        self.count += 1
        try:
            check(*args)
        except Exception as error:  # a failed check must not stop the others
            reason = ' '.join(str(error).split())[:400] or type(error).__name__
            self.failed.append(name)
            print(f'{self.title}: FAIL {name}: {type(error).__name__}: {reason}', flush=True)
        else:
            print(f'{self.title}: ok   {name}', flush=True)

    def finish(self):
        if self.failed:
            print(f'{self.title}: FAIL {len(self.failed)} of {self.count} checks: '
                  + '; '.join(self.failed), file=sys.stderr)
            return 1
        print(f'{self.title}: PASS ({self.count} checks)')
        return 0
