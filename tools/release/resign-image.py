#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Replace the staging signatures of a private image through the manifest gate.

Only this project's own files are re-signed: the removable-path loader (systemd-boot),
the UKI in both of its slots (current and previous), the kernel inside it and
/boot/vmlinuz-<release>. The image carries no distributor loader (owner decision 9).
tools/release/audit.py then judges every signature of the result.
"""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import uuid
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img
import builder_guest  # noqa: E402  the shipped qcow2 is written in the builder guest
import toolroot_select  # noqa: E402  e2fsck: the selected tool root's on the build machine

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'image/secureboot'))
from disk import copy_in, copy_out, private  # noqa: E402
from release import RELEASE_NAME, sections, signature_count, zero_checksum  # noqa: E402

SCRATCH = Path(os.environ['TMPDIR'])
GATE = SCRATCH / 'gate'
BOOT_TYPE = uuid.UUID('bc13c2ff-59e6-4262-a352-b275fd6f7172')
TIMES = ('ctime', 'atime', 'mtime', 'crtime')


def command(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def e2fsck(*args):
    """The argv of e2fsck, as the debugfs calls here are run: in the Debian builder guest Debian's
    own by name (tools/toolroot_path.py leaves the guest's PATH as it is); on the build machine the
    selected tool root's [host-run] e2fsprogs through tools/toolroot-run.sh, as
    tools/toolroot-bin/debugfs runs its debugfs. Never from a widened PATH: on Debian e2fsck is in
    /usr/sbin, which an ordinary user's PATH does not hold."""
    if toolroot_path.in_builder_guest():
        return ['e2fsck', *args]
    return [*toolroot_select.host_run('e2fsprogs', 'usr/sbin/e2fsck', 'e2fsck'), *args]


def boot_extent(raw):
    with raw.open('rb') as image:
        image.seek(512)
        header = image.read(512)
        if header[:8] != b'EFI PART':
            raise ValueError('release image is not GPT')
        table, count, size = struct.unpack_from('<QII', header, 72)
        if count > 4096 or size != 128:
            raise ValueError('invalid GPT partition table')
        image.seek(table * 512)
        found = None
        for _ in range(count):
            entry = image.read(size)
            if uuid.UUID(bytes_le=entry[:16]) != BOOT_TYPE:
                continue
            first, last = struct.unpack_from('<QQ', entry, 32)
            if found is not None or first < 34 or last < first or (last + 1) * 512 > raw.stat().st_size:
                raise ValueError('invalid boot partition')
            found = first * 512, (last + 1 - first) * 512
        if found is None:
            raise ValueError('boot partition missing')
        return found


def transfer_boot(raw, partition, into_image=False):
    offset, length = boot_extent(raw)
    source, target = (partition, raw) if into_image else (raw, partition)
    with source.open('rb') as reader, target.open('r+b' if into_image else 'wb') as writer:
        if into_image:
            if partition.stat().st_size != length:
                raise ValueError('boot partition changed size')
            writer.seek(offset)
        else:
            reader.seek(offset)
        remaining = length
        while remaining:
            chunk = reader.read(min(4 * 1024 * 1024, remaining))
            if not chunk:
                raise ValueError('short boot partition')
            writer.write(chunk)
            remaining -= len(chunk)


def kernel_release(uki):
    """The kernel release the image itself names, in the UKI's .uname section."""
    name = sections(uki).get('.uname', b'').decode('ascii', 'replace').strip('\0\n ')
    if not RELEASE_NAME.fullmatch(name):
        raise ValueError('UKI does not name its kernel release')
    return name


def inode_facts(partition, guest):
    text = subprocess.check_output(['debugfs', '-R', f'stat {guest}', str(partition)],
                                   text=True, stderr=subprocess.DEVNULL)
    head = re.search(r'^Inode:\s+\d+\s+Type:\s+regular\s+Mode:\s+([0-7]+)', text, re.M)
    owner = re.search(r'^User:\s+(\d+)\s+Group:\s+(\d+)\s+Project:\s+\d+\s+Size:\s+(\d+)', text, re.M)
    times = {name: (int(seconds, 16), int(extra, 16)) for name, seconds, extra in
             re.findall(r'^\s*(ctime|atime|mtime|crtime): 0x([0-9a-f]+):([0-9a-f]+)', text, re.M)}
    if not head or not owner or set(times) != set(TIMES):
        raise ValueError('cannot read the standalone kernel inode')
    extents = [(int(first), int(last or first)) for _, _, first, last in re.findall(
        r'\((\d+)(?:-(\d+))?\):\s*(\d+)(?:-(\d+))?', text.split('EXTENTS:', 1)[-1])]
    return {'mode': int(head[1], 8), 'uid': int(owner[1]), 'gid': int(owner[2]),
            'size': int(owner[3]), 'extents': extents, **times}


def replace_kernel(partition, guest, signed, epoch):
    """Swap in the release-signed kernel; keep nothing of the old file or of this build.

    The new inode takes the owner, mode and times of the one it replaces, which
    must be root's and dated from the source date, and the freed blocks are cleared
    first so that the staging signature does not stay behind in free space.
    """
    old = inode_facts(partition, guest)
    if old['mtime'] != (epoch, 0) or old['uid'] or old['gid']:
        raise ValueError('staging kernel inode is not root-owned at the source date')
    with partition.open('r+b') as volume:
        volume.seek(1024 + 24)
        block = 1024 << struct.unpack('<I', volume.read(4))[0]
        if sum(last - first + 1 for first, last in old['extents']) != -(-old['size'] // block):
            raise ValueError('cannot map the staging kernel blocks')
        for first, last in old['extents']:
            volume.seek(first * block)
            volume.write(bytes((last - first + 1) * block))
    fields = [f'mode 0{0o100000 | old["mode"]:o}', f'uid {old["uid"]}', f'gid {old["gid"]}']
    for name in TIMES:
        fields += [f'{name} @{old[name][0]}', f'{name}_extra {old[name][1]}']
    # The filesystem's own write time comes from the source date too, whatever the caller's
    # environment says: two swaps of one partition give the same bytes.
    dated = {**os.environ, 'SOURCE_DATE_EPOCH': str(epoch)}
    for request in (f'rm {guest}', f'write {signed} {guest}',
                    *(f'set_inode_field {guest} {field}' for field in fields)):
        command('debugfs', '-w', '-R', request, partition, stderr=subprocess.DEVNULL, env=dated)
    new = inode_facts(partition, guest)
    if (any(new[name] != old[name] for name in ('mode', 'uid', 'gid', *TIMES)) or
            new['size'] != signed.stat().st_size):
        raise ValueError('re-signed kernel inode does not match the one it replaces')
    command(*e2fsck('-fn', partition), stdout=subprocess.DEVNULL)


def strip_signatures(path):
    for _ in range(8):
        if not signature_count(path):
            return
        command('sbattach', '--remove', path)
    raise ValueError('too many existing EFI signatures')


def gate_sign(name, role, keys, prepare=None):
    """Sign GATE/<name>.unsigned.efi after its manifest is approved."""
    unsigned, signed, manifest = (GATE / (name + suffix) for suffix in
                                  ('.unsigned.efi', '.signed.efi', '.manifest'))
    strip_signatures(unsigned)
    if prepare:
        prepare(unsigned)
    zero_checksum(unsigned)
    for stale in (signed, manifest, Path(str(manifest) + '.sig'), Path(str(manifest) + '.signed')):
        stale.unlink(missing_ok=True)
    tool = ROOT / 'tools/release/release.py'
    command('python3', tool, 'manifest-create', keys, manifest, unsigned)
    command('python3', tool, 'sign-efi', keys, role, unsigned, signed, '--manifest', manifest)
    return signed


def staged_commits(manifest):
    """The source commits the staging image was normalized with."""
    found = dict(line.split('=', 1) for line in manifest.read_text().splitlines()
                 if re.fullmatch(r'(outer|kernel)_commit=[0-9a-f]{40}', line))
    if set(found) != {'outer_commit', 'kernel_commit'}:
        raise ValueError('staging image manifest does not name its commits')
    return found['outer_commit'], found['kernel_commit']


def sign_image(source, keys, target):
    if not re.fullmatch(r'[0-9]+', os.environ.get('SOURCE_DATE_EPOCH', '')):
        raise ValueError('SOURCE_DATE_EPOCH must be the source date of the staging image')
    epoch = int(os.environ['SOURCE_DATE_EPOCH'])
    outer, kernel = staged_commits(source.parent / 'manifest')
    GATE.mkdir(mode=0o700, exist_ok=True)
    raw = SCRATCH / 'release-sign.raw'
    partition = SCRATCH / 'release-boot.ext4'
    tool = ROOT / 'tools/release/release.py'
    command('python3', ROOT / 'image/reproducible.py', 'convert-raw', private(source), raw)
    try:
        copy_out(raw, '/EFI/BOOT/BOOTX64.EFI', GATE / 'boot.unsigned.efi')
        copy_in(raw, gate_sign('boot', 'boot', keys), '/EFI/BOOT/BOOTX64.EFI')
        uki = GATE / 'kernel.unsigned.efi'
        copy_out(raw, '/EFI/Linux/way.efi', uki)
        guest = '/vmlinuz-' + kernel_release(uki)
        transfer_boot(raw, partition)
        staged = GATE / 'vmlinuz.unsigned.efi'
        staged.unlink(missing_ok=True)
        command('debugfs', '-R', f'dump {guest} {staged}', partition, stderr=subprocess.DEVNULL)
        if not staged.is_file() or staged.stat().st_size < 1024:
            raise ValueError('standalone kernel missing from boot partition')
        # The check on the artifact (kernel/README.md): this kernel, from an image given by
        # its path, is the one the release signs, installs and embeds in the UKI.
        command('python3', ROOT / 'tools/product-kernel.py', staged, 'release kernel ' + guest)
        signed = gate_sign('vmlinuz', 'kernel', keys)
        replace_kernel(partition, guest, signed, epoch)
        transfer_boot(raw, partition, into_image=True)

        def prepare(unsigned):
            command('python3', tool, 'embed-kernel', unsigned, signed)
            command('python3', tool, 'sbat-set', unsigned, unsigned, '--generation', '1')

        finished = gate_sign('kernel', 'kernel', keys, prepare)
        command('python3', ROOT / 'tools/product-kernel.py', '--uki', finished, signed, 'release UKI')
        copy_in(raw, finished, '/EFI/Linux/way.efi')
        # A first preview's previous slot holds the same UKI (docs/preview-recovery.md).
        copy_in(raw, finished, '/EFI/Linux/way-previous.efi')
        # Fixed timestamps again, and no trace of the replaced files in free clusters.
        command('python3', ROOT / 'image/reproducible.py', 'fat', raw, epoch, outer, kernel)
        if os.environ.get('WL_INSTANCE_DIST') == 'ubuntu':
            # The earlier base (unit B10 removes it) re-signs on the build machine.
            command('qemu-img', 'convert', '-O', 'qcow2', raw, target)
            command('qemu-img', 'check', target)
        else:
            # The release qcow2, written in the builder guest (tools/release/guest-release.sh).
            builder_guest.ship(raw, target, '-O', 'qcow2')
    finally:
        raw.unlink(missing_ok=True)
        partition.unlink(missing_ok=True)
    print('release image signed through the manifest gate:', target.name)


def main():
    if len(sys.argv) != 4:
        raise SystemExit('usage: resign-image.py STAGING_IMAGE KEYS OUTPUT')
    source, keys, target = map(Path, sys.argv[1:])
    if os.environ.get('WL_INSTANCE_DIST') != 'ubuntu' and not builder_guest.inside():
        raise SystemExit('resign-image: on the Debian base the release image is re-signed and written in the '
                         'builder guest (tools/release/guest-release-run.sh), not here')
    try:
        sign_image(source, keys, target)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f'resign-image: {error}')


if __name__ == '__main__':
    main()
