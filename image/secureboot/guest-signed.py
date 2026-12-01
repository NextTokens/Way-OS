#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The signed boot files of a Debian Secure Boot disk are the ones the builder guest signed.

    guest-signed.py RAW RECORD KEY KERNEL OUTPUT

RAW is the finished disk (a private raw file under local/), which image/reproducible.py
guest-disk has already found to be, byte for byte, the disk the guest left. RECORD is the guest's
secureboot/signed.sha256 (image/secureboot/debian-loader.sh), written right after it signed each
file with sbsign: `esp <path> <sha256>` for the EFI partition's signed files, `boot
vmlinuz-<release> <sha256>` for the signed kernel and `unsigned vmlinuz-<release> <sha256>` for the
kernel as the guest was given it, before it signed it. KEY is the run's test key, KERNEL the
guest's copy of the signed kernel (which tools/preview-kernels.py then compares with the disk's
/boot kernel, byte for byte), OUTPUT the kernel output the image was built from.

The kernel output must be a guest build's: the shared check (tools/kernel-guest-verify.sh --guest)
passes on it, its record (.way-guest-built) has exactly one line `module-signing guest
modules=<n> cert=<sha256> sign-file=<sha256>` (its modules signed in that guest), and the kernel
the guest was given is that output's: its digest is the one the output's manifest lists for
arch/x86/boot/bzImage, and its release the output's include/config/kernel.release. The records
detect a change made after they were written; they do not authenticate their writer.
Nothing calls this reader before the Debian Secure Boot build is on the fresh-root builder
(unit B7.2, image/secureboot/build-debian.sh).

The finished UKI (EFI/Linux/way.efi, and its copy in the previous slot, way-previous.efi) must hold
the checked kernel: tools/product-kernel.py --uki, its one .linux section byte for byte KERNEL (the
signed kernel the guest returned, which the build checked with tools/product-kernel.py and this
reader binds to the guest's record and so to the output's manifest), and that kernel passing the
check. This is the host's read of the UKI the guest assembled and signed (ukify and sbsign ran only
there, image/secureboot/debian-loader.sh): it is read from the finished disk, which guest-disk has
shown to be the disk the guest left, so it is the UKI that ships.

It fails when the record is not of the expected form, when a signed file on the EFI partition is
not the one the guest signed, when the kernel copy is not the one it signed, when a finished UKI
holds another kernel, or when the key's private bytes (its private exponent, or the base64 text of
its PEM) are anywhere on the disk. With guest-disk, a signed boot file that was last written on the
build machine fails the build.
"""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from disk import copy_out, private  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

EXPECTED = {'esp': {'EFI/BOOT/BOOTX64.EFI', 'EFI/Linux/way.efi', 'EFI/Linux/way-previous.efi'}}
UKIS = ('EFI/Linux/way.efi', 'EFI/Linux/way-previous.efi')
ROOT = Path(__file__).resolve().parents[2]
CHUNK = 16 * 1024 * 1024


def record(path):
    rows = {}
    with open(path, 'rb') as stream:
        data = stream.read(4097)
    if len(data) > 4096:
        raise ValueError('the guest\'s record of its signed files is longer than 4096 bytes')
    for line in data.decode('ascii', 'strict').splitlines():
        match = re.fullmatch(r'(esp|boot|unsigned) ([A-Za-z0-9/._+~-]{1,128}) ([0-9a-f]{64})', line)
        if not match or (match[1], match[2]) in rows:
            raise ValueError(f'the guest\'s record of its signed files has a line it should not: {line[:80]!r}')
        rows[match[1], match[2]] = match[3]
    if {name for kind, name in rows if kind == 'esp'} != EXPECTED['esp'] or \
            len([name for kind, name in rows if kind == 'boot']) != 1 or \
            {name for kind, name in rows if kind == 'unsigned'} != {name for kind, name in rows if kind == 'boot'}:
        raise ValueError(f'the guest\'s record names other signed files: {sorted(rows)}')
    return rows


SIGNING = re.compile(r'module-signing guest modules=[0-9]+ cert=[0-9a-f]{64} sign-file=[0-9a-f]{64}')


def kernel_output(output, rows):
    """The output is a guest build's, its modules signed there, and the image's kernel is its kernel."""
    done = subprocess.run(['sh', str(ROOT / 'tools/kernel-guest-verify.sh'), '--guest', str(output)],
                          capture_output=True, text=True, timeout=600)
    if done.returncode:
        raise SystemExit(f'guest-signed: FAIL the kernel output does not pass the shared check: {(done.stdout + done.stderr).strip()[:300]}')
    built = (Path(output) / '.way-guest-built').read_text(encoding='ascii').splitlines()
    signing = [line for line in built if line.startswith('module-signing ')]
    if len(signing) != 1 or not SIGNING.fullmatch(signing[0]):
        raise SystemExit(f'guest-signed: FAIL the kernel output has not exactly one record of its modules signed in the guest: {signing[:2]}')
    listed = {}
    for line in (Path(output) / '.way-guest-manifest').read_text(encoding='ascii').splitlines():
        digest, _, name = line.partition('  ')
        listed[name] = digest
    (kind, name), unsigned = next((key, value) for key, value in rows.items() if key[0] == 'unsigned')
    if listed.get('arch/x86/boot/bzImage') != unsigned:
        raise SystemExit('guest-signed: FAIL the kernel the guest signed is not the kernel output\'s '
                         f'(the guest was given {unsigned[:16]}..., the output lists {str(listed.get("arch/x86/boot/bzImage"))[:16]}...)')
    release = (Path(output) / 'include/config/kernel.release').read_text(encoding='ascii').strip()
    if name != f'vmlinuz-{release}':
        raise SystemExit(f'guest-signed: FAIL the guest signed {name}, the kernel output is release {release}')
    print(f'guest-signed: the kernel is the guest-built output\'s (bzImage {unsigned[:16]}..., {signing[0][:40]}...)')


def finished_uki(uki, kernel, name):
    """The finished UKI's one .linux section is byte for byte the checked kernel, which passes."""
    child = ['sh', '-c', 'WL=$1; shift; . "$WL/tools/toolroot-select.sh"; '
             'toolroot_select && toolroot_python "$@"', 'toolroot-python', str(ROOT)]
    done = subprocess.run([*child, str(ROOT / 'tools/product-kernel.py'), '--uki', str(uki), str(kernel),
                           f'finished Secure Boot UKI {name}'], capture_output=True, text=True, timeout=600)
    if done.returncode:
        raise SystemExit(f'guest-signed: FAIL the finished UKI {name} does not hold the checked kernel: '
                         f'{(done.stdout + done.stderr).strip()[:400]}')
    print(f'guest-signed: the finished UKI {name} holds the checked kernel {Path(kernel).name}, byte for byte')


def needles(key_path):
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    exponent = key.private_numbers().d
    text = Path(key_path).read_text().splitlines()
    body = [line for line in text if line and not line.startswith('-----')]
    return [('the private exponent', exponent.to_bytes((exponent.bit_length() + 7) // 8, 'big')),
            ('the PEM text', body[len(body) // 2].encode())]


def scan(raw, found):
    longest = max(len(needle) for _, needle in found)
    hits = []
    with open(raw, 'rb') as stream:
        tail, offset = b'', 0
        while block := stream.read(CHUNK):
            window = tail + block
            for label, needle in found:
                place = window.find(needle)
                if place >= 0:
                    hits.append((label, offset - len(tail) + place))
            tail = window[-(longest - 1):]
            offset += len(block)
    return hits


def main():
    if len(sys.argv) != 6:
        raise SystemExit('usage: guest-signed.py RAW RECORD KEY KERNEL OUTPUT')
    raw, rows, kernel = private(sys.argv[1]), record(sys.argv[2]), Path(sys.argv[4])
    kernel_output(sys.argv[5], rows)
    with tempfile.TemporaryDirectory(dir=raw.parent) as work:
        for (kind, name), digest in sorted(rows.items()):
            if kind == 'unsigned':
                continue
            copy = Path(work) / 'file'
            if kind == 'esp':
                copy_out(raw, '/' + name, copy)
                got = hashlib.sha256(copy.read_bytes()).hexdigest()
            else:
                got = hashlib.sha256(kernel.read_bytes()).hexdigest()
            if got != digest:
                raise SystemExit(f'guest-signed: FAIL {kind}:{name} is not the file the guest signed '
                                 f'(its sha256 {got[:16]}..., the guest\'s {digest[:16]}...): it was written after the guest')
            print(f'guest-signed: {kind}:{name} is the file the guest signed (sha256 {digest[:16]}...)')
            # Rows are taken in order: the kernel copy ('boot') is checked before the UKIs ('esp').
            if kind == 'esp' and name in UKIS:
                finished_uki(copy, kernel, name)
            copy.unlink(missing_ok=True)
    hits = scan(raw, needles(sys.argv[3]))
    if hits:
        raise SystemExit(f'guest-signed: FAIL the test key\'s private bytes are on the disk: {hits[:4]}')
    print('guest-signed: PASS every signed boot file is the guest\'s; no private byte of the test key is on the disk')


if __name__ == '__main__':
    main()
