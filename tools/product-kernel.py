#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The check on the artifact: a kernel enters a product only with the product's hardening.

The build guard of tools/build-kernel.sh catches mistakes during a build. This check does not
depend on how a kernel was built: it reads the configuration embedded in the kernel file that is
about to be packed, signed or shipped (CONFIG_IKCONFIG) and refuses it unless that configuration
holds every option kernel/configs/way-hardening.config (its dependants included) and
kernel/configs/way-product.config name, each with its value. The list is read from those two
fragments when the check runs; when both name an option, the later one (way-product.config)
gives the value, as in the variants' merge order. Values are compared as text, as the build
guard compares them. A kernel with no embedded configuration that this check can read is
refused too.

Usage: python3 tools/product-kernel.py <kernel> [<label>]
  kernel  an x86 bzImage, signed or not (its payload is decompressed in memory: gzip, zstd,
          xz or lzma), or an uncompressed image holding the IKCFG_ST...IKCFG_ED block
  label   names the kernel in the messages (default: the path)
Exit status 0 when the kernel passes, 1 when it is refused (one line per missing or wrong
option), 2 on a usage error. Nothing is written to disk.
"""
import lzma
import re
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRAGMENTS = (ROOT / 'kernel/configs/way-hardening.config', ROOT / 'kernel/configs/way-product.config')
MAX_KERNEL = 256 * 1024 ** 2
MAX_IMAGE = 1024 ** 3
MAX_CONFIG = 4 * 1024 ** 2
OPTION = re.compile(r'^(CONFIG_[A-Z0-9_]+)=(.*)$')
OFF = re.compile(r'^# (CONFIG_[A-Z0-9_]+) is not set$')


class Refused(Exception):
    pass


def wanted():
    """The options the two fragments name, with their last value (None: not set)."""
    want = {}
    for fragment in FRAGMENTS:
        text = fragment.read_text()
        count = 0
        for line in text.splitlines():
            match = OPTION.match(line)
            if match:
                want[match[1]] = match[2]
                count += 1
                continue
            match = OFF.match(line)
            if match:
                want[match[1]] = None
                count += 1
        if not count:
            raise Refused(f'{fragment.name} names no option')
    return want


def gunzip(data, limit):
    stream = zlib.decompressobj(wbits=31)
    out = stream.decompress(data, limit + 1)
    if len(out) > limit:
        raise Refused('decompressed data exceeds its size limit')
    if not stream.eof:
        raise Refused('a gzip stream is truncated')
    return out


def payload(data):
    """The decompressed kernel inside an x86 bzImage, or None when the file is not one."""
    if len(data) < 0x250 or data[0x202:0x206] != b'HdrS' or data[0x1fe:0x200] != b'\x55\xaa':
        return None
    setup = data[0x1f1] or 4
    offset, length = struct.unpack_from('<II', data, 0x248)
    start = (setup + 1) * 512 + offset
    if not length or start + length > len(data):
        raise Refused('the bzImage header points outside the file')
    packed = data[start:start + length]
    if packed[:2] == b'\x1f\x8b':
        return gunzip(packed, MAX_IMAGE)
    if packed[:4] == b'\x28\xb5\x2f\xfd':
        from compression import zstd
        stream = zstd.ZstdDecompressor()
        out = stream.decompress(packed, MAX_IMAGE + 1)
        if len(out) > MAX_IMAGE:
            raise Refused('decompressed data exceeds its size limit')
        return out
    if packed[:6] == b'\xfd7zXZ\x00':
        return lzma.LZMADecompressor(lzma.FORMAT_XZ).decompress(packed, MAX_IMAGE + 1)[:MAX_IMAGE + 1]
    if packed[:3] == b'\x5d\x00\x00':
        return lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(packed, MAX_IMAGE + 1)[:MAX_IMAGE + 1]
    raise Refused('the bzImage payload has a compression this check does not read')


def embedded(path):
    """The configuration embedded in the kernel file at path, as text."""
    if not path.is_file():
        raise Refused('no such file')
    if path.stat().st_size > MAX_KERNEL:
        raise Refused('the file exceeds the size limit of a kernel')
    data = path.read_bytes()
    image = payload(data)
    for blob in ([image] if image is not None else []) + [data]:
        start = blob.find(b'IKCFG_ST\x1f\x8b\x08')
        if start < 0:
            continue
        end = blob.find(b'IKCFG_ED', start + 8)
        if end < 0:
            raise Refused('the embedded configuration is truncated')
        config = gunzip(blob[start + 8:end], MAX_CONFIG).decode('utf-8', 'replace')
        if '\n# Automatically generated file; DO NOT EDIT.\n' not in config[:200]:
            raise Refused('the embedded configuration is not one Kconfig wrote')
        return config
    raise Refused('carries no embedded configuration this check can read (CONFIG_IKCONFIG)')


def check(path, label):
    want = wanted()
    have = {}
    for line in embedded(path).splitlines():
        match = OPTION.match(line)
        if match:
            have[match[1]] = match[2]
    faults = []
    for option in sorted(want):
        value, found = want[option], have.get(option)
        if value is None and found is not None:
            faults.append(f'{option}: wanted not set, found {found}')
        elif value is not None and found != value:
            faults.append(f'{option}: wanted {value}, found {"not set" if found is None else found}')
    for fault in faults:
        print(f'product-kernel: {label}: refused: {fault}')
    if faults:
        return 1
    print(f'product-kernel: {label}: passes: its embedded configuration holds all {len(want)} '
          f'options of way-hardening.config and way-product.config')
    return 0


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__.split('\n\n')[2], file=sys.stderr)
        return 2
    path = Path(argv[1])
    label = argv[2] if len(argv) == 3 else argv[1]
    try:
        return check(path, label)
    except Refused as error:
        print(f'product-kernel: {label}: refused: {error}')
        return 1
    except Exception as error:  # a gate: whatever goes wrong refuses the kernel
        print(f'product-kernel: {label}: refused: {type(error).__name__}: {error}')
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
