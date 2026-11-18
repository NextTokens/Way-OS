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
guard compares them.

What it reads, by container (anything else is refused, not guessed):
- An x86 bzImage (boot sector signature and "HdrS" setup header), signed for UEFI or not: only
  its compressed payload, as the setup header locates it, decompressed in memory (gzip, zstd,
  xz or lzma; bzip2, lzo and lz4 are refused). The payload must decompress to its end. Nothing
  outside the decompressed payload is looked at: a PE signature, padding or an overlay carry
  no configuration for this check.
- An ELF image (an uncompressed vmlinux): the whole file.
- A PE image that is not a bzImage (a UKI, another EFI program) and any other file: refused.
In what it reads there must be exactly one configuration block (IKCFG_ST, a gzip stream that
ends where the block does, IKCFG_ED); none and more than one are each refused. The block must
be a configuration Kconfig wrote, and one that declares an option twice, or both sets it and
says it is not set, is refused naming the option.

Usage: python3 tools/product-kernel.py <kernel> [<label>]
       python3 tools/product-kernel.py --extract <kernel> [<label>]
  kernel     the kernel file
  label      names the kernel in the messages (default: the path)
  --extract  print the kernel's one embedded configuration, read and verified as above, to
             standard output, byte for byte as Kconfig wrote it, without checking the fragments'
             options; a kernel whose configuration cannot be read that way is refused on
             standard error and nothing is printed. It replaces the kernel tree's
             scripts/extract-ikconfig, which writes temporary files into the host's /tmp.
Exit status 0 when the kernel passes (or its configuration was printed), 1 when it is refused
(one line per missing or wrong option, or a sentence on why its configuration cannot be read),
2 on a usage error. Nothing is written to disk.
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
START, END = b'IKCFG_ST', b'IKCFG_ED'


class Refused(Exception):
    pass


def wanted():
    """The options the two fragments name, with their last value (None: not set)."""
    want = {}
    for fragment in FRAGMENTS:
        count = 0
        for line in fragment.read_text().splitlines():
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


def bounded(stream, data, what):
    """All of data through a decompressor object, refused past MAX_IMAGE or short of its end."""
    out = stream.decompress(data, MAX_IMAGE + 1)
    if len(out) > MAX_IMAGE:
        raise Refused(f'{what} decompresses past the size limit of a kernel')
    if not stream.eof:
        raise Refused(f'{what} is truncated: its compressed stream does not end')
    return out


def payload(data):
    """The decompressed kernel of an x86 bzImage, or None when data is not a bzImage."""
    if len(data) < 0x250 or data[0x1fe:0x200] != b'\x55\xaa' or data[0x202:0x206] != b'HdrS':
        return None
    setup = data[0x1f1] or 4
    offset, length = struct.unpack_from('<II', data, 0x248)
    start = (setup + 1) * 512 + offset
    if not length or start + length > len(data):
        raise Refused('its bzImage header points outside the file')
    packed = data[start:start + length]
    what = 'its bzImage payload'
    if packed[:3] == b'\x1f\x8b\x08':
        return bounded(zlib.decompressobj(wbits=31), packed, what)
    if packed[:4] == b'\x28\xb5\x2f\xfd':
        from compression import zstd
        return bounded(zstd.ZstdDecompressor(), packed, what)
    if packed[:6] == b'\xfd7zXZ\x00':
        return bounded(lzma.LZMADecompressor(lzma.FORMAT_XZ), packed, what)
    if packed[:3] == b'\x5d\x00\x00':
        return bounded(lzma.LZMADecompressor(lzma.FORMAT_ALONE), packed, what)
    raise Refused('its bzImage payload has a compression this check does not read '
                  '(it reads gzip, zstd, xz and lzma)')


def contents(data):
    """What the check reads in the file, and how it names that in a refusal."""
    image = payload(data)
    if image is not None:
        return image, 'decompressed bzImage payload'
    if data[:4] == b'\x7fELF':
        return data, 'ELF image'
    if data[:2] == b'MZ':
        raise Refused('a PE image that is not an x86 bzImage (a UKI or another EFI program); '
                      'check the kernel it carries')
    raise Refused('not a kernel this check reads (an x86 bzImage, signed or not, or an ELF image)')


def embedded(path):
    """The one configuration block embedded in the kernel file at path, as bytes, verified."""
    if not path.is_file():
        raise Refused('no such file')
    if path.stat().st_size > MAX_KERNEL:
        raise Refused('the file exceeds the size limit of a kernel')
    blob, where = contents(path.read_bytes())
    starts, ends = blob.count(START), blob.count(END)
    if not starts and not ends:
        raise Refused(f'its {where} carries no embedded configuration (CONFIG_IKCONFIG)')
    if starts != 1 or ends != 1:
        raise Refused(f'its {where} holds {starts} configuration start and {ends} end markers; '
                      'exactly one configuration block is required')
    start, end = blob.find(START), blob.find(END)
    if end < start:
        raise Refused(f'the configuration block in its {where} ends before it starts')
    block = blob[start + len(START):end]
    if block[:3] != b'\x1f\x8b\x08':
        raise Refused('its configuration block is not a gzip stream')
    stream = zlib.decompressobj(wbits=31)
    config = stream.decompress(block, MAX_CONFIG + 1)
    if len(config) > MAX_CONFIG:
        raise Refused('its configuration block decompresses past its size limit')
    if not stream.eof or stream.unused_data:
        raise Refused('the gzip stream of its configuration block does not end where the block does')
    verify(config)
    return config


def verify(config):
    """A configuration Kconfig wrote, declaring each option once."""
    try:
        text = config.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused('its embedded configuration is not text') from None
    if not text.startswith('#\n# Automatically generated file; DO NOT EDIT.\n'):
        raise Refused('its embedded configuration is not one Kconfig wrote')
    seen, faults = {}, []
    for number, line in enumerate(text.splitlines(), 1):
        match = OPTION.match(line) or OFF.match(line)
        if not match:
            continue
        option = match[1]
        if option in seen:
            first, line_first = seen[option]
            if first.startswith('#') != line.startswith('#'):
                kind = f'both sets {option} and says it is not set'
            else:
                kind = f'declares {option} twice'
            faults.append(f'its embedded configuration {kind} (line {line_first}: "{first}", '
                          f'line {number}: "{line}")')
        else:
            seen[option] = (line, number)
    if faults:
        raise Refused('; '.join(faults))


def check(path, label):
    want = wanted()
    have = {}
    for line in embedded(path).decode('utf-8').splitlines():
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


def extract(path, label):
    try:
        config = embedded(path)
    except Exception as error:  # nothing is printed unless the whole block was verified
        reason = str(error) if isinstance(error, Refused) else f'{type(error).__name__}: {error}'
        print(f'product-kernel: {label}: refused: {reason}', file=sys.stderr)
        return 1
    sys.stdout.buffer.write(config)
    sys.stdout.buffer.flush()
    return 0


def main(argv):
    if len(argv) in (3, 4) and argv[1] == '--extract':
        return extract(Path(argv[2]), argv[3] if len(argv) == 4 else argv[2])
    if len(argv) not in (2, 3) or argv[1].startswith('-'):
        print(__doc__.split('\n\n')[3], file=sys.stderr)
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
