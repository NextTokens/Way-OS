#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The check on the artifact: a kernel enters a product only with the product's hardening.

The build guard of tools/build-kernel.sh catches mistakes during a build. This check reads the
configuration embedded in the kernel file that is about to be packed, signed or shipped
(CONFIG_IKCONFIG) and refuses it unless that configuration
holds every option kernel/configs/way-hardening.config (its dependants included) and
kernel/configs/way-product.config name, each with its value. The list is read from those two
fragments when the check runs; when both name an option, the later one (way-product.config)
gives the value, as in the variants' merge order. Values are compared as text, as the build
guard compares them. The test and injection symbols also come from the single reasoned list
kernel/configs/product-test-options.tsv; the product fragment must name each one not set.

What it is for: a kernel that the kernel's own build produced without those options (a wrong
variant, a stale output, a build that went around the guard) is refused before it is packed.
It is not claimed against a kernel file crafted to deceive it (a decoy payload and a redirected
setup header, say): whoever can craft the kernel file inside the build can as easily change
this check, the fragments it reads, or the image after it. On the Secure Boot and release
images, what stops a foreign kernel from booting is its signature, not this check; the standard
image is a development image whose BIOS boot chain checks nothing (kernel/README.md).

What it reads, by container (anything else is refused, not guessed):
- An x86 bzImage (boot sector signature and "HdrS" setup header), signed for UEFI or not: only
  its compressed payload, as the setup header locates it, decompressed in memory (gzip, zstd,
  xz or lzma; bzip2, lzo and lz4 are refused). The header's payload fields are read only when
  its boot protocol version has them (2.08 or later), and the payload must lie inside the
  protected-mode image the header declares. The compressed stream must end, and use the
  payload to its end: after it may follow only the four-byte decompressed size the kernel's
  build appends to every compression but gzip. Nothing outside the decompressed payload is
  looked at: a PE signature, padding or an overlay carry no configuration for this check.
- An ELF image (an uncompressed vmlinux): the whole file.
- A PE image that is not a bzImage (a UKI, another EFI program) and any other file: refused.
In what it reads there must be exactly one configuration block (IKCFG_ST, a gzip stream that
ends where the block does, IKCFG_ED); none and more than one are each refused. The block must
be a configuration Kconfig wrote, and one that declares an option twice, or both sets it and
says it is not set, is refused naming the option.

Usage: python3 tools/product-kernel.py <kernel> [<label>]
       python3 tools/product-kernel.py --check-config <.config> [<label>]
       python3 tools/product-kernel.py --check-config <.config> <label> --allow-fragments <test-fragment>...
       python3 tools/product-kernel.py --extract <kernel> [<label>]
       python3 tools/product-kernel.py --uki <uki> <kernel> [<label>]
  kernel     the kernel file
  label      names the kernel in the messages (default: the path)
  --allow-fragments  for a build guard only: allow listed options named by an immediately
             following # override: product-test-allow CONFIG_...: reason line in a test
             fragment after way-product.config. The artifact check has no allowance.
  --extract  print the kernel's one embedded configuration, read and verified as above, to
             standard output, byte for byte as Kconfig wrote it, without checking the fragments'
             options; a kernel whose configuration cannot be read that way is refused on
             standard error and nothing is printed. It replaces the kernel tree's
             scripts/extract-ikconfig, which writes temporary files into the host's /tmp.
  --uki      for a finished unified kernel image: its one .linux section must be byte for byte
             <kernel>, the kernel already checked (and signed) for that image, and that kernel
             must pass the check above. A UKI that is no PE image, has no .linux section or
             more than one, or whose .linux differs from <kernel> is refused.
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
TEST_OPTIONS = ROOT / 'kernel/configs/product-test-options.tsv'
MAX_KERNEL = 256 * 1024 ** 2
MAX_IMAGE = 1024 ** 3
MAX_CONFIG = 4 * 1024 ** 2
OPTION = re.compile(r'^(CONFIG_[A-Z0-9_]+)=(.*)$')
OFF = re.compile(r'^# (CONFIG_[A-Z0-9_]+) is not set$')
START, END = b'IKCFG_ST', b'IKCFG_ED'


class Refused(Exception):
    pass


def test_options():
    """One reasoned list for all product configuration gates."""
    options = {}
    for number, line in enumerate(TEST_OPTIONS.read_text().splitlines(), 1):
        if not line or line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) != 2 or not re.fullmatch(r'CONFIG_[A-Z0-9_]+', parts[0]) or not parts[1].strip():
            raise Refused(f'{TEST_OPTIONS.name}:{number}: expected CONFIG symbol, tab, reason')
        if parts[0] in options:
            raise Refused(f'{TEST_OPTIONS.name}:{number}: duplicate {parts[0]}')
        options[parts[0]] = parts[1]
    if not options:
        raise Refused(f'{TEST_OPTIONS.name} names no option')
    return options


def wanted():
    """The options the two fragments name, with their last value (None: not set)."""
    want = {}
    product_off = set()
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
                if fragment == FRAGMENTS[-1]:
                    product_off.add(match[1])
                count += 1
        if not count:
            raise Refused(f'{fragment.name} names no option')
    for option in test_options():
        if option not in product_off:
            raise Refused(f'{option}: {FRAGMENTS[-1].name} must name it not set')
    return want


ALLOW = re.compile(r'^# override: product-test-allow (CONFIG_[A-Z0-9_]+): (.+)$')


def test_allowances(fragments, options):
    """Only explicit, adjacent test-fragment overrides may pass the build guard."""
    allowed = set()
    for fragment in fragments:
        lines = fragment.read_text().splitlines()
        for number, line in enumerate(lines, 1):
            if not line.startswith('# override: product-test-allow'):
                continue
            marker = ALLOW.fullmatch(line)
            if not marker:
                raise Refused(f'{fragment.name}:{number}: malformed product-test-allow line')
            option = marker[1]
            if option not in options:
                raise Refused(f'{fragment.name}:{number}: {option} is not on the shared test list')
            if number >= len(lines) or lines[number] not in (f'{option}=y', f'{option}=m'):
                raise Refused(f'{fragment.name}:{number}: {option} allowance must be directly above its enabled option')
            if option in allowed:
                raise Refused(f'{fragment.name}:{number}: duplicate allowance for {option}')
            allowed.add(option)
    return allowed


def check_config(path, label, allow_fragments=()):
    """Check the shared test list in a resolved .config (build and image gates)."""
    options = test_options()
    allowed = test_allowances(allow_fragments, options)
    # Also require the fragment to make every listed refusal explicit in the product build.
    wanted()
    data = path.read_bytes()
    if len(data) > MAX_CONFIG:
        raise Refused('configuration exceeds the size limit')
    lines = data.decode('utf-8').splitlines()
    if len(lines) < 3 or lines[1] != '# Automatically generated file; DO NOT EDIT.':
        raise Refused('configuration is not one Kconfig wrote')
    have = {}
    for line in lines:
        match = OPTION.match(line)
        if match:
            if match[1] in have:
                raise Refused(f'{match[1]} is declared twice')
            have[match[1]] = match[2]
        else:
            match = OFF.match(line)
            if match:
                if match[1] in have:
                    raise Refused(f'{match[1]} is declared twice')
                have[match[1]] = 'n'
    faults = [f'{option}: wanted not set, found {have[option]}'
              for option in sorted(options) if option not in allowed and have.get(option, 'n') != 'n']
    for fault in faults:
        print(f'product-kernel: {label}: refused: {fault}')
    if faults:
        return 1
    print(f'product-kernel: {label}: passes: {len(options) - len(allowed)} test and injection options off'
          + (f'; test fragment allows {", ".join(sorted(allowed))}' if allowed else ''))
    return 0


def bounded(stream, data, what, sized):
    """All of data through a decompressor object, refused past MAX_IMAGE, short of its end, or
    with compressed input left after its end. The kernel's build appends the decompressed size,
    four bytes, to every compression but gzip (sized); those four bytes, and nothing else, may
    follow such a stream."""
    out = stream.decompress(data, MAX_IMAGE + 1)
    if len(out) > MAX_IMAGE:
        raise Refused(f'{what} decompresses past the size limit of a kernel')
    if not stream.eof:
        raise Refused(f'{what} is truncated: its compressed stream does not end')
    rest = stream.unused_data
    if sized and rest == struct.pack('<I', len(out) & 0xffffffff):
        rest = b''
    if rest:
        raise Refused(f'{what} leaves {len(rest)} bytes of compressed input unused after its stream')
    return out


def payload(data):
    """The decompressed kernel of an x86 bzImage, or None when data is not a bzImage.

    It trusts the setup header to locate the payload; the boot decompressor uses the offsets
    compiled into it instead. A file crafted to show this check one payload and boot another is
    outside what the check is for (kernel/README.md): the two checks below catch damaged or odd
    files, not a forger."""
    if len(data) < 0x250 or data[0x1fe:0x200] != b'\x55\xaa' or data[0x202:0x206] != b'HdrS':
        return None
    version = struct.unpack_from('<H', data, 0x206)[0]
    if version < 0x0208:
        raise Refused(f'its boot protocol version {version >> 8}.{version & 0xff:02d} predates the '
                      'payload fields of the setup header (2.08)')
    setup = data[0x1f1] or 4
    image_start = (setup + 1) * 512
    image_size = struct.unpack_from('<I', data, 0x1f4)[0] * 16
    if image_start + image_size > len(data):
        raise Refused('the protected-mode image its setup header declares runs past the end of the file')
    offset, length = struct.unpack_from('<II', data, 0x248)
    if not length or offset + length > image_size:
        raise Refused('its bzImage payload does not lie inside the protected-mode image its setup '
                      'header declares')
    packed = data[image_start + offset:image_start + offset + length]
    what = 'its bzImage payload'
    if packed[:3] == b'\x1f\x8b\x08':
        return bounded(zlib.decompressobj(wbits=31), packed, what, sized=False)
    if packed[:4] == b'\x28\xb5\x2f\xfd':
        try:
            from compression import zstd  # Python 3.14 and later
        except ImportError:  # Debian 13's Python 3.13: the shared stand-in, on the path only now
            sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools/py313'))
            from compression import zstd
        return bounded(zstd.ZstdDecompressor(), packed, what, sized=True)
    if packed[:6] == b'\xfd7zXZ\x00':
        return bounded(lzma.LZMADecompressor(lzma.FORMAT_XZ), packed, what, sized=True)
    if packed[:3] == b'\x5d\x00\x00':
        return bounded(lzma.LZMADecompressor(lzma.FORMAT_ALONE), packed, what, sized=True)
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


def linux_section(uki):
    """The one .linux section of a PE image (a UKI), without its alignment padding."""
    data = uki.read_bytes()
    if data[:2] != b'MZ' or len(data) < 0x40:
        raise Refused('the UKI is not a PE image')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b'PE\0\0':
        raise Refused('the UKI is not a PE image')
    count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
    found = []
    for index in range(count):
        entry = pe + 24 + optional + 40 * index
        if entry + 40 > len(data):
            raise Refused('the UKI\'s section table runs past the end of the file')
        if data[entry:entry + 8].rstrip(b'\0') != b'.linux':
            continue
        size, _, raw_size, start = struct.unpack_from('<IIII', data, entry + 8)
        if size > raw_size or start + raw_size > len(data):
            raise Refused('the UKI\'s .linux section lies outside the file')
        found.append(data[start:start + size])
    if len(found) != 1:
        raise Refused(f'the UKI holds {len(found)} .linux sections; exactly one is required')
    return found[0]


def uki(path, kernel, label):
    """Exit status of the --uki mode: .linux byte for byte the checked kernel, which passes."""
    try:
        inner = linux_section(path)
        outer = kernel.read_bytes()
    except Refused as error:
        print(f'product-kernel: {label}: refused: {error}')
        return 1
    if inner != outer:
        differ = next((i for i, (a, b) in enumerate(zip(inner, outer)) if a != b), min(len(inner), len(outer)))
        print(f'product-kernel: {label}: refused: its .linux section is not the checked kernel '
              f'{kernel.name} ({len(inner)} bytes against {len(outer)}; they differ from byte {differ})')
        return 1
    print(f'product-kernel: {label}: its .linux section is byte for byte the checked kernel {kernel.name}')
    return check(kernel, label)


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
    if len(argv) >= 6 and argv[1] == '--check-config' and argv[4] == '--allow-fragments':
        label = argv[3]
        try:
            return check_config(Path(argv[2]), label, [Path(name) for name in argv[5:]])
        except Exception as error:
            reason = str(error) if isinstance(error, Refused) else f'{type(error).__name__}: {error}'
            print(f'product-kernel: {label}: refused: {reason}')
            return 1
    if len(argv) in (3, 4) and argv[1] == '--check-config':
        label = argv[3] if len(argv) == 4 else argv[2]
        try:
            return check_config(Path(argv[2]), label)
        except Exception as error:
            reason = str(error) if isinstance(error, Refused) else f'{type(error).__name__}: {error}'
            print(f'product-kernel: {label}: refused: {reason}')
            return 1
    if len(argv) in (3, 4) and argv[1] == '--extract':
        return extract(Path(argv[2]), argv[3] if len(argv) == 4 else argv[2])
    if len(argv) in (4, 5) and argv[1] == '--uki':
        label = argv[4] if len(argv) == 5 else argv[2]
        try:
            return uki(Path(argv[2]), Path(argv[3]), label)
        except Refused as error:
            print(f'product-kernel: {label}: refused: {error}')
            return 1
        except Exception as error:  # a gate: whatever goes wrong refuses the image
            print(f'product-kernel: {label}: refused: {type(error).__name__}: {error}')
            return 1
    if len(argv) not in (2, 3) or argv[1].startswith('-'):
        print(next(part for part in __doc__.split('\n\n') if part.startswith('Usage:')), file=sys.stderr)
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
