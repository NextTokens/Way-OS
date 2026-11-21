#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of tools/product-kernel.py, the check on the artifact every product build makes.

Small fixture kernels are made here, in memory and in a private folder: an x86 bzImage header
around a gzip or zstd payload that holds an IKCFG_ST...IKCFG_ED block, as a real kernel built
with CONFIG_IKCONFIG does. Their configuration is a real product configuration: by default
the image, secureboot and release variants', resolved by tools/build-kernel.sh (the
configuration step only, with the target kernelrelease) into scratch outputs; `--config FILE`
gives resolved configurations instead (each must be a product one). For each it checks that
the real configuration passes,
and that a kernel is refused when its configuration lacks one hardening option, lacks one of
the fragment's named dependants, has a wrong number (mmap_min_addr), turns a product option
back on (sample code, the kernel's fault injection, function error injection), has UBSAN in
report mode or with the shift check on (product kernels trap, on the bounds check only), or
carries no embedded configuration; when its only passing block lies in the raw file outside the
bzImage payload; when it holds two blocks; when its configuration declares an
option twice, or both sets it and says it is not set; when its payload is cut short, does not
end, or has a compression the reader does not read; and when it is a PE image that is not a
bzImage, or no kernel container at all. Nothing runs in a guest; no kernel is built.

Usage: python3 tests/way-image/product_kernel_test.py [--config FILE]...
"""
import bz2
import gzip
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools/product-kernel.py'
TEST_OPTIONS = ROOT / 'kernel/configs/product-test-options.tsv'


def bzimage(vmlinux, compress='gzip'):
    """A minimal bzImage: boot sector, setup header, and the compressed kernel after setup. As
    the kernel's build does, a zstd payload carries the decompressed size after its stream."""
    if compress == 'gzip':
        return with_payload(gzip.compress(vmlinux, mtime=0))
    return with_payload(zstd_stream(vmlinux) + struct.pack('<I', len(vmlinux)))


def zstd_stream(data):
    from compression import zstd
    return zstd.compress(data)


def with_payload(packed, version=0x020f, image_extra=0, length=None):
    """A bzImage around an already compressed payload: boot protocol version, the protected-mode
    image's size (syssize, in 16-byte units, covering the payload and image_extra more bytes) and
    the payload's place in it, as a real setup header gives them."""
    setup = 4
    head = bytearray((setup + 1) * 512)
    head[0x1f1] = setup
    head[0x1fe:0x200] = b'\x55\xaa'
    head[0x202:0x206] = b'HdrS'
    struct.pack_into('<H', head, 0x206, version)
    image = packed + bytes(image_extra)
    image += bytes(-len(image) % 16)
    struct.pack_into('<I', head, 0x1f4, len(image) // 16)
    struct.pack_into('<II', head, 0x248, 0, len(packed) if length is None else length)
    return bytes(head) + image


def truncated_stream(image):
    """A bzImage whose header is right but whose gzip payload stops short of its end."""
    return with_payload(gzip.compress(image, mtime=0)[:-64])


def bzip2_bzimage(image):
    """A bzImage with a bzip2 payload, a compression the check refuses rather than reads."""
    return with_payload(bz2.compress(image))


def uki_image(linux, linux_sections=1):
    """A minimal unified kernel image: a PE file whose sections are .osrel, .cmdline and .linux,
    each padded to the 512-byte file alignment, as ukify lays them out."""
    sections = [('.osrel', b'ID=way-test\n'), ('.cmdline', b'console=ttyS0\n')]
    sections += [('.linux', linux)] * linux_sections
    coff = b'PE\0\0' + struct.pack('<HHIIIHH', 0x8664, len(sections), 0, 0, 0, 0, 0x22)
    offset = -(-(0x40 + len(coff) + 40 * len(sections)) // 512) * 512
    table, body = b'', b''
    for name, data in sections:
        raw = -(-len(data) // 512) * 512
        table += struct.pack('<8sIIIIIIHHI', name.encode(), len(data), 0x1000 + offset, raw,
                             offset + len(body), 0, 0, 0, 0, 0x40000040)
        body += data.ljust(raw, b'\0')
    head = bytearray(0x40)
    head[0:2] = b'MZ'
    struct.pack_into('<I', head, 0x3c, 0x40)
    image = bytes(head) + coff + table
    return image.ljust(offset, b'\0') + body


def vmlinux(config):
    """Kernel bytes with the embedded configuration block where CONFIG_IKCONFIG puts it."""
    return (b'\x7fELF fixture kernel text ' * 64 + b'IKCFG_ST' + gzip.compress(config.encode(), mtime=0)
            + b'IKCFG_ED' + b' more kernel data ' * 64)


def edit(config, option, value):
    """The configuration with option set to value (None: not set)."""
    out, seen = [], False
    for line in config.splitlines():
        if line.startswith(option + '=') or line == f'# {option} is not set':
            seen = True
            line = f'# {option} is not set' if value is None else f'{option}={value}'
        out.append(line)
    if not seen:
        out.append(f'# {option} is not set' if value is None else f'{option}={value}')
    return '\n'.join(out) + '\n'


def run(kernel, label):
    result = subprocess.run([sys.executable, str(TOOL), str(kernel), label],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return result.returncode, result.stdout


def resolve_variant(scratch, variant):
    """A product variant's configuration, resolved by the real build script (no compile)."""
    out = scratch / f'kernel-{variant}-config'
    fragments = subprocess.run(['sh', str(ROOT / 'tools/kernel-variant.sh'), '--fragments', variant],
                               check=True, stdout=subprocess.PIPE, text=True).stdout.split()
    if variant in ('secureboot', 'release'):
        signing = scratch / f'{variant}-signing.config'
        signing.write_text('CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n')
        fragments.append(str(signing))
    env = dict(os.environ, WL_KERNEL_OUT=str(out), WL_KERNEL_FRAGMENTS=' '.join(fragments),
               WL_JOBS=os.environ.get('WL_JOBS', '6'))
    log = scratch / f'resolve-{variant}.log'
    with log.open('w') as stream:
        status = subprocess.run(['sh', str(ROOT / 'tools/build-kernel.sh'), 'dev', 'kernelrelease'],
                                env=env, stdout=stream, stderr=subprocess.STDOUT).returncode
    if status:
        sys.stderr.write(log.read_text())
        raise SystemExit(f'product-kernel test: the {variant} configuration could not be resolved')
    return out / '.config'


def listed_options():
    return {line.split('\t', 1)[0] for line in TEST_OPTIONS.read_text().splitlines()
            if line and not line.startswith('#')}


def series_test_options():
    """Read added Kconfig entries in the patch series, including prompts and help."""
    found = set()
    for patch in sorted((ROOT / 'kernel/series').glob('*.patch')):
        source = patch.read_text()
        for match in re.finditer(r'^\+config ([A-Z0-9_]+)\s*$', source, re.M):
            block = source[match.end():].split('\ndiff --git', 1)[0].split('\n@@', 1)[0]
            block = block.split('\n+config ', 1)[0]
            prompt = re.search(r'^\+\s+(?:bool|tristate) "([^"]+)"', block, re.M)
            if prompt and re.search(r'(?i)\b(tests?|testing|kunit|inject|injection)\b', prompt[1]):
                found.add('CONFIG_' + match[1])
            elif re.search(r'(?i)\b(tests?|testing|kunit)\b', block):
                found.add('CONFIG_' + match[1])
    return found


def build_guard_cases(scratch):
    """Exercise the real fragment guard, including an announced override."""
    fragments = subprocess.run(['sh', str(ROOT / 'tools/kernel-variant.sh'), '--fragments', 'image'],
                               check=True, capture_output=True, text=True).stdout.split()
    forced = scratch / 'force-input.config'
    out = scratch / 'kernel-forced-config'
    failed = 0
    for name, override, wanted in (
            ('unannounced', '', 'without an override line'),
            ('announced', '# override: test the product gate\n',
             'CONFIG_INPUT_UINPUT: wanted not set, found y')):
        forced.write_text(override + 'CONFIG_INPUT_UINPUT=y\n')
        env = dict(os.environ, WL_KERNEL_OUT=str(out),
                   WL_KERNEL_VARIANT='image',
                   WL_KERNEL_FRAGMENTS=' '.join(fragments + [str(forced)]),
                   WL_JOBS=os.environ.get('WL_JOBS', '6'))
        log = scratch / f'build-guard-{name}.log'
        with log.open('w') as stream:
            code = subprocess.run(['sh', str(ROOT / 'tools/build-kernel.sh'), 'dev', 'kernelrelease'],
                                  env=env, stdout=stream, stderr=subprocess.STDOUT).returncode
        output = log.read_text()
        ok = code != 0 and wanted in output and 'CONFIG_INPUT_UINPUT' in output
        print(f"product-kernel test: {'ok' if ok else 'FAIL'} build guard {name} "
              f'CONFIG_INPUT_UINPUT (exit {code})')
        if not ok:
            print(output[-4000:])
        failed += not ok
    return failed


def main(argv):
    configs = []
    args = argv[1:]
    while args:
        if args[0] == '--config' and len(args) > 1:
            configs.append(Path(args[1]))
            args = args[2:]
        else:
            print(__doc__.split('\n\n')[-1], file=sys.stderr)
            return 2
    base = Path(os.environ.get('TMPDIR') or ROOT / 'local/tmp')
    if not str(base.resolve()).startswith(str((ROOT / 'local').resolve()) + os.sep):
        base = ROOT / 'local/tmp'
    base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix='product-kernel-', dir=base))
    failures = 0
    listed = listed_options()
    project = series_test_options()
    missing = sorted(project - listed)
    if missing:
        print(f'product-kernel test: FAIL project test options missing from shared list: {missing}')
        failures += 1
    else:
        print(f'product-kernel test: ok all {len(project)} project test options in the shared list')

    def expect(name, kernel, status, *words):
        nonlocal failures
        code, out = run(kernel, name)
        good = code == status and all(word in out for word in words)
        print(f"product-kernel test: {'ok' if good else 'FAIL'} {name} (exit {code})")
        for line in out.splitlines():
            print('    ' + line)
        failures += not good

    try:
        if not configs:
            configs = [resolve_variant(scratch, variant) for variant in ('image', 'secureboot', 'release')]
            failures += build_guard_cases(scratch)
        for path in configs:
            config = path.read_text()
            tag = path.parent.name if path.name == '.config' else path.stem
            cases = [
                ('real product configuration, gzip bzImage', bzimage(vmlinux(config)), 0,
                 ('passes: its embedded configuration holds all',)),
                ('real product configuration, zstd bzImage', bzimage(vmlinux(config), 'zstd'), 0,
                 ('passes',)),
                ('real product configuration, uncompressed image', vmlinux(config), 0, ('passes',)),
                ('lacks a hardening option (HARDENED_USERCOPY)',
                 bzimage(vmlinux(edit(config, 'CONFIG_HARDENED_USERCOPY', None))), 1,
                 ('refused: CONFIG_HARDENED_USERCOPY: wanted y, found not set',)),
                ('lacks a named dependant (HARDENED_USERCOPY_DEFAULT_ON)',
                 bzimage(vmlinux(edit(config, 'CONFIG_HARDENED_USERCOPY_DEFAULT_ON', None))), 1,
                 ('refused: CONFIG_HARDENED_USERCOPY_DEFAULT_ON: wanted y, found not set',)),
                ('wrong number (DEFAULT_MMAP_MIN_ADDR 4096)',
                 bzimage(vmlinux(edit(config, 'CONFIG_DEFAULT_MMAP_MIN_ADDR', '4096'))), 1,
                 ('refused: CONFIG_DEFAULT_MMAP_MIN_ADDR: wanted 65536, found 4096',)),
                ('a product option back on (SAMPLES)',
                 bzimage(vmlinux(edit(config, 'CONFIG_SAMPLES', 'y'))), 1,
                 ('refused: CONFIG_SAMPLES: wanted not set, found y',)),
                ('fault injection on (FAULT_INJECTION, as the apparmor-test variant builds it)',
                 bzimage(vmlinux(edit(config, 'CONFIG_FAULT_INJECTION', 'y'))), 1,
                 ('refused: CONFIG_FAULT_INJECTION: wanted not set, found y',)),
                ('function error injection on (FUNCTION_ERROR_INJECTION)',
                 bzimage(vmlinux(edit(config, 'CONFIG_FUNCTION_ERROR_INJECTION', 'y'))), 1,
                 ('refused: CONFIG_FUNCTION_ERROR_INJECTION: wanted not set, found y',)),
                ('UBSAN in report mode (UBSAN_TRAP not set)',
                 bzimage(vmlinux(edit(config, 'CONFIG_UBSAN_TRAP', None))), 1,
                 ('refused: CONFIG_UBSAN_TRAP: wanted y, found not set',)),
                ('the UBSAN shift check on (UBSAN_SHIFT)',
                 bzimage(vmlinux(edit(config, 'CONFIG_UBSAN_SHIFT', 'y'))), 1,
                 ('refused: CONFIG_UBSAN_SHIFT: wanted not set, found y',)),
                ('no embedded configuration', bzimage(b'\x7fELF a kernel without IKCONFIG' * 512), 1,
                 ('refused: its decompressed bzImage payload carries no embedded configuration',)),
                ('a passing block only in the raw file, outside the payload',
                 bzimage(b'\x7fELF a kernel without IKCONFIG' * 512) + vmlinux(config), 1,
                 ('refused: its decompressed bzImage payload carries no embedded configuration',)),
                ('two configuration blocks', bzimage(vmlinux(config) + vmlinux(config)), 1,
                 ('refused: its decompressed bzImage payload holds 2 configuration start and 2 end '
                  'markers; exactly one configuration block is required',)),
                ('two configuration blocks in an ELF image', vmlinux(config) + vmlinux(config), 1,
                 ('refused: its ELF image holds 2 configuration start and 2 end markers',)),
                ('an option declared twice',
                 bzimage(vmlinux(config + 'CONFIG_HARDENED_USERCOPY=y\n')), 1,
                 ('refused: its embedded configuration declares CONFIG_HARDENED_USERCOPY twice',)),
                ('an option both set and not set',
                 bzimage(vmlinux(config + '# CONFIG_HARDENED_USERCOPY is not set\n')), 1,
                 ('refused: its embedded configuration both sets CONFIG_HARDENED_USERCOPY and says '
                  'it is not set',)),
                ('a truncated file', bzimage(vmlinux(config))[:-4096], 1,
                 ('refused: the protected-mode image its setup header declares runs past the end '
                  'of the file',)),
                ('a boot protocol older than the payload fields (2.07)',
                 with_payload(gzip.compress(vmlinux(config), mtime=0), version=0x0207), 1,
                 ('refused: its boot protocol version 2.07 predates the payload fields of the setup '
                  'header (2.08)',)),
                ('a payload reaching past the protected-mode image',
                 with_payload(gzip.compress(vmlinux(config), mtime=0),
                              length=len(gzip.compress(vmlinux(config), mtime=0)) + 4096), 1,
                 ('refused: its bzImage payload does not lie inside the protected-mode image its '
                  'setup header declares',)),
                ('unused compressed input after the stream',
                 with_payload(gzip.compress(vmlinux(config), mtime=0) + b'padding after the stream'), 1,
                 ('refused: its bzImage payload leaves 24 bytes of compressed input unused after its '
                  'stream',)),
                ('a zstd payload with a wrong size after its stream',
                 with_payload(zstd_stream(vmlinux(config)) + struct.pack('<I', 7)), 1,
                 ('refused: its bzImage payload leaves 4 bytes of compressed input unused after its '
                  'stream',)),
                ('a payload whose stream does not end', truncated_stream(vmlinux(config)), 1,
                 ('refused: its bzImage payload is truncated',)),
                ('a payload compression it does not read', bzip2_bzimage(vmlinux(config)), 1,
                 ('refused: its bzImage payload has a compression this check does not read',)),
                ('a PE image that is not a bzImage (a UKI)', b'MZ' + bytes(1022) + vmlinux(config), 1,
                 ('refused: a PE image that is not an x86 bzImage',)),
                ('an unknown container', b'\x89PNG\r\n\x1a\n' + vmlinux(config), 1,
                 ('refused: not a kernel this check reads',)),
                ('not a kernel at all', b'not a kernel\n' * 100, 1,
                 ('refused: not a kernel this check reads',)),
            ]
            cases.extend((f'{option} on', bzimage(vmlinux(edit(config, option, 'y'))), 1,
                          (f'refused: {option}: wanted not set, found y',))
                         for option in sorted(listed))
            for name, data, status, words in cases:
                kernel = scratch / 'kernel'
                kernel.write_bytes(data)
                expect(f'{tag}: {name}', kernel, status, *words)
            # The finished-UKI mode (image/secureboot/sign-disk.py, the release and its tests):
            # .linux must be byte for byte the checked kernel, and that kernel must pass.
            checked = bzimage(vmlinux(config))
            weak = bzimage(vmlinux(edit(config, 'CONFIG_HARDENED_USERCOPY', None)))
            for name, image, kernel, status, words in (
                    ('.linux is the checked kernel', uki_image(checked), checked, 0,
                     ('its .linux section is byte for byte the checked kernel', 'passes')),
                    ('.linux differs from the checked kernel', uki_image(weak), checked, 1,
                     ('refused: its .linux section is not the checked kernel',)),
                    ('.linux is the checked kernel, which lacks the hardening', uki_image(weak), weak, 1,
                     ('refused: CONFIG_HARDENED_USERCOPY: wanted y, found not set',)),
                    ('two .linux sections', uki_image(checked, 2), checked, 1,
                     ('refused: the UKI holds 2 .linux sections; exactly one is required',)),
                    ('no .linux section', uki_image(checked, 0), checked, 1,
                     ('refused: the UKI holds 0 .linux sections',)),
                    ('not a PE image', checked, checked, 1, ('refused: the UKI is not a PE image',))):
                (scratch / 'uki.efi').write_bytes(image)
                (scratch / 'bzImage').write_bytes(kernel)
                result = subprocess.run([sys.executable, str(TOOL), '--uki', str(scratch / 'uki.efi'),
                                         str(scratch / 'bzImage'), f'{tag}: UKI, {name}'],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                ok = result.returncode == status and all(word in result.stdout for word in words)
                print(f"product-kernel test: {'ok' if ok else 'FAIL'} {tag}: UKI, {name} "
                      f'(exit {result.returncode})')
                for line in result.stdout.splitlines()[:3]:
                    print('    ' + line)
                failures += not ok
            # The extraction mode image/build.sh and tests/way-sak/image-guard.sh use: the one
            # verified block, byte for byte, on standard output; nothing there when refused.
            for name, data, good in (('gzip bzImage', bzimage(vmlinux(config)), True),
                                     ('zstd bzImage', bzimage(vmlinux(config), 'zstd'), True),
                                     ('two blocks', bzimage(vmlinux(config) + vmlinux(config)), False),
                                     ('block outside the payload',
                                      bzimage(b'\x7fELF no IKCONFIG' * 512) + vmlinux(config), False)):
                kernel = scratch / 'kernel'
                kernel.write_bytes(data)
                result = subprocess.run([sys.executable, str(TOOL), '--extract', str(kernel)],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if good:
                    ok = result.returncode == 0 and result.stdout == config.encode()
                else:
                    ok = result.returncode == 1 and not result.stdout and b'refused:' in result.stderr
                print(f"product-kernel test: {'ok' if ok else 'FAIL'} {tag}: --extract, {name} "
                      f"(exit {result.returncode}, {len(result.stdout)} bytes out)")
                failures += not ok
            # The build guard and image build call --check-config; the artifact gate checks
            # the same made-up configurations embedded in a kernel.
            for option in (None, 'CONFIG_INPUT_UINPUT', 'CONFIG_WAY_ENGINE_TEST',
                           'CONFIG_SND_JACK_INJECTION_DEBUG'):
                table_config = config if option is None else edit(config, option, 'y')
                config_file = scratch / 'table.config'
                config_file.write_text(table_config)
                kernel = scratch / 'kernel'
                kernel.write_bytes(bzimage(vmlinux(table_config)))
                expected = 0 if option is None else 1
                checks = []
                for label in ('build-kernel', 'image build kernel'):
                    result = subprocess.run([sys.executable, str(TOOL), '--check-config',
                                             str(config_file), label], capture_output=True, text=True)
                    checks.append(result)
                artifact = subprocess.run([sys.executable, str(TOOL), str(kernel), 'artifact'],
                                          capture_output=True, text=True)
                results = checks + [artifact]
                ok = all(result.returncode == expected for result in results)
                if option:
                    ok = ok and all(option in result.stdout for result in results)
                print(f"product-kernel test: {'ok' if ok else 'FAIL'} {tag}: checker agreement "
                      f'{option or "all off"} ({[r.returncode for r in results]})')
                failures += not ok
    finally:
        shutil.rmtree(scratch)
    print('product-kernel test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
