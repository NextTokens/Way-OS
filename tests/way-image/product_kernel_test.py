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
    try:
        from compression import zstd  # Python 3.14 and later
    except ImportError:  # Debian 13's Python 3.13: the shared stand-in, on the path only now
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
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


def guest_variant_config(variant):
    """With WL_KERNEL_BUILDER=guest: the variant's configuration as its guest build gave it back, the
    .config its manifest lists, from the output tools/kernel-variant.sh returns after the shared
    check (it builds the variant in the builder guest when it is not current)."""
    out = subprocess.run(['sh', str(ROOT / 'tools/kernel-variant.sh'), variant],
                         check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    return Path(out) / '.config'


def kconfig_rust_env(scratch):
    """Environment for configuration-only tools/build-kernel.sh calls (no compile): uses the
    selected tool root's kernel Rust compiler (tools/toolroot-bin/rustc-kernel), failing closed
    if the root lacks it, so no call reaches ~/.rustup or a machine rustc."""
    wrapper = ROOT / 'tools/toolroot-bin/rustc-kernel'
    # On the tool root's own sh (toolroot_sh, decision 23): the wrapper refuses the machine's.
    resolved = subprocess.run(['sh', '-c', 'WL=$0; . "$WL/tools/toolroot-select.sh" && toolroot_sh "$@"',
                               str(ROOT), str(wrapper), '--way-resolve'],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if resolved.returncode != 0:
        detail = (resolved.stderr or resolved.stdout).strip()
        raise SystemExit(f'product-kernel test: selected tool root lacks kernel Rust compiler: {detail}')
    base_env = (ROOT / 'kernel/base.env').read_text()
    match = re.search(r'^WL_RUST_TOOLCHAIN=(\S+)', base_env, re.M)
    if not match:
        raise SystemExit('product-kernel test: kernel/base.env sets no WL_RUST_TOOLCHAIN')
    toolchain_name = match.group(1).strip('"\'')
    shim = scratch / 'kconfig-rust'
    proxy_bin = shim / 'bin'
    home = shim / 'home'
    toolchain = home / 'toolchains' / f'{toolchain_name}-x86_64-unknown-linux-gnu'
    if not (proxy_bin / 'rustc').exists():
        (toolchain / 'bin').mkdir(parents=True, exist_ok=True)
        (toolchain / 'lib/rustlib/src/rust/library/core/src').mkdir(parents=True, exist_ok=True)
        proxy_bin.mkdir(parents=True, exist_ok=True)
        for record in ('rust-installer-version', 'multirust-channel-manifest.toml',
                       'multirust-config.toml', 'manifest-rustc-x86_64-unknown-linux-gnu'):
            (toolchain / 'lib/rustlib' / record).write_text('3\n')
        (toolchain / 'lib/rustlib/components').write_text('rustc-x86_64-unknown-linux-gnu\nrust-src\n')
        (toolchain / 'lib/rustlib/src/rust/library/core/src/lib.rs').write_text('')
        (home / 'settings.toml').write_text('version = "12"\n')
        tc_rustc = toolchain / 'bin/rustc'
        tc_rustc.write_text(
            '#!/bin/sh\n'
            'set -eu\n'
            'prev=\n'
            'for arg do\n'
            '    if [ "$prev" = --print ] && [ "$arg" = sysroot ]; then\n'
            '        cd -P "$(dirname -- "$0")/.." && pwd -P\n'
            '        exit 0\n'
            '    fi\n'
            '    prev=$arg\n'
            'done\n'
            f'WL="{ROOT}"; . "$WL/tools/toolroot-select.sh"\n'
            f'toolroot_sh_exec "{wrapper}" "$@"\n'
        )
        tc_rustc.chmod(0o755)
        proxy = proxy_bin / 'rustc'
        proxy.write_text(
            '#!/bin/sh\n'
            '[ -n "${RUSTUP_HOME:-}" ] || exit 1\n'
            'exec "$RUSTUP_HOME/toolchains/$RUSTUP_TOOLCHAIN-x86_64-unknown-linux-gnu/bin/rustc" "$@"\n'
        )
        proxy.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ('CARGO_HOME', 'WL_KERNEL_TOOLCHAIN')}
    env['PATH'] = str(proxy_bin) + (os.pathsep + env['PATH'] if env.get('PATH') else '')
    env['RUSTUP_HOME'] = str(home)
    return env


def resolve_variant(scratch, variant):
    """A product variant's configuration, resolved by the real build script (no compile)."""
    out = scratch / f'kernel-{variant}-config'
    fragments = subprocess.run(['sh', str(ROOT / 'tools/kernel-variant.sh'), '--fragments', variant],
                               check=True, stdout=subprocess.PIPE, text=True).stdout.split()
    if variant in ('secureboot', 'release'):
        signing = scratch / f'{variant}-signing.config'
        signing.write_text('CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n')
        fragments.append(str(signing))
    # A configuration-only make on this machine (no kernel is built): the development mode, by name
    # (tools/kernel-builder.sh); the default builder, the guest, takes no make target.
    env = dict(kconfig_rust_env(scratch), WL_KERNEL_OUT=str(out), WL_KERNEL_FRAGMENTS=' '.join(fragments),
               WL_JOBS=os.environ.get('WL_JOBS', '6'), WL_KERNEL_BUILDER='host-development')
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


SERIES_WORD = re.compile(r'\b(?:tests?|testing|selftests?|kunit|inject(?:ion|or|ed|s)?|'
                         r'faults?|tamper(?:ing)?|delay|mock|fake|debug(?:ging)?)\b', re.I)
SERIES_NAME = re.compile(r'TEST|KUNIT|INJECT|FAULT|DELAY|DEBUG')
# WAY_SAK's help explains that secure attention resists uinput injection; it is the product
# feature being protected, not an injection facility.
SERIES_FEATURES = {'CONFIG_WAY_SAK': 'secure attention receiver; help describes resisted injection'}


def series_test_options(patches=None):
    """Find project facilities by config or menuconfig name, prompt, and help."""
    found = set()
    if patches is None:
        patches = sorted((ROOT / 'kernel/series').glob('*.patch'))
    for patch in patches:
        source = patch.read_text()
        for match in re.finditer(r'^\+(?:menuconfig|config) ([A-Z0-9_]+)\s*$', source, re.M):
            block = source[match.end():].split('\ndiff --git', 1)[0].split('\n@@', 1)[0]
            block = re.split(r'\n\+(?:menuconfig|config) ', block, maxsplit=1)[0]
            if SERIES_NAME.search(match[1]) or SERIES_WORD.search(block):
                found.add('CONFIG_' + match[1])
    return found


def build_guard_cases(scratch):
    """Exercise the real fragment and product gates, returning refused configurations."""
    fragments = subprocess.run(['sh', str(ROOT / 'tools/kernel-variant.sh'), '--fragments', 'image'],
                               check=True, capture_output=True, text=True).stdout.split()
    alias = scratch / 'product-alias.config'
    alias.symlink_to(ROOT / 'kernel/configs/way-product.config')
    alias_fragments = [str(alias) if Path(item) == ROOT / 'kernel/configs/way-product.config'
                       else item for item in fragments]
    failed = 0
    refused = {}
    for name, contents, wanted, success in (
            ('unannounced', 'CONFIG_INPUT_UINPUT=y\n', 'without an override line', False),
            ('announced', '# override: test the product gate\nCONFIG_INPUT_UINPUT=y\n',
             'CONFIG_INPUT_UINPUT: wanted not set, found y', False),
            ('samples', '# override: test the product gate\nCONFIG_SAMPLES=y\n',
             'CONFIG_SAMPLES: wanted not set, found y', False),
            ('allowed', '# override: product-test-allow CONFIG_INPUT_UINPUT: synthetic input control\n'
             'CONFIG_INPUT_UINPUT=y\n', 'test fragment allows CONFIG_INPUT_UINPUT', True),
            ('other-on', '# override: product-test-allow CONFIG_INPUT_UINPUT: synthetic input control\n'
             'CONFIG_INPUT_UINPUT=y\n# override: exercise the remaining product gate\nCONFIG_SAMPLES=y\n',
             'CONFIG_SAMPLES: wanted not set, found y', False),
            ('alias', '# override: test the product gate\nCONFIG_INPUT_UINPUT=y\n',
             'CONFIG_INPUT_UINPUT: wanted not set, found y', False)):
        forced = scratch / f'force-{name}.config'
        forced.write_text(contents)
        out = scratch / f'kernel-forced-{name}'
        chosen = alias_fragments if name == 'alias' else fragments
        env = dict(kconfig_rust_env(scratch), WL_KERNEL_OUT=str(out),
                   WL_KERNEL_VARIANT='sak',  # a variant name cannot waive the product gate
                   WL_KERNEL_FRAGMENTS=' '.join(chosen + [str(forced)]),
                   WL_JOBS=os.environ.get('WL_JOBS', '6'), WL_KERNEL_BUILDER='host-development')
        log = scratch / f'build-guard-{name}.log'
        with log.open('w') as stream:
            code = subprocess.run(['sh', str(ROOT / 'tools/build-kernel.sh'), 'dev', 'kernelrelease'],
                                  env=env, stdout=stream, stderr=subprocess.STDOUT).returncode
        output = log.read_text()
        ok = (code == 0 if success else code != 0) and wanted in output
        print(f"product-kernel test: {'ok' if ok else 'FAIL'} build guard {name} (exit {code})")
        if not ok:
            print(output[-4000:])
        failed += not ok
        if name in ('announced', 'samples') and not success:
            refused[name] = (out / '.config', code, output)
    return failed, refused


def checker_agreement(scratch, refused):
    """Run three entrypoints against each same forced configuration."""
    failures = 0
    for name, option in (('announced', 'CONFIG_INPUT_UINPUT'), ('samples', 'CONFIG_SAMPLES')):
        config_path, build_code, build_output = refused[name]
        config = config_path.read_text()
        # The image builder takes only a guest build (tools/kernel-guest-verify.sh --boot refuses a
        # build on this machine in every mode, before its configuration check). Its stand-in: the
        # forced configuration and a kernel made from it, the files the builder reads before that
        # check, in an output shaped as a guest build's (tests/way-tools/standin-kernel.sh); so it
        # is the product check that refuses it, as it would a guest build's. The builder is the
        # default one, the guest.
        output = scratch / f'checker-{name}'
        kernel = output / 'arch/x86/boot/bzImage'
        kernel.parent.mkdir(parents=True)
        (output / '.config').write_text(config)
        kernel.write_bytes(bzimage(vmlinux(config)))
        subprocess.run(['sh', str(ROOT / 'tests/way-tools/standin-kernel.sh'), str(output)],
                       env=dict(os.environ, WL=str(ROOT)), check=True)
        image_env = {k: v for k, v in os.environ.items() if k != 'WL_KERNEL_BUILDER'}
        image_env.update(WL_KERNEL_OUT=str(output),
                         WL_IMAGE_SCRATCH=str(scratch / f'image-{name}'),
                         WL_IMAGE_OUT=str(scratch / f'image-out-{name}'))
        image = subprocess.run(['flock', str(ROOT / 'local/locks/lane-heavy.lock'),
                                'sh', str(ROOT / 'image/build.sh'), '--stage-only'],
                               env=image_env, capture_output=True, text=True)
        artifact = subprocess.run([sys.executable, str(TOOL), str(kernel), 'artifact'],
                                  capture_output=True, text=True)
        results = [(build_code, build_output), (image.returncode, image.stdout + image.stderr),
                   (artifact.returncode, artifact.stdout + artifact.stderr)]
        ok = all(code != 0 and option in output for code, output in results)
        print(f"product-kernel test: {'ok' if ok else 'FAIL'} three checkers {option} "
              f'({[code for code, _ in results]})')
        if not ok:
            for _, output in results:
                print(output[-1000:])
        failures += not ok
    return failures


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
    missing = sorted(project - listed - SERIES_FEATURES.keys())
    stale_features = sorted(SERIES_FEATURES.keys() - project)
    if stale_features:
        print(f'product-kernel test: FAIL stale project feature exceptions: {stale_features}')
        failures += 1
    if missing:
        print(f'product-kernel test: FAIL project test options missing from shared list: {missing}')
        failures += 1
    else:
        print(f'product-kernel test: ok {len(project - SERIES_FEATURES.keys())} project test options '
              f'in the shared list; {len(project & SERIES_FEATURES.keys())} reasoned product feature')

    # A new series menu whose help avoids the trigger words must still fail by its name.
    fake_patch = scratch / 'new-test-option.patch'
    fake_patch.write_text('+menuconfig WAY_FUTURE_TEST\n+\tbool "Optional Way facility"\n'
                          '+\thelp\n+\t  Runs routine checks.\n')
    fake_missing = series_test_options([fake_patch]) - listed - SERIES_FEATURES.keys()
    fake_ok = fake_missing == {'CONFIG_WAY_FUTURE_TEST'}
    print(f"product-kernel test: {'ok' if fake_ok else 'FAIL'} new project test option missing from list")
    failures += not fake_ok

    def expect(name, kernel, status, *words):
        nonlocal failures
        code, out = run(kernel, name)
        good = code == status and all(word in out for word in words)
        print(f"product-kernel test: {'ok' if good else 'FAIL'} {name} (exit {code})")
        for line in out.splitlines():
            print('    ' + line)
        failures += not good

    try:
        if not configs and os.environ.get('WL_KERNEL_BUILDER') == 'guest':
            # The configurations come from the guest builds' outputs; the build-guard cases resolve
            # forced configurations with the build script on this machine (a configuration-only make,
            # whose compiler probes are this machine's), which a guest build does not do: not run,
            # and said so, never run here instead.
            configs = [guest_variant_config(variant) for variant in ('image', 'secureboot', 'release')]
            print('product-kernel test: NOT RUN build guard cases and three checkers (configuration-only '
                  'builds on this machine; WL_KERNEL_BUILDER=guest)')
        elif not configs:
            configs = [resolve_variant(scratch, variant) for variant in ('image', 'secureboot', 'release')]
            guard_failures, refused = build_guard_cases(scratch)
            failures += guard_failures + checker_agreement(scratch, refused)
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
            # The finished-UKI mode (image/secureboot/guest-signed.py, the release and its tests):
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
    finally:
        shutil.rmtree(scratch)
    print('product-kernel test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
