#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise identifier detection and the non-Git kernel build fallback."""
import datetime
import getpass
import gzip
import importlib.util
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = ROOT / 'local/tmp/way-repro2'


def scanner_test(work):
    linked_root = work / 'linked-root'
    linked_root.symlink_to(ROOT, target_is_directory=True)
    linked_kernel = work / 'linked-kernel'
    linked_kernel.symlink_to(Path(os.environ.get('WL_KERNEL_SRC', ROOT / 'linux')).resolve(),
                             target_is_directory=True)
    spec = importlib.util.spec_from_file_location(
        'way_repro_check', linked_root / 'tests/way-reprobuild/check.py')
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)

    old_source = os.environ.get('WL_KERNEL_SRC')
    os.environ['WL_KERNEL_SRC'] = str(linked_kernel)
    try:
        patterns = check.needles()
    finally:
        if old_source is None:
            os.environ.pop('WL_KERNEL_SRC', None)
        else:
            os.environ['WL_KERNEL_SRC'] = old_source

    expected = {
        'resolved project': ('project path', ROOT),
        'unresolved project': ('project path', linked_root),
        'resolved worktree': ('project path', linked_kernel.resolve()),
        'unresolved worktree': ('project path', linked_kernel),
        'home': ('home path', Path.home()),
        'user': ('user name', getpass.getuser()),
        'host': ('host name', socket.gethostname()),
    }
    planted = work / 'needles'
    planted.mkdir()
    for case, (label, value) in expected.items():
        for encoding in ('utf-8', 'utf-16le'):
            needle = str(value).encode(encoding)
            pattern = (label, needle, encoding)
            if pattern not in patterns:
                raise AssertionError(f'missing scanner pattern: {case} ({encoding})')
            path = planted / f'{case.replace(" ", "-")}-{encoding}.bin'
            path.write_bytes(('(' + str(value) + ')').encode(encoding))
            if label not in check.hits(check.file_chunks(path), patterns):
                raise AssertionError(f'scanner missed {case} ({encoding})')
    print('way-reprobuild: scanner self-test PASS (7 needle kinds, 2 encodings)')
    return check


def cpio_entry(name, payload):
    encoded = name.encode() + b'\0'
    fields = (1, 0o100644, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(encoded), 0)
    header = b'070701' + b''.join(f'{field:08x}'.encode() for field in fields)
    name_padding = b'\0' * (-(len(header) + len(encoded)) % 4)
    data_padding = b'\0' * (-len(payload) % 4)
    return header + encoded + name_padding + payload + data_padding


def compressed_test(check, work):
    pattern = b'A' * 128
    patterns = [('hidden', pattern, 'utf-8')]
    failures = []
    zstd = ROOT / 'local/toolroot/usr/bin/zstd'
    if not zstd.is_file():
        raise RuntimeError('missing zstd in tool root; run tools/fetch-toolroot.sh')
    config = work / 'vmlinux'
    config.write_bytes(b'ELF IKCFG_ST' + gzip.compress(b'CONFIG_NOTE=' + pattern + b'\n') + b'IKCFG_ED')
    assert check.hits([check.embedded_config(config)], patterns).get('hidden') is not None
    assert not check.hits(check.file_chunks(config), patterns)

    compressed_module = work / 'fixture.ko.zst'
    subprocess.run([str(zstd), '-q', '-f', '-o', str(compressed_module)],
                   input=pattern + b'\n', check=True)
    assert not check.hits(check.file_chunks(compressed_module), patterns)
    check.scan_expanded(compressed_module, 'module', patterns, work, failures)
    assert any(item.startswith('module: hidden') for item in failures)

    archive = (cpio_entry('plain', pattern) +
               cpio_entry('lib/modules/fixture.ko.zst', compressed_module.read_bytes()) +
               cpio_entry('TRAILER!!!', b''))
    initramfs = work / 'initrd.img-fixture'
    subprocess.run([str(zstd), '-q', '-f', '-o', str(initramfs)], input=archive, check=True)
    assert not check.hits(check.file_chunks(initramfs), patterns)
    check.scan_expanded(initramfs, 'initramfs', patterns, work, failures, archive=True)
    assert any(item.startswith('initramfs: hidden') for item in failures)
    assert any(item.startswith('initramfs module lib/modules/fixture.ko.zst: hidden')
               for item in failures)

    remote = ROOT / 'local/toolroot/usr/lib/systemd/systemd-journal-remote'
    if not remote.is_file():
        raise RuntimeError('missing systemd-journal-remote in tool root; run tools/fetch-toolroot.sh')
    export = work / 'fixture.export'
    export.write_bytes(
        b'__REALTIME_TIMESTAMP=1763100000000000\n'
        b'__MONOTONIC_TIMESTAMP=1234567\n'
        b'_BOOT_ID=00000000000000000000000000000001\n'
        b'_MACHINE_ID=00000000000000000000000000000002\n'
        b'MESSAGE=' + b'A' * 4000 + b'B' * 4000 + b'\n\n')
    journal = work / 'fixture.journal'
    env = dict(os.environ)
    lib = ROOT / 'local/toolroot/usr/lib/x86_64-linux-gnu'
    env['LD_LIBRARY_PATH'] = str(lib) + os.pathsep + env.get('LD_LIBRARY_PATH', '')
    subprocess.run([str(remote), '--compress=yes', '-o', str(journal), str(export)],
                   env=env, check=True, stdout=subprocess.DEVNULL)
    assert not check.hits(check.file_chunks(journal), patterns)
    check.scan_journal(journal, 'journal', patterns, work, failures)
    assert any(item.startswith('journal: hidden') for item in failures)

    # Put the three files in a private GPT/ext4 image and exercise the same
    # offline extraction path used by the publishing check.
    stage = work / 'image-files'
    for folder in ('etc', 'boot', 'usr/lib/modules', 'var/log/journal'):
        (stage / folder).mkdir(parents=True)
    shutil.copy2(initramfs, stage / 'boot/initrd.img-fixture')
    shutil.copy2(compressed_module, stage / 'usr/lib/modules/fixture.ko.zst')
    shutil.copy2(journal, stage / 'var/log/journal/fixture.journal')
    partition = work / 'partition.ext4'
    with partition.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['mkfs.ext4', '-q', '-F', '-d', str(stage), str(partition)], check=True)
    disk = work / 'disk.raw'
    with disk.open('wb') as stream:
        stream.truncate(80 * 1024 * 1024)
    subprocess.run(['sfdisk', '-q', '--label', 'gpt', str(disk)],
                   input=b'start=2048,size=131072,type=linux\n', check=True,
                   stdout=subprocess.DEVNULL)
    with disk.open('r+b') as target, partition.open('rb') as source:
        target.seek(2048 * 512)
        shutil.copyfileobj(source, target)
    image = work / 'fixture.qcow2'
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(disk), str(image)], check=True)
    image_failures = []
    for path, label, extracted_work in check.compressed_image_files(image, work):
        if path.name.startswith('initrd.img-'):
            check.scan_expanded(path, label, patterns, extracted_work, image_failures, archive=True)
        elif path.name.endswith(check.MODULE_SUFFIXES):
            check.scan_expanded(path, label, patterns, extracted_work, image_failures)
        else:
            check.scan_journal(path, label, patterns, extracted_work, image_failures)
    assert any('initrd.img-fixture: hidden' in item for item in image_failures)
    assert any('fixture.ko.zst: hidden' in item for item in image_failures)
    assert any('fixture.journal: hidden' in item for item in image_failures)
    broken = work / 'broken.ko.zst'
    broken.write_bytes(b'\x28\xb5\x2f\xfd\x00')
    try:
        check.scan_expanded(broken, 'broken module', patterns, work, [])
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError('truncated compressed module was accepted')
    assert not list(work.glob('decompress-*')), 'failed scan left temporary files'
    print('way-reprobuild: compressed initramfs, module, journal and IKCONFIG self-test PASS')


def kernel_fallback_test(work):
    source = work / 'no-git-kernel'
    output = work / 'no-git-output'
    binary = work / 'bin'
    (source / 'scripts/kconfig').mkdir(parents=True)
    output.mkdir()
    binary.mkdir()
    (source / 'Makefile').write_text('all:\n\t@true\n')
    fake_make = binary / 'make'
    fake_make.write_text('''#!/bin/sh
set -eu
for arg do
    case $arg in O=*) out=${arg#O=};; esac
done
printf '%s\\n' "$*" >> "$out/calls"
printf 'epoch=%s\\ntimestamp=%s\\nKCFLAGS=%s\\nKRUSTFLAGS=%s\\n' \\
    "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP" "$KCFLAGS" "$KRUSTFLAGS" > "$out/build-env"
for arg do
    [ "$arg" != defconfig ] || : > "$out/.config"
done
''')
    fake_make.chmod(0o755)
    # The stub does no compilation, so it must not occupy a real kernel slot.
    fake_flock = binary / 'flock'
    fake_flock.write_text('#!/bin/sh\nexit 0\n')
    fake_flock.chmod(0o755)
    merge = source / 'scripts/kconfig/merge_config.sh'
    merge.write_text('''#!/bin/sh
set -eu
[ "$1" = -m ] && [ "$2" = -O ]
out=$3
shift 4
: > "$out/.config"
for fragment do cat "$fragment" >> "$out/.config"; done
''')
    merge.chmod(0o755)
    extra = work / 'extra.config'
    extra.write_text('CONFIG_WAY_REPRO_EXTRA=y\n')
    env = dict(os.environ, WL_KERNEL_SRC=str(source), WL_KERNEL_OUT=str(output),
               WL_KERNEL_FRAGMENTS=str(extra), SOURCE_DATE_EPOCH='123',
               HOME='/', LC_ALL='C',
               PATH=str(binary) + os.pathsep + os.environ['PATH'])

    def build():
        subprocess.run(['sh', 'tools/build-kernel.sh', 'dev', 'bzImage'],
                       cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
        fields = dict(line.split('=', 1) for line in
                      (output / 'build-env').read_text().splitlines())
        expected = datetime.datetime.fromtimestamp(
            int(env['SOURCE_DATE_EPOCH']), datetime.timezone.utc
        ).strftime('%a, %d %b %Y %H:%M:%S +0000')
        assert fields['epoch'] == env['SOURCE_DATE_EPOCH']
        assert fields['timestamp'] == expected
        for flags in (fields['KCFLAGS'], fields['KRUSTFLAGS']):
            assert '-prefix-map=/=' not in flags
            assert 'remap-path-prefix=/=' not in flags

    build()
    assert 'CONFIG_WAY_REPRO_EXTRA=y' in (output / '.config').read_text()
    first = (output / 'calls').read_text().count(' defconfig ')
    env['WL_KERNEL_FRAGMENTS'] = ''
    env['SOURCE_DATE_EPOCH'] = '456'
    env['HOME'] = ''
    build()
    assert 'CONFIG_WAY_REPRO_EXTRA=y' not in (output / '.config').read_text()
    assert (output / 'calls').read_text().count(' defconfig ') == first + 1
    print('way-reprobuild: non-Git timestamp and fragment-set self-test PASS')


def main():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='selftest-', dir=SCRATCH) as name:
        work = Path(name)
        check = scanner_test(work)
        compressed_test(check, work)
        kernel_fallback_test(work)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
