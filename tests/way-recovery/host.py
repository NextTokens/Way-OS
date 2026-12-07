#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of tools/preview-recover.py on small GPT disks made by an ordinary user.

boot-chain must copy the boot code, the BIOS boot, EFI and boot partitions from the pristine
disk and leave every byte of the root partition as the broken disk has it; it must refuse a
disk of another build and an existing output. save-home must copy /home and (when present) the
setup record, regular files and folders only (a link and a pipe are counted, not made), and copy
nothing at all from a root filesystem the reader refuses (tools/readback.py; its own cases:
tests/way-tools/readback_test.py).
"""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import time
import zlib
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/way-release'))
import fixtures  # noqa: E402

TOOL = ROOT / 'tools/preview-recover.py'
EPOCH = 1700000000
TWELVE_GIB = 12 * 1024 * 1024 * 1024


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def sparse_12g_disk(target, parts):
    """Build a tiny sparse 12 GiB virtual-size GPT qcow2 disk for the published Level 3 recipe."""
    raw = Path(str(target) + '.raw')
    sizes = [-(-Path(source).stat().st_size // fixtures.MIB) for _, source in parts]
    with raw.open('wb') as image:
        image.truncate(TWELVE_GIB)
    request, start = ['sgdisk', '-o'], fixtures.MIB // 512
    for index, ((kind, _), size) in enumerate(zip(parts, sizes), 1):
        request += ['-n', f'{index}:{start}:{start + size * fixtures.MIB // 512 - 1}',
                    '-t', f'{index}:{fixtures.TYPES[kind]}']
        start += size * fixtures.MIB // 512
    fixtures.run(*request, raw)
    with raw.open('r+b') as image:
        offset = fixtures.MIB
        for (_, source), size in zip(parts, sizes):
            image.seek(offset)
            with open(source, 'rb') as part:
                shutil.copyfileobj(part, image)
            offset += size * fixtures.MIB
    fixtures.run('qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', raw, target)
    raw.unlink()
    return Path(target)


def level3_guide_test(work, check):
    """Run the actual published Level 3 shell recipe from docs/preview-recovery.md."""
    doc = (ROOT / 'docs/preview-recovery.md').read_text(encoding='utf-8')
    l3_heading = '### Level 3: keep a copy of the home folders, then start fresh'
    refused_heading = '## First boot refused'
    chosen_heading = '## Chosen, and not chosen'
    has_sections = (l3_heading in doc and refused_heading in doc and chosen_heading in doc
                    and doc.index(l3_heading) < doc.index(refused_heading) < doc.index(chosen_heading))
    l3_section = doc[doc.index(l3_heading):doc.index(refused_heading)] if has_sections else ''
    refused_section = doc[doc.index(refused_heading):doc.index(chosen_heading)] if has_sections else ''
    l3_blocks = re.findall(r'(?ms)^```sh\n(.*?)^```\s*$', l3_section)
    refused_blocks = re.findall(r'(?ms)^```sh\n(.*?)^```\s*$', refused_section)
    recipe = l3_blocks[0] if l3_blocks else ''
    syntax = subprocess.run(['sh', '-n'], input=recipe, text=True, capture_output=True, check=False) if recipe else None
    guide_ok = (has_sections and bool(recipe) and syntax is not None and syntax.returncode == 0
                and 'tools/preview-recover.py save-home' in recipe
                and 'image/install.py' in recipe
                and 'qemu-img compare' in recipe
                and 'medium.qcow2' in recipe and 'installed.qcow2' in recipe
                and 'local/tmp/preview-recover.' in recipe
                and '#level-3-keep-a-copy-of-the-home-folders-then-start-fresh' in refused_section
                and all('qemu-img create' not in blk and 'image/install.py' not in blk for blk in refused_blocks))
    check('published Level 3 recipe parses and First boot refused links to it without duplicating install',
          guide_ok,
          (syntax.stderr if syntax else 'missing Level 3 section/block'))
    if not guide_ok:
        return

    l3_work = work / 'l3-fixture'
    l3_work.mkdir()
    esp = fixtures.fat_image(l3_work / 'shared.esp', {'EFI/Linux/way.efi': b'uki-l3'})
    boot_dir = fixtures.tree(l3_work / 'boot', {'grub/grub.cfg': b'linux /vmlinuz-x\n'}, EPOCH)
    boot = fixtures.ext4_image(l3_work / 'shared.boot', boot_dir, 16 * fixtures.MIB, EPOCH)
    bios = l3_work / 'shared.bios'
    bios.write_bytes(b'\x90' * fixtures.MIB)

    def make_root(tag, content):
        folder = fixtures.tree(l3_work / f'root-{tag}', content, EPOCH)
        return fixtures.ext4_image(l3_work / f'{tag}.root', folder, 16 * fixtures.MIB, EPOCH)

    kept = l3_work / 'preview vm run'
    kept.mkdir(mode=0o700)
    medium = sparse_12g_disk(
        kept / 'medium.qcow2',
        [('esp', esp), ('boot', boot),
         ('root', make_root('pristine', {'etc/way/setup': b'recorded=1\nai=enabled\nagents=enabled\n',
                                         'home/wayuser/notes.txt': b'pristine-note\n'})),
         ('bios', bios)],
    )
    medium.chmod(0o444)
    broken = sparse_12g_disk(
        kept / 'installed.qcow2',
        [('esp', esp), ('boot', boot),
         ('root', make_root('broken', {'etc/way/setup': b'recorded=1\nai=enabled\nagents=enabled\n',
                                       'home/wayuser/notes.txt': b'rescued-note\n'})),
         ('bios', bios)],
    )
    broken_dir = l3_work / 'broken disk dir'
    broken_dir.mkdir(mode=0o700)
    broken_absent = sparse_12g_disk(
        broken_dir / 'installed absent.qcow2',
        [('esp', esp), ('boot', boot),
         ('root', make_root('absent', {'home/wayuser/notes.txt': b'absent-setup-note\n'})),
         ('bios', bios)],
    )
    staged_dir = l3_work / 'staged medium copy'
    staged_dir.mkdir(mode=0o700)
    staged_medium = staged_dir / 'medium copy.qcow2'
    shutil.copyfile(medium, staged_medium)
    staged_medium.chmod(0o444)

    medium_sha = sha256_file(medium)
    medium_mode = stat.S_IMODE(medium.stat().st_mode)
    broken_sha = sha256_file(broken)
    absent_sha = sha256_file(broken_absent)
    staged_sha = sha256_file(staged_medium)

    # Run with caller PATH free of tools/toolroot-bin off-guest so the recipe itself selects it.
    env = {**os.environ, 'LC_ALL': 'C'}
    if not toolroot_path.in_builder_guest():
        own_bin = os.path.realpath(toolroot_path.BIN)
        parts = [p for p in env.get('PATH', '').split(os.pathsep)
                 if not p or os.path.realpath(p) != own_bin]
        env['PATH'] = os.pathsep.join(parts)

    created_outputs = []
    local_tmp = (ROOT / 'local/tmp').resolve()

    def run_recipe(*arguments):
        res = subprocess.run(['sh', '-s', '--', *map(str, arguments)],
                             input=recipe, text=True, capture_output=True,
                             cwd=ROOT, env=env, check=False)
        match = re.search(r'^Recovery folder: (.+)$', res.stdout, re.M)
        out = Path(match.group(1)) if match else None
        if out is not None:
            created_outputs.append(out)
        return res, out

    hl_medium = l3_work / 'hardlink-medium.qcow2'
    try:
        res1, out1 = run_recipe(kept)
        cmp1 = (subprocess.run(['qemu-img', 'compare', str(medium), str(out1 / 'fresh.qcow2')],
                               capture_output=True)
                if out1 and (out1 / 'fresh.qcow2').is_file() else None)
        check('Level 3 recipe runs from repo root on kept local/tmp folder with spaces',
              res1.returncode == 0 and out1 is not None
              and out1.is_dir() and out1.resolve().parent == local_tmp
              and stat.S_IMODE(out1.stat().st_mode) == 0o700
              and (out1 / 'saved-home/home/wayuser/notes.txt').read_bytes() == b'rescued-note\n'
              and b'recorded=1' in (out1 / 'saved-home/etc-way/setup').read_bytes()
              and (out1 / 'fresh.qcow2').is_file() and (out1 / 'fresh.qcow2').stat().st_nlink == 1
              and 'way-image install: PASS' in res1.stdout
              and 'Images are identical.' in res1.stdout
              and cmp1 is not None and cmp1.returncode == 0
              and sha256_file(medium) == medium_sha
              and stat.S_IMODE(medium.stat().st_mode) == medium_mode
              and sha256_file(broken) == broken_sha,
              res1.stdout + res1.stderr)
        out1_fresh_sha = sha256_file(out1 / 'fresh.qcow2') if out1 and (out1 / 'fresh.qcow2').is_file() else ''

        res2, out2 = run_recipe(kept.relative_to(ROOT))
        cmp2 = (subprocess.run(['qemu-img', 'compare', str(medium), str(out2 / 'fresh.qcow2')],
                               capture_output=True)
                if out2 and (out2 / 'fresh.qcow2').is_file() else None)
        check('Level 3 recipe repeated run keeps prior and new outputs distinct and inputs unchanged',
              res2.returncode == 0 and out1 is not None and out2 is not None and out2 != out1
              and out2.is_dir() and out2.resolve().parent == local_tmp
              and stat.S_IMODE(out2.stat().st_mode) == 0o700
              and (out1 / 'saved-home/home/wayuser/notes.txt').read_bytes() == b'rescued-note\n'
              and sha256_file(out1 / 'fresh.qcow2') == out1_fresh_sha
              and (out2 / 'saved-home/home/wayuser/notes.txt').read_bytes() == b'rescued-note\n'
              and b'recorded=1' in (out2 / 'saved-home/etc-way/setup').read_bytes()
              and (out2 / 'fresh.qcow2').is_file() and cmp2 is not None and cmp2.returncode == 0
              and sha256_file(medium) == medium_sha and sha256_file(broken) == broken_sha,
              res2.stdout + res2.stderr)

        res3, out3 = run_recipe(broken_absent, staged_medium)
        cmp3 = (subprocess.run(['qemu-img', 'compare', str(staged_medium), str(out3 / 'fresh.qcow2')],
                               capture_output=True)
                if out3 and (out3 / 'fresh.qcow2').is_file() else None)
        check('Level 3 recipe 2-arg mode handles spaces, staged local/tmp copy, and absent setup',
              res3.returncode == 0 and out3 is not None and out3 not in (out1, out2)
              and out3.is_dir() and out3.resolve().parent == local_tmp
              and stat.S_IMODE(out3.stat().st_mode) == 0o700
              and (out3 / 'saved-home/home/wayuser/notes.txt').read_bytes() == b'absent-setup-note\n'
              and not (out3 / 'saved-home/etc-way').exists()
              and '/etc/way/setup is absent' in res3.stdout
              and cmp3 is not None and cmp3.returncode == 0
              and sha256_file(broken_absent) == absent_sha
              and sha256_file(staged_medium) == staged_sha,
              res3.stdout + res3.stderr)

        sym_medium = l3_work / 'symlink-medium.qcow2'
        sym_medium.symlink_to(medium)
        res_sym, _ = run_recipe(broken, sym_medium)
        check('Level 3 recipe preserves installer refusal of symlinked pristine input',
              res_sym.returncode != 0 and 'without symlinks' in res_sym.stderr
              and sha256_file(medium) == medium_sha and sha256_file(broken) == broken_sha,
              res_sym.stdout + res_sym.stderr)

        os.link(medium, hl_medium)
        res_hl, _ = run_recipe(broken, hl_medium)
        hl_medium.unlink()
        check('Level 3 recipe preserves installer refusal of hardlinked pristine input',
              res_hl.returncode != 0 and 'only private regular virtual-disk files are accepted' in res_hl.stderr
              and sha256_file(medium) == medium_sha and sha256_file(broken) == broken_sha,
              res_hl.stdout + res_hl.stderr)
    finally:
        hl_medium.unlink(missing_ok=True)
        for out in created_outputs:
            if (out.is_dir() and out.resolve().parent == local_tmp
                    and out.name.startswith('preview-recover.')):
                shutil.rmtree(out, ignore_errors=True)


def raw_of(image, raw):
    subprocess.run(['qemu-img', 'convert', '-O', 'raw', str(image), str(raw)], check=True)
    return raw


def extents(raw):
    sys.path.insert(0, str(ROOT / 'tools'))
    spec = __import__('importlib.util').util.spec_from_file_location('recover', TOOL)
    recover = __import__('importlib.util').util.module_from_spec(spec)
    spec.loader.exec_module(recover)
    return {kind: (start, length) for kind, _, start, length in recover.gpt(raw)}, recover


def span(raw, start, length):
    with raw.open('rb') as disk:
        disk.seek(start)
        return disk.read(length)


def tool(*args):
    return subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True)


def build_manifest_test(work):
    """Two variants can have the same genuine GPT layout and ext4 filesystem UUID."""
    record = b'format=1\nimage=standard-test\n'
    root = fixtures.tree(work / 'manifest-root', {'etc/way/image-manifest': record}, EPOCH)
    rootfs = fixtures.ext4_image(work / 'manifest.ext4', root, 16 * fixtures.MIB, EPOCH)
    boot = work / 'boot-area'
    boot.write_bytes(bytes(fixtures.MIB))
    image = fixtures.disk(work / 'marked.qcow2', [('esp', boot), ('boot', boot), ('root', rootfs)])
    donor = raw_of(image, work / 'other-variant.raw')
    layout, recover = extents(donor)
    start, length = layout[recover.ROOT_X86_64]
    with donor.open('r+b') as disk:
        disk.seek(start)
        partition = disk.read(length)
        assert partition.count(record) == 1
        disk.seek(start + partition.index(record))
        disk.write(record.replace(b'standard', b'efi-test'))
    output = work / 'variant-recovery.qcow2'
    refused = tool('boot-chain', image, donor, output)
    assert refused.returncode == 1 and 'build manifests differ' in refused.stderr, refused
    assert not output.exists()
    matched = tool('boot-chain', image, image, output)
    assert matched.returncode == 0 and output.is_file(), matched
    assert subprocess.run(['qemu-img', 'compare', image, output], capture_output=True).returncode == 0


def main():
    work = ROOT / 'local/tmp' / ('preview-recover-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    failures = []

    def check(name, good, detail=''):
        print(f"preview-recover test: {'ok' if good else 'FAIL'} {name}")
        if not good:
            failures.append(name)
            print(detail[-1500:])

    try:
        build_manifest_test(work)

        def disk(name, marker, extra=None, root=None):
            files = {'esp': fixtures.fat_image(work / f'{name}.esp', {'EFI/Linux/way.efi': b'uki ' + marker})}
            for kind, content in (('boot', {'grub/grub.cfg': b'linux /vmlinuz-x\n'}),
                                  ('root', {'etc/way/setup': b'recorded=1\nai=enabled\nagents=enabled\n',
                                            'home/wayuser/notes.txt': marker})):
                folder = fixtures.tree(work / name / kind, content, EPOCH)
                if kind == 'root' and extra:
                    extra(folder / 'home/wayuser')
                files[kind] = fixtures.ext4_image(work / f'{name}.{kind}', folder, 16 * fixtures.MIB, EPOCH)
                if kind == 'root' and root:
                    root(files[kind])
            files['bios'] = work / f'{name}.bios'
            files['bios'].write_bytes(b'\x90' * fixtures.MIB)
            return fixtures.disk(work / f'{name}.qcow2', [(kind, files[kind]) for kind in ('esp', 'boot', 'root', 'bios')])

        pristine = disk('pristine', b'pristine')
        # The broken disk: the pristine one, then its root written (the user's files) and its
        # boot chain damaged (EFI partition, boot partition, BIOS boot partition, boot code).
        broken_raw = raw_of(pristine, work / 'broken.raw')
        layout, recover = extents(broken_raw)
        with broken_raw.open('r+b') as image:
            for kind in (recover.ESP, recover.XBOOTLDR, recover.BIOS_BOOT):
                start, length = layout[kind]
                image.seek(start + length // 2)
                image.write(b'\xde\xad' * 2048)
            image.seek(0)
            image.write(b'\xcc' * 440)
            start, length = layout[recover.ROOT_X86_64]
            image.seek(start + length - 8192)
            image.write(b'user data written after installation')
        broken = work / 'broken.qcow2'
        subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(broken_raw), str(broken)], check=True)
        output = work / 'repaired.qcow2'
        result = tool('boot-chain', broken, pristine, output)
        check('boot-chain restores', result.returncode == 0 and output.is_file(), result.stdout + result.stderr)
        repaired, original = raw_of(output, work / 'repaired.raw'), raw_of(pristine, work / 'pristine.raw')
        for kind in (recover.ESP, recover.XBOOTLDR, recover.BIOS_BOOT):
            check(f'{kind} partition is the pristine one', span(repaired, *layout[kind]) == span(original, *layout[kind]))
        check('boot code is the pristine one', span(repaired, 0, 440) == span(original, 0, 440))
        check('root partition is the broken disk\'s, byte for byte',
              span(repaired, *layout[recover.ROOT_X86_64]) == span(broken_raw, *layout[recover.ROOT_X86_64]))
        raw_output = work / 'repaired-direct.raw'
        # The reader's failing call used raw inputs and a .raw output. Check the bytes as a
        # raw disk, not only through qemu-img's qcow2 container checks.
        raw_result = tool('boot-chain', broken_raw, original, raw_output)
        raw_info = subprocess.run(['qemu-img', 'info', '--output=json', str(raw_output)],
                                  capture_output=True, text=True) if raw_output.is_file() else None
        raw_verify = subprocess.run(['sgdisk', '-v', str(raw_output)],
                                    capture_output=True, text=True) if raw_output.is_file() else None
        check('raw output has the full input virtual size and raw format',
              raw_result.returncode == 0 and raw_info is not None and raw_info.returncode == 0
              and raw_output.stat().st_size == broken_raw.stat().st_size
              and json.loads(raw_info.stdout)['format'] == 'raw'
              and json.loads(raw_info.stdout)['virtual-size'] == broken_raw.stat().st_size,
              raw_result.stdout + raw_result.stderr + (raw_info.stdout + raw_info.stderr if raw_info else ''))
        check('raw output has a valid primary and backup GPT and the same partitions',
              raw_verify is not None and raw_verify.returncode == 0
              and 'No problems found' in raw_verify.stdout
              and (extents(raw_output)[0] == layout),
              raw_verify.stdout + raw_verify.stderr if raw_verify else raw_result.stderr)
        for kind in (recover.ESP, recover.XBOOTLDR, recover.BIOS_BOOT):
            check(f'raw output {kind} partition is the pristine one',
                  span(raw_output, *layout[kind]) == span(original, *layout[kind]))
        check('raw output boot code is the pristine one', span(raw_output, 0, 440) == span(original, 0, 440))
        check('raw output root partition is the broken disk\'s, byte for byte',
              span(raw_output, *layout[recover.ROOT_X86_64]) == span(broken_raw, *layout[recover.ROOT_X86_64]))

        # Exercise failures after conversion with real disks. Alter only the converted disk's
        # readback; the input checks and qemu-img conversion still run. The first path also
        # makes this regression fail on the earlier direct-to-output implementation.
        def injected_recovery(target, alter):
            real_not_in_use = recover.not_in_use
            seen = []

            def injected(image):
                info = real_not_in_use(image)
                path = Path(image)
                if path == target or (path.parent.name.startswith('.preview-recover-')
                                      and path.name == 'recovered.raw'):
                    seen.append(not target.exists() and not target.is_symlink())
                    return alter(target, info)
                return info

            recover.not_in_use = injected
            try:
                try:
                    recover.boot_chain(broken_raw, original, target)
                except (recover.Refused, OSError) as error:
                    return str(error), seen
                return '', seen
            finally:
                recover.not_in_use = real_not_in_use

        bad_size = work / 'bad-size.raw'
        error, seen = injected_recovery(bad_size,
                                        lambda target, info: {**info, 'virtual-size': info['virtual-size'] - 512})
        check('wrong converted virtual size leaves no requested output',
              'wrong format or virtual size' in error and seen == [True]
              and not bad_size.exists() and not list(work.glob('.preview-recover-*')), error)

        def bad_readback(target, info):
            raise recover.Refused('injected converted-disk readback failure')

        unreadable_output = work / 'bad-readback.raw'
        error, seen = injected_recovery(unreadable_output, bad_readback)
        check('failed converted-disk readback leaves no requested output',
              'injected converted-disk readback failure' in error and seen == [True]
              and not unreadable_output.exists() and not list(work.glob('.preview-recover-*')), error)

        marker = b'existing output must remain untouched'
        existing = work / 'already-there.raw'
        existing.write_bytes(marker)
        kept = tool('boot-chain', broken_raw, original, existing)
        check('pre-existing output is refused and unchanged',
              kept.returncode == 1 and 'exists' in kept.stderr and existing.read_bytes() == marker
              and not list(work.glob('.preview-recover-*')), kept.stderr)
        sentinel = work / 'symlink-target'
        sentinel.write_bytes(marker)
        linked_output = work / 'linked-output.raw'
        linked_output.symlink_to(sentinel)
        kept = tool('boot-chain', broken_raw, original, linked_output)
        check('pre-existing output symlink and its target are unchanged',
              kept.returncode == 1 and 'exists' in kept.stderr and linked_output.is_symlink()
              and linked_output.readlink() == sentinel and sentinel.read_bytes() == marker
              and not list(work.glob('.preview-recover-*')), kept.stderr)
        pipe_output = work / 'pipe-output.raw'
        os.mkfifo(pipe_output)
        pipe_inode = pipe_output.lstat().st_ino
        kept = tool('boot-chain', broken_raw, original, pipe_output)
        check('pre-existing special output is refused and unchanged',
              kept.returncode == 1 and 'exists' in kept.stderr and pipe_output.is_fifo()
              and pipe_output.lstat().st_ino == pipe_inode
              and not list(work.glob('.preview-recover-*')), kept.stderr)

        def race_file(target, info):
            target.write_bytes(marker)
            return info

        raced_file = work / 'raced-file.raw'
        error, seen = injected_recovery(raced_file, race_file)
        check('an output file appearing before publication is refused and unchanged',
              error == f'{raced_file} exists: give a new path' and seen == [True]
              and raced_file.read_bytes() == marker
              and not list(work.glob('.preview-recover-*')), error)

        def race_link(target, info):
            target.symlink_to(sentinel)
            return info

        raced_link = work / 'raced-link.raw'
        error, seen = injected_recovery(raced_link, race_link)
        check('an output symlink appearing before publication is refused and unchanged',
              error == f'{raced_link} exists: give a new path' and seen == [True] and raced_link.is_symlink()
              and raced_link.readlink() == sentinel and sentinel.read_bytes() == marker
              and not list(work.glob('.preview-recover-*')), error)

        def race_pipe(target, info):
            os.mkfifo(target)
            return info

        raced_pipe = work / 'raced-pipe.raw'
        error, seen = injected_recovery(raced_pipe, race_pipe)
        check('a special output appearing before publication is refused and unchanged',
              error == f'{raced_pipe} exists: give a new path' and seen == [True] and raced_pipe.is_fifo()
              and not list(work.glob('.preview-recover-*')), error)

        # Simulate filesystems that cannot create the atomic publication link. Conversion
        # and readback must have completed, but neither the final path nor staging survives.
        real_os = recover.os
        for name, code in (('EOPNOTSUPP', errno.EOPNOTSUPP), ('EPERM', errno.EPERM)):
            target = work / f'no-hard-links-{name}.raw'
            calls = []

            class NoHardLinks:
                def link(self, source, destination):
                    calls.append((Path(source).is_file(), Path(destination) == target,
                                  not target.exists() and not target.is_symlink()))
                    raise OSError(code, 'injected hard-link refusal')

            recover.os = NoHardLinks()
            failure = None
            try:
                recover.boot_chain(broken_raw, original, target)
            except (recover.Refused, OSError) as error:
                failure = error
            finally:
                recover.os = real_os
            check(f'unsupported hard-link publication ({name}) is refused without an output',
                  isinstance(failure, recover.Refused)
                  and 'cannot publish with an atomic hard link' in str(failure)
                  and 'supports and permits hard links' in str(failure)
                  and calls == [(True, True, True)] and not target.exists()
                  and not list(work.glob('.preview-recover-*')), str(failure))

        for path in (repaired, original, broken_raw):
            path.unlink()
        again = tool('boot-chain', broken, pristine, output)
        check('an existing output is refused', again.returncode == 1 and 'exists' in again.stderr, again.stderr)
        unnamed = work / 'repaired.img'
        wrong_suffix = tool('boot-chain', broken, pristine, unnamed)
        check('an output without a supported format suffix is refused',
              wrong_suffix.returncode == 1 and '.qcow2 or .raw' in wrong_suffix.stderr
              and not unnamed.exists(), wrong_suffix.stderr)
        other = disk('other', b'other build')
        foreign = tool('boot-chain', broken, other, work / 'never.qcow2')
        check('another build\'s disk is refused', foreign.returncode == 1 and not (work / 'never.qcow2').exists()
              and 'partition tables' in foreign.stderr, foreign.stderr)
        link = work / 'link.qcow2'
        link.symlink_to(pristine)
        linked = tool('boot-chain', broken, link, work / 'never.qcow2')
        check('a link is refused', linked.returncode == 1 and 'not a regular file' in linked.stderr, linked.stderr)
        # A disk a running VM has open: qemu-nbd serving it on a UNIX socket (no client, no
        # device, no privilege) holds the same image lock a running QEMU holds on its disk.
        socket = work / 'nbd'
        # Linux limits a bound UNIX path to 107 bytes. Name the socket through the
        # holder's working directory so deep checkout paths work too.
        holder = subprocess.Popen(['qemu-nbd', '--socket=/proc/self/cwd/nbd', '--format=qcow2', str(broken)],
                                  cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                if socket.exists() or holder.poll() is not None:
                    break
                time.sleep(0.05)
            if holder.poll() is not None:
                raise RuntimeError('qemu-nbd failed to acquire the test disk: ' + holder.stderr.read().decode())
            busy = tool('boot-chain', broken, pristine, work / 'never.qcow2')
            check('a disk open in a running VM is refused, nothing written',
                  holder.poll() is None and busy.returncode == 1 and 'open in a running VM' in busy.stderr
                  and len(busy.stderr.strip().splitlines()) == 1 and not (work / 'never.qcow2').exists()
                  and not list(work.glob('.preview-recover-*')), busy.stderr)
            busy = tool('save-home', broken, work / 'never')
            check('save-home refuses a disk open in a running VM', busy.returncode == 1 and
                  'open in a running VM' in busy.stderr and not (work / 'never').exists(), busy.stderr)
        finally:
            holder.terminate()
            holder.wait(timeout=30)
        saved = work / 'saved'
        result = tool('save-home', output, saved)
        check('save-home copies /home and the setup record', result.returncode == 0 and
              (saved / 'home/wayuser/notes.txt').read_bytes() == b'pristine' and
              b'recorded=1' in (saved / 'etc-way/setup').read_bytes() and
              result.stdout.strip() == f'preview-recover: 1 files of /home and the setup record copied to {saved}',
              result.stdout + result.stderr)

        def special(home):
            (home / 'pointer').symlink_to('/etc/hostname')
            os.mkfifo(home / 'pipe')
        mixed = disk('mixed', b'mixed', special)
        saved = work / 'saved-mixed'
        result = tool('save-home', mixed, saved)
        check('save-home copies regular files only: a link and a pipe are counted, not made',
              result.returncode == 0 and '2 links and special files of /home not copied' in result.stdout and
              sorted(os.listdir(saved / 'home/wayuser')) == ['notes.txt'], result.stdout + result.stderr)

        def unreadable(home):
            (home / 'a\x07name').write_bytes(b'x')
        refused = disk('refused', b'refused', unreadable)
        saved = work / 'saved-refused'
        result = tool('save-home', refused, saved)
        check('save-home copies nothing from a root filesystem the reader refuses',
              result.returncode == 1 and len(result.stderr.splitlines()) == 1 and
              'nothing was copied' in result.stderr and not saved.exists() and
              not list(work.glob('.preview-recover-*')) and not list(work.glob('.readback-*')),
              result.stdout + result.stderr)

        def setup_folder(home):
            setup = home.parent.parent / 'etc/way/setup'
            setup.unlink()
            setup.mkdir()
            (setup / 'inner').write_bytes(b'recorded=1\n')
        odd = disk('odd', b'odd', setup_folder)
        saved = work / 'saved-odd'
        result = tool('save-home', odd, saved)
        check('save-home refuses a setup record that is not a regular file, and copies nothing',
              result.returncode == 1 and len(result.stderr.splitlines()) == 1 and
              'not a regular file' in result.stderr and not saved.exists(), result.stdout + result.stderr)

        def absent_setup(home):
            (home.parent.parent / 'etc/way/setup').unlink()
        no_setup = disk('no-setup', b'absent-setup', absent_setup)
        saved = work / 'saved-no-setup'
        result = tool('save-home', no_setup, saved)
        check('save-home copies /home alone when /etc/way/setup is absent',
              result.returncode == 0 and
              (saved / 'home/wayuser/notes.txt').read_bytes() == b'absent-setup' and
              not (saved / 'etc-way').exists() and
              result.stdout.strip() == f'preview-recover: 1 files of /home copied to {saved}; /etc/way/setup is absent',
              result.stdout + result.stderr)

        def absent_way_empty_home(home):
            shutil.rmtree(home.parent.parent / 'etc/way')
            shutil.rmtree(home)
        empty_home = disk('empty-home', b'unused', absent_way_empty_home)
        saved = work / 'saved-empty-home'
        result = tool('save-home', empty_home, saved)
        check('save-home reports 0 files for an empty /home when /etc/way/setup is absent',
              result.returncode == 0 and (saved / 'home').is_dir() and
              os.listdir(saved / 'home') == [] and not (saved / 'etc-way').exists() and
              result.stdout.strip() == f'preview-recover: 0 files of /home copied to {saved}; /etc/way/setup is absent',
              result.stdout + result.stderr)

        def way_symlink(home):
            way = home.parent.parent / 'etc/way'
            shutil.rmtree(way)
            way.symlink_to('/etc')
        linked_way = disk('linked-way', b'linked-way', way_symlink)
        saved = work / 'saved-linked-way'
        result = tool('save-home', linked_way, saved)
        check('save-home refuses a non-folder /etc/way parent instead of treating setup as absent',
              result.returncode == 1 and len(result.stderr.splitlines()) == 1 and
              '/etc/way is not a folder' in result.stderr and not saved.exists(), result.stdout + result.stderr)

        def missing_home(home):
            shutil.rmtree(home.parent)
            (home.parent.parent / 'etc/way/setup').unlink()
        no_home = disk('no-home', b'no-home', missing_home)
        saved = work / 'saved-no-home'
        result = tool('save-home', no_home, saved)
        check('save-home refuses a missing /home and copies nothing',
              result.returncode == 1 and len(result.stderr.splitlines()) == 1 and
              '/home is not a folder' in result.stderr and not saved.exists(), result.stdout + result.stderr)

        def encrypted_setup(partition):
            with recover.readback.Reader(partition) as reader:
                node = reader.image.lookup('/etc/way/setup')
                group, index = divmod(node.number - 1, reader.image.per_group)
                place = reader.image.tables[group] * reader.image.block_size + index * reader.image.inode_size
            with partition.open('r+b') as image:
                image.seek(place + 32)
                flags, = struct.unpack('<I', image.read(4))
                image.seek(place + 32)
                image.write(struct.pack('<I', flags | 0x800))
        unreadable_setup = disk('unreadable-setup', b'unreadable-setup', None, encrypted_setup)
        saved = work / 'saved-unreadable-setup'
        result = tool('save-home', unreadable_setup, saved)
        check('save-home refuses an existing unreadable setup record and copies nothing',
              result.returncode == 1 and len(result.stderr.splitlines()) == 1 and
              'nothing was copied' in result.stderr and not saved.exists(), result.stdout + result.stderr)

        def unfinished(partition):
            # The superblock's mark of a journal that was not written out.
            with partition.open('r+b') as image:
                image.seek(1024 + 0x60)
                flags, = struct.unpack('<I', image.read(4))
                image.seek(1024 + 0x60)
                image.write(struct.pack('<I', flags | 0x4))
        crashed = disk('crashed', b'crashed', None, unfinished)
        saved = work / 'saved-crashed'
        result = tool('save-home', crashed, saved)
        check('save-home says when the disk\'s journal was not finished, and copies what stands',
              result.returncode == 0 and result.stdout.strip() == f'preview-recover: 1 files of /home and the setup '
              f'record copied to {saved}; the disk\'s journal was not finished: it was read as it stands, without replay'
              and (saved / 'home/wayuser/notes.txt').read_bytes() == b'crashed', result.stdout + result.stderr)

        # A stop signal once the copy is being put in place: the copy is there, and its line says so.
        late = work / 'saved-late'
        marker = work / 'late.marker'
        code = ('import os, runpy, sys, time\nreal = os.rename\nmarker = sys.argv[1]\n'
                'def renamed(*a, **k):\n    real(*a, **k)\n    open(marker, "a").close()\n    time.sleep(1)\n'
                'os.rename = renamed\nsys.argv = sys.argv[2:]\nrunpy.run_path(sys.argv[0], run_name="__main__")\n')
        child = subprocess.Popen([sys.executable, '-c', code, str(marker), str(TOOL), 'save-home', str(output), str(late)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(1200):
            if marker.exists() or child.poll() is not None:
                break
            time.sleep(0.05)
        child.send_signal(15)
        said, errors = child.communicate(timeout=120)
        check('save-home says a stop signal that came once the copy was being put in place, and the copy stays',
              child.returncode == 0 and said.strip().endswith('; signal 15 came when the copy was being put in place')
              and (late / 'home/wayuser/notes.txt').read_bytes() == b'pristine', said + errors)

        # A partition table whose table lies past the end of the disk: one line, nothing copied.
        far = raw_of(pristine, work / 'far.raw')
        with far.open('r+b') as image:
            image.seek(512)
            header = bytearray(image.read(512))
            size, = struct.unpack_from('<I', header, 12)
            struct.pack_into('<Q', header, 72, 1 << 62)
            struct.pack_into('<I', header, 16, 0)
            struct.pack_into('<I', header, 16, zlib.crc32(bytes(header[:size])))
            image.seek(512)
            image.write(header)
        subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(far), str(work / 'far.qcow2')], check=True)
        far.unlink()
        saved = work / 'saved-far'
        result = tool('save-home', work / 'far.qcow2', saved)
        check('save-home refuses a partition table that lies past the disk, in one line',
              result.returncode == 1 and result.stderr.splitlines() == ['preview-recover: refused: broken.raw: invalid GPT table']
              and not saved.exists(), result.stdout + result.stderr)

        level3_guide_test(work, check)
    finally:
        shutil.rmtree(work)
    print('preview-recover test: ' + ('PASS' if not failures else f'FAIL ({len(failures)})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
