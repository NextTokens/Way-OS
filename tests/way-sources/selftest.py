#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host fixtures for the source verifier and notices builder."""
import base64
import hashlib
import contextlib
import gzip
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import sys
import time
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  select the pinned qemu-img before making a fixture


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load('check_sources', ROOT / 'tools/check-sources.py')
notices = load('make_notices', ROOT / 'tools/make-notices.py')
fetcher = load('fetch_sources', ROOT / 'tools/fetch-debian-sources.py')
bundler = load('bundle_sources', ROOT / 'tools/bundle-sources.py')
pinned_notices = load('pinned_notice_check', ROOT / 'tests/way-sources/pinned_notice_check.py')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tracked_paths(root):
    if (root / '.git').exists():
        return [entry.decode('utf-8') for entry in subprocess.check_output(
            ['git', 'ls-files', '-z'], cwd=root).split(b'\0') if entry]
    # Plain export only: generated Python cache files are not tracked content.
    return sorted(path.relative_to(root).as_posix() for path in root.rglob('*')
                  if path.is_file() and path.relative_to(root).parts[0] not in
                  ('local', '.git') and '__pycache__' not in path.relative_to(root).parts)


def tar(path, files, epoch=100, gzip=False, metadata=None, sorted_names=True):
    with tarfile.open(path, 'w:gz' if gzip else 'w', format=tarfile.USTAR_FORMAT) as archive:
        for key, value in (sorted(files.items()) if sorted_names else files.items()):
            info = tarfile.TarInfo(key)
            info.size = len(value)
            info.uid = 0 if metadata is None else metadata.get(key, {}).get('uid', 0)
            info.gid = 0
            info.mtime = epoch
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(value))


def fixture_image(folder, files, name='fixture.qcow2'):
    """A small GPT qcow2 with the same root and boot partition types as a preview."""
    root = folder / ('root-' + name)
    boot = folder / ('boot-' + name)
    root.mkdir()
    boot.mkdir()
    for key, data in files.items():
        relative = key.removeprefix('./')
        if relative.startswith('boot/'):
            target = boot / relative.removeprefix('boot/')
        else:
            target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    root_fs = folder / (name + '.root.ext4')
    boot_fs = folder / (name + '.boot.ext4')
    raw = folder / (name + '.raw')
    with root_fs.open('wb') as stream:
        stream.truncate(32 * 1024 * 1024)
    with boot_fs.open('wb') as stream:
        stream.truncate(8 * 1024 * 1024)
    for source, tree in ((root_fs, root), (boot_fs, boot)):
        subprocess.run(['mkfs.ext4', '-F', '-q', '-d', str(tree), str(source)],
                       check=True, capture_output=True)
    with raw.open('wb') as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(['sgdisk', '-o', '-n', '1:2048:67583',
                    '-t', '1:4f68bce3-e8cd-4db1-96e7-fbcaf984b709',
                    '-n', '2:67584:83967',
                    '-t', '2:bc13c2ff-59e6-4262-a352-b275fd6f7172', str(raw)],
                   check=True, capture_output=True)
    for source, offset in ((root_fs, '1'), (boot_fs, '33')):
        subprocess.run(['dd', 'if=' + str(source), 'of=' + str(raw), 'bs=1M',
                        'seek=' + offset, 'conv=notrunc', 'status=none'], check=True)
    image = folder / name
    subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
                    str(raw), str(image)], check=True, capture_output=True)
    return image


class SourceCases(unittest.TestCase):
    def setUp(self):
        if hasattr(check, 'private_directory'):
            check.private_directory(ROOT / 'local')
        self.temp = tempfile.TemporaryDirectory(prefix='way-sources-', dir=ROOT / 'local')
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def refuses(self, reason, call):
        with self.assertRaisesRegex(Exception, reason):
            call()

    def test_archive_header_read_is_bounded(self):
        header = tarfile.TarInfo('pax')
        header.type = tarfile.XHDTYPE
        header.size = 256 * 1024 * 1024
        compressed = self.root / 'header.tar.gz'
        with gzip.open(compressed, 'wb') as output:
            output.write(header.tobuf(format=tarfile.USTAR_FORMAT))
            for _ in range(256):
                output.write(b'\0' * (1024 * 1024))
        code = ("import importlib.util,pathlib,sys;"
                "s=importlib.util.spec_from_file_location('check','tools/check-sources.py');"
                "c=importlib.util.module_from_spec(s);s.loader.exec_module(c);"
                "\ntry:c.image_tar(pathlib.Path(sys.argv[1]))"
                "\nexcept c.Refusal as e:sys.exit(0 if 'tar read size' in str(e) else 2)"
                "\nsys.exit(3)")

        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            resource.setrlimit(resource.RLIMIT_AS, (128 * 1024 * 1024,) * 2)
        result = subprocess.run([sys.executable, '-B', '-c', code, str(compressed)],
                                cwd=ROOT, capture_output=True, timeout=30, preexec_fn=limits)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace')[-500:])

    def test_plain_header_read_is_bounded(self):
        header = tarfile.TarInfo('pax')
        header.type = tarfile.XHDTYPE
        header.size = 256 * 1024 * 1024
        plain = self.root / 'header.tar'
        plain.write_bytes(header.tobuf(format=tarfile.USTAR_FORMAT) + b'\0' * 1024)
        def read_plain():
            with check.tar_reader(plain) as archive:
                list(archive)
        self.refuses('tar read size', read_plain)

    def test_extension_header_chain_count(self):
        for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME,
                     tarfile.GNUTYPE_LONGLINK):
            with self.subTest(kind=kind):
                path = self.root / ('chain-' + kind.decode('ascii') + '.tar')
                payload = (b'11 x=abcde\n' if kind == tarfile.XHDTYPE
                           else b'foo\0')
                with path.open('wb') as output:
                    for _ in range(1200):
                        header = tarfile.TarInfo('extension')
                        header.type, header.size = kind, 1024
                        output.write(header.tobuf(format=tarfile.USTAR_FORMAT))
                        output.write(payload.ljust(1024, b'\0'))
                    output.write(tarfile.TarInfo('member').tobuf(
                        format=tarfile.USTAR_FORMAT))
                    output.write(b'\0' * 1024)
                def consume():
                    with check.tar_reader(path) as archive:
                        list(archive)
                self.refuses('tar extension bounds', consume)

    def test_extension_header_chain_bytes_under_memory_limit(self):
        path = self.root / 'large-chain.tar'
        with path.open('wb') as output:
            for _ in range(40):
                header = tarfile.TarInfo('extension')
                header.type, header.size = tarfile.XHDTYPE, 8 * 1024 * 1024
                output.write(header.tobuf(format=tarfile.USTAR_FORMAT))
                output.write(b'11 x=abcde\n')
                output.seek(header.size - 11, os.SEEK_CUR)
            output.write(tarfile.TarInfo('member').tobuf(
                format=tarfile.USTAR_FORMAT))
            output.write(b'\0' * 1024)
        code = ("import importlib.util,pathlib,sys;"
                "s=importlib.util.spec_from_file_location('check','tools/check-sources.py');"
                "c=importlib.util.module_from_spec(s);s.loader.exec_module(c);"
                "\ntry:\n with c.tar_reader(pathlib.Path(sys.argv[1])) as a:list(a)"
                "\nexcept c.Refusal as e:sys.exit(0 if 'tar extension bounds' in str(e) else 2)"
                "\nsys.exit(3)")
        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
        result = subprocess.run([sys.executable, '-B', '-c', code, str(path)],
                                cwd=ROOT, capture_output=True, timeout=60,
                                preexec_fn=limits)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace')[-500:])

    def test_extension_headers_do_not_accumulate(self):
        size = 1024 * 1024
        prefix = f'{size} x='.encode()
        payload = prefix + b'A' * (size - len(prefix) - 1) + b'\n'
        self.assertEqual(len(payload), size)

        def core_only():
            resource.setrlimit(resource.RLIMIT_CORE, (1, 1))

        code = ("import importlib.util,pathlib,sys;"
                "s=importlib.util.spec_from_file_location('check','tools/check-sources.py');"
                "c=importlib.util.module_from_spec(s);s.loader.exec_module(c);"
                "p=pathlib.Path(sys.argv[2]);"
                "\ntry:\n if sys.argv[1]=='root':c.image_tar(p)"
                "\n else:\n  with c.tar_reader(p,scratch_dir=p.parent) as a:"
                " assert sum(1 for _ in a)==int(sys.argv[3])"
                "\nexcept Exception as e:print(type(e).__name__,str(e));sys.exit(1)"
                "\nprint('accepted')")

        def limited():
            core_only()
            resource.setrlimit(resource.RLIMIT_AS, (96 * 1024 * 1024,) * 2)

        for count in (8, 120):
            plain = self.root / f'spread-{count}.tar'
            compressed = self.root / f'spread-{count}.tar.gz'
            with plain.open('wb') as raw, gzip.open(compressed, 'wb', compresslevel=1) as gz:
                for number in range(count):
                    header = tarfile.TarInfo('pax')
                    header.type, header.size = tarfile.XHDTYPE, size
                    member = tarfile.TarInfo(f'./f{number:04d}')
                    for block in (header.tobuf(format=tarfile.USTAR_FORMAT), payload,
                                  member.tobuf(format=tarfile.USTAR_FORMAT)):
                        raw.write(block)
                        gz.write(block)
                raw.write(b'\0' * 1024)
                gz.write(b'\0' * 1024)
            zstd = self.root / f'spread-{count}.tar.zst'
            with zstd.open('wb') as output:
                result = subprocess.run(['zstd', '-q', '-c', str(plain)], stdout=output,
                                        capture_output=False, timeout=30,
                                        preexec_fn=core_only, check=False)
                self.assertEqual(result.returncode, 0)
            for reader, path in (('plain', plain), ('zstd', zstd), ('root', compressed)):
                with self.subTest(reader=reader, count=count):
                    result = subprocess.run([sys.executable, '-B', '-c', code, reader,
                                             str(path), str(count)], cwd=ROOT,
                                            capture_output=True, timeout=60,
                                            preexec_fn=limited)
                    self.assertEqual(result.returncode, 0,
                                     (result.stdout + result.stderr).decode(errors='replace')[-500:])
                    self.assertIn(b'accepted', result.stdout)

    def test_global_headers_refused_by_each_reader(self):
        plain = self.root / 'global.tar'
        header = tarfile.TarInfo('global')
        header.type, header.size = tarfile.XGLTYPE, 11
        plain.write_bytes(header.tobuf(format=tarfile.USTAR_FORMAT) +
                          b'11 x=abcde\n' + b'\0' * 501 +
                          tarfile.TarInfo('./item').tobuf(format=tarfile.USTAR_FORMAT) +
                          b'\0' * 1024)
        compressed = self.root / 'global.tar.gz'
        compressed.write_bytes(gzip.compress(plain.read_bytes()))
        zstd = self.root / 'global.tar.zst'
        def core_only():
            resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        with zstd.open('wb') as output:
            result = subprocess.run(['zstd', '-q', '-c', str(plain)], stdout=output,
                                    timeout=30, preexec_fn=core_only, check=False)
            self.assertEqual(result.returncode, 0)
        for path in (plain, zstd):
            with self.subTest(path=path.suffix):
                def consume():
                    with check.tar_reader(path, scratch_dir=self.root) as archive:
                        sum(1 for _ in archive)
                self.refuses('tar global header', consume)
        self.refuses('tar global header', lambda: check.image_tar(compressed))

    def test_member_pax_header_is_dropped_after_application(self):
        path = self.root / 'member-pax.tar'
        header = tarfile.TarInfo('pax')
        header.type, header.size = tarfile.XHDTYPE, 16
        path.write_bytes(header.tobuf(format=tarfile.USTAR_FORMAT) +
                         b'16 path=renamed\n'.ljust(512, b'\0') +
                         tarfile.TarInfo('old').tobuf(format=tarfile.USTAR_FORMAT) +
                         b'\0' * 1024)
        with check.tar_reader(path) as archive:
            member = next(iter(archive))
            self.assertEqual(member.name, 'renamed')
            self.assertEqual(member.pax_headers, {})

    def test_pinned_kernel_global_comment_is_bounded(self):
        comment = b'52 comment=' + b'a' * 40 + b'\n'
        self.assertEqual(len(comment), 52)
        invalid = b'11 x=abcde\n'

        def archive(path, records):
            raw = bytearray()
            for record in records:
                header = tarfile.TarInfo('global')
                header.type, header.size = tarfile.XGLTYPE, len(record)
                raw.extend(header.tobuf(format=tarfile.USTAR_FORMAT))
                raw.extend(record.ljust(512, b'\0'))
            raw.extend(tarfile.TarInfo('member').tobuf(format=tarfile.USTAR_FORMAT))
            raw.extend(b'\0' * 1024)
            path.write_bytes(lzma.compress(raw))

        def consume(path):
            with check.compressed_tar(path, 'xz', 8192, 8192, 30,
                                      'pinned fixture bounds',
                                      tarinfo=check.PinnedKernelTarInfo) as members:
                return [member.name for member in members]

        allowed = self.root / 'pinned-comment.tar.xz'
        archive(allowed, [comment])
        self.assertEqual(consume(allowed), ['member'])
        for records in ([comment, comment], [invalid]):
            path = self.root / ('pinned-bad-' + str(len(records)) + '.tar.xz')
            archive(path, records)
            self.refuses('R6 pinned global header', lambda: consume(path))

    def test_sparse_member_rejected(self):
        sparse = tarfile.TarInfo('sparse')
        sparse.type = tarfile.GNUTYPE_SPARSE
        path = self.root / 'sparse.tar'
        path.write_bytes(sparse.tobuf(format=tarfile.GNU_FORMAT) + b'\0' * 1024)
        def read_sparse():
            with check.tar_reader(path) as archive:
                list(archive)
        self.refuses('tar sparse member', read_sparse)

    def test_default_scratch_from_clean_export(self):
        default = self.root / 'local/tmp'
        original = check.DEFAULT_SCRATCH
        try:
            check.DEFAULT_SCRATCH = default
            with check.scratch(default) as workspace:
                self.assertTrue(workspace.is_dir())
            for path in (default.parent, default):
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            linked = self.root / 'linked'
            linked.symlink_to(default.parent, target_is_directory=True)
            check.DEFAULT_SCRATCH = linked / 'tmp'
            self.refuses('scratch directory', lambda: check.scratch(check.DEFAULT_SCRATCH).__enter__())
        finally:
            check.DEFAULT_SCRATCH = original

    def test_default_pins_come_from_verifier_tree(self):
        other = self.root / 'other-cwd'
        planted = other / 'tools/instance/debian/archive-pins'
        planted.parent.mkdir(parents=True)
        planted.write_text('snapshot 20200101T000000Z\n')
        seen = []
        def fake(args):
            seen.append(args.pins)
            return 1, 2
        previous = Path.cwd()
        try:
            os.chdir(other)
            with mock.patch.object(check, 'verify', side_effect=fake), \
                    mock.patch.object(sys, 'argv', ['check', '--bundle', 'bundle',
                                                     '--root-tar', 'root', '--source-only']), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check.main(), 0)
        finally:
            os.chdir(previous)
        self.assertEqual(Path(seen[0]), ROOT / 'tools/instance/debian/archive-pins')

    def test_source_only_wording_names_unchecked_rules(self):
        output = io.StringIO()
        with mock.patch.object(check, 'verify', return_value=(1, 2)), \
                mock.patch.object(sys, 'argv', ['check', '--bundle', 'bundle',
                                                 '--root-tar', 'root', '--source-only']), \
                contextlib.redirect_stdout(output):
            self.assertEqual(check.main(), 0)
        self.assertIn('not checked', output.getvalue())
        self.assertIn('kernel, project and notices assets checked by digest only',
                      output.getvalue())

    def test_bundle_tool_versions_are_recorded(self):
        description = (ROOT / 'tests/way-sources/README.md').read_text()
        self.assertIn('Python 3.14.4', description)
        self.assertIn('zstd 1.5.7', description)

    def test_tracked_paths_without_git(self):
        export = self.root / 'plain-export'
        export.mkdir()
        (export / 'COPYING').write_text('terms\n')
        (export / 'local').mkdir()
        (export / 'local/generated').write_text('scratch\n')
        (export / '__pycache__').mkdir()
        (export / '__pycache__/generated.pyc').write_bytes(b'cache')
        self.assertEqual(tracked_paths(export), ['COPYING'])

    def test_r1_index_digest_and_main(self):
        index = self.root / 'source.xz'
        raw = b'Package: example\nVersion: 1\n\n'
        index.write_bytes(lzma.compress(raw))
        self.assertEqual(check.xz(index), raw)
        signature = ('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: Debian\n'
                     'SHA256:\n ' + sha(index.read_bytes()) + ' ' + str(index.stat().st_size) +
                     ' main/source/Sources.xz\n-----BEGIN PGP SIGNATURE-----\n').encode()
        self.assertEqual(check.inrelease(signature)['main/source/Sources.xz'],
                         (index.stat().st_size, sha(index.read_bytes())))
        index.write_bytes(index.read_bytes() + b'x')
        self.assertNotEqual(check.digest(index, check.MAX_INDEX),
                            check.inrelease(signature)['main/source/Sources.xz'])
        self.refuses('index', lambda: check.inrelease(signature.replace(b'Origin: Debian',
                                                                       b'Origin: Other')))
        self.refuses('name', lambda: check.name('non-free/source/Sources.xz/../index'))
        self.assertEqual(check.name('non-free/source/Sources.xz'),
                         'non-free/source/Sources.xz')
        pins = self.root / 'pins'
        pins.write_text('snapshot 20261118T000000Z\nindex debian/trixie 20261117T000000Z ' +
                        'a' * 64 + '\n')
        self.refuses('completeness', lambda: check.pins(pins))

    def test_r2_main_and_presence(self):
        source = {('example', '1'): {'Package': 'example', 'Version': '1'}}
        binaries = {('example', '1+b1', 'amd64'): {'Filename': 'pool/main/e/example.deb'}}
        status = (b'Package: example\nVersion: 1+b1\nArchitecture: amd64\n'
                  b'Status: install ok installed\nSource: example (1)\nSection: utils\n\n')
        installed, needed = check.closure(status, binaries, source)
        self.assertEqual((len(installed), set(needed)), (1, {('example', '1')}))
        self.refuses('R2 package section', lambda: check.closure(
            status.replace(b'Section: utils', b'Section: non-free-firmware/kernel'), binaries, source))
        self.refuses('R2 pinned main', lambda: check.closure(status, {}, source))

    def test_r3_source_mapping_and_closure(self):
        self.assertEqual(check.source_of({'Package': 'bash', 'Version': '5.2+b10'}), ('bash', '5.2'))
        self.assertEqual(check.source_of({'Package': 'cpp', 'Version': '4:14.2',
                                          'Source': 'gcc-defaults (1.220)'}),
                         ('gcc-defaults', '1.220'))
        record = {'Directory': 'pool/main/e/example', 'Checksums-Sha256':
                  sha(b'dsc') + ' 3 example_1.dsc\n' + sha(b'orig') + ' 4 example_1.orig.tar.xz'}
        self.assertEqual(len(check.source_files(record)), 2)
        self.refuses('descriptor', lambda: check.source_files({
            **record, 'Checksums-Sha256': sha(b'orig') + ' 4 example_1.orig.tar.xz'}))
        source = {('example', '1'): record, ('unicode-data', '2'): record,
                  ('rustc', '3'): record, ('edk2', '2025.02-8+deb13u1'): record}
        binary = {('example', '1+b1', 'amd64'): {'Filename': 'pool/main/e/example.deb'}}
        status = (b'Package: example\nVersion: 1+b1\nArchitecture: amd64\n'
                  b'Status: install ok installed\nSource: example (1)\n'
                  b'Built-Using: unicode-data (= 2)\n\n')
        companion = ('edk2', '2025.02-8+deb13u1')
        self.assertEqual(len(check.closure(status, binary, source, b'# tool rustc 3\n', True,
                                           companion=companion)[1]), 4)
        ovmf_status = status + (b'Package: ovmf\nVersion: 2025.02-8+deb13u1\n'
                                b'Architecture: all\nStatus: install ok installed\n'
                                b'Source: edk2 (2025.02-8+deb13u1)\n\n')
        ovmf_binary = {**binary, ('ovmf', '2025.02-8+deb13u1', 'all'):
                       {'Package': 'ovmf', 'Version': '2025.02-8+deb13u1',
                        'Filename': 'pool/main/e/edk2/ovmf.deb',
                        'Source': 'edk2 (2025.02-8+deb13u1)'}}
        self.assertIn(companion, check.closure(
            ovmf_status, ovmf_binary, source, b'# tool rustc 3\n', True)[1])
        for missing, guest, vars_present in ((('unicode-data', '2'), b'# tool rustc 3\n', True),
                                             (('rustc', '3'), b'# tool rustc 3\n', True),
                                             (('edk2', '2025.02-8+deb13u1'), b'# tool rustc 3\n', True)):
            self.refuses('R3 source stanza', lambda missing=missing, guest=guest,
                         vars_present=vars_present: check.closure(
                             status, binary, {k: v for k, v in source.items() if k != missing},
                             guest, vars_present, companion=companion))
        shard = self.root / 'shard.tar'
        tar(shard, {'pool/main/e/example/example_1.dsc': b'dsc'})
        self.assertNotIn('pool/main/e/example/example_1.orig.tar.xz', check.members(shard))
        tar(shard, {'pool/main/e/example/example_1.orig.tar.xz': b'bad'})
        self.assertNotEqual(check.members(shard)['pool/main/e/example/example_1.orig.tar.xz'][:2],
                            (4, sha(b'orig')))

    def test_r4_copyright_links_and_notices(self):
        selected = {'usr/share/doc/real/copyright': b'Licence /usr/share/common-licenses/GPL-3\n',
                    'usr/share/common-licenses/GPL-3': b'GPL text'}
        links = {'usr/share/doc/example': 'real',
                 'usr/share/common-licenses/GPL': 'GPL-3'}
        self.assertEqual(check.copyright_for('example', selected, links),
                         selected['usr/share/doc/real/copyright'])
        self.assertEqual(check.common_licences(selected, links)['GPL'], b'GPL text')
        self.refuses('R4 copyright path', lambda: check.copyright_for(
            'example', selected, {'usr/share/doc/example': '../../../etc/else'}))
        self.refuses('R4 common licence link', lambda: check.common_licences(
            selected, {'usr/share/common-licenses/GPL': 'missing'}))
        status = (b'Package: example\nVersion: 1\nArchitecture: amd64\n'
                  b'Status: install ok installed\n\n')
        root_tar = self.root / 'root.tar.gz'
        tar(root_tar, {'./var/lib/dpkg/status': status,
                       './usr/share/doc/example/copyright': b'Example licence',
                       './usr/share/common-licenses/GPL-3': b'GPL text'}, gzip=True)
        notice = self.root / 'notices.tar'
        self.assertEqual(notices.build(root_tar, notice, 100)[0], 1)
        self.assertEqual(check.members(notice, 100)['copyright/example'][:2],
                         (15, sha(b'Example licence')))
        project = self.root / 'project-notices.tar'
        tar(project, {'project/COPYING': b'copying', 'project/NOTICE': b'notice',
                      'project/docs/LICENSING.md': b'licensing',
                      'project/docs/TRADEMARKS.md': b'trademarks',
                      'project/LICENSES/preferred/GPL-3.0': b'licence'})
        with_project = self.root / 'with-project.tar'
        notices.build(root_tar, with_project, 100, project_archive=project)
        self.assertIn('project/COPYING', check.notice_bytes(with_project))
        tar(project, {'project/COPYING': b'copying', 'project/NOTICE': b'notice',
                      'project/docs/LICENSING.md': b'licensing',
                      'project/docs/TRADEMARKS.md': b'trademarks',
                      'project/unselected.bin': b'x' * (3 * 1024 * 1024)})
        self.assertIn('project/COPYING', notices.project_notices(project))
        tar(root_tar, {'./var/lib/dpkg/status': status}, gzip=True)
        self.refuses('R4 copyright absent', lambda: notices.build(
            root_tar, self.root / 'other-notices.tar', 100))
        row = ('kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\t'
               'copyright_path\tcopyright_sha256\ninstalled\texample\t1\texample\t1\t'
               '/usr/share/doc/example/copyright\t' + sha(b'Example licence') + '\n')
        image = {'usr/share/doc/example/copyright': b'Example licence'}
        packages = {'example': {'Package': 'example', 'Version': '1'}}
        needed = {('example', '1'): {'installed'}, ('rustc', '3'): {'guest-built'}}
        self.refuses('R4 notice index set', lambda: check.notice_index(
            row.encode(), packages, needed, image, {},
            {'extra-notices/rustc_3/copyright': b'Rust licence'}))

    def test_pinned_w22_notice_index_and_input_drift(self):
        self.assertEqual(pinned_notices.prove(), (812, 68))
        for key, changed in (('NAME', 'Renamed WayLinux'),
                             ('HOME_URL', 'https://example.invalid/waylinux'),
                             ('IMAGE_VERSION', '9.9.9')):
            values = pinned_notices.brand_values()
            values[key] = changed
            with mock.patch.object(pinned_notices.brand, 'conf', return_value=values):
                self.refuses('rebuild bundle and run --refresh', pinned_notices.prove)
        with mock.patch.object(pinned_notices.brand, 'copyright_text',
                               side_effect=lambda *_args: 'changed copyright'):
            self.refuses('rebuild bundle and run --refresh', pinned_notices.prove)
        tsv = (ROOT / pinned_notices.TSV).read_bytes()
        missing_rustc = b''.join(line for line in tsv.splitlines(keepends=True)
                                 if not line.startswith(b'source\t-\t-\trustc\t1.85.1+dfsg1-1+deb13u1\t'))
        self.assertNotEqual(missing_rustc, tsv)
        self.refuses('R4 notice index set', lambda: pinned_notices.prove(
            {pinned_notices.TSV: missing_rustc}))
        for rel, added in ((pinned_notices.PREVIEW, b'new-consent-package\n'),
                           (pinned_notices.OWN, b'new-project-package\n'),
                           (pinned_notices.ARCHIVE, b'# changed archive pin\n')):
            original = (ROOT / rel).read_bytes()
            self.refuses('W22 pinned input changed', lambda rel=rel, original=original, added=added:
                         pinned_notices.prove({rel: original + added}))

    def test_pinned_w22_edk2_companion_is_required_by_r4(self):
        edk2 = ('edk2', '2025.02-8+deb13u1')
        index = (ROOT / pinned_notices.INDEX).read_bytes()
        self.assertIn(b'companion\t-\t-\tedk2\t2025.02-8+deb13u1\t', index)
        tsv = (ROOT / pinned_notices.TSV).read_bytes()
        row = b'source\t-\t-\tedk2\t2025.02-8+deb13u1\textra-notices/edk2_2025.02-8+deb13u1/copyright\t'
        self.assertEqual(sum(line.startswith(row) for line in tsv.splitlines()), 1)
        # The tracked index without the edk2 row fails the verifier's own R4 set check.
        missing_edk2 = b''.join(line for line in tsv.splitlines(keepends=True)
                                if not line.startswith(row))
        self.assertNotEqual(missing_edk2, tsv)
        self.refuses('R4 notice index set', lambda: pinned_notices.prove(
            {pinned_notices.TSV: missing_edk2}))
        # The same index against a needed set that omits the companion fails R4 as well.
        captured = {}
        real = check.notice_index

        def capture(*args):
            captured['args'] = args
            return real(*args)

        with mock.patch.object(pinned_notices.check, 'notice_index', side_effect=capture):
            self.assertEqual(pinned_notices.prove(), (812, 68))
        data, installed, needed, selected, links, notice_data = captured['args']
        self.assertEqual(needed[edk2], {'companion'})
        without = {pair: reasons for pair, reasons in needed.items() if pair != edk2}
        self.refuses('R4 source notice index', lambda: check.notice_index(
            data, installed, without, selected, links, notice_data))
        self.refuses('R4 notice index set', lambda: check.notice_index(
            missing_edk2, installed, without | {edk2: {'companion'}}, selected, links,
            notice_data))
        # A source index fixture without the companion rows is a changed pinned input.
        no_companion = b''.join(line for line in index.splitlines(keepends=True)
                                if not line.startswith(b'companion\t'))
        self.assertNotEqual(no_companion, index)
        self.refuses('W22 pinned input changed', lambda: pinned_notices.prove(
            {pinned_notices.INDEX: no_companion}))

    def test_w22_previous_index_bootstrap_is_narrow(self):
        header = ('kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\t'
                  'copyright_path\tcopyright_sha256\n')
        installed = ('installed\texample\t1\texample\t1\t/usr/share/doc/example/copyright\t' +
                     sha(b'Example licence') + '\n')
        companion = ('source\t-\t-\tedk2\t2\textra-notices/edk2_2/copyright\t' +
                     sha(b'edk2 licence') + '\n')
        old = (header + installed).encode()
        new = (header + installed + companion).encode()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(pinned_notices.previous_index(old, old, old, new),
                             ([companion.rstrip('\n')], []))
        self.assertEqual(output.getvalue(), 'W22 bootstrap: source row added: edk2\t2\n')
        for image, bundled in ((None, old), (old, None), (None, None)):
            self.refuses('W22 bootstrap previous index absent',
                         lambda image=image, bundled=bundled:
                         pinned_notices.previous_index(image, bundled, old, new))
        for image, bundled, tracked in ((new, old, old), (old, new, old), (old, old, new),
                                        (old + b'x', old, old), (old, old + b'x', old)):
            self.refuses('W22 bootstrap previous index differs from the tracked index',
                         lambda image=image, bundled=bundled, tracked=tracked:
                         pinned_notices.previous_index(image, bundled, tracked, new))
        self.refuses('W22 bootstrap not needed', lambda: pinned_notices.previous_index(
            new, new, new, new))
        changed = (header + installed.replace('\t1\texample\t1\t', '\t2\texample\t2\t') +
                   companion).encode()
        self.refuses('W22 bootstrap installed rows changed', lambda: pinned_notices.previous_index(
            old, old, old, changed))
        self.refuses('W22 bootstrap installed rows changed', lambda: pinned_notices.previous_index(
            old, old, old, (header + companion).encode()))
        reordered = (header + companion + installed).encode()
        self.refuses('W22 bootstrap not needed', lambda: pinned_notices.previous_index(
            reordered, reordered, reordered, new))
        self.refuses('W22 bootstrap previous index format', lambda: pinned_notices.previous_index(
            b'not a header\n', b'not a header\n', b'not a header\n', new))

    def test_pinned_w22_canonical_fixture_rules(self):
        data = (ROOT / pinned_notices.NOTICES).read_bytes()
        raw, members = pinned_notices.fixture_members(data)
        self.assertEqual(sha(raw), pinned_notices.pins()[pinned_notices.NOTICES])
        self.assertEqual(pinned_notices.canonical_tar(members), raw)
        self.assertEqual(pinned_notices.fixture_bytes(members), data)
        tracked = (ROOT / pinned_notices.TSV).read_bytes()
        self.assertEqual(members['project/THIRD-PARTY-NOTICES.tsv'], tracked)

        def with_pin(changed):
            fixture = pinned_notices.fixture_bytes(changed)
            values = dict(pinned_notices.pins())
            values[pinned_notices.NOTICES] = sha(pinned_notices.canonical_tar(changed))
            return fixture, mock.patch.object(pinned_notices, 'pins', return_value=values)

        # Control: a re-pinned copy of the same members passes.
        fixture, pinned = with_pin(dict(members))
        with pinned:
            self.assertEqual(pinned_notices.prove({pinned_notices.NOTICES: fixture}), (812, 68))
        # The bundled copy of the index must be the tracked 68-row index, even when re-pinned.
        previous = b''.join(line for line in tracked.splitlines(keepends=True)
                            if not line.startswith(b'source\t-\t-\tedk2\t'))
        self.assertNotEqual(previous, tracked)
        changed = dict(members)
        changed['project/THIRD-PARTY-NOTICES.tsv'] = previous
        fixture, pinned = with_pin(changed)
        with pinned:
            self.refuses('W22 pinned bundled index differs', lambda:
                         pinned_notices.prove({pinned_notices.NOTICES: fixture}))
        # Re-pinned member sets other than the reviewed one refuse: an unknown member in any
        # namespace (project/ and common-licenses/ included), a missing one, or an empty one.
        for added in ('unexpected/file', 'copyright/not-installed', 'project/unexpected',
                      'project/LICENSES/other/Unknown', 'project/docs/OTHER.md',
                      'common-licenses/Unknown', 'common-licenses/GPL-3.0'):
            self.assertNotIn(added, members)
            changed = dict(members)
            changed[added] = b'x\n'
            fixture, pinned = with_pin(changed)
            with pinned:
                self.refuses('W22 pinned notice member set', lambda fixture=fixture:
                             pinned_notices.prove({pinned_notices.NOTICES: fixture}))
        for removed in ('project/THIRD-PARTY-NOTICES.tsv', 'project/NOTICE',
                        'project/LICENSES/preferred/GPL-2.0', 'common-licenses/GPL-3'):
            changed = dict(members)
            del changed[removed]
            fixture, pinned = with_pin(changed)
            with pinned:
                self.refuses('W22 pinned notice member set', lambda fixture=fixture:
                             pinned_notices.prove({pinned_notices.NOTICES: fixture}))
        for emptied in ('project/NOTICE', 'common-licenses/MPL-2.0'):
            changed = dict(members)
            changed[emptied] = b''
            fixture, pinned = with_pin(changed)
            with pinned:
                self.refuses('W22 pinned notice member set', lambda fixture=fixture:
                             pinned_notices.prove({pinned_notices.NOTICES: fixture}))
        # A valid xz of the same canonical tar in another framing is not the fixture, though
        # its inner tar still matches the unchanged pin.
        for alternate in (lzma.compress(raw, format=lzma.FORMAT_XZ, preset=6),
                          lzma.compress(raw, format=lzma.FORMAT_XZ, check=lzma.CHECK_SHA256,
                                        preset=9 | lzma.PRESET_EXTREME)):
            self.assertNotEqual(alternate, data)
            self.assertEqual(lzma.decompress(alternate), raw)
            self.refuses('W22 notice fixture framing not canonical',
                         lambda alternate=alternate:
                         pinned_notices.prove({pinned_notices.NOTICES: alternate}))
        # Only the canonical serialization is a fixture.

        def framed(tar_bytes):
            return lzma.compress(tar_bytes, format=lzma.FORMAT_XZ)

        def serialized(entries, **fields):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w', format=tarfile.GNU_FORMAT) as archive:
                for key, value in entries:
                    info = tarfile.TarInfo(key)
                    info.size, info.mode = len(value), 0o644
                    for field, setting in fields.items():
                        setattr(info, field, setting)
                    archive.addfile(info, io.BytesIO(value))
            return buffer.getvalue()

        small = {'copyright/a': b'a', 'copyright/b': b'b'}
        self.assertEqual(pinned_notices.fixture_members(
            pinned_notices.fixture_bytes(small))[1], small)
        self.assertEqual(serialized(sorted(small.items())), pinned_notices.canonical_tar(small))
        for bad, reason in (
                (framed(serialized(sorted(small.items()), mtime=1)), 'W22 notice fixture member'),
                (framed(serialized(sorted(small.items()), uname='user')), 'W22 notice fixture member'),
                (framed(serialized(sorted(small.items()), mode=0o755)), 'W22 notice fixture member'),
                (framed(serialized(sorted(small.items(), reverse=True))), 'W22 notice fixture member'),
                (framed(serialized(sorted(small.items())) + b'\0' * 10240), 'W22 notice fixture not canonical'),
                (pinned_notices.fixture_bytes(small) + b'x', 'W22 notice fixture encoding'),
                (pinned_notices.fixture_bytes(small)[:-8], 'W22 notice fixture encoding'),
                (pinned_notices.canonical_tar(small), 'W22 notice fixture encoding')):
            self.refuses(reason, lambda bad=bad: pinned_notices.fixture_members(bad))

    def test_w22_canonical_fixture_from_signed_bundles(self):
        # The signing tool keeps test keys only under local/tmp of a checkout.
        with tempfile.TemporaryDirectory(prefix='w22-canonical-', dir=ROOT / 'local/tmp') as name:
            self.canonical_fixture_from_signed_bundles(Path(name))

    def canonical_fixture_from_signed_bundles(self, root):
        keys = root / 'keys'
        keys.mkdir()
        for label in ('known', 'unknown'):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C',
                            'w22-canonical-test', '-f', str(keys / label)],
                           check=True, capture_output=True)
        signers = root / 'signers'
        signers.write_text('way-preview ' + (keys / 'known.pub').read_text())
        environment = {**os.environ, 'TMPDIR': str(root), 'WL_PREVIEW_TEST_KEYDIR': str(keys)}
        snapshot, pin_entries = check.pins(ROOT / pinned_notices.ARCHIVE)
        header = ('kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\t'
                  'copyright_path\tcopyright_sha256\n')
        licence, edk2_licence, gpl = b'Example licence\n', b'edk2 licence\n', b'GPL text\n'
        previous = (header + 'installed\texample\t1\texample\t1\t'
                    '/usr/share/doc/example/copyright\t' + sha(licence) + '\n').encode()
        computed = previous + ('source\t-\t-\tedk2\t2\textra-notices/edk2_2/copyright\t' +
                               sha(edk2_licence) + '\n').encode()
        index = ('kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\tshard\tpath\tbytes\tsha256\n'
                 'installed\texample\t1\texample\t1\tsources-debian-part001.tar\t'
                 'pool/main/e/example/example_1.dsc\t3\t' + sha(b'dsc') + '\n'
                 'companion\t-\t-\tedk2\t2\tsources-debian-part001.tar\t'
                 'pool/main/e/edk2/edk2_2.dsc\t3\t' + sha(b'dsc') + '\n').encode()
        status = (b'Package: example\nVersion: 1\nArchitecture: amd64\n'
                  b'Status: install ok installed\n\n')
        project_files = {'project/COPYING': b'copying\n', 'project/NOTICE': b'notice\n',
                         'project/docs/LICENSING.md': b'licensing\n',
                         'project/docs/TRADEMARKS.md': b'trademarks\n',
                         'project/LICENSES/GPL-3.0': b'licence\n',
                         'project/tools/other.py': b'not a notice\n'}

        def members_for(shipped):
            return {'copyright/example': licence, 'common-licenses/GPL-3': gpl,
                    'extra-notices/edk2_2/copyright': edk2_licence,
                    'project/THIRD-PARTY-NOTICES.tsv': shipped,
                    **{key: value for key, value in project_files.items()
                       if key != 'project/tools/other.py'}}

        def make_bundle(label, epoch, shipped, key='known', mutate=None, member_epoch=None,
                        project_index=None):
            folder = root / label
            folder.mkdir()
            tar(folder / 'root.tar.gz', {'./var/lib/dpkg/status': status,
                                         './usr/share/doc/example/copyright': licence,
                                         './usr/share/common-licenses/GPL-3': gpl,
                                         './usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv': shipped},
                gzip=True)
            bundle = folder / 'bundle'
            bundle.mkdir()
            (bundle / 'SOURCES-INDEX.tsv').write_bytes(index)
            tar(folder / 'project.tar', {**project_files,
                                         'project/image/debian/THIRD-PARTY-NOTICES.tsv':
                                         shipped if project_index is None else project_index},
                epoch=epoch)
            bundler.compress_tar(folder / 'project.tar', bundle / 'sources-project.tar.zst')
            members = members_for(shipped)
            if mutate:
                mutate(members)
            tar(folder / 'notices.tar', members, epoch=member_epoch or epoch)
            bundler.compress_tar(folder / 'notices.tar', bundle / 'notices.tar.zst')
            for empty in ('sources-debian-part001.tar', 'sources-kernel.tar'):
                (bundle / empty).write_bytes(b'')
            lines = ['WAYSOURCES01', f'epoch {epoch}', f'archive_snapshot {snapshot}',
                     'image_manifest_sha256 ' + '0' * 64, 'outer_commit ' + '0' * 40,
                     'project sources-project.tar.zst', 'notices notices.tar.zst',
                     'kernel_tarball_sha256 ' + '0' * 64, 'series_tree ' + '0' * 40]
            lines += sorted('inrelease-' + name.replace('/', '-') + ' ' + proof[1]
                            for name, proof in pin_entries.items())
            for asset in sorted(('SOURCES-INDEX.tsv', 'notices.tar.zst', 'sources-project.tar.zst',
                                 'sources-debian-part001.tar', 'sources-kernel.tar')):
                data = (bundle / asset).read_bytes()
                lines.append(f'asset {asset} {len(data)} {sha(data)}')
            (bundle / 'SOURCES-MANIFEST').write_text('\n'.join(lines) + '\n')
            result = subprocess.run(['sh', str(ROOT / 'tools/preview/sign'),
                                     str(bundle / 'SOURCES-MANIFEST'), str(keys / key)],
                                    capture_output=True, env=environment, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            return bundle, folder / 'root.tar.gz'

        fixture = root / 'fixture'
        for rel, data in ((pinned_notices.TSV, previous), (pinned_notices.PREVIEW, b'example\n'),
                          (pinned_notices.OWN, b''),
                          (pinned_notices.ARCHIVE, (ROOT / pinned_notices.ARCHIVE).read_bytes()),
                          (pinned_notices.BOOT_PACKAGES, b'# boot\n'),
                          (pinned_notices.PIN_FILE, b'{}\n'),
                          # The fixture before the companion row: the 67-row state.
                          (pinned_notices.NOTICES, pinned_notices.fixture_bytes(members_for(previous)))):
            (fixture / rel).parent.mkdir(parents=True, exist_ok=True)
            (fixture / rel).write_bytes(data)

        def snapshot_files():
            return {path.relative_to(fixture).as_posix(): path.read_bytes()
                    for path in fixture.rglob('*') if path.is_file()}

        def run(made, bootstrap=False, dry_run=False, read_guard=False,
                common=('GPL-3',), project=tuple(key.removeprefix('project/')
                                                  for key in members_for(b'')
                                                  if key.startswith('project/'))):
            bundle, root_tar = made
            guard = (mock.patch.object(pinned_notices.check, 'manifest',
                                       side_effect=AssertionError('read before signature'))
                     if read_guard else contextlib.nullcontext())
            with mock.patch.object(pinned_notices, 'ROOT', fixture), \
                    mock.patch.object(pinned_notices, 'COMMON_LICENCES', common), \
                    mock.patch.object(pinned_notices, 'PROJECT_MEMBERS', project), \
                    mock.patch.object(pinned_notices, 'brand_notices'), \
                    mock.patch.object(pinned_notices.check, 'image_records'), guard, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                pinned_notices.refresh(bundle, root_tar, signers, dry_run=dry_run,
                                       **({'bootstrap': True} if bootstrap else {}))
            return output.getvalue()

        def refused_without_write(reason, made, **options):
            before = snapshot_files()
            self.refuses(reason, lambda: run(made, **options))
            self.assertEqual(snapshot_files(), before)

        old_bundle = make_bundle('b0', 100, previous)
        initial = snapshot_files()[pinned_notices.NOTICES]
        # The default refresh is strict: an image that ships the previous index refuses.
        refused_without_write('W22 refresh image and bundle notice index differ', old_bundle)
        # The bootstrap also needs the signed project archive to hold the tracked index.
        refused_without_write('W22 bootstrap previous index differs',
                              make_bundle('b0p', 100, previous, project_index=computed),
                              bootstrap=True)
        output = run(old_bundle, bootstrap=True)
        self.assertIn('source row added: edk2\t2', output)
        written = snapshot_files()
        self.assertEqual(written[pinned_notices.TSV], computed)
        self.assertNotEqual(written[pinned_notices.NOTICES], initial)  # 67 -> 68: changes once
        canonical, members = pinned_notices.fixture_members(written[pinned_notices.NOTICES])
        self.assertEqual(members, members_for(computed))
        self.assertEqual(json.loads(written[pinned_notices.PIN_FILE])[pinned_notices.NOTICES],
                         sha(canonical))
        # Two valid signed bundles of a rebuilt image, same members, different epochs: the
        # signed notices assets differ, the canonical fixture does not, and nothing changes.
        first, second = make_bundle('b1', 100, computed), make_bundle('b2', 200, computed)
        self.assertNotEqual((first[0] / 'notices.tar.zst').read_bytes(),
                            (second[0] / 'notices.tar.zst').read_bytes())
        for made in (first, second, first):
            for dry_run in (True, False):
                self.assertIn('W22 fixtures unchanged', run(made, dry_run=dry_run))
                self.assertEqual(snapshot_files(), written)
        refused_without_write('W22 bootstrap not needed', first, bootstrap=True)
        refused_without_write('W22 refresh image and bundle notice index differ', old_bundle)
        refused_without_write('W22 bootstrap previous index differs', old_bundle, bootstrap=True)
        # Member times must be the signed epoch.
        refused_without_write('R7 tar metadata', make_bundle('b3', 100, computed, member_epoch=99))
        # Missing, extra and altered members refuse, each in a validly signed bundle.

        def drop(members):
            del members['common-licenses/GPL-3']

        def add(members):
            members['project/unexpected'] = b'unexpected\n'

        def alter_project(members):
            members['project/COPYING'] = b'changed\n'

        def alter_copy(members):
            members['project/THIRD-PARTY-NOTICES.tsv'] = previous

        def empty_extra(members):
            members['extra-notices/edk2_2/copyright'] = b''

        for label, mutate, reason in (('b4', drop, 'W22 refresh notice member set'),
                                      ('b5', add, 'W22 refresh notice member set'),
                                      ('b6', alter_project, 'notice member differs: project/COPYING'),
                                      ('b7', alter_copy, 'notice member differs: project/THIRD-PARTY-NOTICES.tsv'),
                                      ('b8', empty_extra, 'W22 refresh extra notice empty')):
            refused_without_write(reason, make_bundle(label, 100, computed, mutate=mutate))
        # The signed project archive's tracked index must be the image's index too.
        refused_without_write('W22 refresh image and bundle notice index differ',
                              make_bundle('b11', 100, computed, project_index=previous))
        # The manifest parsed must be the one whose signature was checked.
        swapped = make_bundle('b10', 100, computed)
        real_signed = pinned_notices.signed_bundle

        def then_swap(bundle, signers_file):
            real_signed(bundle, signers_file)
            manifest = bundle / 'SOURCES-MANIFEST'
            manifest.write_text(manifest.read_text().replace('epoch 100', 'epoch 101'))

        with mock.patch.object(pinned_notices, 'signed_bundle', side_effect=then_swap):
            refused_without_write('R7 signed source manifest', swapped)
        # An invalid signature refuses before any fixture or manifest read.
        refused_without_write('W22 refresh signed bundle refused',
                              make_bundle('b9', 100, computed, key='unknown'), read_guard=True)
        # A validated bundle whose members are not the reviewed list refuses, without writes.
        refused_without_write('notice members are not the reviewed list', first,
                              common=('GPL-3', 'GPL-2'))
        refused_without_write('notice members are not the reviewed list', first, common=())
        refused_without_write('notice members are not the reviewed list', first,
                              project=('COPYING', 'NOTICE', 'THIRD-PARTY-NOTICES.tsv'))
        # Another xz framing of the same canonical tar is not kept: the refresh reports the
        # change and writes the exact fixture bytes, which are then stable.
        other_framing = lzma.compress(canonical, format=lzma.FORMAT_XZ, preset=1)
        self.assertNotEqual(other_framing, written[pinned_notices.NOTICES])
        (fixture / pinned_notices.NOTICES).write_bytes(other_framing)
        self.assertNotIn('W22 fixtures unchanged', run(second, dry_run=True))
        self.assertEqual((fixture / pinned_notices.NOTICES).read_bytes(), other_framing)
        self.assertNotIn('W22 fixtures unchanged', run(second))
        self.assertEqual(snapshot_files(), written)
        self.assertIn('W22 fixtures unchanged', run(first))
        lone = subprocess.run([sys.executable, '-I', '-B',
                               str(ROOT / 'tests/way-sources/pinned_notice_check.py'),
                               '--bootstrap-previous-index'], capture_output=True, timeout=60)
        self.assertNotEqual(lone.returncode, 0)
        self.assertIn(b'--bootstrap-previous-index requires --refresh', lone.stderr)

    def test_w22_refresh_requires_signature_before_fixture_reads(self):
        with tempfile.TemporaryDirectory(prefix='w22-refresh-', dir=ROOT / 'local/tmp') as name:
            root = Path(name)
            bundle = root / 'bundle'
            bundle.mkdir()
            index = b'fixture source index\n'
            notice = b'original rustc notice\n'
            (bundle / 'SOURCES-INDEX.tsv').write_bytes(index)
            (bundle / 'notices.tar.zst').write_bytes(notice)
            manifest = bundle / 'SOURCES-MANIFEST'
            zero64, zero40 = '0' * 64, '0' * 40

            def manifest_text(member):
                lines = ['WAYSOURCES01', 'epoch 100',
                         'archive_snapshot 20261118T000000Z',
                         'image_manifest_sha256 ' + zero64,
                         'outer_commit ' + zero40,
                         'project sources-project.tar.zst', 'notices notices.tar.zst',
                         'kernel_tarball_sha256 ' + zero64, 'series_tree ' + zero40,
                         'inrelease-debian-security-trixie-security ' + zero64,
                         'inrelease-debian-trixie ' + zero64,
                         'inrelease-debian-trixie-updates ' + zero64,
                         f'asset SOURCES-INDEX.tsv {len(index)} {sha(index)}',
                         f'asset notices.tar.zst {len(member)} {sha(member)}',
                         f'asset sources-debian-part001.tar 0 {sha(b"")}',
                         f'asset sources-kernel.tar 0 {sha(b"")}',
                         f'asset sources-project.tar.zst 0 {sha(b"")}']
                return '\n'.join(lines) + '\n'

            manifest.write_text(manifest_text(notice))
            missing_signers = subprocess.run(
                [sys.executable, '-I', '-B',
                 str(ROOT / 'tests/way-sources/pinned_notice_check.py'),
                 '--refresh', str(bundle), str(root / 'unused-root.tar.gz')],
                capture_output=True, timeout=30)
            self.assertNotEqual(missing_signers.returncode, 0)
            self.assertIn(b'SIGNERS', missing_signers.stderr)
            for label in ('known', 'unknown'):
                subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '',
                                '-C', 'w22-refresh-test', '-f', str(root / label)],
                               check=True, capture_output=True)
            signers = root / 'signers'
            signers.write_text('way-preview ' + (root / 'known.pub').read_text())
            environment = {**os.environ, 'TMPDIR': str(root),
                           'WL_PREVIEW_TEST_KEYDIR': str(root)}

            def sign(key):
                result = subprocess.run(['sh', str(ROOT / 'tools/preview/sign'),
                                         str(manifest), str(root / key)],
                                        capture_output=True, env=environment, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr.decode())

            sign('known')
            pinned_notices.signed_bundle(bundle, signers)
            good_signature = (bundle / 'SOURCES-MANIFEST.sig').read_bytes()
            fixture = root / 'fixture'
            fixture.mkdir()
            marker = fixture / 'unchanged'
            marker.write_bytes(b'unchanged\n')

            def refused_without_write():
                with mock.patch.object(pinned_notices, 'ROOT', fixture), \
                        mock.patch.object(pinned_notices.check, 'manifest',
                                          side_effect=AssertionError('fixture read before signature')):
                    self.refuses('W22 refresh signed bundle refused', lambda:
                                 pinned_notices.refresh(bundle, root / 'unused-root.tar.gz', signers))
                self.assertEqual(list(fixture.iterdir()), [marker])
                self.assertEqual(marker.read_bytes(), b'unchanged\n')

            (bundle / 'SOURCES-MANIFEST.sig').unlink()
            refused_without_write()
            sign('unknown')
            refused_without_write()
            (bundle / 'SOURCES-MANIFEST.sig').write_bytes(good_signature)
            forged = b'FORGED rustc notice\n'
            (bundle / 'notices.tar.zst').write_bytes(forged)
            manifest.write_text(manifest_text(forged))
            refused_without_write()

    def test_r4_debian_common_licence_prose_aliases(self):
        common = {'GPL-2': b'GPL 2', 'GPL-3': b'GPL 3', 'GFDL-1.3': b'GFDL 1.3'}
        self.assertEqual(check.referenced_common_licence(b'GPL-2.0.', common), 'GPL-2')
        self.assertEqual(check.referenced_common_licence(b'GPL-3.0.', common), 'GPL-3')
        gzip_notice = b'GNU Free Documentation License, Version 1.3; GFDL-3'
        self.assertEqual(check.referenced_common_licence(
            b'GFDL-3', common, 'gzip', gzip_notice), 'GFDL-1.3')
        self.refuses('R4 referenced licence', lambda: check.referenced_common_licence(
            b'GFDL-3', common, 'gzip', b'GFDL-3'))
        self.refuses('R4 referenced licence', lambda: check.referenced_common_licence(
            b'GPL-4.0', common))

    def test_r5_project_rules(self):
        project = self.root / 'project.tar'
        tar(project, {'project/COPYING': b'terms',
                      'project/tools/publish-check.sh':
                          b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n',
                      'project/tools/new.py': b'print(1)\n'})
        self.refuses('R5 licence lines', lambda: check.project_archive(project, 100))
        tar(project, {'project/COPYING': b'terms',
                      'project/tools/publish-check.sh':
                          b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n',
                      'project/brand/brand.conf':
                          b'# SPDX-License-Identifier: LicenseRef-waylinux-brand-proposed\n'})
        self.refuses('R5 release licence', lambda: check.project_archive(project, 100, True))

    def test_r5_admits_what_the_publish_check_admits(self):
        """R5 judges an export's files with the publish module's own path_findings: the address
        of a closing Signed-off-by trailer of a patch mail under kernel/series/ is admitted, as
        the publish check admits it; the same address in the message body, on the author's From:
        line, on a reviewer's trailer, or in a patch at another path is an R5 finding."""
        address = 'r5-fixture' + '@' + 'fixture-mail.org'  # built here: no address in this file

        def mail(author=b'Way Fixture <nobody' + b'@' + b'example.invalid>', body=b'',
                 trailers=b''):
            sign = b'Signed-off-by: A Fixture <' + address.encode() + b'>'
            return (b'From ' + b'0' * 40 + b' Mon Sep 17 00:00:00 2001\n'
                    b'From: ' + author + b'\n'
                    b'Date: Thu, 1 Jan 2026 00:00:00 +0000\n'
                    b'Subject: [PATCH] fixture\n\n'
                    b'A change.' + body + b'\n\n' + trailers + sign + b'\n'
                    b'---\n f | 2 +-\n 1 file changed, 1 insertion(+), 1 deletion(-)\n\n'
                    b'diff --git a/f b/f\nindex 1111111..2222222 100644\n--- a/f\n+++ b/f\n'
                    b'@@ -1 +1 @@\n-a\n+b\n-- \n2.53.0\n\n')

        def export(files):
            project = self.root / 'project.tar'
            members = {'project/COPYING': b'terms',
                       'project/LICENSES/preferred/GPL-3.0':
                           (ROOT / 'LICENSES/preferred/GPL-3.0').read_bytes(),
                       'project/tools/publish-check.sh':
                           b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n'}
            members.update({'project/' + key: data for key, data in files.items()})
            tar(project, members)
            return project

        series = 'kernel/series/0001-fixture.patch'
        check.project_archive(export({series: mail()}), 100)
        named = b'A Fixture <' + address.encode() + b'>'
        for files in ({series: mail(author=named)},
                      {series: mail(trailers=b'Reviewed-by: ' + named + b'\n')},
                      {series: mail(body=b' Mail ' + address.encode() + b' about it.')},
                      {'tools/fixture.patch': mail()}):
            self.refuses('R5 publish finding', lambda: check.project_archive(export(files), 100))

    def test_r5_incompatible_project_include(self):
        repo = self.root / 'repo'
        (repo / 'tools').mkdir(parents=True)
        for relative in ('preferred/GPL-2.0', 'other/Apache-2.0'):
            target = repo / 'LICENSES' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / 'LICENSES' / relative).read_bytes())
        (repo / 'tools/apache.h').write_text('// SPDX-License-Identifier: Apache-2.0\n')
        main = repo / 'tools/main.c'
        main.write_text('// SPDX-License-Identifier: GPL-2.0-only\nint main(void) { return 0; }\n')

        def run(command):
            def limit_core():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            return subprocess.run(command, cwd=repo, capture_output=True, check=False,
                                  timeout=30, preexec_fn=limit_core).returncode

        self.assertEqual(run(['git', 'init', '-q']), 0)
        self.assertEqual(run(['git', 'add', '--all']), 0)
        checker = ['python3', '-B', str(ROOT / 'tests/way-tools/spdx_check.py'),
                   '--repo', str(repo), '--no-exceptions']
        self.assertEqual(run(checker), 0)
        main.write_text('// SPDX-License-Identifier: GPL-2.0-only\n#include "apache.h"\n')
        self.assertEqual(run(['git', 'add', '--all']), 0)
        self.assertEqual(run(checker), 1)

    def test_r6_kernel_inputs(self):
        shard = self.root / 'kernel.tar'
        tar(shard, {'kernel/linux.tar.xz': b'kernel', 'kernel/.config': b'CONFIG_TEST=y',
                    'kernel/series/0001.patch': b'patch'})
        members = check.members(shard, 100)
        self.assertEqual(members['kernel/linux.tar.xz'][1], sha(b'kernel'))
        self.assertNotEqual(members['kernel/linux.tar.xz'][1], sha(b'changed'))
        self.assertNotIn('kernel/series/0002.patch', members)
        self.assertNotIn('kernel/.config', check.members(self._tar({'kernel/linux.tar.xz': b'kernel'})))
        anchors = {'project/kernel/base.env':
                   ('WL_KERNEL_SHA256="' + sha(b'kernel') + '"\n').encode(),
                   'project/kernel/series.tree': b'a' * 40 + b'\n'}
        project = {key: (len(data), sha(data)) for key, data in anchors.items()}
        for number in range(54):
            project[f'project/kernel/series/{number:04d}.patch'] = (1, sha(b'p'))
        proofs = {key.removeprefix('project/'): value for key, value in project.items()}
        proofs['kernel/linux.tar.xz'] = (6, sha(b'kernel'))
        proofs['kernel/.config'] = (3, sha(b'cfg'))
        fields = {'kernel_tarball_sha256': sha(b'kernel'), 'series_tree': 'a' * 40}
        selected = {'boot/config-test': b'cfg'}
        check.kernel_inputs(project, anchors, proofs, fields, selected, sha(b'kernel'))
        commented = {**anchors, 'project/kernel/base.env':
                     b'# WL_KERNEL_SHA256="' + sha(b'kernel').encode() + b'"\n'}
        commented_proof = (len(commented['project/kernel/base.env']),
                           sha(commented['project/kernel/base.env']))
        self.refuses('R6 kernel pin', lambda: check.kernel_inputs(
            {**project, 'project/kernel/base.env': commented_proof}, commented,
            {**proofs, 'kernel/base.env': commented_proof}, fields, selected, sha(b'kernel')))
        self.refuses('R6 kernel series set', lambda: check.kernel_inputs(
            {k: v for k, v in project.items() if not k.endswith('0053.patch')},
            anchors, proofs, fields, selected, sha(b'kernel')))
        self.refuses('R6 kernel tarball', lambda: check.kernel_inputs(
            project, anchors, {**proofs, 'kernel/linux.tar.xz': (6, sha(b'other!'))},
            fields, selected, sha(b'kernel')))
        self.refuses('R6 kernel config', lambda: check.kernel_inputs(
            project, anchors, {k: v for k, v in proofs.items() if k != 'kernel/.config'},
            fields, selected, sha(b'kernel')))
        misplaced = {key: 'sources-kernel.tar' for key in proofs}
        misplaced['kernel/series/0000.patch'] = 'sources-debian-part001.tar'
        self.refuses('R6 kernel asset', lambda: check.kernel_inputs(
            project, anchors, proofs, fields, selected, sha(b'kernel'), misplaced))
        for config in ('image/kernel.config', 'image/secureboot/kernel.config'):
            location = {**{key: 'sources-kernel.tar' for key in proofs},
                        config: 'sources-debian-part001.tar'}
            self.refuses('R6 kernel asset', lambda location=location: check.kernel_inputs(
                project, anchors, proofs, fields, selected, sha(b'kernel'), location))

    def test_r6_series_replay_on_small_fixture(self):
        repo = self.root / 'kernel-repo'
        repo.mkdir()

        def git(*args):
            def limit_core():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            result = subprocess.run(['git', '-c', 'user.name=fixture',
                                     '-c', 'user.email=fixture@invalid', *args],
                                    cwd=repo, capture_output=True, check=False,
                                    timeout=30, preexec_fn=limit_core)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            return result.stdout

        git('init', '-q', '-b', 'main')
        (repo / 'foo.txt').write_bytes(b'one\n')
        git('add', '-A')
        git('commit', '-q', '-m', 'base')
        (repo / 'foo.txt').write_bytes(b'two\n')
        git('add', '-A')
        git('commit', '-q', '-m', 'change')
        patch = git('format-patch', '-1', '--stdout')
        tree = git('rev-parse', 'HEAD^{tree}').decode().strip()
        upstream = self.root / 'linux.tar.xz'
        with tarfile.open(upstream, 'w:xz') as archive:
            directory = tarfile.TarInfo('linux-1.0.0')
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            file = tarfile.TarInfo('linux-1.0.0/foo.txt')
            file.size = 4
            file.mode = 0o644
            archive.addfile(file, io.BytesIO(b'one\n'))
        check.replay_kernel(upstream, sha(upstream.read_bytes()), '1.0.0',
                            {'project/kernel/series/0001.patch': patch}, tree, self.root)
        large_literal = patch + b'\nGIT binary patch\nliteral 536870912\n'
        self.refuses('R6 binary patch', lambda: check.replay_kernel(
            upstream, sha(upstream.read_bytes()), '1.0.0',
            {'project/kernel/series/0001.patch': large_literal}, tree, self.root))
        (repo / 'foo.txt').write_bytes(b'three\n')
        git('add', '-A')
        git('commit', '-q', '-m', 'second change')
        second_patch = git('format-patch', '-1', '--stdout')
        second_tree = git('rev-parse', 'HEAD^{tree}').decode().strip()
        check.replay_kernel(upstream, sha(upstream.read_bytes()), '1.0.0',
                            {'project/kernel/series/first/0001.patch': patch,
                             'project/kernel/series/second/0001.patch': second_patch},
                            second_tree, self.root)
        (repo / 'binary.bin').write_bytes(b'\0' * (1024 * 1024))
        git('add', '-A')
        git('commit', '-q', '-m', 'binary change')
        binary_patch = git('format-patch', '--binary', '-1', '--stdout')
        self.assertIn(b'GIT binary patch', binary_patch)
        binary_tree = git('rev-parse', 'HEAD^{tree}').decode().strip()
        headers, body = binary_patch.split(b'\n\n', 1)
        encoded = (headers + b'\nMIME-Version: 1.0\n'
                   b'Content-Type: text/plain; charset=UTF-8\n'
                   b'Content-Transfer-Encoding: base64\n\n' +
                   base64.encodebytes(body))
        self.assertNotIn(b'GIT binary patch', encoded)
        self.refuses('R6 raw patch', lambda: check.replay_kernel(
            upstream, sha(upstream.read_bytes()), '1.0.0',
            {'project/kernel/series/first/0001.patch': patch,
             'project/kernel/series/second/0001.patch': second_patch,
             'project/kernel/series/third/0001.patch': encoded},
            binary_tree, self.root))
        with mock.patch.object(check, 'MAX_REPLAY_BYTES', 8, create=True):
            self.refuses('R6 replay output bounds', lambda: check.replay_kernel(
                upstream, sha(upstream.read_bytes()), '1.0.0',
                {'project/kernel/series/first/0001.patch': patch,
                 'project/kernel/series/second/0001.patch': second_patch},
                second_tree, self.root))
        self.refuses('R6 series tree replay', lambda: check.replay_kernel(
            upstream, sha(upstream.read_bytes()), '1.0.0',
            {'project/kernel/series/0001.patch': patch}, 'a' * 40, self.root))

    def test_real_pinned_kernel_series_replay(self):
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        base = (ROOT / 'kernel/base.env').read_bytes()
        version = re.search(rb'^WL_KERNEL_VERSION="([0-9]+(?:\.[0-9]+){2})"$', base, re.M)
        pinned = re.search(rb'^WL_KERNEL_SHA256="([0-9a-f]{64})"$', base, re.M)
        self.assertIsNotNone(version)
        self.assertIsNotNone(pinned)
        version = version.group(1).decode('ascii')
        pinned = pinned.group(1).decode('ascii')
        upstream = ROOT / 'local/downloads' / f'linux-{version}.tar.xz'
        if not upstream.exists() and not upstream.is_symlink():
            self.skipTest('pinned upstream kernel archive absent from local/downloads')
        self.assertFalse(upstream.is_symlink())
        self.assertEqual(check.digest(upstream, 256 * 1024 * 1024)[1], pinned)
        paths = [path for path in tracked_paths(ROOT)
                 if path.startswith('kernel/series/') and path.endswith('.patch')]
        self.assertEqual(len(paths), 65)
        patches = {'project/' + path: (ROOT / path).read_bytes() for path in paths}
        expected = (ROOT / 'kernel/series.tree').read_text().strip()
        check.replay_kernel(upstream, pinned, version, patches, expected, self.root)
        print(f'real-series-replay: {len(patches)} patches -> {expected}', flush=True)

    def test_replay_children_have_resource_limits(self):
        upstream = self.root / 'limited-kernel.tar.xz'
        with tarfile.open(upstream, 'w:xz') as archive:
            info = tarfile.TarInfo('linux-1.0.0')
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        actual_run = subprocess.run
        observed = []

        def fake(command, **kwargs):
            probe = actual_run([sys.executable, '-B', '-c',
                                'import resource; print(resource.getrlimit(resource.RLIMIT_FSIZE)[0], '
                                'resource.getrlimit(resource.RLIMIT_AS)[0])'],
                               capture_output=True, timeout=10,
                               preexec_fn=kwargs['preexec_fn'])
            self.assertEqual(probe.returncode, 0)
            observed.append(tuple(map(int, probe.stdout.split())))
            return subprocess.CompletedProcess(command, 0, b'a' * 40)

        with mock.patch.object(check.subprocess, 'run', side_effect=fake):
            check.replay_kernel(upstream, sha(upstream.read_bytes()), '1.0.0',
                                {}, 'a' * 40, self.root)
        self.assertTrue(observed)
        self.assertTrue(all(file_size == 256 * 1024 * 1024 and
                            memory == 3 * 1024 ** 3 for file_size, memory in observed))

    def _tar(self, files):
        path = self.root / 'other.tar'
        tar(path, files)
        return path

    def test_r7_manifest_and_tar(self):
        shard = self.root / 'source.tar'
        tar(shard, {'a': b'a', 'b': b'b'})
        self.assertEqual(len(check.members(shard, 100)), 2)
        tar(shard, {'b': b'b', 'a': b'a'}, sorted_names=False)
        self.refuses('R7 tar order', lambda: check.members(shard, 100))
        tar(shard, {'a': b'a'}, metadata={'a': {'uid': 1}})
        self.refuses('R7 tar metadata', lambda: check.members(shard, 100))
        manifest = self.root / 'SOURCES-MANIFEST'
        index = self.root / 'SOURCES-INDEX.tsv'
        index.write_bytes(b'source\tversion\treason\n')
        tar(shard, {'a': b'a'})
        manifest.write_text('WAYSOURCES01\nepoch 100\nasset source.tar ' +
                            str(shard.stat().st_size) + ' ' + sha(shard.read_bytes()) + '\n' +
                            'asset SOURCES-INDEX.tsv ' + str(index.stat().st_size) + ' ' +
                            sha(index.read_bytes()) + '\n')
        self.assertIn('source.tar', check.manifest(self.root)[1])
        signed = manifest.read_bytes()
        self.assertIn('source.tar', check.manifest(
            self.root, expected_sha256=sha(signed))[1])
        manifest.write_bytes(signed.replace(b'epoch 100', b'epoch 101'))
        self.refuses('R7 signed source manifest', lambda: check.manifest(
            self.root, expected_sha256=sha(signed)))
        manifest.write_bytes(signed)
        shard.write_bytes(shard.read_bytes() + b'bad')
        self.refuses('R7 asset digest', lambda: check.manifest(self.root))
        limit = check.GATE
        check.GATE = 1024
        try:
            self.refuses('R7 asset size', lambda: check.manifest(self.root, True))
        finally:
            check.GATE = limit
        link = self.root / 'link.tar'
        link.symlink_to(shard)
        self.refuses('file kind or size', lambda: check.members(link))
        compressed = self.root / 'bad.tar.zst'
        compressed.write_bytes(b'bad')
        self.refuses('compressed tar bounds', lambda: check.members(compressed))

    def test_b9_1_offline_plan_and_identical_bundles(self):
        cache = self.root / 'cache'
        (cache / 'indexes').mkdir(parents=True)
        signed = self.root / 'signed'
        signed.mkdir()
        snapshot = '20261118T000000Z'
        keys = ('debian/trixie', 'debian/trixie-updates',
                'debian-security/trixie-security')
        records = []
        pairs = [('example', '1'), ('unicode-data', '2'), ('rustc', '3'),
                 ('rust-crate', '4'), ('edk2', '2025.02-8+deb13u1')]
        for package, version in pairs:
            filename = package + '_' + version + '.dsc'
            data = (package + version).encode()
            path = 'pool/main/' + package[0] + '/' + package + '/' + filename
            target = cache / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            records.append('Package: ' + package + '\nVersion: ' + version + '\nDirectory: ' +
                           path.rsplit('/', 1)[0] + '\nChecksums-Sha256:\n ' +
                           sha(data) + ' ' + str(len(data)) + ' ' + filename + '\n\n')
        pin_lines = ['snapshot ' + snapshot]
        for key in keys:
            label = key.replace('/', '_')
            raw = ''.join(records).encode() if key == 'debian/trixie' else b''
            compressed = lzma.compress(raw)
            (cache / 'indexes' / (label + '-Sources.xz')).write_bytes(compressed)
            signed_bytes = ('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n'
                            'Origin: Debian\nSHA256:\n ' + sha(compressed) + ' ' +
                            str(len(compressed)) + ' main/source/Sources.xz\n'
                            '-----BEGIN PGP SIGNATURE-----\n').encode()
            signed_path = fetcher.inrelease_path(signed, snapshot, key)
            signed_path.write_bytes(signed_bytes)
            pin_lines.append('index ' + key + ' 20261117T000000Z ' + sha(signed_bytes))
        pin = self.root / 'pins'
        pin.write_text('\n'.join(pin_lines) + '\n')
        root_tar = self.root / 'root.tar.gz'
        status = (b'Package: example\nVersion: 1+b1\nArchitecture: amd64\n'
                  b'Status: install ok installed\nSource: example (1)\n'
                  b'Built-Using: unicode-data (= 2)\n'
                  b'Static-Built-Using: rust-crate (= 4)\n\n')
        tar(root_tar, {'./var/lib/dpkg/status': status,
                       './etc/way/guest-built': b'# tool rustc 3\n',
                       './boot/config-test': b'CONFIG_TEST=y\n'}, gzip=True)
        result = fetcher.plan(root_tar, signed, cache, pin, vars_present=True,
                              indexes_only=True, offline=True,
                              companion=('edk2', '2025.02-8+deb13u1'))
        self.assertEqual((len(result['needed']), len(result['files'])), (5, 5))
        for key in keys:
            label = key.replace('/', '_')
            self.assertTrue((cache / 'indexes' / (label + '-Sources.xz')).is_file())
            self.assertEqual(len(list((cache / 'indexes').glob(label + '-[0-9a-f]*-Sources.xz'))), 1)
        project = self.root / 'project.tar'
        kernel_data = b'kernel tarball'
        kernel_tar = self.root / 'kernel.tar.xz'
        kernel_tar.write_bytes(kernel_data)
        tar(project, {'project/COPYING': b'copying',
                      'project/kernel/base.env':
                      ('WL_KERNEL_SHA256="' + sha(kernel_data) + '"\n').encode(),
                      'project/kernel/series.tree': b'a' * 40 + b'\n',
                      'project/kernel/series/0001.patch': b'patch',
                      'project/image/kernel.config': b'CONFIG_TEST=y\n'})
        notice = self.root / 'notices.tar'
        tar(notice, {'copyright/example': b'licence', 'project/COPYING': b'copying'})
        image_manifest = self.root / 'image-manifest'
        image_manifest.write_bytes(b'manifest')

        def args(out):
            from types import SimpleNamespace
            return SimpleNamespace(root_tar=root_tar, inrelease_dir=signed, cache=cache,
                                   pins=pin, output=out, project_archive=project,
                                   kernel_tar=kernel_tar, notices_tar=notice,
                                   image_manifest=image_manifest, outer_commit='a' * 40,
                                   epoch=100, extra_source=[], vars=True,
                                   companion='edk2=2025.02-8+deb13u1')

        first, second = self.root / 'bundle-a', self.root / 'bundle-b'
        self.assertEqual(bundler.bundle(args(first)), (1, 5, 5, 1))
        self.assertEqual(bundler.bundle(args(second)), (1, 5, 5, 1))
        self.assertEqual((first / 'sources-project.tar.zst').stat().st_mode & 0o777, 0o644)
        self.assertEqual({p.relative_to(first).as_posix(): sha(p.read_bytes())
                          for p in first.rglob('*') if p.is_file()},
                         {p.relative_to(second).as_posix(): sha(p.read_bytes())
                          for p in second.rglob('*') if p.is_file()})
        from types import SimpleNamespace
        verdict = SimpleNamespace(bundle=first, github_limit=True, pins=pin,
                                  root_tar=root_tar, own=None, vars=True, extra_source=[],
                                  source_only=True, kernel_sha=sha(kernel_data), release=False,
                                  companion='edk2=2025.02-8+deb13u1', scratch=self.root)
        self.assertEqual(check.verify(verdict), (1, 5))
        workspace = self.root / 'source-only-workspace'
        workspace.mkdir()
        self.assertEqual(check.verify_in_scratch(verdict, workspace), (1, 5))
        self.assertFalse((workspace / 'linux.tar.xz').exists())
        before = bundler.check.GATE
        bundler.check.GATE = 1024
        try:
            self.refuses('source package shard size', lambda: bundler.bundle(args(
                self.root / 'too-small')))
        finally:
            bundler.check.GATE = before

        key = keys[0]
        signed_file = fetcher.inrelease_path(signed, snapshot, key)
        original = signed_file.read_bytes()
        smaller = lzma.compress(b'')
        old_line = next(line for line in original.splitlines()
                        if line.endswith(b' main/source/Sources.xz'))
        new_line = (' ' + sha(smaller) + ' ' + str(len(smaller)) +
                    ' main/source/Sources.xz').encode()
        self.assertLess(len(smaller), (cache / 'indexes/debian_trixie-Sources.xz').stat().st_size)
        updated = original.replace(old_line, new_line)
        signed_file.write_bytes(updated)
        pin.write_text(pin.read_text().replace(sha(original), sha(updated)))
        self.refuses('offline Sources index', lambda: fetcher.plan(
            root_tar, signed, cache, pin, vars_present=True, indexes_only=True, offline=True,
            companion=('edk2', '2025.02-8+deb13u1')))

    def test_extra_copyright_from_verified_source(self):
        archive_path = self.root / 'pool/main/e/example/example_1.debian.tar.xz'
        archive_path.parent.mkdir(parents=True)
        with tarfile.open(archive_path, 'w:xz') as archive:
            data = b'Copyright and licence\n'
            info = tarfile.TarInfo('debian/copyright')
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        proof = (archive_path.stat().st_size, sha(archive_path.read_bytes()))
        record = {'Directory': 'pool/main/e/example',
                  'Checksums-Sha256': sha(b'dsc') + ' 3 example_1.dsc\n' +
                  proof[1] + ' ' + str(proof[0]) + ' example_1.debian.tar.xz'}
        self.assertEqual(notices.source_copyright(record, self.root), data)
        signature = archive_path.with_name('example_1.debian.tar.xz.asc')
        signature.write_bytes(b'sig')
        record['Checksums-Sha256'] += '\n' + sha(b'sig') + ' 3 example_1.debian.tar.xz.asc'
        self.assertEqual(notices.source_copyright(record, self.root), data)
        archive_path.write_bytes(archive_path.read_bytes() + b'x')
        self.refuses('file kind or size', lambda: notices.source_copyright(record, self.root))

    def test_external_qcow2_data_file_is_refused(self):
        image = self.root / 'external.qcow2'
        data = self.root / 'external.raw'
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-o',
                        'data_file=' + str(data), str(image), '64M'],
                       check=True, capture_output=True)
        info = json.loads(subprocess.check_output(
            ['qemu-img', 'info', '-f', 'qcow2', '--output=json', str(image)]))
        self.assertTrue(info['format-specific']['data']['data-file'])
        with check.scratch(check.DEFAULT_SCRATCH) as workspace:
            self.refuses('R2 standalone qcow2',
                         lambda: check.image_disk(image, workspace))

    def test_image_conversion_uses_the_hashed_private_copy(self):
        image = fixture_image(self.root, {
            './var/lib/dpkg/status': b'Package: example\n',
            './etc/way/image-manifest': b'fixture\n',
            './etc/way/distribution-packages': b'example\t1\n',
            './etc/way/archive-snapshot': b'fixture\n',
            './usr/share/doc/example/copyright': b'fixture\n',
            './usr/share/common-licenses/GPL-3': b'fixture\n',
            './boot/config-test': b'fixture\n',
        }, 'held.qcow2')
        proof = (image.stat().st_size, sha(image.read_bytes()))
        manifest = self.root / 'held-manifest'
        manifest.write_text('WAYPREVIEW01\nversion held\nform qcow2\n'
                            f'image {image.name} {proof[0]} {proof[1]}\n'
                            'groups 1\ngroup image\nassets 1\n'
                            f'asset {image.name} {proof[0]} {proof[1]}\n')
        real_run = subprocess.run
        converted = []

        def change_original(command, *args, **kwargs):
            if command[:2] == ['qemu-img', 'convert']:
                converted.append(Path(command[-2]))
                image.write_bytes(b'changed after the signed copy was made')
            return real_run(command, *args, **kwargs)

        with check.scratch(check.DEFAULT_SCRATCH) as workspace:
            with mock.patch.object(check.subprocess, 'run', side_effect=change_original):
                selected, _ = check.bound_image_disk(manifest, image,
                                                     sha(manifest.read_bytes()), workspace)
            self.assertEqual(selected['var/lib/dpkg/status'], b'Package: example\n')
            self.assertEqual(converted, [workspace / 'preview-image.qcow2'])
        self.assertNotEqual(sha(image.read_bytes()), proof[1])

    def _package_native_split(self, image, vars_file, outdir, version, gate=1048576):
        """Run tools/preview/package offline via the same local stand-in wrapper as preview.sh."""
        checkout = self.root / ('pkg-checkout-' + version)
        (checkout / 'tools/preview').mkdir(parents=True)
        (checkout / 'tools/release').mkdir(parents=True)
        (checkout / 'local').mkdir(parents=True)
        shutil.copy2(ROOT / 'tools/preview/package', checkout / 'tools/preview/package')
        for name in ('toolroot-path.sh', 'toolroot-select.sh', 'guest-qemu-utils.sh'):
            shutil.copy2(ROOT / 'tools' / name, checkout / 'tools' / name)
        (checkout / 'tools/toolroot-bin').symlink_to(ROOT / 'tools/toolroot-bin')
        toolroot = Path(os.environ.get('WL_TOOLROOT') or (ROOT / 'local/toolroot-debian'))
        (checkout / 'local/toolroot-debian').symlink_to(toolroot)
        (checkout / 'tools/builder-guest.sh').write_text(
            'builder_guest_inside() { [ "${PREVIEW_TEST_GUEST:-0}" = 1 ]; }\n',
            encoding='ascii',
        )
        real_qemu = str(ROOT / 'tools/toolroot-bin/qemu-img')
        (checkout / 'tools/guest-qemu-img.sh').write_text(
            'set -eu\n'
            '[ "$1" = ship ] && [ "${PREVIEW_TEST_GUEST:-0}" = 1 ] || exit 2\n'
            'record=$2 version=$3\n'
            'shift 3\n'
            'for out do :; done\n'
            f'"{real_qemu}" convert "$@"\n'
            'printf \'sha256 %s size %s qemu-utils %s\\n\' '
            '"$(sha256sum "$out" | cut -d\' \' -f1)" '
            '"$(wc -c < "$out" | tr -d \' \')" "$(cat "$version")" > "$record"\n'
            'echo "WAY-QCOW2 shipped qcow2 made in the guest: ${out##*/} '
            'sha256 $(sha256sum "$out" | cut -d\' \' -f1) '
            'qemu-utils $(cat "$version") seconds=1"\n',
            encoding='ascii',
        )
        (checkout / 'tools/release/guest-step-run.sh').write_text(
            'set -eu\n'
            'G=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); G=${G%?}; G=${G%?}\n'
            'folder=$2\n'
            '[ -f "$folder/steps.sh" ] && [ ! -e "$folder/out" ] || exit 1\n'
            'mkdir "$folder/out" "$folder/work"\n'
            'sh "$G/tools/guest-qemu-utils.sh" > "$folder/qemu-utils.version"\n'
            '(cd "$G" && env IN="$folder/in" OUT="$folder/out" WORK="$folder/work" '
            'PREVIEW_TEST_GUEST=1 WL_GUEST_QEMU_UTILS="$folder/qemu-utils.version" '
            'sh "$folder/steps.sh") > "$folder/steps.log" 2>&1 || exit 1\n'
            'grep -E \'^WAY-QCOW2 \' "$folder/steps.log" > "$folder/guest.log" || :\n',
            encoding='ascii',
        )
        result = subprocess.run(
            ['sh', str(checkout / 'tools/preview/package'),
             str(image), str(vars_file), str(outdir), version, str(gate)],
            capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + '\n' + result.stderr)
        return result.stdout

    def test_split_preview_package_binding_and_controls(self):
        from types import SimpleNamespace

        repo = self.root / 'split-kernel'
        repo.mkdir()

        def git(*words):
            def limit_core():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            result = subprocess.run(['git', '-c', 'user.name=fixture',
                                     '-c', 'user.email=fixture@invalid', *words],
                                    cwd=repo, capture_output=True, check=False, timeout=30,
                                    preexec_fn=limit_core)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            return result.stdout

        git('init', '-q', '-b', 'main')
        (repo / 'foo.txt').write_bytes(b'one\n')
        git('add', '-A')
        git('commit', '-q', '-m', 'base')
        (repo / 'foo.txt').write_bytes(b'two\n')
        git('add', '-A')
        git('commit', '-q', '-m', 'change')
        patch = git('format-patch', '-1', '--stdout')
        tree = git('rev-parse', 'HEAD^{tree}').decode().strip()
        upstream = self.root / 'split-upstream.tar.xz'
        with tarfile.open(upstream, 'w:xz') as archive:
            directory = tarfile.TarInfo('linux-1.0.0')
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            file = tarfile.TarInfo('linux-1.0.0/foo.txt')
            file.size = 4
            archive.addfile(file, io.BytesIO(b'one\n'))
        kernel_sha = sha(upstream.read_bytes())
        epoch = 100
        snapshot = '20261118T000000Z'
        keys = ('debian/trixie', 'debian/trixie-updates',
                'debian-security/trixie-security')
        cache = self.root / 'split-cache'
        (cache / 'indexes').mkdir(parents=True)
        signed = self.root / 'split-signed'
        signed.mkdir()
        source_rows = []
        for package, version in (('example', '1'), ('extra', '2')):
            directory = 'pool/main/' + package[0] + '/' + package
            files = {package + '_' + version + '.dsc': b'Descriptor\n',
                     package + '_' + version + '.orig.tar.xz': b'Original\n'}
            archive_path = self.root / ('split-' + package + '.debian.tar.xz')
            with tarfile.open(archive_path, 'w:xz') as archive:
                data = b'Extra copyright\n'
                info = tarfile.TarInfo('debian/copyright')
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            files[package + '_' + version + '.debian.tar.xz'] = archive_path.read_bytes()
            lines = []
            for filename, data in sorted(files.items()):
                target = cache / directory / filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                lines.append(' ' + sha(data) + ' ' + str(len(data)) + ' ' + filename)
            source_rows.append('Package: ' + package + '\nVersion: ' + version +
                               '\nDirectory: ' + directory + '\nChecksums-Sha256:\n' +
                               '\n'.join(lines) + '\n\n')
        source_raw = ''.join(source_rows).encode()
        binary_raw = (b'Package: example\nVersion: 1\nArchitecture: amd64\n'
                      b'Filename: pool/main/e/example/example_1_amd64.deb\n'
                      b'Source: example (1)\nSHA256: ' + sha(b'binary').encode() + b'\n'
                      b'Size: 6\n\n')
        pins = ['snapshot ' + snapshot]
        for key in keys:
            label = key.replace('/', '_')
            source_xz = lzma.compress(source_raw if key == keys[0] else b'')
            (cache / 'indexes' / (label + '-Sources.xz')).write_bytes(source_xz)
            data_by_kind = {'source-Sources.xz': source_xz,
                            'binary-amd64-Packages.xz': lzma.compress(
                                binary_raw if key == keys[0] else
                                binary_raw.replace(b'pool/main/', b'pool/updates/main/')
                                if key == keys[2] else b''),
                            'binary-all-Packages.xz': lzma.compress(b'')}
            for kind, data in data_by_kind.items():
                if kind.startswith('binary-'):
                    (cache / 'indexes' / (label + '-' + kind)).write_bytes(data)
            digest_lines = [f' {sha(data)} {len(data)} main/{kind.removesuffix("-Packages.xz").removesuffix("-Sources.xz")}/' +
                            ('Packages.xz' if 'Packages' in kind else 'Sources.xz')
                            for kind, data in data_by_kind.items()]
            signed_data = ('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n'
                           'Origin: Debian\nSHA256:\n' + '\n'.join(digest_lines) +
                           '\n-----BEGIN PGP SIGNATURE-----\n').encode()
            fetcher.inrelease_path(signed, snapshot, key).write_bytes(signed_data)
            pins.append('index ' + key + ' 20261117T000000Z ' + sha(signed_data))
        pin_path = self.root / 'split-pins'
        pin_path.write_text('\n'.join(pins) + '\n')

        copyright_data = b'Copyright; see /usr/share/common-licenses/GPL-3.\n'
        status = (b'Package: example\nVersion: 1\nArchitecture: amd64\n'
                  b'Status: install ok installed\nSource: example (1)\n'
                  b'Built-Using: extra (= 2)\n\n')
        notice_rows = ('kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\t'
                       'copyright_path\tcopyright_sha256\n'
                       'installed\texample\t1\texample\t1\t'
                       '/usr/share/doc/example/copyright\t' + sha(copyright_data) + '\n'
                       'source\t-\t-\textra\t2\textra-notices/extra_2/copyright\t' +
                       sha(b'Extra copyright\n') + '\n')
        project = self.root / 'split-project.tar'
        project_files = {
            'project/COPYING': b'Copying terms\n',
            'project/NOTICE': b'Notice\n',
            'project/docs/LICENSING.md': b'Licensing\n',
            'project/docs/TRADEMARKS.md': b'Trademarks\n',
            'project/LICENSES/preferred/GPL-3.0':
                (ROOT / 'LICENSES/preferred/GPL-3.0').read_bytes(),
            'project/tools/publish-check.sh':
                b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n',
            'project/brand/brand.conf':
                b'# SPDX-License-Identifier: GPL-3.0-or-later\n',
            'project/kernel/base.env':
                ('WL_KERNEL_VERSION="1.0.0"\nWL_KERNEL_SHA256="' + kernel_sha + '"\n').encode(),
            'project/kernel/series.tree': (tree + '\n').encode(),
            'project/kernel/series/0001.patch': patch,
            'project/image/kernel.config': b'CONFIG_TEST=y\n',
            'project/image/secureboot/kernel.config': b'CONFIG_TEST=y\n',
            'project/image/debian/THIRD-PARTY-NOTICES.tsv': notice_rows.encode(),
        }
        tar(project, project_files, epoch)
        root_files = {
            './var/lib/dpkg/status': status,
            './etc/way/image-manifest':
                ('format=1\nouter_commit=' + 'a' * 40 + '\ndist=debian\n'
                 'archive_snapshot=' + snapshot + '\n').encode(),
            './etc/way/distribution-packages': b'example\t1\n',
            './etc/way/archive-snapshot':
                ('snapshot=' + snapshot + '\npackages=1\n' + ''.join(
                    line.split()[-1] + '  ' + fetcher.inrelease_path(
                        signed, snapshot, line.split()[1]).name + '\n'
                    for line in pins[1:])).encode(),
            './usr/share/doc/example/copyright': copyright_data,
            './usr/share/common-licenses/GPL-3': b'GPL terms\n',
            './usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv': notice_rows.encode(),
            './boot/config-test': b'CONFIG_TEST=y\n',
        }
        root_tar = self.root / 'split-root.tar.gz'
        tar(root_tar, root_files, epoch, gzip=True)
        plan = fetcher.plan(root_tar, signed, cache, pin_path, vars_present=True,
                            indexes_only=True, offline=True, companion=('extra', '2'))
        notice = self.root / 'split-notices.tar'
        notices.build(root_tar, notice, epoch, source_plan=plan, cache=cache,
                      project_archive=project)

        # Deterministic incompressible payload ensures tools/preview/package emits a
        # genuine multi-part form-split packet under its 1 MiB minimum gate.
        disk_files = {
            **root_files,
            './var/tmp/payload.bin': hashlib.shake_256(b'way-split-preview-fixture').digest(2_500_000),
        }
        disk = fixture_image(self.root, disk_files, 'way-preview-splitfix.qcow2')
        vars_file = self.root / 'split-vars.fd'
        vars_file.write_bytes(b'fixture-vars\n')
        split_pkg = self.root / 'split-package'
        out = self._package_native_split(disk, vars_file, split_pkg, 'splitfix', gate=1048576)
        self.assertIn('package: PASS form split', out.splitlines()[-1])
        split_manifest = split_pkg / 'MANIFEST'
        manifest_text = split_manifest.read_text(encoding='ascii')
        self.assertIn('\nform split\n', manifest_text)
        parts = sorted(p.name for p in split_pkg.iterdir() if '.zst.part' in p.name)
        self.assertGreaterEqual(len(parts), 3)

        # Full unsigned bundle + complete check-sources route against the native split package,
        # exercised through both Python entrypoints and the CLI entrypoints in isolated mode (-I).
        bundle = self.root / 'split-bundle'
        bundle_args = SimpleNamespace(
            root_tar=root_tar, inrelease_dir=signed, cache=cache, pins=pin_path,
            output=bundle, project_archive=project, kernel_tar=upstream,
            notices_tar=notice, image_manifest=split_manifest, outer_commit='a' * 40,
            epoch=epoch, extra_source=[], vars=True, companion='extra=2', own=None,
            full=True, image_disk=disk,
        )
        self.assertEqual(bundler.bundle(bundle_args), (1, 2, 6, 1))
        verdict = SimpleNamespace(
            bundle=bundle, github_limit=True, pins=pin_path, root_tar=None, own=None,
            vars=True, extra_source=[], source_only=False, kernel_sha=kernel_sha,
            release=True, scratch=self.root, companion='extra=2',
            image_manifest=split_manifest, image_disk=disk,
        )
        self.assertEqual(check.verify(verdict), (1, 2))

        empty_own = self.root / 'split-own.list'
        empty_own.write_text('# fixture\n', encoding='ascii')
        cli_bundle = self.root / 'split-cli-bundle'
        cli_bundle_run = subprocess.run(
            [sys.executable, '-I', '-B', str(ROOT / 'tools/bundle-sources.py'),
             '--full', '--image-disk', str(disk), '--root-tar', str(root_tar),
             '--inrelease-dir', str(signed), '--cache', str(cache),
             '--pins', str(pin_path), '--own', str(empty_own),
             '--output', str(cli_bundle), '--project-archive', str(project),
             '--kernel-tar', str(upstream), '--notices-tar', str(notice),
             '--image-manifest', str(split_manifest), '--outer-commit', 'a' * 40,
             '--epoch', str(epoch), '--vars', '--companion', 'extra=2'],
            capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(cli_bundle_run.returncode, 0,
                         cli_bundle_run.stdout + '\n' + cli_bundle_run.stderr)
        self.assertIn('bundle-sources: installed=1 source_pairs=2', cli_bundle_run.stdout)
        cli_check_run = subprocess.run(
            [sys.executable, '-I', '-B', str(ROOT / 'tools/check-sources.py'),
             '--bundle', str(cli_bundle), '--image-manifest', str(split_manifest),
             '--image-disk', str(disk), '--pins', str(pin_path),
             '--own', str(empty_own), '--kernel-sha', kernel_sha,
             '--vars', '--github-limit', '--release', '--scratch', str(self.root)],
            capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(cli_check_run.returncode, 0,
                         cli_check_run.stdout + '\n' + cli_check_run.stderr)
        self.assertIn('check-sources: passed: 1 installed packages, 2 source pairs',
                      cli_check_run.stdout)

        # A real split image exceeds the per-asset gate while each part stays at or under it;
        # form split accepts that reconstructed disk while form qcow2 still refuses > GATE.
        proof = (disk.stat().st_size, sha(disk.read_bytes()))
        self.assertGreater(proof[0], 1_200_000)
        with mock.patch.object(check, 'GATE', 1_200_000):
            with check.scratch(self.root) as workspace:
                selected, _ = check.bound_image_disk(
                    split_manifest, disk, sha(split_manifest.read_bytes()), workspace)
                self.assertEqual(selected['var/lib/dpkg/status'], status)
            qcow2_over = self.root / 'over-gate-manifest'
            qcow2_over.write_text(
                'WAYPREVIEW01\nversion over\nform qcow2\n'
                f'image {disk.name} {proof[0]} {proof[1]}\n'
                'groups 1\ngroup image\nassets 1\n'
                f'asset {disk.name} {proof[0]} {proof[1]}\n',
                encoding='ascii',
            )
            with check.scratch(self.root) as workspace:
                self.refuses('R7 preview image asset', lambda: check.bound_image_disk(
                    qcow2_over, disk, sha(qcow2_over.read_bytes()), workspace))

        # Tampering and provenance controls on copies of the native split package.
        def copy_pkg(label):
            copied = self.root / ('split-' + label)
            shutil.copytree(split_pkg, copied)
            return copied

        missing = copy_pkg('missing')
        (missing / parts[-1]).unlink()
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            missing / 'MANIFEST', disk, proof, sha((missing / 'MANIFEST').read_bytes())))

        altered = copy_pkg('altered')
        mid = altered / parts[1]
        data = bytearray(mid.read_bytes())
        data[0] ^= 0xff
        mid.write_bytes(bytes(data))
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            altered / 'MANIFEST', disk, proof, sha((altered / 'MANIFEST').read_bytes())))

        truncated = copy_pkg('truncated')
        last = truncated / parts[-1]
        last.write_bytes(last.read_bytes()[:-1])
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            truncated / 'MANIFEST', disk, proof, sha((truncated / 'MANIFEST').read_bytes())))

        linked = copy_pkg('symlink')
        real_first = self.root / 'external-part001'
        shutil.move(str(linked / parts[0]), str(real_first))
        (linked / parts[0]).symlink_to(real_first)
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            linked / 'MANIFEST', disk, proof, sha((linked / 'MANIFEST').read_bytes())))

        swapped = copy_pkg('swapped-order')
        lines = (swapped / 'MANIFEST').read_text(encoding='ascii').splitlines()
        p1_idx = next(i for i, row in enumerate(lines) if row.startswith('asset ' + parts[0] + ' '))
        p2_idx = next(i for i, row in enumerate(lines) if row.startswith('asset ' + parts[1] + ' '))
        lines[p1_idx], lines[p2_idx] = lines[p2_idx], lines[p1_idx]
        (swapped / 'MANIFEST').write_text('\n'.join(lines) + '\n', encoding='ascii')
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            swapped / 'MANIFEST', disk, proof, sha((swapped / 'MANIFEST').read_bytes())))

        gapped = copy_pkg('gapped')
        gap_name = f'{disk.name}.zst.part009'
        (gapped / parts[-1]).rename(gapped / gap_name)
        gap_text = (gapped / 'MANIFEST').read_text(encoding='ascii').replace(parts[-1], gap_name)
        (gapped / 'MANIFEST').write_text(gap_text, encoding='ascii')
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            gapped / 'MANIFEST', disk, proof, sha((gapped / 'MANIFEST').read_bytes())))

        wrong_image_hash = copy_pkg('wrong-image-hash')
        fake_sha = '0' * 64
        bad_text = (wrong_image_hash / 'MANIFEST').read_text(encoding='ascii').replace(
            f'image {disk.name} {proof[0]} {proof[1]}',
            f'image {disk.name} {proof[0]} {fake_sha}',
        )
        (wrong_image_hash / 'MANIFEST').write_text(bad_text, encoding='ascii')
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            wrong_image_hash / 'MANIFEST', disk, (proof[0], fake_sha),
            sha((wrong_image_hash / 'MANIFEST').read_bytes())))

        wrong_image_size = copy_pkg('wrong-image-size')
        bad_size_text = (wrong_image_size / 'MANIFEST').read_text(encoding='ascii').replace(
            f'image {disk.name} {proof[0]} {proof[1]}',
            f'image {disk.name} {proof[0] - 1} {proof[1]}',
        )
        (wrong_image_size / 'MANIFEST').write_text(bad_size_text, encoding='ascii')
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            wrong_image_size / 'MANIFEST', disk, (proof[0] - 1, proof[1]),
            sha((wrong_image_size / 'MANIFEST').read_bytes())))

        tampered_disk = self.root / 'tampered-disk' / disk.name
        tampered_disk.parent.mkdir()
        tampered_bytes = bytearray(disk.read_bytes())
        tampered_bytes[0] ^= 0x01
        tampered_disk.write_bytes(bytes(tampered_bytes))
        with check.scratch(self.root) as workspace:
            self.refuses('R7 preview image asset', lambda: check.bound_image_disk(
                split_manifest, tampered_disk, sha(split_manifest.read_bytes()), workspace))

        self.refuses('R7 preview image asset', lambda: check.preview_image(
            split_manifest, self.root / 'other-name.qcow2', proof,
            sha(split_manifest.read_bytes())))
        self.refuses('R7 preview image asset', lambda: check.preview_image(
            split_manifest, disk, (proof[0], '1' * 64), sha(split_manifest.read_bytes())))
        self.refuses('R7 another image manifest', lambda: check.preview_image(
            split_manifest, disk, proof, '2' * 64))

        malformed = copy_pkg('malformed')
        (malformed / 'MANIFEST').write_text(manifest_text + 'extra trailing\n', encoding='ascii')
        self.refuses('R7 preview manifest', lambda: check.preview_image(
            malformed / 'MANIFEST', disk, proof, sha((malformed / 'MANIFEST').read_bytes())))

    def test_full_bundle_pass_and_rule_refusals(self):
        from types import SimpleNamespace

        repo = self.root / 'fixture-kernel'
        repo.mkdir()

        def git(*words):
            def limit_core():
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            result = subprocess.run(['git', '-c', 'user.name=fixture',
                                     '-c', 'user.email=fixture@invalid', *words],
                                    cwd=repo, capture_output=True, check=False, timeout=30,
                                    preexec_fn=limit_core)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            return result.stdout

        git('init', '-q', '-b', 'main')
        (repo / 'foo.txt').write_bytes(b'one\n')
        git('add', '-A')
        git('commit', '-q', '-m', 'base')
        (repo / 'foo.txt').write_bytes(b'two\n')
        git('add', '-A')
        git('commit', '-q', '-m', 'change')
        patch = git('format-patch', '-1', '--stdout')
        tree = git('rev-parse', 'HEAD^{tree}').decode().strip()
        upstream = self.root / 'upstream.tar.xz'
        with tarfile.open(upstream, 'w:xz') as archive:
            directory = tarfile.TarInfo('linux-1.0.0')
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            file = tarfile.TarInfo('linux-1.0.0/foo.txt')
            file.size = 4
            archive.addfile(file, io.BytesIO(b'one\n'))
        kernel_sha = sha(upstream.read_bytes())
        epoch = 100
        project = self.root / 'complete-project.tar'
        project_files = {
            'project/COPYING': b'Copying terms\n',
            'project/NOTICE': b'Notice\n',
            'project/docs/LICENSING.md': b'Licensing\n',
            'project/docs/TRADEMARKS.md': b'Trademarks\n',
            'project/LICENSES/preferred/GPL-3.0':
                (ROOT / 'LICENSES/preferred/GPL-3.0').read_bytes(),
            'project/tools/publish-check.sh':
                b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n',
            'project/brand/brand.conf':
                b'# SPDX-License-Identifier: GPL-3.0-or-later\n',
            'project/kernel/base.env':
                ('WL_KERNEL_VERSION="1.0.0"\nWL_KERNEL_SHA256="' + kernel_sha + '"\n').encode(),
            'project/kernel/series.tree': (tree + '\n').encode(),
            'project/kernel/series/0001.patch': patch,
            'project/image/kernel.config': b'CONFIG_TEST=y\n',
            'project/image/secureboot/kernel.config': b'CONFIG_TEST=y\n',
        }
        cache = self.root / 'full-cache'
        (cache / 'indexes').mkdir(parents=True)
        signed = self.root / 'full-signed'
        signed.mkdir()
        snapshot = '20261118T000000Z'
        keys = ('debian/trixie', 'debian/trixie-updates',
                'debian-security/trixie-security')
        source_rows = []
        for package, version in (('example', '1'), ('extra', '2')):
            directory = 'pool/main/' + package[0] + '/' + package
            files = {package + '_' + version + '.dsc': b'Descriptor\n',
                     package + '_' + version + '.orig.tar.xz': b'Original\n'}
            archive_path = self.root / (package + '.debian.tar.xz')
            with tarfile.open(archive_path, 'w:xz') as archive:
                data = b'Extra copyright\n'
                info = tarfile.TarInfo('debian/copyright')
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            files[package + '_' + version + '.debian.tar.xz'] = archive_path.read_bytes()
            lines = []
            for filename, data in sorted(files.items()):
                target = cache / directory / filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                lines.append(' ' + sha(data) + ' ' + str(len(data)) + ' ' + filename)
            source_rows.append('Package: ' + package + '\nVersion: ' + version +
                               '\nDirectory: ' + directory + '\nChecksums-Sha256:\n' +
                               '\n'.join(lines) + '\n\n')
        source_raw = ''.join(source_rows).encode()
        binary_raw = (b'Package: example\nVersion: 1\nArchitecture: amd64\n'
                      b'Filename: pool/main/e/example/example_1_amd64.deb\n'
                      b'Source: example (1)\nSHA256: ' + sha(b'binary').encode() + b'\n'
                      b'Size: 6\n\n')
        pins = ['snapshot ' + snapshot]
        binary_indexes = {}
        for key in keys:
            label = key.replace('/', '_')
            source_xz = lzma.compress(source_raw if key == keys[0] else b'')
            (cache / 'indexes' / (label + '-Sources.xz')).write_bytes(source_xz)
            data_by_kind = {'source-Sources.xz': source_xz,
                            'binary-amd64-Packages.xz': lzma.compress(
                                binary_raw if key == keys[0] else
                                binary_raw.replace(b'pool/main/', b'pool/updates/main/')
                                if key == keys[2] else b''),
                            'binary-all-Packages.xz': lzma.compress(b'')}
            binary_indexes.update({label + '-' + kind: data for kind, data in data_by_kind.items()
                                   if kind.startswith('binary-')})
            digest_lines = [f' {sha(data)} {len(data)} main/{kind.removesuffix("-Packages.xz").removesuffix("-Sources.xz")}/' +
                            ('Packages.xz' if 'Packages' in kind else 'Sources.xz')
                            for kind, data in data_by_kind.items()]
            signed_data = ('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n'
                           'Origin: Debian\nSHA256:\n' + '\n'.join(digest_lines) +
                           '\n-----BEGIN PGP SIGNATURE-----\n').encode()
            fetcher.inrelease_path(signed, snapshot, key).write_bytes(signed_data)
            pins.append('index ' + key + ' 20261117T000000Z ' + sha(signed_data))
        pin_path = self.root / 'full-pins'
        pin_path.write_text('\n'.join(pins) + '\n')

        copyright_data = b'Copyright; see /usr/share/common-licenses/GPL-3.\n'
        status = (b'Package: example\nVersion: 1\nArchitecture: amd64\n'
                  b'Status: install ok installed\nSource: example (1)\n'
                  b'Built-Using: extra (= 2)\n\n')
        notice_rows = ('kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\t'
                       'copyright_path\tcopyright_sha256\n'
                       'installed\texample\t1\texample\t1\t'
                       '/usr/share/doc/example/copyright\t' + sha(copyright_data) + '\n'
                       'source\t-\t-\textra\t2\textra-notices/extra_2/copyright\t' +
                       sha(b'Extra copyright\n') + '\n')
        project_files['project/image/debian/THIRD-PARTY-NOTICES.tsv'] = notice_rows.encode()
        tar(project, project_files, epoch)
        root_tar = self.root / 'complete-root.tar.gz'
        root_files = {'./var/lib/dpkg/status': status,
                      './usr/share/doc/example/copyright': copyright_data,
                      './usr/share/common-licenses/GPL-3': b'GPL terms\n',
                      './usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv': notice_rows.encode(),
                      './boot/config-test': b'CONFIG_TEST=y\n'}
        tar(root_tar, root_files, epoch, gzip=True)
        plan = fetcher.plan(root_tar, signed, cache, pin_path, indexes_only=True, offline=True)
        notice = self.root / 'complete-notices.tar'
        notices.build(root_tar, notice, epoch, source_plan=plan, cache=cache,
                      project_archive=project)
        image_manifest = self.root / 'complete-image-manifest'
        image_manifest.write_bytes(b'fixture\n')
        bundle = self.root / 'complete-bundle'
        options = SimpleNamespace(root_tar=root_tar, inrelease_dir=signed, cache=cache,
                                  pins=pin_path, output=bundle, project_archive=project,
                                  kernel_tar=upstream, notices_tar=notice,
                                  image_manifest=image_manifest, outer_commit='a' * 40,
                                  epoch=epoch, extra_source=[], vars=False, companion=None)
        self.assertEqual(bundler.bundle(options), (1, 2, 6, 1))

        def rewrite_asset(folder, asset, data):
            (folder / asset).write_bytes(data)
            manifest = folder / 'SOURCES-MANIFEST'
            lines = manifest.read_text().splitlines()
            lines = [f'asset {asset} {len(data)} {sha(data)}' if line.startswith('asset ' + asset + ' ')
                     else line for line in lines]
            manifest.write_text('\n'.join(lines) + '\n')

        def rewrite_tar(folder, asset, changes):
            with tarfile.open(folder / asset, 'r:') as archive:
                files = {member.name: archive.extractfile(member).read()
                         for member in archive if member.isfile()}
            files.update(changes)
            files = {key: value for key, value in files.items() if value is not None}
            temporary = self.root / 'rewritten.tar'
            tar(temporary, files, epoch)
            rewrite_asset(folder, asset, temporary.read_bytes())

        shard = 'sources-debian-part001.tar'
        with tarfile.open(bundle / shard, 'r:') as archive:
            members = {member.name: archive.extractfile(member).read()
                       for member in archive if member.isfile()}
        members.update({'indexes/' + key: data for key, data in binary_indexes.items()})
        completed = self.root / 'completed.tar'
        tar(completed, members, epoch)
        rewrite_asset(bundle, shard, completed.read_bytes())
        for key, data in binary_indexes.items():
            (bundle / 'indexes' / key).write_bytes(data)

        verdict = SimpleNamespace(bundle=bundle, github_limit=True, pins=pin_path,
                                  root_tar=root_tar, own=None, vars=False, extra_source=[],
                                  source_only=False, kernel_sha=kernel_sha, release=True,
                                  scratch=self.root, companion=None)
        self.assertEqual(check.verify(verdict), (1, 2))
        bundle.chmod(0o555)
        try:
            self.assertEqual(check.verify(verdict), (1, 2))
        finally:
            bundle.chmod(0o755)

        def broken(label):
            other = self.root / label
            shutil.copytree(bundle, other)
            return other

        bad = broken('r1-bad')
        rewrite_tar(bad, shard, {'indexes/debian_trixie-source-Sources.xz': b'bad'})
        self.refuses('R1 index digest', lambda: check.verify(SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        bad = broken('r1-loose-bad')
        (bad / 'indexes/debian_trixie-source-Sources.xz').write_bytes(b'bad')
        self.refuses('R1 loose index mismatch', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        without_loose = broken('r1-embedded-only')
        (without_loose / 'indexes').rename(self.root / 'loose-index-backup')
        self.assertEqual(check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': without_loose})), (1, 2))
        bad = broken('r1-missing-security')
        rewrite_tar(bad, shard, {'indexes/debian-security_trixie-security-InRelease': None})
        self.refuses('R1 pinned index absent', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        bad = broken('r1-unpinned-index')
        rewrite_tar(bad, shard, {'indexes/debian_trixie-non-free-Sources.xz': b'other'})
        self.refuses('R1 unexpected embedded index', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        bad_root = self.root / 'r2-root.tar.gz'
        tar(bad_root, {**root_files, './var/lib/dpkg/status': status +
                       b'Package: forbidden\nVersion: 1\nArchitecture: amd64\n'
                       b'Status: install ok installed\nSection: non-free\n\n'}, epoch, gzip=True)
        self.refuses('R2 package section', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'root_tar': bad_root})))
        bad_root = self.root / 'r2-pinned-root.tar.gz'
        tar(bad_root, {**root_files, './var/lib/dpkg/status': status +
                       b'Package: extra-installed\nVersion: 1\nArchitecture: amd64\n'
                       b'Status: install ok installed\nSection: utils\n\n'}, epoch, gzip=True)
        self.refuses('R2 pinned main', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'root_tar': bad_root})))
        bad = broken('r3-bad')
        rewrite_tar(bad, shard, {'pool/main/e/example/example_1.dsc': b'changed'})
        self.refuses('R3 source file proof', lambda: check.verify(SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        for suffix in ('orig.tar.xz', 'debian.tar.xz'):
            bad = broken('r3-missing-' + suffix)
            rewrite_tar(bad, shard, {'pool/main/e/example/example_1.' + suffix: None})
            self.refuses('R3 source member set', lambda bad=bad: check.verify(
                SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        bad = broken('r4-bad')
        missing = self.root / 'missing-notice.tar'
        with tarfile.open(notice, 'r:') as archive:
            notice_files = {member.name: archive.extractfile(member).read()
                            for member in archive if member.isfile()}
        tar(missing, {key: value for key, value in notice_files.items()
                      if key != 'common-licenses/GPL-3'}, epoch)
        compressed = self.root / 'missing-notice.tar.zst'
        bundler.compress_tar(missing, compressed)
        rewrite_asset(bad, 'notices.tar.zst', compressed.read_bytes())
        self.refuses('R4 common licence', lambda: check.verify(SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        absent = self.root / 'r4-referenced-root.tar.gz'
        tar(absent, {key: value for key, value in root_files.items()
                     if key != './usr/share/common-licenses/GPL-3'}, epoch, gzip=True)
        self.refuses('R4 referenced licence', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'root_tar': absent})))
        changed_index = self.root / 'changed-index-root.tar.gz'
        tar(changed_index, {**root_files,
            './usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv': notice_rows.encode() + b'changed\n'},
            epoch, gzip=True)
        self.refuses('R4 tracked in-image index', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'root_tar': changed_index})))
        bad = broken('r4-bundled-index')
        changed_notice = self.root / 'changed-index-notice.tar'
        tar(changed_notice, {**notice_files,
            'project/THIRD-PARTY-NOTICES.tsv': notice_rows.encode() + b'changed\n'}, epoch)
        compressed = self.root / 'changed-index-notice.tar.zst'
        bundler.compress_tar(changed_notice, compressed)
        rewrite_asset(bad, 'notices.tar.zst', compressed.read_bytes())
        self.refuses('R4 bundled in-image index', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        for missing_key, reason in (('copyright/example', 'R4 copyright notice'),
                                    ('extra-notices/extra_2/copyright', 'R4 extra notice')):
            bad = broken('r4-missing-' + missing_key.replace('/', '-'))
            revised = self.root / 'revised-notice.tar'
            tar(revised, {key: value for key, value in notice_files.items()
                          if key != missing_key}, epoch)
            compressed = self.root / ('revised-' + missing_key.replace('/', '-') + '.tar.zst')
            bundler.compress_tar(revised, compressed)
            rewrite_asset(bad, 'notices.tar.zst', compressed.read_bytes())
            self.refuses(reason, lambda bad=bad: check.verify(
                SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        bad = broken('r5-bad')
        hostile_project = self.root / 'hostile-project.tar'
        tar(hostile_project, {**project_files, 'project/.git/config': b'[core]\n'}, epoch)
        self.refuses('R5 project archive', lambda: check.project_archive(hostile_project, epoch))
        hostile_compressed = self.root / 'hostile-project.tar.zst'
        bundler.compress_tar(hostile_project, hostile_compressed)
        rewrite_asset(bad, 'sources-project.tar.zst', hostile_compressed.read_bytes())
        self.refuses('R7 repository metadata', lambda: check.verify(SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        bad = broken('r5-leak-bad')
        leak = b'AKIA' + b'ABCDEFGHIJKLMNOP'
        leak_project = self.root / 'leak-project.tar'
        tar(leak_project, {**project_files,
                           'project/tools/publish-check.sh':
                               project_files['project/tools/publish-check.sh'] + b'# ' + leak + b'\n',
                           'project/tools/publish-allow.txt':
                               b'credential | tools/publish-check.sh | ' + leak +
                               b' | a fake fixture entry for this test\n'}, epoch)
        leak_compressed = self.root / 'leak-project.tar.zst'
        bundler.compress_tar(leak_project, leak_compressed)
        rewrite_asset(bad, 'sources-project.tar.zst', leak_compressed.read_bytes())
        self.refuses('R5 publish finding', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        bad = broken('r5-release-bad')
        placeholder = self.root / 'placeholder-project.tar'
        tar(placeholder, {**project_files,
                          'project/brand/brand.conf':
                              b'# SPDX-License-Identifier: LicenseRef-waylinux-brand-proposed\n'}, epoch)
        placeholder_compressed = self.root / 'placeholder-project.tar.zst'
        bundler.compress_tar(placeholder, placeholder_compressed)
        rewrite_asset(bad, 'sources-project.tar.zst', placeholder_compressed.read_bytes())
        self.refuses('R5 release licence', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        bad = broken('r6-bad')
        rewrite_tar(bad, 'sources-kernel.tar', {'kernel/series/0001.patch': None})
        self.refuses('R6 kernel member set', lambda: check.verify(SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        bad = broken('r7-bad')
        with (bad / shard).open('ab') as stream:
            stream.write(b'extra')
        self.refuses('R7 asset digest', lambda: check.verify(SimpleNamespace(**{**vars(verdict), 'bundle': bad})))
        bad = broken('r7-field-bad')
        manifest = bad / 'SOURCES-MANIFEST'
        manifest.write_text(manifest.read_text().replace(
            'project sources-project.tar.zst', 'project absent.tar.zst'))
        self.refuses('R7 manifest field', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        bad = broken('r7-project-kind')
        manifest = bad / 'SOURCES-MANIFEST'
        manifest.write_text(manifest.read_text().replace(
            'project sources-project.tar.zst', 'project SOURCES-INDEX.tsv'))
        self.refuses('R7 manifest field', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        bad = broken('r7-asset-alias')
        manifest = bad / 'SOURCES-MANIFEST'
        manifest.write_text(manifest.read_text().replace(
            'notices notices.tar.zst', 'notices sources-project.tar.zst'))
        self.refuses('R7 manifest field', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))

        bad = broken('surplus-debian-member')
        rewrite_tar(bad, shard, {'pool/main/z/extra.bin': b'extra'})
        self.refuses('R3 source member set', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        bad = broken('surplus-kernel-member')
        rewrite_tar(bad, 'sources-kernel.tar', {'kernel/extra': b'extra'})
        self.refuses('R6 kernel member set', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        for name, data in (('extra.tar', b''), ('extra.sh', b'#!/bin/sh\n')):
            bad = broken('surplus-' + name)
            asset = bad / name
            if name.endswith('.tar'):
                tar(asset, {'x': b'x'}, epoch)
            else:
                asset.write_bytes(data)
            data = asset.read_bytes()
            with (bad / 'SOURCES-MANIFEST').open('a') as stream:
                stream.write(f'asset {name} {len(data)} {sha(data)}\n')
            self.refuses('R7 asset set', lambda bad=bad: check.verify(SimpleNamespace(
                **{**vars(verdict), 'bundle': bad})))
        bad = broken('shard-gap')
        (bad / shard).rename(bad / 'sources-debian-part002.tar')
        manifest = bad / 'SOURCES-MANIFEST'
        manifest.write_text(manifest.read_text().replace(shard, 'sources-debian-part002.tar'))
        self.refuses('R7 shard set', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))
        for label, old, new, reason in (
                ('unknown-field', 'outer_commit ' + 'a' * 40,
                 'run-command ignored\nouter_commit ' + 'a' * 40, 'R7 manifest field'),
                ('wrong-pin', 'inrelease-debian-trixie ' + pins[1].split()[-1],
                 'inrelease-debian-trixie ' + 'b' * 64, 'R1 manifest pin'),
                ('bad-commit', 'outer_commit ' + 'a' * 40,
                 'outer_commit wrong', 'R7 manifest field'),
                ('bad-image-digest', 'image_manifest_sha256 ' + sha(b'fixture\n'),
                 'image_manifest_sha256 wrong', 'R7 manifest field')):
            bad = broken(label)
            manifest = bad / 'SOURCES-MANIFEST'
            manifest.write_text(manifest.read_text().replace(old, new))
            self.refuses(reason, lambda bad=bad: check.verify(SimpleNamespace(
                **{**vars(verdict), 'bundle': bad})))
        for config in ('image/kernel.config', 'image/secureboot/kernel.config'):
            bad = broken('misplaced-' + config.replace('/', '-'))
            rewrite_tar(bad, 'sources-kernel.tar', {config: None})
            rewrite_tar(bad, shard, {config: project_files['project/' + config]})
            self.refuses('R3 source member set', lambda bad=bad: check.verify(SimpleNamespace(
                **{**vars(verdict), 'bundle': bad})))
        bad = broken('surplus-notice')
        added = self.root / 'added-notice.tar'
        tar(added, {**notice_files, 'other/surplus': b'extra'}, epoch)
        compressed = self.root / 'added-notice.tar.zst'
        bundler.compress_tar(added, compressed)
        rewrite_asset(bad, 'notices.tar.zst', compressed.read_bytes())
        self.refuses('R4 notice member set', lambda: check.verify(SimpleNamespace(
            **{**vars(verdict), 'bundle': bad})))

        # The complete path starts at the package's qcow2, not at a caller's
        # independently prepared root archive. The pinned binary indexes are
        # carried in the bundle and both manifests are signed with a test key.
        root_files.update({
            './etc/way/image-manifest':
                ('format=1\nouter_commit=' + 'a' * 40 + '\ndist=debian\n'
                 'archive_snapshot=' + snapshot + '\n').encode(),
            './etc/way/distribution-packages': b'example\t1\n',
            './etc/way/archive-snapshot':
                ('snapshot=' + snapshot + '\npackages=1\n' + ''.join(
                    line.split()[-1] + '  ' + fetcher.inrelease_path(
                        signed, snapshot, line.split()[1]).name + '\n'
                    for line in pins[1:])).encode(),
        })
        tar(root_tar, root_files, epoch, gzip=True)
        for key, data in binary_indexes.items():
            (cache / 'indexes' / key).write_bytes(data)
        image = fixture_image(self.root, root_files)
        vars_asset = self.root / 'fixture-vars.fd'
        vars_asset.write_bytes(b'vars')
        image_manifest.write_text(
            'WAYPREVIEW01\nversion fixture\nform qcow2\n'
            f'image {image.name} {image.stat().st_size} {sha(image.read_bytes())}\n'
            'groups 2\ngroup image\nassets 1\n'
            f'asset {image.name} {image.stat().st_size} {sha(image.read_bytes())}\n'
            'group vars\nassets 1\n'
            f'asset {vars_asset.name} {vars_asset.stat().st_size} '
            f'{sha(vars_asset.read_bytes())}\n')
        complete_a, complete_b = self.root / 'bound-a', self.root / 'bound-b'
        complete_options = {**vars(options), 'full': True, 'image_disk': image,
                            'own': None, 'vars': True, 'companion': 'extra=2'}
        self.assertEqual(bundler.bundle(SimpleNamespace(**{**complete_options,
                                                           'output': complete_a})), (1, 2, 6, 1))
        self.assertEqual(bundler.bundle(SimpleNamespace(**{**complete_options,
                                                           'output': complete_b})), (1, 2, 6, 1))
        self.assertEqual({p.relative_to(complete_a).as_posix(): sha(p.read_bytes())
                          for p in complete_a.rglob('*') if p.is_file()},
                         {p.relative_to(complete_b).as_posix(): sha(p.read_bytes())
                          for p in complete_b.rglob('*') if p.is_file()})

        with tempfile.TemporaryDirectory(prefix='way-source-key-') as keydir:
            key = Path(keydir) / 'key'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '',
                            '-C', 'source-test', '-f', str(key)], check=True, capture_output=True)
            signers = self.root / 'signers'
            signers.write_text('way-preview ' + key.with_suffix('.pub').read_text())
            environment = {**os.environ, 'TMPDIR': str(self.root),
                           'WL_PREVIEW_TEST_KEYDIR': keydir}

            def sign(path):
                result = subprocess.run(['sh', str(ROOT / 'tools/preview/sign'), str(path),
                                         str(key)], capture_output=True, env=environment,
                                        timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr.decode())

            def verify(folder, manifest=image_manifest, disk=image):
                return subprocess.run(['sh', str(ROOT / 'tools/preview/verify-sources'),
                                       '--image', str(manifest), '--disk', str(disk),
                                       '--pins', str(pin_path),
                                       str(folder / 'SOURCES-MANIFEST'), str(signers)],
                                      capture_output=True, env=environment, timeout=180)

            sign(image_manifest)
            sign(complete_a / 'SOURCES-MANIFEST')
            result = verify(complete_a)
            self.assertEqual(result.returncode, 0, result.stderr.decode()[-1200:])
            self.assertIn(b'verify-sources: PASS', result.stdout.splitlines()[-1])
            partial = subprocess.run(
                ['sh', str(ROOT / 'tools/preview/verify-sources'), '--image',
                 str(image_manifest), str(complete_a / 'SOURCES-MANIFEST'), str(signers)],
                capture_output=True, env=environment, timeout=60)
            self.assertEqual(partial.returncode, 2, partial.stderr.decode())
            self.assertIn(b'NOT checked: the image asset', partial.stdout.splitlines()[-1])

            alias = complete_a / 'OTHER-MANIFEST'
            alias.write_bytes((complete_a / 'SOURCES-MANIFEST').read_bytes())
            sign(alias)
            result = subprocess.run(
                ['sh', str(ROOT / 'tools/preview/verify-sources'), '--image',
                 str(image_manifest), '--disk', str(image), '--pins', str(pin_path),
                 str(alias), str(signers)], capture_output=True, env=environment, timeout=60)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertIn(b'needs a file named SOURCES-MANIFEST', result.stderr)
            alias.unlink()
            Path(str(alias) + '.sig').unlink()

            other_manifest = self.root / 'other-image-manifest'
            other_manifest.write_bytes(image_manifest.read_bytes().replace(
                b'version fixture\n', b'version other\n'))
            sign(other_manifest)
            result = verify(complete_a, other_manifest)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertIn(b'belongs to another image', result.stderr)

            unsigned_manifest = self.root / 'unsigned-image' / 'MANIFEST'
            unsigned_manifest.parent.mkdir()
            unsigned_manifest.write_bytes(image_manifest.read_bytes())
            result = verify(complete_a, unsigned_manifest)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertIn(b"image manifest's signature file", result.stderr)

            # The source manifest may be correctly signed and bound to a signed
            # image manifest that stops before its declared last asset.
            truncated_manifest = self.root / 'truncated-image-manifest'
            truncated_manifest.write_bytes(b''.join(
                image_manifest.read_bytes().splitlines(keepends=True)[:-1]))
            sign(truncated_manifest)
            truncated_bundle = self.root / 'bound-truncated-image'
            shutil.copytree(complete_a, truncated_bundle)
            truncated_source = truncated_bundle / 'SOURCES-MANIFEST'
            truncated_source.write_text(truncated_source.read_text().replace(
                sha(image_manifest.read_bytes()), sha(truncated_manifest.read_bytes())))
            sign(truncated_source)
            result = verify(truncated_bundle, truncated_manifest)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertIn(b'is not a whole preview manifest', result.stderr)

            missing = self.root / 'bound-missing-source'
            shutil.copytree(complete_a, missing)
            rewrite_tar(missing, shard, {'pool/main/e/example/example_1.dsc': None})
            sign(missing / 'SOURCES-MANIFEST')
            result = verify(missing)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertIn(b'R3 source member set', result.stderr)

            changed = self.root / 'bound-changed-notice'
            shutil.copytree(complete_a, changed)
            altered_notice = self.root / 'changed-notice.tar'
            tar(altered_notice, {**notice_files, 'copyright/example': b'changed'}, epoch)
            altered_zst = self.root / 'changed-notice.tar.zst'
            bundler.compress_tar(altered_notice, altered_zst)
            rewrite_asset(changed, 'notices.tar.zst', altered_zst.read_bytes())
            sign(changed / 'SOURCES-MANIFEST')
            result = verify(changed)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertIn(b'R4 copyright notice', result.stderr)

            changed_root = dict(root_files)
            changed_root['./var/lib/dpkg/status'] = status.replace(b'Version: 1\n',
                                                                    b'Version: 9\n')
            changed_root['./etc/way/distribution-packages'] = b'example\t9\n'
            changed_image = fixture_image(self.root, changed_root, 'changed.qcow2')
            changed_manifest = self.root / 'changed-image-manifest'
            changed_manifest.write_bytes(image_manifest.read_bytes().replace(
                image.name.encode(), changed_image.name.encode()).replace(
                    str(image.stat().st_size).encode(),
                    str(changed_image.stat().st_size).encode()).replace(
                    sha(image.read_bytes()).encode(),
                    sha(changed_image.read_bytes()).encode()))
            sign(changed_manifest)
            version_bundle = self.root / 'bound-changed-version'
            shutil.copytree(complete_a, version_bundle)
            source_manifest = version_bundle / 'SOURCES-MANIFEST'
            source_manifest.write_text(source_manifest.read_text().replace(
                sha(image_manifest.read_bytes()), sha(changed_manifest.read_bytes())))
            sign(source_manifest)
            result = verify(version_bundle, changed_manifest, changed_image)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertIn(b'R2 pinned main package', result.stderr)

    def test_serial_fetch_keeps_only_verified_bytes(self):
        cache = self.root / 'cache'
        cache.mkdir()
        target = cache / 'pool/main/e/example/example.dsc'
        url = 'https://snapshot.debian.org/archive/debian/import/pool/main/e/example/example.dsc'

        class Reply(io.BytesIO):
            def geturl(self):
                return url

        class Opener:
            def __init__(self, data):
                self.data = data

            def open(self, _request, timeout):
                self_test.assertEqual(timeout, 45)
                return Reply(self.data)

        self_test = self
        original = fetcher.OPENER
        try:
            fetcher.OPENER = Opener(b'bad')
            self.refuses('source response digest', lambda: fetcher.fetch(
                url, target, (3, sha(b'good')), cache))
            self.assertFalse(target.exists())
            fetcher.OPENER = Opener(b'good')
            self.assertTrue(fetcher.fetch(url, target, (4, sha(b'good')), cache))
            self.assertFalse(fetcher.fetch(url, target, (4, sha(b'good')), cache))
            self.refuses('snapshot host', lambda: fetcher.fetch(
                'https://another.example.invalid/file', target, (4, sha(b'good')), cache))
        finally:
            fetcher.OPENER = original

    def test_fetch_redirect_and_total_deadline(self):
        cache = self.root / 'cache'
        cache.mkdir()
        target = cache / 'pool/main/e/example/example.dsc'
        url = 'https://snapshot.debian.org/archive/debian/import/pool/main/e/example/example.dsc'

        class Redirect:
            def open(self, request_obj, timeout):
                return fetcher.SameHost().redirect_request(
                    request_obj, None, 302, 'redirect', {},
                    'https://other.invalid/archive/debian/import/file')

        with mock.patch.object(fetcher, 'OPENER', Redirect()):
            self.refuses('snapshot host', lambda: fetcher.fetch(url, target,
                                                                 (4, sha(b'good')), cache))
        self.assertFalse(target.exists())

        class Slow(io.BytesIO):
            def geturl(self):
                return url
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                self.close()

        class SlowOpener:
            def open(self, _request, timeout):
                self_test.assertEqual(timeout, 45)
                return Slow(b'good')

        self_test = self
        with mock.patch.object(fetcher, 'OPENER', SlowOpener()), \
                mock.patch.object(fetcher.time, 'monotonic', side_effect=[0, 181]):
            self.refuses('source response time', lambda: fetcher.fetch(
                url, target, (4, sha(b'good')), cache))
        self.assertFalse(target.exists())

    def test_fetch_trickle_and_size_scaled_deadline(self):
        cache = self.root / 'cache'
        cache.mkdir()
        url = 'https://snapshot.debian.org/archive/debian/import/pool/main/e/example/example.dsc'

        class Response:
            def __init__(self, block, count):
                self.block, self.left = block, count
            def geturl(self):
                return url
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                pass
            def read(self, *_args):
                raise AssertionError('blocking read used')
            def read1(self, amount):
                assert amount <= 65536
                if not self.left:
                    return b''
                self.left -= 1
                return self.block

        class Opener:
            def __init__(self, block, count):
                self.block, self.count = block, count
            def open(self, _request, timeout):
                self_test.assertEqual(timeout, 45)
                return Response(self.block, self.count)

        self_test = self
        with mock.patch.object(fetcher, 'OPENER', Opener(b'g', 4)):
            self.assertTrue(fetcher.fetch(url, cache / 'small', (4, sha(b'gggg')), cache))
        block = b'\0' * 65536
        total = 64 * 1024 * 1024
        h = hashlib.sha256()
        for _ in range(total // len(block)):
            h.update(block)
        moments = iter([0])
        with mock.patch.object(fetcher, 'OPENER', Opener(block, total // len(block))), \
                mock.patch.object(fetcher.time, 'monotonic',
                                  side_effect=lambda: next(moments, 200)):
            self.assertTrue(fetcher.fetch(url, cache / 'large',
                                          (total, h.hexdigest()), cache))

    def test_review_input_boundaries(self):
        own = self.root / 'own.list'
        own.write_text('# example\n# a comment\nlocal-package\n')
        self.assertEqual(check.own_packages(own), frozenset({'local-package'}))
        own.write_text('local-package extra\n')
        self.refuses('R2 own package line', lambda: check.own_packages(own))

        selected = {'usr/share/doc/real/licence': b'licence'}
        links = {'usr/share/doc/example/copyright': 'step',
                 'usr/share/doc/example/step': '../real/licence'}
        self.assertEqual(check.copyright_for('example', selected, links), b'licence')
        source = {('rustc', '3'): {'Package': 'rustc', 'Version': '3'}}
        _installed, needed = check.closure(b'', None, source, b'# tool rustc 3+b1\n')
        self.assertIn(('rustc', '3'), needed)
        self.refuses('R3 companion source', lambda: check.closure(
            b'', None, source, vars_present=True))

        bad_root = self.root / 'bad-link-root.tar.gz'
        with tarfile.open(bad_root, 'w:gz') as archive:
            info = tarfile.TarInfo('./bad')
            info.type = tarfile.LNKTYPE
            info.linkname = './missing'
            archive.addfile(info)
        self.refuses('image hard link', lambda: check.image_tar(bad_root))
        with tarfile.open(bad_root, 'w:gz') as archive:
            info = tarfile.TarInfo('./bad')
            info.type = tarfile.CHRTYPE
            archive.addfile(info)
        self.refuses('image member kind', lambda: check.image_tar(bad_root))
        with tarfile.open(bad_root, 'w:gz') as archive:
            root = tarfile.TarInfo('.')
            root.size = 1
            archive.addfile(root, io.BytesIO(b'x'))
        self.refuses('image root member', lambda: check.image_tar(bad_root))
        scratch_link = self.root / 'scratch-link'
        scratch_link.symlink_to(self.root, target_is_directory=True)
        self.refuses('scratch directory', lambda: check.scratch(scratch_link).__enter__())
        self.refuses('scratch inside bundle', lambda: check.scratch(self.root, self.root).__enter__())
        original_scratch = check.DEFAULT_SCRATCH
        try:
            check.DEFAULT_SCRATCH = self.root / 'new-scratch'
            with check.scratch(check.DEFAULT_SCRATCH):
                self.assertTrue(check.DEFAULT_SCRATCH.is_dir())
        finally:
            check.DEFAULT_SCRATCH = original_scratch
        compressed = self.root / 'large-decoded.tar.gz'
        with gzip.open(compressed, 'wb') as output:
            output.write(b'x' * 4096)
        self.refuses('compressed bounds', lambda: self._consume_compressed(compressed))

        directory_project = self.root / 'directory-project.tar'
        with tarfile.open(directory_project, 'w') as archive:
            info = tarfile.TarInfo('project/folder')
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        self.refuses('R5 project member', lambda: check.project_archive(directory_project, 100))

        upstream = self.root / 'escape.tar.xz'
        with tarfile.open(upstream, 'w:xz') as archive:
            info = tarfile.TarInfo('linux-1.0.0/escape')
            info.type = tarfile.SYMTYPE
            info.linkname = '../outside'
            archive.addfile(info)
        self.refuses('R6 replay link root', lambda: check.replay_kernel(
            upstream, sha(upstream.read_bytes()), '1.0.0', {}, 'a' * 40, self.root))
        with tarfile.open(upstream, 'w:xz') as archive:
            directory = tarfile.TarInfo('linux-1.0.0/dir')
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            for filename, target in (('linux-1.0.0/dir/link', '../inside'),
                                     ('linux-1.0.0/dir/entry', 'link/../../escape')):
                info = tarfile.TarInfo(filename)
                info.type = tarfile.SYMTYPE
                info.linkname = target
                archive.addfile(info)
        self.refuses('R6 replay link root', lambda: check.replay_kernel(
            upstream, sha(upstream.read_bytes()), '1.0.0', {}, 'a' * 40, self.root))

        self.refuses('snapshot host', lambda: fetcher.snapshot_url(
            'https://snapshot.debian.org:8443/archive/debian/'))
        self.refuses('snapshot host', lambda: fetcher.snapshot_url(
            'https://user' + '@' + 'snapshot.debian.org/archive/debian/'))
        self.refuses('pins snapshot time', lambda: check.pins(self._pin('snapshot invalid\n')))
        self.refuses('bundle metadata', lambda: bundler.bundle(type('Args', (), {
            'epoch': -1, 'outer_commit': 'bad', 'output': self.root / 'never-created'})()))

        shard = self.root / 'bigger-than-gate.tar'
        tar(shard, {'file': b'big' * 1000})
        prior = check.GATE
        check.GATE = 1024
        try:
            self.assertIn('file', check.members(shard, 100, limit=check.MAX_ARCHIVE))
        finally:
            check.GATE = prior
        self.assertGreater(bundler.rounded(1, 'a' * 101), bundler.rounded(1, 'a' * 100))

    def test_release_on_real_tracked_export(self):
        names = tracked_paths(ROOT)
        files = {'project/' + name: (ROOT / name).read_bytes() for name in names}

        def export(path, contents):
            with tarfile.open(path, 'w', format=tarfile.GNU_FORMAT) as archive:
                for name, data in sorted(contents.items()):
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.mtime = len(data), 0o644, 100
                    info.uid = info.gid = 0
                    info.uname = info.gname = ''
                    archive.addfile(info, io.BytesIO(data))

        original = self.root / 'real-project.tar'
        export(original, files)
        self.refuses('R5 release licence', lambda: check.project_archive(
            original, 100, True, self.root))
        placeholder = b'LicenseRef-waylinux-brand-proposed'
        clean = {name: data.replace(placeholder, b'Apache-2.0') for name, data in files.items()
                 if name != 'project/LICENSES/other/LicenseRef-waylinux-brand-proposed'}
        clean['project/LICENSES/preferred/Apache-2.0'] = clean[
            'project/LICENSES/other/Apache-2.0']
        cleaned = self.root / 'clean-project.tar'
        export(cleaned, clean)
        self.assertEqual(len(check.project_archive(cleaned, 100, True, self.root)[0]), len(clean))

    def test_release_renamed_text_and_late_patch(self):
        base = {'project/COPYING': b'Copying terms\n',
                'project/tools/publish-check.sh':
                    b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n',
                'project/LICENSES/preferred/GPL-3.0':
                    (ROOT / 'LICENSES/preferred/GPL-3.0').read_bytes()}
        renamed = {'project/LICENSES/other/renamed':
                   b'Valid-License-Identifier: LicenseRef-waylinux-brand-proposed\n'}
        project = self.root / 'renamed-licence.tar'
        tar(project, {**base, **renamed})
        self.refuses('R5 release licence', lambda: check.project_archive(project, 100, True,
                                                                          self.root))
        late = (b'comment\n' * 31 + b'diff --git a/example.c b/example.c\n'
                b'@@ -0,0 +1 @@\n+// SPDX-License-Identifier: '
                b'LicenseRef-waylinux-brand-proposed\n')
        tar(project, {**base, 'project/notes/later.patch': late})
        self.refuses('R5 release licence', lambda: check.project_archive(project, 100, True,
                                                                          self.root))

    def test_release_rejects_placeholder_exception(self):
        project = self.root / 'exception-project.tar'
        tar(project, {
            'project/COPYING': b'Copying terms\n',
            'project/tools/publish-check.sh':
                b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later WITH '
                b'LicenseRef-waylinux-brand-proposed\n',
            'project/LICENSES/preferred/GPL-3.0':
                (ROOT / 'LICENSES/preferred/GPL-3.0').read_bytes(),
            'project/LICENSES/exceptions/LicenseRef-waylinux-brand-proposed':
                b'Exception terms\n',
        })
        self.assertTrue(check.project_archive(project, 100, False, self.root)[0])
        self.refuses('R5 release licence', lambda: check.project_archive(
            project, 100, True, self.root))

    def test_capture_limits_before_buffering(self):
        archive = self.root / 'capture.tar'
        tar(archive, {'indexes/unpinned-Sources.xz': b'x' * 600})
        self.refuses('R1 unexpected embedded index', lambda: check.members(
            archive, 100, capture={}, expected_indexes={'indexes/pinned-Sources.xz'}))
        tar(archive, {'indexes/one': b'a' * 600, 'indexes/two': b'b' * 600})
        self.refuses('R1 embedded index bounds', lambda: check.members(
            archive, 100, capture={}, expected_indexes={'indexes/one', 'indexes/two'},
            capture_limit=1024))
        tar(archive, {'copyright/one': b'a' * 600, 'copyright/two': b'b' * 600})
        self.refuses('R4 notice bounds', lambda: check.members(
            archive, 100, capture={}, capture_all=True, capture_limit=1024,
            total_limit=2048))
        self.refuses('R7 tar expanded size', lambda: check.members(
            archive, 100, total_limit=1024))
        tar(archive, {'kernel/linux.tar.xz': b'k' * 600})
        self.refuses('R6 kernel extraction size', lambda: check.members(
            archive, 100, extract={'kernel/linux.tar.xz': self.root / 'extracted'},
            extract_limit=512))

    def test_command_errors_refuse_cleanly(self):
        cases = (
            (check, 'verify', ['--bundle', 'bundle', '--root-tar', 'root', '--source-only']),
            (fetcher, 'plan', ['--root-tar', 'root', '--inrelease-dir', 'signed']),
            (notices, 'build', ['--root-tar', 'root', '--output', 'out', '--epoch', '100']),
            (bundler, 'bundle', ['--root-tar', 'root', '--inrelease-dir', 'signed',
                                 '--output', 'out', '--project-archive', 'project',
                                 '--kernel-tar', 'kernel', '--notices-tar', 'notices',
                                 '--image-manifest', 'manifest', '--outer-commit', 'a' * 40,
                                 '--epoch', '100']))
        errors = (zlib.error('bad gzip'), subprocess.TimeoutExpired('decoder', 1),
                  lzma.LZMAError('bad xz'), MemoryError('allocation refused'),
                  RecursionError('nested archive headers'))
        for module, function, argv in cases:
            for failure in errors:
                with self.subTest(module=module.__name__, failure=type(failure).__name__):
                    stderr = io.StringIO()
                    with mock.patch.object(module, function, side_effect=failure), \
                            mock.patch.object(sys, 'argv', ['command', *argv]), \
                            contextlib.redirect_stderr(stderr):
                        self.assertEqual(module.main(), 1)
                    self.assertIn('refused:', stderr.getvalue())

    def _pin(self, data):
        path = self.root / 'bad-pins'
        path.write_text(data)
        return path

    def _consume_compressed(self, path):
        with check.compressed_tar(path, 'gz', 8192, 1024, 30,
                                  'compressed bounds') as archive:
            list(archive)


if __name__ == '__main__':
    unittest.main(verbosity=2)
