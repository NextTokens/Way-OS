#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host fixtures for the source verifier and notices builder."""
import hashlib
import importlib.util
import io
import lzma
from pathlib import Path
import tarfile
import shutil
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load('check_sources', ROOT / 'tools/check-sources.py')
notices = load('make_notices', ROOT / 'tools/make-notices.py')


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


class SourceCases(unittest.TestCase):
    def setUp(self):
        self.root = Path('local/tmp/way-sources/test-scratch')
        self.root.mkdir(exist_ok=True)

    def tearDown(self):
        shutil.rmtree('local/tmp/way-sources/test-scratch')

    def refuses(self, reason, call):
        with self.assertRaisesRegex(Exception, reason):
            call()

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
        pins = self.root / 'pins'
        pins.write_text('snapshot now\nindex debian/trixie import ' + 'a' * 64 + '\n')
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
        self.assertEqual(len(check.closure(status, binary, source, b'# tool rustc 3\n', True)[1]), 4)
        for missing, guest, vars_present in ((('unicode-data', '2'), b'# tool rustc 3\n', True),
                                             (('rustc', '3'), b'# tool rustc 3\n', True),
                                             (('edk2', '2025.02-8+deb13u1'), b'# tool rustc 3\n', True)):
            self.refuses('R3 source stanza', lambda missing=missing, guest=guest,
                         vars_present=vars_present: check.closure(
                             status, binary, {k: v for k, v in source.items() if k != missing},
                             guest, vars_present))
        shard = self.root / 'shard.tar'
        tar(shard, {'pool/main/e/example/example_1.dsc': b'dsc'})
        self.assertNotIn('pool/main/e/example/example_1.orig.tar.xz', check.members(shard))
        tar(shard, {'pool/main/e/example/example_1.orig.tar.xz': b'bad'})
        self.assertNotEqual(check.members(shard)['pool/main/e/example/example_1.orig.tar.xz'][:2],
                            (4, sha(b'orig')))

    def test_r4_copyright_links_and_notices(self):
        selected = {'usr/share/doc/real/copyright': b'Licence /usr/share/common-licenses/GPL-3\n',
                    'usr/share/common-licenses/GPL-3': b'GPL text'}
        links = {'usr/share/doc/example': '../real',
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
        tar(root_tar, {'./var/lib/dpkg/status': status}, gzip=True)
        self.refuses('R4 copyright absent', lambda: notices.build(root_tar, notice, 100))

    def test_r5_project_rules(self):
        project = self.root / 'project.tar'
        tar(project, {'project/COPYING': b'terms',
                      'project/tools/publish-check.sh':
                          b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n',
                      'project/tools/new.py': b'print(1)\n'})
        self.refuses('R5 project check', lambda: check.project_archive(project, 100))
        tar(project, {'project/COPYING': b'terms',
                      'project/tools/publish-check.sh':
                          b'#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n',
                      'project/brand/brand.conf': b'LicenseRef-waylinux-brand-proposed'})
        self.refuses('R5 release licence', lambda: check.project_archive(project, 100, True))

    def test_r6_kernel_inputs(self):
        shard = self.root / 'kernel.tar'
        tar(shard, {'kernel/linux.tar.xz': b'kernel', 'kernel/.config': b'CONFIG_TEST=y',
                    'kernel/series/0001.patch': b'patch'})
        members = check.members(shard, 100)
        self.assertEqual(members['kernel/linux.tar.xz'][1], sha(b'kernel'))
        self.assertNotEqual(members['kernel/linux.tar.xz'][1], sha(b'changed'))
        self.assertNotIn('kernel/series/0002.patch', members)
        self.assertNotIn('kernel/.config', check.members(self._tar({'kernel/linux.tar.xz': b'kernel'})))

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
        shard.write_bytes(shard.read_bytes() + b'bad')
        self.refuses('R7 asset digest', lambda: check.manifest(self.root))
        self.refuses('R7 asset size', lambda: check.manifest(
            self.root, True)) if shard.stat().st_size > check.GATE else None


if __name__ == '__main__':
    unittest.main(verbosity=2)
