#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host fixtures for the source verifier and notices builder."""
import hashlib
import importlib.util
import io
import lzma
from pathlib import Path
import resource
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load('check_sources', ROOT / 'tools/check-sources.py')
notices = load('make_notices', ROOT / 'tools/make-notices.py')
fetcher = load('fetch_sources', ROOT / 'tools/fetch-debian-sources.py')
bundler = load('bundle_sources', ROOT / 'tools/bundle-sources.py')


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
        self.temp = tempfile.TemporaryDirectory(prefix='way-sources-', dir=ROOT / 'local')
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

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
        self.refuses('R6 kernel series count', lambda: check.kernel_inputs(
            {k: v for k, v in project.items() if not k.endswith('0053.patch')},
            anchors, proofs, fields, selected, sha(b'kernel')))
        self.refuses('R6 kernel tarball', lambda: check.kernel_inputs(
            project, anchors, {**proofs, 'kernel/linux.tar.xz': (6, sha(b'other!'))},
            fields, selected, sha(b'kernel')))
        self.refuses('R6 kernel config', lambda: check.kernel_inputs(
            project, anchors, {k: v for k, v in proofs.items() if k != 'kernel/.config'},
            fields, selected, sha(b'kernel')))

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
        self.refuses('R6 series tree replay', lambda: check.replay_kernel(
            upstream, sha(upstream.read_bytes()), '1.0.0',
            {'project/kernel/series/0001.patch': patch}, 'a' * 40, self.root))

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
            pin_lines.append('index ' + key + ' import ' + sha(signed_bytes))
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
                              indexes_only=True, offline=True)
        self.assertEqual((len(result['needed']), len(result['files'])), (5, 5))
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
                                   epoch=100, extra_source=[], vars=True)

        first, second = self.root / 'bundle-a', self.root / 'bundle-b'
        self.assertEqual(bundler.bundle(args(first)), (1, 5, 5, 1))
        self.assertEqual(bundler.bundle(args(second)), (1, 5, 5, 1))
        self.assertEqual({p.relative_to(first).as_posix(): sha(p.read_bytes())
                          for p in first.rglob('*') if p.is_file()},
                         {p.relative_to(second).as_posix(): sha(p.read_bytes())
                          for p in second.rglob('*') if p.is_file()})
        from types import SimpleNamespace
        verdict = SimpleNamespace(bundle=first, github_limit=True, pins=pin,
                                  root_tar=root_tar, own=None, vars=True, extra_source=[],
                                  source_only=True, kernel_sha=sha(kernel_data), release=False)
        self.assertEqual(check.verify(verdict), (1, 5))
        before = bundler.check.GATE
        bundler.check.GATE = 1024
        try:
            self.refuses('source package shard size', lambda: bundler.bundle(args(
                self.root / 'too-small')))
        finally:
            bundler.check.GATE = before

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
        archive_path.write_bytes(archive_path.read_bytes() + b'x')
        self.refuses('file kind or size', lambda: notices.source_copyright(record, self.root))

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


if __name__ == '__main__':
    unittest.main(verbosity=2)
