#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Debian image metadata, shaped like the image builder's records."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  select the pinned image tools for the disk fixture
TOOL = ROOT / 'tools/sbom.py'
HASH = 'a' * 64


class SbomTest(unittest.TestCase):
    def setUp(self):
        scratch_root = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-sbom-test'))
        scratch_root.mkdir(parents=True, exist_ok=True)
        self.scratch = tempfile.TemporaryDirectory(prefix='way-sbom-test-', dir=scratch_root)
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        snapshot = next(line.split()[1] for line in
                        (ROOT / 'tools/instance/debian/archive-pins').read_text().splitlines()
                        if line.startswith('snapshot '))
        env = (ROOT / 'tools/instance/debian/image.env').read_text()
        urls = {line.split('=', 1)[0]: line.split('=', 1)[1].strip('"')
                for line in env.splitlines() if line.startswith(('WL_ARCHIVE_URL=',
                                                                  'WL_ARCHIVE_SECURITY_URL='))}
        addresses = {value.rstrip('/').rsplit('/', 1)[-1]: value.removeprefix('https://')
                     for value in urls.values()}
        indexes = []
        for line in (ROOT / 'tools/instance/debian/archive-pins').read_text().splitlines():
            if not line.startswith('index '):
                continue
            _, pair, _, digest = line.split()
            archive, suite = pair.split('/', 1)
            name = f'{addresses[archive]}/{snapshot}/dists/{suite}/InRelease'.replace('/', '_')
            indexes.append(f'{digest}  {name}\n')
        self.metadata = self.root / 'metadata'
        for name in ('var/lib/dpkg', 'etc/way'):
            (self.metadata / name).mkdir(parents=True)
        self.put('var/lib/dpkg/status',
                 'Package: libc6\nStatus: install ok installed\nVersion: 2.41-12\n'
                 'Architecture: amd64\nSource: glibc (2.41-12)\nConffiles:\n\n'
                 'Package: waylinux-brand\nStatus: install ok installed\nVersion: 1.0\n'
                 'Architecture: all\n\n'
                 'Package: waylinux-base-files\nStatus: install ok installed\nVersion: 1.0\n'
                 'Architecture: all\n\n')
        self.put('etc/way/distribution-packages',
                 'libc6\t2.41-12\nwaylinux-base-files\t1.0\nwaylinux-brand\t1.0\n')
        self.put('etc/way/image-manifest',
                 'format=1\nouter_commit=' + 'b' * 40 + '\n'
                 'kernel_commit=' + 'c' * 40 + '\nkernel_release=7.3.4-way+\n'
                 'base=desktop\ndist=debian\n'
                 'archive_snapshot=' + snapshot + '\n' + HASH + '  kernel/bzImage\n'
                 + HASH + '  bin/wayagent\n' + HASH + '  bin/way-agent-run\n')
        self.put('etc/way/archive-snapshot',
                 f'snapshot={snapshot}\nkind=standard\npackages=3\n'
                 'own=waylinux-brand=1.0\nown=waylinux-base-files=1.0\n'
                 + ''.join(indexes))
        self.put('etc/way/guest-built',
                 '# Built in the image builder\n# tool gcc 14.2.0\n'
                 + HASH + '  /opt/way-ask/bin/wayllm-broker\n')
        self.index = self.root / 'SOURCES-INDEX.tsv'
        self.policy = self.root / 'programs.policy'
        self.policy.write_text('[wayagent]\nrecipe = w1\nbuilt = bin/wayagent\n'
                               'path = /usr/lib/way-w1/wayagent\n'
                               '[wayllm-broker]\nrecipe = ask\nbuilt = product/bin/wayllm-broker\n'
                               'path = /opt/way-ask/bin/wayllm-broker\n')
        self.index.write_text(
            'kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\tshard\tpath\tbytes\tsha256\n'
            'installed\tlibc6\t2.41-12\tglibc\t2.41-12\tsources-debian-part001.tar\t'
            'pool/main/g/glibc/glibc_2.41-12.dsc\t123\t' + HASH + '\n')
        self.output = self.root / 'sbom.json'

    def put(self, name, value):
        (self.metadata / name).write_text(value)

    def run_tool(self, command, index=True, epoch='1795910400', strict=False, image=None):
        cmd = [sys.executable, '-I', '-B', str(TOOL), command,
               '--image', str(image)] if image else [
                   sys.executable, '-I', '-B', str(TOOL), command,
                   '--metadata-dir', str(self.metadata)]
        cmd.extend(['--epoch', epoch, '--output', str(self.output),
                    '--programs-policy', str(self.policy)])
        if index:
            cmd.extend(['--source-index', str(self.index)])
        if strict:
            cmd.append('--strict-policy')
        return subprocess.run(cmd, capture_output=True, text=True)

    def split_boot_image(self):
        kernel = b'boot partition kernel\n'
        manifest = self.metadata / 'etc/way/image-manifest'
        manifest.write_text(manifest.read_text().replace(
            HASH + '  kernel/bzImage',
            hashlib.sha256(kernel).hexdigest() + '  kernel/bzImage'))
        root = self.root / 'image-root'
        boot = self.root / 'image-boot'
        for path in self.metadata.rglob('*'):
            if path.is_file():
                target = root / path.relative_to(self.metadata)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
        for name, data in {'boot/vmlinuz-7.3.4-way+': b'stale root kernel\n',
                           'usr/lib/modules/7.3.4-way+/modules.dep': b'',
                           'opt/way-ask/bin/wayllm-broker': b'program\n'}.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        boot.mkdir()
        (boot / 'vmlinuz-7.3.4-way+').write_bytes(kernel)
        root_fs = self.root / 'root.ext4'
        boot_fs = self.root / 'boot.ext4'
        raw = self.root / 'image.raw'
        for path, size, tree in ((root_fs, 32, root), (boot_fs, 8, boot)):
            with path.open('wb') as stream:
                stream.truncate(size * 1024 * 1024)
            subprocess.run(['mkfs.ext4', '-F', '-q', '-d', str(tree), str(path)],
                           check=True, capture_output=True)
        with raw.open('wb') as stream:
            stream.truncate(64 * 1024 * 1024)
        subprocess.run(['sgdisk', '-o', '-n', '1:2048:67583',
                        '-t', '1:4f68bce3-e8cd-4db1-96e7-fbcaf984b709',
                        '-n', '2:67584:83967',
                        '-t', '2:bc13c2ff-59e6-4262-a352-b275fd6f7172', str(raw)],
                       check=True, capture_output=True)
        for path, offset in ((root_fs, '1'), (boot_fs, '33')):
            subprocess.run(['dd', 'if=' + str(path), 'of=' + str(raw), 'bs=1M',
                            'seek=' + offset, 'conv=notrunc', 'status=none'], check=True)
        image = self.root / 'split-boot.qcow2'
        subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
                        str(raw), str(image)], check=True, capture_output=True)
        return image

    def test_image_kernel_comes_from_boot_partition(self):
        image = self.split_boot_image()
        result = self.run_tool('generate', image=image)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.run_tool('verify', image=image).returncode, 0)

    def test_determinism_and_inventory(self):
        self.assertEqual(self.run_tool('generate').returncode, 0)
        first = self.output.read_bytes()
        self.assertEqual(self.run_tool('generate').returncode, 0)
        self.assertEqual(first, self.output.read_bytes())
        self.assertEqual(self.run_tool('verify').returncode, 0)
        doc = json.loads(first)
        self.assertEqual(doc['spdxVersion'], 'SPDX-2.3')
        self.assertEqual(len(doc['packages']), 9)
        self.assertEqual(len(doc['relationships']), 10)
        self.assertEqual({p['name'] for p in doc['packages']},
                         {'way-os-preview-image', 'libc6', 'waylinux-brand',
                          'waylinux-base-files', 'wayagent', 'wayllm-broker',
                          'way-agent-run', 'linux', 'linux-modules'})
        self.assertEqual(next(p for p in doc['packages'] if p['name'] == 'libc6')['licenseDeclared'],
                         'NOASSERTION')
        self.assertIn('pool/main/g/glibc/', next(p for p in doc['packages']
                                                if p['name'] == 'libc6')['sourceInfo'])
        self.assertEqual(next(p for p in doc['packages'] if p['name'] == 'waylinux-brand')['licenseDeclared'],
                         'NOASSERTION')
        self.assertEqual(next(p for p in doc['packages'] if p['name'] == 'linux')['licenseDeclared'],
                         'GPL-2.0-only')
        self.assertIn('Apache-2.0', next(p for p in doc['packages']
                                        if p['name'] == 'wayllm-broker')['licenseComments'])

    def test_image_contains_every_component(self):
        self.assertEqual(self.run_tool('generate').returncode, 0)
        doc = json.loads(self.output.read_bytes())
        image = next(p for p in doc['packages'] if p['name'] == 'way-os-preview-image')
        self.assertEqual([r for r in doc['relationships']
                          if r['relationshipType'] == 'DESCRIBES'],
                         [dict(spdxElementId='SPDXRef-DOCUMENT', relationshipType='DESCRIBES',
                               relatedSpdxElement=image['SPDXID'])])
        self.assertEqual({r['relatedSpdxElement'] for r in doc['relationships']
                          if r['spdxElementId'] == image['SPDXID'] and
                          r['relationshipType'] == 'CONTAINS'},
                         {p['SPDXID'] for p in doc['packages'] if p is not image})
        self.assertIn(dict(spdxElementId='SPDXRef-Project-Kernel',
                           relationshipType='CONTAINS',
                           relatedSpdxElement='SPDXRef-Project-Kernel-Modules'),
                      doc['relationships'])

    def test_namespace_does_not_depend_on_creation_time(self):
        self.assertEqual(self.run_tool('generate').returncode, 0)
        first = json.loads(self.output.read_bytes())
        self.assertEqual(self.run_tool('generate', epoch='1700000000').returncode, 0)
        second = json.loads(self.output.read_bytes())
        self.assertNotEqual(first['creationInfo']['created'], second['creationInfo']['created'])
        first['creationInfo']['created'] = second['creationInfo']['created']
        self.assertEqual(first, second)

    def test_same_named_installed_programs_have_unique_ids(self):
        manifest = (self.metadata / 'etc/way/image-manifest').read_text()
        self.put('etc/way/image-manifest', manifest + HASH + '  bin/way-ai-setup\n'
                 + HASH + '  bin/way-ai-setup-client\n')
        self.policy.write_text(self.policy.read_text() +
                               '[way-ai-setup]\nrecipe = image\nbuilt = bin/way-ai-setup\n'
                               'path = /usr/lib/way-image/way-ai-setup\n'
                               '[way-ai-setup-client]\nrecipe = image\n'
                               'built = bin/way-ai-setup-client\n'
                               'path = /usr/local/bin/way-ai-setup\n')
        self.assertEqual(self.run_tool('generate').returncode, 0)
        packages = json.loads(self.output.read_bytes())['packages']
        duplicates = [p for p in packages if p['name'] == 'way-ai-setup']
        self.assertEqual(len(duplicates), 2)
        self.assertEqual(len({p['SPDXID'] for p in packages}), len(packages))

    def test_missing_package_or_program_fails_verifier(self):
        self.assertEqual(self.run_tool('generate').returncode, 0)
        original = self.output.read_bytes()
        for name in ('libc6', 'wayagent', 'way-agent-run', 'linux',
                     'linux-modules', 'way-os-preview-image'):
            doc = json.loads(original)
            removed = next(p['SPDXID'] for p in doc['packages'] if p['name'] == name)
            doc['packages'] = [p for p in doc['packages'] if p['SPDXID'] != removed]
            doc['relationships'] = [r for r in doc['relationships']
                                    if r['relatedSpdxElement'] != removed]
            self.output.write_text(json.dumps(doc))
            self.assertNotEqual(self.run_tool('verify').returncode, 0, name)

    def test_package_version_changes_sbom(self):
        self.assertEqual(self.run_tool('generate').returncode, 0)
        original = self.output.read_bytes()
        status = (self.metadata / 'var/lib/dpkg/status').read_text().replace('2.41-12', '2.41-13')
        self.put('var/lib/dpkg/status', status)
        self.put('etc/way/distribution-packages',
                 (self.metadata / 'etc/way/distribution-packages').read_text().replace('2.41-12', '2.41-13'))
        self.index.write_text(self.index.read_text().replace('2.41-12', '2.41-13'))
        self.assertNotEqual(self.run_tool('verify').returncode, 0)
        self.assertEqual(self.run_tool('generate').returncode, 0)
        self.assertNotEqual(original, self.output.read_bytes())

    def test_record_mismatch_and_missing_pinned_source_refuse(self):
        self.put('etc/way/distribution-packages', 'libc6\t2.41-12\n')
        self.assertNotEqual(self.run_tool('generate').returncode, 0)
        self.put('etc/way/distribution-packages',
                 'libc6\t2.41-12\nwaylinux-base-files\t1.0\nwaylinux-brand\t1.0\n')
        self.index.write_text(self.index.read_text().splitlines()[0] + '\n')
        self.assertNotEqual(self.run_tool('generate').returncode, 0)

    def test_guest_record_missing_policy_program_refuses(self):
        self.put('etc/way/guest-built', '# tool gcc 14.2.0\n')
        self.assertNotEqual(self.run_tool('generate').returncode, 0)

    def test_partial_agentic_program_set_refuses(self):
        manifest = (self.metadata / 'etc/way/image-manifest').read_text()
        self.put('etc/way/image-manifest', manifest + HASH + '  bin/way-agentic\n')
        self.policy.write_text(self.policy.read_text() +
                               '[way-agentic]\nrecipe = agentic\nbuilt = bin/way-agentic\n'
                               'path = /usr/lib/way-agentic/way-agentic\n'
                               '[console-drain]\nrecipe = agentic\n'
                               'built = bin/console-drain\n'
                               'path = /usr/lib/way-agentic/console-drain\n')
        result = self.run_tool('generate')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('console-drain', result.stderr)

    def test_kernel_manifest_row_required(self):
        manifest = (self.metadata / 'etc/way/image-manifest').read_text()
        self.put('etc/way/image-manifest', manifest.replace(HASH + '  kernel/bzImage\n', ''))
        result = self.run_tool('generate')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('kernel/bzImage', result.stderr)

    def test_sealed_package_count_has_distinct_message(self):
        path = self.metadata / 'etc/way/archive-snapshot'
        path.write_text(path.read_text().replace('packages=3', 'packages=2'))
        result = self.run_tool('generate')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('package count', result.stderr)

    def test_sealed_index_mismatch_refuses(self):
        path = self.metadata / 'etc/way/archive-snapshot'
        path.write_text(path.read_text().replace('  ', '  missing-', 1))
        self.assertNotEqual(self.run_tool('generate').returncode, 0)

    def test_historical_image_uses_its_own_package_record(self):
        status = (self.metadata / 'var/lib/dpkg/status').read_text()
        self.put('var/lib/dpkg/status', status.split('Package: waylinux-brand')[0])
        self.put('etc/way/distribution-packages', 'libc6\t2.41-12\n')
        record = (self.metadata / 'etc/way/archive-snapshot').read_text()
        self.put('etc/way/archive-snapshot',
                 '\n'.join(line for line in record.splitlines()
                           if not line.startswith('own=') and not line.startswith('packages='))
                 .replace('kind=standard', 'kind=standard\npackages=1') + '\n')
        self.assertEqual(self.run_tool('generate').returncode, 0)
        self.assertEqual(len(json.loads(self.output.read_bytes())['packages']), 7)


if __name__ == '__main__':
    unittest.main(verbosity=2)
