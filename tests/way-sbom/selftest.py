#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic Debian image metadata, shaped like the image builder's records."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  select the pinned image tools for the disk fixture
sys.path.insert(0, str(ROOT / 'tests/way-release'))
import fixtures as release_fixtures  # noqa: E402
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

    def run_tool(self, command, index=True, epoch='1795910400', strict=False, image=None,
                 kernel_cert=None, firmware_vars=None):
        if '/host-run/' in str(Path(sys.executable).resolve()):
            cmd = ['/bin/sh', '-eu', '-c',
                   'WL=$1; shift; . "$WL/tools/toolroot-select.sh"; '
                   'toolroot_select; toolroot_python_exec --site "$@"',
                   '--', str(ROOT), str(TOOL), command]
        else:
            cmd = [sys.executable, '-I', '-B', str(TOOL), command]
        cmd.extend(['--image', str(image)] if image else ['--metadata-dir', str(self.metadata)])
        cmd.extend(['--epoch', epoch, '--output', str(self.output),
                    '--programs-policy', str(self.policy)])
        if index:
            cmd.extend(['--source-index', str(self.index)])
        if strict:
            cmd.append('--strict-policy')
        if kernel_cert is not None:
            cmd.extend(['--kernel-cert', str(kernel_cert)])
        if firmware_vars is not None:
            cmd.extend(['--firmware-vars', str(firmware_vars)])
        return subprocess.run(cmd, capture_output=True, text=True)

    def make_qcow2(self, name, root_files, boot_files, symlinks=(), sparse_files=()):
        work = self.root / name
        root = work / 'image-root'
        boot = work / 'image-boot'
        for path in self.metadata.rglob('*'):
            if path.is_file():
                target = root / path.relative_to(self.metadata)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
        for rel, data in root_files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for rel, size in sparse_files:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('wb') as stream:
                stream.truncate(size)
        for rel, link_target in symlinks:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                target.unlink()
            target.symlink_to(link_target)
        boot.mkdir(parents=True, exist_ok=True)
        for rel, data in boot_files.items():
            target = boot / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        root_fs = work / 'root.ext4'
        boot_fs = work / 'boot.ext4'
        raw = work / 'image.raw'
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
        image = work / 'disk.qcow2'
        subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
                        str(raw), str(image)], check=True, capture_output=True)
        for temp_path in (root_fs, boot_fs, raw):
            temp_path.unlink()
        shutil.rmtree(root)
        shutil.rmtree(boot)
        return image

    def split_boot_image(self, name='split-boot', overrides=None, omit=(),
                         symlinks=(), sparse_files=()):
        kernel = b'boot partition kernel\n'
        broker = b'program\n'
        wayagent = b'staged wayagent\n'
        agent_run = b'#!/bin/sh\necho run\n'
        manifest_text = (self.metadata / 'etc/way/image-manifest').read_text()
        manifest_text = (manifest_text
                         .replace(HASH + '  kernel/bzImage',
                                  hashlib.sha256(kernel).hexdigest() + '  kernel/bzImage')
                         .replace(HASH + '  bin/wayagent',
                                  hashlib.sha256(wayagent).hexdigest() + '  bin/wayagent')
                         .replace(HASH + '  bin/way-agent-run',
                                  hashlib.sha256(agent_run).hexdigest() + '  bin/way-agent-run'))
        self.put('etc/way/image-manifest', manifest_text)
        guest_text = (self.metadata / 'etc/way/guest-built').read_text().replace(
            HASH + '  /opt/way-ask/bin/wayllm-broker',
            hashlib.sha256(broker).hexdigest() + '  /opt/way-ask/bin/wayllm-broker')
        self.put('etc/way/guest-built', guest_text)
        root_files = {
            'boot/vmlinuz-7.3.4-way+': b'stale root kernel\n',
            'usr/lib/modules/7.3.4-way+/modules.dep': b'',
            'opt/way-ask/bin/wayllm-broker': broker,
            'usr/lib/way-w1/wayagent': wayagent,
            'usr/lib/way-w1/way-agent-run': agent_run,
        }
        if overrides:
            root_files.update(overrides)
        for rel in omit:
            root_files.pop(rel, None)
        return self.make_qcow2(name, root_files, {'vmlinuz-7.3.4-way+': kernel},
                               symlinks=symlinks, sparse_files=sparse_files)

    def test_image_kernel_comes_from_boot_partition(self):
        image = self.split_boot_image()
        scratch = Path(os.environ.get('TMPDIR', ROOT / 'local/tmp/way-reprobuild-check'))
        before = set(scratch.glob('way-sbom-*')) if scratch.is_dir() else set()
        for strict in (False, True):
            result = self.run_tool('generate', strict=strict, image=image)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.run_tool('verify', strict=strict, image=image).returncode, 0)
        after = set(scratch.glob('way-sbom-*')) if scratch.is_dir() else set()
        self.assertEqual(before, after)
        doc = json.loads(self.output.read_bytes())
        agent_run = next(p for p in doc['packages'] if p['name'] == 'way-agent-run')
        self.assertIn('installed path /usr/lib/way-w1/way-agent-run', agent_run['sourceInfo'])

    def test_image_extracts_each_partition_once(self):
        image = self.split_boot_image('single-extract')
        probe = (
            'import importlib.util, json, pathlib, sys\n'
            'tool, check_path, image, index, pins, policy, out = map(pathlib.Path, sys.argv[1:])\n'
            's_spec = importlib.util.spec_from_file_location("way_sbom_probe", tool)\n'
            'sbom_mod = importlib.util.module_from_spec(s_spec)\n'
            's_spec.loader.exec_module(sbom_mod)\n'
            'c_spec = importlib.util.spec_from_file_location("way_pkg_probe", check_path)\n'
            'check_mod = importlib.util.module_from_spec(c_spec)\n'
            'c_spec.loader.exec_module(check_mod)\n'
            'reader = check_mod.load_reader()\n'
            'calls = []\n'
            'orig_ext4 = reader.ext4_partition\n'
            'def counting(*a, **kw):\n'
            '    calls.append([a[4].name, a[5][0]])\n'
            '    return orig_ext4(*a, **kw)\n'
            'reader.ext4_partition = counting\n'
            'check_mod.load_reader = lambda: reader\n'
            'orig_spec = sbom_mod.importlib.util.spec_from_file_location\n'
            'orig_mod = sbom_mod.importlib.util.module_from_spec\n'
            'class _L:\n'
            '    def exec_module(self, m): pass\n'
            'class _S:\n'
            '    loader = _L()\n'
            'sbom_mod.importlib.util.spec_from_file_location = lambda n, l: _S() if n == "way_package_check" else orig_spec(n, l)\n'
            'sbom_mod.importlib.util.module_from_spec = lambda sp: check_mod if isinstance(sp, _S) else orig_mod(sp)\n'
            'args = type("Args", (), dict(image=image, metadata_dir=None, source_index=index,\n'
            '    pins=pins, programs_policy=policy, strict_policy=True, epoch=1795910400, output=out))()\n'
            'assert sbom_mod.encoded(args)\n'
            'print(json.dumps(calls))\n'
        )
        result = subprocess.run(
            [sys.executable, '-I', '-B', '-c', probe,
             str(TOOL), str(ROOT / 'image/packages/check.py'), str(image),
             str(self.index), str(ROOT / 'tools/instance/debian/archive-pins'),
             str(self.policy), str(self.output)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [['root', 0], ['boot', 0]])

    def test_image_stale_guest_built_program_refuses(self):
        valid = self.split_boot_image('valid-broker')
        self.assertEqual(self.run_tool('generate', strict=True, image=valid).returncode, 0)
        rebuilt = b'rebuilt broker bytes\n'
        stale = self.split_boot_image('stale-broker',
                                      overrides={'opt/way-ask/bin/wayllm-broker': rebuilt})
        for strict in (False, True):
            for command in ('generate', 'verify'):
                result = self.run_tool(command, strict=strict, image=stale)
                self.assertNotEqual(result.returncode, 0, (strict, command))
                self.assertIn('/opt/way-ask/bin/wayllm-broker', result.stderr)
                self.assertIn('SHA-256 mismatch', result.stderr)
                self.assertIn(hashlib.sha256(rebuilt).hexdigest(), result.stderr)

    def test_image_stale_staged_programs_refuse(self):
        valid = self.split_boot_image('valid-staged')
        self.assertEqual(self.run_tool('generate', strict=True, image=valid).returncode, 0)
        for name, rel, expected_label in (
            ('stale-agent-run', 'usr/lib/way-w1/way-agent-run', 'staged bin/way-agent-run'),
            ('stale-wayagent', 'usr/lib/way-w1/wayagent', 'staged bin/wayagent'),
        ):
            stale = self.split_boot_image(name, overrides={rel: b'rebuilt staged bytes\n'})
            for strict in (False, True):
                for command in ('generate', 'verify'):
                    result = self.run_tool(command, strict=strict, image=stale)
                    self.assertNotEqual(result.returncode, 0, (name, strict, command))
                    self.assertIn('/' + rel, result.stderr)
                    self.assertIn(expected_label, result.stderr)
                    self.assertIn('SHA-256 mismatch', result.stderr)

    def test_image_missing_guest_and_staged_programs_refuse(self):
        valid = self.split_boot_image('valid-missing-base')
        self.assertEqual(self.run_tool('generate', strict=True, image=valid).returncode, 0)
        for name, rel in (
            ('missing-broker', 'opt/way-ask/bin/wayllm-broker'),
            ('missing-agent-run', 'usr/lib/way-w1/way-agent-run'),
            ('missing-wayagent', 'usr/lib/way-w1/wayagent'),
        ):
            broken = self.split_boot_image(name, omit=(rel,))
            for strict in (False, True):
                for command in ('generate', 'verify'):
                    result = self.run_tool(command, strict=strict, image=broken)
                    self.assertNotEqual(result.returncode, 0, (name, strict, command))
                    self.assertIn('/' + rel, result.stderr)
                    self.assertIn('missing', result.stderr)

    def test_image_symlink_oversized_and_unmapped_staged_refuse(self):
        # Leaf symlink pointing to a file with identical bytes must still be refused.
        agent_run = b'#!/bin/sh\necho run\n'
        leaf_sym = self.split_boot_image(
            'leaf-symlink',
            overrides={'usr/lib/way-w1/real-run': agent_run},
            omit=('usr/lib/way-w1/way-agent-run',),
            symlinks=(('usr/lib/way-w1/way-agent-run', 'real-run'),),
        )
        res = self.run_tool('generate', strict=True, image=leaf_sym)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/usr/lib/way-w1/way-agent-run', res.stderr)
        self.assertIn('symlink', res.stderr)

        # Symlink parent directory must be refused.
        parent_sym = self.split_boot_image(
            'parent-symlink',
            overrides={'opt/alt-w1/wayagent': b'staged wayagent\n',
                       'opt/alt-w1/way-agent-run': agent_run},
            omit=('usr/lib/way-w1/wayagent', 'usr/lib/way-w1/way-agent-run'),
            symlinks=(('usr/lib/way-w1', '/opt/alt-w1'),),
        )
        res = self.run_tool('generate', strict=True, image=parent_sym)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('symlink in path', res.stderr)

        # Oversized sparse regular file (> 256 MiB bound) must refuse without exhausting memory.
        oversized = self.split_boot_image(
            'oversized-program',
            omit=('opt/way-ask/bin/wayllm-broker',),
            sparse_files=(('opt/way-ask/bin/wayllm-broker', 256 * 1024 * 1024 + 1),),
        )
        res = self.run_tool('generate', strict=True, image=oversized)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/opt/way-ask/bin/wayllm-broker', res.stderr)
        self.assertIn('exceeds 268435456-byte limit', res.stderr)

        # Unmapped staged bin/<unknown> entry must be refused in --image mode.
        self.put('etc/way/image-manifest',
                 (self.metadata / 'etc/way/image-manifest').read_text()
                 + HASH + '  bin/unmapped-helper\n')
        unmapped = self.split_boot_image('unmapped-staged')
        res = self.run_tool('generate', strict=False, image=unmapped)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('no known installed path for staged program bin/unmapped-helper', res.stderr)

    def test_same_named_guest_built_programs_keep_distinct_paths_and_hashes(self):
        kernel = b'boot partition kernel\n'
        broker = b'broker bytes\n'
        wayagent = b'staged wayagent\n'
        agent_run = b'#!/bin/sh\necho run\n'
        svc_bytes = b'way-ai-setup daemon bytes\n'
        cli_bytes = b'way-ai-setup client bytes\n'
        self.policy.write_text(
            self.policy.read_text() +
            '[way-ai-setup]\nrecipe = image\nbuilt = bin/way-ai-setup\n'
            'path = /usr/lib/way-image/way-ai-setup\n'
            '[way-ai-setup-client]\nrecipe = image\nbuilt = bin/way-ai-setup-client\n'
            'path = /usr/local/bin/way-ai-setup\n'
        )
        manifest_text = (self.metadata / 'etc/way/image-manifest').read_text()
        manifest_text = (manifest_text
                         .replace(HASH + '  kernel/bzImage',
                                  hashlib.sha256(kernel).hexdigest() + '  kernel/bzImage')
                         .replace(HASH + '  bin/wayagent',
                                  hashlib.sha256(wayagent).hexdigest() + '  bin/wayagent')
                         .replace(HASH + '  bin/way-agent-run',
                                  hashlib.sha256(agent_run).hexdigest() + '  bin/way-agent-run'))
        self.put('etc/way/image-manifest', manifest_text)
        self.put('etc/way/guest-built',
                 '# Built in the image builder\n# tool gcc 14.2.0\n'
                 + hashlib.sha256(broker).hexdigest() + '  /opt/way-ask/bin/wayllm-broker\n'
                 + hashlib.sha256(svc_bytes).hexdigest() + '  /usr/lib/way-image/way-ai-setup\n'
                 + hashlib.sha256(cli_bytes).hexdigest() + '  /usr/local/bin/way-ai-setup\n')

        # --metadata-dir mode must report each distinct installed path accurately.
        for strict in (False, True):
            self.assertEqual(self.run_tool('generate', strict=strict).returncode, 0)
            self.assertEqual(self.run_tool('verify', strict=strict).returncode, 0)
        meta_doc = json.loads(self.output.read_bytes())
        by_record = {p['sourceInfo'].split('image program ')[1].split(';')[0]: p
                     for p in meta_doc['packages'] if p['SPDXID'].startswith('SPDXRef-Program-')}
        self.assertIn('installed path /usr/lib/way-image/way-ai-setup',
                      by_record['/usr/lib/way-image/way-ai-setup']['sourceInfo'])
        self.assertIn('installed path /usr/local/bin/way-ai-setup',
                      by_record['/usr/local/bin/way-ai-setup']['sourceInfo'])
        self.assertNotIn('installed path /usr/lib/way-image/way-ai-setup',
                         by_record['/usr/local/bin/way-ai-setup']['sourceInfo'])
        self.assertEqual(by_record['/usr/lib/way-image/way-ai-setup']['checksums'][0]['checksumValue'],
                         hashlib.sha256(svc_bytes).hexdigest())
        self.assertEqual(by_record['/usr/local/bin/way-ai-setup']['checksums'][0]['checksumValue'],
                         hashlib.sha256(cli_bytes).hexdigest())

        # --image mode must hash each path separately and catch a stale client even when daemon matches.
        root_files = {
            'usr/lib/modules/7.3.4-way+/modules.dep': b'',
            'opt/way-ask/bin/wayllm-broker': broker,
            'usr/lib/way-w1/wayagent': wayagent,
            'usr/lib/way-w1/way-agent-run': agent_run,
            'usr/lib/way-image/way-ai-setup': svc_bytes,
            'usr/local/bin/way-ai-setup': cli_bytes,
        }
        valid_img = self.make_qcow2('same-named-valid', root_files, {'vmlinuz-7.3.4-way+': kernel})
        for strict in (False, True):
            res = self.run_tool('generate', strict=strict, image=valid_img)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(self.run_tool('verify', strict=strict, image=valid_img).returncode, 0)

        stale_cli_files = dict(root_files)
        stale_cli_files['usr/local/bin/way-ai-setup'] = b'stale client bytes\n'
        stale_img = self.make_qcow2('same-named-stale-cli', stale_cli_files,
                                    {'vmlinuz-7.3.4-way+': kernel})
        for strict in (False, True):
            res = self.run_tool('generate', strict=strict, image=stale_img)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('/usr/local/bin/way-ai-setup', res.stderr)
            self.assertNotIn('/usr/lib/way-image/way-ai-setup', res.stderr)

    def test_historical_staged_same_named_pam_and_presenter_image(self):
        kernel = b'boot partition kernel\n'
        broker = b'guest ask broker\n'
        wayagent = b'staged wayagent\n'
        agent_run = b'#!/bin/sh\necho run\n'
        svc_bytes = b'staged daemon\n'
        cli_bytes = b'staged client\n'
        pam_bytes = b'staged pam module\n'
        presenter_bytes = b'historical presenter\n'
        self.policy.write_text(
            self.policy.read_text() +
            '[pam_way_rights.so]\nrecipe = prompt\nbuilt = pam/pam_way_rights.so\n'
            'path = /usr/lib/security/pam_way_rights.so\n'
            '[way-ai-setup]\nrecipe = image\nbuilt = bin/way-ai-setup\n'
            'path = /usr/lib/way-image/way-ai-setup\n'
            '[way-ai-setup-client]\nrecipe = image\nbuilt = bin/way-ai-setup-client\n'
            'path = /usr/local/bin/way-ai-setup\n'
        )
        manifest_text = (self.metadata / 'etc/way/image-manifest').read_text()
        manifest_text = (manifest_text
                         .replace(HASH + '  kernel/bzImage',
                                  hashlib.sha256(kernel).hexdigest() + '  kernel/bzImage')
                         .replace(HASH + '  bin/wayagent',
                                  hashlib.sha256(wayagent).hexdigest() + '  bin/wayagent')
                         .replace(HASH + '  bin/way-agent-run',
                                  hashlib.sha256(agent_run).hexdigest() + '  bin/way-agent-run')
                         + hashlib.sha256(svc_bytes).hexdigest() + '  bin/way-ai-setup\n'
                         + hashlib.sha256(cli_bytes).hexdigest() + '  bin/way-ai-setup-client\n'
                         + hashlib.sha256(pam_bytes).hexdigest() + '  prompt/pam_way_rights.so\n'
                         + hashlib.sha256(presenter_bytes).hexdigest() + '  bin/way-desktop-presenter\n')
        self.put('etc/way/image-manifest', manifest_text)
        self.put('etc/way/guest-built',
                 '# Built in the image builder\n# tool gcc 14.2.0\n'
                 + hashlib.sha256(broker).hexdigest() + '  /opt/way-ask/bin/wayllm-broker\n')
        root_files = {
            'usr/lib/modules/7.3.4-way+/modules.dep': b'',
            'opt/way-ask/bin/wayllm-broker': broker,
            'usr/lib/way-w1/wayagent': wayagent,
            'usr/lib/way-w1/way-agent-run': agent_run,
            'usr/lib/way-w1/way-desktop-presenter': presenter_bytes,
            'usr/lib/way-image/way-ai-setup': svc_bytes,
            'usr/local/bin/way-ai-setup': cli_bytes,
            'usr/lib/security/pam_way_rights.so': pam_bytes,
        }
        valid_img = self.make_qcow2('hist-valid', root_files, {'vmlinuz-7.3.4-way+': kernel})
        for strict in (False, True):
            res = self.run_tool('generate', strict=strict, image=valid_img)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(self.run_tool('verify', strict=strict, image=valid_img).returncode, 0)
        doc = json.loads(self.output.read_bytes())
        by_record = {p['sourceInfo'].split('image program ')[1].split(';')[0]: p
                     for p in doc['packages'] if p['SPDXID'].startswith('SPDXRef-Program-')}
        self.assertIn('installed path /usr/lib/security/pam_way_rights.so',
                      by_record['prompt/pam_way_rights.so']['sourceInfo'])
        self.assertIn('installed path /usr/local/bin/way-ai-setup',
                      by_record['bin/way-ai-setup-client']['sourceInfo'])
        self.assertIn('installed path /usr/lib/way-w1/way-desktop-presenter',
                      by_record['bin/way-desktop-presenter']['sourceInfo'])

        # Stale PAM module at /usr/lib/security/pam_way_rights.so refuses.
        stale_pam = dict(root_files)
        stale_pam['usr/lib/security/pam_way_rights.so'] = b'rebuilt pam\n'
        res = self.run_tool('generate', strict=True,
                            image=self.make_qcow2('hist-stale-pam', stale_pam,
                                                  {'vmlinuz-7.3.4-way+': kernel}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/usr/lib/security/pam_way_rights.so (staged prompt/pam_way_rights.so)', res.stderr)

        # PAM placed only at Debian multiarch path instead of build code's /usr/lib/security refuses.
        wrong_pam_dir = dict(root_files)
        del wrong_pam_dir['usr/lib/security/pam_way_rights.so']
        wrong_pam_dir['usr/lib/x86_64-linux-gnu/security/pam_way_rights.so'] = pam_bytes
        res = self.run_tool('generate', strict=True,
                            image=self.make_qcow2('hist-wrong-pam-dir', wrong_pam_dir,
                                                  {'vmlinuz-7.3.4-way+': kernel}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/usr/lib/security/pam_way_rights.so (staged prompt/pam_way_rights.so): missing',
                      res.stderr)

        # Even if a minimal custom policy omits pam_way_rights.so, prompt/pam_way_rights.so still maps
        # to /usr/lib/security/pam_way_rights.so and checks actual bytes.
        self.policy.write_text(
            '[wayagent]\nrecipe = w1\nbuilt = bin/wayagent\npath = /usr/lib/way-w1/wayagent\n'
            '[wayllm-broker]\nrecipe = ask\nbuilt = product/bin/wayllm-broker\n'
            'path = /opt/way-ask/bin/wayllm-broker\n'
            '[way-ai-setup]\nrecipe = image\nbuilt = bin/way-ai-setup\n'
            'path = /usr/lib/way-image/way-ai-setup\n'
            '[way-ai-setup-client]\nrecipe = image\nbuilt = bin/way-ai-setup-client\n'
            'path = /usr/local/bin/way-ai-setup\n'
        )
        self.assertEqual(self.run_tool('generate', strict=True, image=valid_img).returncode, 0)
        res = self.run_tool('generate', strict=True,
                            image=self.make_qcow2('hist-minimal-policy-stale-pam', stale_pam,
                                                  {'vmlinuz-7.3.4-way+': kernel}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/usr/lib/security/pam_way_rights.so (staged prompt/pam_way_rights.so)', res.stderr)

    def test_image_agentic_and_non_strict_extra_and_bounded_diagnostics(self):
        kernel = b'boot partition kernel\n'
        broker = b'broker\n'
        wayagent = b'wayagent\n'
        agent_run = b'#!/bin/sh\necho run\n'
        agentic_bin = b'way-agentic\n'
        drain_bin = b'console-drain\n'
        self.policy.write_text(
            self.policy.read_text() +
            '[way-agentic]\nrecipe = agentic\nbuilt = bin/way-agentic\n'
            'path = /usr/lib/way-agentic/way-agentic\n'
            '[console-drain]\nrecipe = agentic\nbuilt = bin/console-drain\n'
            'path = /usr/lib/way-agentic/console-drain\n'
        )
        manifest_text = (self.metadata / 'etc/way/image-manifest').read_text()
        manifest_text = (manifest_text
                         .replace(HASH + '  kernel/bzImage',
                                  hashlib.sha256(kernel).hexdigest() + '  kernel/bzImage')
                         .replace(HASH + '  bin/wayagent',
                                  hashlib.sha256(wayagent).hexdigest() + '  bin/wayagent')
                         .replace(HASH + '  bin/way-agent-run',
                                  hashlib.sha256(agent_run).hexdigest() + '  bin/way-agent-run'))
        self.put('etc/way/image-manifest', manifest_text)
        base_guest = (
            '# Built in the image builder\n# tool gcc 14.2.0\n'
            + hashlib.sha256(broker).hexdigest() + '  /opt/way-ask/bin/wayllm-broker\n'
            + hashlib.sha256(agentic_bin).hexdigest() + '  /usr/lib/way-agentic/way-agentic\n'
            + hashlib.sha256(drain_bin).hexdigest() + '  /usr/lib/way-agentic/console-drain\n'
        )
        self.put('etc/way/guest-built', base_guest)
        root_files = {
            'usr/lib/modules/7.3.4-way+/modules.dep': b'',
            'etc/way/agentic-manifest': b'0' * 64 + b'  agentic/way-action\n',
            'opt/way-ask/bin/wayllm-broker': broker,
            'usr/lib/way-w1/wayagent': wayagent,
            'usr/lib/way-w1/way-agent-run': agent_run,
            'usr/lib/way-agentic/way-agentic': agentic_bin,
            'usr/lib/way-agentic/console-drain': drain_bin,
        }
        valid_ag = self.make_qcow2('agentic-valid', root_files, {'vmlinuz-7.3.4-way+': kernel})
        for strict in (False, True):
            res = self.run_tool('generate', strict=strict, image=valid_ag)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(self.run_tool('verify', strict=strict, image=valid_ag).returncode, 0)

        stale_ag = dict(root_files)
        stale_ag['usr/lib/way-agentic/console-drain'] = b'stale drain\n'
        res = self.run_tool('generate', strict=True,
                            image=self.make_qcow2('agentic-stale', stale_ag,
                                                  {'vmlinuz-7.3.4-way+': kernel}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/usr/lib/way-agentic/console-drain', res.stderr)
        self.assertIn('SHA-256 mismatch', res.stderr)

        # Extra non-policy guest-built program: valid passes default / refuses strict; stale refuses default too.
        extra_bytes = b'extra helper\n'
        self.put('etc/way/guest-built',
                 base_guest + hashlib.sha256(extra_bytes).hexdigest() + '  /usr/local/bin/extra-helper\n')
        extra_ok = dict(root_files, **{'usr/local/bin/extra-helper': extra_bytes})
        extra_img = self.make_qcow2('extra-ok', extra_ok, {'vmlinuz-7.3.4-way+': kernel})
        self.assertEqual(self.run_tool('generate', strict=False, image=extra_img).returncode, 0)
        self.assertNotEqual(self.run_tool('generate', strict=True, image=extra_img).returncode, 0)
        extra_stale = dict(root_files, **{'usr/local/bin/extra-helper': b'rebuilt extra\n'})
        res = self.run_tool('generate', strict=False,
                            image=self.make_qcow2('extra-stale', extra_stale,
                                                  {'vmlinuz-7.3.4-way+': kernel}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/usr/local/bin/extra-helper', res.stderr)

        # Agentic manifest on disk without agentic rows in guest-built must refuse.
        self.put('etc/way/guest-built',
                 '# Built in the image builder\n# tool gcc 14.2.0\n'
                 + hashlib.sha256(broker).hexdigest() + '  /opt/way-ask/bin/wayllm-broker\n')
        ag_manifest_only = {k: v for k, v in root_files.items()
                            if not k.startswith('usr/lib/way-agentic/')}
        res = self.run_tool('generate', strict=False,
                            image=self.make_qcow2('agentic-manifest-only', ag_manifest_only,
                                                  {'vmlinuz-7.3.4-way+': kernel}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('/usr/lib/way-agentic/way-agentic', res.stderr)

        # Malformed guest-built paths (// or /./) must refuse.
        for bad_path in ('/opt/way-ask//bin/wayllm-broker', '/opt/way-ask/./bin/wayllm-broker'):
            self.put('etc/way/guest-built',
                     '# Built in the image builder\n' + HASH + '  ' + bad_path + '\n')
            res = self.run_tool('generate', strict=False)
            self.assertNotEqual(res.returncode, 0, bad_path)
            self.assertIn('guest-built program row', res.stderr)

        # Bounded diagnostics when more than 5 programs fail verification.
        many_guest = base_guest + ''.join(
            f'{HASH}  /usr/local/bin/stale-{i}\n' for i in range(7))
        self.put('etc/way/guest-built', many_guest)
        many_files = dict(root_files)
        for i in range(7):
            many_files[f'usr/local/bin/stale-{i}'] = f'actual-{i}\n'.encode()
        res = self.run_tool('generate', strict=False,
                            image=self.make_qcow2('many-stale', many_files,
                                                  {'vmlinuz-7.3.4-way+': kernel}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('(+2 more)', res.stderr)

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

    def sign_pe(self, key, cert, source_bytes, name, addcert=None):
        src = self.root / f'{name}.in.efi'
        dst = self.root / f'{name}.signed.efi'
        src.write_bytes(source_bytes)
        cmd = ['sbsign', '--key', str(key), '--cert', str(cert)]
        if addcert is not None:
            cmd.extend(['--addcert', str(addcert)])
        cmd.extend(['--output', str(dst), str(src)])
        subprocess.run(cmd, check=True, capture_output=True)
        return dst.read_bytes()

    def secureboot_image(self, name, unsigned_kernel, boot_kernel, project_crt=None,
                         include_manifest_cert=True, root_overrides=None):
        broker = b'sb program\n'
        wayagent = b'sb staged wayagent\n'
        agent_run = b'#!/bin/sh\necho sb-run\n'
        base_manifest = (
            'format=1\nouter_commit=' + 'b' * 40 + '\n'
            'kernel_commit=' + 'c' * 40 + '\nkernel_release=7.3.4-way+\n'
            'base=desktop\ndist=debian\n'
            'archive_snapshot=' + next(
                line.split()[1] for line in
                (ROOT / 'tools/instance/debian/archive-pins').read_text().splitlines()
                if line.startswith('snapshot ')) + '\n'
            + hashlib.sha256(unsigned_kernel).hexdigest() + '  kernel/bzImage\n'
            + hashlib.sha256(wayagent).hexdigest() + '  bin/wayagent\n'
            + hashlib.sha256(agent_run).hexdigest() + '  bin/way-agent-run\n'
            + 'image=secureboot\n'
        )
        if include_manifest_cert and project_crt is not None:
            base_manifest += (hashlib.sha256(project_crt.read_bytes()).hexdigest()
                              + '  secureboot/project.crt\n')
        self.put('etc/way/image-manifest', base_manifest)
        self.put('etc/way/guest-built',
                 '# Built in the image builder\n# tool gcc 14.2.0\n'
                 + hashlib.sha256(broker).hexdigest() + '  /opt/way-ask/bin/wayllm-broker\n')
        root_files = {
            'usr/lib/modules/7.3.4-way+/modules.dep': b'',
            'opt/way-ask/bin/wayllm-broker': broker,
            'usr/lib/way-w1/wayagent': wayagent,
            'usr/lib/way-w1/way-agent-run': agent_run,
        }
        if root_overrides:
            root_files.update(root_overrides)
        return self.make_qcow2(name, root_files, {'vmlinuz-7.3.4-way+': boot_kernel})

    def test_signed_secureboot_kernel_binding_and_output(self):
        project_key, project_crt = release_fixtures.identity(self.root / 'proj', 'Way ephemeral project')
        unsigned_kernel = release_fixtures.kernel(certificates=[release_fixtures.der(project_crt)])
        signed_kernel = self.sign_pe(project_key, project_crt, unsigned_kernel, 'proj-k')
        image = self.secureboot_image('sb-valid', unsigned_kernel, signed_kernel, project_crt)

        # Without a public trust input, signed Secure Boot image mode must refuse informatively.
        self.output.unlink(missing_ok=True)
        for strict in (False, True):
            res = self.run_tool('generate', strict=strict, image=image)
            self.assertNotEqual(res.returncode, 0, strict)
            self.assertIn('--kernel-cert', res.stderr)
            self.assertIn('--firmware-vars', res.stderr)
            self.assertFalse(self.output.exists())

        # With the trusted public PEM certificate, generate and verify pass deterministically.
        scratch = Path(os.environ.get('TMPDIR', ROOT / 'local/tmp/way-reprobuild-check'))
        before = set(scratch.glob('way-sbom-*')) if scratch.is_dir() else set()
        for strict in (False, True):
            res = self.run_tool('generate', strict=strict, image=image, kernel_cert=project_crt)
            self.assertEqual(res.returncode, 0, res.stderr)
            first = self.output.read_bytes()
            self.assertEqual(self.run_tool('generate', strict=strict, image=image,
                                           kernel_cert=project_crt).returncode, 0)
            self.assertEqual(first, self.output.read_bytes())
            vres = self.run_tool('verify', strict=strict, image=image, kernel_cert=project_crt)
            self.assertEqual(vres.returncode, 0, vres.stderr)
        after = set(scratch.glob('way-sbom-*')) if scratch.is_dir() else set()
        self.assertEqual(before, after)

        # Output accurately separates installed signed digest, build SHA, Authenticode, and cert trust.
        doc = json.loads(self.output.read_bytes())
        kpkg = next(p for p in doc['packages'] if p['SPDXID'] == 'SPDXRef-Project-Kernel')
        installed_sha = hashlib.sha256(signed_kernel).hexdigest()
        unsigned_sha = hashlib.sha256(unsigned_kernel).hexdigest()
        cert_der_sha = hashlib.sha256(release_fixtures.der(project_crt)).hexdigest()
        self.assertNotEqual(installed_sha, unsigned_sha)
        self.assertEqual(kpkg['checksums'], [dict(algorithm='SHA256', checksumValue=installed_sha)])
        self.assertIn('checksum is installed signed artifact', kpkg['sourceInfo'])
        self.assertIn(f'build kernel/bzImage sha256 {unsigned_sha}', kpkg['sourceInfo'])
        self.assertIn('PE Authenticode sha256 ', kpkg['sourceInfo'])
        self.assertIn(f'verified sole PE signer cert sha256 {cert_der_sha} '
                      '(matches manifest secureboot/project.crt)', kpkg['sourceInfo'])

        # Metadata-dir mode stays compatible without --kernel-cert and refuses --kernel-cert.
        self.assertEqual(self.run_tool('generate', strict=True).returncode, 0)
        meta_kpkg = next(p for p in json.loads(self.output.read_bytes())['packages']
                         if p['SPDXID'] == 'SPDXRef-Project-Kernel')
        self.assertEqual(meta_kpkg['checksums'], [dict(algorithm='SHA256', checksumValue=unsigned_sha)])
        bad_meta = self.run_tool('generate', strict=True, kernel_cert=project_crt)
        self.assertNotEqual(bad_meta.returncode, 0)
        self.assertIn('require --image', bad_meta.stderr)

        # Re-signed release kernel (CA-issued leaf, manifest still holds staging project.crt):
        # leaf cert and CA root cert both verify to identical SPDX JSON noting external signer.
        ca_key, ca_crt = release_fixtures.identity(self.root / 'rel-root', 'Way test release root',
                                                   authority=True)
        rel_key, rel_crt = release_fixtures.identity(self.root / 'rel-kernel', 'Way test release kernel',
                                                     issuer=self.root / 'rel-root')
        resigned_kernel = self.sign_pe(rel_key, rel_crt, unsigned_kernel, 'rel-k')
        resigned_img = self.secureboot_image('sb-resigned', unsigned_kernel, resigned_kernel, project_crt)
        self.assertEqual(self.run_tool('generate', strict=True, image=resigned_img,
                                       kernel_cert=rel_crt).returncode, 0)
        leaf_doc = self.output.read_bytes()
        self.assertEqual(self.run_tool('verify', strict=True, image=resigned_img,
                                       kernel_cert=ca_crt).returncode, 0)
        rel_kpkg = next(p for p in json.loads(leaf_doc)['packages']
                        if p['SPDXID'] == 'SPDXRef-Project-Kernel')
        rel_der_sha = hashlib.sha256(release_fixtures.der(rel_crt)).hexdigest()
        self.assertEqual(rel_kpkg['checksums'],
                         [dict(algorithm='SHA256',
                               checksumValue=hashlib.sha256(resigned_kernel).hexdigest())])
        self.assertIn(f'verified sole PE signer cert sha256 {rel_der_sha} '
                      '(external signer; differs from manifest secureboot/project.crt)',
                      rel_kpkg['sourceInfo'])
        # Staging cert must refuse the release re-signed image.
        wrong = self.run_tool('generate', strict=True, image=resigned_img, kernel_cert=project_crt)
        self.assertNotEqual(wrong.returncode, 0)
        self.assertIn('not trusted by --kernel-cert', wrong.stderr)

    def test_signed_secureboot_kernel_refusals(self):
        project_key, project_crt = release_fixtures.identity(self.root / 'p1', 'Way ephemeral project')
        other_key, other_crt = release_fixtures.identity(self.root / 'p2', 'Way other cert')
        unsigned_kernel = release_fixtures.kernel(certificates=[release_fixtures.der(project_crt)])
        signed_kernel = self.sign_pe(project_key, project_crt, unsigned_kernel, 'p1-k')
        valid_img = self.secureboot_image('sb-ref-valid', unsigned_kernel, signed_kernel, project_crt)

        # Wrong / untrusted cert refuses.
        res = self.run_tool('generate', strict=True, image=valid_img, kernel_cert=other_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('not trusted by --kernel-cert', res.stderr)

        # Embedded 2-cert chain with untrusted CA (sbverify bug class) refuses.
        _, rogue_ca_crt = release_fixtures.identity(self.root / 'rogue-ca', 'Rogue CA', authority=True)
        rogue_key, rogue_crt = release_fixtures.identity(self.root / 'rogue-leaf', 'Rogue leaf',
                                                         issuer=self.root / 'rogue-ca')
        chained_kernel = self.sign_pe(rogue_key, rogue_crt, unsigned_kernel, 'rogue-chain',
                                      addcert=rogue_ca_crt)
        chained_img = self.secureboot_image('sb-rogue-chain', unsigned_kernel, chained_kernel, project_crt)
        res = self.run_tool('generate', strict=True, image=chained_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('not trusted by --kernel-cert', res.stderr)

        # Dual-signed kernel (trusted + extra signature) refuses.
        dual_kernel = self.sign_pe(other_key, other_crt, signed_kernel, 'dual-k')
        dual_img = self.secureboot_image('sb-dual', unsigned_kernel, dual_kernel, project_crt)
        res = self.run_tool('generate', strict=True, image=dual_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('exactly one PE signature (found 2)', res.stderr)

        # Trusted signature over a DIFFERENT underlying bzImage refuses.
        other_unsigned = release_fixtures.kernel(certificates=[release_fixtures.der(project_crt)],
                                                 filler=b'different kernel payload')
        other_signed = self.sign_pe(project_key, project_crt, other_unsigned, 'diff-bz')
        diff_img = self.secureboot_image('sb-diff-bz', unsigned_kernel, other_signed, project_crt)
        res = self.run_tool('generate', strict=True, image=diff_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('underlying bytes differ from manifest kernel/bzImage', res.stderr)

        # Tampered signed payload byte refuses.
        tampered = bytearray(signed_kernel)
        tampered[0x400] ^= 1
        tamp_img = self.secureboot_image('sb-tampered', unsigned_kernel, bytes(tampered), project_crt)
        res = self.run_tool('generate', strict=True, image=tamp_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('PE checksum mismatch', res.stderr)
        # Even if PE checksum is recomputed after tampering payload, Authenticode signature refuses.
        tampered_fixed_csum = release_fixtures.with_checksum(bytes(tampered))
        tamp_img2 = self.secureboot_image('sb-tampered-csum', unsigned_kernel,
                                          tampered_fixed_csum, project_crt)
        res = self.run_tool('generate', strict=True, image=tamp_img2, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('PE signature invalid', res.stderr)

        # Tampered PE CheckSum alone (unauthenticated by Authenticode) refuses.
        bad_csum = bytearray(signed_kernel)
        csum_off = struct.unpack_from('<I', bad_csum, 0x3c)[0] + 24 + 64
        bad_csum[csum_off] ^= 1
        csum_img = self.secureboot_image('sb-bad-csum', unsigned_kernel, bytes(bad_csum), project_crt)
        res = self.run_tool('generate', strict=True, image=csum_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('PE checksum mismatch', res.stderr)

        # Trailing unsigned bytes after PE certificate table refuse.
        trail_img = self.secureboot_image('sb-trailing', unsigned_kernel,
                                          signed_kernel + b'\x00' * 8, project_crt)
        res = self.run_tool('generate', strict=True, image=trail_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('PE layout invalid', res.stderr)

        # Unsigned kernel inside image=secureboot refuses both with and without --kernel-cert.
        uns_img = self.secureboot_image('sb-unsigned', unsigned_kernel, unsigned_kernel, project_crt)
        res = self.run_tool('generate', strict=True, image=uns_img)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Secure Boot image kernel is unsigned', res.stderr)
        res = self.run_tool('generate', strict=True, image=uns_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('carries no PE signature', res.stderr)

        # Private key PEM or symlink passed to --kernel-cert refuses.
        combined = self.root / 'combined.pem'
        combined.write_bytes(project_key.read_bytes() + project_crt.read_bytes())
        res = self.run_tool('generate', strict=True, image=valid_img, kernel_cert=combined)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('not a private key', res.stderr)
        sym_crt = self.root / 'sym.crt'
        sym_crt.symlink_to(project_crt)
        res = self.run_tool('generate', strict=True, image=valid_img, kernel_cert=sym_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('missing or oversized input', res.stderr)

        # Stale installed program on a valid signed Secure Boot image still refuses.
        stale_prog_img = self.secureboot_image(
            'sb-stale-prog', unsigned_kernel, signed_kernel, project_crt,
            root_overrides={'opt/way-ask/bin/wayllm-broker': b'rebuilt broker\n'},
        )
        res = self.run_tool('generate', strict=True, image=stale_prog_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('image program verification failed', res.stderr)
        self.assertIn('/opt/way-ask/bin/wayllm-broker', res.stderr)

        # --kernel-cert on an unsigned (non-secureboot) image refuses.
        snapshot = next(
            line.split()[1] for line in
            (ROOT / 'tools/instance/debian/archive-pins').read_text().splitlines()
            if line.startswith('snapshot '))
        self.put('etc/way/image-manifest',
                 'format=1\nouter_commit=' + 'b' * 40 + '\n'
                 'kernel_commit=' + 'c' * 40 + '\nkernel_release=7.3.4-way+\n'
                 'base=desktop\ndist=debian\n'
                 'archive_snapshot=' + snapshot + '\n' + HASH + '  kernel/bzImage\n'
                 + HASH + '  bin/wayagent\n' + HASH + '  bin/way-agent-run\n')
        self.put('etc/way/guest-built',
                 '# Built in the image builder\n# tool gcc 14.2.0\n'
                 + HASH + '  /opt/way-ask/bin/wayllm-broker\n')
        unsigned_img = self.split_boot_image('non-sb-with-cert')
        res = self.run_tool('generate', strict=True, image=unsigned_img, kernel_cert=project_crt)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('apply only to image=secureboot images', res.stderr)

    def make_blank_edk2_varstore(self, path):
        """Minimal 128 KiB empty EDK2 authenticated variable store for virt-firmware."""
        nvdata_guid = uuid.UUID('fff12b8d-7696-4c8b-a985-2747075b4f50').bytes_le
        authvars_guid = uuid.UUID('aaf32c78-947b-439a-a180-2e144ec37792').bytes_le
        size = 128 * 1024
        hlen = 0x48
        vlen = size
        buf = bytearray(b'\xff' * size)
        buf[0:16] = bytes(16)
        buf[16:32] = nvdata_guid
        struct.pack_into('<QLLHHHxBLL', buf, 32,
                         vlen, 0x4856465f, 0x0004feff, hlen, 0, 0, 2, size // 4096, 4096)
        buf[64:72] = bytes(8)
        struct.pack_into('<16sLBB', buf, hlen, authvars_guid, size - hlen, 0x5a, 0xfe)
        buf[hlen + 22:hlen + 28] = bytes(6)
        path.write_bytes(bytes(buf))
        return path

    def test_signed_secureboot_firmware_vars(self):
        project_key, project_crt = release_fixtures.identity(self.root / 'fv-proj', 'Way ephemeral project')
        other_key, other_crt = release_fixtures.identity(self.root / 'fv-other', 'Way other cert')
        unsigned_kernel = release_fixtures.kernel(certificates=[release_fixtures.der(project_crt)])
        signed_kernel = self.sign_pe(project_key, project_crt, unsigned_kernel, 'fv-k')
        image = self.secureboot_image('sb-fv', unsigned_kernel, signed_kernel, project_crt)

        # Metadata-dir refuses --firmware-vars.
        bad_vars = self.root / 'not-vars.fd'
        bad_vars.write_bytes(b'not an edk2 store' * 32)
        res = self.run_tool('generate', strict=True, firmware_vars=bad_vars)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('require --image', res.stderr)

        # Symlink to --firmware-vars refuses.
        sym_vars = self.root / 'sym-vars.fd'
        sym_vars.symlink_to(bad_vars)
        res = self.run_tool('generate', strict=True, image=image, firmware_vars=sym_vars)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('missing or oversized input', res.stderr)

        # Invalid store refuses cleanly (either missing python3-virt-firmware or invalid EDK2).
        res = self.run_tool('generate', strict=True, image=image, firmware_vars=bad_vars)
        self.assertNotEqual(res.returncode, 0)

        try:
            from virt.firmware.varstore import edk2
        except ImportError:
            self.assertIn('python3-virt-firmware', res.stderr)
            return

        self.assertIn('not a valid OVMF EDK2 variable store', res.stderr)
        guid = '9ee20b23-c64d-4cdb-a0b1-6db8c8510aad'
        blank = self.make_blank_edk2_varstore(self.root / 'blank.fd')

        # Blank (SecureBoot disabled / no db) refuses.
        res = self.run_tool('generate', strict=True, image=image, firmware_vars=blank)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Secure Boot enabled', res.stderr)

        # Enrolled store passes and matches --kernel-cert byte-for-byte.
        enrolled = self.root / 'enrolled.fd'
        store = edk2.Edk2VarStore(str(blank))
        vlist = store.get_varlist()
        vlist.add_cert('db', guid, str(project_crt))
        vlist.enable_secureboot()
        store.write_varstore(str(enrolled), vlist)

        self.assertEqual(self.run_tool('generate', strict=True, image=image,
                                       kernel_cert=project_crt).returncode, 0)
        cert_doc = self.output.read_bytes()
        vres = self.run_tool('verify', strict=True, image=image, firmware_vars=enrolled)
        self.assertEqual(vres.returncode, 0, vres.stderr)
        self.assertEqual(self.run_tool('generate', strict=True, image=image,
                                       firmware_vars=enrolled).returncode, 0)
        self.assertEqual(cert_doc, self.output.read_bytes())
        # Both --kernel-cert and --firmware-vars together also pass identically.
        self.assertEqual(self.run_tool('verify', strict=True, image=image,
                                       kernel_cert=project_crt, firmware_vars=enrolled).returncode, 0)

        # Store with wrong cert in db refuses.
        wrong_db = self.root / 'wrong-db.fd'
        store = edk2.Edk2VarStore(str(blank))
        vlist = store.get_varlist()
        vlist.add_cert('db', guid, str(other_crt))
        vlist.enable_secureboot()
        store.write_varstore(str(wrong_db), vlist)
        res = self.run_tool('generate', strict=True, image=image, firmware_vars=wrong_db)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('not trusted by --firmware-vars db', res.stderr)

        # Store with signer cert revoked in dbx refuses.
        rev_cert = self.root / 'rev-cert.fd'
        store = edk2.Edk2VarStore(str(enrolled))
        vlist = store.get_varlist()
        vlist.add_cert('dbx', guid, str(project_crt))
        store.write_varstore(str(rev_cert), vlist)
        res = self.run_tool('generate', strict=True, image=image, firmware_vars=rev_cert)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('revoked by --firmware-vars dbx', res.stderr)

        # Store with kernel Authenticode digest revoked in dbx refuses.
        sys.path.insert(0, str(ROOT / 'tools/release'))
        import signatures as rel_sig
        auth_hex = rel_sig.Layout(signed_kernel).digest(signed_kernel, 'sha256').hex()
        rev_hash = self.root / 'rev-hash.fd'
        store = edk2.Edk2VarStore(str(enrolled))
        vlist = store.get_varlist()
        vlist.add_hash('dbx', guid, auth_hex)
        store.write_varstore(str(rev_hash), vlist)
        res = self.run_tool('generate', strict=True, image=image, firmware_vars=rev_hash)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Authenticode digest is revoked by --firmware-vars dbx', res.stderr)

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
