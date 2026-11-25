#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host tests for tools/fetch-toolroot.py, tools/toolroot-packages.list, env.sh, the
BusyBox and C compiler that tools/mk-initramfs.sh takes from the selected tool root,
tools/toolroot-bin (the names cc and gcc), tools/toolroot-select.sh and tools/helper-origin.sh."""
import ast
import hashlib
import json
import importlib.util
import io
import lzma
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib import parse

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test'))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


toolroot = load('fetch_toolroot', ROOT / 'tools/fetch-toolroot.py')
check = toolroot.check
fetcher = toolroot.fetcher


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FakeResponse:
    def __init__(self, url, data):
        self._url = url
        self._stream = io.BytesIO(data)

    def geturl(self):
        return self._url

    def read1(self, amount=-1):
        return self._stream.read(amount)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class FakeOpener:
    def __init__(self, responses):
        self.responses = dict(responses)
        self.requested = []

    def open(self, req, timeout=45):
        url = req.full_url if hasattr(req, 'full_url') else str(req)
        self.requested.append(url)
        if url not in self.responses:
            raise OSError(f'unexpected URL in test: {url}')
        return FakeResponse(url, self.responses[url])


def build_deb(work, package, version, arch, files):
    """Build a minimal valid .deb package with dpkg-deb."""
    stage = work / f'deb-{package}-{version}'
    if stage.exists():
        shutil.rmtree(stage)
    (stage / 'DEBIAN').mkdir(parents=True)
    (stage / 'DEBIAN/control').write_text(
        f'Package: {package}\nVersion: {version}\nArchitecture: {arch}\n'
        'Maintainer: test <test@example.invalid>\nDescription: test fixture\n',
        encoding='utf-8')
    for rel, content in files.items():
        path = stage / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    out = work / f'{package}_{version}_{arch}.deb'
    subprocess.run(['dpkg-deb', '-b', '-Zgzip', str(stage), str(out)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return out.read_bytes()


def make_inrelease(entries):
    lines = [
        '-----BEGIN PGP SIGNED MESSAGE-----',
        'Hash: SHA256',
        '',
        'Origin: Debian',
        'Suite: stable',
        'SHA256:',
    ]
    for path, data in sorted(entries.items()):
        lines.append(f' {sha(data)} {len(data):16d} {path}')
    lines.extend([
        '-----BEGIN PGP SIGNATURE-----',
        '',
        'dGVzdA==',
        '-----END PGP SIGNATURE-----',
        '',
    ])
    return '\n'.join(lines).encode('utf-8')


def make_stanza(package, version, arch, filename, data):
    return (
        f'Package: {package}\n'
        f'Version: {version}\n'
        f'Architecture: {arch}\n'
        f'Filename: {filename}\n'
        f'Size: {len(data)}\n'
        f'SHA256: {sha(data)}\n\n'
    )


class ToolrootTests(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='toolroot-test-', dir=SCRATCH)
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _fixture(self, *, corrupt_inrelease=False, corrupt_packages=False,
                 corrupt_deb=False, component='pool/main/p/pkgconf',
                 oversize_inrelease=False):
        snapshot = '20261118T000000Z'
        t_main = '20261117T203056Z'
        t_sec = '20261117T223407Z'
        deb_old = build_deb(self.root, 'pkgconf', '1.8.1-3', 'amd64',
                            {'usr/bin/pkgconf': b'old-binary\n'})
        deb_new = build_deb(self.root, 'pkgconf', '1.8.1-4+deb13u1', 'amd64',
                            {'usr/bin/pkgconf': b'new-binary\n'})
        deb_all = build_deb(self.root, 'sample-data', '2.0-1', 'all',
                            {'usr/share/sample/data': b'sample\n'})
        f_old = f'{component}/pkgconf_1.8.1-3_amd64.deb'
        f_new = f'{component}/pkgconf_1.8.1-4+deb13u1_amd64.deb'
        f_all = 'pool/main/s/sample/sample-data_2.0-1_all.deb'

        trixie_amd64 = lzma.compress(make_stanza('pkgconf', '1.8.1-3', 'amd64', f_old, deb_old).encode())
        trixie_all = lzma.compress(make_stanza('sample-data', '2.0-1', 'all', f_all, deb_all).encode())
        updates_empty = lzma.compress(b'')
        sec_amd64 = lzma.compress(make_stanza('pkgconf', '1.8.1-4+deb13u1', 'amd64', f_new, deb_new).encode())
        sec_all = lzma.compress(b'')

        inr_trixie = make_inrelease({
            'main/binary-amd64/Packages.xz': trixie_amd64,
            'main/binary-all/Packages.xz': trixie_all,
        })
        inr_updates = make_inrelease({
            'main/binary-amd64/Packages.xz': updates_empty,
            'main/binary-all/Packages.xz': updates_empty,
        })
        inr_sec = make_inrelease({
            'main/binary-amd64/Packages.xz': sec_amd64,
            'main/binary-all/Packages.xz': sec_all,
        })

        pins_path = self.root / 'archive-pins'
        pins_path.write_text(
            f'snapshot {snapshot}\n'
            f'index debian/trixie {t_main} {sha(inr_trixie)}\n'
            f'index debian/trixie-updates {t_main} {sha(inr_updates)}\n'
            f'index debian-security/trixie-security {t_sec} {sha(inr_sec)}\n',
            encoding='ascii')

        pkg_list = self.root / 'packages.list'
        pkg_list.write_text('# fixture\npkgconf\nsample-data\n', encoding='utf-8')

        base = f'https://{fetcher.HOST}/archive'
        responses = {
            f'{base}/debian/{t_main}/dists/trixie/InRelease': (
                b'X' * (toolroot.INRELEASE_LIMIT + 1) if oversize_inrelease
                else (inr_trixie + b'tamper') if corrupt_inrelease else inr_trixie
            ),
            f'{base}/debian/{t_main}/dists/trixie-updates/InRelease': inr_updates,
            f'{base}/debian-security/{t_sec}/dists/trixie-security/InRelease': inr_sec,
            f'{base}/debian/{t_main}/dists/trixie/main/binary-amd64/Packages.xz': (
                trixie_amd64[:-1] + bytes([trixie_amd64[-1] ^ 1]) if corrupt_packages else trixie_amd64
            ),
            f'{base}/debian/{t_main}/dists/trixie/main/binary-all/Packages.xz': trixie_all,
            f'{base}/debian/{t_main}/dists/trixie-updates/main/binary-amd64/Packages.xz': updates_empty,
            f'{base}/debian/{t_main}/dists/trixie-updates/main/binary-all/Packages.xz': updates_empty,
            f'{base}/debian-security/{t_sec}/dists/trixie-security/main/binary-amd64/Packages.xz': sec_amd64,
            f'{base}/debian-security/{t_sec}/dists/trixie-security/main/binary-all/Packages.xz': sec_all,
            f'{base}/debian-security/{t_sec}/{parse.quote(f_new, safe="/")}': (
                deb_new[:-1] + bytes([deb_new[-1] ^ 1]) if corrupt_deb else deb_new
            ),
            f'{base}/debian/{t_main}/{parse.quote(f_all, safe="/")}': deb_all,
        }
        return pins_path, pkg_list, responses, deb_new, deb_all

    def test_version_ordering_matches_dpkg(self):
        pairs = [
            ('1.4.19-8', '1.4.21-1', -1),
            ('1:1.3.dfsg+really1.3.1-1+b1', '1:1.3.dfsg+really1.3.1-1+deb13u1', -1),
            ('3.5.7-1~deb13u2', '3.5.7-1~deb13u3', -1),
            ('3.5.7-1~deb13u3', '3.5.7-1', -1),
            ('2:3.8.2+dfsg-1+b2', '1:3.9.0-1', 1),
            ('1.8.1-4', '1.8.1-4', 0),
            ('8.14.1-2+deb13u5', '8.14.1-2+deb13u7', -1),
        ]
        has_dpkg = shutil.which('dpkg') is not None
        for left, right, expected in pairs:
            self.assertEqual(toolroot.compare_versions(left, right), expected, (left, right))
            if has_dpkg:
                op = 'lt' if expected < 0 else ('gt' if expected > 0 else 'eq')
                res = subprocess.run(['dpkg', '--compare-versions', left, op, right])
                self.assertEqual(res.returncode, 0, (left, op, right))

    def test_package_list_names_only(self):
        real_list = ROOT / 'tools/toolroot-packages.list'
        names = toolroot.read_package_list(real_list)
        self.assertGreaterEqual(len(names), 30)
        self.assertIn('e2fsprogs', names)
        self.assertIn('systemd-boot-tools', names)
        self.assertIn('busybox-static', names)
        for name in ('gcc-14', 'binutils', 'libc6-dev', 'linux-libc-dev'):
            self.assertIn(name, names)
        # The C library's shared files would shadow the machine's through env.sh's
        # LD_LIBRARY_PATH (the tool root's library folder comes first there).
        self.assertNotIn('libc6', names)
        # They come in the guest runtime instead, with the TPM emulator the guests run.
        host, guest = toolroot.read_package_sections(real_list)
        self.assertEqual(host, names)
        for name in ('swtpm', 'swtpm-libs', 'libtpms0', 'libc6'):
            self.assertIn(name, guest)
        for name in ('rustc', 'libstd-rust-dev', 'libstd-rust-1.85'):
            self.assertIn(name, names)
        # The kernel Rust compiler has the default rustc's paths: a section of its own, and the
        # compiler packages are the ones the builder guest builds the kernel with.
        kernel_rust = toolroot.read_package_parts(real_list)['kernel-rust']
        guest_tools = {line.split()[0] for line in (ROOT / 'tools/guest/kernel-tools.list').read_text().splitlines()
                       if line.strip() and not line.startswith('#')}
        for name in ('rustc-web', 'libstd-rust-web-dev', 'cargo-web', 'rust-web-clippy'):
            self.assertIn(name, kernel_rust)
            self.assertNotIn(name, names)
        self.assertTrue({'rustc-web', 'libstd-rust-web-dev'} <= guest_tools)

        for bad_text in ('m4=1.4.19-8\n', 'm4 1.4.19-8\n', 'm4\nm4\n', '# only comment\n',
                         '[guest]\nm4\n', 'm4\n[guest]\n', 'm4\n[guest]\nx\n[guest]\ny\n',
                         'm4\n[guest]\nx\nx\n', 'm4\n[host]\nx\n', 'm4\n[kernel-rust]\n',
                         'm4\n[kernel-rust]\nx\n[kernel-rust]\ny\n', '[kernel-rust]\nx\n',
                         'm4\n[host-run]\n', 'm4\n[host-run]\nx\n[host-run]\ny\n', '[host-run]\nx\n'):
            path = self.root / 'bad.list'
            path.write_text(bad_text, encoding='utf-8')
            with self.assertRaises(check.Refusal):
                toolroot.read_package_list(path)

    def test_verified_fetch_unpack_and_offline(self):
        pins_path, pkg_list, responses, deb_new, deb_all = self._fixture()
        cache = self.root / 'cache'
        dest = self.root / 'local/toolroot-debian'
        opener = FakeOpener(responses)
        with mock.patch.object(fetcher, 'OPENER', opener):
            result = toolroot.run(pkg_list, pins_path, cache, dest, self.root)
        self.assertEqual(len(result['resolved']), 2)
        by_name = {item['package']: item for item in result['resolved']}
        # Higher version from trixie-security wins over trixie.
        self.assertEqual(by_name['pkgconf']['version'], '1.8.1-4+deb13u1')
        self.assertEqual((dest / 'usr/bin/pkgconf').read_bytes(), b'new-binary\n')
        self.assertTrue((dest / 'usr/bin/pkg-config').is_symlink())
        self.assertEqual(os.readlink(dest / 'usr/bin/pkg-config'), 'pkgconf')
        self.assertEqual((dest / 'usr/share/sample/data').read_bytes(), b'sample\n')
        manifest = (dest / 'MANIFEST').read_text(encoding='ascii').splitlines()
        self.assertEqual(manifest, [
            f'pkgconf 1.8.1-4+deb13u1 amd64 {sha(deb_new)}',
            f'sample-data 2.0-1 all {sha(deb_all)}',
        ])

        # Offline rerun makes zero network requests and succeeds from verified cache.
        offline_opener = FakeOpener({})
        with mock.patch.object(fetcher, 'OPENER', offline_opener):
            off = toolroot.run(pkg_list, pins_path, cache, dest, self.root, offline=True)
        self.assertEqual(offline_opener.requested, [])
        self.assertEqual(off['fetched_files'], 0)

    def test_guest_section_unpacks_under_guest(self):
        pins_path, pkg_list, responses, deb_new, deb_all = self._fixture()
        pkg_list.write_text('pkgconf\n[guest]\nsample-data\npkgconf\n', encoding='utf-8')
        cache = self.root / 'cache'
        dest = self.root / 'local/toolroot-debian'
        with mock.patch.object(fetcher, 'OPENER', FakeOpener(responses)):
            result = toolroot.run(pkg_list, pins_path, cache, dest, self.root)
        self.assertEqual([i['package'] for i in result['guest_resolved']], ['sample-data', 'pkgconf'])
        self.assertFalse((dest / 'usr/share/sample').exists())
        self.assertEqual((dest / 'guest/usr/share/sample/data').read_bytes(), b'sample\n')
        self.assertEqual((dest / 'guest/usr/bin/pkgconf').read_bytes(), b'new-binary\n')
        # The link view of a dynamic link: <root>/lib and <root>/lib64 lead into the guest runtime.
        self.assertEqual(os.readlink(dest / 'lib'), 'guest/usr/lib')
        self.assertEqual(os.readlink(dest / 'lib64'), 'guest/usr/lib64')
        self.assertEqual((dest / 'MANIFEST').read_text(encoding='ascii').splitlines(),
                         [f'pkgconf 1.8.1-4+deb13u1 amd64 {sha(deb_new)}'])
        self.assertEqual((dest / 'guest/MANIFEST').read_text(encoding='ascii').splitlines(), [
            f'pkgconf 1.8.1-4+deb13u1 amd64 {sha(deb_new)}',
            f'sample-data 2.0-1 all {sha(deb_all)}',
        ])

    def test_kernel_rust_section_unpacks_under_kernel_rust(self):
        pins_path, pkg_list, responses, deb_new, deb_all = self._fixture()
        pkg_list.write_text('pkgconf\n[kernel-rust]\nsample-data\npkgconf\n', encoding='utf-8')
        cache = self.root / 'cache'
        dest = self.root / 'local/toolroot-debian'
        with mock.patch.object(fetcher, 'OPENER', FakeOpener(responses)):
            result = toolroot.run(pkg_list, pins_path, cache, dest, self.root)
        self.assertEqual([i['package'] for i in result['kernel_rust_resolved']], ['sample-data', 'pkgconf'])
        self.assertFalse((dest / 'usr/share/sample').exists())
        self.assertEqual((dest / 'kernel-rust/usr/share/sample/data').read_bytes(), b'sample\n')
        self.assertEqual((dest / 'kernel-rust/MANIFEST').read_text(encoding='ascii').splitlines(), [
            f'pkgconf 1.8.1-4+deb13u1 amd64 {sha(deb_new)}',
            f'sample-data 2.0-1 all {sha(deb_all)}',
        ])
        self.assertEqual((dest / 'MANIFEST').read_text(encoding='ascii').splitlines(),
                         [f'pkgconf 1.8.1-4+deb13u1 amd64 {sha(deb_new)}'])

    def test_host_run_section_unpacks_under_host_run(self):
        pins_path, pkg_list, responses, deb_new, deb_all = self._fixture()
        pkg_list.write_text('pkgconf\n[host-run]\nsample-data\npkgconf\n', encoding='utf-8')
        cache = self.root / 'cache'
        dest = self.root / 'local/toolroot-debian'
        with mock.patch.object(fetcher, 'OPENER', FakeOpener(responses)):
            result = toolroot.run(pkg_list, pins_path, cache, dest, self.root)
        self.assertEqual([i['package'] for i in result['host_run_resolved']], ['sample-data', 'pkgconf'])
        self.assertFalse((dest / 'usr/share/sample').exists())
        self.assertEqual((dest / 'host-run/usr/share/sample/data').read_bytes(), b'sample\n')
        self.assertEqual((dest / 'host-run/MANIFEST').read_text(encoding='ascii').splitlines(), [
            f'pkgconf 1.8.1-4+deb13u1 amd64 {sha(deb_new)}',
            f'sample-data 2.0-1 all {sha(deb_all)}',
        ])
        self.assertEqual((dest / 'MANIFEST').read_text(encoding='ascii').splitlines(),
                         [f'pkgconf 1.8.1-4+deb13u1 amd64 {sha(deb_new)}'])

    def test_host_run_list_carries_its_own_c_library(self):
        # The [host-run] programs run through their own Debian loader: libc6 is in that section,
        # and every program family the wrappers name is there with it.
        host_run = toolroot.read_package_parts(ROOT / 'tools/toolroot-packages.list')['host-run']
        for name in ('libc6', 'qemu-utils', 'qemu-system-x86', 'qemu-system-data', 'seabios', 'ipxe-qemu',
                     'fdisk', 'e2fsprogs'):
            self.assertIn(name, host_run)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/host-run/MANIFEST').is_file(),
                         'the Debian tool root has no host-run section (run sh tools/fetch-toolroot.sh)')
    def test_host_run_programs_load_only_the_tool_roots_files(self):
        root = (ROOT / 'local/toolroot-debian').resolve()
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'LD_PRELOAD', 'LD_AUDIT')}
        for name in ('qemu-img', 'qemu-io', 'qemu-nbd', 'qemu-system-x86_64', 'sfdisk', 'debugfs'):
            wrapper = str(ROOT / 'tools/toolroot-bin' / name)
            program = subprocess.run(['sh', wrapper, '--way-resolve'], env=env, text=True,
                                     stdout=subprocess.PIPE, check=True).stdout.strip()
            self.assertTrue(program.startswith((f'{root}/host-run/usr/bin/', f'{root}/host-run/usr/sbin/')), program)
            listing = subprocess.run(['sh', wrapper, '--way-list'], env=env, text=True,
                                     stdout=subprocess.PIPE, check=True).stdout
            for line in listing.splitlines():
                if '=>' in line:
                    self.assertIn(f'=> {root}/host-run/', line, (name, line))
            version = subprocess.run(['sh', wrapper, '-V' if name == 'debugfs' else '--version'], env=env, text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True).stdout
            if name.startswith('qemu'):
                self.assertIn('Debian', version.splitlines()[0])
        # QEMU's firmware folders are the section's qemu-bundle's, and only those.
        folders = subprocess.run(['sh', str(ROOT / 'tools/toolroot-bin/qemu-system-x86_64'), '-L', 'help'],
                                 env=env, text=True, stdout=subprocess.PIPE, check=True).stdout.split()
        bundle = f'{root}/host-run/usr/lib/x86_64-linux-gnu/qemu-bundle'
        self.assertEqual(folders, [f'{bundle}/usr/share/qemu', f'{bundle}/usr/share/seabios',
                                   f'{bundle}/usr/lib/ipxe/qemu'])
        # Selection by name: with tools/toolroot-path.sh's PATH, each name is the wrapper; a folder
        # a caller put before the machine's (a test's stand-ins) still comes first.
        for path, first in (('/usr/bin:/bin', str(ROOT / 'tools/toolroot-bin')),
                            (f'{self.root}:/usr/local/bin:/usr/bin', str(self.root))):
            env['PATH'] = path
            for name in ('qemu-img', 'qemu-system-x86_64'):
                (self.root / name).write_text('#!/bin/sh\nexit 0\n')
                (self.root / name).chmod(0o755)
                found = subprocess.run(['sh', '-c', f'WL={ROOT}; . "$WL/tools/toolroot-path.sh"; command -v {name}'],
                                       env=env, text=True, stdout=subprocess.PIPE, check=True).stdout.strip()
                self.assertEqual(found, f'{first}/{name}')

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/kernel-rust/MANIFEST').is_file(),
                         'the Debian tool root has no kernel Rust compiler (run sh tools/fetch-toolroot.sh)')
    def test_kernel_rust_versions_are_the_builder_guests(self):
        # Compiler equality (not provenance): the tool root's rustc-web is kernel-tools.list's version.
        kroot = ROOT / 'local/toolroot-debian'
        version = subprocess.check_output(
            [str(kroot / 'kernel-rust/usr/bin/rustc'), '--version'], text=True,
            env=dict(os.environ, LD_LIBRARY_PATH=f"{kroot}/kernel-rust/usr/lib/x86_64-linux-gnu:{kroot}/usr/lib/x86_64-linux-gnu")).strip()
        pinned_rustc = [line.split()[1] for line in (ROOT / 'tools/guest/kernel-tools.list').read_text().splitlines()
                        if line.startswith('rustc-web ')][0]
        self.assertTrue(version.startswith(f"rustc {pinned_rustc.split('+')[0]} "), (version, pinned_rustc))
        unpacked = {line.split()[0]: line.split()[1] for line in
                    (ROOT / 'local/toolroot-debian/kernel-rust/MANIFEST').read_text().splitlines()}
        pinned = {line.split()[0]: line.split()[1] for line in
                  (ROOT / 'tools/guest/kernel-tools.list').read_text().splitlines()
                  if line.strip() and not line.startswith('#')}
        for name in ('rustc-web', 'libstd-rust-web-dev'):
            self.assertEqual(unpacked[name], pinned[name], name)
        self.assertEqual(unpacked['cargo-web'], pinned['rustc-web'])

    def test_refuses_corrupt_inrelease_packages_deb_and_non_main(self):
        cases = [
            ({'corrupt_inrelease': True}, 'source response digest'),
            ({'oversize_inrelease': True}, 'source response size'),
            ({'corrupt_packages': True}, 'source response digest'),
            ({'corrupt_deb': True}, 'source response digest'),
            ({'component': 'pool/non-free/p/pkgconf'}, 'binary package component'),
        ]
        for idx, (kwargs, expected_msg) in enumerate(cases):
            pins_path, pkg_list, responses, _, _ = self._fixture(**kwargs)
            cache = self.root / f'cache-{idx}'
            dest = self.root / f'dest-{idx}'
            opener = FakeOpener(responses)
            with mock.patch.object(fetcher, 'OPENER', opener):
                with self.assertRaisesRegex(check.Refusal, expected_msg):
                    toolroot.run(pkg_list, pins_path, cache, dest, self.root)
            self.assertFalse(dest.exists(), kwargs)

    def test_refuses_shared_toolroot_and_symlink_destination(self):
        fake_repo = self.root / 'repo'
        (fake_repo / 'local/toolroot').mkdir(parents=True)
        with self.assertRaisesRegex(check.Refusal, 'shared local/toolroot'):
            toolroot.verify_destination(fake_repo / 'local/toolroot', fake_repo)
        link = fake_repo / 'local/toolroot-link'
        link.symlink_to(fake_repo / 'local/toolroot')
        with self.assertRaisesRegex(check.Refusal, 'symlink'):
            toolroot.verify_destination(link, fake_repo)

    def test_single_verifier_no_second_http_client(self):
        tree = ast.parse((ROOT / 'tools/fetch-toolroot.py').read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == 'urllib':
                names = {alias.name for alias in node.names}
                self.assertNotIn('request', names)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith('urllib.request'))

    def test_env_sh_defaults_and_override(self):
        repo = self.root / 'env-repo'
        (repo / 'local/toolroot/usr/lib/llvm-21/bin').mkdir(parents=True)
        (repo / 'local/toolroot-debian/usr/lib/llvm-19/bin').mkdir(parents=True)
        (repo / 'local/toolroot-debian/usr/lib/llvm-19/lib').mkdir(parents=True)
        (repo / 'local/toolroot-debian/usr/lib/llvm-19/lib/libclang-19.so.1').write_bytes(b'')
        shutil.copy2(ROOT / 'env.sh', repo / 'env.sh')

        def probe(extra_env):
            env = {k: v for k, v in os.environ.items()
                   if k not in ('WL_TOOLROOT', 'WL_LLVM', 'LIBCLANG_PATH', 'LD_LIBRARY_PATH')}
            env.update(extra_env)
            out = subprocess.check_output(
                ['sh', '-eu', '-c',
                 'WL=$1; . "$WL/env.sh"; printf "%s\\n%s\\n%s\\n%s\\n%s\\n" '
                 '"$WL_TOOLROOT" "$WL_LLVM" "$LIBCLANG_PATH" "$PATH" "$LD_LIBRARY_PATH"',
                 'sh', str(repo)],
                env=env, text=True).splitlines()
            return out

        tr, llvm, libclang, path, ldlib = probe({})
        self.assertEqual(tr, str(repo / 'local/toolroot-debian'))
        self.assertEqual(llvm, '19')
        self.assertTrue(path.startswith(f'{repo}/tools/toolroot-bin:{repo}/local/toolroot-debian/usr/sbin:'))

        tr2, llvm2, libclang2, path2, ldlib2 = probe({'WL_TOOLROOT': 'local/toolroot'})
        self.assertEqual(tr2, str(repo / 'local/toolroot'))
        self.assertEqual(llvm2, '21')
        self.assertEqual(libclang2, '/usr/lib/llvm-21/lib')
        self.assertTrue(path2.startswith(
            f'{repo}/tools/toolroot-bin:{repo}/local/toolroot/usr/sbin:'))
        self.assertIn(f'{repo}/local/toolroot/usr/lib/x86_64-linux-gnu/systemd', ldlib2)


def install_toolroot_cc(repo):
    """Copy tools/toolroot-bin, tools/toolroot-select.sh and tools/helper-origin.* into a
    made-up repository."""
    (repo / 'tools/toolroot-bin').mkdir(parents=True, exist_ok=True)
    for path in (ROOT / 'tools/toolroot-bin').iterdir():
        if path.is_dir():
            shutil.copytree(path, repo / 'tools/toolroot-bin' / path.name, dirs_exist_ok=True)
        else:
            shutil.copy2(path, repo / 'tools/toolroot-bin' / path.name)
    (repo / 'kernel').mkdir(exist_ok=True)
    shutil.copy2(ROOT / 'kernel/base.env', repo / 'kernel/base.env')
    for name in ('toolroot-select.sh', 'helper-origin.sh', 'helper-origin.debian'):
        shutil.copy2(ROOT / 'tools' / name, repo / 'tools' / name)


REAL_ROOT = ROOT / 'local/toolroot-debian'


def root_binutil(name, *args, check=True):
    """The Debian tool root's binutils program <name> (with its library folder, as
    tools/toolroot-bin/cc runs the tool root's programs), never the machine's (a clean Debian
    machine may have no binutils): the test fixtures read and edit ELF files with them. Returns
    its standard output."""
    tool = REAL_ROOT / f'usr/bin/x86_64-linux-gnu-{name}'
    lib = REAL_ROOT / 'usr/lib/x86_64-linux-gnu'
    return subprocess.run([str(tool), *args], check=check, text=True, stdout=subprocess.PIPE,
                          env=dict(os.environ, LD_LIBRARY_PATH=str(lib))).stdout


def link_kind(path):
    """'static', 'static-pie' or 'dynamic', as the Debian tool root's readelf reads <path> (never the
    machine's file: a clean Debian machine has none): an ELF executable without a program
    interpreter or a needed library is static (type EXEC) or static-pie (type DYN, DF_1_PIE)."""
    out = root_binutil('readelf', '-W', '-h', '-l', '-d', '--', str(path))
    kind = re.search(r'^ +Type: +(\w+) ', out, re.M)
    if re.search(r'^ +INTERP ', out, re.M) or '(NEEDED)' in out or not kind:
        return 'dynamic'
    if kind.group(1) == 'EXEC':
        return 'static'
    flags = re.search(r'\(FLAGS_1\) +Flags: (.*)$', out, re.M)
    return 'static-pie' if kind.group(1) == 'DYN' and flags and 'PIE' in flags.group(1).split() else 'dynamic'


def root_objcopy(*args):
    root_binutil('objcopy', *args)


def stand_in_compiler(root):
    """A stand-in for the tool root's GCC in a made-up tool root: records the PATH it was started
    with, its arguments and LD_LIBRARY_PATH, then compiles with the REAL Debian tool root's GCC
    by absolute path (its sysroot, -B and library folder in place of the made-up root's, as
    tools/toolroot-bin/cc runs it), never a compiler of the machine's: a clean Debian machine
    may have none."""
    real = REAL_ROOT.resolve()
    driver = root / 'usr/bin/x86_64-linux-gnu-gcc-14'
    driver.parent.mkdir(parents=True, exist_ok=True)
    driver.write_text(
        '#!/bin/sh\n'
        '# The wrapper runs the compiler with PATH set to the tool root\'s usr/bin alone.\n'
        'printf "%s\\n" "$PATH" > "$0.path"\n'
        'PATH=/usr/bin:/bin\n'
        'printf "%s\\n" "$@" > "$(dirname "$0")/../../argv"\n'
        'printf "%s\\n" "${LD_LIBRARY_PATH:-}" "${C_INCLUDE_PATH:-}" "${LIBRARY_PATH:-}" > "$(dirname "$0")/../../env"\n'
        'for a do shift; case $a in --sysroot=*|-B*) ;; *) set -- "$@" "$a" ;; esac; done\n'
        f'real={real}\n'
        '[ -x "$real/usr/bin/x86_64-linux-gnu-gcc-14" ] || '
        '{ echo "stand-in: no Debian tool root at $real (run sh tools/fetch-toolroot.sh)" >&2; exit 1; }\n'
        'PATH=$real/usr/bin LD_LIBRARY_PATH=$real/usr/lib/x86_64-linux-gnu '
        'exec "$real/usr/bin/x86_64-linux-gnu-gcc-14" --sysroot="$real" -B"$real/usr/bin/" "$@"\n', encoding='ascii')
    driver.chmod(0o755)
    for tool in ('as', 'ld', 'readelf'):
        stand_in = root / f'usr/bin/x86_64-linux-gnu-{tool}'
        stand_in.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        stand_in.chmod(0o755)
    return driver


def stand_in_readelf(root):
    """The made-up tool root's readelf: the REAL Debian tool root's, by absolute path with its
    library folder, as tools/toolroot-select.sh's toolroot_static_program runs a root's readelf
    (never the machine's: a clean Debian machine has no binutils)."""
    real = REAL_ROOT.resolve()
    tool = root / 'usr/bin/x86_64-linux-gnu-readelf'
    tool.parent.mkdir(parents=True, exist_ok=True)
    (root / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True, exist_ok=True)
    tool.write_text('#!/bin/sh\n'
                    f'LD_LIBRARY_PATH={real}/usr/lib/x86_64-linux-gnu exec {real}/usr/bin/x86_64-linux-gnu-readelf "$@"\n',
                    encoding='ascii')
    tool.chmod(0o755)
    return tool


def stand_in_rustc(root):
    """A stand-in for the tool root's rustc and its standard library: records its arguments
    and the variables it was given, and compiles nothing."""
    driver = root / 'usr/bin/rustc'
    driver.parent.mkdir(parents=True, exist_ok=True)
    driver.write_text(
        '#!/bin/sh\n'
        'printf "%s\\n" "$@" > "$(dirname "$0")/../../rust-argv"\n'
        'printf "%s\\n" "${RUSTUP_TOOLCHAIN:-}" "${WL_TOOLROOT:-}" "${LD_LIBRARY_PATH:-}" "${RUSTC_BOOTSTRAP:-}" > "$(dirname "$0")/../../rust-env"\n',
        encoding='ascii')
    driver.chmod(0o755)
    std = root / 'usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-0000.rlib'
    std.parent.mkdir(parents=True, exist_ok=True)
    std.write_bytes(b'')
    return driver


def stand_in_kernel_rust(root):
    """Stand-ins for the tool root's kernel Rust compiler and cargo (under kernel-rust/): each
    records its arguments and the variables cargo-kernel sets, and builds nothing."""
    base = root / 'kernel-rust/usr'
    (base / 'bin').mkdir(parents=True, exist_ok=True)
    for name in ('rustc', 'cargo'):
        tool = base / 'bin' / name
        tool.write_text(
            '#!/bin/sh\n'
            '[ "${1:-}" != --version ] || { echo "' + name + ' 9.9.9 (stand-in)"; exit 0; }\n'
            # cargo metadata: the fixture graph beside the root, or one package of no source.
            '[ "${1:-}" != metadata ] || { cat "$(dirname "$0")/../../metadata.json" 2>/dev/null || '
            'echo \'{"packages": [{"name": "local", "source": null, "dependencies": []}]}\'; exit 0; }\n'
            f'printf "%s\\n" "$@" > "$(dirname "$0")/../../{name}-argv"\n'
            f'printf "%s\\n" "${{RUSTC:-}}" "${{CARGO_INCREMENTAL:-}}" "${{CARGO_HOME:-}}" "${{RUSTUP_TOOLCHAIN:-}}" > "$(dirname "$0")/../../{name}-env"\n',
            encoding='ascii')
        tool.chmod(0o755)
    std = base / 'lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-0001.rlib'
    std.parent.mkdir(parents=True, exist_ok=True)
    std.write_bytes(b'')
    return base / 'bin'


class MkInitramfsBusyBoxTest(unittest.TestCase):
    """Where tools/mk-initramfs.sh takes the small guests' BusyBox from."""

    MACHINE = Path('/usr/bin/busybox')

    @classmethod
    def setUpClass(cls):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        cls.repo = Path(cls.tmp.name) / 'repo'
        (cls.repo / 'tools/guest').mkdir(parents=True)
        shutil.copy2(ROOT / 'tools/mk-initramfs.sh', cls.repo / 'tools/mk-initramfs.sh')
        shutil.copy2(ROOT / 'tools/guest/init', cls.repo / 'tools/guest/init')
        shutil.copy2(ROOT / 'tools/guest/handover.c', cls.repo / 'tools/guest/handover.c')
        shutil.copy2(ROOT / 'env.sh', cls.repo / 'env.sh')
        shutil.copy2(ROOT / 'tools/kernel-guest-verify.sh', cls.repo / 'tools/kernel-guest-verify.sh')
        shutil.copy2(ROOT / 'tools/kernel-builder.sh', cls.repo / 'tools/kernel-builder.sh')
        # What the boot check reads for a guest build's chain: the image pins, through base.sh.
        for name in ('tools/instance/base.sh', 'tools/instance/debian/image.env', 'tools/toolroot-path.sh'):
            (cls.repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, cls.repo / name)
        install_toolroot_cc(cls.repo)
        # A static program stands in for a BusyBox: the script checks only that.
        source = Path(cls.tmp.name) / 'stand-in.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        cls.static = Path(cls.tmp.name) / 'stand-in'
        # Built with the checkout's own wrapper (the selected tool root's compiler), never the machine's.
        subprocess.run([str(ROOT / 'tools/toolroot-bin/cc'), '-static', '-o', str(cls.static), str(source)],
                       check=True)
        cls.debian = cls.repo / 'local/toolroot-debian'
        (cls.debian / 'usr/bin').mkdir(parents=True)
        stand_in_compiler(cls.debian)
        # mk-initramfs.sh judges BusyBox static with the selected root's readelf.
        stand_in_readelf(cls.debian)
        (cls.repo / 'local/toolroot/usr/bin').mkdir(parents=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        busybox = self.debian / 'usr/bin/busybox'
        if busybox.exists():
            busybox.unlink()

    def pack(self, extra_env):
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_BUSYBOX')}
        env.update({'WL_GUEST_MODULES': 'none', 'WL_KERNEL_OUT': str(self.repo / 'none')})
        env.update(extra_env)
        return subprocess.run(['sh', str(self.repo / 'tools/mk-initramfs.sh'), 'busybox-case'],
                              env=env, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=120, check=False)

    def used(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [line for line in result.stdout.splitlines()
                 if line.startswith('mk-initramfs: busybox ')]
        self.assertEqual(len(lines), 1, result.stdout)
        path, digest = lines[0].split()[2], lines[0].split()[4]
        self.assertEqual(digest, sha(Path(path).read_bytes()))
        return Path(path)

    def test_default_modules_leave_out_the_printing_demo(self):
        # A host build's kernel output with the three Rust samples: by default the guest takes
        # rust_minimal and rust_misc_device, never rust_print (a demo that prints at priorities 0
        # to 4, which the boot judge refuses); named explicitly it is still packed.
        out = Path(self.tmp.name) / 'kernel-dev'
        (out / 'samples/rust').mkdir(parents=True, exist_ok=True)
        for name in ('rust_minimal.ko', 'rust_misc_device.ko', 'rust_print.ko'):
            (out / 'samples/rust' / name).write_bytes(b'module')
        # Shaped as a guest build booted from the pinned image's own kernel (tests/way-tools/
        # standin-kernel.sh): the boot check takes it as any such build, and refuses one built here.
        subprocess.run(['sh', str(ROOT / 'tests/way-tools/standin-kernel.sh'), str(out)],
                       env=dict(os.environ, WL=str(ROOT)), check=True)
        chosen = Path(self.tmp.name) / 'modules-busybox'
        shutil.copy2(self.static, chosen)
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_GUEST_MODULES', 'WL_KERNEL_BUILDER')}
        env.update({'WL_BUSYBOX': str(chosen), 'WL_KERNEL_OUT': str(out), 'WL_TOOLROOT': 'local/toolroot-debian'})
        shutil.copy2(self.static, self.debian / 'usr/bin/busybox')
        def packed(extra):
            result = subprocess.run(['sh', str(self.repo / 'tools/mk-initramfs.sh'), 'modules-case'],
                                    env=dict(env, **extra), text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=120, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            return sorted(p.name for p in (self.repo / 'local/tmp/initramfs-modules-case/lib/modules').iterdir())
        self.assertEqual(packed({}), ['rust_minimal.ko', 'rust_misc_device.ko'])
        self.assertEqual(packed({'WL_GUEST_MODULES': 'samples/rust/rust_print.ko'}), ['rust_print.ko'])
        self.assertEqual(packed({'WL_GUEST_MODULES': 'none'}), [])

    def test_wl_busybox_wins(self):
        shutil.copy2(self.static, self.debian / 'usr/bin/busybox')
        chosen = Path(self.tmp.name) / 'chosen-busybox'
        shutil.copy2(self.static, chosen)
        result = self.pack({'WL_BUSYBOX': str(chosen), 'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertEqual(self.used(result), chosen)

    def test_debian_root_busybox_is_taken(self):
        shutil.copy2(self.static, self.debian / 'usr/bin/busybox')
        for selected in ('local/toolroot-debian', str(self.debian), str(self.debian) + '/'):
            result = self.pack({'WL_TOOLROOT': selected})
            self.assertEqual(self.used(result), self.debian / 'usr/bin/busybox', selected)
            driver = self.debian / 'usr/bin/x86_64-linux-gnu-gcc-14'
            self.assertIn(f'mk-initramfs: cc {driver} sha256 {sha(driver.read_bytes())}',
                          result.stdout, selected)

    def test_debian_root_without_compiler_fails(self):
        shutil.copy2(self.static, self.debian / 'usr/bin/busybox')
        driver = self.debian / 'usr/bin/x86_64-linux-gnu-gcc-14'
        driver.rename(driver.with_name('moved-away'))
        image = self.repo / 'local/build/initramfs-busybox-case.cpio.gz'
        if image.exists():
            image.unlink()
        try:
            result = self.pack({'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('has no C compiler', result.stderr)
            self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
            self.assertNotIn('mk-initramfs: cc ', result.stdout)
            self.assertFalse(image.exists())
        finally:
            driver.with_name('moved-away').rename(driver)

    def test_dynamic_busybox_is_refused(self):
        # A dynamically linked program as BusyBox, judged by the selected root's readelf: refused
        # before the compiler runs or an image is written.
        shutil.copy2(self.static, self.debian / 'usr/bin/busybox')
        dynamic = Path(self.tmp.name) / 'dynamic-busybox'
        shutil.copy2(REAL_ROOT / 'usr/bin/mtools', dynamic)
        image = self.repo / 'local/build/initramfs-busybox-case.cpio.gz'
        if image.exists():
            image.unlink()
        result = self.pack({'WL_BUSYBOX': str(dynamic), 'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not a statically linked executable', result.stderr)
        self.assertIn(f'{dynamic} is not a static binary', result.stderr)
        self.assertNotIn('mk-initramfs: busybox ', result.stdout)
        self.assertFalse(image.exists())

    def test_debian_root_without_readelf_fails(self):
        # A root with BusyBox and no readelf: the static check fails closed with the fetcher's line.
        shutil.copy2(self.static, self.debian / 'usr/bin/busybox')
        readelf = self.debian / 'usr/bin/x86_64-linux-gnu-readelf'
        readelf.rename(readelf.with_name('readelf-moved-away'))
        image = self.repo / 'local/build/initramfs-busybox-case.cpio.gz'
        if image.exists():
            image.unlink()
        try:
            result = self.pack({'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('has no readelf (binutils)', result.stderr)
            self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
            self.assertNotIn('mk-initramfs: busybox ', result.stdout)
            self.assertFalse(image.exists())
        finally:
            readelf.with_name('readelf-moved-away').rename(readelf)

    def test_debian_root_without_busybox_fails(self):
        image = self.repo / 'local/build/initramfs-busybox-case.cpio.gz'
        if image.exists():
            image.unlink()
        result = self.pack({'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('has no BusyBox: run sh tools/fetch-toolroot.sh', result.stderr)
        self.assertNotIn('mk-initramfs: busybox ', result.stdout)
        self.assertFalse(image.exists())

    def assert_fails_closed(self, selected, line='run sh tools/fetch-toolroot.sh'):
        image = self.repo / 'local/build/initramfs-busybox-case.cpio.gz'
        if image.exists():
            image.unlink()
        result = self.pack({'WL_TOOLROOT': selected})
        self.assertNotEqual(result.returncode, 0, selected)
        self.assertIn(line, result.stderr, selected)
        self.assertNotIn('mk-initramfs: busybox ', result.stdout, selected)
        self.assertFalse(image.exists(), selected)

    def test_debian_root_dot_suffix_without_busybox_fails(self):
        self.assert_fails_closed('local/toolroot-debian/.')
        self.assert_fails_closed(str(self.debian) + '/.')

    def test_debian_root_alias_link_without_busybox_fails(self):
        alias = self.repo / 'local/debian-alias'
        if not alias.is_symlink():
            alias.symlink_to('toolroot-debian')
        self.assert_fails_closed('local/debian-alias')

    def test_renamed_root_without_busybox_fails(self):
        (self.repo / 'local/tools-renamed/usr/bin').mkdir(parents=True, exist_ok=True)
        self.assert_fails_closed('local/tools-renamed')

    def test_busybox_line_names_the_fetcher(self):
        self.assert_fails_closed('local/toolroot-debian', 'has no BusyBox: run sh tools/fetch-toolroot.sh')

    def test_staged_copy_without_selection_file(self):
        stage = Path(self.tmp.name) / 'stage'
        (stage / 'tools/guest').mkdir(parents=True, exist_ok=True)
        for name in ('tools/mk-initramfs.sh', 'tools/kernel-builder.sh', 'tools/guest/init', 'tools/guest/handover.c'):
            shutil.copy2(ROOT / name, stage / name)
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_BUSYBOX')}
        env.update({'WL_GUEST_MODULES': 'none', 'WL_KERNEL_OUT': str(stage / 'none')})
        def pack(extra):
            return subprocess.run(['sh', str(stage / 'tools/mk-initramfs.sh'), 'staged'],
                                  env=dict(env, **extra), text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=120, check=False)
        result = pack({'WL_TOOLROOT': str(self.debian)})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('tools/toolroot-select.sh is missing', result.stderr)
        result = pack({})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('tools/toolroot-select.sh is missing', result.stderr)

    def test_missing_root_fails(self):
        self.assert_fails_closed('local/no-such-root', 'is not a folder: run sh tools/fetch-toolroot.sh')

    def test_default_root_takes_debian_busybox(self):
        shutil.copy2(self.static, self.debian / 'usr/bin/busybox')
        result = self.pack({})
        self.assertEqual(self.used(result), self.debian / 'usr/bin/busybox')
        result = self.pack({'WL_TOOLROOT': ''})
        self.assertEqual(self.used(result), self.debian / 'usr/bin/busybox')
        # An explicit earlier root cannot take BusyBox from the machine.
        link = self.repo / 'local/default-link'
        if not link.is_symlink():
            link.symlink_to('toolroot')
        for selected in ('local/toolroot', 'local/toolroot/.', 'local/default-link'):
            result = self.pack({'WL_TOOLROOT': selected})
            self.assertNotEqual(result.returncode, 0, selected)
            self.assertIn('has no BusyBox', result.stderr, selected)


class ToolrootCcTest(unittest.TestCase):
    """tools/toolroot-bin: cc and gcc follow the selected tool root, including the
    default; tools/helper-origin.sh tells the two compilers apart."""

    @classmethod
    def setUpClass(cls):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        cls.repo = Path(cls.tmp.name) / 'repo'
        install_toolroot_cc(cls.repo)
        (cls.repo / 'local/toolroot/usr/bin').mkdir(parents=True)
        cls.debian = cls.repo / 'local/toolroot-debian'
        cls.driver = stand_in_compiler(cls.debian)
        cls.rustc = stand_in_rustc(cls.debian)
        (cls.repo / 'local/empty-root/usr/bin').mkdir(parents=True)
        cls.no_std = cls.repo / 'local/no-std-root'
        stand_in_rustc(cls.no_std)
        shutil.rmtree(cls.no_std / 'usr/lib/rustlib')
        (cls.repo / 'local/debian-alias').symlink_to('toolroot-debian')
        (cls.repo / 'local/default-link').symlink_to('toolroot')
        cls.wrapper_dir = cls.repo / 'tools/toolroot-bin'

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_cc(self, name, args, extra_env):
        env = {k: v for k, v in os.environ.items()
               if k not in ('WL_TOOLROOT', 'C_INCLUDE_PATH', 'LIBRARY_PATH', 'LD_LIBRARY_PATH',
                            'RUSTUP_TOOLCHAIN', 'CARGO_HOME')}
        env['PATH'] = f"{self.wrapper_dir}:{env.get('PATH', os.defpath)}"
        env.update({k: v for k, v in extra_env.items() if k != '_cwd'})
        return subprocess.run([name] + args, env=env, text=True, cwd=extra_env.get('_cwd', self.tmp.name),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=120, check=False)

    def test_default_root_is_debians(self):
        for selected in (None, '', 'local/toolroot-debian', 'local/toolroot-debian/.', 'local/debian-alias'):
            extra = {} if selected is None else {'WL_TOOLROOT': selected}
            for name in ('cc', 'gcc', 'x86_64-linux-gnu-gcc'):
                result = self.run_cc(name, ['--way-resolve'], extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(os.path.realpath(result.stdout.strip()), str(self.driver), (selected, name))
            result = self.run_cc('cc', ['--version'], extra)
            self.assertEqual(result.returncode, 0, result.stderr)
        for selected in ('local/toolroot', 'local/toolroot/.', 'local/default-link'):
            result = self.run_cc('cc', ['--way-resolve'], {'WL_TOOLROOT': selected})
            self.assertNotEqual(result.returncode, 0, selected)
            self.assertIn('has no C compiler', result.stderr)

    def test_other_root_takes_its_compiler(self):
        for selected in ('local/toolroot-debian', 'local/toolroot-debian/.',
                         'local/debian-alias', str(self.debian)):
            for name in ('cc', 'gcc'):
                result = self.run_cc(name, ['--way-resolve'], {'WL_TOOLROOT': selected})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), str(self.driver), (selected, name))
        out = Path(self.tmp.name) / 'probe'
        source = Path(self.tmp.name) / 'probe.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        result = self.run_cc('gcc', ['-static', '-o', str(out), str(source)],
                             {'WL_TOOLROOT': 'local/toolroot-debian',
                              'C_INCLUDE_PATH': f'/usr/include:{self.debian}/usr/include',
                              'LIBRARY_PATH': '/usr/lib/x86_64-linux-gnu'})
        self.assertEqual(result.returncode, 0, result.stderr)
        argv = (self.debian / 'argv').read_text().splitlines()
        self.assertEqual(argv[:2], [f'--sysroot={self.debian}', f'-B{self.debian}/usr/bin/'])
        self.assertNotIn('dynamic link', result.stderr)
        ldlib, cinc, lib = (self.debian / 'env').read_text().splitlines()
        self.assertTrue(ldlib.startswith(f'{self.debian}/usr/lib/x86_64-linux-gnu'))
        self.assertEqual(cinc, f'{self.debian}/usr/include')
        self.assertEqual(lib, '')

    def guest_runtime(self, present):
        guest_lib = self.debian / 'guest/usr/lib/x86_64-linux-gnu'
        for name, target in (('lib', 'guest/usr/lib'), ('lib64', 'guest/usr/lib64')):
            link = self.debian / name
            if link.is_symlink():
                link.unlink()
            if present:
                link.symlink_to(target)
        if present:
            guest_lib.mkdir(parents=True, exist_ok=True)
            (guest_lib / 'libc.so.6').write_bytes(b'')
            (self.debian / 'guest/usr/lib64').mkdir(parents=True, exist_ok=True)
            (self.debian / 'guest/usr/lib64/ld-linux-x86-64.so.2').write_bytes(b'')

    def test_dynamic_link_is_the_tool_roots(self):
        source = Path(self.tmp.name) / 'dyn.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        self.guest_runtime(True)
        try:
            for args in (['-o', 'dyn-a'], ['-odyn-b'], ['-shared', '-fPIC', '-o', 'dyn.so'], []):
                argv_file = self.debian / 'argv'
                if argv_file.exists():
                    argv_file.unlink()
                result = self.run_cc('cc', args + [str(source)], {'WL_TOOLROOT': 'local/toolroot-debian'})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, '', args)
                argv = argv_file.read_text().splitlines()
                self.assertEqual(argv[:2], [f'--sysroot={self.debian}', f'-B{self.debian}/usr/bin/'])
                self.assertEqual(argv[-1], f'-Wl,-rpath-link,{self.debian}/guest/usr/lib/x86_64-linux-gnu')
            # The same link with no selection is still made by the tool-root compiler.
            result = self.run_cc('cc', ['-o', 'dyn-default', str(source)], {})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, '')
            self.assertEqual((self.debian / 'argv').read_text().splitlines()[:2],
                             [f'--sysroot={self.debian}', f'-B{self.debian}/usr/bin/'])
            # A host tool link: WL_HOST_LINK=1, or a sanitizer: the machine's, said once. The
            # "machine's" compiler here is a stand-in first on PATH after the wrappers (it marks
            # its use), so the test never runs the build machine's own compiler.
            fake_machine = Path(self.tmp.name) / 'machine-bin'
            fake_machine.mkdir(exist_ok=True)
            marker = Path(self.tmp.name) / 'machine-cc-used'
            machine_stub = fake_machine / 'cc'
            machine_stub.write_text(f'#!/bin/sh\n: > {marker}\n', encoding='ascii')
            machine_stub.chmod(0o755)
            for args, extra, output in ((['-o', 'host-a'], {'WL_HOST_LINK': '1'}, 'host-a'),
                                        (['-fsanitize=address', '-o', 'host-b'], {}, 'host-b')):
                argv_file = self.debian / 'argv'
                if argv_file.exists():
                    argv_file.unlink()
                if marker.exists():
                    marker.unlink()
                env = {'PATH': f'{self.wrapper_dir}:{fake_machine}:{os.defpath}'}
                env.update(extra)
                result = self.run_cc('cc', args + [str(source)], env)
                self.assertEqual(result.stderr,
                                 f"toolroot-cc: dynamic link by the machine's compiler: {output}\n")
                self.assertFalse(argv_file.exists(), args)
                self.assertTrue(marker.exists(), args)
            marker.unlink()
            root_cc = self.debian / 'usr/bin/cc'
            root_cc.write_text('#!/bin/sh\nexit 42\n', encoding='ascii')
            root_cc.chmod(0o755)
            try:
                path = f'{self.wrapper_dir}:{self.debian}/usr/bin:{fake_machine}:{os.defpath}'
                result = self.run_cc('cc', ['-o', 'host-root-skip', str(source)],
                                     {'PATH': path, 'WL_HOST_LINK': '1'})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr,
                                 "toolroot-cc: dynamic link by the machine's compiler: host-root-skip\n")
                self.assertTrue(marker.exists())
            finally:
                root_cc.unlink()
            # With the sanitizer runtimes in the tool root, an address/undefined sanitizer link is
            # the tool root's; a sanitizer whose runtime it lacks stays the machine's, said.
            lib = self.debian / 'usr/lib/x86_64-linux-gnu'
            lib.mkdir(parents=True, exist_ok=True)
            for runtime in ('libasan.so.8', 'libubsan.so.1'):
                (lib / runtime).write_bytes(b'')
            try:
                argv_file = self.debian / 'argv'
                if argv_file.exists():
                    argv_file.unlink()
                result = self.run_cc('cc', ['-fsanitize=address,undefined', '-o', 'san-a', str(source)],
                                     {'WL_TOOLROOT': 'local/toolroot-debian'})
                self.assertEqual(result.stderr, '')
                self.assertTrue(argv_file.exists())
                argv_file.unlink()
                # The next cc on PATH takes it: the stand-in, never the build machine's compiler.
                if marker.exists():
                    marker.unlink()
                result = self.run_cc('cc', ['-fsanitize=thread', '-o', 'san-t', str(source)],
                                     {'WL_TOOLROOT': 'local/toolroot-debian',
                                      'PATH': f'{self.wrapper_dir}:{fake_machine}:{os.defpath}'})
                self.assertEqual(result.stderr, "toolroot-cc: dynamic link by the machine's compiler: san-t\n")
                self.assertFalse(argv_file.exists())
                self.assertTrue(marker.exists())
            finally:
                for runtime in ('libasan.so.8', 'libubsan.so.1'):
                    (lib / runtime).unlink()
            # A machine library path is refused for a dynamic link too.
            self.refused(['-o', 'dyn-c', str(source), '-L/usr/lib/x86_64-linux-gnu', '-lcurl'], '-L /usr/lib')
        finally:
            self.guest_runtime(False)
        # Without the guest runtime a dynamic link fails, naming the fetcher.
        result = self.run_cc('cc', ['-o', 'dyn-d', str(source)], {'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('has no guest runtime for a dynamic link', result.stderr)
        self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
        # Not links, or static: the tool root's compiler, nothing on stderr.
        for args in (['-c', '-o', 'dyn.o', str(source)], ['-static', '-o', 'st', str(source)],
                     ['-r', '-o', 'part.o', 'dyn.o'], ['-E', str(source)], ['--version'],
                     ['-x', 'c', '-o', 'x', '-c', str(source)]):
            argv_file = self.debian / 'argv'
            if argv_file.exists():
                argv_file.unlink()
            result = self.run_cc('cc', args, {'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertNotIn('dynamic link', result.stderr, args)
            self.assertTrue(argv_file.exists(), args)

    def refused(self, args, name, extra=None):
        env = {'WL_TOOLROOT': 'local/toolroot-debian'}
        env.update(extra or {})
        argv_file = self.debian / 'argv'
        if argv_file.exists():
            argv_file.unlink()
        result = self.run_cc('cc', args, env)
        self.assertNotEqual(result.returncode, 0, args)
        self.assertIn('toolroot-cc: refused: ', result.stderr, args)
        self.assertIn(name, result.stderr, args)
        self.assertFalse(argv_file.exists(), args)

    def test_machine_paths_in_arguments_are_refused(self):
        source = Path(self.tmp.name) / 'arg.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        atfile = Path(self.tmp.name) / 'args.rsp'
        atfile.write_text("-O2 '-I/usr/include'\n", encoding='ascii')
        # The reviewer's five probes, each refused by name.
        self.refused(['-I/usr/include', '-c', str(source)], '-I /usr/include')
        self.refused(['-L/usr/lib/x86_64-linux-gnu', '-static', '-o', 'x', str(source)],
                     '-L /usr/lib/x86_64-linux-gnu')
        self.refused(['-static', '-o', 'x', str(source), '/usr/lib/x86_64-linux-gnu/libc.a'],
                     'input /usr/lib/x86_64-linux-gnu/libc.a')
        self.refused([f'@{atfile}', '-c', str(source)], '-I /usr/include')
        self.refused(['-specs=/usr/lib/gcc/specs', '-c', str(source)], '-specs /usr/lib/gcc/specs')
        # More forms of the same rule.
        for args, name in ((['-isystem', '/usr/include', '-c', str(source)], '-isystem /usr/include'),
                           (['-idirafter/usr/local/include', '-c', str(source)], '-idirafter'),
                           (['-include', '/usr/include/stdio.h', '-c', str(source)], '-include'),
                           (['-B/usr/bin/', '-c', str(source)], '-B /usr/bin/'),
                           (['--sysroot=/', '-c', str(source)], 'the wrapper sets the only sysroot'),
                           (['-isysroot', '/', '-c', str(source)], 'the wrapper sets the only sysroot'),
                           (['-static', '-Wl,-L,/usr/lib', '-o', 'x', str(source)], '-Wl -L'),
                           (['-static', '-Wl,-rpath-link=/lib/x86_64-linux-gnu', '-o', 'x', str(source)], '-Wl -rpath-link='),
                           (['-static', '-Xlinker', '-rpath-link', '-Xlinker', '/usr/lib', '-o', 'x', str(source)],
                            '-Xlinker -rpath-link'),
                           (['-static', '-T', '/usr/lib/x86_64-linux-gnu/ldscripts/x.ld', '-o', 'x', str(source)], '-T'),
                           (['-c', '/etc/../usr/include/../../etc/x.c'], 'input /etc/')):
            self.refused(args, name)
        # A link into the machine's folders from the project tree is refused by its target.
        alias = Path(self.tmp.name) / 'include-alias'
        if not alias.is_symlink():
            alias.symlink_to('/usr/include')
        self.refused([f'-I{alias}', '-c', str(source)], 'resolves to /usr/include')
        # Project-tree and scratch paths pass.
        (Path(self.tmp.name) / 'inc').mkdir(exist_ok=True)
        result = self.run_cc('cc', ['-I', str(ROOT / 'tools/guest'), f'-I{self.tmp.name}/inc', '-static',
                                    '-o', 'ok', str(ROOT / 'tools/guest/handover.c')],
                             {'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')

    def test_only_the_wrappers_linker_and_programs(self):
        """No argument chooses another linker, program prefix, wrapper, plugin or spec: GCC's
        collect2 takes a linker the tool root does not carry (ld.lld, ld.gold, ld.mold) from PATH."""
        source = Path(self.tmp.name) / 'linker.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        outside = Path(self.tmp.name) / 'outside'
        outside.mkdir(exist_ok=True)
        atfile = Path(self.tmp.name) / 'fuse.rsp'
        atfile.write_text('-O2 -fuse-ld=gold\n', encoding='ascii')
        link = ['-static', '-o', 'x', str(source)]
        for args, name in ((['-fuse-ld=lld'] + link, '-fuse-ld=lld: the wrapper sets the only linker'),
                           (['-fuse-ld=gold'] + link, '-fuse-ld=gold: the wrapper sets the only linker'),
                           (['-fuse-ld=mold'] + link, '-fuse-ld=mold: the wrapper sets the only linker'),
                           (['-fuse-ld=/usr/bin/ld'] + link, '-fuse-ld=/usr/bin/ld: the wrapper sets'),
                           (['--fuse-ld=lld'] + link, '--fuse-ld=lld: the wrapper sets the only linker'),
                           ([f'@{atfile}'] + link, '-fuse-ld=gold: the wrapper sets the only linker'),
                           (['--ld-path=/usr/bin/ld.lld'] + link, '--ld-path=/usr/bin/ld.lld: the wrapper sets'),
                           ([f'--ld-path={outside}/ld'] + link, 'the wrapper sets the only linker'),
                           ([f'-B{outside}/'] + link, f'-B {outside}/: a program prefix'),
                           (['-B', str(outside)] + link, f'-B {outside}: a program prefix'),
                           ([f'--prefix={outside}'] + link, f'--prefix {outside}: a program prefix'),
                           (['-wrapper', 'env'] + link, '-wrapper: the wrapper alone chooses'),
                           ([f'-fplugin={outside}/p.so', '-c', str(source)], f'-fplugin {outside}/p.so: a compiler plugin'),
                           ([f'-iplugindir={outside}', '-c', str(source)], f'-iplugindir {outside}: a compiler plugin'),
                           ([f'-specs={outside}/s'] + link, f'-specs {outside}/s: a spec file can name another linker'),
                           ([f'-Wl,-plugin,{outside}/p.so'] + link, f'-Wl -plugin {outside}/p.so: a linker plugin'),
                           ([f'-Wl,--plugin={outside}/p.so'] + link, f'-Wl --plugin {outside}/p.so: a linker plugin'),
                           (['-Xlinker', '-plugin', '-Xlinker', f'{outside}/p.so'] + link,
                            f'-Xlinker -plugin {outside}/p.so: a linker plugin')):
            self.refused(args, name)
        # -fuse-ld=bfd is the tool root's own ld.bfd; -B into the tool root passes.
        for args in (['-fuse-ld=bfd'] + link, [f'-B{self.debian}/usr/bin/'] + link):
            result = self.run_cc('cc', args, {'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertEqual(result.returncode, 0, (args, result.stderr))
            self.assertIn(args[0], (self.debian / 'argv').read_text().splitlines(), args)
            # The compiler ran with PATH set to the tool root's usr/bin alone.
            seen = Path(str(self.driver) + '.path').read_text().strip()
            self.assertEqual(os.path.realpath(seen), os.path.realpath(self.debian / 'usr/bin'), args)
            self.assertNotIn(':', seen, args)
        # By the rule alone (the stand-in compiler drops the made-up root's options): a linker plugin
        # inside the tool root passes, and a program interpreter outside the machine's folders
        # (written into the output, run by nothing during the link).
        for args in ([f'-Wl,-plugin,{self.debian}/usr/lib/p.so'], [f'-Wl,--dynamic-linker={outside}/ld.so'],
                     ['-Xlinker', '-plugin', '-Xlinker', f'{self.debian}/usr/lib/p.so']):
            rule = subprocess.run([sys.executable, '-B', '-I', str(ROOT / 'tools/toolroot-bin/toolroot-args.py'),
                                   str(self.debian.resolve())] + args + ['x.o'], text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(rule.returncode, 0, (args, rule.stderr))

    def test_search_variables_are_filtered_by_physical_path(self):
        link = self.debian / 'usr/include-machine'
        if not link.is_symlink():
            link.symlink_to('/usr/include')
        (self.debian / 'usr/include').mkdir(parents=True, exist_ok=True)
        source = Path(self.tmp.name) / 'var.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        result = self.run_cc('cc', ['-static', '-o', 'v', str(source)],
                             {'WL_TOOLROOT': 'local/toolroot-debian',
                              'C_INCLUDE_PATH': f'{link}:{self.debian}/usr/include',
                              'LIBRARY_PATH': '/usr/lib/x86_64-linux-gnu'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count('\n'), 1, result.stderr)
        self.assertIn('dropped search entries of the development machine', result.stderr)
        self.assertIn(f'C_INCLUDE_PATH={link}', result.stderr)
        self.assertIn('LIBRARY_PATH=/usr/lib/x86_64-linux-gnu', result.stderr)
        _ldlib, cinc, lib = (self.debian / 'env').read_text().splitlines()
        self.assertEqual(cinc, f'{self.debian}/usr/include')
        self.assertEqual(lib, '')

    def test_root_without_assembler_fails(self):
        assembler = self.debian / 'usr/bin/x86_64-linux-gnu-as'
        assembler.rename(assembler.with_name('moved-as'))
        try:
            source = Path(self.tmp.name) / 'as.c'
            source.write_text('int main(void) { return 0; }\n', encoding='ascii')
            result = self.run_cc('cc', ['-c', str(source)], {'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('has no as', result.stderr)
            self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
        finally:
            assembler.with_name('moved-as').rename(assembler)

    def test_alias_of_the_wrapper_on_path_is_not_the_machines(self):
        aliases = Path(self.tmp.name) / 'aliases'
        aliases.mkdir(exist_ok=True)
        for name in ('cc', 'gcc'):
            link = aliases / name
            if not link.is_symlink():
                link.symlink_to(self.wrapper_dir / name)
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_TOOLROOT_BIN_ACTIVE')}
        env['PATH'] = f"{self.wrapper_dir}:{aliases}:{env.get('PATH', os.defpath)}"
        for name in ('cc', 'gcc'):
            result = subprocess.run([name, '--way-resolve'], env=env, text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=60, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.path.realpath(result.stdout.strip()), str(self.driver))
        # A different program found on PATH cannot displace the selected compiler.
        multi = Path(self.tmp.name) / 'multi'
        multi.mkdir(exist_ok=True)
        (multi / 'multicall').write_text('#!/bin/sh\necho "called as ${0##*/}"\n', encoding='ascii')
        (multi / 'multicall').chmod(0o755)
        if not (multi / 'cc').is_symlink():
            (multi / 'cc').symlink_to('multicall')
        result = subprocess.run(['cc', '--way-resolve'], env=dict(env, PATH=f"{self.wrapper_dir}:{aliases}:{multi}:/usr/bin:/bin"),
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertEqual(result.stdout.strip(), str(self.driver), result.stderr)
        # An empty PATH component must not let a compiler in the current folder take over.
        local = Path(self.tmp.name) / 'local-cc'
        local.mkdir(exist_ok=True)
        (local / 'cc').write_text('#!/bin/sh\necho local-cc\n', encoding='ascii')
        (local / 'cc').chmod(0o755)
        # The wrapper's own tools for the trailing case, with no compiler among them.
        utils = Path(self.tmp.name) / 'utils'
        utils.mkdir(exist_ok=True)
        for tool in ('dirname', 'readlink'):
            if not (utils / tool).is_symlink():
                (utils / tool).symlink_to(shutil.which(tool))
        for path in (f':{self.wrapper_dir}:/usr/bin:/bin', f'{self.wrapper_dir}::/usr/bin:/bin',
                     f'{self.wrapper_dir}:{utils}:'):
            result = subprocess.run(['/bin/sh', str(self.wrapper_dir / 'cc'), '--way-resolve'], env=dict(env, PATH=path),
                                    cwd=local, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=60, check=False)
            self.assertEqual(result.stdout.strip(), str(self.driver), (path, result.stderr))
        result = subprocess.run(['/bin/sh', str(self.wrapper_dir / 'cc'), '--way-resolve'],
                                env=dict(env, PATH='::/usr/bin:/bin'), cwd=self.wrapper_dir, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(os.path.realpath(result.stdout.strip()), str(self.driver))
        # A second entry (the guard set, as by an outer run) stops with one line.
        result = subprocess.run(['cc', '--version'], env=dict(env, WL_TOOLROOT_BIN_ACTIVE='cc'),
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=60, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr.count('\n'), 1, result.stderr)
        self.assertIn('called again from its own run', result.stderr)

    def test_every_staged_copy_carries_the_selection(self):
        # A script that copies tools/mk-initramfs.sh, tools/run-vm.sh or tools/instance/run-instance.sh
        # into a stage of its own must copy tools/toolroot-select.sh, toolroot-path.sh,
        # toolroot-run.sh and tools/toolroot-bin with it.
        tracked = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '--', 'tests', 'tools',
                                           'image', 'desktop', 'services'], text=True).splitlines()
        staged = []
        for name in tracked:
            if name == 'tests/way-tools/toolroot_test.py':
                continue
            try:
                text = (ROOT / name).read_text(encoding='utf-8')
            except (UnicodeDecodeError, IsADirectoryError):
                continue
            logical = text.replace('\\\n', ' ')
            lines = logical.splitlines()
            for index, line in enumerate(lines):
                words = line.strip()
                # A stage of the whole tracked tools/ tree carries all of the names below
                # (tests/way-tools/run.sh, section 18, checks each staged file).
                if 'ls-files -z tools' in words:
                    staged.append(name)
                    break
                # A for-list copies only when a cp follows it in the loop's first lines.
                loop_copies = words.startswith('for ') and any(
                    later.strip().startswith('cp ') or ' cp ' in later for later in lines[index:index + 4])
                copies = (words.startswith('cp ') or loop_copies or 'shutil.copy' in words
                          or words.startswith('rsync ') or words.startswith('install '))
                if copies and ('mk-initramfs.sh' in words or 'run-instance.sh' in words or 'run-vm.sh' in words):
                    staged.append(name)
                    self.assertIn('toolroot-select.sh', logical, name)
                    self.assertIn('toolroot-bin', logical, name)
                    # run-vm.sh and the instance scripts select tools/toolroot-bin by name
                    # (toolroot-path.sh), and its own-loader wrappers run through toolroot-run.sh.
                    self.assertIn('toolroot-path.sh', logical, name)
                    self.assertIn('toolroot-run.sh', logical, name)
                    break
        self.assertGreaterEqual(len(staged), 8, staged)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/lib64/ld-linux-x86-64.so.2').exists(),
                         'the Debian tool root has no guest runtime (run sh tools/fetch-toolroot.sh)')
    def test_real_run_path_rules(self):
        root = (ROOT / 'local/toolroot-debian').resolve()
        guest_lib = f'{root}/guest/usr/lib/x86_64-linux-gnu'
        env = {k: v for k, v in os.environ.items() if k not in ('C_INCLUDE_PATH', 'LIBRARY_PATH', 'LD_RUN_PATH')}
        env.update({'WL_TOOLROOT': 'local/toolroot-debian',
                    'PATH': f"{ROOT / 'tools/toolroot-bin'}:{env.get('PATH', os.defpath)}"})
        source = Path(self.tmp.name) / 'rp.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')

        def link(name, args, extra=None):
            out = Path(self.tmp.name) / name
            result = subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-o', str(out), str(source)] + args,
                                    env=dict(env, **(extra or {})), text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=120, check=False)
            dynamic = root_binutil('readelf', '-d', str(out), check=False) if out.exists() else None
            return result, out, dynamic

        # LD_RUN_PATH set to the guest library folder: said once, and no run path in the output.
        result, out, dynamic = link('rp-env', [], {'LD_RUN_PATH': guest_lib})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, f'toolroot-cc: LD_RUN_PATH ignored for a tool-root link: {guest_lib}\n')
        self.assertNotIn('RPATH', dynamic)
        self.assertNotIn('RUNPATH', dynamic)
        # An explicit run path into the tool root (and into the checkout) is refused, in each form.
        for args in ([f'-Wl,-rpath,{guest_lib}'], [f'-Wl,--rpath={guest_lib}'], [f'-Wl,-R{guest_lib}'],
                     ['-Xlinker', '-rpath', '-Xlinker', str(ROOT / 'local/build')],
                     [f'-Wl,-rpath,{self.tmp.name}'], ['-Wl,-rpath,lib'], ['-Wl,-rpath,/usr/lib/../../data']):
            result, out, _dynamic = link('rp-refused', args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn('a run path must be $ORIGIN-relative or a guest library folder', result.stderr, args)
        # $ORIGIN/../lib and a guest library folder pass and are written as given.
        result, out, dynamic = link('rp-origin', ['-Wl,-rpath,$ORIGIN/../lib'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Library runpath: [$ORIGIN/../lib]', dynamic)
        result, out, dynamic = link('rp-guest', ['-Wl,-rpath,/usr/lib/x86_64-linux-gnu/way'])
        self.assertEqual(result.returncode, 0, result.stderr)
        # A run path the argument rule does not read (a linker @file) is caught after the link:
        # the output is removed and the link fails.
        rsp = Path(self.tmp.name) / 'linker.rsp'
        rsp.write_text(f'-rpath\n{guest_lib}\n', encoding='ascii')
        result, out, _dynamic = link('rp-after', [f'-Wl,@{rsp}'])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"names the run path '{guest_lib}'", result.stderr)
        self.assertFalse(out.exists())

    def stand_in_openssl(self, root):
        program = root / 'usr/bin/openssl'
        program.parent.mkdir(parents=True, exist_ok=True)
        program.write_text('#!/bin/sh\n'
                           'if [ "$1" = version ]; then echo "OpenSSL stand-in"; exit 0; fi\n'
                           'printf "%s\\n" "$*" "$OPENSSL_CONF" "$OPENSSL_MODULES" "$LD_LIBRARY_PATH" '
                           '> "$(dirname "$0")/../../openssl-call"\n', encoding='ascii')
        program.chmod(0o755)
        (root / 'etc/ssl').mkdir(parents=True, exist_ok=True)
        (root / 'etc/ssl/openssl.cnf').write_text('# stand-in\n', encoding='ascii')
        (root / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True, exist_ok=True)
        manifest = root / 'MANIFEST'
        text = manifest.read_text() if manifest.exists() else ''
        if '\nopenssl ' not in '\n' + text:
            manifest.write_text(text + 'openssl 0 amd64 0\n')
        return program

    def test_openssl_follows_the_selected_tool_root(self):
        program = self.stand_in_openssl(self.debian)
        # With no selection, and with any spelling of the Debian root, use its program.
        for selected in (None, '', 'local/toolroot-debian', 'local/debian-alias', str(self.debian)):
            extra = {} if selected is None else {'WL_TOOLROOT': selected}
            result = self.run_cc('openssl', ['--way-resolve'], extra)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), os.path.realpath(program), result.stderr)
        ran = self.run_cc('openssl', ['version'], {})
        self.assertEqual((ran.returncode, ran.stdout, ran.stderr),
                         (0, 'OpenSSL stand-in\n', f'toolroot-openssl: {program} (OpenSSL stand-in)\n'))
        # Explicitly selecting the earlier root cannot fall back to the machine's program.
        for selected in ('local/toolroot', 'local/default-link'):
            for args in (['--way-resolve'], ['version']):
                result = self.run_cc('openssl', args, {'WL_TOOLROOT': selected})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('lists no openssl package', result.stderr)
                self.assertEqual(result.stdout, '')
        result = self.run_cc('openssl', ['req', '-x509', '-noout'], {'WL_TOOLROOT': 'local/toolroot-debian',
                                                                    'OPENSSL_CONF': '/etc/ssl/openssl.cnf'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, f'toolroot-openssl: {program} (OpenSSL stand-in)\n')
        args, conf, modules, ldlib = (self.debian / 'openssl-call').read_text().splitlines()
        self.assertEqual(args, 'req -x509 -noout')
        real = os.path.realpath(self.debian)
        self.assertEqual(conf, f'{real}/etc/ssl/openssl.cnf')
        self.assertEqual(modules, f'{real}/usr/lib/x86_64-linux-gnu/ossl-modules')
        self.assertEqual(ldlib, f'{self.debian}/usr/lib/x86_64-linux-gnu')
        # A root without the program is refused, naming the fetcher; nothing runs.
        for selected in ('local/empty-root', 'local/no-such-root'):
            for args in (['--way-resolve'], ['version']):
                result = self.run_cc('openssl', args, {'WL_TOOLROOT': selected})
                self.assertNotEqual(result.returncode, 0, (selected, args))
                self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
                self.assertEqual(result.stdout, '')

    def test_openssl_refuses_what_leaves_the_tool_root(self):
        program = self.stand_in_openssl(self.debian)
        outside = Path(self.tmp.name) / 'outside-openssl'
        outside.write_text('#!/bin/sh\necho ran > "$0.ran"\necho OpenSSL outside\n', encoding='ascii')
        outside.chmod(0o755)
        saved = program.with_name('openssl.saved')
        program.rename(saved)
        try:
            # A link at usr/bin/openssl to a program outside the root: refused, nothing runs.
            program.symlink_to(outside)
            for args in (['--way-resolve'], ['version'], ['req', '-x509']):
                result = self.run_cc('openssl', args, {'WL_TOOLROOT': 'local/toolroot-debian'})
                self.assertNotEqual(result.returncode, 0, args)
                self.assertIn(f'resolves to {os.path.realpath(outside)}, outside the selected tool root', result.stderr)
                self.assertIn(str(program), result.stderr)
                self.assertEqual(result.stdout, '')
            self.assertFalse(Path(str(outside) + '.ran').exists())
            # A link that stays inside the root is the root's program.
            program.unlink()
            program.symlink_to('openssl.saved')
            result = self.run_cc('openssl', ['--way-resolve'], {'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), os.path.realpath(saved))
            result = self.run_cc('openssl', ['version'], {'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertEqual(result.returncode, 0, result.stderr)
            # The library folder linked out of the root, its module and engine folders linked
            # back inside (so that their own checks pass): refused, nothing runs.
            lib = self.debian / 'usr/lib/x86_64-linux-gnu'
            lib_saved = lib.with_name('x86_64-linux-gnu.saved')
            had_lib = lib.exists() or lib.is_symlink()
            if had_lib:
                lib.rename(lib_saved)
            outside_lib = Path(self.tmp.name) / 'outside-lib'
            outside_lib.mkdir(exist_ok=True)
            back = self.debian / 'usr/lib/back-inside'
            back.mkdir(parents=True, exist_ok=True)
            for name in ('ossl-modules', 'engines-3'):
                if not (outside_lib / name).is_symlink():
                    (outside_lib / name).symlink_to(back)
            lib.symlink_to(outside_lib)
            call = self.debian / 'openssl-call'
            if call.exists():
                call.unlink()
            try:
                result = self.run_cc('openssl', ['req', '-x509'], {'WL_TOOLROOT': 'local/toolroot-debian'})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('the openssl library folder', result.stderr)
                self.assertIn(f'resolves to {os.path.realpath(outside_lib)}, outside the selected tool root',
                              result.stderr)
                self.assertFalse(call.exists())
            finally:
                lib.unlink()
                if had_lib:
                    lib_saved.rename(lib)
            # A configuration file that is a link out of the root: refused before anything runs.
            conf = self.debian / 'etc/ssl/openssl.cnf'
            conf.unlink()
            outside_conf = Path(self.tmp.name) / 'outside.cnf'
            outside_conf.write_text('# outside\n', encoding='ascii')
            conf.symlink_to(outside_conf)
            call = self.debian / 'openssl-call'
            if call.exists():
                call.unlink()
            result = self.run_cc('openssl', ['req', '-x509'], {'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('the openssl configuration', result.stderr)
            self.assertIn('outside the selected tool root', result.stderr)
            self.assertFalse(call.exists())
        finally:
            if program.is_symlink() or program.exists():
                program.unlink()
            saved.rename(program)
            conf = self.debian / 'etc/ssl/openssl.cnf'
            if conf.is_symlink():
                conf.unlink()
                conf.write_text('# stand-in\n', encoding='ascii')

    def test_ar_follows_the_selected_tool_root(self):
        program = self.debian / 'usr/bin/x86_64-linux-gnu-ar'
        program.write_text('#!/bin/sh\nprintf "%s\\n" "$*" "$LD_LIBRARY_PATH" > "$(dirname "$0")/../../ar-call"\n',
                           encoding='ascii')
        program.chmod(0o755)
        (self.debian / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True, exist_ok=True)
        manifest = self.debian / 'MANIFEST'
        text = manifest.read_text() if manifest.exists() else ''
        # Without the binutils package in the MANIFEST: refused.
        manifest.write_text(''.join(l + '\n' for l in text.splitlines() if not l.startswith('binutils-x86-64-linux-gnu ')))
        result = self.run_cc('ar', ['rcs', 'x.a'], {'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('lists no binutils-x86-64-linux-gnu package', result.stderr)
        manifest.write_text(manifest.read_text() + 'binutils-x86-64-linux-gnu 0 amd64 0\n')
        # With no selection, and with any spelling of the Debian root, use its program.
        for selected in (None, '', 'local/toolroot-debian', 'local/debian-alias', str(self.debian)):
            extra = {} if selected is None else {'WL_TOOLROOT': selected}
            result = self.run_cc('ar', ['--way-resolve'], extra)
            self.assertEqual(result.stdout.strip(), os.path.realpath(program), result.stderr)
        # Explicitly selecting the earlier root cannot fall back to the machine's program.
        for selected in ('local/toolroot', 'local/default-link'):
            result = self.run_cc('ar', ['--way-resolve'], {'WL_TOOLROOT': selected})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('lists no binutils-x86-64-linux-gnu package', result.stderr)
            self.assertEqual(result.stdout, '')
        result = self.run_cc('ar', ['rcs', 'x.a', 'y.o'], {'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertEqual(result.returncode, 0, result.stderr)
        args, ldlib = (self.debian / 'ar-call').read_text().splitlines()
        self.assertEqual(args, 'rcs x.a y.o')
        self.assertEqual(ldlib, os.path.realpath(self.debian / 'usr/lib/x86_64-linux-gnu'))
        # A program that links out of the root: refused, nothing runs.
        outside = Path(self.tmp.name) / 'outside-ar'
        outside.write_text('#!/bin/sh\necho ran > "$0.ran"\n', encoding='ascii')
        outside.chmod(0o755)
        program.rename(program.with_name('ar.saved'))
        program.symlink_to(outside)
        try:
            result = self.run_cc('ar', ['rcs', 'x.a'], {'WL_TOOLROOT': 'local/toolroot-debian'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('outside the selected tool root', result.stderr)
            self.assertFalse(Path(str(outside) + '.ran').exists())
        finally:
            program.unlink()
            program.with_name('ar.saved').rename(program)
        # A root without the program: refused with the fetcher line.
        result = self.run_cc('ar', ['--way-resolve'], {'WL_TOOLROOT': 'local/empty-root'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/usr/bin/x86_64-linux-gnu-ar').is_file(),
                         'the Debian tool root has no binutils')
    def test_real_ar_packs_an_archive(self):
        env = dict(os.environ, WL_TOOLROOT='local/toolroot-debian',
                   PATH=f"{ROOT / 'tools/toolroot-bin'}:{os.environ.get('PATH', os.defpath)}")
        source = Path(self.tmp.name) / 'ar-unit.c'
        source.write_text('int way_ar(void) { return 1; }\n', encoding='ascii')
        obj = Path(self.tmp.name) / 'ar-unit.o'
        subprocess.run(['cc', '-c', '-o', str(obj), str(source)], env=env, check=True, timeout=120)
        archive = Path(self.tmp.name) / 'libar-unit.a'
        subprocess.run(['ar', 'rcs', str(archive), str(obj)], env=env, check=True, timeout=60)
        listed = subprocess.run(['ar', 't', str(archive)], env=env, text=True, stdout=subprocess.PIPE,
                                check=True, timeout=60).stdout
        self.assertEqual(listed, 'ar-unit.o\n')
        version = subprocess.run(['ar', '--version'], env=env, text=True, stdout=subprocess.PIPE,
                                 check=True, timeout=60).stdout
        self.assertIn('GNU Binutils for Debian', version)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/usr/bin/openssl').is_file(),
                         'the Debian tool root has no openssl (run sh tools/fetch-toolroot.sh)')
    def test_real_openssl_makes_a_test_key(self):
        root = (ROOT / 'local/toolroot-debian').resolve()
        env = dict(os.environ, WL_TOOLROOT='local/toolroot-debian',
                   PATH=f"{ROOT / 'tools/toolroot-bin'}:{os.environ.get('PATH', os.defpath)}")
        folder = Path(self.tmp.name) / 'keys'
        folder.mkdir(mode=0o700, exist_ok=True)
        made = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                               '-subj', '/CN=way-test', '-keyout', str(folder / 'k.pem'),
                               '-out', str(folder / 'c.pem')], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=False)
        self.assertEqual(made.returncode, 0, made.stderr)
        self.assertIn(f'toolroot-openssl: {root}/usr/bin/openssl (OpenSSL ', made.stderr)
        self.assertNotIn('PRIVATE KEY', made.stderr + made.stdout)
        subject = subprocess.run(['openssl', 'x509', '-in', str(folder / 'c.pem'), '-noout', '-subject'],
                                 env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=60, check=True)
        self.assertEqual(subject.stdout, 'subject=CN=way-test\n')

    MARKER = 'gcc-14 14.2.0-19 amd64 ' + '0' * 64 + '\n'

    def flags_with(self, kind, env_root, tree=None, home=None):
        env = dict(os.environ)
        env.pop('WL_TOOLROOT', None)
        if env_root is not None:
            env['WL_TOOLROOT'] = env_root
        if home is not None:
            env['HOME'] = home
        tree = tree or str(ROOT)
        result = subprocess.run(['sh', str(ROOT / 'services/compat/buildflags.sh'), kind, tree,
                                 str(ROOT / 'local/tmp/o'), '/build/o'],
                                env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, ''), (kind, env_root))
        return result.stdout.split()

    def test_buildflags_map_the_selected_tool_root(self):
        outside = Path(self.tmp.name) / 'shared-root'
        (outside / 'usr/include').mkdir(parents=True, exist_ok=True)
        (outside / 'MANIFEST').write_text(self.MARKER, encoding='ascii')
        link = Path(self.tmp.name) / 'root-link'
        if not link.is_symlink():
            link.symlink_to(outside)
        real = os.path.realpath(outside)
        # A marked tool root reached through a link: its physical path is mapped, with the
        # separator on both sides, for C and for Rust.
        for kind, option in (('c-exe', '-ffile-prefix-map'), ('rust', '--remap-path-prefix')):
            self.assertIn(f'{option}={real}/=/toolroot/', self.flags_with(kind, str(link)))
        def unmapped(env_root, **kw):
            for kind in ('c-exe', 'rust'):
                words = self.flags_with(kind, env_root, **kw)
                self.assertFalse([w for w in words if w.endswith('=/toolroot/')], (env_root, kw, words))
        # Broad or unmarked folders: never mapped (top: the checkout's top-level folder).
        top = '/' + ROOT.resolve().parts[1]
        broad_link = Path(self.tmp.name) / 'broad-link'
        if not broad_link.is_symlink():
            broad_link.symlink_to(top)
        unmarked = Path(self.tmp.name) / 'unmarked-root'
        unmarked.mkdir(exist_ok=True)
        for env_root in ('/', top, os.environ.get('HOME', '/'), '..', '../..', str(broad_link),
                         str(unmarked), str(Path(self.tmp.name) / 'no-such-root')):
            unmapped(env_root)
        # A marked root that holds the checkout, or the home folder: never mapped.
        (outside / 'checkout').mkdir(exist_ok=True)
        unmapped(str(link), tree=str(outside / 'checkout'))
        unmapped(str(link), tree=str(outside))
        (outside / 'home').mkdir(exist_ok=True)
        unmapped(str(link), home=str(outside / 'home'))
        unmapped(str(link), home=str(outside))
        # A marked folder that holds the checkout the script belongs to, while the caller's TREE
        # points outside it: never mapped (a copy of the scripts in a checkout of its own).
        outer = Path(self.tmp.name) / 'marked-outer'
        checkout = outer / 'checkout'
        (checkout / 'services/compat').mkdir(parents=True, exist_ok=True)
        (checkout / 'tools').mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / 'services/compat/buildflags.sh', checkout / 'services/compat/buildflags.sh')
        shutil.copy2(ROOT / 'tools/toolroot-select.sh', checkout / 'tools/toolroot-select.sh')
        (outer / 'MANIFEST').write_text(self.MARKER, encoding='ascii')
        elsewhere = Path(self.tmp.name) / 'elsewhere'
        elsewhere.mkdir(exist_ok=True)
        for env_root in ('..', str(outer)):
            for kind in ('c-exe', 'rust'):
                env = dict(os.environ, WL_TOOLROOT=env_root)
                result = subprocess.run(['sh', str(checkout / 'services/compat/buildflags.sh'), kind,
                                         str(elsewhere), str(elsewhere / 'o'), '/build/o'], env=env,
                                        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual((result.returncode, result.stderr), (0, ''), (env_root, kind))
                self.assertNotIn('=/toolroot/', result.stdout, (env_root, kind))
        # Called through a FILE link to the script, placed in another checkout outside the marked
        # folder (that checkout has its own selection file): the script's real checkout is the
        # one inside the marked folder, so no map.
        other = Path(self.tmp.name) / 'other-checkout'
        (other / 'services/compat').mkdir(parents=True, exist_ok=True)
        (other / 'tools').mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / 'tools/toolroot-select.sh', other / 'tools/toolroot-select.sh')
        script_link = other / 'services/compat/buildflags.sh'
        if not script_link.is_symlink():
            script_link.symlink_to(checkout / 'services/compat/buildflags.sh')
        for kind in ('c-exe', 'rust'):
            env = dict(os.environ, WL_TOOLROOT=str(outer))
            result = subprocess.run(['sh', str(script_link), kind, '/tmp', '/tmp/o', '/build/o'], env=env,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), kind)
            self.assertNotIn('=/toolroot/', result.stdout, kind)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/usr/bin/x86_64-linux-gnu-gcc-14').is_file(),
                         'the Debian tool root has no compiler')
    def test_a_program_built_through_a_linked_tool_root_names_no_machine_path(self):
        real = (ROOT / 'local/toolroot-debian').resolve()
        # The real tool root, with the checkout's map narrowed to tests/: wherever the tool root
        # lies (inside this checkout or shared outside it), the checkout's map does not cover it,
        # as it does not cover a shared one in a checkout whose tool root is a link. Without the
        # tool root's own map its physical path stays in the program.
        env = {k: v for k, v in os.environ.items() if k not in ('C_INCLUDE_PATH', 'LIBRARY_PATH', 'WL_TOOLROOT')}
        env['PATH'] = f"{ROOT / 'tools/toolroot-bin'}:{env.get('PATH', os.defpath)}"
        cflags = subprocess.check_output(['sh', str(ROOT / 'services/compat/buildflags.sh'), 'c-exe',
                                          str(ROOT / 'tests'), self.tmp.name, '/build/t'],
                                         env=env, text=True).split()
        out = Path(self.tmp.name) / 'mapped-handover'
        subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-std=gnu11', *cflags, '-static', '-o', str(out),
                        str(ROOT / 'tools/guest/handover.c')], env=env, check=True, timeout=120,
                       stdin=subprocess.DEVNULL)
        data = out.read_bytes()
        self.assertFalse((str(real) + '/usr/include').encode() in data, f'{real} in the program')
        self.assertTrue(b'/toolroot/usr/include' in data, 'no /toolroot/usr/include in the program')

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/usr/bin/x86_64-linux-gnu-gcc-14').is_file(),
                         'the Debian tool root has no compiler')
    def test_the_tool_root_map_leaves_a_sibling_prefix_alone(self):
        outside = Path(self.tmp.name) / 'sibling-root'
        outside.mkdir(exist_ok=True)
        (outside / 'MANIFEST').write_text(self.MARKER, encoding='ascii')
        sibling = Path(self.tmp.name) / 'sibling-root-extra'
        sibling.mkdir(exist_ok=True)
        source = sibling / 'source.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        cflags = self.flags_with('c-exe', str(outside), tree=str(ROOT / 'tests'))
        self.assertIn(f'-ffile-prefix-map={os.path.realpath(outside)}/=/toolroot/', cflags)
        env = dict(os.environ, PATH=f"{ROOT / 'tools/toolroot-bin'}:{os.environ.get('PATH', os.defpath)}")
        env.pop('WL_TOOLROOT', None)
        out = Path(self.tmp.name) / 'sibling-program'
        subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-std=gnu11', *cflags, '-static', '-o', str(out),
                        str(source)], env=env, check=True, timeout=120)
        data = out.read_bytes()
        self.assertFalse(b'/toolroot-extra' in data, 'a sibling of the tool root was rewritten')
        self.assertTrue(str(source.resolve()).encode() in data, 'the sibling source path is not as it was')

    def test_wrappers_are_executable_in_the_index(self):
        listing = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-s', '--',
                                           'tools/toolroot-bin'], text=True).splitlines()
        self.assertTrue(listing)
        for line in listing:
            mode, _obj, _stage, path = line.split(None, 3)
            self.assertEqual(mode, '100755', f'{path} is not executable in the index: PATH would skip it')

    def test_rustc_default_root_is_debians(self):
        for selected in (None, '', 'local/toolroot-debian', 'local/toolroot-debian/.', 'local/debian-alias'):
            extra = {} if selected is None else {'WL_TOOLROOT': selected}
            result = self.run_cc('rustc', ['--way-resolve'], extra)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(self.rustc), selected)
        for selected in ('local/toolroot', 'local/toolroot/.', 'local/default-link'):
            result = self.run_cc('rustc', ['--way-resolve'], {'WL_TOOLROOT': selected})
            self.assertNotEqual(result.returncode, 0, selected)
            self.assertIn('has no Rust compiler', result.stderr)

    def test_rustc_other_root_takes_its_compiler(self):
        for selected in ('local/toolroot-debian', 'local/toolroot-debian/.',
                         'local/debian-alias', str(self.debian)):
            result = self.run_cc('rustc', ['--way-resolve'], {'WL_TOOLROOT': selected})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(self.rustc), selected)
        # The machine's toolchain selection does not reach it.
        result = self.run_cc('rustc', ['--edition=2021', 'main.rs', '-o', 'main'],
                             {'WL_TOOLROOT': 'local/debian-alias', 'RUSTUP_TOOLCHAIN': '1.0.0',
                              'WL_RUST_TOOLCHAIN': '1.0.0', 'RUSTC_BOOTSTRAP': '1'})
        self.assertEqual(result.returncode, 0, result.stderr)
        argv = (self.debian / 'rust-argv').read_text().splitlines()
        self.assertEqual(argv, [f'--sysroot={self.debian}/usr', '--edition=2021', 'main.rs', '-o',
                                'main', '-C', f'linker={self.wrapper_dir.resolve()}/cc'])
        toolchain, root, ldlib, bootstrap = (self.debian / 'rust-env').read_text().splitlines()
        self.assertEqual(toolchain, '')
        self.assertEqual(bootstrap, '')
        self.assertEqual(root, str(self.debian))
        self.assertTrue(ldlib.startswith(f'{self.debian}/usr/lib/x86_64-linux-gnu'))
        result = self.run_cc('rustc', ['+1.0.0', '--version'], {'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('a rustup toolchain (+1.0.0)', result.stderr)

    def test_rustc_refuses_paths_of_the_machine(self):
        root = {'WL_TOOLROOT': 'local/toolroot-debian'}
        argv_file = self.debian / 'rust-argv'
        machine = '/usr/lib/x86_64-linux-gnu'
        listing = Path(self.tmp.name) / 'rust-args.txt'
        listing.write_text(f'-L\nnative={machine}\n', encoding='ascii')
        for args, line in ((['-L', f'dependency={machine}'], f'refused: -L {machine} resolves'),
                           ([f'-Ldependency={machine}'], f'refused: -L {machine} resolves'),
                           (['--extern', f'foo={machine}/libfoo.rlib'], f'refused: --extern {machine}/libfoo.rlib'),
                           (['-L', f'native={machine}'], f'refused: -L {machine} resolves'),
                           (['-L', machine], f'refused: -L {machine} resolves'),
                           (['-C', f'link-arg={machine}/libc.a'], f'refused: input {machine}/libc.a'),
                           ([f'-Clink-arg={machine}/libc.a'], f'refused: input {machine}/libc.a'),
                           (['-C', f'link-args=-L{machine} -lfoo'], f'refused: -L {machine} resolves'),
                           ([f'{machine}/main.rs'], f'refused: input {machine}/main.rs'),
                           ([f'@{listing}'], f'refused: -L {machine} resolves'),
                           (['--sysroot', '/usr'], 'refused: --sysroot: the wrapper sets the only sysroot'),
                           (['--sysroot=/usr'], 'the wrapper sets the only sysroot'),
                           (['-C', 'linker=/usr/bin/cc'], 'the wrapper sets the only linker'),
                           (['-C', f'profile-use={machine}/x.profdata'],
                            f'refused: -C profile-use {machine}/x.profdata resolves'),
                           ([f'-Cprofile-use={machine}/x.profdata'], f'refused: -C profile-use {machine}/x.profdata'),
                           ([f'--codegen=profile-use={machine}/x.profdata'], f'refused: -C profile-use {machine}/x.profdata'),
                           (['--codegen', f'profile-use={machine}/x.profdata'], f'refused: -C profile-use {machine}/x.profdata'),
                           (['-C', 'link-arg=-fuse-ld=lld'], 'refused: -fuse-ld=lld: the wrapper sets the only linker'),
                           (['-C', 'link-arg=-fuse-ld=gold'], 'refused: -fuse-ld=gold: the wrapper sets the only linker'),
                           (['-Clink-arg=-fuse-ld=mold'], 'refused: -fuse-ld=mold: the wrapper sets the only linker'),
                           (['-C', 'link-args=-fuse-ld=lld'], 'refused: -fuse-ld=lld: the wrapper sets the only linker'),
                           (['-C', 'link-args=-O1 -Wl,--as-needed -fuse-ld=mold'],
                            'refused: -fuse-ld=mold: the wrapper sets the only linker'),
                           (['--codegen=link-arg=--ld-path=/usr/bin/ld.lld'], 'refused: --ld-path=/usr/bin/ld.lld'),
                           (['-C', f'link-arg=-B{self.tmp.name}/'], f'refused: -B {self.tmp.name}/: a program prefix'),
                           (['-C', f'link-args=-Wl,-plugin,{self.tmp.name}/p.so'], 'refused: -Wl -plugin'),
                           (['-C', 'linker-flavor=ld.lld'], 'refused: -C linker-flavor=ld.lld: the wrapper links through its cc'),
                           (['-C', 'link-self-contained=yes'], 'refused: -C link-self-contained=yes'),
                           (['-C', f'linker-plugin-lto={self.tmp.name}/p.so'],
                            f'refused: -C linker-plugin-lto {self.tmp.name}/p.so: a linker plugin'),
                           (['-C', f'incremental={self.tmp.name}/cache'], 'refused: -C incremental='),
                           ([f'-Cincremental={self.tmp.name}/cache'], 'refused: -C incremental=')):
            if argv_file.exists():
                argv_file.unlink()
            result = self.run_cc('rustc', args + ['main.rs', '-o', 'main'], root)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn(f'toolroot-bin/rustc: {line}' if line.startswith('refused') else line,
                          result.stderr, args)
            self.assertFalse(argv_file.exists(), args)
        # Paths of the project tree pass, outputs are not checked.
        project = Path(self.tmp.name) / 'crates'
        project.mkdir(exist_ok=True)
        args = ['-L', f'dependency={project}', f'-Lnative={project}', '--extern', f'l={project}/libl.rlib',
                '-C', f'link-arg={project}/x.o', f'-Cprofile-use={project}/x.profdata', '--emit=link',
                'main.rs', '-o', '/usr/main']
        result = self.run_cc('rustc', args, root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(argv_file.read_text().splitlines()[1:-2], args)
        # -fuse-ld=bfd, the tool root's own ld.bfd, passes.
        result = self.run_cc('rustc', ['-C', 'link-arg=-fuse-ld=bfd', 'main.rs', '-o', 'main'], root)
        self.assertEqual(result.returncode, 0, result.stderr)
        # The one -C linker= accepted is the wrapper's own cc (cargo-kernel names it as cargo's
        # target linker for clippy's driver); a cc named so elsewhere, or an empty one, is not.
        own = self.wrapper_dir / 'cc'
        result = self.run_cc('rustc', ['-C', f'linker={own}', 'main.rs', '-o', 'main'], root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(argv_file.read_text().splitlines()[-1], f'linker={own}')
        alias = Path(self.tmp.name) / 'linker-alias'
        alias.mkdir(exist_ok=True)
        other = alias / 'other-cc'
        other.write_text('#!/bin/sh\nexit 1\n', encoding='ascii')
        if not (alias / 'cc').is_symlink():
            (alias / 'cc').symlink_to(other)
        for value in (f'linker={alias / "cc"}', 'linker=', 'linker=cc'):
            result = self.run_cc('rustc', ['-C', value, 'main.rs', '-o', 'main'], root)
            self.assertNotEqual(result.returncode, 0, value)
            self.assertIn('the wrapper sets the only linker', result.stderr, value)

    def test_rustc_empty_path_entry_cannot_take_compiler_from_current_folder(self):
        here = Path(self.tmp.name) / 'current-rustc'
        here.mkdir(exist_ok=True)
        (here / 'rustc').write_text('#!/bin/sh\necho "current rustc"\n', encoding='ascii')
        (here / 'rustc').chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_TOOLROOT_BIN_ACTIVE')}
        for path in (f'{self.wrapper_dir}::/usr/bin:/bin', f':{self.wrapper_dir}:/usr/bin:/bin'):
            argv_file = self.debian / 'rust-argv'
            if argv_file.exists():
                argv_file.unlink()
            result = subprocess.run([str(self.wrapper_dir / 'rustc'), '--version'], env=dict(env, PATH=path),
                                    cwd=here, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=60, check=False)
            self.assertNotEqual(result.stdout, 'current rustc\n', (path, result.stderr))
            self.assertEqual(result.returncode, 0, (path, result.stderr))
            self.assertEqual(argv_file.read_text().splitlines()[0], f'--sysroot={self.debian}/usr')

    def test_rustc_alias_of_the_wrapper_and_the_chain_guard(self):
        aliases = Path(self.tmp.name) / 'rust-aliases'
        aliases.mkdir(exist_ok=True)
        if not (aliases / 'rustc').is_symlink():
            (aliases / 'rustc').symlink_to(self.wrapper_dir / 'rustc')
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_TOOLROOT_BIN_ACTIVE')}
        path = f"{self.wrapper_dir}:{aliases}:{env.get('PATH', os.defpath)}"
        result = subprocess.run(['rustc', '--way-resolve'], env=dict(env, PATH=path), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(self.rustc))
        # A name already running stops; another name is a call (rustc runs cc as its linker).
        for name, active, refused in (('rustc', 'rustc', True), ('rustc', 'cc', False),
                                      ('cc', 'rustc', False), ('cc', 'rustc:cc', True)):
            result = subprocess.run([name, '--way-resolve'], text=True, timeout=60, check=False,
                                    env=dict(env, PATH=path, WL_TOOLROOT_BIN_ACTIVE=active),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if refused:
                self.assertNotEqual(result.returncode, 0, (name, active))
                self.assertIn('called again from its own run', result.stderr)
            else:
                self.assertEqual(result.returncode, 0, (name, active, result.stderr))

    def test_kernel_rust_names(self):
        kbin = stand_in_kernel_rust(self.debian)
        root = {'WL_TOOLROOT': 'local/toolroot-debian'}
        for name, tool in (('rustc-kernel', 'rustc'), ('cargo-kernel', 'cargo')):
            result = self.run_cc(name, ['--way-resolve'], root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(kbin / tool))
            # Never the default rustc of the tool root for kernel Rust.
            self.assertNotEqual(result.stdout.strip(), str(self.rustc))
        # rustc-kernel: the same argument rule as rustc.
        result = self.run_cc('rustc-kernel', ['-L', 'native=/usr/lib', 'main.rs'], root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('refused: -L /usr/lib resolves', result.stderr)
        result = self.run_cc('rustc-kernel', ['main.rs', '-o', 'main'], root)
        self.assertEqual(result.returncode, 0, result.stderr)
        argv = (self.debian / 'kernel-rust/rustc-argv').read_text().splitlines()
        self.assertEqual(argv[0], f'--sysroot={self.debian}/kernel-rust/usr')
        # cargo-kernel: the tool root's cargo, compiling through kernel/rustc; no rustup, no
        # incremental cache, a cargo home of the checkout; --offline required; flag variables refused.
        result = self.run_cc('cargo-kernel', ['test', '--offline'], dict(root, RUSTUP_TOOLCHAIN='1.0.0'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'cargo-kernel: {kbin}/cargo (cargo 9.9.9 (stand-in))', result.stderr)
        self.assertEqual((self.debian / 'kernel-rust/cargo-argv').read_text().splitlines(), ['test', '--offline'])
        rustc, incremental, home, toolchain = (self.debian / 'kernel-rust/cargo-env').read_text().splitlines()
        self.assertEqual(rustc, f'{self.wrapper_dir.resolve()}/kernel/rustc')
        self.assertEqual((incremental, toolchain), ('0', ''))
        self.assertTrue(home.startswith(f'{self.repo}/local/tmp/cargo-kernel/home.'), home)
        self.assertEqual(os.listdir(home), [])
        # A fresh home for each run.
        self.run_cc('cargo-kernel', ['test', '--offline'], root)
        self.assertNotEqual((self.debian / 'kernel-rust/cargo-env').read_text().splitlines()[2], home)
        for args, extra, line in ((['test'], {}, '--offline is required'),
                                  (['test', '--offline'], {'RUSTFLAGS': '-L/usr/lib'}, 'RUSTFLAGS is set'),
                                  (['+1.0.0', 'test', '--offline'], {}, 'a rustup toolchain (+1.0.0)'),
                                  (['test', '--offline', '--config', 'build.rustc-wrapper="/usr/bin/env"'], {},
                                   "a caller's --config is refused"),
                                  (['test', '--offline', '--config=build.rustc-wrapper="/usr/bin/env"'], {},
                                   "a caller's --config=build.rustc-wrapper"),
                                  (['test', '--offline'], {'CARGO_BUILD_RUSTC_WRAPPER': '/usr/bin/env'},
                                   'CARGO_BUILD_RUSTC_WRAPPER is set'),
                                  (['test', '--offline'], {'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER': '/usr/bin/env'},
                                   'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER is set')):
            result = self.run_cc('cargo-kernel', args, dict(root, **extra))
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn(line, result.stderr, args)
        argv_file = self.debian / 'kernel-rust/cargo-argv'
        # The three places a cargo configuration can name a compiler wrapper: a caller's --config
        # (above), CARGO_HOME, a .cargo/config(.toml) of the crate's folder or a parent. None
        # reaches cargo.
        home = Path(self.tmp.name) / 'caller-home'
        home.mkdir(exist_ok=True)
        (home / 'config.toml').write_text('[build]\nrustc-wrapper = "/usr/bin/env"\n', encoding='ascii')
        result = self.run_cc('cargo-kernel', ['test', '--offline'], dict(root, CARGO_HOME=str(home)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"the caller's CARGO_HOME ({home}) is not used", result.stderr)
        self.assertNotEqual((self.debian / 'kernel-rust/cargo-env').read_text().splitlines()[2], str(home))
        crate = Path(self.tmp.name) / 'outer/crate'
        (crate / 'src').mkdir(parents=True, exist_ok=True)
        (crate / 'Cargo.toml').write_text('[package]\nname = "c"\nversion = "0.1.0"\n', encoding='ascii')
        for config_dir, name in ((crate, 'config.toml'), (crate.parent, 'config'), (crate.parent, 'config.toml')):
            (config_dir / '.cargo').mkdir(exist_ok=True)
            config = config_dir / '.cargo' / name
            config.write_text('[build]\nrustc-wrapper = "/usr/bin/env"\n', encoding='ascii')
            try:
                for args, extra in ((['test', '--offline', '--manifest-path', str(crate / 'Cargo.toml')], {}),
                                    ([f'--manifest-path={crate}/Cargo.toml', 'test', '--offline'], {}),
                                    (['test', '--offline'], {'_cwd': str(crate)})):
                    if argv_file.exists():
                        argv_file.unlink()
                    result = self.run_cc('cargo-kernel', args, dict(root, **extra))
                    self.assertNotEqual(result.returncode, 0, (config, args))
                    self.assertIn(f'a cargo configuration on the search path is refused: {config}', result.stderr)
                    self.assertFalse(argv_file.exists(), (config, args))
            finally:
                config.unlink()
        # A registry or git package, read by cargo metadata offline before compiling: refused by name.
        metadata = self.debian / 'kernel-rust/metadata.json'
        for source in ('registry+https://github.com/rust-lang/crates.io-index', 'git+https://example.invalid/x'):
            metadata.write_text(json.dumps({'packages': [{'name': 'local', 'source': None, 'dependencies': [
                {'name': 'farcrate', 'source': source}]}]}), encoding='ascii')
            if argv_file.exists():
                argv_file.unlink()
            try:
                result = self.run_cc('cargo-kernel', ['test', '--offline'], root)
            finally:
                metadata.unlink()
            self.assertNotEqual(result.returncode, 0, source)
            self.assertIn(f'a package from a registry or git: farcrate ({source}), a dependency of local', result.stderr)
            self.assertFalse(argv_file.exists())
        # clippy needs the tool root's own cargo-clippy and clippy-driver: never one on PATH.
        result = self.run_cc('cargo-kernel', ['clippy', '--offline'], root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('has no kernel Rust cargo-clippy', result.stderr)
        for tool in ('cargo-clippy', 'clippy-driver'):
            (kbin / tool).write_text('#!/bin/sh\n', encoding='ascii')
            (kbin / tool).chmod(0o755)
        try:
            result = self.run_cc('cargo-kernel', ['clippy', '--offline'], root)
            self.assertEqual(result.returncode, 0, result.stderr)
        finally:
            for tool in ('cargo-clippy', 'clippy-driver'):
                (kbin / tool).unlink()
        # kernel/rustc is rustc-kernel under the file name clippy's driver knows.
        result = subprocess.run([str(self.wrapper_dir / 'kernel/rustc'), '--way-resolve'], text=True,
                                env=dict(os.environ, WL_TOOLROOT=str(self.debian), PATH=os.environ['PATH']),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertEqual(result.stdout.strip(), str(kbin / 'rustc'), result.stderr)
        # A tool root without the kernel Rust compiler fails; never the machine's.
        for name in ('rustc-kernel', 'cargo-kernel'):
            result = self.run_cc(name, ['--version'], {'WL_TOOLROOT': 'local/empty-root'})
            self.assertNotEqual(result.returncode, 0, name)
            self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/kernel-rust/usr/bin/cargo').is_file(),
                         'the Debian tool root has no kernel Rust cargo (run sh tools/fetch-toolroot.sh)')
    def test_real_cargo_kernel_refuses_a_registry_dependency(self):
        crate = Path(self.tmp.name) / 'registry-crate'
        (crate / 'src').mkdir(parents=True, exist_ok=True)
        (crate / 'src/lib.rs').write_text('', encoding='ascii')
        (crate / 'Cargo.toml').write_text('[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n'
                                          '[dependencies]\nfarcrate = "1"\n', encoding='ascii')
        env = {k: v for k, v in os.environ.items() if k not in ('CARGO_HOME', 'WL_TOOLROOT_BIN_ACTIVE')}
        env.update({'WL_TOOLROOT': str((ROOT / 'local/toolroot-debian').resolve()),
                    'CARGO_TARGET_DIR': str(Path(self.tmp.name) / 'registry-target')})
        result = subprocess.run(['prlimit', '--core=1:1', '--', 'sh', str(ROOT / 'tools/toolroot-bin/cargo-kernel'),
                                 'build', '--offline', '--manifest-path', str(crate / 'Cargo.toml')],
                                # From the crate's own folder: the build tool reads a configuration from
                                # the working folder and its parents, which the wrapper refuses first, so a
                                # caller's working folder holding one would test that refusal instead.
                                cwd=crate, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=120, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('a package from a registry or git: farcrate (registry+', result.stderr)
        self.assertNotIn('cargo-kernel: ', result.stderr.replace('toolroot-bin/cargo-kernel: ', ''))
        self.assertFalse((Path(self.tmp.name) / 'registry-target').exists())

    def test_hosttest_callers_follow_default_root(self):
        # The hosttest callers use the selected root despite a machine cargo on PATH
        # and an inherited Rust toolchain name.
        kbin = stand_in_kernel_rust(self.debian)
        for tool in ('cargo-clippy', 'clippy-driver'):
            (kbin / tool).write_text('#!/bin/sh\n', encoding='ascii')
            (kbin / tool).chmod(0o755)
        machine = Path(self.tmp.name) / 'machine-cargo'
        machine.mkdir(exist_ok=True)
        marker = machine / 'used'
        (machine / 'cargo').write_text(f'#!/bin/sh\n: > {marker}\nexit 7\n', encoding='ascii')
        (machine / 'cargo').chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'WL_TOOLROOT_BIN_ACTIVE')}
        env.update({'PATH': f'{self.wrapper_dir}:{machine}:/usr/bin:/bin', 'WL_RUST_TOOLCHAIN': '9.9.9'})
        for unit in ('way-decide', 'way-store'):
            (self.repo / 'hosttests' / unit).mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / 'hosttests' / unit / 'run.sh', self.repo / 'hosttests' / unit / 'run.sh')
            shutil.copy2(ROOT / 'hosttests' / unit / 'Cargo.toml', self.repo / 'hosttests' / unit / 'Cargo.toml')
            result = subprocess.run(['sh', str(self.repo / 'hosttests' / unit / 'run.sh')], env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, '', unit)
            self.assertFalse(marker.exists(), unit)
            self.assertEqual((self.debian / 'kernel-rust/cargo-argv').read_text().splitlines()[:2],
                             ['clippy', '--offline'], unit)
        for tool in ('cargo-clippy', 'clippy-driver'):
            (kbin / tool).unlink()

    def test_kernel_rust_names_under_the_default_root(self):
        # An unset selection takes the same kernel Rust tools as an explicit Debian root,
        # even when the machine has Rust tools on PATH.
        kbin = stand_in_kernel_rust(self.debian)
        machine = Path(self.tmp.name) / 'machine-rust'
        machine.mkdir(exist_ok=True)
        for name in ('rustc', 'cargo'):
            (machine / name).write_text('#!/bin/sh\necho "machine ' + name + ' $*"\n', encoding='ascii')
            (machine / name).chmod(0o755)
        env = {k: v for k, v in os.environ.items()
               if k not in ('WL_TOOLROOT', 'WL_TOOLROOT_BIN_ACTIVE', 'WL_RUST_TOOLCHAIN')}
        env['PATH'] = f'{self.wrapper_dir}:{machine}:/usr/bin:/bin'
        for name, tool in (('rustc-kernel', 'rustc'), ('cargo-kernel', 'cargo')):
            result = subprocess.run([name, '--way-resolve'], env=env, text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=60, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(kbin / tool))
            self.assertEqual(result.stderr, '')

    def test_rustc_other_root_without_compiler_fails(self):
        for selected, line in (('local/empty-root', 'has no Rust compiler'),
                               ('local/no-such-root', 'is not a folder'),
                               ('local/no-std-root', 'has no Rust standard library')):
            for args in (['--way-resolve'], ['--version']):
                result = self.run_cc('rustc', args, {'WL_TOOLROOT': selected})
                self.assertNotEqual(result.returncode, 0, (selected, args))
                self.assertIn(line, result.stderr, (selected, args))
                self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
                self.assertEqual(result.stdout, '')
        self.assertFalse((self.no_std / 'rust-argv').exists())

    def test_other_root_without_compiler_fails(self):
        for selected in ('local/empty-root', 'local/no-such-root'):
            for name in ('cc', 'gcc'):
                for args in (['--way-resolve'], ['--version']):
                    result = self.run_cc(name, args, {'WL_TOOLROOT': selected})
                    self.assertNotEqual(result.returncode, 0, (selected, name, args))
                    self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
                    self.assertEqual(result.stdout, '')

    def test_helper_origin(self):
        script = ROOT / 'tools/helper-origin.sh'
        source = Path(self.tmp.name) / 'origin.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        machine = Path(self.tmp.name) / 'origin-machine'
        # The stand-in for a program of another toolchain: one built with the checkout's wrapper,
        # its compiler record rewritten in place (same length) to another vendor's; the build
        # machine's compiler never runs.
        built = Path(self.tmp.name) / 'origin-built'
        subprocess.run([str(ROOT / 'tools/toolroot-bin/cc'), '-static', '-o', str(built), str(source)], check=True)
        data = built.read_bytes()
        self.assertIn(b'GCC: (Debian ', data)
        machine.write_bytes(data.replace(b'GCC: (Debian ', b'GCC: (Native '))
        machine.chmod(0o755)
        result = subprocess.run(['sh', str(script), str(machine)], text=True,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f'{machine}: machine | GCC: ', result.stdout)
        bare = Path(self.tmp.name) / 'origin-bare'
        root_objcopy('--remove-section', '.comment', str(machine), str(bare))
        result = subprocess.run(['sh', str(script), str(bare)], text=True,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, f'{bare}: unknown\n')
        # A string of the pattern file is Debian's; one string outside it makes the file machine.
        patterns = Path(self.tmp.name) / 'patterns'
        patterns.write_text('# test\nGCC: (Debian *\n', encoding='ascii')
        mixed = Path(self.tmp.name) / 'origin-mixed'
        shutil.copy2(bare, mixed)
        note = Path(self.tmp.name) / 'note'
        note.write_bytes(b'GCC: (Debian 14.2.0-19) 14.2.0\0rustc version 1.0.0 (made up)\0')
        root_objcopy('--add-section', f'.comment={note}', str(mixed))
        env = dict(os.environ, WL_HELPER_ORIGIN_PATTERNS=str(patterns))
        result = subprocess.run(['sh', str(script), str(mixed)], text=True, env=env,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, f'{mixed}: machine | GCC: (Debian 14.2.0-19) 14.2.0'
                                        ' | rustc version 1.0.0 (made up)\n')
        linked = Path(self.tmp.name) / 'origin-linker'
        shutil.copy2(bare, linked)
        note.write_bytes(b'GCC: (Debian 14.2.0-19) 14.2.0\0Linker: LLD 1.0\0')
        root_objcopy('--add-section', f'.comment={note}', str(linked))
        all_patterns = Path(self.tmp.name) / 'all-patterns'
        all_patterns.write_text('*\n', encoding='ascii')
        result = subprocess.run(['sh', str(script), str(linked)], text=True,
                                env=dict(os.environ, WL_HELPER_ORIGIN_PATTERNS=str(all_patterns)),
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertTrue(result.stdout.startswith(f'{linked}: machine | '), result.stdout)
        # The tracked pattern file takes the pinned Debian rustc's string, and no other rustc.
        tracked = ROOT / 'tools/helper-origin.debian'
        for number, (text, verdict) in enumerate((
                (b'rustc version 1.85.1 (4eb161250 2025-03-15) (built from a source tarball)', 'debian'),
                (b'rustc version 1.99.1 (58cf8f9c3 2026-10-13)', 'machine'),
                # The kernel's compiler (rustc-web), and 1.96.0 strings that are not its own.
                # It names no distribution, so it is not on the Debian list (a kernel module of a
                # guest build is counted by the verified kernel output's manifest instead).
                (b'rustc version 1.96.0 (ac68faa20 2026-05-25) (built from a source tarball)', 'machine'),
                (b'rustc version 1.96.0 (ac68faa20 2026-05-25)', 'machine'),
                (b'rustc version 1.96.0 (ac68faa20 2026-05-25) (built from a source tarball) ', 'machine'),
                (b'rustc version 1.96.0 (0000000aa 2026-05-25) (built from a source tarball)', 'machine'))):
            probe = Path(self.tmp.name) / f'origin-rust-{number}'
            shutil.copy2(bare, probe)
            note.write_bytes(b'GCC: (Debian 14.2.0-19) 14.2.0\0' + text + b'\0')
            root_objcopy('--add-section', f'.comment={note}', str(probe))
            result = subprocess.run(['sh', str(script), str(probe)], text=True,
                                    env=dict(os.environ, WL_HELPER_ORIGIN_PATTERNS=str(tracked)),
                                    stdout=subprocess.PIPE, check=False)
            self.assertTrue(result.stdout.startswith(f'{probe}: {verdict} | '), result.stdout)
        patterns.write_text('GCC: (Debian *\nrustc version 1.0.0 (made up)\n', encoding='ascii')
        result = subprocess.run(['sh', str(script), str(mixed)], text=True, env=env,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(result.stdout.startswith(f'{mixed}: debian | '))
        result = subprocess.run(['sh', str(script), str(ROOT / 'README.md')], text=True,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn('machine | not an ELF file', result.stdout)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/usr/bin/x86_64-linux-gnu-gcc-14').is_file(),
                         'the Debian tool root has no compiler (run sh tools/fetch-toolroot.sh)')
    def test_real_debian_compiler_builds_the_first_process(self):
        root = (ROOT / 'local/toolroot-debian').resolve()
        env = {k: v for k, v in os.environ.items() if k not in ('C_INCLUDE_PATH', 'LIBRARY_PATH')}
        env.update({'WL_TOOLROOT': 'local/toolroot-debian',
                    'PATH': f"{ROOT / 'tools/toolroot-bin'}:{env.get('PATH', os.defpath)}"})
        out = Path(self.tmp.name) / 'handover-debian'
        subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-static', '-O2', '-Wall', '-Wextra',
                        '-Werror', '-o', str(out), str(ROOT / 'tools/guest/handover.c')],
                       env=env, check=True, timeout=120)
        result = subprocess.run(['sh', str(ROOT / 'tools/helper-origin.sh'), str(out)], text=True,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(f'{out}: debian | GCC: (Debian ', result.stdout)
        # A dynamic link under the Debian root: the tool root's, against its guest runtime,
        # with Debian's loader path; a host tool link (WL_HOST_LINK=1) the machine's, said once.
        if (root / 'lib64/ld-linux-x86-64.so.2').exists():
            dyn = Path(self.tmp.name) / 'handover-dynamic-debian'
            linked = subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-O2', '-o', str(dyn),
                                     str(ROOT / 'tools/guest/handover.c')], env=env, text=True,
                                    stderr=subprocess.PIPE, timeout=120, check=True)
            self.assertEqual(linked.stderr, '')
            result = subprocess.run(['sh', str(ROOT / 'tools/helper-origin.sh'), str(dyn)], text=True,
                                    stdout=subprocess.PIPE, check=False)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('Requesting program interpreter: /lib64/ld-linux-x86-64.so.2',
                          root_binutil('readelf', '-l', str(dyn)))
        # A host tool link (WL_HOST_LINK=1) goes to the next cc on PATH, said once. That cc is a
        # stand-in here, writing a program of another toolchain (the Debian-built one, its compiler
        # record rewritten in place): the build machine's compiler never runs.
        dyn = Path(self.tmp.name) / 'handover-dynamic'
        sample = Path(self.tmp.name) / 'handover-other-toolchain'
        sample.write_bytes(out.read_bytes().replace(b'GCC: (Debian ', b'GCC: (Native '))
        stand_in = Path(self.tmp.name) / 'host-link-bin'
        stand_in.mkdir(exist_ok=True)
        (stand_in / 'cc').write_text(f'#!/bin/sh\ncp {sample} {dyn}\n', encoding='ascii')
        (stand_in / 'cc').chmod(0o755)
        host_env = dict(env, WL_HOST_LINK='1', PATH=f"{ROOT / 'tools/toolroot-bin'}:{stand_in}:{os.defpath}")
        linked = subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-O2', '-o', str(dyn),
                                 str(ROOT / 'tools/guest/handover.c')], env=host_env,
                                text=True, stderr=subprocess.PIPE, timeout=120, check=True)
        self.assertEqual(linked.stderr, f"toolroot-cc: dynamic link by the machine's compiler: {dyn}\n")
        result = subprocess.run(['sh', str(ROOT / 'tools/helper-origin.sh'), str(dyn)], text=True,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f'{dyn}: machine | ', result.stdout)
        self.assertEqual(link_kind(out), 'static')
        # Every search path is inside the tool root, with env.sh's variables set.
        shenv = subprocess.check_output(
            ['sh', '-c', 'WL=$1; . "$WL/env.sh"; printf "%s\\n%s\\n" "$C_INCLUDE_PATH" "$LIBRARY_PATH"',
             'sh', str(ROOT)], env=env, text=True).splitlines()
        env.update({'C_INCLUDE_PATH': shenv[0], 'LIBRARY_PATH': shenv[1]})
        verbose = subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-v', '-E', '-'],
                                 env=env, text=True, input='', stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, check=True).stderr
        include = verbose.split('search starts here:')[-1].split('End of search list.')[0]
        dirs = [line.strip() for line in include.splitlines() if line.strip().startswith('/')]
        self.assertTrue(dirs)
        search = subprocess.check_output(['prlimit', '--core=1:1', '--', 'cc', '-print-search-dirs'],
                                         env=env, text=True)
        for line in search.splitlines():
            dirs += [d for d in line.split('=', 1)[-1].split(':') if d.startswith('/')]
        for d in dirs:
            self.assertTrue(os.path.realpath(d).startswith(str(root) + '/') or
                            os.path.realpath(d) == str(root), d)

    @unittest.skipUnless((ROOT / 'local/toolroot-debian/usr/bin/rustc').is_file(),
                         'the Debian tool root has no Rust compiler (run sh tools/fetch-toolroot.sh)')
    def test_real_debian_rustc_builds_a_static_program(self):
        root = (ROOT / 'local/toolroot-debian').resolve()
        env = {k: v for k, v in os.environ.items() if k not in ('C_INCLUDE_PATH', 'LIBRARY_PATH')}
        env.update({'WL_TOOLROOT': str(root), 'RUSTUP_TOOLCHAIN': 'stable',
                    'PATH': f"{ROOT / 'tools/toolroot-bin'}:{env.get('PATH', os.defpath)}"})
        source = Path(self.tmp.name) / 'hello.rs'
        source.write_text('fn main() { println!("hello"); }\n', encoding='ascii')
        out = Path(self.tmp.name) / 'hello-debian'
        subprocess.run(['prlimit', '--core=1:1', '--', 'rustc', '--edition=2021', '-D', 'warnings',
                        '-C', 'target-feature=+crt-static', str(source), '-o', str(out)],
                       env=env, check=True, timeout=300)
        self.assertEqual(subprocess.check_output(['prlimit', '--core=1:1', '--', str(out)],
                                                 text=True), 'hello\n')
        self.assertEqual(link_kind(out), 'static-pie')
        # Its standard library is the tool root's.
        sysroot = subprocess.check_output(['rustc', '--print', 'sysroot'], env=env, text=True)
        self.assertEqual(sysroot.strip(), str(root / 'usr'))
        # The rustc string it carries is the default compiler's line of tools/helper-origin.debian,
        # exactly: a new pinned rustc fails here, at that line.
        comment = root_binutil('readelf', '-p', '.comment', str(out))
        strings = [line.split('] ', 1)[1].strip() for line in comment.splitlines() if '] ' in line]
        rust = [text for text in strings if text.startswith('rustc version ')]
        tracked = [line for line in (ROOT / 'tools/helper-origin.debian').read_text().splitlines()
                   if line.startswith('rustc ')]
        self.assertEqual(len(rust), 1, rust)
        self.assertIn(rust[0], tracked)
        default = subprocess.check_output([str(root / 'usr/bin/rustc'), '--version'], text=True,
                                          env=dict(env, LD_LIBRARY_PATH=str(root / 'usr/lib/x86_64-linux-gnu')))
        self.assertEqual(rust[0], default.strip().replace('rustc ', 'rustc version ', 1))
        self.assertFalse([text for text in strings if text.startswith('Linker:')], strings)
        result = subprocess.run(['sh', str(ROOT / 'tools/helper-origin.sh'), str(out)], text=True,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(result.stdout.startswith(f'{out}: debian | '), result.stdout)


HOST_RUN = ROOT / 'local/toolroot-debian/host-run'
QEMU_NAMES = ('qemu-img', 'qemu-io', 'qemu-nbd', 'qemu-system-x86_64')
# Every name of tools/toolroot-bin that runs a [host-run] program.
HOST_RUN_NAMES = QEMU_NAMES + ('sfdisk', 'debugfs')


class CargoKernelClippyTest(unittest.TestCase):
    """cargo-kernel clippy, for real, on a crate with a build.rs, with nothing set and a PATH whose
    first folder holds failing stand-ins for the machine's compilers and linkers: clippy's driver
    links the build script in-process (never through kernel/rustc), and must link it with the
    tool root's wrapper cc, never a cc or ld it finds on PATH."""

    KBIN = ROOT / 'local/toolroot-debian/kernel-rust/usr/bin'

    @unittest.skipUnless((KBIN / 'cargo-clippy').is_file() and (KBIN / 'clippy-driver').is_file(),
                         'the Debian tool root has no kernel Rust clippy (run sh tools/fetch-toolroot.sh)')
    def test_clippy_links_build_scripts_with_the_tool_roots_cc(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as name:
            work = Path(name)
            crate = work / 'crate'
            (crate / 'src').mkdir(parents=True)
            (crate / 'Cargo.toml').write_text('[package]\nname = "clippy-buildrs"\nversion = "0.1.0"\n'
                                              'edition = "2021"\nbuild = "build.rs"\n\n[workspace]\n',
                                              encoding='ascii')
            (crate / 'build.rs').write_text('fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n',
                                            encoding='ascii')
            (crate / 'src/lib.rs').write_text('pub fn one() -> u32 { 1 }\n', encoding='ascii')
            trap = work / 'machine'
            trap.mkdir()
            marker = work / 'machine-used'
            for tool in ('cc', 'gcc', 'ld', 'ld.bfd', 'x86_64-linux-gnu-gcc', 'x86_64-linux-gnu-ld', 'c++', 'g++'):
                (trap / tool).write_text(f'#!/bin/sh\necho "{tool} $*" >> {marker}\nexit 1\n', encoding='ascii')
                (trap / tool).chmod(0o755)
            tmp = work / 'tmp'
            tmp.mkdir()
            env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'TMPDIR': str(tmp),
                   'PATH': f'{trap}:/usr/bin:/bin', 'CARGO_TARGET_DIR': str(work / 'target')}
            result = subprocess.run(['sh', str(ROOT / 'tools/toolroot-bin/cargo-kernel'), 'clippy', '--offline',
                                     '--manifest-path', str(crate / 'Cargo.toml')], env=env, cwd=crate, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600, check=False)
            used = marker.read_text() if marker.exists() else ''
            self.assertEqual(used, '', 'clippy reached a compiler or linker on PATH: ' + used + result.stderr[-600:])
            self.assertEqual(result.returncode, 0, result.stderr[-1200:])
            self.assertTrue(list((work / 'target').glob('debug/build/clippy-buildrs-*/build-script-build')),
                            'no build script was linked')


class LinkerChoiceLiveTest(unittest.TestCase):
    """For real, on the Debian tool root, with nothing set and the caller's PATH starting with a
    folder of stand-in ld.lld, ld.gold and ld.mold (and stand-in ld, collect2 and as in folders
    named by COMPILER_PATH and GCC_EXEC_PREFIX). Every spelling of another linker the two reviews
    used, through cc and rustc, is refused by the argument rule or fails to find the linker, and no
    stand-in runs: the rule refuses it, and the wrapper runs GCC with PATH set to the tool root's
    usr/bin alone, so even with the rule replaced by one that accepts everything the linker is not
    found. A normal build links and runs, C and Rust, and -fuse-ld=bfd too."""

    REAL = ROOT / 'local/toolroot-debian'
    DRIVER = REAL / 'usr/bin/x86_64-linux-gnu-gcc-14'

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.work = work = Path(self.tmp.name)
        trap, prefix = work / 'machine', work / 'prefix'
        trap.mkdir()
        prefix.mkdir()
        self.marker = work / 'machine-used'
        for folder, tools in ((trap, ('ld.lld', 'ld.gold', 'ld.mold', 'ld', 'ld.bfd', 'collect2', 'as',
                                      'x86_64-linux-gnu-ld', 'x86_64-linux-gnu-as', 'lld', 'mold')),
                              (prefix, ('ld', 'ld.bfd', 'collect2', 'ld.lld', 'ld.gold', 'ld.mold', 'as'))):
            for tool in tools:
                (folder / tool).write_text(f'#!/bin/sh\necho "{folder.name}/{tool} $*" >> {self.marker}\nexit 99\n',
                                           encoding='ascii')
                (folder / tool).chmod(0o755)
        (work / 'tmp').mkdir()
        self.env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'TMPDIR': str(work / 'tmp'),
                    'PATH': f'{trap}:/usr/bin:/bin', 'COMPILER_PATH': str(prefix), 'GCC_EXEC_PREFIX': f'{prefix}/'}
        (work / 'main.c').write_text('int main(void) { return 7; }\n', encoding='ascii')
        (work / 'main.rs').write_text('fn main() { std::process::exit(7) }\n', encoding='ascii')
        (work / 'wl.rsp').write_text('-O2 -Wl,-fuse-ld=gold\n', encoding='ascii')

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, argv):
        return subprocess.run(['sh'] + argv, env=self.env, cwd=self.work, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=300, check=False)

    def spellings(self, bin_dir):
        cc, rustc = str(bin_dir / 'cc'), str(bin_dir / 'rustc')
        for linker in ('lld', 'gold', 'mold'):
            for name, args in (('cc', [f'-fuse-ld={linker}']), ('cc', [f'--fuse-ld={linker}']),
                               ('cc', ['-fuse-ld', linker]), ('cc', [f'-Wl,-fuse-ld={linker}']),
                               ('cc', [f'-Wl,--fuse-ld={linker}']), ('cc', ['-Xlinker', f'-fuse-ld={linker}']),
                               ('cc', [f'-Wl,-O1,-fuse-ld={linker}']),
                               ('rustc', ['-C', f'link-arg=-fuse-ld={linker}']),
                               ('rustc', ['-C', f'link-args=-Wl,-O1 -fuse-ld={linker}']),
                               ('rustc', ['-C', f'link-arg=-Wl,-fuse-ld={linker}']),
                               ('rustc', ['-C', f'link-args=-Wl,-fuse-ld={linker}']),
                               ('rustc', ['-C', f'link-args=-Xlinker -fuse-ld={linker}']),
                               ('rustc', [f'-Clink_arg=-fuse-ld={linker}']),
                               ('rustc', ['-C', f'link_args=-Wl,-fuse-ld={linker}']),
                               ('rustc', [f'--codegen=link-arg=-Wl,-fuse-ld={linker}'])):
                out = f'{name}-{linker}-' + hashlib.sha256(repr(args).encode()).hexdigest()[:8]
                yield [cc if name == 'cc' else rustc] + args + ['-o', out, 'main.c' if name == 'cc' else 'main.rs'], out
        yield [cc, '@wl.rsp', '-o', 'cc-rsp', 'main.c'], 'cc-rsp'

    def used(self):
        return self.marker.read_text() if self.marker.exists() else ''

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file(),
                         'the Debian tool root has no C or Rust compiler (run sh tools/fetch-toolroot.sh)')
    def test_every_spelling_refused_and_no_linker_from_path(self):
        for argv, out in self.spellings(ROOT / 'tools/toolroot-bin'):
            result = self.run_tool(argv)
            self.assertNotEqual(result.returncode, 0, argv)
            self.assertTrue('the wrapper sets the only linker' in result.stderr or "cannot find 'ld'" in result.stderr,
                            (argv, result.stderr[-400:]))
            self.assertFalse((self.work / out).exists(), argv)
            self.assertEqual(self.used(), '', (argv, 'a stand-in ran'))
        self.normal_builds(ROOT / 'tools/toolroot-bin')

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file(),
                         'the Debian tool root has no C or Rust compiler (run sh tools/fetch-toolroot.sh)')
    def test_confined_path_holds_without_the_rule(self):
        # The same wrappers with an argument rule that accepts everything: each spelling reaches
        # GCC and collect2, which find no ld.lld, ld.gold or ld.mold in the tool root's usr/bin.
        repo = self.work / 'repo'
        install_toolroot_cc(repo)
        (repo / 'local').mkdir()
        (repo / 'local/toolroot-debian').symlink_to(self.REAL.resolve())
        (repo / 'tools/toolroot-bin/toolroot-args.py').write_text('import sys\nsys.exit(0)\n', encoding='ascii')
        # A -fuse-ld= that GCC or collect2 reads fails to find the linker; --fuse-ld= inside -Wl,
        # is not collect2's and reaches the tool root's ld.bfd. No stand-in runs in any case.
        for argv, out in self.spellings(repo / 'tools/toolroot-bin'):
            result = self.run_tool(argv)
            self.assertEqual(self.used(), '', (argv, 'a stand-in ran: ' + result.stderr[-400:]))
            if any(re.search(r'(^|[,= ])-fuse-ld=(lld|gold|mold)', arg) for arg in argv) or '@wl.rsp' in argv:
                self.assertNotEqual(result.returncode, 0, argv)
                self.assertIn("cannot find 'ld'", result.stderr, argv)
                self.assertFalse((self.work / out).exists(), argv)
        self.normal_builds(repo / 'tools/toolroot-bin')

    def normal_builds(self, bin_dir):
        for argv, out in (([str(bin_dir / 'cc'), '-o', 'c-plain', 'main.c'], 'c-plain'),
                          ([str(bin_dir / 'cc'), '-fuse-ld=bfd', '-o', 'c-bfd', 'main.c'], 'c-bfd'),
                          ([str(bin_dir / 'cc'), '-static', '-o', 'c-static', 'main.c'], 'c-static'),
                          ([str(bin_dir / 'rustc'), '-o', 'r-plain', 'main.rs'], 'r-plain'),
                          ([str(bin_dir / 'rustc'), '-C', 'link-arg=-fuse-ld=bfd', '-o', 'r-bfd', 'main.rs'], 'r-bfd')):
            result = self.run_tool(argv)
            self.assertEqual(result.returncode, 0, (argv, result.stderr[-800:]))
            if out == 'c-plain' or out == 'c-bfd':
                continue  # dynamically linked against the guest runtime: not run on this machine
            ran = subprocess.run([str(self.work / out)], env=self.env, check=False, timeout=60)
            self.assertEqual(ran.returncode, 7, argv)
        self.assertEqual(self.used(), '', 'a stand-in ran in a normal build')


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'LD_PRELOAD', 'LD_AUDIT', 'QEMU_MODULE_DIR')}
    env.update(extra)
    return env


@unittest.skipUnless((HOST_RUN / 'MANIFEST').is_file(),
                     'the Debian tool root has no host-run section (run sh tools/fetch-toolroot.sh)')
class HostRunFailClosedTest(unittest.TestCase):
    """The own-loader programs fail closed: nothing of the machine is taken for them (review r1)."""

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def linked_root(self):
        """A tool root of hard links to the real host-run section (same file system), to break."""
        root = self.dir / 'tr'
        root.mkdir()
        subprocess.run(['cp', '-al', str(HOST_RUN), str(root / 'host-run')], check=True)
        return root

    def run_wrapper(self, name, *args, root=None, path=None):
        env = clean_env()
        if root is not None:
            env['WL_TOOLROOT'] = str(root)
        if path is not None:
            env['PATH'] = path
        return subprocess.run(['/bin/sh', str(ROOT / 'tools/toolroot-bin' / name), *args], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)

    # (1) Every host script that runs a QEMU name selects the tool root BEFORE its first run.
    def test_every_qemu_caller_selects_before_its_first_run(self):
        names = '|'.join(map(re.escape, HOST_RUN_NAMES))
        shell_run = re.compile(r'(?:^|[;&|(`]|\$\(|\b(?:then|do|else|exec|if|while|!)\s|command -v\s)\s*'
                               r'(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:prlimit\s+(?:--\S+\s+)*--\s+|timeout\s+\S+\s+)?'
                               r'(?:' + names + r')(?=\s|$|;|\))')
        # argv[0] of a list (not a subscript), or the first argument of a runner (command('qemu-img', ...)).
        python_run = re.compile(r"""(?:(?<![\w\])])\[|\b(?:run|check_output|check_call|Popen|call|command|start|run_tool|program)\()"""
                                r"""\s*['"](?:""" + names + r""")['"]""")
        shell_select = re.compile(r'^\s*(?:\[[^]]*\]\s*\|\|\s*)?\.\s+"\$\{?[A-Za-z_]+\}?/'
                                  r'(?:tools/toolroot-path\.sh|env\.sh|tools/instance/base\.sh)"')
        python_select = re.compile(r'^\s*import toolroot_path\b')
        # Name lists, not runs: the boot-name table and the fetcher's bundle check.
        lists_only = {'tests/way-tools/boot-names.py', 'tools/fetch-toolroot.py'}
        tracked = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '--', 'tools', 'image', 'tests',
                                           'services', 'hosttests'], text=True).split()
        late, checked = [], 0
        for rel in tracked:
            if ('/guest' in rel or rel in lists_only or rel == 'tests/way-tools/toolroot_test.py' or
                    rel.startswith(('tools/toolroot-bin/', 'image/debian/', 'tools/instance/debian/')) or
                    rel.endswith(('.md', '.list', '.c', '.rs', '.h', '.service', '.tsv', '.txt', '.conf', '.json'))):
                continue
            try:
                text = (ROOT / rel).read_text(encoding='utf-8')
            except (UnicodeDecodeError, IsADirectoryError):
                continue
            python = rel.endswith('.py') or text.startswith('#!/usr/bin/env python3')
            run, select = (python_run, python_select) if python else (shell_run, shell_select)
            selected = False
            for number, line in enumerate(text.splitlines(), 1):
                if line.strip().startswith('#'):
                    continue
                if select.search(line):
                    selected = True
                elif run.search(line):
                    checked += 1
                    if not selected:
                        late.append(f'{rel}:{number}: {line.strip()[:90]}')
                    break
        self.assertGreaterEqual(checked, 40)
        self.assertEqual(late, [], 'runs a QEMU name before selecting the tool root')

    # (1) A stage that copies run-vm.sh, mk-initramfs.sh or run-instance.sh takes the selection
    # and the tool root with it.
    def test_regression_stages_carry_the_tool_root(self):
        for name in ('agentic', 'auditlog', 'desktop', 'image', 'prompt', 'secureboot', 'w1'):
            text = (ROOT / f'tests/way-{name}/regressions.sh').read_text(encoding='utf-8')
            # A stage of the whole tracked tools/ tree holds the first three (section 18 of
            # tests/way-tools/run.sh checks the stage); the tool root's link is the harness's own.
            whole = 'ls-files -z tools' in text
            for needed in ('tools/toolroot-path.sh', 'tools/toolroot-run.sh', 'tools/toolroot-bin',
                           '"$stage/local/toolroot-debian"'):
                if not (whole and needed.startswith('tools/')):
                    self.assertIn(needed, text, name)

    # (2) A library missing from the section is refused, never loaded from the machine.
    def test_a_missing_library_is_refused(self):
        root = self.linked_root()
        for lib in (root / 'host-run/usr/lib/x86_64-linux-gnu').glob('libzstd.so*'):
            lib.unlink()
        result = self.run_wrapper('qemu-img', '--version', root=root)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('would load libzstd.so.1 from', result.stderr)
        self.assertIn('refused', result.stderr)
        self.assertNotIn('qemu-img version', result.stdout)

    # (2)(3) QEMU's search list, firmware and modules alike, is the section's and nothing else.
    def test_qemu_searches_only_the_section(self):
        bundle = (HOST_RUN / 'usr/lib/x86_64-linux-gnu/qemu-bundle').resolve()
        folders = self.run_wrapper('qemu-system-x86_64', '-L', 'help').stdout.split()
        self.assertTrue(folders, 'QEMU printed no search list')
        for folder in folders:
            self.assertTrue(folder.startswith(f'{bundle}/'), folder)
        machine_modules = '/usr/lib/x86_64-linux-gnu/qemu'
        devices = self.run_wrapper('qemu-system-x86_64', '-device', 'help')
        self.assertEqual(devices.returncode, 0, devices.stderr)
        self.assertNotIn(machine_modules, devices.stderr)
        disk = self.dir / 'x.dmg'
        disk.write_bytes(b'\0' * 65536)
        dmg = self.run_wrapper('qemu-img', 'info', '-f', 'dmg', str(disk))
        self.assertNotIn(machine_modules, dmg.stderr)
        # A caller's module folder (searched first) is not passed on.
        env = clean_env(QEMU_MODULE_DIR=machine_modules)
        listed = subprocess.run(['/bin/sh', str(ROOT / 'tools/toolroot-bin/qemu-system-x86_64'), '-device', 'help'],
                                env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertNotIn(machine_modules, listed.stderr)

    # (2)(3) Without the bundle, or with a caller's -L, QEMU does not start.
    def test_qemu_without_its_bundle_or_with_a_caller_folder_is_refused(self):
        root = self.linked_root()
        bundle = root / 'host-run/usr/lib/x86_64-linux-gnu/qemu-bundle'
        shutil.rmtree(bundle)
        for name in ('qemu-system-x86_64', 'qemu-img'):
            result = self.run_wrapper(name, '--version', root=root)
            self.assertEqual(result.returncode, 1, (name, result.stdout))
            self.assertIn('QEMU bundle', result.stderr, name)
        refused = self.run_wrapper('qemu-system-x86_64', '-L', '/usr/share/qemu', '-version')
        self.assertEqual(refused.returncode, 1)
        self.assertIn('-L /usr/share/qemu', refused.stderr)

    # (3) A firmware file the section lacks is not found, never taken from the machine: the seven
    # files a q35/pc boot loads are checked before QEMU starts, and any other one (bios.bin here,
    # which the machine's /usr/share/seabios has) is searched for in the section's folders only.
    def test_missing_firmware_is_not_taken_from_the_machine(self):
        root = self.linked_root()
        (root / 'host-run/usr/share/seabios/bios-256k.bin').unlink()
        result = self.run_wrapper('qemu-system-x86_64', '-version', root=root)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('bios-256k.bin', result.stderr)
        root2 = self.dir / 'tr2'
        root2.mkdir()
        subprocess.run(['cp', '-al', str(HOST_RUN), str(root2 / 'host-run')], check=True)
        (root2 / 'host-run/usr/share/seabios/bios.bin').unlink()
        # A paused TCG machine (-S): no guest code runs; QEMU loads the firmware before pausing.
        env = clean_env(WL_TOOLROOT=str(root2))
        try:
            paused = subprocess.run(['/bin/sh', str(ROOT / 'tools/toolroot-bin/qemu-system-x86_64'), '-machine',
                                     'pc,accel=tcg', '-bios', 'bios.bin', '-S', '-nodefaults', '-display', 'none',
                                     '-m', '32', '-monitor', 'none', '-serial', 'none'],
                                    env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        except subprocess.TimeoutExpired:
            self.fail('QEMU started with a bios.bin the section does not carry (the machine\'s copy)')
        self.assertNotEqual(paused.returncode, 0)
        self.assertIn('bios.bin', paused.stderr)

    # (2) The wrappers run with a caller's closed PATH (shell builtins, and links to them).
    def test_wrappers_run_through_links_in_a_closed_path(self):
        folder = self.dir / 'closed'
        folder.mkdir()
        for name in QEMU_NAMES:
            (folder / name).symlink_to(ROOT / 'tools/toolroot-bin' / name)
            result = subprocess.run(['/bin/sh', '-c', f'{name} --version'], env=clean_env(PATH=str(folder)), text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            self.assertEqual(result.returncode, 0, (name, result.stderr))
            self.assertIn('Debian', result.stdout.splitlines()[0], name)

    # (4) The PATH rule: machine folders by physical path; closed PATHs and empty entries kept.
    def test_path_rule_by_physical_folder(self):
        sys.path.insert(0, str(ROOT / 'tools'))
        try:
            import toolroot_path
        finally:
            sys.path.pop(0)
        own = str(ROOT / 'tools/toolroot-bin')
        stand = self.dir / 'stand'
        stand.mkdir()
        (stand / 'qemu-img').write_text('#!/bin/sh\nexit 0\n')
        (stand / 'qemu-img').chmod(0o755)
        closed = self.dir / 'closed'
        closed.mkdir()
        for path, first in (('/usr/bin//:/bin', own), ('/usr//bin:/bin', own), ('/usr/bin/.:/bin', own),
                            ('/usr/bin/../bin:/bin', own), ('/usr/bin:/bin', own),
                            (f'{stand}:/usr/bin', str(stand))):
            shell = subprocess.run(['/bin/sh', '-c', f'WL={ROOT}; . "$WL/tools/toolroot-path.sh"; command -v qemu-img'],
                                   env=clean_env(PATH=path), text=True, stdout=subprocess.PIPE).stdout.strip()
            self.assertEqual(shell, f'{first}/qemu-img', path)
            selected = toolroot_path.selected(path)
            found = shutil.which('qemu-img', path=selected)
            self.assertEqual(found, f'{first}/qemu-img', (path, selected))
        for path in (str(closed), f':{closed}'):
            shell = subprocess.run(['/bin/sh', '-c', f'WL={ROOT}; . "$WL/tools/toolroot-path.sh"; printf %s "$PATH"'],
                                   env=clean_env(PATH=path), text=True, stdout=subprocess.PIPE).stdout
            self.assertEqual(shell, path)
            self.assertEqual(toolroot_path.selected(path), path)
        shell = subprocess.run(['/bin/sh', '-c', f'WL={ROOT}; . "$WL/tools/toolroot-path.sh"; printf %s "$PATH"'],
                               env=clean_env(PATH=':/usr/bin:/bin'), text=True, stdout=subprocess.PIPE).stdout
        self.assertEqual(shell, f':{own}:/usr/bin:/bin')
        self.assertEqual(toolroot_path.selected(':/usr/bin:/bin'), f':{own}:/usr/bin:/bin')

    # (6) The image builders have no earlier base left (slices B and C): each selects always.
    def test_earlier_base_builders_do_not_select(self):
        for rel, form in (('image/build.sh', '. "$WL/tools/toolroot-path.sh"'),
                          ('image/secureboot/build.sh', '. "$WL/tools/toolroot-path.sh"'),
                          ('services/agentic/image.sh', '. "$WL/tools/toolroot-path.sh"')):
            lines = [line for line in (ROOT / rel).read_text(encoding='utf-8').splitlines()
                     if 'toolroot-path.sh' in line and not line.lstrip().startswith('#')]
            self.assertEqual(len(lines), 1, rel)
            self.assertTrue(lines[0].startswith(form), rel)

    # The test interpreter (tests/way-tools/py313.sh): Debian's Python 3.13 through its own loader,
    # with -I too, and a child started through sys.executable runs it again.
    @unittest.skipUnless(any(line.startswith('python3.13 ') for line in
                             (HOST_RUN / 'MANIFEST').read_text().splitlines()) if (HOST_RUN / 'MANIFEST').is_file() else False,
                         'the Debian tool root has no Python 3.13 test interpreter (run sh tools/fetch-toolroot.sh)')
    def test_py313_test_interpreter(self):
        code = ('import os, subprocess, sys; import cryptography, zstandard; '
                'child = subprocess.run([sys.executable, "-I", "-c", '
                '"import os, sys; print(sys.version_info[:2], os.readlink(\'/proc/self/exe\'))"], '
                'capture_output=True, text=True).stdout.strip(); '
                'print(sys.version_info[:2], sys.base_prefix, child)')
        result = subprocess.run(['/bin/sh', str(ROOT / 'tests/way-tools/py313.sh'), 'python3', '-I', '-c', code],
                                env=clean_env(WL_PY313_DIR=str(self.dir / 'py313')), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        loader = str((HOST_RUN / 'usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2').resolve())
        self.assertEqual(result.stdout.split(), ['(3,', '13)', str((HOST_RUN / 'usr').resolve()), '(3,', '13)', loader])
        refused = subprocess.run(['/bin/sh', str(ROOT / 'tests/way-tools/py313.sh'), 'true'],
                                 env=clean_env(WL_PY313_DIR=str(self.dir / 'py313'), LD_PRELOAD='/lib/x86_64-linux-gnu/libc.so.6'),
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(refused.returncode, 1)

    # The fetcher makes the bundle: every built-in folder a link into the section or empty.
    def test_fetcher_makes_the_qemu_bundle(self):
        run = self.dir / 'host-run'
        (run / 'usr/bin').mkdir(parents=True)
        (run / 'usr/bin/qemu-img').write_bytes(b'\x7fELF')
        (run / 'usr/share/qemu').mkdir(parents=True)
        (run / 'usr/lib/x86_64-linux-gnu/qemu').mkdir(parents=True)
        bundle = toolroot.make_qemu_bundle(run)
        self.assertEqual(bundle, run / 'usr/lib/x86_64-linux-gnu/qemu-bundle')
        self.assertEqual((bundle / 'usr/share/qemu').resolve(), (run / 'usr/share/qemu').resolve())
        self.assertEqual((bundle / 'usr/lib/x86_64-linux-gnu/qemu').resolve(),
                         (run / 'usr/lib/x86_64-linux-gnu/qemu').resolve())
        for empty in ('usr/share/seabios', 'usr/lib/ipxe/qemu'):
            self.assertTrue((bundle / empty).is_dir() and not (bundle / empty).is_symlink(), empty)
            self.assertEqual(list((bundle / empty).iterdir()), [])
        self.assertTrue((bundle / 'WAY-TOOLROOT').is_file())
        self.assertIsNone(toolroot.make_qemu_bundle(self.dir / 'empty'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
