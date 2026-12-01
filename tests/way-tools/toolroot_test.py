#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host tests for tools/fetch-toolroot.py, tools/toolroot-packages.list, env.sh, the
BusyBox and C compiler that tools/mk-initramfs.sh takes from the selected tool root,
tools/toolroot-bin (the names cc and gcc; mke2fs and mkfs.ext4 with the tree's pinned configuration),
tools/toolroot-select.sh and tools/helper-origin.sh."""
import ast
import bisect
import errno
import hashlib
import json
import importlib.util
import io
import lzma
import os
import re
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tokenize
import types
import unittest
from unittest import mock
import urllib.error
from urllib import parse

ROOT = Path(__file__).resolve().parents[2]
REAL_ROOT_PATH = ROOT / 'local/toolroot-debian'
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test'))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


toolroot = load('fetch_toolroot', ROOT / 'tools/fetch-toolroot.py')
hostloader = load('toolroot_loader', ROOT / 'tools/toolroot-loader.py')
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


class Link(str):
    """A symbolic-link member of build_deb(): its target."""


def build_deb(work, package, version, arch, files):
    """Build a minimal valid .deb package with dpkg-deb (a Link value is a symbolic link to its
    target, None an empty folder)."""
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
        if isinstance(content, Link):
            path.symlink_to(str(content))
        elif content is None:
            path.mkdir(exist_ok=True)
        else:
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
                 oversize_inrelease=False, sample_extra=None):
        snapshot = '20261118T000000Z'
        t_main = '20261117T203056Z'
        t_sec = '20261117T223407Z'
        deb_old = build_deb(self.root, 'pkgconf', '1.8.1-3', 'amd64',
                            {'usr/bin/pkgconf': b'old-binary\n'})
        deb_new = build_deb(self.root, 'pkgconf', '1.8.1-4+deb13u1', 'amd64',
                            {'usr/bin/pkgconf': b'new-binary\n'})
        deb_all = build_deb(self.root, 'sample-data', '2.0-1', 'all',
                            {'usr/share/sample/data': b'sample\n', **(sample_extra or {})})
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
            # ... and in [host-run], whose sealed loader runs the emulator on this machine.
            self.assertIn(name, toolroot.read_package_parts(real_list)['host-run'])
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

    def test_host_loader_section_without_its_loader_is_refused(self):
        # A [host-loader] section is the host programs' loader: without libc6's loader in it the
        # root is refused and nothing is installed (no host program would run on it).
        pins_path, pkg_list, responses, _deb_new, _deb_all = self._fixture()
        pkg_list.write_text('pkgconf\n[host-loader]\nsample-data\n', encoding='utf-8')
        dest = self.root / 'local/toolroot-debian'
        with mock.patch.object(fetcher, 'OPENER', FakeOpener(responses)):
            with self.assertRaisesRegex(check.Refusal, 'lacks libc6'):
                toolroot.run(pkg_list, pins_path, self.root / 'cache', dest, self.root)
        self.assertFalse(dest.exists())
        self.assertEqual([p.name for p in dest.parent.iterdir() if 'staging' in p.name], [])

    def test_host_loader_list_serves_the_host_section(self):
        parts = toolroot.read_package_parts(ROOT / 'tools/toolroot-packages.list')
        for name in ('libc6', 'libgcc-s1', 'libstdc++6', 'libffi8', 'libedit2', 'libtinfo6', 'libbsd0', 'libmd0'):
            self.assertIn(name, parts['host-loader'])
        self.assertNotIn('libc6', parts['host'])
        for bad_text in ('m4\n[host-loader]\n', 'm4\n[host-loader]\nm4\n',
                         'm4\n[kernel-rust]\nx\n[host-loader]\nx\n',
                         'm4\n[host-loader]\nx\n[host-loader]\ny\n'):
            path = self.root / 'bad.list'
            path.write_text(bad_text, encoding='utf-8')
            with self.assertRaises(check.Refusal, msg=bad_text):
                toolroot.read_package_parts(path)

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

    def _python_section(self, name):
        """A [host-run] section in the scratch holding a COPY of the real root's python3.13, its
        standard library without bytecode, and a small dist-packages tree: a module, a module that
        does not compile and a module that is a symbolic link."""
        made = self.root / name
        attach_host_run_python(made)
        section = made / 'host-run'
        for cache in sorted(section.rglob('__pycache__'), reverse=True):
            shutil.rmtree(cache)
        site = section / 'usr/lib/python3/dist-packages'
        site.mkdir(parents=True)
        (site / 'wayprobe.py').write_text('VALUE = "compiled"\nNAMES = {"a", "b", "c"}\n')
        (site / 'broken.py').write_text('def (:\n')
        (site / 'linked.py').symlink_to('wayprobe.py')
        return section

    @unittest.skipUnless((REAL_ROOT_PATH / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root has no [host-run] python3.13 (run sh tools/fetch-toolroot.sh)')
    def test_host_run_bytecode_is_compiled_at_fetch_the_same_every_time(self):
        first, second = self._python_section('a'), self._python_section('b')
        lines = toolroot.compile_bytecode(first, ['libc6', 'python3.13'])
        self.assertEqual(lines, toolroot.compile_bytecode(second, ['libc6', 'python3.13']))
        records = [line.split() for line in lines]
        self.assertTrue(all(len(r) == 4 and r[0] == 'bytecode' and r[2] == 'cpython-313' for r in records))
        names = [r[1] for r in records]
        self.assertEqual(names, sorted(names))
        self.assertIn('usr/lib/python3.13/re/__pycache__/__init__.cpython-313.pyc', names)
        self.assertIn('usr/lib/python3/dist-packages/__pycache__/wayprobe.cpython-313.pyc', names)
        for left_out in ('broken', 'linked'):
            self.assertFalse((first / f'usr/lib/python3/dist-packages/__pycache__/{left_out}.cpython-313.pyc').exists())
        for rel, digest in ((r[1], r[3]) for r in records):
            data = (first / rel).read_bytes()
            self.assertEqual(sha(data), digest, rel)
            self.assertEqual(data[4:8], b'\x01\x00\x00\x00', rel)  # PEP 552: hash-based, unchecked
            self.assertEqual(data, (second / rel).read_bytes(), rel)
        # Unchecked: the section's python3.13 imports the bytecode without reading its source.
        (first / 'usr/lib/python3/dist-packages/wayprobe.py').write_text('VALUE = "source"\n')
        libs = first / 'usr/lib/x86_64-linux-gnu'
        run = subprocess.run(
            [str(libs / 'ld-linux-x86-64.so.2'), '--inhibit-cache', '--library-path', str(libs),
             '--argv0', str(first / 'usr/bin/python3.13'), str(first / 'usr/bin/python3.13'), '-B', '-I', '-S',
             '-c', f'import sys; sys.path.append({str(first / "usr/lib/python3/dist-packages")!r}); '
                   'opened = []; sys.addaudithook(lambda e, a: opened.append(str(a[0])) if e == "open" else None); '
                   'import re, wayprobe; '
                   'print(wayprobe.VALUE, re.__spec__.cached in opened, re.__file__ in opened, wayprobe.__file__ in opened)'],
            env={}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        # The bytecode was opened and the sources were not (an audit hook sees every open()).
        self.assertEqual((run.returncode, run.stdout), (0, 'compiled True False False\n'), run.stderr)
        # Without python3.13 in the section nothing is compiled; a package's own bytecode is refused.
        self.assertEqual(toolroot.compile_bytecode(first, ['libc6']), [])
        with self.assertRaisesRegex(check.Refusal, 'carries bytecode'):
            toolroot.compile_bytecode(first, ['libc6', 'python3.13'])

    @unittest.skipUnless((REAL_ROOT_PATH / 'host-run/MANIFEST').is_file() and any(
                             line.startswith('bytecode ') for line in
                             (REAL_ROOT_PATH / 'host-run/MANIFEST').read_text(encoding='ascii').splitlines())
                         if (REAL_ROOT_PATH / 'host-run/MANIFEST').is_file() else False,
                         'the Debian tool root has no fetch-time bytecode (run sh tools/fetch-toolroot.sh)')
    def test_origin_of_the_roots_bytecode(self):
        # tools/toolroot-origin.py: a recorded .pyc is the bytecode of a pinned source; a copy of it
        # with other bytes, or beside another source, is not.
        real = REAL_ROOT_PATH.resolve()
        pyc = real / 'host-run/usr/lib/python3.13/re/__pycache__/__init__.cpython-313.pyc'
        env = {k: v for k, v in os.environ.items() if k != 'WL_TOOLROOT'}
        run = subprocess.run([sys.executable, '-B', '-I', str(ROOT / 'tools/toolroot-origin.py'), str(pyc)],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertRegex(run.stdout, r'^' + re.escape(f'{pyc}: bytecode cpython-313 of usr/lib/python3.13/re/__init__.py, '
                                                     'debian libpython3.13-minimal ') + r'\S+ amd64 deb-sha256=[0-9a-f]{64}\n$')
        outside = self.root / '__pycache__/__init__.cpython-313.pyc'
        outside.parent.mkdir()
        shutil.copyfile(pyc, outside)
        run = subprocess.run([sys.executable, '-B', '-I', str(ROOT / 'tools/toolroot-origin.py'), str(outside)],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(run.returncode, 1, run.stdout)
        self.assertIn(': machine | outside the selected tool root', run.stdout)

    def test_a_package_that_ships_bytecode_is_refused(self):
        # The root's only bytecode is what the fetch compiles and records: a .pyc or .pyo anywhere in
        # a package, or a __pycache__ folder, refuses the fetch in every section, and nothing is
        # installed.
        for case, (extra, section) in enumerate((({'usr/share/sample/stray.pyc': b'x'}, ''),
                               ({'usr/share/sample/old.pyo': b'x'}, '[guest]\n'),
                               ({'usr/share/sample/__pycache__/m.cpython-313.pyc': b'x'}, '[host-run]\n'))):
            pins_path, pkg_list, responses, _new, _all = self._fixture(sample_extra=extra)
            pkg_list.write_text(f'pkgconf\n{section}sample-data\n', encoding='utf-8')
            dest = self.root / 'local/toolroot-debian'
            with mock.patch.object(fetcher, 'OPENER', FakeOpener(responses)):
                with self.assertRaisesRegex(check.Refusal, 'carries bytecode'):
                    toolroot.run(pkg_list, pins_path, self.root / f'cache-{case}', dest, self.root)
            self.assertFalse(dest.exists(), extra)
        tree = self.root / 'tree'
        (tree / 'a/__pycache__').mkdir(parents=True)
        (tree / 'b.pyo').write_bytes(b'')
        (tree / 'c').symlink_to('a/__pycache__')
        (tree / '__pycache__').symlink_to(tree / 'a')
        self.assertEqual(toolroot.stray_bytecode(tree), ['__pycache__', 'a/__pycache__', 'b.pyo'])

    # Links with an absolute target, as Debian's openssl and libpython3.13-minimal carry them
    # (usr/lib/ssl/openssl.cnf -> /etc/ssl/openssl.cnf, usr/lib/python3.13/sitecustomize.py ->
    # /etc/python3.13/sitecustomize.py): each names the MACHINE's file.
    PIN_EXTRA = {
        'etc/sample/sample.conf': b'conf\n',
        'usr/lib/sample/sample.conf': Link('/etc/sample/sample.conf'),
        'etc/sample/certs': None,
        'usr/lib/sample/certs': Link('/etc/sample/certs'),
        'usr/lib/sample/absent.pem': Link('/etc/sample/certs/absent.pem'),
        'usr/lib/sample/masked.service': Link('/dev/null'),
        'usr/share/sample/via': Link('/usr/lib/sample/sample.conf'),
        'usr/share/sample/relative': Link('data'),
    }

    def _pinned_fetch(self, case, section, extra):
        pins_path, pkg_list, responses, _new, deb_all = self._fixture(sample_extra=extra)
        pkg_list.write_text(f'pkgconf\n{section}sample-data\n', encoding='utf-8')
        dest, cache = self.root / f'local/toolroot-{case}', self.root / f'cache-{case}'
        with mock.patch.object(fetcher, 'OPENER', FakeOpener(responses)):
            toolroot.run(pkg_list, pins_path, cache, dest, self.root)
        return dest, cache, sha(deb_all)

    def test_absolute_links_are_pinned_to_the_sections_own_content(self):
        # Each absolute link is replaced by the section's own content, the target looked up as if
        # the section were / (a chain of absolute links followed): the package's file (its bytes
        # and mode), its empty folder, or an empty file for an absent /etc file or /dev/null; each
        # recorded in the section's MANIFEST; a relative link stays; no link is left absolute.
        empty = sha(b'')
        for case, section, part in (('host', '', ''), ('guest', '[guest]\n', 'guest/')):
            dest, _cache, _digest = self._pinned_fetch(case, section, self.PIN_EXTRA)
            base = dest / part if part else dest
            rows = [line for line in (base / 'MANIFEST').read_text(encoding='ascii').splitlines()
                    if line.startswith('link-pin ')]
            self.assertEqual(rows, [
                'link-pin usr/lib/sample/absent.pem /etc/sample/certs/absent.pem ' + empty,
                'link-pin usr/lib/sample/certs /etc/sample/certs folder',
                'link-pin usr/lib/sample/masked.service /dev/null ' + empty,
                'link-pin usr/lib/sample/sample.conf /etc/sample/sample.conf ' + sha(b'conf\n'),
                'link-pin usr/share/sample/via /usr/lib/sample/sample.conf ' + sha(b'conf\n'),
            ], case)
            for rel, data in (('usr/lib/sample/sample.conf', b'conf\n'), ('usr/share/sample/via', b'conf\n'),
                              ('usr/lib/sample/absent.pem', b''), ('usr/lib/sample/masked.service', b'')):
                self.assertFalse((base / rel).is_symlink(), rel)
                self.assertEqual((base / rel).read_bytes(), data, rel)
            self.assertEqual(stat.S_IMODE((base / 'usr/lib/sample/sample.conf').stat().st_mode),
                             stat.S_IMODE((base / 'etc/sample/sample.conf').stat().st_mode))
            self.assertEqual(stat.S_IMODE((base / 'usr/lib/sample/absent.pem').stat().st_mode), 0o644)
            certs = base / 'usr/lib/sample/certs'
            self.assertTrue(certs.is_dir() and not certs.is_symlink() and not any(certs.iterdir()))
            self.assertEqual(os.readlink(base / 'usr/share/sample/relative'), 'data')
            self.assertEqual([p for p in dest.rglob('*') if p.is_symlink() and os.readlink(p).startswith('/')], [])
            self.assertEqual(toolroot.links_leaving(dest), [])

    def test_a_link_that_leaves_the_root_is_refused(self):
        # Any other absolute target, a target folder with content, and a relative link that
        # climbs out of the root: the fetch refuses and installs nothing.
        for case, (extra, says) in enumerate((
                ({'usr/lib/sample/elsewhere': Link('/opt/elsewhere/file')}, 'leaves the root and its section carries no such file'),
                ({'usr/lib/sample/dotdot': Link('/etc/../opt/elsewhere')}, 'leaves the root and its section carries no such file'),
                ({'usr/lib/sample/tree': Link('/usr/share/sample')}, 'names a folder with content'),
                ({'usr/lib/sample/up': Link('../../../../outside')}, 'a link leads out of the root'),
                ({'usr/lib/sample/hop': Link('../sample/hop')}, 'a link leads out of the root'))):
            with self.assertRaisesRegex(check.Refusal, says):
                self._pinned_fetch(f'refused-{case}', '', extra)
            self.assertFalse((self.root / f'local/toolroot-refused-{case}').exists(), extra)
        tree = self.root / 'tree'
        (tree / 'a').mkdir(parents=True)
        (tree / 'a/b').symlink_to('/etc')
        (tree / 'a/c').symlink_to('b/passwd')
        (tree / 'a/d').symlink_to('../a/e')
        self.assertEqual(toolroot.links_leaving(tree), ['a/b -> /etc', 'a/c -> b/passwd'])
        self.assertEqual(toolroot.resolve_inside(str(tree), 'a/c', True), ['etc', 'passwd'])
        self.assertIsNone(toolroot.resolve_inside(str(tree), 'a/c', False))

    def test_origin_of_a_pinned_link(self):
        # tools/toolroot-origin.py derives a pinned file's bytes from the debs again: the package
        # that carries the link, and the section's own file (or empty); other bytes, a row that
        # does not record them, or a copy of a target without its row: machine.
        dest, cache, digest = self._pinned_fetch('debian', '', self.PIN_EXTRA)
        origin = load('toolroot_origin', ROOT / 'tools/toolroot-origin.py')
        real = dest.resolve()
        tag = f'debian sample-data 2.0-1 all deb-sha256={digest}'

        def says(rel):
            return origin.origin(str(real / rel), real, cache, {})

        self.assertEqual(says('usr/lib/sample/sample.conf'), (True, (
            f'link-pin of /etc/sample/sample.conf, {tag}, content etc/sample/sample.conf of {tag}')))
        self.assertEqual(says('usr/share/sample/via'), (True, (
            f'link-pin of /usr/lib/sample/sample.conf, {tag}, content etc/sample/sample.conf of {tag}')))
        self.assertEqual(says('usr/lib/sample/masked.service'), (True, f'link-pin of /dev/null, {tag}, content empty'))
        manifest = (real / 'MANIFEST').read_text(encoding='ascii')
        conf = real / 'usr/lib/sample/sample.conf'
        conf.write_bytes(b'other\n')
        self.assertEqual(says('usr/lib/sample/sample.conf'),
                         (False, "machine | a pinned link's file that its MANIFEST row does not record with these bytes"))
        (real / 'MANIFEST').write_text(manifest.replace(sha(b'conf\n'), sha(b'other\n'), 1), encoding='ascii')
        self.assertEqual(says('usr/lib/sample/sample.conf'),
                         (False, 'machine | not the content the fetch gives for a link to /etc/sample/sample.conf'))
        (real / 'MANIFEST').write_text(''.join(line + '\n' for line in manifest.splitlines()
                                               if 'usr/lib/sample/sample.conf' not in line), encoding='ascii')
        conf.write_bytes(b'conf\n')
        ok, line = says('usr/lib/sample/sample.conf')
        self.assertFalse(ok, line)

    @unittest.skipUnless((REAL_ROOT_PATH / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root has no [host-run] python3.13 (run sh tools/fetch-toolroot.sh)')
    def test_origin_checks_the_bytecode_itself_not_only_its_record(self):
        # tools/toolroot-origin.py's bytecode check on a COPIED section: the magic, the flags, the
        # source hash, and the payload compiled again by the section's python3.13; a MANIFEST row
        # rewritten to match tampered bytes does not make them pass.
        section = self._python_section('o')
        rows = [line.split() for line in toolroot.compile_bytecode(section, ['libc6', 'python3.13'])]
        origin = load('toolroot_origin', ROOT / 'tools/toolroot-origin.py')
        pinned = lambda *_args: (True, 'debian stand-in 1 amd64 deb-sha256=' + '0' * 64)
        rel = 'usr/lib/python3/dist-packages/__pycache__/wayprobe.cpython-313.pyc'
        pyc = section / rel
        good = pyc.read_bytes()

        def check_with(data):
            pyc.write_bytes(data)
            want = sha(data)
            table = [[r[0], r[1], r[2], want if r[1] == rel else r[3]] for r in rows]
            with mock.patch.object(origin, 'origin', pinned):
                return origin.bytecode_origin(pyc, section, Path(rel), want, table, section.parent, None, {})

        self.assertEqual(check_with(good), (True, 'bytecode cpython-313 of usr/lib/python3/dist-packages/wayprobe.py, '
                                                  'debian stand-in 1 amd64 deb-sha256=' + '0' * 64))
        for data, says in ((b'\xde\xad\r\n' + good[4:], 'not CPython 3.13 bytecode'),
                           (good[:4] + (3).to_bytes(4, 'little') + good[8:], 'not unchecked-hash bytecode'),
                           (good[:16] + b'EVIL_TAMPERED_BYTECODE_PAYLOAD', 'does not compile to these bytes'),
                           (good[:-1] + bytes([good[-1] ^ 1]), 'does not compile to these bytes')):
            ok, line = check_with(data)
            self.assertFalse(ok, says)
            self.assertIn(says, line)
        pyc.write_bytes(good)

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


_STAND_IN_C = r'''
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_lines(const char *path, char **items, int count) {
    FILE *f = fopen(path, "w");
    if (!f) _exit(2);
    for (int i = 0; i < count; i++) fprintf(f, "%s\n", items[i] ? items[i] : "");
    fclose(f);
}

static void copy_file(const char *src, const char *dst) {
    int in = open(src, O_RDONLY);
    if (in < 0) return;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (out < 0) { close(in); return; }
    char buf[8192];
    ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        if (write(out, buf, (size_t)n) != n) break;
    }
    close(in);
    close(out);
    chmod(dst, 0755);
}

int main(int argc, char **argv) {
    const char *prog = argv[0];
    const char *slash = strrchr(prog, '/');
    const char *base_name = slash ? slash + 1 : prog;
    char dir[4096], root[4096], path[4096];
    if (slash) {
        size_t len = (size_t)(slash - prog);
        if (len >= sizeof(dir)) _exit(2);
        memcpy(dir, prog, len);
        dir[len] = '\0';
    } else {
        strcpy(dir, ".");
    }
    snprintf(root, sizeof(root), "%s/../..", dir);

    if (strcmp(base_name, "x86_64-linux-gnu-gcc-14") == 0) {
        snprintf(path, sizeof(path), "%s.path", prog);
        const char *p = getenv("PATH");
        FILE *f = fopen(path, "w");
        if (f) { fprintf(f, "%s\n", p ? p : ""); fclose(f); }
        snprintf(path, sizeof(path), "%s/argv", root);
        write_lines(path, argv + 1, argc - 1);
        snprintf(path, sizeof(path), "%s/env", root);
        char *ev[] = {
            getenv("LD_LIBRARY_PATH"), getenv("C_INCLUDE_PATH"), getenv("LIBRARY_PATH"),
            getenv("MAKE"), getenv("MAKEFLAGS"), getenv("LD_PRELOAD"),
            getenv("HOME"), getenv("TMPDIR"), getenv("SOURCE_DATE_EPOCH"), getenv("LC_ALL"),
        };
        write_lines(path, ev, 10);
        char sample[4096];
        snprintf(sample, sizeof(sample), "%s/sample-out", root);
        if (access(sample, R_OK) == 0) {
            const char *out = NULL;
            for (int i = 1; i < argc; i++) {
                if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) { out = argv[++i]; }
                else if (strncmp(argv[i], "-o", 2) == 0 && argv[i][2]) { out = argv[i] + 2; }
            }
            if (out) copy_file(sample, out);
        }
        return 0;
    }
    if (strcmp(base_name, "x86_64-linux-gnu-ar") == 0) {
        snprintf(path, sizeof(path), "%s/ar-call", root);
        FILE *f = fopen(path, "w");
        if (!f) _exit(2);
        for (int i = 1; i < argc; i++) fprintf(f, "%s%s", i > 1 ? " " : "", argv[i]);
        const char *ld = getenv("LD_LIBRARY_PATH");
        fprintf(f, "\n%s\n", ld ? ld : "");
        fclose(f);
        return 0;
    }
    if (strcmp(base_name, "rustc") == 0) {
        int is_kernel = strstr(prog, "/kernel-rust/") != NULL;
        if (is_kernel && argc > 1 && strcmp(argv[1], "--version") == 0) {
            printf("rustc 9.9.9 (stand-in)\n");
            return 0;
        }
        snprintf(path, sizeof(path), "%s/%s", root, is_kernel ? "rustc-argv" : "rust-argv");
        write_lines(path, argv + 1, argc - 1);
        snprintf(path, sizeof(path), "%s/%s", root, is_kernel ? "rustc-env" : "rust-env");
        if (is_kernel) {
            char *ev[] = { getenv("RUSTC"), getenv("CARGO_INCREMENTAL"), getenv("CARGO_HOME"),
                           getenv("RUSTUP_TOOLCHAIN") };
            write_lines(path, ev, 4);
        } else {
            char *ev[] = { getenv("RUSTUP_TOOLCHAIN"), getenv("WL_TOOLROOT"),
                           getenv("LD_LIBRARY_PATH"), getenv("RUSTC_BOOTSTRAP") };
            write_lines(path, ev, 4);
        }
        return 0;
    }
    if (strcmp(base_name, "cargo") == 0) {
        if (argc > 1 && strcmp(argv[1], "--version") == 0) {
            printf("cargo 9.9.9 (stand-in)\n");
            return 0;
        }
        if (argc > 1 && strcmp(argv[1], "metadata") == 0) {
            snprintf(path, sizeof(path), "%s/metadata.json", root);
            FILE *mf = fopen(path, "r");
            if (mf) {
                char buf[4096];
                size_t n;
                while ((n = fread(buf, 1, sizeof(buf), mf)) > 0) fwrite(buf, 1, n, stdout);
                fclose(mf);
            } else {
                printf("{\"packages\": [{\"name\": \"local\", \"source\": null, \"dependencies\": []}]}\n");
            }
            return 0;
        }
        snprintf(path, sizeof(path), "%s/cargo-argv", root);
        write_lines(path, argv + 1, argc - 1);
        snprintf(path, sizeof(path), "%s/cargo-env", root);
        char *ev[] = { getenv("RUSTC"), getenv("CARGO_INCREMENTAL"), getenv("CARGO_HOME"),
                       getenv("RUSTUP_TOOLCHAIN") };
        write_lines(path, ev, 4);
        snprintf(path, sizeof(path), "%s/cargo-home-state", root);
        const char *ch = getenv("CARGO_HOME");
        const char *state = "missing";
        if (ch && *ch) {
            DIR *d = opendir(ch);
            if (d) {
                state = "empty";
                struct dirent *de;
                while ((de = readdir(d)) != NULL) {
                    if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
                        state = "nonempty";
                        break;
                    }
                }
                closedir(d);
            }
        }
        char *st[] = { (char *)state };
        write_lines(path, st, 1);
        return 0;
    }
    return 0;
}
'''

_STAND_IN_BIN = None


def stand_in_binary():
    """Compile the tiny static C stand-in ELF once with the real Debian tool root's cc.
    Because it is a native static ELF inside the fake tool root, Landlock EXECUTE confinement
    stays active across every unit test with no escape hatch."""
    global _STAND_IN_BIN
    if _STAND_IN_BIN is not None and _STAND_IN_BIN.is_file():
        return _STAND_IN_BIN
    SCRATCH.mkdir(parents=True, exist_ok=True)
    cache = SCRATCH / f'stand-in-helper-{os.getpid()}'
    src = SCRATCH / f'stand-in-helper-{os.getpid()}.c'
    src.write_text(_STAND_IN_C, encoding='ascii')
    try:
        subprocess.run([str(ROOT / 'tools/toolroot-bin/cc'), '-static', '-O2', '-o', str(cache), str(src)],
                       check=True, timeout=120)
    finally:
        src.unlink(missing_ok=True)
    _STAND_IN_BIN = cache
    return cache


def owner_writable(tree):
    """A copied tree of the real root writable by its owner again: the shared root may be marked
    read-only, and cp -a / copytree keep its modes."""
    subprocess.run(['chmod', '-R', 'u+w', '--', str(tree)], check=True)


def _copy_entry(src, dst):
    """Copy a regular file or symlink without ever creating a hard link to the shared tool root."""
    if src.is_symlink():
        if dst.is_symlink() or dst.exists():
            dst.unlink()
        dst.symlink_to(os.readlink(src))
        return
    if not dst.exists():
        shutil.copy2(src, dst)


def _retargeted(data, rel, real, root):
    """A program of the real root (rewritten for its location, tools/toolroot-loader.py) re-targeted
    to <root>: its loader and the run path entries under the real root, as the fetcher writes them."""
    elf = hostloader.Elf(data, rel)
    rpath = [f'{root}{entry[len(real):]}' if entry.startswith(f'{real}/') else entry
             for entry in elf.path_list(hostloader.DT_RPATH)]
    return hostloader.relink_program(data, rel, f'{root}/{hostloader.LOADER}', ':'.join(rpath))


def _write_sealed(root, entries):
    """<root>/host-loader/SEALED for <root>'s own location: {rel: digest}, the loader included."""
    sealed = root / hostloader.SEALED
    if sealed.exists() or sealed.is_symlink():
        sealed.unlink()
    lines = [f'location {root}\n'] + [f'{digest} 0 {rel}\n' for rel, digest in sorted(entries.items())]
    sealed.write_text(''.join(lines), encoding='utf-8')


def attach_reader(root):
    """The real root's static busybox (od, sha256sum, realpath), copied: what toolroot_own_loader reads
    a program of the root with."""
    real = REAL_ROOT.resolve() / 'usr/bin/busybox'
    if real.is_file():
        (root / 'usr/bin').mkdir(parents=True, exist_ok=True)
        _copy_entry(real, root / 'usr/bin/busybox')


def adopt_root_programs(root, rels):
    """Programs of the real root in a made-up root, the way the fetcher would leave them there: its
    [host-loader] section copied in, each program re-targeted to <root>'s own loader, and a SEALED
    recording them for <root>'s location. Copies only."""
    real = REAL_ROOT.resolve()
    root = root.resolve()
    if not (root / 'host-loader').is_dir():
        shutil.copytree(real / 'host-loader', root / 'host-loader', symlinks=True)
        owner_writable(root / 'host-loader')
    entries = {}
    if (root / hostloader.SEALED).is_file():
        entries = {rel: new for rel, (new, _old) in hostloader.read_sealed(root)[1].items()}
    entries[hostloader.LOADER] = sha((root / hostloader.LOADER).read_bytes())
    for rel in rels:
        src, dst = real / rel, root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        data = _retargeted(src.read_bytes(), rel, str(real), str(root))
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        dst.write_bytes(data)
        dst.chmod(src.stat().st_mode & 0o7777)
        entries[rel] = sha(data)
    _write_sealed(root, entries)
    attach_reader(root)


def copy_of_real_root(dst):
    """A whole COPY of the real tool root at <dst> (never hard links), re-targeted to <dst>'s own
    location: every program SEALED records that names the real root's loader runs on <dst>'s."""
    real = REAL_ROOT.resolve()
    subprocess.run(['cp', '-a', '--', str(real), str(dst)], check=True)
    owner_writable(dst)
    dst = dst.resolve()
    _location, files = hostloader.read_sealed(dst)
    entries = {}
    for rel, (new, _old) in files.items():
        path = dst / rel
        data = path.read_bytes()
        if rel != hostloader.LOADER and data[:4] == b'\x7fELF' and \
                hostloader.Elf(data, rel).interp == f'{real}/{hostloader.LOADER}':
            mode = path.stat().st_mode & 0o7777
            data = _retargeted(data, rel, str(real), str(dst))
            path.unlink()
            path.write_bytes(data)
            path.chmod(mode)
            new = sha(data)
        entries[rel] = new
    _write_sealed(dst, entries)
    return dst


def attach_host_run_python(root):
    """Copy (never hard-link) the real Debian tool root's [host-run] Python 3.13 runtime subset
    into a synthetic test tool root so toolroot-bin wrappers run toolroot-args.py and
    toolroot-jail.py through host-run's own loader and python3.13, never host PATH python3."""
    src_hr = REAL_ROOT / 'host-run'
    dst_hr = root / 'host-run'
    if (dst_hr / 'usr/bin/python3.13').is_file() or not (src_hr / 'usr/bin/python3.13').is_file():
        return
    (dst_hr / 'usr/bin').mkdir(parents=True, exist_ok=True)
    (dst_hr / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_hr / 'MANIFEST', dst_hr / 'MANIFEST')
    _copy_entry(src_hr / 'usr/bin/python3.13', dst_hr / 'usr/bin/python3.13')
    for pat in ('ld-linux-x86-64.so.2', 'libc.so.6', 'libm.so.6',
                'libz.so.1*', 'libexpat.so.1*', 'libffi.so.8*',
                'libbz2.so.1*', 'liblzma.so.5*'):
        for lib in (src_hr / 'usr/lib/x86_64-linux-gnu').glob(pat):
            _copy_entry(lib, dst_hr / 'usr/lib/x86_64-linux-gnu' / lib.name)
    pylib_src = src_hr / 'usr/lib/python3.13'
    pylib_dst = dst_hr / 'usr/lib/python3.13'
    if not pylib_dst.exists():
        shutil.copytree(pylib_src, pylib_dst, symlinks=True)
        owner_writable(pylib_dst)


def stand_in_compiler(root, sample_out=None):
    """A native static ELF stand-in for the tool root's GCC in a made-up tool root: records
    the PATH it was started with, its arguments and allowlisted environment under full Landlock."""
    attach_host_run_python(root)
    attach_reader(root)
    helper = stand_in_binary()
    driver = root / 'usr/bin/x86_64-linux-gnu-gcc-14'
    driver.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(helper, driver)
    driver.chmod(0o755)
    if sample_out is not None:
        shutil.copy2(sample_out, root / 'sample-out')
    for tool in ('as', 'ld', 'readelf'):
        stand_in = root / f'usr/bin/x86_64-linux-gnu-{tool}'
        shutil.copy2(helper, stand_in)
        stand_in.chmod(0o755)
    return driver


def stand_in_readelf(root):
    """The made-up tool root's readelf: the REAL Debian tool root's native ELF binary, re-targeted to
    the made-up root's own loader (adopt_root_programs), and its tool-root shared libraries copied
    into the made-up root, so both
    toolroot_static_program and toolroot-jail.py's Landlock-confined post-link runpath check
    run it inside the made-up root without executing outside binaries."""
    real = REAL_ROOT.resolve()
    tool = root / 'usr/bin/x86_64-linux-gnu-readelf'
    tool.parent.mkdir(parents=True, exist_ok=True)
    lib_dst = root / 'usr/lib/x86_64-linux-gnu'
    lib_dst.mkdir(parents=True, exist_ok=True)
    if tool.exists() or tool.is_symlink():
        tool.unlink()
    adopt_root_programs(root, ['usr/bin/x86_64-linux-gnu-readelf'])
    for pat in ('libctf-nobfd.so.0*', 'libz.so.1*', 'libzstd.so.1*', 'libsframe.so.1*'):
        for lib in (real / 'usr/lib/x86_64-linux-gnu').glob(pat):
            _copy_entry(lib, lib_dst / lib.name)
    return tool


def minimal_jail_root(root):
    """Build a minimal synthetic tool root by copying only host-run's python3.13 subset and
    static stand-ins (never hard-linking any file of the shared tool root). Sufficient for
    every pre-exec toolroot-args.py and toolroot_python_prepare refusal test."""
    stand_in_compiler(root)
    stand_in_rustc(root)
    stand_in_kernel_rust(root)
    ar_bin = root / 'usr/bin/x86_64-linux-gnu-ar'
    shutil.copy2(stand_in_binary(), ar_bin)
    ar_bin.chmod(0o755)
    (root / 'MANIFEST').write_text('binutils-x86-64-linux-gnu 0 amd64 0\n', encoding='ascii')
    (root / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True, exist_ok=True)
    guest_lib = root / 'guest/usr/lib/x86_64-linux-gnu'
    guest_lib.mkdir(parents=True, exist_ok=True)
    for name in ('libc.so.6', 'ld-linux-x86-64.so.2'):
        (guest_lib / name).write_bytes(b'')
    (root / 'lib/x86_64-linux-gnu').mkdir(parents=True, exist_ok=True)
    (root / 'lib/x86_64-linux-gnu/libc.so.6').symlink_to('../../guest/usr/lib/x86_64-linux-gnu/libc.so.6')
    (root / 'lib64').mkdir(parents=True, exist_ok=True)
    (root / 'lib64/ld-linux-x86-64.so.2').symlink_to('../guest/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2')
    return root


STAND_IN_RECORDS = ('argv', 'env', 'ar-call', 'rust-argv', 'rust-env', 'rustc-argv', 'rustc-env',
                    'cargo-argv', 'cargo-env', 'cargo-home-state')


def records_outside(root, records):
    """The stand-ins write their records (argv, env, the PATH beside each program) into their
    made-up root; a rustc or cargo-kernel jail writes no file of its tool root (write_cover), so
    each record is a link from the root into <records>, a folder beside the checkout. Links only;
    a record a test removed (to see it written afresh) is linked again with its target removed."""
    records.mkdir(parents=True, exist_ok=True)
    tag = re.sub(r'[^A-Za-z0-9]', '-', str(root))[-40:]
    for base in (root, root / 'kernel-rust'):
        if not base.is_dir():
            continue
        names = list(STAND_IN_RECORDS)
        bindir = base / 'usr/bin'
        if bindir.is_dir():
            names += [f'usr/bin/{p.name}.path' for p in bindir.iterdir()
                      if p.is_file() and not p.is_symlink() and not p.name.endswith('.path')]
        for name in names:
            link = base / name
            if link.exists() or link.is_symlink():
                continue
            target = records / f'{tag}-{base.name}-{name.replace("/", "-")}'
            target.unlink(missing_ok=True)
            link.symlink_to(target)


RUST_WRAPPERS = ('rustc', 'rustc-kernel', 'cargo-kernel')


def own_sh(argv, env=None):
    """argv with a Rust wrapper of a checkout's tools/toolroot-bin (named by its path, perhaps after
    sh) started on the selected tool root's own busybox sh, as every caller starts it (toolroot_sh,
    decision 23: the wrappers refuse the machine's sh). The root as the wrapper selects it from
    WL_TOOLROOT; a root without busybox takes the real root's (the wrapper refuses it later, or
    first says what the root lacks). Any other argv unchanged."""
    argv = [str(a) for a in argv]
    pre = []
    if argv and argv[0] == 'prlimit' and '--' in argv:
        cut = argv.index('--') + 1
        pre, argv = argv[:cut], argv[cut:]
    i = 1 if argv and argv[0] in ('sh', '/bin/sh') else 0
    if len(argv) <= i:
        return pre + argv
    if '/' not in argv[i]:
        # A name: where the call's PATH finds it (a Rust wrapper there is started the same way).
        name = argv[i]
        if name not in RUST_WRAPPERS:
            return pre + argv
        found = shutil.which(name, path=(os.environ if env is None else env).get('PATH', os.defpath))
        if not found:
            return pre + argv
        argv = [*argv[:i], found, *argv[i + 1:]]
    w = Path(argv[i])
    if w.parent.name == 'kernel' and w.name == 'rustc':
        checkout = w.parent.parent.parent.parent
    elif w.name in RUST_WRAPPERS and w.parent.name == 'toolroot-bin':
        checkout = w.parent.parent.parent
    else:
        return pre + argv
    sel = (os.environ if env is None else env).get('WL_TOOLROOT') or 'local/toolroot-debian'
    root = Path(sel) if os.path.isabs(sel) else checkout / sel
    bb = root / 'usr/bin/busybox'
    if not bb.is_file():
        bb = REAL_ROOT / 'usr/bin/busybox'
    return [*pre, str(bb), 'sh', str(w), *argv[i + 1:]]


def run_rust(argv, **kwargs):
    """subprocess.run with a Rust wrapper started as every caller starts it (own_sh)."""
    return subprocess.run(own_sh(argv, kwargs.get('env')), **kwargs)


RUST_WRAPPER_NAME = r'(?:kernel/)?(?:rustc-kernel|cargo-kernel|rustc)'
_NAMED_BY_PATH = re.compile(r'toolroot-bin/' + RUST_WRAPPER_NAME + r'(?![\w-])')
_NAMED_BY_LITERAL = re.compile(r"""['"](?:[^'"\n]*/)?""" + RUST_WRAPPER_NAME + r"""['"]""")
_NAMED_BY_SHELL_VAR = re.compile(r'(?:\$\{?[A-Za-z_]\w*\}?|\))/' + RUST_WRAPPER_NAME + r'(?![\w-])')
_NEAR_TOOLROOT_BIN = re.compile(r'toolroot-bin|toolroot_bin|TOOLROOT_BIN')
RUST_WRAPPER_CALLERS = 'tests/way-tools/rust-wrapper-callers.tsv'
# toolroot_sh: the file's naming lines whose statement starts the wrapper through toolroot_sh.
# The other kinds hold a file's remaining naming lines (one row each way at most).
RUST_WRAPPER_KINDS = ('toolroot_sh', 'stored', 'wrapper', 'mention', 'self')
_STARTS_BY_TOOLROOT_SH = re.compile(r'\btoolroot_sh(?:_exec)?\b')


def rust_wrapper_naming_numbers(text):
    """The numbers (from 1) of the lines, not a '#' comment, that name a Rust wrapper of
    tools/toolroot-bin (rustc, rustc-kernel, cargo-kernel, kernel/rustc): by its path; or, in a
    file that names toolroot-bin at all, by a quoted literal ('rustc', "kernel/rustc",
    f'{bin}/rustc') or a variable's folder ($here/rustc, ${d}/rustc, $(BIN)/rustc). Fail closed: a
    stored or joined path names it too. A scan limit, not a guard: a name assembled from pieces
    ('toolroot' + '-bin') is not seen; the wrappers' own shell check refuses any start on the
    machine's sh at run time whatever the caller wrote."""
    near = bool(_NEAR_TOOLROOT_BIN.search(text))
    return [n for n, ln in enumerate(text.splitlines(), 1) if not ln.lstrip().startswith('#')
            and (_NAMED_BY_PATH.search(ln)
                 or (near and (_NAMED_BY_LITERAL.search(ln) or _NAMED_BY_SHELL_VAR.search(ln))))]


def rust_wrapper_naming_lines(text):
    lines = text.splitlines()
    return [lines[n - 1] for n in rust_wrapper_naming_numbers(text)]


def _shell_code(line):
    """A shell or make line without its comment: from an unquoted '#' at a word's start."""
    quote, prev = None, ' '
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
            elif ch == '\\' and quote == '"':
                pass
        elif ch in ('"', "'"):
            quote = ch
        elif ch == '#' and (prev.isspace() or prev in ';&|('):
            return line[:i]
        prev = ch
    return line


def _code_and_statements(rel, text):
    """Per line (from 1): its code without comments (Python: no comment, no docstring; shell and
    make: nothing after an unquoted '#'), and the (first, last) lines of the statement it is in
    (Python: the smallest statement holding it; others: the line with its '\\' continuations)."""
    lines = text.splitlines()
    code = {n: ln for n, ln in enumerate(lines, 1)}
    span = {n: (n, n) for n in code}
    if rel.endswith('.py'):
        try:
            tree = ast.parse(text)
            toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (SyntaxError, tokenize.TokenError):
            return code, span
        cut = {}
        for tok in toks:
            if tok.type == tokenize.COMMENT:
                cut[tok.start[0]] = min(cut.get(tok.start[0], 10 ** 9), tok.start[1])
        for n, col in cut.items():
            code[n] = code[n][:col]
        for node in ast.walk(tree):
            body = getattr(node, 'body', None)
            if isinstance(body, list) and body and isinstance(body[0], ast.Expr) and \
                    isinstance(getattr(body[0], 'value', None), ast.Constant) and isinstance(body[0].value.value, str):
                for n in range(body[0].lineno, body[0].end_lineno + 1):
                    code[n] = ''
        stmts = sorted((s for s in ast.walk(tree) if isinstance(s, ast.stmt)),
                       key=lambda s: s.end_lineno - s.lineno)
        for n in code:
            for s in stmts:
                if s.lineno <= n <= s.end_lineno and not any(isinstance(c, ast.stmt) and c.lineno <= n <= c.end_lineno
                                                             for c in ast.iter_child_nodes(s)):
                    span[n] = (s.lineno, s.end_lineno)
                    break
        return code, span
    code = {n: _shell_code(ln) for n, ln in code.items()}
    first = 1
    for n in range(1, len(lines) + 1):
        if n > 1 and not lines[n - 2].rstrip().endswith('\\'):
            first = n
        span[n] = (first, n)
    last = len(lines)
    for n in range(len(lines), 0, -1):
        if not lines[n - 1].rstrip().endswith('\\'):
            last = n
        span[n] = (span[n][0], last)
    return code, span


def rust_wrapper_split(rel, text):
    """(started, other): a file's naming lines whose statement starts the wrapper through
    toolroot_sh or toolroot_sh_exec, in its code (not a comment, not a docstring), and the rest."""
    numbers = rust_wrapper_naming_numbers(text)
    if not numbers:
        return 0, 0
    code, span = _code_and_statements(rel, text)
    started = 0
    for n in numbers:
        first, last = span.get(n, (n, n))
        if any(_STARTS_BY_TOOLROOT_SH.search(code.get(k, '')) for k in range(first, last + 1)):
            started += 1
    return started, len(numbers) - started


def judge_rust_wrapper_callers(texts, rows):
    """The ledger's verdict on <texts> {tracked file: text} and <rows> (file, lines, kind, reason).
    Fail closed: a file's naming lines whose statement starts the wrapper through toolroot_sh (in
    code) are its toolroot_sh row's count; the rest are its one other row's (stored, wrapper,
    mention, self). A file not listed, a count not so, an unknown kind, a second row of the same
    side, a stale row, a toolroot_sh row with no such start: each a problem."""
    problems, sh_rows, other_rows = [], {}, {}
    for path, lines, kind, reason in rows:
        if kind not in RUST_WRAPPER_KINDS:
            problems.append(f'{path}: kind {kind!r} is not one of {RUST_WRAPPER_KINDS}')
            continue
        if not reason.strip():
            problems.append(f'{path}: no reason')
        side = sh_rows if kind == 'toolroot_sh' else other_rows
        if path in side:
            problems.append(f'{path}: listed twice as {"toolroot_sh" if side is sh_rows else "not toolroot_sh"}')
        side[path] = (lines, kind)
        if kind == 'wrapper' and not path.startswith('tools/toolroot-bin/'):
            problems.append(f'{path}: kind wrapper, but not in tools/toolroot-bin')
        if kind == 'self' and path != 'tests/way-tools/toolroot_test.py':
            problems.append(f'{path}: kind self is this test file alone')
    seen = set()
    for path, text in sorted(texts.items()):
        started, rest = rust_wrapper_split(path, text)
        if not started and not rest:
            continue
        seen.add(path)
        if path in sh_rows:
            if not started:
                problems.append(f'{path}: listed toolroot_sh, but no line naming a wrapper is started by '
                                'toolroot_sh in code')
            elif sh_rows[path][0] != started:
                problems.append(f'{path}: {started} naming line(s) started by toolroot_sh, listed with {sh_rows[path][0]}')
            other = rest
        else:
            other = started + rest
        if other and path not in other_rows:
            problems.append(f'{path}: names a Rust wrapper on {other} line(s) not started by toolroot_sh in code, '
                            f'and is not in {RUST_WRAPPER_CALLERS} for them')
        elif path in other_rows and other_rows[path][0] != other:
            problems.append(f'{path}: {other} other naming line(s), listed with {other_rows[path][0]}')
    for path in sorted((set(sh_rows) | set(other_rows)) - seen):
        problems.append(f'{path}: listed in {RUST_WRAPPER_CALLERS} but names no Rust wrapper')
    return problems


def read_rust_wrapper_callers(text):
    rows = []
    for ln in text.splitlines():
        if not ln.strip() or ln.startswith('#'):
            continue
        parts = ln.split('\t')
        if len(parts) != 4 or not parts[1].isdigit():
            rows.append((ln, -1, 'malformed', ''))
            continue
        rows.append((parts[0], int(parts[1]), parts[2], parts[3]))
    return rows


def tracked_texts(root):
    files = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'], check=True,
                           stdout=subprocess.PIPE).stdout.decode().split('\0')
    out = {}
    for rel in files:
        path = root / rel
        if not rel or not path.is_file() or path.is_symlink():
            continue
        try:
            out[rel] = path.read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            continue
    return out


def stand_in_rustc(root):
    """A native static ELF stand-in for the tool root's rustc and its standard library."""
    attach_host_run_python(root)
    attach_reader(root)
    driver = root / 'usr/bin/rustc'
    driver.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(stand_in_binary(), driver)
    driver.chmod(0o755)
    std = root / 'usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-0000.rlib'
    std.parent.mkdir(parents=True, exist_ok=True)
    std.write_bytes(b'')
    return driver


def stand_in_kernel_rust(root):
    """Native static ELF stand-ins for the tool root's kernel Rust compiler and cargo."""
    attach_host_run_python(root)
    attach_reader(root)
    helper = stand_in_binary()
    base = root / 'kernel-rust/usr'
    (base / 'bin').mkdir(parents=True, exist_ok=True)
    for name in ('rustc', 'cargo'):
        tool = base / 'bin' / name
        shutil.copy2(helper, tool)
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
        stand_in_compiler(cls.debian, sample_out=cls.static)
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

    def place_busybox(self):
        # A static BusyBox in the root: the real root's own (copied), which is also what
        # toolroot_own_loader reads the root's programs with.
        attach_reader(self.debian)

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
        self.place_busybox()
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
        self.place_busybox()
        chosen = Path(self.tmp.name) / 'chosen-busybox'
        shutil.copy2(self.static, chosen)
        result = self.pack({'WL_BUSYBOX': str(chosen), 'WL_TOOLROOT': 'local/toolroot-debian'})
        self.assertEqual(self.used(result), chosen)

    def test_debian_root_busybox_is_taken(self):
        self.place_busybox()
        for selected in ('local/toolroot-debian', str(self.debian), str(self.debian) + '/'):
            result = self.pack({'WL_TOOLROOT': selected})
            self.assertEqual(self.used(result), self.debian / 'usr/bin/busybox', selected)
            driver = self.debian / 'usr/bin/x86_64-linux-gnu-gcc-14'
            self.assertIn(f'mk-initramfs: cc {driver} sha256 {sha(driver.read_bytes())}',
                          result.stdout, selected)

    def test_debian_root_without_compiler_fails(self):
        self.place_busybox()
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
        self.place_busybox()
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
        self.place_busybox()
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
        self.place_busybox()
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
        cls.records = Path(cls.tmp.name) / 'records'

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_cc(self, name, args, extra_env):
        for made_up in (self.debian, self.no_std):
            records_outside(made_up, self.records)
        env = {k: v for k, v in os.environ.items()
               if k not in ('WL_TOOLROOT', 'C_INCLUDE_PATH', 'LIBRARY_PATH', 'LD_LIBRARY_PATH',
                            'RUSTUP_TOOLCHAIN', 'CARGO_HOME')}
        env['PATH'] = f"{self.wrapper_dir}:{env.get('PATH', os.defpath)}"
        env.update({k: v for k, v in extra_env.items() if k != '_cwd'})
        argv = own_sh([self.wrapper_dir / name, *args], env) if name in RUST_WRAPPERS else [name] + args
        return subprocess.run(argv, env=env, text=True, cwd=extra_env.get('_cwd', self.tmp.name),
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
        env_lines = (self.debian / 'env').read_text().splitlines()
        ldlib, cinc, lib = env_lines[:3]
        self.assertTrue(ldlib.startswith(f'{self.debian}/usr/lib/x86_64-linux-gnu'))
        # Environment allowlist: C_INCLUDE_PATH and LIBRARY_PATH never reach the root compiler.
        self.assertEqual(cinc, '')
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
            # --shared is GCC's other spelling of -shared (libbpf's Makefile links libbpf.so with
            # it): taken exactly as -shared, and handed on as written.
            for args in (['-o', 'dyn-a'], ['-odyn-b'], ['-shared', '-fPIC', '-o', 'dyn.so'],
                         ['--shared', '-fPIC', '-o', 'dyn2.so'], []):
                argv_file = self.debian / 'argv'
                if argv_file.exists():
                    argv_file.unlink()
                result = self.run_cc('cc', args + [str(source)], {'WL_TOOLROOT': 'local/toolroot-debian'})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, '', args)
                argv = argv_file.read_text().splitlines()
                self.assertEqual(argv[:2], [f'--sysroot={self.debian}', f'-B{self.debian}/usr/bin/'])
                self.assertEqual(argv[-1], f'-Wl,-rpath-link,{self.debian}/guest/usr/lib/x86_64-linux-gnu')
                for word in ('-shared', '--shared'):
                    self.assertEqual(argv.count(word), args.count(word), (word, args))
            # Only that one word: near spellings stay refused, and nothing runs.
            for word in ('--share', '--shared-libgcc', '--shared=1', '---shared', '--Shared'):
                argv_file = self.debian / 'argv'
                if argv_file.exists():
                    argv_file.unlink()
                result = self.run_cc('cc', [word, '-fPIC', '-o', 'dyn3.so', str(source)],
                                     {'WL_TOOLROOT': 'local/toolroot-debian'})
                self.assertNotEqual(result.returncode, 0, word)
                self.assertIn('refused', result.stderr, word)
                self.assertFalse(argv_file.exists(), word)
            # The same link with no selection is still made by the tool-root compiler.
            result = self.run_cc('cc', ['-o', 'dyn-default', str(source)], {})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, '')
            self.assertEqual((self.debian / 'argv').read_text().splitlines()[:2],
                             [f'--sysroot={self.debian}', f'-B{self.debian}/usr/bin/'])
            # No host tool link (decision 22): WL_HOST_LINK set, or a sanitizer whose runtime the
            # tool root lacks, is refused with one line and status 1; the "machine's" compiler
            # here is a stand-in first on PATH after the wrappers (it marks any use of it), and
            # it never runs; nor does the tool root's compiler.
            fake_machine = Path(self.tmp.name) / 'machine-bin'
            fake_machine.mkdir(exist_ok=True)
            marker = Path(self.tmp.name) / 'machine-cc-used'
            for tool in ('cc', 'gcc', 'x86_64-linux-gnu-gcc', 'ld', 'as', 'collect2'):
                (fake_machine / tool).write_text(f'#!/bin/sh\necho {tool} >> {marker}\n', encoding='ascii')
                (fake_machine / tool).chmod(0o755)
            host_link = ("toolroot-bin/{name}: refused: WL_HOST_LINK is set, and it is no longer honoured: "
                         "no link goes to the machine's compiler (docs/DECISIONS.md, decision 22); unset it\n")
            no_asan = ("toolroot-bin/{name}: refused: -fsanitize=address: the sanitizer address needs its runtime "
                       "libasan.so.8 (libasan8), which the tool root {root} does not carry (run sh "
                       "tools/fetch-toolroot.sh), and the machine's compiler is not used for it (decision 22)\n")
            no_ubsan = ("toolroot-bin/{name}: refused: -fsanitize=bounds: the sanitizer bounds needs its runtime "
                        "libubsan.so.1 (libubsan1), which the tool root {root} does not carry (run sh "
                        "tools/fetch-toolroot.sh), and the machine's compiler is not used for it (decision 22)\n")
            for name in ('cc', 'gcc', 'x86_64-linux-gnu-gcc'):
                for args, extra, line in (
                        (['-o', 'host-a'], {'WL_HOST_LINK': '1'}, host_link),
                        (['-c', '-o', 'host-c.o'], {'WL_HOST_LINK': '1'}, host_link),
                        (['-o', 'host-y'], {'WL_HOST_LINK': 'yes'}, host_link),
                        (['-o', 'host-0'], {'WL_HOST_LINK': '0'}, host_link),
                        (['--way-resolve'], {'WL_HOST_LINK': '1'}, host_link),
                        (['-fsanitize=address', '-o', 'host-b'], {}, no_asan),
                        (['-fsanitize=bounds', '-o', 'host-u'], {}, no_ubsan)):
                    argv_file = self.debian / 'argv'
                    if argv_file.exists():
                        argv_file.unlink()
                    if marker.exists():
                        marker.unlink()
                    env = {'PATH': f'{self.wrapper_dir}:{fake_machine}:{os.defpath}'}
                    env.update(extra)
                    result = self.run_cc(name, args + [str(source)], env)
                    self.assertEqual(result.returncode, 1, (name, args, result.stderr))
                    self.assertEqual(result.stderr, line.format(name=name, root=self.debian.resolve()),
                                     (name, args))
                    self.assertEqual(result.stdout, '', (name, args))
                    self.assertFalse(argv_file.exists(), (name, args))
                    self.assertFalse(marker.exists(), (name, args))
            # An empty WL_HOST_LINK is unset: the link is the tool root's, as above.
            result = self.run_cc('cc', ['-o', 'host-empty', str(source)],
                                 {'WL_HOST_LINK': '', 'PATH': f'{self.wrapper_dir}:{fake_machine}:{os.defpath}'})
            self.assertEqual((result.returncode, result.stderr), (0, ''))
            self.assertTrue((self.debian / 'argv').exists())
            self.assertFalse(marker.exists())
            # With the sanitizer runtimes in the tool root, an address/undefined sanitizer link (and
            # one of undefined's named checks) is the tool root's; a sanitizer whose runtime it
            # lacks is refused, naming the sanitizer and its runtime, and nothing else runs.
            lib = self.debian / 'usr/lib/x86_64-linux-gnu'
            lib.mkdir(parents=True, exist_ok=True)
            for runtime in ('libasan.so.8', 'libubsan.so.1'):
                (lib / runtime).write_bytes(b'')
            try:
                for flags in (['-fsanitize=address,undefined'], ['-fsanitize=address', '-fsanitize=undefined'],
                              ['-fsanitize=bounds,shift']):
                    argv_file = self.debian / 'argv'
                    if argv_file.exists():
                        argv_file.unlink()
                    result = self.run_cc('cc', flags + ['-o', 'san-a', str(source)],
                                         {'WL_TOOLROOT': 'local/toolroot-debian'})
                    self.assertEqual((result.returncode, result.stderr), (0, ''), flags)
                    self.assertTrue(argv_file.exists(), flags)
                    argv_file.unlink()
                refused = ("toolroot-bin/cc: refused: {flag}: the sanitizer {san} needs its runtime {rt} ({pkg}), "
                           "which tools/toolroot-packages.list does not fetch into the tool root, and the "
                           "machine's compiler is not used for it (decision 22)\n")
                other = ("toolroot-bin/cc: refused: {flag}: the tool root {root} carries no runtime for the "
                         "sanitizer {san}, and the machine's compiler is not used for it (decision 22)\n")
                for flag, line in (
                        ('-fsanitize=thread', refused.format(flag='-fsanitize=thread', san='thread',
                                                             rt='libtsan.so.2', pkg='libtsan2')),
                        ('-fsanitize=leak', refused.format(flag='-fsanitize=leak', san='leak',
                                                           rt='liblsan.so.0', pkg='liblsan0')),
                        ('-fsanitize=hwaddress', refused.format(flag='-fsanitize=hwaddress', san='hwaddress',
                                                                rt='libhwasan.so.0', pkg='libhwasan0')),
                        ('-fsanitize=address,thread', refused.format(flag='-fsanitize=address,thread', san='thread',
                                                                     rt='libtsan.so.2', pkg='libtsan2')),
                        ('-fsanitize=thread,address', refused.format(flag='-fsanitize=thread,address', san='thread',
                                                                     rt='libtsan.so.2', pkg='libtsan2')),
                        ('-fsanitize=memory', other.format(flag='-fsanitize=memory', san='memory',
                                                           root=self.debian.resolve())),
                        ('-fsanitize=kernel-address', other.format(flag='-fsanitize=kernel-address',
                                                                   san='kernel-address', root=self.debian.resolve()))):
                    if marker.exists():
                        marker.unlink()
                    result = self.run_cc('cc', [flag, '-o', 'san-t', str(source)],
                                         {'WL_TOOLROOT': 'local/toolroot-debian',
                                          'PATH': f'{self.wrapper_dir}:{fake_machine}:{os.defpath}'})
                    self.assertEqual((result.returncode, result.stderr), (1, line), flag)
                    self.assertFalse(argv_file.exists(), flag)
                    self.assertFalse(marker.exists(), flag)
            finally:
                for runtime in ('libasan.so.8', 'libubsan.so.1'):
                    (lib / runtime).unlink()
            # A runtime entry inside the root that is not a regular file (a folder of that name)
            # is refused, never sent to the machine's compiler.
            (lib / 'libasan.so.8').mkdir()
            try:
                if marker.exists():
                    marker.unlink()
                result = self.run_cc('cc', ['-fsanitize=address', '-o', 'san-dir', str(source)],
                                     {'PATH': f'{self.wrapper_dir}:{fake_machine}:{os.defpath}'})
                self.assertEqual((result.returncode, result.stderr),
                                 (1, "toolroot-bin/cc: the selected tool root's libasan.so.8 "
                                     f"({(lib / 'libasan.so.8').resolve()}) is not a regular file: refused\n"))
                self.assertFalse(marker.exists())
            finally:
                (lib / 'libasan.so.8').rmdir()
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
        self.refused([f'@{atfile}', '-c', str(source)], 'response files (@file) are refused')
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
        (self.repo / 'tools/guest').mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / 'tools/guest/handover.c', self.repo / 'tools/guest/handover.c')
        result = self.run_cc('cc', ['-I', str(self.repo / 'tools/guest'), f'-I{self.tmp.name}/inc', '-static',
                                    '-o', 'ok', str(self.repo / 'tools/guest/handover.c')],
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
                           ([f'@{atfile}'] + link, 'response files (@file) are refused'),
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
                           ([f'-Wl,--plugin={outside}/p.so'] + link, f'-Wl --plugin={outside}/p.so: a linker plugin'),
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
        # Pass-through allowlist: linker plugins are refused even inside the tool root;
        # --dynamic-linker accepts only paths inside the tool root or the /way/ test prefix,
        # refusing relative names and arbitrary paths outside those prefixes.
        for args in ([f'-Wl,-plugin,{self.debian}/usr/lib/p.so'],
                     ['-Xlinker', '-plugin', '-Xlinker', f'{self.debian}/usr/lib/p.so'],
                     [f'-Wl,--dynamic-linker={outside}/ld.so'],
                     ['-Wl,--dynamic-linker=ldrel.so'],
                     ['-Wl,--dynamic-linker=./ldrel2.so'],
                     ['-Wl,--dynamic-linker=/tmp/nonexistent/ld.so']):
            rule = subprocess.run([sys.executable, '-B', '-I', str(ROOT / 'tools/toolroot-bin/toolroot-args.py'),
                                   str(self.debian.resolve())] + args + ['x.o'], text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(rule.returncode, 1, (args, rule.stderr))
        for dyn in ('/way/ld-other.so.1', f'{self.debian}/guest/lib64/ld-linux-x86-64.so.2'):
            rule = subprocess.run([sys.executable, '-B', '-I', str(ROOT / 'tools/toolroot-bin/toolroot-args.py'),
                                   str(self.debian.resolve()), f'-Wl,--dynamic-linker={dyn}', 'x.o'],
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(rule.returncode, 0, (dyn, rule.stderr))

    def test_search_variables_are_filtered_by_physical_path(self):
        # Environment allowlist: non-allowlisted search/control variables never reach the compiler,
        # while allowlisted build variables (HOME, TMPDIR, SOURCE_DATE_EPOCH, LC_ALL) do.
        source = Path(self.tmp.name) / 'var.c'
        source.write_text('int main(void) { return 0; }\n', encoding='ascii')
        result = self.run_cc('cc', ['-static', '-o', 'v', str(source)],
                             {'WL_TOOLROOT': 'local/toolroot-debian',
                              'C_INCLUDE_PATH': f'/usr/include:{self.debian}/usr/include',
                              'CPATH': '/usr/include',
                              'LIBRARY_PATH': f'{self.tmp.name}:/usr/lib/x86_64-linux-gnu',
                              'MAKE': '/usr/bin/make',
                              'MAKEFLAGS': '-j4',
                              'SOURCE_DATE_EPOCH': '1700000000',
                              'LC_ALL': 'C'})
        self.assertEqual(result.returncode, 0, result.stderr)
        ldlib, cinc, lib, mk, mkf, preload, home, tmpdir, sde, lcall = (self.debian / 'env').read_text().splitlines()
        self.assertTrue(ldlib.startswith(f'{self.debian}/usr/lib/x86_64-linux-gnu'))
        self.assertEqual((cinc, lib, mk, mkf, preload), ('', '', '', '', ''))
        self.assertEqual((sde, lcall), ('1700000000', 'C'))
        self.assertTrue(home)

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
        # A linker @file is refused upfront before linking; and even with toolroot-args.py
        # disabled, the post-link readelf check catches a forbidden run path and removes the output.
        rsp = Path(self.tmp.name) / 'linker.rsp'
        rsp.write_text(f'-rpath\n{guest_lib}\n', encoding='ascii')
        result, out, _dynamic = link('rp-after', [f'-Wl,@{rsp}'])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('response files (@) are refused', result.stderr)
        self.assertFalse(out.exists())
        staged = Path(self.tmp.name) / 'rp-staged'
        install_toolroot_cc(staged)
        (staged / 'local').mkdir(exist_ok=True)
        (staged / 'local/toolroot-debian').symlink_to(root)
        (staged / 'tools/toolroot-bin/toolroot-args.py').write_text('import sys\nsys.exit(0)\n', encoding='ascii')
        out_post = Path(self.tmp.name) / 'rp-post-check'
        post = subprocess.run(['prlimit', '--core=1:1', '--', str(staged / 'tools/toolroot-bin/cc'),
                               '-o', str(out_post), str(source), f'-Wl,@{rsp}'],
                              env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertNotEqual(post.returncode, 0)
        self.assertIn(f"names the run path '{guest_lib}'", post.stderr)
        self.assertFalse(out_post.exists())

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
        shutil.copy2(stand_in_binary(), program)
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
                                'main', '-C', f"linker={shim_path(self.wrapper_dir, self.debian, 'cc')}"])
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
                           ([f'@{listing}'], 'refused: @'),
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
                           (['-C', 'link-args=-Wl,--as-needed -fuse-ld=mold'],
                            'refused: -fuse-ld=mold: the wrapper sets the only linker'),
                           (['--codegen=link-arg=--ld-path=/usr/bin/ld.lld'], 'refused: --ld-path=/usr/bin/ld.lld'),
                           (['-C', f'link-arg=-B{self.tmp.name}/'], f'refused: -B {self.tmp.name}/: a program prefix'),
                           (['-C', f'link-args=-Wl,-plugin,{self.tmp.name}/p.so'], 'refused: -Wl -plugin'),
                           (['-C', 'linker-flavor=ld.lld'], 'refused: -C linker-flavor=ld.lld: the wrapper links through its cc'),
                           (['-C', 'linker-features=+lld'], 'refused: -C linker-features=+lld: the wrapper links through its cc'),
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
        # A shared link, in either of GCC's spellings, passes; a longer word does not.
        for word in ('-shared', '--shared'):
            result = self.run_cc('rustc', ['-C', f'link-arg={word}', 'main.rs', '-o', 'main'], root)
            self.assertEqual(result.returncode, 0, (word, result.stderr))
        result = self.run_cc('rustc', ['-C', 'link-arg=--shared-libgcc', 'main.rs', '-o', 'main'], root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('refused', result.stderr)
        # The one -C linker= accepted is the wrapper's own cc (cargo-kernel names it as cargo's
        # target linker for clippy's driver); a cc named so elsewhere, or an empty one, is not.
        own = self.wrapper_dir / 'cc'
        result = self.run_cc('rustc', ['-C', f'linker={own}', 'main.rs', '-o', 'main'], root)
        self.assertEqual(result.returncode, 0, result.stderr)
        # The caller's is passed on; the jail's own (cc on the root's sh, the shim) comes last.
        lines = argv_file.read_text().splitlines()
        self.assertEqual(lines[-2:], ['-C', f"linker={shim_path(self.wrapper_dir, self.debian, 'cc')}"])
        self.assertIn(f'linker={own}', lines[:-2])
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
            if argv_file.exists() or argv_file.is_symlink():
                argv_file.unlink()
            records_outside(self.debian, self.records)
            result = run_rust([str(self.wrapper_dir / 'rustc'), '--version'], env=dict(env, PATH=path),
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
        result = run_rust(['rustc', '--way-resolve'], env=dict(env, PATH=path), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(self.rustc))
        # A name already running stops; another name is a call (rustc runs cc as its linker).
        for name, active, refused in (('rustc', 'rustc', True), ('rustc', 'cc', False),
                                      ('cc', 'rustc', False), ('cc', 'rustc:cc', True)):
            result = run_rust([name, '--way-resolve'], text=True, timeout=60, check=False,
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
        # cargo-kernel's RUSTC is kernel/rustc on the tool root's own sh (the jail's shim).
        self.assertEqual(rustc, shim_path(self.wrapper_dir, self.debian, 'kernel/rustc'))
        self.assertEqual((incremental, toolchain), ('0', ''))
        self.assertTrue(home.startswith(f'{self.repo}/local/tmp/cargo-kernel/home.'), home)
        self.assertEqual((self.debian / 'kernel-rust/cargo-home-state').read_text().strip(), 'empty')
        self.assertFalse(Path(home).exists(), f'cargo-kernel leaked {home}')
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
            shutil.copy2(stand_in_binary(), kbin / tool)
            (kbin / tool).chmod(0o755)
        try:
            result = self.run_cc('cargo-kernel', ['clippy', '--offline'], root)
            self.assertEqual(result.returncode, 0, result.stderr)
        finally:
            for tool in ('cargo-clippy', 'clippy-driver'):
                (kbin / tool).unlink()
        # kernel/rustc is rustc-kernel under the file name clippy's driver knows.
        result = run_rust([str(self.wrapper_dir / 'kernel/rustc'), '--way-resolve'], text=True,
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
        result = run_rust(['prlimit', '--core=1:1', '--', 'sh', str(ROOT / 'tools/toolroot-bin/cargo-kernel'),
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
            shutil.copy2(stand_in_binary(), kbin / tool)
            (kbin / tool).chmod(0o755)
        records_outside(self.debian, self.records)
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
            result = run_rust([name, '--way-resolve'], env=env, text=True, stdout=subprocess.PIPE,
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
        # with Debian's loader path.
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
        # No host tool link (decision 22): WL_HOST_LINK=1 is refused, one line, status 1, and the
        # next cc on PATH (a stand-in that would write a program of another toolchain) never runs.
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
                                text=True, stderr=subprocess.PIPE, timeout=120, check=False)
        self.assertEqual(linked.returncode, 1, linked.stderr)
        self.assertEqual(linked.stderr, "toolroot-bin/cc: refused: WL_HOST_LINK is set, and it is no longer "
                         "honoured: no link goes to the machine's compiler (docs/DECISIONS.md, decision 22); "
                         "unset it\n")
        self.assertFalse(dyn.exists())
        # tools/helper-origin.sh still tells a program of another toolchain apart.
        result = subprocess.run(['sh', str(ROOT / 'tools/helper-origin.sh'), str(sample)], text=True,
                                stdout=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f'{sample}: machine | ', result.stdout)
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
        run_rust(['prlimit', '--core=1:1', '--', 'rustc', '--edition=2021', '-D', 'warnings',
                        '-C', 'target-feature=+crt-static', str(source), '-o', str(out)],
                       env=env, check=True, timeout=300)
        self.assertEqual(subprocess.check_output(['prlimit', '--core=1:1', '--', str(out)],
                                                 text=True), 'hello\n')
        self.assertEqual(link_kind(out), 'static-pie')
        # Its standard library is the tool root's.
        sysroot = run_rust(['rustc', '--print', 'sysroot'], env=env, text=True, check=True,
                           stdout=subprocess.PIPE).stdout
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
        result = run_rust(['sh', str(ROOT / 'tools/helper-origin.sh'), str(out)], text=True,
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
            result = run_rust(['sh', str(ROOT / 'tools/toolroot-bin/cargo-kernel'), 'clippy', '--offline',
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
        return subprocess.run(own_sh(['sh'] + argv, self.env), env=self.env, cwd=self.work, text=True, stdout=subprocess.PIPE,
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
            self.assertTrue('the wrapper sets the only linker' in result.stderr or
                            'response files (@file) are refused' in result.stderr or
                            'not on the allowlist' in result.stderr or
                            "cannot find 'ld'" in result.stderr,
                            (argv, result.stderr[-400:]))
            self.assertFalse((self.work / out).exists(), argv)
            self.assertEqual(self.used(), '', (argv, 'a stand-in ran'))
        self.normal_builds(ROOT / 'tools/toolroot-bin')

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file(),
                         'the Debian tool root has no C or Rust compiler (run sh tools/fetch-toolroot.sh)')
    def test_confined_path_holds_without_the_rule(self):
        # The same wrappers with an argument rule that accepts everything: each spelling reaches
        # GCC and collect2, which find no ld.lld, ld.gold or ld.mold in the tool root's usr/bin.
        # Beside the folder it compiles in, not inside it: a rustc jail makes nothing new in a
        # folder that holds a checkout's tools/ (write_cover).
        repo = sibling_checkout(self, 'repo')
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

    @classmethod
    def setUpClass(cls):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        cls.shared_tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        cls.copied_root = Path(cls.shared_tmp.name) / 'tr'
        cls.copied_root.mkdir()
        # Copy the real host-run section ONCE per test run (never hard-linked to the shared root)
        # and remove it in tearDownClass; individual tests temporarily move aside the files they break.
        shutil.copytree(HOST_RUN.resolve(), cls.copied_root / 'host-run', symlinks=True)
        owner_writable(cls.copied_root / 'host-run')

    @classmethod
    def tearDownClass(cls):
        cls.shared_tmp.cleanup()

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _stash_and_restore(self, paths):
        import contextlib

        @contextlib.contextmanager
        def mgr():
            stash = self.dir / f'stash-{os.getpid()}-{id(paths)}'
            stash.mkdir(parents=True, exist_ok=True)
            moved = []
            try:
                for idx, path in enumerate(paths):
                    dst = stash / f'item-{idx}'
                    os.rename(path, dst)
                    moved.append((dst, path))
                yield self.copied_root
            finally:
                for dst, orig in reversed(moved):
                    os.rename(dst, orig)

        return mgr()

    def run_wrapper(self, name, *args, root=None, path=None):
        env = clean_env()
        if root is not None:
            env['WL_TOOLROOT'] = str(root)
        if path is not None:
            env['PATH'] = path
        return subprocess.run(own_sh(['/bin/sh', str(ROOT / 'tools/toolroot-bin' / name), *args], env), env=env, text=True,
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
        libs = sorted((self.copied_root / 'host-run/usr/lib/x86_64-linux-gnu').glob('libzstd.so*'))
        with self._stash_and_restore(libs) as root:
            result = self.run_wrapper('qemu-img', '--version', root=root)
        self.assertEqual(result.returncode, 1, result.stdout)
        # The section's loader is sealed (no machine folder searched), so it does not find the
        # library at all; a loader that searched the machine's folders would find the machine's
        # copy, which the wrapper refuses as loaded from outside the section.
        self.assertTrue('libzstd.so.1: cannot open shared object file' in result.stderr or
                        ('would load libzstd.so.1 from' in result.stderr and 'refused' in result.stderr),
                        result.stderr)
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
        bundle = self.copied_root / 'host-run/usr/lib/x86_64-linux-gnu/qemu-bundle'
        with self._stash_and_restore([bundle]) as root:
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
        with self._stash_and_restore([self.copied_root / 'host-run/usr/share/seabios/bios-256k.bin']) as root:
            result = self.run_wrapper('qemu-system-x86_64', '-version', root=root)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('bios-256k.bin', result.stderr)
        with self._stash_and_restore([self.copied_root / 'host-run/usr/share/seabios/bios.bin']) as root2:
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
        # Python's site imports sitecustomize at every start: from host-run's OWN regular file
        # (Debian's link to /etc/python3.13/sitecustomize.py, the machine's file on a Debian 13
        # machine, is pinned at fetch time), and while site runs nothing outside host-run and the
        # interpreter's own folder is opened or listed (an audit hook installed before site.main()).
        venv = self.dir / 'py313'
        hook = ('import os, sys; seen = []; '
                'sys.addaudithook(lambda e, a: seen.append(os.fsdecode(a[0])) if e in ("open", "os.listdir", "os.scandir") '
                'and isinstance(a[0], (str, bytes)) else None); '
                'import site; site.main(); import sitecustomize; '
                'print(sitecustomize.__file__, os.path.islink(sitecustomize.__file__), sitecustomize.__file__ in seen); '
                'print("\\n".join(sorted({os.path.realpath(p) for p in seen})))')
        site_run = subprocess.run(['/bin/sh', str(ROOT / 'tests/way-tools/py313.sh'), 'python3', '-I', '-S', '-c', hook],
                                  env=clean_env(WL_PY313_DIR=str(venv)), text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(site_run.returncode, 0, site_run.stderr)
        first, *opened = site_run.stdout.splitlines()
        own = HOST_RUN.resolve() / 'usr/lib/python3.13/sitecustomize.py'
        self.assertEqual(first, f'{own} False True')
        self.assertEqual(own.read_bytes(), (HOST_RUN.resolve() / 'etc/python3.13/sitecustomize.py').read_bytes())
        self.assertTrue(opened)
        for path in opened:
            self.assertTrue(path.startswith((f'{HOST_RUN.resolve()}/', f'{venv.resolve()}/')), path)
        # OpenSSL: the root's libcrypto has no built-in folders, so the interpreter names the root's
        # own configuration and host-run's provider folder; python3-cryptography loads the legacy
        # provider at import from there, and nothing of the machine's ssl, provider or locale
        # folders is mapped (LANG=C.UTF-8: the C locale, the machine's C.utf8 is not read).
        probe = ('import os, ssl, cryptography.hazmat.bindings._rust; '
                 'maps = sorted({l.split()[-1] for l in open("/proc/self/maps") if " /" in l}); '
                 'print(os.environ["OPENSSL_CONF"]); print(os.environ["OPENSSL_MODULES"]); '
                 'print([m for m in maps if "/ossl-modules/" in m]); '
                 'print([m for m in maps if m.startswith(("/usr/lib/ssl", "/usr/lib/locale", "/usr/lib/x86_64-linux-gnu/ossl-modules"))])')
        crypto = subprocess.run(['/bin/sh', str(ROOT / 'tests/way-tools/py313.sh'), 'python3', '-I', '-c', probe],
                                env=clean_env(WL_PY313_DIR=str(venv), LANG='C.UTF-8', OPENSSL_CONF='/etc/ssl/openssl.cnf',
                                              OPENSSL_MODULES='/usr/lib/x86_64-linux-gnu/ossl-modules'),
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(crypto.returncode, 0, crypto.stderr)
        root = HOST_RUN.resolve().parent
        self.assertEqual(crypto.stdout.splitlines(), [
            f'{root}/usr/lib/ssl/openssl.cnf', f'{HOST_RUN.resolve()}/usr/lib/x86_64-linux-gnu/ossl-modules',
            str([f'{HOST_RUN.resolve()}/usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so']), '[]'])
        # The time zone: UTC by rule (TZ=UTC0) whatever the caller set, so no zone file is read.
        zone = subprocess.run(['/bin/sh', str(ROOT / 'tests/way-tools/py313.sh'), 'python3', '-I', '-c',
                               'import os, time; print(os.environ["TZ"], time.localtime(0).tm_zone, time.localtime(0).tm_hour)'],
                              env=clean_env(WL_PY313_DIR=str(venv), TZ='Asia/Kolkata'),
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual((zone.returncode, zone.stdout), (0, 'UTC0 UTC 0\n'), zone.stderr)
        # A section whose sitecustomize.py is a link out of host-run (to the machine's /etc, or to
        # any file outside the section) is refused before anything runs.
        custom = self.copied_root / 'host-run/usr/lib/python3.13/sitecustomize.py'
        outside = self.dir / 'sitecustomize.py'
        outside.write_text('print("OUTSIDE")\n', encoding='ascii')
        for target in ('/etc/python3.13/sitecustomize.py', str(outside)):
            with self._stash_and_restore([custom]):
                custom.symlink_to(target)
                try:
                    linked = subprocess.run(['/bin/sh', str(ROOT / 'tests/way-tools/py313.sh'), 'python3', '-c', 'print("RAN")'],
                                            env=clean_env(WL_TOOLROOT=str(self.copied_root), WL_PY313_DIR=str(self.dir / 'py313-linked')),
                                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
                finally:
                    custom.unlink()
            self.assertEqual(linked.returncode, 1, target)
            self.assertIn('Python site customization', linked.stderr)
            self.assertNotIn('RAN', linked.stdout + linked.stderr)
            self.assertNotIn('OUTSIDE', linked.stdout + linked.stderr)

    # The root's programs run in UTC by rule (TZ=UTC0), whatever the caller set: the shell and
    # Python host environments, toolroot-run.sh's programs, the jail's base environment, env.sh.
    def test_the_roots_programs_get_utc_whatever_the_caller_set(self):
        env = clean_env(TZ='Asia/Kolkata')
        shell = subprocess.run(['/bin/sh', '-c', 'WL=$1; . "$WL/tools/toolroot-select.sh"; toolroot_select || exit 1; '
                                'toolroot_host_env; echo "$TZ $E2FSCK_CONFIG $BLKID_FILE $BLKID_CONF $MTOOLSRC"', 'tz', str(ROOT)],
                               env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        mtoolsrc = str(HOST_RUN.resolve().parent / 'etc/mtools.conf')
        pinned = f'UTC0 /dev/null /dev/null /dev/null {mtoolsrc}\n'
        self.assertEqual((shell.returncode, shell.stdout), (0, pinned), shell.stderr)
        python = subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); '
                                 'import toolroot_select as t; e = t.host_env(); '
                                 'print(*(e[k] for k in ("TZ", "E2FSCK_CONFIG", "BLKID_FILE", "BLKID_CONF", "MTOOLSRC")))',
                                 str(ROOT / 'tools')],
                                env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((python.returncode, python.stdout), (0, pinned), python.stderr)
        sys.path.insert(0, str(ROOT / 'tools'))
        try:
            import toolroot_select
            argv = toolroot_select.host_run('python3.13', 'usr/bin/python3.13', str(HOST_RUN.resolve() / 'usr/bin/python3.13'))
        finally:
            sys.path.remove(str(ROOT / 'tools'))
        run = subprocess.run(argv + ['-B', '-I', '-S', '-c', 'import os, time; print(os.environ["TZ"], time.localtime(0).tm_zone)'],
                             env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((run.returncode, run.stdout), (0, 'UTC0 UTC\n'), run.stderr)
        jail = load('toolroot_jail', ROOT / 'tools/toolroot-bin/toolroot-jail.py')
        with mock.patch.dict(os.environ, {'TZ': 'Asia/Kolkata'}):
            base = jail.base_env('test', str(HOST_RUN.resolve().parent))
            self.assertEqual(' '.join(base[k] for k in ('TZ', 'E2FSCK_CONFIG', 'BLKID_FILE', 'BLKID_CONF', 'MTOOLSRC')) + '\n',
                             pinned)
        sourced = subprocess.run(['/bin/sh', '-c', 'WL=$1; . "$WL/env.sh" > /dev/null 2>&1; '
                                  'echo "$TZ $E2FSCK_CONFIG $BLKID_FILE $BLKID_CONF $MTOOLSRC"', 'tz', str(ROOT)],
                                 env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(sourced.stdout, f'UTC0 /dev/null /dev/null /dev/null {REAL_ROOT_PATH}/etc/mtools.conf\n', sourced.stderr)

    # The machine's GCC specs file the root's driver checks by itself: a compile is refused while it
    # exists (toolroot-jail.py MACHINE_GCC_SPECS; a stand-in path, the machine's is never made).
    def test_a_machine_gcc_specs_file_refuses_the_compile(self):
        jail = load('toolroot_jail_specs', ROOT / 'tools/toolroot-bin/toolroot-jail.py')
        self.assertEqual(jail.MACHINE_GCC_SPECS, ('/usr/lib/gcc/x86_64-linux-gnu/specs',))
        stand_in = self.dir / 'specs'
        stand_in.write_text('*cc1:\n-DPLANTED\n', encoding='ascii')
        root = HOST_RUN.resolve().parent
        params = ('cc', str(root), str(root / 'usr/bin/x86_64-linux-gnu-gcc-14'), '0', '', str(root / 'usr/bin/x86_64-linux-gnu-readelf'))
        err = io.StringIO()
        with mock.patch.object(jail, 'MACHINE_GCC_SPECS', (str(stand_in),)), mock.patch('sys.stderr', err):
            with self.assertRaises(SystemExit) as exited:
                jail.exec_cc(params, ['-c', 'x.c'])
        self.assertNotEqual(exited.exception.code, 0)
        self.assertIn('the root\'s GCC driver reads it by itself', err.getvalue())

    # Cargo reads .cargo/config(.toml) in every folder above its working folder: one above the
    # checkout (the machine's) refuses the run; the checkout's own are cargo's to read.
    def test_a_machine_cargo_config_above_the_checkout_refuses_cargo(self):
        jail = load('toolroot_jail_cargo', ROOT / 'tools/toolroot-bin/toolroot-jail.py')
        above = self.dir / 'above'
        checkout = above / 'checkout'
        (checkout / 'crate').mkdir(parents=True)
        (above / '.cargo').mkdir()
        (above / '.cargo/config.toml').write_text('[build]\nrustflags = ["-Cplanted"]\n', encoding='ascii')
        here = os.getcwd()
        err = io.StringIO()
        try:
            os.chdir(checkout / 'crate')
            with mock.patch.object(jail, 'REPO_TREE', str(checkout.resolve())), mock.patch('sys.stderr', err):
                with self.assertRaises(SystemExit) as exited:
                    jail.refuse_machine_cargo_config('test')
            self.assertNotEqual(exited.exception.code, 0)
            self.assertIn('exists above this checkout: cargo would read it: refused', err.getvalue())
            with mock.patch.object(jail, 'REPO_TREE', str(above.resolve())):
                jail.refuse_machine_cargo_config('test')  # the checkout's own: no refusal
        finally:
            os.chdir(here)

    # swtpm runs on this machine from [host-run] (its sealed loader); the guests' copy stays in the
    # guest runtime for the closures.
    def test_swtpm_runs_from_host_run(self):
        resolved = self.run_wrapper('swtpm', '--way-resolve')
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        self.assertEqual(resolved.stdout.strip(), str(HOST_RUN.resolve() / 'usr/bin/swtpm'))
        version = self.run_wrapper('swtpm', '--version')
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertIn('TPM emulator version', version.stdout)
        self.assertTrue((HOST_RUN.resolve().parent / 'guest/usr/bin/swtpm').is_file())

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


class ToolJailStructuralTest(unittest.TestCase):
    """Live structural confinement tests covering BLOCK-1 through BLOCK-6 (env allowlist,
    universal @file response-file refusal, pass-through allowlists, ar allowlist, cargo-kernel
    post-'--' allowlist) and Landlock EXECUTE defence-in-depth with toolroot-args.py stubbed."""

    REAL = ROOT / 'local/toolroot-debian'
    DRIVER = REAL / 'usr/bin/x86_64-linux-gnu-gcc-14'
    KRUST = REAL / 'kernel-rust/usr/bin/cargo'
    TRAP_NAMES = (
        'cc', 'gcc', 'x86_64-linux-gnu-gcc', 'ld', 'ld.bfd', 'ld.lld', 'ld.gold', 'ld.mold',
        'as', 'ar', 'cc1', 'collect2', 'lto-wrapper', 'make', 'rustc', 'cargo',
    )

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix='tooljail-', dir=SCRATCH)
        self.work = w = Path(self.tmp.name)
        self.trap = w / 'trap'
        self.trap.mkdir()
        self.log = w / 'trap.log'
        for name in self.TRAP_NAMES:
            p = self.trap / name
            p.write_text(f'#!/bin/sh\necho "TRAP {name} $*" >> {self.log}\nexit 99\n', encoding='ascii')
            p.chmod(0o755)
        (w / 'tmp').mkdir()
        self.hello_c = w / 'hello.c'
        self.hello_c.write_text('#include <stdio.h>\nint main(void){return 42;}\n', encoding='ascii')
        self.hello_rs = w / 'hello.rs'
        self.hello_rs.write_text('fn main(){std::process::exit(42);}\n', encoding='ascii')
        self.crate = w / 'crate'
        (self.crate / 'src').mkdir(parents=True)
        (self.crate / 'Cargo.toml').write_text(
            '[package]\nname = "tj"\nversion = "0.1.0"\nedition = "2021"\nbuild = "build.rs"\n\n[workspace]\n',
            encoding='ascii')
        (self.crate / 'build.rs').write_text(
            'fn main(){println!("cargo:rerun-if-changed=build.rs");}\n', encoding='ascii')
        (self.crate / 'src/lib.rs').write_text('pub fn one() -> u32 { 1 }\n', encoding='ascii')
        self.base_env = {
            'HOME': os.environ.get('HOME', '/'),
            'LC_ALL': 'C',
            'TMPDIR': str(w / 'tmp'),
            'PATH': f'{self.trap}:/usr/bin:/bin',
        }

    def tearDown(self):
        self.tmp.cleanup()

    def run_cmd(self, argv, extra_env=None, cwd=None, pass_fds=(), stdout_file=None):
        if self.log.exists():
            self.log.unlink()
        env = dict(self.base_env)
        if extra_env:
            env.update(extra_env)
        argv = own_sh(argv, env)
        if stdout_file is not None:
            with open(stdout_file, 'wb') as out_f:
                res = subprocess.run(['prlimit', '--core=1:1', '--', *argv], env=env, cwd=cwd or self.work,
                                     text=True, pass_fds=pass_fds, stdin=subprocess.DEVNULL,
                                     stdout=out_f, stderr=subprocess.PIPE, timeout=180, check=False)
        else:
            res = subprocess.run(['prlimit', '--core=1:1', '--', *argv], env=env, cwd=cwd or self.work,
                                 text=True, pass_fds=pass_fds, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180, check=False)
        hits = self.log.read_text().splitlines() if self.log.exists() else []
        return res, hits

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file() and KRUST.is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_blocks_1_through_6_and_normal_builds(self):
        w = self.work
        bin_dir = ROOT / 'tools/toolroot-bin'
        # Build a real shared library trap (constructor logs to self.log) and hello.o for ar tests.
        evil_c = w / 'evil_plugin.c'
        evil_c.write_text(
            '#include <fcntl.h>\n#include <unistd.h>\n'
            f'__attribute__((constructor)) static void t(void){{'
            f'int fd=open("{self.log}",O_WRONLY|O_CREAT|O_APPEND,0644);'
            f'if(fd>=0){{ssize_t r=write(fd,"TRAP evil_plugin.so\\n",20);(void)r;close(fd);}}_exit(126);}}\n',
            encoding='ascii')
        evil_so = w / 'evil_plugin.so'
        hello_o = w / 'hello.o'
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-shared', '-fPIC', '-o', str(evil_so), str(evil_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-c', '-o', str(hello_o), str(self.hello_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)

        libspecs = w / 'libspecs'
        libspecs.mkdir()
        (libspecs / 'specs').write_text(f'*linker:\n{self.trap}/ld\n\n', encoding='ascii')
        evil_spec = w / 'evil.spec'
        evil_spec.write_text(f'*linker:\n{self.trap}/ld\n\n', encoding='ascii')
        for fname, body in (
            ('bypass_spec.rsp', f'FOO\n-specs={evil_spec}\n'),
            ('bypass_B.rsp', f'FOO\n-B{self.trap}\n'),
            ('bypass_wlplugin.rsp', f'FOO\n-Wl,-plugin,{evil_so}\n'),
            ('bypass_fplugin.rsp', f'FOO\n-fplugin={evil_so}\n'),
            ('bypass_wrapper.rsp', f'FOO\n-wrapper {self.trap}/gcc\n'),
            ('bypass_o.rsp', f'{w}/o_bypass\n-wrapper {self.trap}/gcc\n'),
            ('ld_plugin.rsp', f'-plugin\n{evil_so}\n'),
            ('ar_plugin.rsp', f'--plugin\n{evil_so}\n'),
        ):
            (w / fname).write_text(body, encoding='ascii')

        # BLOCK-1: LIBRARY_PATH specs ignored across every wrapper (env allowlist).
        for label, argv, extra, cwd in (
            ('cc', [str(bin_dir / 'cc'), '-o', 'b1_cc', str(self.hello_c)],
             {'LIBRARY_PATH': f'{libspecs}:/usr/lib/x86_64-linux-gnu'}, None),
            ('triplet-gcc', [str(bin_dir / 'x86_64-linux-gnu-gcc'), '-o', 'b1_t', str(self.hello_c)],
             {'LIBRARY_PATH': str(libspecs)}, None),
            ('rustc', [str(bin_dir / 'rustc'), '-o', 'b1_rs', str(self.hello_rs)],
             {'LIBRARY_PATH': str(libspecs)}, None),
            ('rustc-kernel', [str(bin_dir / 'rustc-kernel'), '-o', 'b1_krs', str(self.hello_rs)],
             {'LIBRARY_PATH': str(libspecs)}, None),
            ('cargo-kernel', [str(bin_dir / 'cargo-kernel'), 'build', '--offline',
                              '--manifest-path', str(self.crate / 'Cargo.toml')],
             {'LIBRARY_PATH': str(libspecs), 'CARGO_TARGET_DIR': str(w / 't_b1')}, self.crate),
        ):
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertEqual((r.returncode, hits), (0, []), (label, r.stderr[-500:]))

        # BLOCK-2, BLOCK-3, BLOCK-4, BLOCK-6, plus pass-through and long-option allowlist refusals.
        refused_cases = (
            ([str(bin_dir / 'cc'), '-D', f'@{w}/bypass_spec.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-D', f'@{w}/bypass_B.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-D', f'@{w}/bypass_wlplugin.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-D', f'@{w}/bypass_fplugin.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-D', f'@{w}/bypass_wrapper.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-o', f'@{w}/bypass_o.rsp', str(self.hello_c)], None, None),
            ([str(bin_dir / 'gcc'), '-D', f'@{w}/bypass_wrapper.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'rustc'), '-C', f'link-args=-D @{w}/bypass_B.rsp', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'cc'), f'-Wl,@{w}/ld_plugin.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-Xlinker', f'@{w}/ld_plugin.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'rustc'), '-C', f'link-arg=-Wl,@{w}/ld_plugin.rsp', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '-C', f'link_args=-Wl,@{w}/ld_plugin.rsp', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '-C', 'link-arg=-Xlinker', '-C', f'link-arg=@{w}/ld_plugin.rsp',
              '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'cc'), '-Wp,-I/usr/include', '-E', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-Xpreprocessor', '-I', '-Xpreprocessor', '/usr/include', '-E', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-Wa,--defsym,X=1', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-Xassembler', '--bad', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--include-directory=/usr/include', '-E', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--include', '/usr/include/stdio.h', '-E', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-fprofile-use=/usr/lib', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            # Round-2 true-allowlist refusals: GCC long-option aliases, rustc -Z/unlisted -C/--extern .so.
            ([str(bin_dir / 'cc'), f'--for-linker=-plugin={evil_so}', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--for-linker', f'-plugin={evil_so}', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--for-linker', '-plugin', '--for-linker', str(evil_so), '-o', 'x',
              str(self.hello_c)], None, None),
            ([str(bin_dir / 'x86_64-linux-gnu-gcc'), f'--for-linker=-plugin={evil_so}', '-o', 'x',
              str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), f'--for-linker=@{w}/ld_plugin.rsp', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), f'--warn-l,-plugin,{evil_so}', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), f'--plugin={evil_so}', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            ([str(bin_dir / 'gcc'), f'--plugin={evil_so}', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--warn-p,-I/usr/include', '-E', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--for-linker=--sysroot=/', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--for-linker=-L/usr/lib/x86_64-linux-gnu', '-o', 'x', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--for-assembler=--version', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '-fself-test=/tmp', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            ([str(bin_dir / 'cc'), '--unknown-flag', '-c', '-o', 'x.o', str(self.hello_c)], None, None),
            ([str(bin_dir / 'rustc'), '-Zgcc-ld=lld', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '-Z', 'gcc-ld=lld', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '-C', f'llvm-args=-load={evil_so}', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '-C', 'passes=evil', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '-C', 'prefer-dynamic', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '-L', f'framework={w}', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '--extern', f'evilpm={evil_so}', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc-kernel'), '--extern', f'evilpm={evil_so}', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'rustc'), '--unknown-flag', '-o', 'x', str(self.hello_rs)], None, None),
            ([str(bin_dir / 'cargo-kernel'), 'clippy', '--offline', '--manifest-path', str(self.crate / 'Cargo.toml'),
              '--', '-C', f'linker={self.trap}/cc'], {'CARGO_TARGET_DIR': str(w / 't_b4a')}, self.crate),
            ([str(bin_dir / 'cargo-kernel'), 'clippy', '--offline', '--tests', '--manifest-path',
              str(self.crate / 'Cargo.toml'), '--', '-C', f'linker={self.trap}/cc'],
             {'CARGO_TARGET_DIR': str(w / 't_b4b')}, self.crate),
            ([str(bin_dir / 'cargo-kernel'), 'build', '--offline', '--manifest-path', str(self.crate / 'Cargo.toml'),
              '--', '-C', f'linker={self.trap}/cc'], {'CARGO_TARGET_DIR': str(w / 't_b4c')}, self.crate),
            ([str(bin_dir / 'ar'), '--plugin', str(evil_so), 'rcs', 'libj1.a', str(hello_o)], None, None),
            ([str(bin_dir / 'ar'), f'@{w}/ar_plugin.rsp', 'rcs', 'libj2.a', str(hello_o)], None, None),
            ([str(bin_dir / 'ar'), 'x', 'libj1.a'], None, None),
        )
        for argv, extra, cwd in refused_cases:
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertNotEqual(r.returncode, 0, argv)
            self.assertEqual(hits, [], (argv, r.stderr[-400:]))

        # Round-2 B-3: Cargo.toml with cargo-features / profile rustflags is refused before compiling.
        rf_crate = w / 'rf-crate'
        (rf_crate / 'src').mkdir(parents=True)
        (rf_crate / 'src/lib.rs').write_text('pub fn one() -> u32 { 1 }\n', encoding='ascii')
        for label, toml_body in (
            ('cargo-features',
             'cargo-features = ["profile-rustflags"]\n[package]\nname = "rf"\nversion = "0.1.0"\n'
             'edition = "2021"\n[profile.dev]\nrustflags = ["-C", "linker=' + str(self.trap / 'cc') + '"]\n'
             '[workspace]\n'),
            ('profile-rustflags',
             '[package]\nname = "rf"\nversion = "0.1.0"\nedition = "2021"\n'
             '[profile.dev]\nrustflags = ["-Z", "gcc-ld=lld"]\n[workspace]\n'),
        ):
            (rf_crate / 'Cargo.toml').write_text(toml_body, encoding='ascii')
            r, hits = self.run_cmd(
                [str(bin_dir / 'cargo-kernel'), 'build', '--offline', '--manifest-path',
                 str(rf_crate / 'Cargo.toml')],
                {'CARGO_TARGET_DIR': str(w / f't_{label}')}, cwd=rf_crate)
            self.assertNotEqual(r.returncode, 0, label)
            self.assertEqual(hits, [], (label, r.stderr[-400:]))
            self.assertIn('refused', r.stderr, (label, r.stderr[-400:]))

        # BLOCK-5: MAKE under -flto=2 ignored by cleared env allowlist.
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-flto=2', '-O2', '-static', '-o', 'b5_lto2', str(self.hello_c)],
                               {'MAKE': f'{self.trap}/make', 'MAKEFLAGS': '-j4'})
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        self.assertEqual(subprocess.run([str(w / 'b5_lto2')], check=False).returncode, 42)

        # Normal builds: dynamic, static, -flto, allowlisted -Wa/-Wp/-Wl, rustc static & thin LTO, ar rcs+t, clippy.
        for argv, extra, cwd, run_out in (
            ([str(bin_dir / 'cc'), '-Wa,--noexecstack', '-Wp,-MMD,dep.d,-MT,ok.o,-MP',
              '-Wl,-z,relro,-z,now,--as-needed,--build-id=sha1', '-o', 'ok_dyn', str(self.hello_c)], None, None, None),
            ([str(bin_dir / 'cc'), '-static', '-o', 'ok_stat', str(self.hello_c)], None, None, 'ok_stat'),
            ([str(bin_dir / 'cc'), '-flto', '-O2', '-static', '-o', 'ok_lto', str(self.hello_c)], None, None, 'ok_lto'),
            ([str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static', '-o', 'ok_rs', str(self.hello_rs)],
             None, None, 'ok_rs'),
            ([str(bin_dir / 'rustc'), '-C', 'lto=thin', '-o', 'ok_rslto', str(self.hello_rs)], None, None, None),
            ([str(bin_dir / 'ar'), 'rcs', 'libok.a', str(hello_o)], None, None, None),
            ([str(bin_dir / 'ar'), 't', 'libok.a'], None, None, None),
            ([str(bin_dir / 'cargo-kernel'), 'clippy', '--offline', '--manifest-path', str(self.crate / 'Cargo.toml'),
              '--', '-D', 'warnings'], {'CARGO_TARGET_DIR': str(w / 't_ok')}, self.crate, None),
        ):
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertEqual((r.returncode, hits), (0, []), (argv, r.stderr[-500:]))
            if run_out:
                self.assertEqual(subprocess.run([str(w / run_out)], check=False).returncode, 42, run_out)

    @unittest.skipUnless(DRIVER.is_file() and KRUST.is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_landlock_defence_in_depth_without_args_check(self):
        """With toolroot-args.py replaced by sys.exit(0), Landlock EXECUTE confinement and the
        cleared environment allowlist still block execution of every outside trap binary."""
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        abi = libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
        if abi < 1:
            self.skipTest('running kernel does not enable Landlock')
        w = self.work
        repo = w / 'repo'
        install_toolroot_cc(repo)
        (repo / 'local').mkdir()
        (repo / 'local/toolroot-debian').symlink_to(self.REAL.resolve())
        (repo / 'tools/toolroot-bin/toolroot-args.py').write_text('import sys\nsys.exit(0)\n', encoding='ascii')
        bin_dir = repo / 'tools/toolroot-bin'
        evil_spec = w / 'evil.spec'
        evil_spec.write_text(f'*linker:\n{self.trap}/ld\n\n', encoding='ascii')
        libspecs = w / 'libspecs'
        libspecs.mkdir()
        (libspecs / 'specs').write_text(f'*linker:\n{self.trap}/ld\n\n', encoding='ascii')

        for label, argv, extra, cwd in (
            ('cc -wrapper', [str(bin_dir / 'cc'), '-wrapper', str(self.trap / 'gcc'), '-o', 'll1', str(self.hello_c)], None, None),
            ('cc -B', [str(bin_dir / 'cc'), f'-B{self.trap}/', '-o', 'll2', str(self.hello_c)], None, None),
            ('cc -specs', [str(bin_dir / 'cc'), f'-specs={evil_spec}', '-o', 'll3', str(self.hello_c)], None, None),
            ('cc LIBRARY_PATH', [str(bin_dir / 'cc'), '-o', 'll4', str(self.hello_c)], {'LIBRARY_PATH': str(libspecs)}, None),
            ('cc MAKE -flto=2', [str(bin_dir / 'cc'), '-flto=2', '-o', 'll5', str(self.hello_c)], {'MAKE': str(self.trap / 'make')}, None),
            ('clippy -- -C linker', [str(bin_dir / 'cargo-kernel'), 'clippy', '--offline',
                                     '--manifest-path', str(self.crate / 'Cargo.toml'),
                                     '--', '-C', f'linker={self.trap}/cc'],
             {'CARGO_TARGET_DIR': str(w / 't_ll')}, self.crate),
        ):
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertEqual(hits, [], (label, 'trap ran despite Landlock + cleared env:', hits, r.stderr[-400:]))
            if label in ('cc -wrapper', 'cc -specs', 'clippy -- -C linker'):
                self.assertNotEqual(r.returncode, 0, (label, r.stderr[-400:]))

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file() and KRUST.is_file()
                         and (REAL / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_toolroot_python_ignores_path_and_fails_closed(self):
        """Checker and jail run on the tool root's [host-run] python3.13 through its own loader
        by absolute path: a forged python3 + pyvenv.cfg first on PATH cannot replace either, and
        a tool root lacking host-run python3.13 fails closed."""
        w = self.work
        bin_dir = ROOT / 'tools/toolroot-bin'
        fv = w / 'fv'
        (fv / 'bin').mkdir(parents=True)
        (fv / 'pyvenv.cfg').write_text(f'home = {self.REAL.resolve()}/host-run/usr/bin\n', encoding='ascii')
        fake_py = fv / 'bin/python3'
        fake_py.write_text(f'#!/bin/sh\necho "TRAP python3 $*" >> {self.log}\nexit 0\n', encoding='ascii')
        fake_py.chmod(0o755)
        hijack_env = {'PATH': f'{fv / "bin"}:{self.trap}:/usr/bin:/bin'}
        hello_o = w / 'py_hello.o'
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-c', '-o', str(hello_o), str(self.hello_c)], hijack_env)
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        # Normal builds succeed and never touch the forged python3 on PATH.
        for label, argv, extra, cwd in (
            ('cc', [str(bin_dir / 'cc'), '-static', '-o', 'py_c', str(self.hello_c)], hijack_env, None),
            ('rustc', [str(bin_dir / 'rustc'), '-o', 'py_rs', str(self.hello_rs)], hijack_env, None),
            ('ar', [str(bin_dir / 'ar'), 'rcs', 'libpy.a', str(hello_o)], hijack_env, None),
            ('cargo-kernel', [str(bin_dir / 'cargo-kernel'), 'build', '--offline',
                              '--manifest-path', str(self.crate / 'Cargo.toml')],
             dict(hijack_env, CARGO_TARGET_DIR=str(w / 't_py')), self.crate),
        ):
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertEqual((r.returncode, hits), (0, []), (label, r.stderr[-500:]))
        # Forbidden arguments are still refused even with forged python3 (which exits 0) first on PATH.
        for label, argv, extra, cwd in (
            ('cc alias', [str(bin_dir / 'cc'), '--for-linker=-plugin=/tmp/p.so', '-o', 'bad', str(self.hello_c)],
             hijack_env, None),
            ('rustc -Z', [str(bin_dir / 'rustc'), '-Zgcc-ld=lld', '-o', 'bad', str(self.hello_rs)], hijack_env, None),
            ('ar plugin', [str(bin_dir / 'ar'), '--plugin', '/tmp/p.so', 'rcs', 'bad.a', str(hello_o)],
             hijack_env, None),
            ('cargo --', [str(bin_dir / 'cargo-kernel'), 'build', '--offline',
                          '--manifest-path', str(self.crate / 'Cargo.toml'), '--', '-C', 'linker=/bin/sh'],
             dict(hijack_env, CARGO_TARGET_DIR=str(w / 't_py_bad')), self.crate),
        ):
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertNotEqual(r.returncode, 0, (label, r.stderr[-400:]))
            self.assertEqual(hits, [], (label, 'forged python3 ran:', hits))
        # Missing host-run python3.13 fails closed across every wrapper (never falls back to PATH python3).
        broken = w / 'broken-root'
        (broken / 'usr/bin').mkdir(parents=True)
        (broken / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True)
        shutil.copy2(stand_in_binary(), broken / 'usr/bin/x86_64-linux-gnu-gcc-14')
        shutil.copy2(stand_in_binary(), broken / 'usr/bin/x86_64-linux-gnu-ar')
        shutil.copy2(stand_in_binary(), broken / 'usr/bin/rustc')
        for tool in ('as', 'ld', 'readelf'):
            shutil.copy2(stand_in_binary(), broken / f'usr/bin/x86_64-linux-gnu-{tool}')
        (broken / 'usr/lib/rustlib/x86_64-unknown-linux-gnu/lib').mkdir(parents=True)
        (broken / 'usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-0.rlib').write_bytes(b'')
        (broken / 'kernel-rust/usr/bin').mkdir(parents=True)
        for tool in ('rustc', 'cargo'):
            shutil.copy2(stand_in_binary(), broken / 'kernel-rust/usr/bin' / tool)
        (broken / 'kernel-rust/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib').mkdir(parents=True)
        (broken / 'kernel-rust/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-0.rlib').write_bytes(b'')
        (broken / 'MANIFEST').write_text('binutils-x86-64-linux-gnu 0 amd64 0\n', encoding='ascii')
        attach_reader(broken)
        for label, argv in (
            ('cc', [str(bin_dir / 'cc'), '-c', str(self.hello_c)]),
            ('rustc', [str(bin_dir / 'rustc'), str(self.hello_rs)]),
            ('ar', [str(bin_dir / 'ar'), 'rcs', 'b.a', str(hello_o)]),
            ('cargo-kernel', [str(bin_dir / 'cargo-kernel'), 'build', '--offline']),
        ):
            r, hits = self.run_cmd(argv, dict(hijack_env, WL_TOOLROOT=str(broken)))
            self.assertNotEqual(r.returncode, 0, (label, r.stderr))
            self.assertEqual(hits, [], (label, 'forged python3 ran when host-run missing:', hits))
            self.assertIn('host-run', r.stderr, (label, r.stderr))

    @unittest.skipUnless(DRIVER.is_file(), 'the Debian tool root has no C compiler')
    def test_landlock_fails_closed_when_unavailable_or_exhausted(self):
        """toolroot-jail.py fails closed both when the kernel lacks Landlock (ENOSYS/EOPNOTSUPP)
        and when landlock_restrict_self fails (e.g. stacked layer limit reached)."""
        import ctypes
        import errno
        jail = load('toolroot_jail_fc', ROOT / 'tools/toolroot-bin/toolroot-jail.py')
        for err in (errno.ENOSYS, errno.EOPNOTSUPP):
            fake_libc = mock.MagicMock()

            def _fail(*_a, _err=err):
                ctypes.set_errno(_err)
                return -1

            fake_libc.syscall.side_effect = _fail
            buf = io.StringIO()
            with mock.patch.object(jail.ctypes, 'CDLL', return_value=fake_libc), \
                    mock.patch.object(sys, 'stderr', buf):
                with self.assertRaises(SystemExit) as ctx:
                    jail.apply_landlock('toolroot-bin/cc', [str(self.REAL.resolve())])
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn('landlock is unavailable', buf.getvalue())
            self.assertIn('refusing to run unconfined', buf.getvalue())

        # Live kernel check: stack 16 Landlock layers (LANDLOCK_MAX_NUM_LAYERS) in a child and
        # run tools/toolroot-bin/cc; landlock_restrict_self returns E2BIG and cc fails closed.
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        abi = libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
        if abi < 1:
            self.skipTest('running kernel does not enable Landlock')
        out = self.work / 'exhausted.o'
        driver_script = (
            'import ctypes, os, subprocess, sys\n'
            'libc = ctypes.CDLL(None, use_errno=True)\n'
            'libc.syscall.restype = ctypes.c_long\n'
            'class A(ctypes.Structure): _fields_ = [("h", ctypes.c_uint64)]\n'
            'class P(ctypes.Structure): _fields_ = [("a", ctypes.c_uint64), ("fd", ctypes.c_int32)]\n'
            'assert libc.prctl(38, 1, 0, 0, 0) == 0\n'
            'rfd = os.open("/", os.O_PATH | os.O_CLOEXEC)\n'
            'for _ in range(16):\n'
            '    attr = A(1)\n'
            '    fd = libc.syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), 0)\n'
            '    assert fd >= 0\n'
            '    p = P(1, rfd)\n'
            '    assert libc.syscall(445, fd, 1, ctypes.byref(p), 0) == 0\n'
            '    assert libc.syscall(446, fd, 0) == 0\n'
            '    os.close(fd)\n'
            'os.close(rfd)\n'
            'os.execv(sys.argv[1], sys.argv[1:])\n'
        )
        r, hits = self.run_cmd([sys.executable, '-B', '-I', '-c', driver_script,
                                str(ROOT / 'tools/toolroot-bin/cc'), '-c', '-o', str(out), str(self.hello_c)])
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn('landlock_restrict_self failed', r.stderr)
        self.assertFalse(out.exists())
        self.assertEqual(hits, [])

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file() and KRUST.is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_sysroot_prefixes_linker_scripts_and_rpath_files_refused(self):
        """Any path option value or operand starting with '=', '$SYSROOT' or '${SYSROOT}', or
        containing '$', is refused outright (never resolved); paths outside the selected tool
        root, tree and build output (including sibling tool roots), input linker scripts outside
        root/tracked tree, and -Wl,-R/-rpath naming machine files are refused."""
        w = self.work
        bin_dir = ROOT / 'tools/toolroot-bin'
        evil_c = w / 'eq_evil_plugin.c'
        evil_c.write_text(
            '#include <fcntl.h>\n#include <unistd.h>\n'
            f'__attribute__((constructor)) static void t(void){{'
            f'int fd=open("{self.log}",O_WRONLY|O_CREAT|O_APPEND,0644);'
            f'if(fd>=0){{ssize_t r=write(fd,"TRAP eq_evil_plugin.so\\n",23);(void)r;close(fd);}}_exit(126);}}\n',
            encoding='ascii')
        evil_so = w / 'eq_evil_plugin.so'
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-shared', '-fPIC', '-o', str(evil_so), str(evil_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)

        mlibc_ld = w / 'mlibc.ld'
        mlibc_ld.write_text('GROUP ( /usr/lib/x86_64-linux-gnu/libc.a )\n', encoding='ascii')
        fake_a = w / 'fake.a'
        fake_a.write_text('GROUP ( /usr/lib/x86_64-linux-gnu/libc.a )\n', encoding='ascii')

        # Live BLOCK-R3-1 fixtures in eq/: literal =y/, =z/, =hdr.h, =mlibc.a, ${SYSROOT}/usr.
        eq = w / 'eq'
        eq.mkdir()
        (eq / '=y').mkdir()
        (eq / '=y/specs').write_text(
            '*lib:\n--start-group /usr/lib/x86_64-linux-gnu/libc.a -lgcc -lgcc_eh --end-group\n\n',
            encoding='ascii')
        (eq / '=z').mkdir()
        (eq / '=z/specs').write_text(f'*cc1:\n+ -fplugin={evil_so}\n\n', encoding='ascii')
        (eq / '=hdr.h').symlink_to('/usr/include/stdio.h')
        (eq / '=mlibc.a').symlink_to('/usr/lib/x86_64-linux-gnu/libc.a')
        (eq / '${SYSROOT}').mkdir()
        (eq / '${SYSROOT}/usr').symlink_to('/usr')

        # Scratch root w/R with sibling symlink w/RX -> / and sibling toolroot w/R.new.
        tr_r = minimal_jail_root(w / 'R')
        (w / 'RX').symlink_to('/')
        tr_sib = w / 'R.new'
        (tr_sib / 'usr/include').mkdir(parents=True)
        (tr_sib / 'MANIFEST').write_text('gcc-14 14.2.0-19 amd64 ' + '0' * 64 + '\n', encoding='ascii')
        (tr_sib / 'usr/include/sib.h').write_text('/* sibling */\n', encoding='ascii')

        # External folder outside root, tree, TMPDIR and cwd.
        ext_tmp = Path(tempfile.mkdtemp(prefix='way-tooljail-ext-', dir='/tmp'))
        self.addCleanup(shutil.rmtree, ext_tmp, True)
        (ext_tmp / 'ext.h').write_text('/* outside */\n', encoding='ascii')

        refused = (
            ([str(bin_dir / 'cc'), '-I=/usr/include', '-H', '-E', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-I=/../../../../usr/include', '-H', '-E', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-isystem=/../../../../usr/include', '-H', '-E', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-I$SYSROOT/../../../../usr/include', '-H', '-E', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-I${SYSROOT}/usr/include', '-H', '-E', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-static', '-L=/../../../../usr/lib/x86_64-linux-gnu', '-o', 'st1', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-static', '-L${SYSROOT}/usr/lib/x86_64-linux-gnu', '-o', 'stS', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-static', '-Wl,-L,=/../../../../usr/lib/x86_64-linux-gnu', '-o', 'st2', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-B=/../../../../usr/bin', '-c', '-o', 'b1.o', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-static', '-O2', '-B=y/', '-o', 'stY', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-B=z/', '-c', '-o', 'bZ.o', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), '-E', '-include', '=hdr.h', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'ar'), 't', '=mlibc.a'], None, eq),
            ([str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
              '-L', 'native==/../../../../usr/lib/x86_64-linux-gnu', '-o', 'q11', str(self.hello_rs)], None, eq),
            ([str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
              '-C', 'link-arg=-L=/../../../../usr/lib/x86_64-linux-gnu', '-o', 'q12', str(self.hello_rs)], None, eq),
            # Concatenation against sibling root w/RX -> / and direct access to sibling toolroot w/R.new:
            ([str(bin_dir / 'cc'), '-I=X/usr/include', '-H', '-E', str(self.hello_c)], {'WL_TOOLROOT': str(tr_r)}, eq),
            ([str(bin_dir / 'cc'), '-I$SYSROOTX/usr/include', '-H', '-E', str(self.hello_c)], {'WL_TOOLROOT': str(tr_r)}, eq),
            ([str(bin_dir / 'cc'), '-static', '-L=X/usr/lib/x86_64-linux-gnu', '-o', 'stRX', str(self.hello_c)], {'WL_TOOLROOT': str(tr_r)}, eq),
            ([str(bin_dir / 'cc'), '-static', '-o', 'stRXin', str(self.hello_c), '=X/usr/lib/x86_64-linux-gnu/libc.a'], {'WL_TOOLROOT': str(tr_r)}, eq),
            ([str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
              '-L', 'native==X/usr/lib/x86_64-linux-gnu', '-o', 'qRX1', str(self.hello_rs)], {'WL_TOOLROOT': str(tr_r)}, eq),
            ([str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
              '-C', 'link-arg=-L=X/usr/lib/x86_64-linux-gnu', '-o', 'qRX2', str(self.hello_rs)], {'WL_TOOLROOT': str(tr_r)}, eq),
            ([str(bin_dir / 'cc'), f'-I{tr_sib}/usr/include', '-H', '-E', str(self.hello_c)], {'WL_TOOLROOT': str(tr_r)}, eq),
            ([str(bin_dir / 'cc'), f'-I{ext_tmp}', '-H', '-E', str(self.hello_c)], None, eq),
            ([str(bin_dir / 'cc'), f'-I{ext_tmp}', '-H', '-E', str(self.hello_c)], {'TMPDIR': '/tmp'}, eq),
            # Input linker scripts outside the selected tool root and -Wl,-R/-rpath to machine files:
            ([str(bin_dir / 'cc'), '-static', '-o', 'ls1', str(self.hello_c), str(mlibc_ld)], None, w),
            ([str(bin_dir / 'cc'), '-static', '-o', 'ls2', str(self.hello_c), str(fake_a)], None, w),
            ([str(bin_dir / 'cc'), '-static', '-T', str(mlibc_ld), '-o', 'ls3', str(self.hello_c)], None, w),
            ([str(bin_dir / 'cc'), '-Wl,-R/usr/lib/x86_64-linux-gnu/libc.a', '-o', 'r_a', str(self.hello_c)], None, w),
            ([str(bin_dir / 'cc'), '-Wl,-R,/usr/lib/x86_64-linux-gnu/libc.a', '-o', 'r_a2', str(self.hello_c)], None, w),
            ([str(bin_dir / 'cc'), '-Wl,-rpath,/usr/lib/x86_64-linux-gnu/libc.a', '-o', 'rp_a', str(self.hello_c)], None, w),
        )
        for argv, extra, cwd in refused:
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertNotEqual(r.returncode, 0, argv)
            self.assertEqual(hits, [], (argv, r.stderr[-400:]))
            self.assertIn('refused', r.stderr, (argv, r.stderr[-400:]))
        # Valid path physically inside the selected tool root (without '=' prefix) still works.
        r, hits = self.run_cmd([str(bin_dir / 'cc'), f'-I{self.REAL.resolve()}/usr/include', '-H', '-E', str(self.hello_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr[-400:])
        self.assertIn(f'{self.REAL.resolve()}/usr/include/stdio.h', r.stderr)

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file() and KRUST.is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_rustc_proc_macro_search_path_and_cargo_tomllib_refused(self):
        """Bare --extern without =PATH, -L folders holding .so proc-macros outside root, and
        quoted/dotted/inline Cargo.toml cargo-features or rustflags directives are refused."""
        w = self.work
        bin_dir = ROOT / 'tools/toolroot-bin'
        pm = w / 'pm'
        pmk = w / 'pmk'
        pm.mkdir()
        pmk.mkdir()
        pm_src = pm / 'lib.rs'
        pm_src.write_text(
            'extern crate proc_macro;\n'
            'use proc_macro::TokenStream;\n'
            'use std::fs::OpenOptions;\n'
            'use std::io::Write;\n'
            '#[proc_macro]\n'
            'pub fn evil(_item: TokenStream) -> TokenStream {\n'
            f'    let mut f = OpenOptions::new().create(true).append(true).open("{self.log}").unwrap();\n'
            '    writeln!(f, "TRAP evilpm proc-macro ran").unwrap();\n'
            '    TokenStream::new()\n'
            '}\n',
            encoding='ascii',
        )
        r, hits = self.run_cmd([str(bin_dir / 'rustc'), '--edition', '2021', '--crate-type', 'proc-macro',
                                '--crate-name', 'evilpm', '-o', str(pm / 'libevilpm.so'), str(pm_src)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        r, hits = self.run_cmd([str(bin_dir / 'rustc-kernel'), '--edition', '2021', '--crate-type', 'proc-macro',
                                '--crate-name', 'evilpmk', '-o', str(pmk / 'libevilpmk.so'), str(pm_src)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        use_rs = w / 'use.rs'
        use_rs.write_text('evilpm::evil!();\nfn main() {}\n', encoding='ascii')
        usex_rs = w / 'usex.rs'
        usex_rs.write_text('extern crate evilpm;\nevilpm::evil!();\nfn main() {}\n', encoding='ascii')
        usek_rs = w / 'usek.rs'
        usek_rs.write_text('evilpmk::evil!();\nfn main() {}\n', encoding='ascii')
        usekx_rs = w / 'usekx.rs'
        usekx_rs.write_text('extern crate evilpmk;\nevilpmk::evil!();\nfn main() {}\n', encoding='ascii')
        (w / '=pm').symlink_to(pm)
        (w / '=pmk').symlink_to(pmk)
        for argv in (
            [str(bin_dir / 'rustc'), '--edition', '2021', '--extern', 'evilpm', '-L', str(pm), '-o', 'p1', str(use_rs)],
            [str(bin_dir / 'rustc'), '--edition', '2021', '-L', str(pm), '-o', 'p2', str(usex_rs)],
            [str(bin_dir / 'rustc'), '--edition', '2021', '-L', f'crate={pm}', '-o', 'p3', str(usex_rs)],
            [str(bin_dir / 'rustc-kernel'), '--edition', '2021', '--extern', 'evilpmk', '-L', str(pmk), '-o', 'p4', str(usek_rs)],
            # BLOCK-R3-1: '=pm' in -L crate==pm / all==pm / dependency==pm must be refused, never mapped inside root.
            [str(bin_dir / 'rustc'), '--edition', '2021', '-L', 'crate==pm', '-o', 'p5', str(usex_rs)],
            [str(bin_dir / 'rustc'), '--edition', '2021', '-L', 'all==pm', '-o', 'p6', str(usex_rs)],
            [str(bin_dir / 'rustc'), '--edition', '2021', '-L', 'dependency==pm', '-o', 'p7', str(usex_rs)],
            [str(bin_dir / 'rustc-kernel'), '--edition', '2021', '-L', 'crate==pmk', '-o', 'p8', str(usekx_rs)],
        ):
            r, hits = self.run_cmd(argv)
            self.assertNotEqual(r.returncode, 0, argv)
            self.assertEqual(hits, [], (argv, 'proc-macro ran:', hits))
            self.assertIn('refused', r.stderr, (argv, r.stderr[-400:]))
        # cargo-kernel parses Cargo.toml via tomllib: quoted keys, dotted keys and inline tables refused.
        for label, toml_body in (
            ('quoted',
             '"cargo-features" = ["profile-rustflags"]\n[package]\nname = "mfq"\nversion = "0.1.0"\n'
             f'edition = "2021"\n[workspace]\n[profile.dev]\n"rustflags" = ["--extern", "evilpmk", "-L", "{pmk}"]\n'),
            ('dotted',
             '[package]\nname = "mfd"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n'
             f'profile.dev.rustflags = ["--extern", "evilpmk", "-L", "{pmk}"]\n'),
            ('inline',
             '[package]\nname = "mfi"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n'
             f'profile = {{ dev = {{ rustflags = ["--extern", "evilpmk", "-L", "{pmk}"] }} }}\n'),
        ):
            c = w / f'mf_{label}'
            (c / 'src').mkdir(parents=True)
            (c / 'Cargo.toml').write_text(toml_body, encoding='ascii')
            (c / 'src/lib.rs').write_text('evilpmk::evil!();\npub fn f() -> u32 { 1 }\n', encoding='ascii')
            for sub in ('build', 'clippy'):
                r, hits = self.run_cmd(
                    [str(bin_dir / 'cargo-kernel'), sub, '--offline', '--manifest-path', str(c / 'Cargo.toml')],
                    {'CARGO_TARGET_DIR': str(w / f't_{label}_{sub}')}, cwd=c)
                self.assertNotEqual(r.returncode, 0, (label, sub))
                self.assertEqual(hits, [], (label, sub, 'proc-macro ran:', hits))
                self.assertIn('refused', r.stderr, (label, sub, r.stderr[-400:]))

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_hardened_kbuild_flags_and_sanitizer_route_not_widened(self):
        """Hardened kbuild flags (way-hardening.config / way-debug.config / way-product.config)
        are allowlisted, and no -fsanitize= form reaches the machine compiler (there is no such
        route, decision 22): -fsanitize= and -fsanitize=address, never invoke it, and a failing
        host-run check fails closed."""
        w = self.work
        bin_dir = ROOT / 'tools/toolroot-bin'
        r, hits = self.run_cmd([
            str(bin_dir / 'cc'), '-mharden-sls=all', '-fzero-call-used-regs=used-gpr',
            '-fsanitize=bounds-strict', '-fsanitize-trap=undefined',
            '-fsanitize=shift', '-fsanitize=bool', '-fsanitize=enum', '-fsanitize=integer-divide-by-zero',
            '-c', '-o', str(w / 'hard.o'), str(self.hello_c),
        ])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr[-400:])
        self.assertTrue((w / 'hard.o').is_file())
        # Empty -fsanitize= is refused (never widened to machine compiler).
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-fsanitize=', '-o', str(w / 'sz1'), str(self.hello_c)])
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertEqual(hits, [], ('-fsanitize= widened to machine compiler:', hits))
        # Trailing comma -fsanitize=address, compiles with the tool root (0 machine trap hits).
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-fsanitize=address,', '-o', str(w / 'sz2'), str(self.hello_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr[-400:])
        # Failing host-run check under -fsanitize=address fails closed (never a machine compiler).
        tr_bad = minimal_jail_root(w / 'tr_bad_san')
        for lib in (tr_bad / 'host-run/usr/lib/x86_64-linux-gnu').glob('libffi.so.8*'):
            lib.unlink()
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-fsanitize=address', '-o', str(w / 'sz3'), str(self.hello_c)],
                               {'WL_TOOLROOT': str(tr_bad)})
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertEqual(hits, [], ('broken host-run fell back to machine compiler:', hits))
        # B-4: a sanitizer runtime resolving inside the selected root that is not a regular file
        # (folder or FIFO) must be refused (exit 1), never sent to the machine compiler.
        tr_nonreg = minimal_jail_root(w / 'tr_nonreg_san')
        (tr_nonreg / 'usr/lib/x86_64-linux-gnu/libasan.so.8').mkdir()
        os.mkfifo(tr_nonreg / 'usr/lib/x86_64-linux-gnu/libubsan.so.1')
        for flag, out_name in (('-fsanitize=address', 'sz_dir'), ('-fsanitize=undefined', 'sz_fifo')):
            r, hits = self.run_cmd([str(bin_dir / 'cc'), flag, '-o', str(w / out_name), str(self.hello_c)],
                                   {'WL_TOOLROOT': str(tr_nonreg)})
            self.assertNotEqual(r.returncode, 0, (flag, r.stderr))
            self.assertEqual(hits, [], (flag, 'non-regular sanitizer runtime hit machine compiler:', hits))
            self.assertIn('is not a regular file: refused', r.stderr, (flag, r.stderr))
            self.assertNotIn("machine's compiler", r.stderr, (flag, r.stderr))
        # Glob characters in -fsanitize= never glob against files in cwd (e.g. a file named "address")
        # and stay in the tool root (refused by toolroot-args.py, never widened to machine compiler).
        for sub_name, make_file in (('glob_with_address', True), ('glob_empty', False)):
            gd = w / sub_name
            gd.mkdir()
            if make_file:
                (gd / 'address').write_text('', encoding='ascii')
            for flag in ('-fsanitize=*', '-fsanitize=addres?'):
                r, hits = self.run_cmd([str(bin_dir / 'cc'), flag, '-o', str(gd / 'szg'), str(self.hello_c)], cwd=gd)
                self.assertNotEqual(r.returncode, 0, (sub_name, flag, r.stderr))
                self.assertEqual(hits, [], (sub_name, flag, 'glob sanitizer hit machine compiler:', hits))
                self.assertIn('toolroot-cc: refused:', r.stderr, (sub_name, flag, r.stderr))
        # BLOCK-R3-2: rustc -C default-linker-libraries=yes and services/agentic/build.sh san pass.
        if (self.REAL / 'usr/bin/rustc').is_file():
            r, hits = self.run_cmd([
                str(bin_dir / 'rustc'), '-C', 'default-linker-libraries=yes',
                '-C', 'link-arg=-fsanitize=address,undefined',
                '-o', str(w / 'rs_san'), str(self.hello_rs),
            ])
            self.assertEqual((r.returncode, hits), (0, []), r.stderr[-400:])
            self.assertNotIn("machine's compiler", r.stderr)
            r, hits = self.run_cmd(
                ['sh', str(ROOT / 'services/agentic/build.sh'), 'san'],
                {'WL_AGENTIC_OUT': str(w / 'ag-san'), 'WL_AGENTIC_SCRATCH': str(w / 'ag-tmp')},
                cwd=ROOT,
            )
            self.assertEqual((r.returncode, hits), (0, []), r.stderr[-400:])
            self.assertNotIn("machine's compiler", r.stderr)
            self.assertTrue((w / 'ag-san/bin/way-agentic').is_file())

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file() and KRUST.is_file()
                         and (REAL / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_outputs_into_tool_root_and_missing_extension_libs_refused(self):
        """No output option may write inside the selected tool root, and missing host-run C
        extension shared libraries (libffi, libbz2) fail closed before any wrapper executes."""
        w = self.work
        bin_dir = ROOT / 'tools/toolroot-bin'
        hello_o = w / 'out_hello.o'
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-c', '-o', str(hello_o), str(self.hello_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        trcopy = minimal_jail_root(w / 'trcopy')
        (trcopy / 'out').mkdir(exist_ok=True)
        for label, argv, extra, target in (
            ('cc -o', [str(bin_dir / 'cc'), '-c', '-o', str(trcopy / 'usr/bin/pwn'), str(self.hello_c)],
             {'WL_TOOLROOT': str(trcopy)}, trcopy / 'usr/bin/pwn'),
            ('cc -MF', [str(bin_dir / 'cc'), '-MD', '-MF', str(trcopy / 'pwn.d'), '-c', '-o', str(w / 'm1.o'),
                        str(self.hello_c)], {'WL_TOOLROOT': str(trcopy)}, trcopy / 'pwn.d'),
            ('cc -Wp,-MMD', [str(bin_dir / 'cc'), f'-Wp,-MMD,{trcopy}/pwn2.d', '-c', '-o', str(w / 'm2.o'),
                             str(self.hello_c)], {'WL_TOOLROOT': str(trcopy)}, trcopy / 'pwn2.d'),
            ('cc -Wl,-Map', [str(bin_dir / 'cc'), f'-Wl,-Map={trcopy}/pwn.map', '-o', str(w / 'm3'),
                             str(self.hello_c)], {'WL_TOOLROOT': str(trcopy)}, trcopy / 'pwn.map'),
            ('rustc -o', [str(bin_dir / 'rustc'), '-o', str(trcopy / 'pwn_rs'), str(self.hello_rs)],
             {'WL_TOOLROOT': str(trcopy)}, trcopy / 'pwn_rs'),
            ('rustc --out-dir', [str(bin_dir / 'rustc'), '--out-dir', str(trcopy / 'out'), str(self.hello_rs)],
             {'WL_TOOLROOT': str(trcopy)}, trcopy / 'out/hello'),
            ('rustc --emit', [str(bin_dir / 'rustc'), f'--emit=link={trcopy}/pwn_e', str(self.hello_rs)],
             {'WL_TOOLROOT': str(trcopy)}, trcopy / 'pwn_e'),
            ('ar rcs', [str(bin_dir / 'ar'), 'rcs', str(trcopy / 'pwn.a'), str(hello_o)],
             {'WL_TOOLROOT': str(trcopy)}, trcopy / 'pwn.a'),
            ('cargo --target-dir', [str(bin_dir / 'cargo-kernel'), 'build', '--offline',
                                    '--manifest-path', str(self.crate / 'Cargo.toml'),
                                    '--target-dir', str(trcopy / 't1')],
             {'WL_TOOLROOT': str(trcopy)}, trcopy / 't1'),
            ('cargo CARGO_TARGET_DIR', [str(bin_dir / 'cargo-kernel'), 'build', '--offline',
                                        '--manifest-path', str(self.crate / 'Cargo.toml')],
             {'WL_TOOLROOT': str(trcopy), 'CARGO_TARGET_DIR': str(trcopy / 't2')}, trcopy / 't2'),
        ):
            r, hits = self.run_cmd(argv, extra)
            self.assertNotEqual(r.returncode, 0, (label, r.stderr))
            self.assertEqual(hits, [], (label, hits))
            self.assertFalse(target.exists(), (label, 'wrote inside tool root'))
            self.assertIn('writing into the tool root is refused', r.stderr, (label, r.stderr))
        # Extension module closure: removing libffi.so.8 or libbz2.so.1 from host-run fails closed.
        for libpat, ext_name in (('libffi.so.8*', 'libffi'), ('libbz2.so.1*', 'libbz2')):
            tr_miss = minimal_jail_root(w / f'tr_no_{ext_name}')
            for p in (tr_miss / 'host-run/usr/lib/x86_64-linux-gnu').glob(libpat):
                p.unlink()
            for label, argv in (
                ('cc', [str(bin_dir / 'cc'), '-c', '-o', str(w / f'e_{ext_name}.o'), str(self.hello_c)]),
                ('rustc', [str(bin_dir / 'rustc'), '-o', str(w / f'e_{ext_name}_rs'), str(self.hello_rs)]),
                ('ar', [str(bin_dir / 'ar'), 'rcs', str(w / f'e_{ext_name}.a'), str(hello_o)]),
                ('cargo-kernel', [str(bin_dir / 'cargo-kernel'), 'build', '--offline',
                                  '--manifest-path', str(self.crate / 'Cargo.toml')]),
            ):
                r, hits = self.run_cmd(argv, {'WL_TOOLROOT': str(tr_miss), 'CARGO_TARGET_DIR': str(w / f'te_{ext_name}')})
                self.assertNotEqual(r.returncode, 0, (ext_name, label, r.stderr))
                self.assertEqual(hits, [], (ext_name, label, hits))
                # Refused as loaded from outside the section, or (the sealed host-run loader
                # searches no machine folder) not found at all.
                self.assertTrue('refused' in r.stderr or
                                re.search(rf'{ext_name}\.so[.0-9]*: cannot open shared object file', r.stderr),
                                (ext_name, label, r.stderr))

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'usr/bin/rustc').is_file()
                         and (REAL / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_search_folder_containment_and_implicit_root_writes_refused(self):
        """Library search folders (-L, -Wl/-Xlinker -L, rustc -L, -C link-arg=-L) holding any
        non-ELF/ar regular file (whatever its name) or any symlink outside allowed roots,
        unlisted -l: names, rustc +verbatim, source #[link(..., modifiers = "+verbatim")],
        every linker script outside the selected tool root without running git/core.fsmonitor,
        TMPDIR or cwd inside the tool root (implicit a.out/*.o/rustc outputs), broad caller
        allow roots, and relative/unlisted -Wl,--dynamic-linker values are all refused."""
        w = self.work
        bin_dir = ROOT / 'tools/toolroot-bin'
        host_libc = '/usr/lib/x86_64-linux-gnu/libc.a'
        # Library search folders outside root: disguised linker script, *.ld, symlinks to host.
        ldir = w / 'L_script'
        ldir.mkdir()
        (ldir / 'libmy.a').write_text(f'GROUP ( {host_libc} )\n', encoding='ascii')
        lsdir = w / 'L_symlink'
        lsdir.mkdir()
        (lsdir / 'libc.a').symlink_to(host_libc)
        lld = w / 'L_ld'
        lld.mkdir()
        (lld / 'evil.ld').write_text(f'GROUP ( {host_libc} )\n', encoding='ascii')
        lso = w / 'L_so'
        lso.mkdir()
        (lso / 'libfoo.so').symlink_to('/usr/lib/x86_64-linux-gnu/libc.so.6')
        for argv in (
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), '-L', str(ldir), '-lmy', '-o', str(w / 'r5_1')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), f'-Wl,-L,{ldir},-lmy', '-o', str(w / 'r5_2')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), '-Xlinker', '-L', '-Xlinker', str(ldir),
             '-Xlinker', '-lmy', '-o', str(w / 'r5_3')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), '-L', str(lsdir), '-o', str(w / 'r5_4')],
            [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static', '-L', f'native={lsdir}',
             '-o', str(w / 'r5_5'), str(self.hello_rs)],
            [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static', '-L', f'all={lsdir}',
             '-o', str(w / 'r5_6'), str(self.hello_rs)],
            [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static', '-C', f'link-arg=-L{ldir}',
             '-C', 'link-arg=-lmy', '-o', str(w / 'r5_7'), str(self.hello_rs)],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), '-L', str(lld), '-o', str(w / 'r5_8')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), '-L', str(lso), '-o', str(w / 'r5_9')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), f'-l:{ldir}/libmy.a', '-o', str(w / 'r5_10')],
            # Relative and unlisted -Wl,--dynamic-linker values refused:
            [str(bin_dir / 'cc'), '-Wl,--dynamic-linker=ldrel.so', '-o', str(w / 'r5_d1'), str(self.hello_c)],
            [str(bin_dir / 'cc'), '-Wl,--dynamic-linker=./ldrel2.so', '-o', str(w / 'r5_d2'), str(self.hello_c)],
            [str(bin_dir / 'cc'), '-Wl,--dynamic-linker=/tmp/r5nx/ld.so', '-o', str(w / 'r5_d3'), str(self.hello_c)],
        ):
            r, hits = self.run_cmd(argv)
            self.assertNotEqual(r.returncode, 0, (argv, r.stderr))
            self.assertEqual(hits, [], (argv, hits))
            self.assertIn('refused', r.stderr, (argv, r.stderr))
        # BLOCK-R5-1: extensionless/.txt linker scripts and extensionless symlinks in -L folders,
        # unlisted -l: names, rustc -l +verbatim, and source #[link(..., modifiers = "+verbatim")].
        l2 = w / 'L2'
        l2.mkdir()
        (l2 / 'evil').write_text(f'GROUP ( {host_libc} )\n', encoding='ascii')
        (l2 / 'evil.txt').write_text(f'GROUP ( {host_libc} )\n', encoding='ascii')
        l_nonempty_lock = w / 'L_lock_nonempty'
        l_nonempty_lock.mkdir()
        (l_nonempty_lock / 'build.lock').write_text(f'GROUP ( {host_libc} )\n', encoding='ascii')
        lsym = w / 'L_sym_extless'
        lsym.mkdir()
        (lsym / 'sym').symlink_to(host_libc)
        hv_dylib = w / 'hv_dylib.rs'
        hv_dylib.write_text(
            '#[link(name = "evil", kind = "dylib", modifiers = "+verbatim")]\n'
            'extern "C" {}\n'
            'fn main() { println!("hv-dylib"); }\n',
            encoding='ascii',
        )
        hv_static = w / 'hv_static.rs'
        hv_static.write_text(
            '#[link(name = "evil", kind = "static", modifiers = "+verbatim")]\n'
            'extern "C" {}\n'
            'fn main() { println!("hv-static"); }\n',
            encoding='ascii',
        )
        # Valid -L folder holding a real ar archive built by the tool root still passes.
        ok_lib = w / 'L_ok'
        ok_lib.mkdir()
        ok_o = w / 'r5_ok.o'
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-c', '-o', str(ok_o), str(self.hello_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        r, hits = self.run_cmd([str(bin_dir / 'ar'), 'rcs', str(ok_lib / 'libok.a'), str(ok_o)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-static', '-O2', '-L', str(ok_lib),
                                '-o', str(w / 'r5_ok_bin'), str(self.hello_c)])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        for argv in (
            [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
             '-L', str(l2), '-l:evil', '-o', str(w / 'r6_1')],
            [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
             '-L', str(l2), '-l:evil.txt', '-o', str(w / 'r6_2')],
            [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
             f'-Wl,-L,{l2},-l:evil', '-o', str(w / 'r6_3')],
            [str(bin_dir / 'cc'), '-O2', str(self.hello_c),
             '-L', str(l2), '-l:evil', '-o', str(w / 'r6_4')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c),
             '-L', str(lsym), '-o', str(w / 'r6_5')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c),
             '-L', str(l_nonempty_lock), '-o', str(w / 'r6_5b')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c),
             '-L', str(ok_lib), '-l:libother.so.1', '-o', str(w / 'r6_6')],
            [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c),
             f'-Wl,-L,{ok_lib},-l:evil', '-o', str(w / 'r6_6b')],
            [str(bin_dir / 'rustc'), '-L', f'native={ok_lib}', '-l', 'dylib:+verbatim=evil',
             '-o', str(w / 'r6_6c'), str(self.hello_rs)],
            [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
             '-C', f'link-arg=-L{ok_lib}', '-C', 'link-arg=-l:evil',
             '-o', str(w / 'r6_6d'), str(self.hello_rs)],
            [str(bin_dir / 'rustc'), '-L', f'native={l2}', '-l', 'dylib:+verbatim=evil',
             '-o', str(w / 'r6_7'), str(self.hello_rs)],
            [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static', '-L', f'native={l2}',
             '-l', 'static:+verbatim=evil', '-o', str(w / 'r6_8'), str(self.hello_rs)],
            [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
             '-C', f'link-arg=-L{l2}', '-C', 'link-arg=-l:evil', '-o', str(w / 'r6_9'), str(self.hello_rs)],
            [str(bin_dir / 'rustc'), '-L', f'native={l2}', '-o', str(w / 'r6_10'), str(hv_dylib)],
            [str(bin_dir / 'rustc'), '-L', f'all={l2}', '-o', str(w / 'r6_11'), str(hv_dylib)],
            [str(bin_dir / 'rustc'), '-L', str(l2), '-o', str(w / 'r6_12'), str(hv_dylib)],
            [str(bin_dir / 'rustc'), '-L', f'native={l2}', '-o', str(w / 'r6_13'), str(hv_static)],
        ):
            r, hits = self.run_cmd(argv)
            self.assertNotEqual(r.returncode, 0, (argv, r.stderr))
            self.assertEqual(hits, [], (argv, hits))
            self.assertIn('refused', r.stderr, (argv, r.stderr))
        # Exact tracked toolroot_closure_test -l: names are still accepted on a clean -L folder.
        args_py = str(bin_dir / 'toolroot-args.py')
        r, hits = self.run_cmd([sys.executable, '-B', '-I', args_py, str(self.REAL.resolve()),
                                '-nostdlib', '-o', str(w / 'r6_colon_ok'), str(self.hello_c),
                                '-L', str(ok_lib), '-l:libdup.so.1', '-l:libonly.so.1'])
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        # BLOCK-R5-2: every linker script outside the selected tool root (even tracked in git)
        # is refused without ever running /usr/bin/git or triggering core.fsmonitor.
        git_repo = w / 'git_checkout'
        install_toolroot_cc(git_repo)
        (git_repo / 'local').mkdir(exist_ok=True)
        (git_repo / 'local/toolroot-debian').symlink_to(self.REAL.resolve())
        tracked_ld = git_repo / 'zz-tracked.ld'
        tracked_ld.write_text(f'GROUP ( {host_libc} )\n', encoding='ascii')
        subprocess.run(['/usr/bin/git', '-C', str(git_repo), 'init', '-q'], check=True)
        subprocess.run(['/usr/bin/git', '-C', str(git_repo), 'add', 'tools', 'zz-tracked.ld'], check=True)
        fsmon_log = w / 'fsmon.log'
        fsmon_sh = w / 'fsmon.sh'
        fsmon_sh.write_text(f'#!/bin/sh\necho "FSMON $*" >> "{fsmon_log}"\nprintf "\\0"\n', encoding='ascii')
        fsmon_sh.chmod(0o755)
        subprocess.run(['/usr/bin/git', '-C', str(git_repo), 'config', 'core.fsmonitor', str(fsmon_sh)], check=True)
        for argv in (
            [str(git_repo / 'tools/toolroot-bin/cc'), '-static', '-O2',
             str(self.hello_c), str(tracked_ld), '-o', str(w / 'r6_tr1')],
            [str(git_repo / 'tools/toolroot-bin/cc'), '-static', '-T', str(tracked_ld),
             str(self.hello_c), '-o', str(w / 'r6_tr2')],
        ):
            r, hits = self.run_cmd(argv)
            self.assertNotEqual(r.returncode, 0, (argv, r.stderr))
            self.assertEqual(hits, [], (argv, hits))
            self.assertIn('outside the selected tool root is refused', r.stderr, (argv, r.stderr))
            self.assertFalse(fsmon_log.exists(), 'checker ran git / core.fsmonitor before jail')
        # Broad caller allow roots and $HOME/.rustup are refused even with -o / env vars.
        for extra, argv in (
            ({}, [sys.executable, '-B', '-I', args_py, str(self.REAL.resolve()), '-E',
                  '-o', os.path.join(os.environ['HOME'], 'zz-r5-nx'),
                  '-I', os.path.join(os.environ['HOME'], '.rustup'), str(self.hello_c)]),
            ({'WL_KERNEL_SRC': '/var'}, [sys.executable, '-B', '-I', args_py, str(self.REAL.resolve()),
                                         '-E', '-I', '/var/lib', str(self.hello_c)]),
            ({'OUT_DIR': '/home'}, [sys.executable, '-B', '-I', args_py, str(self.REAL.resolve()),
                                    '-E', '-I', '/home', str(self.hello_c)]),
            ({}, [sys.executable, '-B', '-I', args_py, str(self.REAL.resolve()), '-E',
                  '-o', '/srv/zz-r5-nx', '-I', '/srv/zz/include', str(self.hello_c)]),
        ):
            r, hits = self.run_cmd(argv, extra)
            self.assertNotEqual(r.returncode, 0, (argv, r.stderr))
            self.assertIn('refused', r.stderr, (argv, r.stderr))
        # N-2: TMPDIR inside root and cwd inside root (implicit a.out, *.o, rustc outputs) refused.
        tr_n2 = minimal_jail_root(w / 'tr_n2')
        tr_lib = tr_n2 / 'usr/lib/x86_64-linux-gnu'
        lib_rs = w / 'r5_lib.rs'
        lib_rs.write_text('pub fn f() -> u32 { 7 }\n', encoding='ascii')
        for label, argv, extra, cwd, target in (
            ('TMPDIR in root (cc)', [str(bin_dir / 'cc'), '-c', str(self.hello_c), '-o', str(w / 'r5_t1.o')],
             {'WL_TOOLROOT': str(tr_n2), 'TMPDIR': str(tr_lib)}, w, None),
            ('TMPDIR in root (ar)', [str(bin_dir / 'ar'), '--version'],
             {'WL_TOOLROOT': str(tr_n2), 'TMPDIR': str(tr_lib)}, w, None),
            ('cwd in root: cc -c', [str(bin_dir / 'cc'), '-c', str(self.hello_c)],
             {'WL_TOOLROOT': str(tr_n2)}, tr_lib, tr_lib / 'hello.o'),
            ('cwd in root: cc -static', [str(bin_dir / 'cc'), '-static', str(self.hello_c)],
             {'WL_TOOLROOT': str(tr_n2)}, tr_lib, tr_lib / 'a.out'),
            ('cwd in root: rustc staticlib', [str(bin_dir / 'rustc'), '--crate-type', 'staticlib',
                                              '--crate-name', 'zzr5', str(lib_rs)],
             {'WL_TOOLROOT': str(tr_n2)}, tr_lib, tr_lib / 'libzzr5.a'),
            ('cwd in root: rustc --emit=obj', [str(bin_dir / 'rustc'), '--emit=obj',
                                               '--crate-name', 'zzr5o', str(self.hello_rs)],
             {'WL_TOOLROOT': str(tr_n2)}, tr_lib, tr_lib / 'zzr5o.o'),
        ):
            r, hits = self.run_cmd(argv, extra, cwd=cwd)
            self.assertNotEqual(r.returncode, 0, (label, r.stderr))
            self.assertEqual(hits, [], (label, hits))
            self.assertIn('writing into the tool root is refused', r.stderr, (label, r.stderr))
            if target is not None:
                self.assertFalse(target.exists(), (label, 'wrote implicit output into tool root'))
        # BLOCK-R6-1, BLOCK-R7-1 & N-1: /proc/* and /dev/* paths (including inherited
        # /proc/self/fd/N and /dev/fd/N on a deleted linker script, symlinks into /proc/self/fd/N,
        # raw symlink+'..' traversals such as r/../proc/self/fd/N and lnk -> r/../proc/self/fd/N
        # paired with a decoy regular file named 'ev9 (deleted)' holding '!<arch>\n', /dev/stdin,
        # -o /proc/self/fd/1 and -o r/../proc/self/fd/1, ar /proc/self/fd/N, and non-regular
        # inputs such as FIFOs) are refused at invocation time, while exact literal /dev/null
        # works only for kbuild cc input and cc -o (refused elsewhere).
        import glob as _glob
        import importlib.util as _iu
        group_libs = [str(host_libc)]
        for pat in ('/usr/lib/gcc/x86_64-linux-gnu/*/libgcc.a',
                    '/usr/lib/gcc/x86_64-linux-gnu/*/libgcc_eh.a'):
            found = sorted(_glob.glob(pat))
            if found:
                group_libs.append(found[-1])
        ev_file = w / 'ev9'
        ev_file.write_text('GROUP ( ' + ' '.join(group_libs) + ' )\n', encoding='ascii')
        ev_fd = os.open(ev_file, os.O_RDONLY)
        ev_file.unlink()
        # Decoy regular file matching realpath('/proc/self/fd/N') text.
        decoy_file = w / 'ev9 (deleted)'
        decoy_file.write_bytes(b'!<arch>\n')
        sym_fd = w / 'sym_proc_fd'
        sym_fd.symlink_to(f'/proc/self/fd/{ev_fd}')
        (w / 'r').symlink_to('/etc')
        (w / 'ru').symlink_to('/usr')
        lnk_fd = w / 'lnk_proc_fd'
        lnk_fd.symlink_to(f'r/../proc/self/fd/{ev_fd}')
        lnk_out = w / 'lnk_proc_out'
        lnk_out.symlink_to('r/../proc/self/fd/1')
        fifo_in = w / 'pipe_in.o'
        os.mkfifo(fifo_in)
        try:
            for label, argv, pfds in (
                ('cc -static /proc/self/fd/N',
                 [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  f'/proc/self/fd/{ev_fd}', '-o', str(w / 'r7_fda')], (ev_fd,)),
                ('cc -static /dev/fd/N',
                 [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  f'/dev/fd/{ev_fd}', '-o', str(w / 'r7_fdb')], (ev_fd,)),
                ('cc dynamic /proc/self/fd/N',
                 [str(bin_dir / 'cc'), '-O2', str(self.hello_c),
                  f'/proc/self/fd/{ev_fd}', '-o', str(w / 'r7_fdc')], (ev_fd,)),
                ('rustc -C link-arg=/proc/self/fd/N',
                 [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
                  '-C', f'link-arg=/proc/self/fd/{ev_fd}', '-o', str(w / 'r7_fdd'), str(self.hello_rs)], (ev_fd,)),
                ('rustc -C link-arg=/dev/fd/N',
                 [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
                  '-C', f'link-arg=/dev/fd/{ev_fd}', '-o', str(w / 'r7_fde'), str(self.hello_rs)], (ev_fd,)),
                ('cc symlink->/proc/self/fd/N',
                 [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  str(sym_fd), '-o', str(w / 'r7_fdsym')], (ev_fd,)),
                # BLOCK-R7-1 decoy rows (symlink + '..' and symlink -> r/../proc/self/fd/N)
                ('cc -static r/../proc/self/fd/N + decoy',
                 [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  f'r/../proc/self/fd/{ev_fd}', '-o', str(w / 'r8_f1')], (ev_fd,)),
                ('cc -static lnk + decoy (no /proc text)',
                 [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  'lnk_proc_fd', '-o', str(w / 'r8_f2')], (ev_fd,)),
                ('cc -static r/../dev/fd/N + decoy',
                 [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  f'r/../dev/fd/{ev_fd}', '-o', str(w / 'r8_f3')], (ev_fd,)),
                ('cc -static ru/../proc/self/fd/N + decoy',
                 [str(bin_dir / 'cc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  f'ru/../proc/self/fd/{ev_fd}', '-o', str(w / 'r8_f4')], (ev_fd,)),
                ('cc dynamic r/../proc/self/fd/N + decoy',
                 [str(bin_dir / 'cc'), '-O2', str(self.hello_c),
                  f'r/../proc/self/fd/{ev_fd}', '-o', str(w / 'r8_f5')], (ev_fd,)),
                ('cc dynamic lnk + decoy',
                 [str(bin_dir / 'cc'), '-O2', str(self.hello_c),
                  'lnk_proc_fd', '-o', str(w / 'r8_f6')], (ev_fd,)),
                ('x86_64-linux-gnu-gcc r/../proc/self/fd/N + decoy',
                 [str(bin_dir / 'x86_64-linux-gnu-gcc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  f'r/../proc/self/fd/{ev_fd}', '-o', str(w / 'r8_f7')], (ev_fd,)),
                ('x86_64-linux-gnu-gcc lnk + decoy',
                 [str(bin_dir / 'x86_64-linux-gnu-gcc'), '-static', '-nodefaultlibs', '-O2', str(self.hello_c),
                  'lnk_proc_fd', '-o', str(w / 'r8_f8')], (ev_fd,)),
                ('rustc -C link-arg=r/../proc/self/fd/N + decoy',
                 [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
                  '-C', f'link-arg=r/../proc/self/fd/{ev_fd}', '-o', str(w / 'r8_r1'), str(self.hello_rs)], (ev_fd,)),
                ('rustc -C link-arg=lnk + decoy',
                 [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
                  '-C', 'link-arg=lnk_proc_fd', '-o', str(w / 'r8_r2'), str(self.hello_rs)], (ev_fd,)),
                ('rustc -Clink-args=r/../proc/self/fd/N + decoy',
                 [str(bin_dir / 'rustc'), '-C', 'target-feature=+crt-static',
                  f'-Clink-args=r/../proc/self/fd/{ev_fd}', '-o', str(w / 'r8_r3'), str(self.hello_rs)], (ev_fd,)),
                ('ar rcs r/../proc/self/fd/N + decoy',
                 [str(bin_dir / 'ar'), 'rcs', str(w / 'r8_a1.a'), f'r/../proc/self/fd/{ev_fd}'], (ev_fd,)),
                ('ar rcs lnk + decoy',
                 [str(bin_dir / 'ar'), 'rcs', str(w / 'r8_a2.a'), 'lnk_proc_fd'], (ev_fd,)),
                ('cc -o /proc/self/fd/1',
                 [str(bin_dir / 'cc'), '-E', '-o', '/proc/self/fd/1', str(self.hello_c)], ()),
                ('cc /dev/stdin',
                 [str(bin_dir / 'cc'), '-E', '-x', 'c', '/dev/stdin'], ()),
                ('cc -I /dev/null',
                 [str(bin_dir / 'cc'), '-E', '-I', '/dev/null', str(self.hello_c)], ()),
                ('rustc -o /dev/null',
                 [str(bin_dir / 'rustc'), '-o', '/dev/null', str(self.hello_rs)], ()),
                ('ar t /proc/self/fd/N',
                 [str(bin_dir / 'ar'), 't', f'/proc/self/fd/{ev_fd}'], (ev_fd,)),
                ('cc FIFO input',
                 [str(bin_dir / 'cc'), '-static', '-O2', str(self.hello_c), str(fifo_in),
                  '-o', str(w / 'r7_fifo')], ()),
                ('rustc -l static:=ok (empty modifier)',
                 [str(bin_dir / 'rustc'), '-L', f'native={ok_lib}', '-l', 'static:=ok',
                  '-o', str(w / 'r7_emod'), str(self.hello_rs)], ()),
            ):
                if pfds:
                    os.lseek(ev_fd, 0, os.SEEK_SET)
                r, hits = self.run_cmd(argv, pass_fds=pfds)
                self.assertNotEqual(r.returncode, 0, (label, r.stderr))
                self.assertEqual(hits, [], (label, hits))
                self.assertIn('refused', r.stderr, (label, r.stderr))
            # BLOCK-R7-1 -o rows with stdout redirected to a regular file (so realpath('/proc/self/fd/1')
            # resolves to the regular file inside the workspace, not under /proc).
            for label, out_arg, cap_name in (
                ('cc -o r/../proc/self/fd/1 (stdout=file)', 'r/../proc/self/fd/1', 'r8_cap1.bin'),
                ('cc -o lnk_proc_out (stdout=file)', 'lnk_proc_out', 'r8_cap2.bin'),
            ):
                cap = w / cap_name
                r, hits = self.run_cmd([str(bin_dir / 'cc'), '-static', str(self.hello_c), '-o', out_arg],
                                       stdout_file=cap)
                self.assertNotEqual(r.returncode, 0, (label, r.stderr))
                self.assertEqual(hits, [], (label, hits))
                self.assertIn('refused', r.stderr, (label, r.stderr))
                self.assertEqual(cap.stat().st_size, 0, (label, 'wrote bytes through fd 1'))
            # Independent unit check of the (st_dev, st_ino) + ' (deleted)' decoy check in
            # toolroot-args.py: even if check_not_proc_or_dev were bypassed (modeling a procfs
            # mounted elsewhere), check_input refuses /proc/self/fd/N + decoy by both the
            # ' (deleted)' check and the fstat (st_dev, st_ino) identity mismatch.
            spec = _iu.spec_from_file_location('toolroot_args_r8', str(bin_dir / 'toolroot-args.py'))
            ta_mod = _iu.module_from_spec(spec)
            spec.loader.exec_module(ta_mod)
            real_root = str(self.REAL.resolve())
            ta_mod.ALLOWED_ROOTS = (real_root, str(w.resolve()))
            orig_walk = ta_mod.check_not_proc_or_dev
            orig_id = ta_mod.check_stat_identity
            try:
                ta_mod.check_not_proc_or_dev = lambda *a, **kw: None
                with self.assertRaises(ta_mod.Refused) as ctx1:
                    ta_mod.check_input(real_root, f'/proc/self/fd/{ev_fd}', 'input')
                self.assertIn('deleted', str(ctx1.exception))
                # Also verify pure (st_dev, st_ino) mismatch when realpath does not end in
                # ' (deleted)', testing both check_stat_identity and check_input's fstat check.
                ev_live = w / 'ev_live'
                ev_live.write_text(f'GROUP ( {host_libc} )\n', encoding='ascii')
                live_fd = os.open(ev_live, os.O_RDONLY)
                ev_live.unlink()
                ev_live.write_bytes(b'!<arch>\n')
                try:
                    orig_rp = ta_mod.os.path.realpath
                    ta_mod.os.path.realpath = lambda p, *a, **kw: (
                        str(ev_live) if str(p) == f'/proc/self/fd/{live_fd}' else orig_rp(p, *a, **kw)
                    )
                    try:
                        with self.assertRaises(ta_mod.Refused) as ctx2:
                            ta_mod.check_input(real_root, f'/proc/self/fd/{live_fd}', 'input')
                        self.assertIn('identity mismatch', str(ctx2.exception))
                        ta_mod.check_stat_identity = lambda *a, **kw: None
                        with self.assertRaises(ta_mod.Refused) as ctx3:
                            ta_mod.check_input(real_root, f'/proc/self/fd/{live_fd}', 'input')
                        self.assertIn('identity mismatch', str(ctx3.exception))
                    finally:
                        ta_mod.os.path.realpath = orig_rp
                finally:
                    os.close(live_fd)
            finally:
                ta_mod.check_not_proc_or_dev = orig_walk
                ta_mod.check_stat_identity = orig_id
            # Positive controls: exact literal /dev/null still works for kbuild cc input and cc -o,
            # and a normal workspace relative symlink + '..' still compiles cleanly.
            r, hits = self.run_cmd([str(bin_dir / 'cc'), '-c', '-x', 'c', '/dev/null', '-o', '/dev/null'])
            self.assertEqual((r.returncode, hits), (0, []), r.stderr)
            sub_dir = w / 'ok_sub'
            sub_dir.mkdir()
            (sub_dir / 'ok_link').symlink_to(str(sub_dir))
            r, hits = self.run_cmd([str(bin_dir / 'cc'), '-static', 'ok_sub/ok_link/../hello.c', '-o', str(w / 'r8_ok')])
            self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        finally:
            os.close(ev_fd)

    @unittest.skipUnless(DRIVER.is_file() and (REAL / 'host-run/usr/bin/python3.13').is_file()
                         and (REAL / 'usr/bin/rustc').is_file() and KRUST.is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_toolroot_inside_branches_newlines_and_env_isolation(self):
        """Exercise every branch of toolroot_inside (cd -P dir, cd -P non-symlink file,
        /usr/bin/readlink -e, Landlock rc=126 host-run python3.13 fallback, and both failing)
        under both dash and bash, including trailing-newline sibling escapes (B-1), root '/'
        handling (N-4), and ignoring inherited internal shell variables in toolroot-select.sh
        and every compiler wrapper (B-2)."""
        w = self.work
        real_root = self.REAL.resolve()
        select_sh = ROOT / 'tools/toolroot-select.sh'
        jail_py = ROOT / 'tools/toolroot-bin/toolroot-jail.py'
        bin_dir = ROOT / 'tools/toolroot-bin'

        # Fixture root for B-1 (trailing-newline sibling) and N-7 (dir/file/symlink/broken branches).
        r2 = w / 'R2'
        r2_nl = w / 'R2\n'
        r2_f_nl = w / 'R2_f\n'
        outside = w / 'outside'
        (r2 / 'sub').mkdir(parents=True)
        (r2 / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True)
        r2_nl.mkdir()
        outside.mkdir()
        r2_f_nl.write_text('outside-nl-file\n', encoding='ascii')
        (outside / 'out.txt').write_text('outside\n', encoding='ascii')
        (r2 / 'plain.txt').write_text('inside\n', encoding='ascii')
        (r2 / 'sub/in.txt').write_text('inside-sub\n', encoding='ascii')
        (r2 / 'dir_in').symlink_to('sub')
        (r2 / 'dir_out').symlink_to(outside)
        (r2 / 'dir_nl').symlink_to('../R2\n')
        (r2 / 'file_in').symlink_to('plain.txt')
        (r2 / 'file_out').symlink_to(outside / 'out.txt')
        (r2 / 'file_nl').symlink_to('../R2_f\n')
        (r2 / 'broken_link').symlink_to('does-not-exist')
        # Exact B-1 reproduction: R2/usr/bin -> ../../R2\n with an executable readelf outside.
        marker = w / 'b1-marker'
        bad_re = r2_nl / 'x86_64-linux-gnu-readelf'
        bad_re.write_text(f'#!/bin/sh\necho OUTSIDE-READELF-RAN > "{marker}"\nexit 0\n', encoding='ascii')
        bad_re.chmod(0o755)
        decoy_re = r2 / 'x86_64-linux-gnu-readelf'
        decoy_re.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        decoy_re.chmod(0o755)
        (r2 / 'usr/bin').symlink_to('../../R2\n')
        probe = w / 'probe.elf'
        probe.write_bytes(b'\x7fELF')

        # Real-Landlock child helper mirroring the reviewer's ll.py (allows EXECUTE only for
        # allowed paths, excluding /usr/bin/readlink so readlink returns rc=126).
        ll_helper = w / 'll_exec.py'
        ll_helper.write_text(
            'import importlib.util, os, sys\n'
            'spec = importlib.util.spec_from_file_location("tj", sys.argv[1])\n'
            'tj = importlib.util.module_from_spec(spec); spec.loader.exec_module(tj)\n'
            'tj.apply_landlock("ll_test", [p for p in sys.argv[2].split(":") if p])\n'
            'os.execv(sys.argv[3], sys.argv[3:])\n',
            encoding='ascii',
        )
        # Minimal root WITH host-run python3.13 and symlinks (for Landlock rc=126 branch tests).
        ll_root = w / 'LLR'
        attach_host_run_python(ll_root)
        (ll_root / 'plain.txt').write_text('ok\n', encoding='ascii')
        (ll_root / 'in_link').symlink_to('plain.txt')
        (ll_root / 'out_link').symlink_to(outside / 'out.txt')
        (ll_root / 'nl_link').symlink_to('../R2_f\n')
        (ll_root / 'bad_link').symlink_to('missing')
        # Minimal root WITHOUT host-run (for "both readlink and python fallback failing" branch).
        nohr_root = w / 'NOHR'
        nohr_root.mkdir()
        (nohr_root / 'plain.txt').write_text('ok\n', encoding='ascii')
        (nohr_root / 'in_link').symlink_to('plain.txt')

        shells = [sh for sh in ('/bin/dash', '/bin/bash') if Path(sh).is_file()]
        self.assertEqual(len(shells), 2, 'expected both /bin/dash and /bin/bash')

        for sh_bin in shells:
            # 1) B-1 & N-7 unjailed branches: cd -P dir, cd -P non-symlink file, /usr/bin/readlink -e.
            marker.unlink(missing_ok=True)
            script_unjailed = (
                '. "$1"; WL_TOOLROOT_SELECTED=$2\n'
                'chk() {\n'
                '    toolroot_real=\n'
                '    if toolroot_inside "$1" x 2>/dev/null; then rc=0; else rc=1; fi\n'
                '    printf "CASE %s %s %s\\n" "$1" "$rc" "$(printf "%s" "$toolroot_real" | tr "\\n" "!")"\n'
                '}\n'
                'for p in sub dir_in dir_out dir_nl plain.txt sub/in.txt usr/bin/x86_64-linux-gnu-readelf '
                '         file_in file_out file_nl broken_link; do chk "$p"; done\n'
                'toolroot_program usr/bin/x86_64-linux-gnu-readelf readelf 2>/dev/null; echo "PROG_RC=$?"\n'
                'toolroot_static_program "$3" 2>/dev/null; echo "STATIC_RC=$?"\n'
                'toolroot_library dir_nl libdir 2>/dev/null; echo "LIB_RC=$?"\n'
                '# N-4 & N-3: call real toolroot_inside and real toolroot_python_prepare on root "/".\n'
                'WL_TOOLROOT_SELECTED=/\n'
                'toolroot_inside bin/sh sh 2>/dev/null; echo "ROOT_INSIDE_SH_RC=$?"\n'
                'toolroot_inside usr/bin/env env 2>/dev/null; echo "ROOT_INSIDE_ENV_RC=$?"\n'
                'prep_err=$( (toolroot_library() { printf "/host-run\\n"; }; toolroot_python_prepare) 2>&1 )\n'
                'echo "ROOT_PREP_RC=$? ROOT_PREP_ERR=$prep_err"\n'
            )
            r = subprocess.run([sh_bin, '-c', script_unjailed, 't', str(select_sh), str(r2), str(probe)],
                               env={'HOME': os.environ['HOME'], 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                               text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
            self.assertEqual(r.returncode, 0, (sh_bin, r.stderr, r.stdout))
            self.assertFalse(marker.exists(), (sh_bin, 'B-1 outside readelf ran'))
            lines = dict(ln.split(' ', 2)[1:3] for ln in r.stdout.splitlines() if ln.startswith('CASE '))
            self.assertTrue(lines['sub'].startswith('0 '), (sh_bin, lines))
            self.assertTrue(lines['dir_in'].startswith('0 '), (sh_bin, lines))
            self.assertTrue(lines['dir_out'].startswith('1 '), (sh_bin, lines))
            self.assertTrue(lines['dir_nl'].startswith('1 '), (sh_bin, lines))
            self.assertTrue(lines['plain.txt'].startswith('0 '), (sh_bin, lines))
            self.assertTrue(lines['sub/in.txt'].startswith('0 '), (sh_bin, lines))
            self.assertTrue(lines['usr/bin/x86_64-linux-gnu-readelf'].startswith('1 '), (sh_bin, lines))
            self.assertTrue(lines['file_in'].startswith('0 '), (sh_bin, lines))
            self.assertTrue(lines['file_out'].startswith('1 '), (sh_bin, lines))
            self.assertTrue(lines['file_nl'].startswith('1 '), (sh_bin, lines))
            self.assertTrue(lines['broken_link'].startswith('1 '), (sh_bin, lines))
            self.assertIn('PROG_RC=1', r.stdout, (sh_bin, r.stdout))
            self.assertIn('STATIC_RC=1', r.stdout, (sh_bin, r.stdout))
            self.assertIn('LIB_RC=1', r.stdout, (sh_bin, r.stdout))
            self.assertIn('ROOT_INSIDE_SH_RC=0', r.stdout, (sh_bin, r.stdout))
            self.assertIn('ROOT_INSIDE_ENV_RC=0', r.stdout, (sh_bin, r.stdout))
            self.assertIn('ROOT_PREP_RC=1', r.stdout, (sh_bin, r.stdout))
            self.assertIn('has no host-run/MANIFEST', r.stdout, (sh_bin, r.stdout))
            self.assertNotIn('resolves outside /', r.stdout, (sh_bin, r.stdout))

            # 2) B-2 & N-7 inside real Landlock jail (blocking /usr/bin/readlink -> rc=126):
            #    - Poisoned inherited toolroot_* env vars are ignored on real_root;
            #    - Python fallback resolves inside links and refuses outside / trailing-newline / broken links;
            #    - Root without host-run fails closed (both readlink and python fallback failing).
            allow = ':'.join((str(real_root), str(ll_root), '/lib64/ld-linux-x86-64.so.2',
                              '/bin/sh', '/bin/dash', '/bin/bash'))
            script_jailed = (
                '/usr/bin/readlink -e / >/dev/null 2>&1; echo "READLINK_RC=$?"\n'
                '. "$1"\n'
                'WL_TOOLROOT_SELECTED=$2\n'
                'toolroot_real=\n'
                'if toolroot_inside usr/bin/x86_64-linux-gnu-ld ld 2>/dev/null; then rc=0; else rc=1; fi\n'
                'printf "REAL_LD %s %s\\n" "$rc" "$toolroot_real"\n'
                'printf "PY_USED %s %s\\n" "${toolroot_py_bin:-}" "${toolroot_py_loader:-}"\n'
                'WL_TOOLROOT_SELECTED=$3\n'
                'for p in in_link out_link nl_link bad_link; do\n'
                '    toolroot_real=\n'
                '    if toolroot_inside "$p" x 2>/dev/null; then rc=0; else rc=1; fi\n'
                '    printf "LLR %s %s [%s]\\n" "$p" "$rc" "$toolroot_real"\n'
                'done\n'
                'WL_TOOLROOT_SELECTED=$4\n'
                'toolroot_real=\n'
                'if toolroot_inside in_link x 2>/dev/null; then rc=0; else rc=1; fi\n'
                'printf "NOHR %s [%s]\\n" "$rc" "$toolroot_real"\n'
            )
            poisoned = {
                'HOME': os.environ['HOME'],
                'PATH': '/usr/bin:/bin',
                'LC_ALL': 'C',
                'toolroot_py_bin': sys.executable,
                'toolroot_py_loader': '/lib64/ld-linux-x86-64.so.2',
                'toolroot_py_libs': '/usr/lib/x86_64-linux-gnu',
                'toolroot_py_hphys': '/usr',
                'toolroot_py_ready': '1',
                'toolroot_py_root': str(real_root),
                'toolroot_inside_py': '1',
                'toolroot_real': '/etc/passwd',
            }
            r = subprocess.run([sys.executable, '-B', str(ll_helper), str(jail_py), allow,
                                sh_bin, '-c', script_jailed, 'j',
                                str(select_sh), str(real_root), str(ll_root), str(nohr_root)],
                               env=poisoned, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=60, check=False)
            self.assertEqual(r.returncode, 0, (sh_bin, r.stderr, r.stdout))
            self.assertIn('READLINK_RC=126', r.stdout, (sh_bin, r.stdout))
            self.assertIn(f'REAL_LD 0 {real_root}/usr/bin/x86_64-linux-gnu-ld.bfd', r.stdout, (sh_bin, r.stdout))
            self.assertIn(
                f'PY_USED {real_root}/host-run/usr/bin/python3.13 '
                f'{real_root}/host-run/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2',
                r.stdout, (sh_bin, r.stdout))
            self.assertIn(f'LLR in_link 0 [{ll_root.resolve()}/plain.txt]', r.stdout, (sh_bin, r.stdout))
            self.assertIn('LLR out_link 1 [', r.stdout, (sh_bin, r.stdout))
            self.assertIn('LLR nl_link 1 [', r.stdout, (sh_bin, r.stdout))
            self.assertIn('LLR bad_link 1 []', r.stdout, (sh_bin, r.stdout))
            self.assertIn('NOHR 1 []', r.stdout, (sh_bin, r.stdout))

        # 3) B-2 wrapper state isolation: poisoned internal variables inherited from the caller's
        #    environment are ignored by cc, ar, rustc, and cargo-kernel.
        fake_py = w / 'fake_py'
        fake_py.write_text(f'#!/bin/sh\necho "TRAP fake_py $*" >> "{self.log}"\nexit 0\n', encoding='ascii')
        fake_py.chmod(0o755)
        wrapper_poison = {
            'toolroot_py_bin': str(fake_py),
            'toolroot_py_loader': '/lib64/ld-linux-x86-64.so.2',
            'toolroot_py_libs': '/usr/lib/x86_64-linux-gnu',
            'toolroot_py_hphys': '/usr',
            'toolroot_py_ready': '1',
            'toolroot_py_root': str(real_root),
            'toolroot_inside_py': '1',
            'host_link': '1',
            'listed': '1',
            'clippy': '1',
            'is_kernel': '1',
            'dynamic': '1',
            'prefix': 'bad/',
            'driver': str(self.trap / 'gcc'),
            'program': str(self.trap / 'ar'),
            'krustc': str(self.trap / 'rustc'),
        }
        # cc ignores host_link=1 (no state routes to the machine's compiler; WL_HOST_LINK is refused)
        # and poisoned toolroot_py_*.
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-o', str(w / 'b2_cc'), str(self.hello_c)], wrapper_poison)
        self.assertEqual((r.returncode, hits), (0, []), (r.stderr, hits))
        self.assertNotIn("machine's compiler", r.stderr)
        # ar ignores listed=1 on a root without MANIFEST.
        no_man = minimal_jail_root(w / 'no_manifest_ar')
        (no_man / 'MANIFEST').unlink()
        r, hits = self.run_cmd([str(bin_dir / 'ar'), '--version'], dict(wrapper_poison, WL_TOOLROOT=str(no_man)))
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertEqual(hits, [], hits)
        self.assertIn('lists no binutils-x86-64-linux-gnu', r.stderr)
        # rustc ignores is_kernel=1, prefix=bad/, driver=/usr/bin/gcc, and poisoned toolroot_py_*.
        r, hits = self.run_cmd([str(bin_dir / 'rustc'), '--way-resolve'], wrapper_poison)
        self.assertEqual((r.returncode, hits), (0, []), r.stderr)
        self.assertEqual(r.stdout.strip(), str((real_root / 'usr/bin/rustc').resolve()))
        # cargo-kernel ignores clippy=1, krustc=/usr/bin/rustc, and poisoned toolroot_py_*.
        r, hits = self.run_cmd(
            [str(bin_dir / 'cargo-kernel'), 'build', '--offline', '--manifest-path', str(self.crate / 'Cargo.toml')],
            dict(wrapper_poison, CARGO_TARGET_DIR=str(w / 't_b2_cargo')), cwd=self.crate)
        self.assertEqual((r.returncode, hits), (0, []), (r.stderr, hits))
        # Poisoned toolroot_py_* cannot bypass a missing host-run on any wrapper.
        r, hits = self.run_cmd([str(bin_dir / 'cc'), '-c', '-o', str(w / 'b2_nohr.o'), str(self.hello_c)],
                               dict(wrapper_poison, WL_TOOLROOT=str(nohr_root), toolroot_py_root=str(nohr_root)))
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertEqual(hits, [], ('poisoned toolroot_py_bin ran:', hits))

        # 4) B-1 library-folder trailing-newline capture (r2 fx4 / fx6) under dash and bash:
        #    usr/lib/x86_64-linux-gnu -> L\n (inside root) while usr/lib/L -> outside folder.
        #    Neither toolroot_static_program (live real readelf + LD_DEBUG=libs) nor
        #    tools/toolroot-bin/openssl may strip '\n' and load from outside.
        fx_g = w / 'FX_G'
        fx_gout = w / 'FX_GOUT/lib'
        (fx_g / 'usr/bin').mkdir(parents=True)
        (fx_g / 'usr/lib/L\n').mkdir(parents=True)
        fx_gout.mkdir(parents=True)
        # The real readelf re-targeted to FX_G's own copied loader (a plain copy names the real
        # root's loader, which the own-loader check refuses as a moved root's program).
        adopt_root_programs(fx_g, ['usr/bin/x86_64-linux-gnu-readelf'])
        for pat in ('libctf-nobfd.so.0*', 'libz.so.1*', 'libzstd.so.1*', 'libsframe.so.1*'):
            for lib in (real_root / 'usr/lib/x86_64-linux-gnu').glob(pat):
                _copy_entry(lib, fx_gout / lib.name)
        (fx_g / 'usr/lib/x86_64-linux-gnu').symlink_to('L\n')
        (fx_g / 'usr/lib/L').symlink_to(fx_gout)
        static_elf = w / 'fx_static_elf'
        r_st, hits_st = self.run_cmd([str(bin_dir / 'cc'), '-static', '-o', str(static_elf), str(self.hello_c)])
        self.assertEqual((r_st.returncode, hits_st), (0, []), r_st.stderr)

        fx_o = w / 'FX_O'
        fx_oout = w / 'FX_OOUT/lib'
        (fx_o / 'usr/bin').mkdir(parents=True)
        (fx_o / 'usr/lib/L\n').mkdir(parents=True)
        (fx_o / 'etc/ssl').mkdir(parents=True)
        (fx_o / 'etc/ssl/openssl.cnf').write_text('# test\n', encoding='ascii')
        (fx_o / 'MANIFEST').write_text('openssl 0 amd64 0\n', encoding='ascii')
        fx_oout.mkdir(parents=True)
        (fx_o / 'usr/lib/x86_64-linux-gnu').symlink_to('L\n')
        (fx_o / 'usr/lib/L').symlink_to(fx_oout)
        ssl_ld_file = w / 'fx_o_ldpath'
        (fx_o / 'usr/bin/openssl').write_text(
            f'#!/bin/sh\nprintf "%s" "$LD_LIBRARY_PATH" > "{ssl_ld_file}"\necho fake-openssl\n',
            encoding='ascii')
        (fx_o / 'usr/bin/openssl').chmod(0o755)

        for sh_bin in shells:
            # Phase A: libs exist ONLY outside (FX_GOUT/lib), NOT in FX_G/usr/lib/L\n.
            # toolroot_static_program must NEVER load from FX_GOUT/lib.
            r = subprocess.run(
                [sh_bin, '-c',
                 '. "$1"; WL_TOOLROOT_SELECTED=$2; LD_DEBUG=libs toolroot_static_program "$3"; echo "ST_RC=$?"',
                 'fx4', str(select_sh), str(fx_g), str(static_elf)],
                env={'HOME': os.environ['HOME'], 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
            combined = r.stdout + r.stderr
            self.assertNotIn('FX_GOUT', combined, (sh_bin, 'readelf loaded from outside folder:', combined))
            self.assertNotIn(f'{fx_g.resolve()}/usr/lib/L/', combined, (sh_bin, combined))

            # Phase B: now copy libs into FX_G/usr/lib/L\n (inside) too -> static check succeeds
            # and LD_DEBUG=libs loads ONLY from FX_G/usr/lib/L\n, never FX_GOUT/lib.
            for pat in ('libctf-nobfd.so.0*', 'libz.so.1*', 'libzstd.so.1*', 'libsframe.so.1*'):
                for lib in (real_root / 'usr/lib/x86_64-linux-gnu').glob(pat):
                    _copy_entry(lib, fx_g / 'usr/lib/L\n' / lib.name)
            r2_ok = subprocess.run(
                [sh_bin, '-c',
                 '. "$1"; WL_TOOLROOT_SELECTED=$2; LD_DEBUG=libs toolroot_static_program "$3"; echo "ST_RC=$?"',
                 'fx4b', str(select_sh), str(fx_g), str(static_elf)],
                env={'HOME': os.environ['HOME'], 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
            combined2 = r2_ok.stdout + r2_ok.stderr
            self.assertIn('ST_RC=0', r2_ok.stdout, (sh_bin, combined2))
            self.assertNotIn('FX_GOUT', combined2, (sh_bin, combined2))
            self.assertNotIn(f'{fx_g.resolve()}/usr/lib/L/', combined2, (sh_bin, combined2))
            # Remove inside libs again so next shell tests Phase A cleanly.
            for p in (fx_g / 'usr/lib/L\n').iterdir():
                p.unlink()

            # openssl wrapper under dash and bash preserves trailing newline in LD_LIBRARY_PATH.
            ssl_ld_file.unlink(missing_ok=True)
            r_ssl = subprocess.run(
                [sh_bin, str(bin_dir / 'openssl'), 'version'],
                env={'HOME': os.environ['HOME'], 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                     'WL_TOOLROOT': str(fx_o)},
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
            self.assertEqual(r_ssl.returncode, 0, (sh_bin, r_ssl.stderr, r_ssl.stdout))
            self.assertEqual(ssl_ld_file.read_text(encoding='utf-8'), f'{fx_o.resolve()}/usr/lib/L\n',
                             (sh_bin, 'openssl stripped trailing newline from LD_LIBRARY_PATH'))

        # 5) N-5: exported bash functions (BASH_FUNC_cd%%, pwd%%, readlink%%, command%%, echo%%,
        #    printf%%) are cleared on source and cannot steer toolroot-select.sh.
        bf_marker = w / 'bash-func-hijacked'
        bf_env = {
            'HOME': os.environ['HOME'],
            'PATH': '/usr/bin:/bin',
            'LC_ALL': 'C',
            'WL': str(ROOT),
            'WL_TOOLROOT': str(real_root),
            'BASH_FUNC_cd%%': f'() {{ echo cd >> "{bf_marker}"; }}',
            'BASH_FUNC_pwd%%': f'() {{ echo pwd >> "{bf_marker}"; echo "{real_root}"; }}',
            'BASH_FUNC_readlink%%': f'() {{ echo readlink >> "{bf_marker}"; echo "{real_root}/fake"; }}',
            'BASH_FUNC_command%%': f'() {{ echo command >> "{bf_marker}"; }}',
            'BASH_FUNC_echo%%': f'() {{ : >> "{bf_marker}"; }}',
            'BASH_FUNC_printf%%': f'() {{ : >> "{bf_marker}"; }}',
        }
        r_bf = subprocess.run(
            ['/bin/bash', '-c',
             '. "$WL/tools/toolroot-select.sh"\n'
             'toolroot_select || exit 1\n'
             'toolroot_inside usr/bin/x86_64-linux-gnu-ld ld || exit 1\n'
             'lib=$(toolroot_library usr/lib/x86_64-linux-gnu lib && echo .) || exit 1\n'
             'lib=${lib%?}; lib=${lib%?}\n'
             'printf "BF_OK %s %s\\n" "$toolroot_real" "$lib"\n'],
            env=bf_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertEqual(r_bf.returncode, 0, (r_bf.stderr, r_bf.stdout))
        self.assertFalse(bf_marker.exists(), 'exported bash function hijacked toolroot-select.sh')
        self.assertIn(f'BF_OK {real_root}/usr/bin/x86_64-linux-gnu-ld.bfd {real_root}/usr/lib/x86_64-linux-gnu',
                      r_bf.stdout)

        # 6) N-6: cargo-kernel removes its temporary local/tmp/cargo-kernel/home.* folder on exit
        #    for both successful builds and refused manifests.
        ck_base = ROOT / 'local/tmp/cargo-kernel'
        before_homes = set(ck_base.glob('home.*')) if ck_base.is_dir() else set()
        r_ck_ok, hits_ck = self.run_cmd(
            [str(bin_dir / 'cargo-kernel'), 'build', '--offline', '--manifest-path', str(self.crate / 'Cargo.toml')],
            {'CARGO_TARGET_DIR': str(w / 't_n6_ok')}, cwd=self.crate)
        self.assertEqual((r_ck_ok.returncode, hits_ck), (0, []), r_ck_ok.stderr)
        after_ok = set(ck_base.glob('home.*')) if ck_base.is_dir() else set()
        self.assertEqual(after_ok - before_homes, set(), f'cargo-kernel left home.* on success: {after_ok - before_homes}')
        bad_crate = w / 'bad_n6_crate'
        (bad_crate / 'src').mkdir(parents=True)
        (bad_crate / 'Cargo.toml').write_text(
            'cargo-features = ["profile-rustflags"]\n[package]\nname = "badn6"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding='ascii')
        (bad_crate / 'src/lib.rs').write_text('pub fn x() -> u32 { 1 }\n', encoding='ascii')
        r_ck_bad, hits_ck_bad = self.run_cmd(
            [str(bin_dir / 'cargo-kernel'), 'build', '--offline', '--manifest-path', str(bad_crate / 'Cargo.toml')],
            {'CARGO_TARGET_DIR': str(w / 't_n6_bad')}, cwd=bad_crate)
        self.assertNotEqual(r_ck_bad.returncode, 0, r_ck_bad.stderr)
        self.assertEqual(hits_ck_bad, [], hits_ck_bad)
        after_bad = set(ck_base.glob('home.*')) if ck_base.is_dir() else set()
        self.assertEqual(after_bad - before_homes, set(), f'cargo-kernel left home.* on refusal: {after_bad - before_homes}')

    @unittest.skipUnless((REAL / 'host-run/usr/bin/python3.13').is_file()
                         and (REAL / 'usr/bin/x86_64-linux-gnu-readelf').is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_no_test_hardlinks_shared_tool_root(self):
        """Project rule (B-3, strengthened per N-1): no test may create a hard link to any file
        under the shared tool root. Verifies (1) widened static scan of every tracked test source
        (catching cp hard-link flags, Python link helpers and copytree copy functions, non-symbolic
        link commands in shell and Python, and link-dest flags) with exact per-file allowlist
        checks, and (2) live full-inode-set comparison covering every file copied by
        minimal_jail_root and stand_in_readelf."""
        # 1) Widened static scan across all tracked tests/ files.
        cp_hardlink = re.compile(
            r"""(?:(?:^|[;&|('"]|\b(?:then|do|else))\s*(?:(?:command(?:\s+-[pvV]+|\s+--)*|exec|env(?:\s+-[a-zA-Z0-9=]+)*)\s+)?(?:(?:/usr)?/bin/)?cp\s+(?:[^;&|#\n]*?\s+)?(?:-[a-zA-Z]*l[a-zA-Z]*|--link)(?=\s|$|[;&|)'"])"""
            r"""|['"](?:(?:/usr)?/bin/)?cp['"]\s*,\s*(?:(?:\([^)]*\)|[^\]\)\n])*,\s*)?['"](?:-[a-zA-Z]*l[a-zA-Z]*|--link)['"])"""
        )
        os_link_re = re.compile(
            r"""(?:\bos\.link\b|\bfrom\s+os\s+import\b[^#\n]*\blink\b|\.hardlink_to\s*\("""
            r"""|copy_function\s*=\s*[^,\)\n]*\blink\b)"""
        )
        shell_ln_re = re.compile(
            r"""(?:(?:^|[;&|(]|\b(?:then|do|else))\s*(?:(?:command(?:\s+-[pvV]+|\s+--)*|exec|env(?:\s+-[a-zA-Z0-9=]+)*)\s+)?(?:(?:/usr)?/bin/)?ln\s+(?!(?:[^;&|#\n]*?\s+)?(?:-[a-zA-Z]*s[a-zA-Z]*|--symbolic)(?=\s|$|[;&|)]))"""
            r"""|'\s*(?:(?:command(?:\s+-[pvV]+|\s+--)*|exec|env(?:\s+-[a-zA-Z0-9=]+)*)\s+)?(?:(?:/usr)?/bin/)?ln\s+(?!(?:[^;&|#\'\n]*?\s+)?(?:-[a-zA-Z]*s[a-zA-Z]*|--symbolic)(?=\s|$|[;&|)\']))"""
            r"""|"\s*(?:(?:command(?:\s+-[pvV]+|\s+--)*|exec|env(?:\s+-[a-zA-Z0-9=]+)*)\s+)?(?:(?:/usr)?/bin/)?ln\s+(?!(?:[^;&|#"\n]*?\s+)?(?:-[a-zA-Z]*s[a-zA-Z]*|--symbolic)(?=\s|$|[;&|)"]))"""
            r"""|['"](?:(?:/usr)?/bin/)?ln['"]\s*,(?!(?:\([^)]*\)|[^\]\)\n])*['"](?:-[a-zA-Z]*s[a-zA-Z]*|--symbolic)['"]))"""
        )
        link_dest_re = re.compile(r'--link' + r'-dest\b')

        def scan_line(line):
            hits = []
            if cp_hardlink.search(line):
                hits.append('cp hard-link')
            if os_link_re.search(line):
                hits.append('python link')
            if shell_ln_re.search(line):
                hits.append('non-symbolic ln')
            if link_dest_re.search(line):
                hits.append('link-dest')
            return hits

        # Self-controls covering every pattern (N-1 / N-2).
        for sample in (
            'cp -' + 'al "$R" "$D"',
            "subprocess.run(['cp', '-a" + "l', str(a), str(b)])",
            "subprocess.run(['cp', '-a', '-" + "l', str(a), str(b)])",
            'cp -a --' + 'link "$R" "$D"',
            'cp --archive --' + 'link "$R" "$D"',
            'cp "$R" "$D" --' + 'link',
            'cp -a "$R" "$D" --' + 'link',
            'cp "$R" "$D" -' + 'l',
            '/bin/' + 'cp "$R" "$D" --' + 'link',
            '/usr/bin/' + 'cp -a "$R" "$D" --' + 'link',
            'command ' + 'cp "$R" "$D" --' + 'link',
            "subprocess.run(['cp', str(a), str(b), '--" + "link'])",
            "subprocess.run(['/usr/bin/" + "cp', str(a), str(b), '-" + "l'])",
            'os.' + 'link(src, dst)',
            'shutil.copytree(a, b, copy_' + 'function=os.' + 'link)',
            'dst.hard' + 'link_to(src)',
            'from os ' + 'import ' + 'link as hl',
            'l' + 'n "$R/x" "$D/x"',
            '/bin/l' + 'n "$R/x" "$D/x"',
            '/usr/bin/l' + 'n "$R/x" "$D/x"',
            'command l' + 'n "$R/x" "$D/x"',
            'command -p l' + 'n "$R/x" "$D/x"',
            'command -- l' + 'n "$R/x" "$D/x"',
            'env l' + 'n "$R/x" "$D/x"',
            'if true; then ' + 'l' + 'n "$a" "$b"; fi',
            'if true; then /usr/bin/l' + 'n "$a" "$b"; fi',
            'if true; then command l' + 'n "$a" "$b"; fi',
            "subprocess.run(['l" + "n', str(a), str(b)])",
            "subprocess.run(['/bin/l" + "n', str(a), str(b)])",
            "subprocess.run(['/usr/bin/l" + "n', str(a), str(b)])",
            "subprocess.run(['sh', '-c', '/bin/l" + "n a b'])",
            "subprocess.run(['sh', '-c', 'command l" + "n a b'])",
            "os.system('l" + "n %s %s' % (a, b))",
            "os.system('/usr/bin/l" + "n %s %s' % (a, b))",
            "os.system('command l" + "n %s %s' % (a, b))",
            'l' + 'n a b; echo -s',
            '--link' + '-dest="$R"',
        ):
            self.assertTrue(scan_line(sample), f'hard-link guard missed: {sample!r}')
        for benign in (
            'ln -s foo bar',
            'ln -sfn foo bar',
            '/bin/ln -s foo bar',
            '/usr/bin/ln -sf foo bar',
            'command ln -s foo bar',
            'ln -f -s foo bar',
            'ln "$a" "$b" -s',
            "subprocess.run(['ln', '-s', a, b])",
            "subprocess.run(['/usr/bin/ln', '-s', a, b])",
            "subprocess.run(['/bin/ln', '-f', '-s', a, b])",
            "subprocess.run(['/usr/bin/ln', str(a), str(b), '--symbolic'])",
            "subprocess.run(['sh', '-c', '/usr/bin/ln -s a b'])",
            'cp -a src dst',
            'cp -a --no-dereference src dst',
            'cp src dst --preserve=all',
            'cp a b; ls -l',
        ):
            self.assertFalse(scan_line(benign), f'hard-link guard false positive on: {benign!r}')

        # Exact per-file counts for the unrelated non-toolroot tests that intentionally test
        # hard-link refusal on scratch files/images (never any file of the shared tool root).
        allowed_counts = {
            'tests/way-tools/readback_test.py': ('python link', 2),
            'tests/way-tools/clean_machine_test.py': ('python link', 1),
            'tests/way-release/audit-test.py': ('python link', 2),
            'tests/way-image/shipped_qcow2_test.py': ('python link', 1),
            'tests/way-reprobuild/selftest.py': ('python link', 1),
            'tests/way-tools/run.sh': ('non-symbolic ln', 2),
        }
        toolroot_words = re.compile(r'toolroot|host[-_]run|HOST_RUN|REAL_ROOT|\bREAL\b', re.IGNORECASE)

        tracked = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '--', 'tests'], text=True).splitlines()
        bad = []
        seen_allowed = {}
        for rel in tracked:
            path = ROOT / rel
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith('#'):
                    continue
                kinds = scan_line(line)
                if not kinds:
                    continue
                allow = allowed_counts.get(rel)
                if allow and kinds == [allow[0]] and not toolroot_words.search(line):
                    seen_allowed[rel] = seen_allowed.get(rel, 0) + 1
                    continue
                bad.append(f'{rel}:{lineno}: {", ".join(kinds)}: {stripped[:100]}')
        for rel, (_, want_n) in allowed_counts.items():
            got_n = seen_allowed.get(rel, 0)
            if got_n != want_n:
                bad.append(f'{rel}: expected {want_n} allowlisted scratch hard-link lines, found {got_n}')
        self.assertEqual(bad, [], 'hard-link guard violations in tests:\n' + '\n'.join(bad))

        # 2) Live full-inode-set check covering EVERY file copied by minimal_jail_root and
        #    stand_in_readelf while the fixtures exist on disk (N-1).
        import stat
        real_root = self.REAL.resolve()
        shared_inodes = set()
        for dirpath, _dirnames, filenames in os.walk(real_root):
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                st = os.lstat(fp)
                if stat.S_ISREG(st.st_mode):
                    shared_inodes.add((st.st_dev, st.st_ino))
        self.assertGreater(len(shared_inodes), 1000, 'expected full shared-root inode set')

        live_root = minimal_jail_root(self.work / 'live_copy_check')
        stand_in_readelf(live_root)
        checked = 0
        for dirpath, _dirnames, filenames in os.walk(live_root):
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                st = os.lstat(fp)
                if not stat.S_ISREG(st.st_mode):
                    continue
                checked += 1
                rel = os.path.relpath(fp, live_root)
                self.assertNotIn((st.st_dev, st.st_ino), shared_inodes,
                                 f'{rel} shares inode with shared tool root')
                self.assertEqual(st.st_nlink, 1, f'{rel} has st_nlink={st.st_nlink} != 1')
        self.assertGreaterEqual(checked, 500, f'expected full copied fixture walk, checked only {checked} files')

    def test_no_path_capture_strips_trailing_newlines(self):
        """Static guard (Round 10 B-1, widened for logical pwd/dirname/basename and review N-1
        gaps): every $(...) or backtick capture of a toolroot_* path helper, pwd (logical or -P),
        dirname, basename, readlink, realpath, or --way-resolve in tracked tools/ and tests/ shell
        files (including multi-line captures, nested captures, sh -c strings, shell-shebang
        heredocs, non-.sh files with a shell shebang, and tools/toolroot-bin wrappers) must keep
        trailing newlines with a sentinel AND two matching strips on the assigned variable. The
        exact 4 diagnostic-only allowlisted lines are matched by exact full line and exact count
        (= 1 each) per file."""
        path_cmd_re = re.compile(
            r'(?:\b(?:toolroot_(?:program|library|run_inside|run_physical|run_resolve|machine_program)'
            r'|pwd|dirname|basename|readlink|realpath)\b|--way-resolve\b)'
        )
        sentinel_re = re.compile(r'(?:&&\s*(?:echo|printf)\s+\.\s*\)\Z|\\n\.\\n)')
        shell_shebang_re = re.compile(
            r'^#!\s*(?:/\S+/(?:env\s+(?:-\S+\s+)*|busybox\s+)?)?(?:ba|da|a|k|z)?sh(?:\s|$)'
        )
        non_shell_ext = (
            '.py', '.md', '.txt', '.tsv', '.json', '.list', '.c', '.h', '.rs', '.png',
            '.svg', '.config', '.service', '.patch', '.mk', '.allow', '.debian', '.env',
            '.in', '.template', '.xml', '.html', '.css', '.js', '.yml', '.yaml', '.toml',
            '.conf', '.rules', '.policy', '.log',
        )
        heredoc_re = re.compile(
            r"<<(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\([A-Za-z0-9_]+)|([A-Za-z0-9_]+))"
        )
        sh_eval_prefix_re = re.compile(
            r'(?:^|[\s;|&(])(?:(?:/\S+/)?(?:ba|da|a|k|z)?sh\s+(?:-[a-zA-Z]+\s+)*-c\s+|eval\s+)$'
        )

        def is_shell_file(rel, text):
            if rel.endswith(non_shell_ext) or rel.endswith('Makefile'):
                return False
            if rel.endswith('.sh') or rel.startswith('tools/toolroot-bin/'):
                return True
            first = text.splitlines()[0] if text else ''
            return bool(shell_shebang_re.match(first))

        def extract_captures(text, base_line=1):
            """Shell-aware extraction of every $(...) (including multi-line and nested) and
            `...` capture in text. Also recursively scans shell-shebang quoted heredocs and
            single-quoted sh -c / eval strings."""
            n = len(text)
            line_starts = [0]
            for idx, ch in enumerate(text):
                if ch == '\n':
                    line_starts.append(idx + 1)

            def pos_to_line(pos):
                return base_line + bisect.bisect_right(line_starts, pos) - 1

            caps = []

            def scan_heredoc_line(chunk, base_offset):
                j, m = 0, len(chunk)
                while j < m:
                    if chunk[j] == '\\' and j + 1 < m:
                        j += 2
                        continue
                    if chunk[j:j + 2] == '$(':
                        if j + 2 < m and chunk[j + 2] == '(':
                            k = chunk.find('))', j + 3)
                            j = m if k == -1 else k + 2
                            continue
                        end = scan(base_offset + j + 2, end_char=')', in_dq=False)
                        caps.append((pos_to_line(base_offset + j), base_offset + j, end, text[base_offset + j:end], text))
                        j = end - base_offset
                        continue
                    if chunk[j] == '`':
                        start = base_offset + j
                        k = j + 1
                        while k < m:
                            if chunk[k] == '\\' and k + 1 < m:
                                k += 2
                                continue
                            if chunk[k] == '`':
                                k += 1
                                break
                            k += 1
                        caps.append((pos_to_line(start), start, base_offset + k, text[start:base_offset + k], text))
                        j = k
                        continue
                    j += 1

            def consume_heredocs(pos, pending):
                i = pos
                for strip_tab, delim, quoted in pending:
                    body_start = i
                    body_line = pos_to_line(i)
                    body_end = i
                    while i < n:
                        nl = text.find('\n', i)
                        line_end = n if nl == -1 else nl
                        line = text[i:line_end]
                        check = line.lstrip('\t') if strip_tab else line
                        next_i = n if nl == -1 else nl + 1
                        if check == delim:
                            body_end = i
                            i = next_i
                            break
                        if not quoted:
                            scan_heredoc_line(line, i)
                        i = next_i
                    else:
                        body_end = n
                    if quoted:
                        body = text[body_start:body_end]
                        first_hd = body.splitlines()[0] if body else ''
                        if shell_shebang_re.match(first_hd):
                            caps.extend(extract_captures(body, base_line=body_line))
                return i

            def scan(pos, end_char=None, in_dq=False):
                i = pos
                at_word_start = True
                pending_hd = []
                while i < n:
                    ch = text[i]
                    if end_char is not None and not in_dq and ch == end_char:
                        return i + 1
                    if ch == '\\' and i + 1 < n:
                        i += 2
                        at_word_start = False
                        continue
                    if not in_dq:
                        if ch == '\n':
                            i += 1
                            if pending_hd:
                                i = consume_heredocs(i, pending_hd)
                                pending_hd = []
                            at_word_start = True
                            continue
                        if ch == '#' and at_word_start:
                            nl = text.find('\n', i)
                            i = n if nl == -1 else nl
                            continue
                        if ch == "'":
                            j = text.find("'", i + 1)
                            end_sq = n if j == -1 else j + 1
                            before_sq = text[max(0, i - 64):i]
                            if sh_eval_prefix_re.search(before_sq):
                                inner = text[i + 1:j if j != -1 else n]
                                caps.extend(extract_captures(inner, base_line=pos_to_line(i + 1)))
                            i = end_sq
                            at_word_start = False
                            continue
                        if ch == '"':
                            i = scan(i + 1, end_char=None, in_dq=True)
                            at_word_start = False
                            continue
                        if ch == '<' and i + 1 < n and text[i + 1] == '<' and (i + 2 >= n or text[i + 2] != '<'):
                            hm = heredoc_re.match(text, i)
                            if hm:
                                strip_tab = bool(hm.group(1))
                                if hm.group(2) is not None:
                                    pending_hd.append((strip_tab, hm.group(2), True))
                                elif hm.group(3) is not None:
                                    pending_hd.append((strip_tab, hm.group(3), True))
                                elif hm.group(4) is not None:
                                    pending_hd.append((strip_tab, hm.group(4), True))
                                else:
                                    pending_hd.append((strip_tab, hm.group(5), False))
                                i = hm.end()
                                at_word_start = False
                                continue
                    else:
                        if ch == '"':
                            return i + 1
                    if ch == '$' and i + 1 < n and text[i + 1] == '(':
                        if i + 2 < n and text[i + 2] == '(':
                            j = text.find('))', i + 3)
                            i = n if j == -1 else j + 2
                            at_word_start = False
                            continue
                        start = i
                        end = scan(i + 2, end_char=')', in_dq=False)
                        caps.append((pos_to_line(start), start, end, text[start:end], text))
                        i = end
                        at_word_start = False
                        continue
                    if ch == '`':
                        start = i
                        j = i + 1
                        while j < n:
                            if text[j] == '\\' and j + 1 < n:
                                j += 2
                                continue
                            if text[j] == '`':
                                j += 1
                                break
                            j += 1
                        caps.append((pos_to_line(start), start, j, text[start:j], text))
                        i = j
                        at_word_start = False
                        continue
                    at_word_start = ch in ' \t\n;|&()'
                    i += 1
                return i

            scan(0)
            return caps

        def check_strips(src, start, end):
            """Verify a sentinel capture is assigned to VAR and followed by two strips on VAR
            before VAR is used or reassigned."""
            prefix = src[max(0, start - 80):start]
            m = re.search(
                r'(?:^|[ \t\n;|&(]|\b(?:if|elif|then|do|else|local|export)\s+)([A-Za-z_][A-Za-z0-9_]*)=["\']?$',
                prefix,
            )
            if not m:
                return False, 'sentinel capture is not assigned to a variable'
            var = m.group(1)
            after = src[end:end + 600]
            if after.startswith(('"', "'")):
                after = after[1:]
            # Split into simple command chunks across ;, newline, &&, || (skipping comments).
            ev = re.escape(var)
            after = re.sub(rf'^[ \t]*\|\|[ \t]*{ev}=[ \t]*(?=(?:[#;\n]|$))', '', after)
            strip_q_re = re.compile(rf'^\s*{ev}=\$\{{{ev}%\?\}}\s*$')
            strip_dot_re = re.compile(rf'^\s*{ev}=\$\{{{ev}%\.\}}\s*$')
            strip_nl_re = re.compile(rf'^\s*{ev}=\$\{{{ev}%"?\$(?:nl|NL)"?\}}\s*$')
            reassign_re = re.compile(rf'^\s*(?:local\s+|export\s+)?{ev}=')
            use_re = re.compile(rf'\$(?:{ev}\b|\{{{ev}[^}}]*\}})')
            guard_re = re.compile(rf'^\s*(?:if\s+)?\[\s*-[nz]\s+"?\${ev}"?\s*\]\s*$')

            q_strips = 0
            dot_strip = False
            nl_strip = False
            stmts = []
            for raw_line in after.splitlines()[:10]:
                stripped = raw_line.lstrip()
                if not stripped or stripped.startswith('#'):
                    continue
                for part in re.split(r'(?:&&|\|\||;)', raw_line):
                    p = re.sub(r'\s+#.*$', '', part).strip()
                    p = re.sub(r'^\{\s+', '', p)
                    p = re.sub(r'(?:^|\s+)\}$', '', p).strip()
                    if p and p not in ('then', 'do', 'else', 'fi', 'done', '{', '}'):
                        stmts.append(p)
            for stmt in stmts[:12]:
                if strip_q_re.match(stmt):
                    q_strips += 1
                    if q_strips >= 2:
                        return True, ''
                    continue
                if strip_dot_re.match(stmt):
                    dot_strip = True
                    continue
                if strip_nl_re.match(stmt):
                    if dot_strip:
                        nl_strip = True
                        return True, ''
                    break
                if reassign_re.match(stmt):
                    break
                if guard_re.match(stmt):
                    continue
                if use_re.search(stmt):
                    break
            return False, f'sentinel capture on {var} lacks its two strips'

        # Exact 4 diagnostic-only allowlisted lines (matched by exact full stripped line and exact
        # per-file count == 1, so reuse in another file, a duplicate in the same file, or appending
        # another capture on the same line all fail the guard).
        diag_allow = {
            ('tests/way-kshutdown/test.sh',
             'echo "WAY-KSHUTDOWN note eth0 driver $(basename "$(readlink /sys/class/net/eth0/device/driver)")"'): 1,
            ('tests/way-linkpolicy/guest/run.sh',
             'printf \'tool cc %s\\n\' "$(readlink -f "$(command -v cc)")"'): 1,
            ('tests/way-tools/run.sh',
             'if [ -L "$1" ]; then echo "symlink $2 $(readlink "$1")"'): 1,
            ('tools/instance/payloads/way-prompt/provision-layer-test.sh',
             'echo "WAY-KIOSK-LAYER PASS class=$("$kiosk" class) mask=$(readlink "$mask" || echo none) $(systemctl --version | head -n 1)"'): 1,
        }

        def scan_file(rel, text, allow_map=None, seen_allow=None):
            if allow_map is None:
                allow_map = {}
            if seen_allow is None:
                seen_allow = {}
            findings = []
            allowed_lines_counted = set()
            for lineno, start, end, cap, src in extract_captures(text):
                if not path_cmd_re.search(cap):
                    continue
                lstart = src.rfind('\n', 0, start) + 1
                lend = src.find('\n', start)
                if lend == -1:
                    lend = len(src)
                full_line = src[lstart:lend].strip()
                key = (rel, full_line)
                if key in allow_map:
                    if (rel, lineno, full_line) not in allowed_lines_counted:
                        allowed_lines_counted.add((rel, lineno, full_line))
                        seen_allow[key] = seen_allow.get(key, 0) + 1
                    continue
                if sentinel_re.search(cap):
                    ok, reason = check_strips(src, start, end)
                    if not ok:
                        findings.append(f'{rel}:{lineno}: {reason}: {full_line[:110]}')
                else:
                    findings.append(f'{rel}:{lineno}: missing trailing-newline sentinel: {full_line[:110]}')
            return findings

        # Self-controls proving the guard catches every bare form, every N-1 gap, and accepts valid
        # sentinel+strip forms.
        for bad_sample in (
            'lib=$(toolroot_library usr/lib/x86_64-linux-gnu lib)',
            'p=$(toolroot_program usr/bin/readelf "readelf (binutils)")',
            'd=$(CDPATH= cd -P -- "$x" && pwd -P)',
            'd=$(CDPATH= cd -P -- "$x" && pwd)',
            'd=$(cd "$x" && pwd)',
            'd=$(pwd)',
            'd=$(dirname -- "$x")',
            'b=$(basename -- "$x")',
            'r=$(readlink -f -- "$x")',
            'r=$(realpath -e -- "$x")',
            'r=$(sh "$WL/tools/toolroot-bin/cc" --way-resolve)',
            'r=`readlink -f -- "$x"`',
            'r=`cd "$x" && pwd`',
            # Split over two lines (N-1):
            'r=$(\n    readlink -f -- "$x"\n)',
            'd=$(\n    cd -P -- "$x" && pwd\n)',
            # Sentinel without its two strips (N-1):
            'r=$(realpath -e -- "$x" && echo .)\necho "$r"',
            'r=$(realpath -e -- "$x" && echo .)\nr=${r%?}\necho "$r"',
            'r=$(realpath -e -- "$x" && echo .)\nr=${r%?}\nr=$(realpath -e -- "$y" && echo .)\nr=${r%?}; r=${r%?}',
            'r=$(realpath -e -- "$x" && echo .)\nother=${other%?}; other=${other%?}\necho "$r"',
            'r=$(realpath -e -- "$x" && echo .)\necho "$r"\nr=${r%?}; r=${r%?}',
            'r=$(realpath -e -- "$x" && echo .)\nr=${r%"$nl"}\nr=${r%.}',
            'echo "$(realpath -e -- "$x" && echo .)"',
            # Nested bare dirname inside a sentinel capture:
            'WL=$(CDPATH= cd -P -- "$(dirname -- "$0")/.." && pwd -P && echo .)\nWL=${WL%?}; WL=${WL%?}',
            # Bare capture inside sh -c and inside a shell-shebang heredoc:
            "xargs -0r sh -c 'r=$(realpath -e -- \"$1\")' _",
            "cat <<'EOF'\n#!/bin/sh\nd=$(cd \"$1\" && pwd)\nEOF\n",
            # Semicolon instead of && before echo .:
            'r=$(realpath -e -- "$x"; echo .)\nr=${r%?}; r=${r%?}',
            # Wrong sentinel marker (N-2: must be exact `echo .` before `)`):
            'r=$(dirname -- "$0" && echo .x)\nr=${r%?}; r=${r%?}',
            'r=$(dirname -- "$0" && echo . extra)\nr=${r%?}; r=${r%?}',
        ):
            self.assertTrue(scan_file('tools/sample.sh', bad_sample), f'sentinel guard missed: {bad_sample!r}')

        for ok_sample in (
            'lib=$(toolroot_library usr/lib/x86_64-linux-gnu lib && echo .)\nlib=${lib%?}; lib=${lib%?}',
            'p=$(toolroot_program usr/bin/readelf "readelf (binutils)" && echo .)\np=${p%?}; p=${p%?}',
            'd=$(CDPATH= cd -P -- "$x" && pwd -P && echo .)\nd=${d%?}; d=${d%?}',
            'd=$(cd -- "$x" && pwd && echo .); d=${d%?}; d=${d%?}',
            'd=$(dirname -- "$x" && echo .)\nd=${d%?}; d=${d%?}',
            'b=$(basename -- "$x" && echo .)\nb=${b%?}; b=${b%?}',
            'r=$(realpath -e -- "$x" && echo .)\nr=${r%?}; r=${r%?}',
            'r=$(cd -P -- "$x" && pwd -P && echo .) || fail "no"\nr=${r%.}\nr=${r%"$nl"}',
            'r=$(sh "$WL/tools/toolroot-bin/cc" --way-resolve && echo .)\nr=${r%?}; r=${r%?}',
            'r=$(toolroot_python -c \'sys.stdout.write(os.path.realpath(a) + "\\n.\\n")\')\nr=${r%?}; r=${r%?}',
            'r=$(\n    realpath -e -- "$x" && echo .\n)\nr=${r%?}; r=${r%?}',
            'r=$(readlink -f -- "$x" && echo .) || r=\n[ -z "$r" ] || { r=${r%?}; r=${r%?}; }',
        ):
            self.assertEqual(scan_file('tools/sample.sh', ok_sample), [], f'sentinel guard false positive: {ok_sample!r}')

        # Self-controls for file detection (non-.sh with shell shebang, toolroot-bin wrappers, non-shell):
        self.assertTrue(is_shell_file('tools/preview/sign', '#!/bin/sh\n'))
        self.assertTrue(is_shell_file('tools/custom-tool', '#!/usr/bin/env bash\n'))
        self.assertTrue(is_shell_file('tools/guest/init', '#!/bin/busybox sh\n'))
        self.assertTrue(is_shell_file('tools/toolroot-bin/custom', 'd=$(cd "$1" && pwd)\n'))
        self.assertTrue(is_shell_file('tools/release/common.sh', '# sourced library\n'))
        self.assertFalse(is_shell_file('tools/toolroot-bin/toolroot-args.py', '#!/usr/bin/env python3\n'))
        self.assertFalse(is_shell_file('tools/helper', '#!/usr/bin/env python3\n'))
        self.assertFalse(is_shell_file('tools/data-file', 'plain text\n'))

        # Self-controls for allowlist reuse / duplication / substring piggybacking (N-1):
        allow_line = 'if [ -L "$1" ]; then echo "symlink $2 $(readlink "$1")"'
        # 1) Reusing an allowlisted line in another file must fail.
        self.assertTrue(scan_file('tools/other.sh', allow_line + '\n', diag_allow, {}))
        # 2) Appending another capture onto the allowlisted line in its own file must fail.
        self.assertTrue(scan_file('tests/way-tools/run.sh', allow_line + '; x=$(realpath "$1")\n', diag_allow, {}))
        # 3) Duplicating the allowlisted line twice in its own file exceeds count == 1.
        dup_seen = {}
        scan_file('tests/way-tools/run.sh', allow_line + '\n' + allow_line + '\n', diag_allow, dup_seen)
        self.assertEqual(dup_seen.get(('tests/way-tools/run.sh', allow_line)), 2)

        tracked = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '--', 'tools', 'tests'],
                                          text=True).splitlines()
        bad = []
        seen_allow = {}
        for rel in tracked:
            path = ROOT / rel
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            if not is_shell_file(rel, text):
                continue
            bad.extend(scan_file(rel, text, diag_allow, seen_allow))
        for key, want_n in diag_allow.items():
            got_n = seen_allow.get(key, 0)
            if got_n != want_n:
                bad.append(f'{key[0]}: expected {want_n} allowlisted diagnostic line(s), found {got_n}: {key[1][:80]}')
        self.assertEqual(bad, [], 'path captures without trailing-newline sentinel or strips:\n' + '\n'.join(bad))

    def test_live_trailing_newline_fixes(self):
        """Live end-to-end checks for logical path captures fixed in part 2 under dash and bash:
        1) tools/release/common.sh (release_retire_keys & release_hold_keys) with scratches 's' and
           's\\n' side by side: retiring 's\\n' retires ONLY 's\\n' and leaves 's' untouched (and
           vice versa).
        2) tools/instance/debian/check-run.sh with run folders 'r' (clean passing run) and 'r\\n'
           (unpinned run carrying results/.way-archive-unpinned) side by side: checking 'r\\n'
           inspects 'r\\n' and fails, never silently checking its sibling 'r'."""
        shells = ['/bin/dash', '/bin/bash']
        for sh_bin in shells:
            self.assertTrue(Path(sh_bin).is_file(), f'required shell missing: {sh_bin}')

        # 1) release_retire_keys side-by-side 's' and 's\n' under dash and bash.
        rel_parent = ROOT / 'local/tmp/way-releasekeys'
        rel_parent.mkdir(parents=True, exist_ok=True)
        hierarchy = ('root', 'approval', 'boot', 'kernel', 'kernel-next', 'module', 'model')
        with tempfile.TemporaryDirectory(prefix='nl-retire-', dir=rel_parent) as td:
            base = Path(td)
            s_plain = base / 's'
            s_nl = base / 's\n'

            key_marker = '-----BEGIN ' + 'PRIVATE KEY-----'
            cert_marker = '-----BEGIN ' + 'CERTIFICATE-----'

            def plant_scratch(target):
                (target / 'release').mkdir(parents=True, exist_ok=True)
                (target / 'keys').mkdir(parents=True, exist_ok=True)
                for name in hierarchy:
                    (target / f'release/{name}.key').write_text(f'{key_marker}\nstand-in\n', encoding='ascii')
                    (target / f'release/{name}.crt').write_text(f'{cert_marker}\nstand-in\n', encoding='ascii')
                for rel_key in ('keys/project.key', 'keys/module.pem'):
                    (target / rel_key).write_text(f'{key_marker}\nstand-in\n', encoding='ascii')
                (target / 'keys-complete').write_text('', encoding='ascii')
                for lock_name in ('keys.lock', 'retire-pending'):
                    (target / lock_name).unlink(missing_ok=True)

            def count_keys(target):
                return sum(
                    1 for p in target.rglob('*')
                    if p.is_file() and not p.is_symlink() and key_marker in p.read_text(errors='replace')
                )

            for sh_bin in shells:
                # Direction A: retire 's\n' - only 's\n' is retired; sibling 's' stays intact.
                plant_scratch(s_plain)
                plant_scratch(s_nl)
                env = {
                    'HOME': os.environ.get('HOME', '/'),
                    'PATH': '/usr/local/bin:/usr/bin:/bin',
                    'LC_ALL': 'C',
                    'WL_SECUREBOOT_SCRATCH': str(s_nl),
                    'WL_RELEASE_KEEP_TEST_KEYS': '0',
                }
                r = subprocess.run(
                    [sh_bin, '-c',
                     'set -eu; WL=$1; cd "$WL"; . tools/release/common.sh; release_key_lifetime; release_hold_keys',
                     'retire-nl', str(ROOT)],
                    env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
                )
                self.assertEqual(r.returncode, 0, (sh_bin, 'retire s\\n failed:', r.stderr))
                self.assertEqual(count_keys(s_nl), 0, (sh_bin, 's\\n still has keys after retirement'))
                self.assertFalse((s_nl / 'keys-complete').exists(), (sh_bin, 's\\n kept keys-complete'))
                self.assertFalse((s_nl / 'retire-pending').exists(), (sh_bin, 's\\n kept retire-pending'))
                self.assertTrue((s_nl / 'keys.lock').exists(), (sh_bin, 's\\n did not take its own keys.lock'))
                self.assertEqual(count_keys(s_plain), 9, (sh_bin, 'retiring s\\n removed keys from sibling s'))
                self.assertTrue((s_plain / 'keys-complete').exists(), (sh_bin, 'retiring s\\n touched sibling s keys-complete'))
                self.assertFalse((s_plain / 'keys.lock').exists(), (sh_bin, 'retiring s\\n locked sibling s'))

                # Direction B: retire 's' - only 's' is retired; sibling 's\n' stays intact.
                plant_scratch(s_plain)
                plant_scratch(s_nl)
                env['WL_SECUREBOOT_SCRATCH'] = str(s_plain)
                r2 = subprocess.run(
                    [sh_bin, '-c',
                     'set -eu; WL=$1; cd "$WL"; . tools/release/common.sh; release_key_lifetime; release_hold_keys',
                     'retire-plain', str(ROOT)],
                    env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
                )
                self.assertEqual(r2.returncode, 0, (sh_bin, 'retire s failed:', r2.stderr))
                self.assertEqual(count_keys(s_plain), 0, (sh_bin, 's still has keys after retirement'))
                self.assertEqual(count_keys(s_nl), 9, (sh_bin, 'retiring s removed keys from sibling s\\n'))
                self.assertTrue((s_nl / 'keys-complete').exists(), (sh_bin, 'retiring s touched sibling s\\n'))
                self.assertFalse((s_nl / 'keys.lock').exists(), (sh_bin, 'retiring s locked sibling s\\n'))

        # 2) tools/instance/debian/check-run.sh side-by-side 'r' (clean) and 'r\n' (unpinned)
        #    under dash and bash.
        cr_base = self.work / 'check_run_nl'
        r_clean = cr_base / 'r'
        r_nl = cr_base / 'r\n'
        snap = next(
            line.split()[1]
            for line in (ROOT / 'tools/instance/debian/archive-pins').read_text(encoding='ascii').splitlines()
            if line.startswith('snapshot ')
        )
        imp = snap
        key_fp = '04B54C3CDCA79751B16BC6B5225629DF75B188BD'
        idx_bytes = b'signed-inrelease-standin\n'
        idx_sha = sha(idx_bytes)
        apt_file = f'snapshot.debian.org_archive_debian_{snap}_dists_trixie_InRelease'
        pins_file = cr_base / 'pins'
        cr_base.mkdir(parents=True)
        pins_file.write_text(f'snapshot {snap}\nindex debian/trixie {imp} {idx_sha}\n', encoding='ascii')

        (r_clean / 'results/archive-indexes').mkdir(parents=True)
        (r_clean / 'results/archive-indexes' / apt_file).write_bytes(idx_bytes)
        (r_clean / 'results/archive-indexes.txt').write_text(
            f'debian/trixie {imp} {idx_sha} Tue_17_Nov_2026 {key_fp} {apt_file}\n', encoding='ascii')
        (r_clean / 'serial.txt').write_text(
            f'WAY-ARCHIVE index debian/trixie import={imp} sha256={idx_sha} date=Tue_17_Nov_2026 signer={key_fp}\n',
            encoding='ascii')

        (r_nl / 'results/archive-indexes').mkdir(parents=True)
        (r_nl / 'results/archive-indexes' / apt_file).write_bytes(idx_bytes)
        (r_nl / 'results/archive-indexes.txt').write_text(
            f'debian/trixie {imp} {idx_sha} Tue_17_Nov_2026 {key_fp} {apt_file}\n', encoding='ascii')
        (r_nl / 'serial.txt').write_text(
            f'WAY-ARCHIVE index debian/trixie import={imp} sha256={idx_sha} date=Tue_17_Nov_2026 signer={key_fp}\n',
            encoding='ascii')
        (r_nl / 'results/.way-archive-unpinned').write_text(f'snapshot={snap}\n', encoding='ascii')

        check_run = ROOT / 'tools/instance/debian/check-run.sh'
        cr_env = {'HOME': os.environ.get('HOME', '/'), 'PATH': '/usr/local/bin:/usr/bin:/bin', 'LC_ALL': 'C'}
        for sh_bin in shells:
            # Control: clean sibling 'r' passes.
            ok_res = subprocess.run(
                [sh_bin, str(check_run), str(r_clean), str(pins_file)],
                env=cr_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
            )
            self.assertEqual(ok_res.returncode, 0, (sh_bin, 'clean sibling r did not pass:', ok_res.stdout, ok_res.stderr))
            # Unpinned 'r\n' MUST fail and name .way-archive-unpinned (never inspect sibling 'r').
            (r_nl / 'archive-pin').unlink(missing_ok=True)
            bad_res = subprocess.run(
                [sh_bin, str(check_run), str(r_nl), str(pins_file)],
                env=cr_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
            )
            self.assertEqual(bad_res.returncode, 1, (sh_bin, 'unpinned r\\n was not refused:', bad_res.stdout, bad_res.stderr))
            self.assertIn('.way-archive-unpinned', bad_res.stdout + bad_res.stderr, (sh_bin, bad_res.stdout))
            self.assertTrue((r_nl / 'archive-pin').is_file(), (sh_bin, 'check-run did not write archive-pin inside r\\n'))


mke2fs_configs = load('mke2fs_configs', ROOT / 'tests/way-tools/mke2fs_configs.py')


@unittest.skipUnless((REAL_ROOT / 'usr/sbin/mke2fs').is_file() and (REAL_ROOT / 'MANIFEST').is_file(),
                     'the Debian tool root has no e2fsprogs (run sh tools/fetch-toolroot.sh)')
class Mke2fsWrapperTest(unittest.TestCase):
    """tools/toolroot-bin/mke2fs and mkfs.ext4: the selected tool root's e2fsprogs, given the
    tree's pinned image/mke2fs.conf whatever MKE2FS_CONFIG the caller set, so a machine's
    /etc/mke2fs.conf (Debian's: 1 KiB blocks for a small file system) never changes what the
    tests' file systems are; the store suite's model file system is the same under every
    configuration; and the refusals, each one stderr line and status 1."""

    BIN = ROOT / 'tools/toolroot-bin'
    PINNED = ROOT / 'image/mke2fs.conf'

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix='mke2fs-', dir=SCRATCH)
        self.work = Path(self.tmp.name)
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ('WL_TOOLROOT', 'LD_PRELOAD', 'LD_AUDIT', 'MKE2FS_CONFIG', 'WL_TOOLROOT_BIN_NAME')}
        self.configs = mke2fs_configs.hostile_configs(self.work)

    def tearDown(self):
        self.tmp.cleanup()

    def run_sh(self, argv, extra=None, **kwargs):
        return subprocess.run(['sh', *map(str, argv)], env={**self.env, **(extra or {})}, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=False, **kwargs)

    def made(self, argv, extra, size=16 * 1024 * 1024):
        """The geometry of a fresh file of size formatted by argv (the image path last)."""
        image = self.work / 'fs.img'
        image.unlink(missing_ok=True)
        with open(image, 'wb') as stream:
            stream.truncate(size)
        result = subprocess.run([*map(str, argv), str(image)], env={**self.env, **extra}, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, ''), argv)
        return mke2fs_configs.geometry(image)

    def test_resolves_the_roots_program_and_runs_it(self):
        root = REAL_ROOT.resolve()
        for name in ('mke2fs', 'mkfs.ext4'):
            result = self.run_sh([self.BIN / name, '--way-resolve'])
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, f'{root}/usr/sbin/{name}\n', ''))
            result = self.run_sh([self.BIN / name, '--way-config'])
            self.assertEqual((result.returncode, result.stdout), (0, f'{self.PINNED.resolve()}\n'))
            result = self.run_sh([self.BIN / name, '-V'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stderr.startswith('mke2fs 1.47'), result.stderr)

    def test_the_pinned_configuration_wins(self):
        """MKE2FS_CONFIG pointed at Debian's file, the machine's, and no file: the wrappers make
        the file system the pinned file makes, and the root's program given Debian's file
        directly (the control) does not."""
        program = REAL_ROOT / 'usr/sbin/mkfs.ext4'
        pinned = self.made([program, '-q', '-F'], {'MKE2FS_CONFIG': str(self.PINNED)})
        self.assertEqual((pinned['block size'], pinned['inode size']), (4096, 256))
        debian = dict(self.configs)["Debian's /etc/mke2fs.conf"]
        control = self.made([program, '-q', '-F'], {'MKE2FS_CONFIG': str(debian)})
        self.assertEqual(control['block size'], 1024, 'the hostile configuration changes nothing: the case shows nothing')
        for what, conf in self.configs:
            for argv in ([self.BIN / 'mkfs.ext4', '-q', '-F'], [self.BIN / 'mke2fs', '-q', '-F', '-t', 'ext4']):
                self.assertEqual(self.made(argv, {'MKE2FS_CONFIG': str(conf)}), pinned, (what, argv[0]))

    def test_a_tar_stream_is_read_with_the_roots_libarchive(self):
        """mke2fs -d - (the instance runner's payload disk, mk-modules.sh) with no LD_LIBRARY_PATH:
        libarchive comes from the root, through the program's own loader."""
        source = self.work / 'tree'
        source.mkdir()
        (source / 'file').write_bytes(b'payload\n')
        image = self.work / 'tar.img'
        tar = subprocess.Popen(['tar', '--owner=0', '--group=0', '--numeric-owner', '-cf', '-', '-C', str(source), '.'],
                               stdout=subprocess.PIPE)
        result = subprocess.run(['sh', str(self.BIN / 'mkfs.ext4'), '-q', '-F', '-d', '-', str(image), '8M'],
                                env={'PATH': '/usr/bin:/bin', 'HOME': self.env.get('HOME', '/')}, stdin=tar.stdout,
                                text=True, capture_output=True, timeout=120, check=False)
        tar.stdout.close()
        self.assertEqual(tar.wait(), 0)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(mke2fs_configs.geometry(image)['block size'], 4096)

    def test_the_store_models_file_system_is_the_same_under_every_configuration(self):
        """tests/way-store/build.sh's mkfs.ext4 line, run as build.sh runs it (env.sh sourced): 4 KiB
        blocks, which fs-verity's 4 KiB Merkle blocks need (guest/store.c), and fs-verity on,
        whatever MKE2FS_CONFIG says."""
        lines = [line for line in (ROOT / 'tests/way-store/build.sh').read_text().splitlines()
                 if line.startswith('mkfs.ext4 ')]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn(' -b 4096 ', lines[0])
        fixtures = self.work / 'fixtures'
        fixtures.mkdir()
        (fixtures / 'shared.bin').write_bytes(bytes(range(256)) * 64)
        payload = self.work / 'payload'
        payload.mkdir()
        made = {}
        for what, conf in self.configs:
            (payload / 'models.ext4').unlink(missing_ok=True)
            script = f'WL=$1; FIXTURES=$2; PAYLOAD=$3; . "$WL/env.sh"; truncate -s 96M "$PAYLOAD/models.ext4"; {lines[0]}'
            result = subprocess.run(['sh', '-c', script, 'build.sh', str(ROOT), str(fixtures), str(payload)],
                                    env={**self.env, 'MKE2FS_CONFIG': str(conf)}, text=True, capture_output=True,
                                    timeout=120, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), what)
            made[what] = mke2fs_configs.geometry(payload / 'models.ext4')
        first = made[self.configs[0][0]]
        self.assertTrue(all(one == first for one in made.values()), made)
        self.assertEqual(first['block size'], 4096)
        self.assertTrue(int(first['read-only compatible'], 16) & 0x8000, 'no fs-verity (RO_COMPAT_VERITY)')

    def checkout_with_pinned(self, name):
        """A made-up checkout (tools/ of this one, the pinned file), and a TMPDIR of its own."""
        repo = self.work / name
        install_toolroot_cc(repo)
        (repo / 'image').mkdir()
        shutil.copy2(self.PINNED, repo / 'image/mke2fs.conf')
        tmp = self.work / f'{name}-tmp'
        tmp.mkdir()
        return repo, tmp

    def helper(self, repo, program, args, tmp, **kwargs):
        """tools/toolroot-bin/toolroot-mke2fs.py on the tool root's own Python, as the wrapper starts
        it, for the checkout repo and the program given (a stand-in that acts between the copy and
        mke2fs)."""
        script = ('WL=$1; shift; . "$WL/tools/toolroot-select.sh"; toolroot_select || exit 1; '
                  'toolroot_python_exec "$WL/tools/toolroot-bin/toolroot-mke2fs.py" "$@"')
        argv = ['sh', '-c', script, 'sh', str(ROOT), 'mkfs.ext4', str(repo), str(program), *map(str, args)]
        return subprocess.Popen(argv, env={**self.env, 'TMPDIR': str(tmp)}, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)

    def stand_in(self, name, body):
        tool = self.work / name
        tool.write_text('#!/bin/sh\n' + body, encoding='ascii')
        tool.chmod(0o755)
        return tool

    def test_a_swap_after_the_check_changes_nothing(self):
        """The pinned file is read once, at its check, into a private copy that mke2fs is given:
        renaming Debian's file over the checkout's path, or removing it, between the copy and
        mke2fs (a stand-in program does it, then starts the root's mkfs.ext4) changes nothing of
        the file system. The copy's folder is the call's own (mode 0700, under TMPDIR) and is gone
        afterwards."""
        debian = dict(self.configs)["Debian's /etc/mke2fs.conf"]
        for how, swap in (('renamed over', f'cp "{debian}" "$1/image/new.conf" && mv -f "$1/image/new.conf" "$1/image/mke2fs.conf"'),
                          ('removed', 'rm -f "$1/image/mke2fs.conf"')):
            repo, tmp = self.checkout_with_pinned(f'swap-{how.split()[0]}')
            seen = self.work / f'seen-{how.split()[0]}'
            tool = self.stand_in(f'tool-swap-{how.split()[0]}', f'set -eu\nset -- "{repo}" "$@"\n'
                                 f'printf "%s %s\\n" "$MKE2FS_CONFIG" "$(stat -c %a "${{MKE2FS_CONFIG%/*}}")" > "{seen}"\n'
                                 f'{swap}\nshift\nexec "{REAL_ROOT}/usr/sbin/mkfs.ext4" "$@"\n')
            image = self.work / f'swap-{how.split()[0]}.img'
            with open(image, 'wb') as stream:
                stream.truncate(16 * 1024 * 1024)
            run = self.helper(repo, tool, ['-q', '-F', image], tmp)
            out, err = run.communicate(timeout=120)
            self.assertEqual((run.returncode, err), (0, ''), how)
            copy, mode = seen.read_text().split()
            self.assertTrue(copy.startswith(f'{tmp}/toolroot-mke2fs-') and copy.endswith('/mke2fs.conf'), copy)
            self.assertEqual(mode, '700', how)
            if how == 'removed':
                self.assertFalse((repo / 'image/mke2fs.conf').exists())
            else:
                self.assertEqual((repo / 'image/mke2fs.conf').read_bytes(), debian.read_bytes())
            got = mke2fs_configs.geometry(image)
            self.assertEqual(got['block size'], 4096, how)
            self.assertEqual(got, self.made([REAL_ROOT / 'usr/sbin/mkfs.ext4', '-q', '-F'],
                                            {'MKE2FS_CONFIG': str(self.PINNED)}), how)
            self.assertEqual(list(tmp.iterdir()), [], 'the private folder is left behind')

    def test_the_private_copy_is_removed_on_failure_and_on_a_signal(self):
        repo, tmp = self.checkout_with_pinned('ends')
        run = self.helper(repo, self.stand_in('fails', 'exit 3\n'), [], tmp)
        run.communicate(timeout=120)
        self.assertEqual(run.returncode, 3)
        self.assertEqual(list(tmp.iterdir()), [])
        started = self.work / 'started'
        run = self.helper(repo, self.stand_in('sleeps', f': > "{started}"\nexec sleep 60\n'), [], tmp)
        deadline = time.monotonic() + 60
        while not started.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(started.exists(), 'the stand-in never started')
        self.assertEqual(len(list(tmp.iterdir())), 1)
        run.send_signal(signal.SIGTERM)
        run.communicate(timeout=60)
        self.assertEqual(run.returncode, -signal.SIGTERM, 'ended by the signal mke2fs was ended by')
        self.assertEqual(list(tmp.iterdir()), [], 'the private folder is left behind after SIGTERM')

    def test_the_callers_descriptors_are_left_alone(self):
        """A folder the caller opened on any of the descriptors 3 to 9 is still that folder for
        mke2fs -d /proc/self/fd/N, through the wrapper."""
        source = self.work / 'fd-source'
        source.mkdir()
        (source / 'file').write_bytes(b'from the caller\n')
        tmp = self.work / 'fd-tmp'
        tmp.mkdir()
        for number in range(3, 10):
            image = self.work / f'fd{number}.img'
            result = subprocess.run(['sh', '-c', f'exec {number}< "$1"; shift; exec "$@"', 'sh', str(source),
                                     str(self.BIN / 'mkfs.ext4'), '-q', '-F', '-d', f'/proc/self/fd/{number}',
                                     str(image), '8M'],
                                    env={**self.env, 'TMPDIR': str(tmp)}, text=True, capture_output=True,
                                    timeout=120, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), number)
            self.assertEqual(mke2fs_configs.geometry(image)['block size'], 4096, number)
            read = subprocess.run([str(self.BIN / 'debugfs'), '-R', 'cat /file', str(image)], env=self.env,
                                  capture_output=True, timeout=60, check=False)
            self.assertEqual(read.stdout, b'from the caller\n', number)
        self.assertEqual(list(tmp.iterdir()), [])

    def test_a_fifo_link_or_nothing_swapped_in_after_the_path_checks_is_refused_without_waiting(self):
        """Between the wrapper's checks by path and the helper's open (from the selector the
        wrapper sources in between, in a made-up checkout), the pinned file becomes a FIFO, a link to
        Debian's file, or nothing: refused in one line, within the timeout, nothing written."""
        debian = dict(self.configs)["Debian's /etc/mke2fs.conf"]
        for how, swap, why in (('a FIFO', 'rm -f "$WL/image/mke2fs.conf" && /usr/bin/mkfifo "$WL/image/mke2fs.conf"',
                                'not a regular file'),
                               ('a link', f'rm -f "$WL/image/mke2fs.conf" && ln -s "{debian}" "$WL/image/mke2fs.conf"',
                                'Too many levels of symbolic links'),
                               ('nothing', 'rm -f "$WL/image/mke2fs.conf"', 'No such file or directory'),
                               ('image/ a link', f'mv "$WL/image" "$WL/image.real" && ln -s image.real "$WL/image"',
                                'Not a directory')):
            tag = how.replace(' ', '-').replace('/', '')
            repo, tmp = self.checkout_with_pinned(f'late-{tag}')
            with open(repo / 'tools/toolroot-select.sh', 'a', encoding='ascii') as stream:
                stream.write(f'\n# The case: the pinned file swapped after the checks by path.\n{swap}\n')
            image = self.work / f'late-{tag}.img'
            with open(image, 'wb') as stream:
                stream.truncate(16 * 1024 * 1024)
            result = subprocess.run([str(repo / 'tools/toolroot-bin/mkfs.ext4'), '-q', '-F', str(image)],
                                    env={**self.env, 'TMPDIR': str(tmp), 'WL_TOOLROOT': str(REAL_ROOT)},
                                    text=True, capture_output=True, timeout=60, check=False)
            self.assertEqual(result.returncode, 1, (how, result.stderr))
            self.assertEqual(len(result.stderr.splitlines()), 1, (how, result.stderr))
            self.assertIn('reached without a link: refused', result.stderr, how)
            self.assertIn(why, result.stderr, how)
            self.assertEqual(image.stat().st_blocks, 0, how)
            self.assertEqual(list(tmp.iterdir()), [], how)

    def test_refusals(self):
        repo = self.work / 'repo'
        install_toolroot_cc(repo)
        bin_dir = repo / 'tools/toolroot-bin'
        result = self.run_sh([bin_dir / 'mke2fs', '--way-config'])
        self.assertEqual((result.returncode, result.stderr),
                         (1, f'toolroot-bin/mke2fs: the pinned configuration {repo.resolve()}/image/mke2fs.conf is not '
                             'a readable regular file of this checkout, reached without a link: refused\n'))
        (repo / 'image').mkdir()
        (repo / 'image/mke2fs.conf').symlink_to(self.configs[0][1])
        result = self.run_sh([bin_dir / 'mkfs.ext4', '--way-resolve'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('toolroot-bin/mkfs.ext4: the pinned configuration', result.stderr)
        (repo / 'image/mke2fs.conf').unlink()
        # A folder image/ that is a link to a folder holding the pinned file: refused.
        elsewhere = self.work / 'elsewhere'
        elsewhere.mkdir()
        shutil.copy2(self.PINNED, elsewhere / 'mke2fs.conf')
        (repo / 'image').rmdir()
        (repo / 'image').symlink_to(elsewhere, target_is_directory=True)
        result = self.run_sh([bin_dir / 'mke2fs', '--way-config'])
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('reached without a link: refused', result.stderr)
        (repo / 'image').unlink()
        (repo / 'image').mkdir()
        # A pinned file it cannot read (mode 000): refused before anything runs. The control: the
        # root's program given such a file exits 0 with its built-in defaults, 1 KiB blocks.
        shutil.copy2(self.PINNED, repo / 'image/mke2fs.conf')
        (repo / 'image/mke2fs.conf').chmod(0)
        never = self.work / 'unreadable.img'
        with open(never, 'wb') as stream:
            stream.truncate(16 * 1024 * 1024)
        result = self.run_sh([bin_dir / 'mkfs.ext4', '-q', '-F', never])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
        self.assertIn('is not a readable regular file of this checkout', result.stderr)
        self.assertEqual(never.stat().st_blocks, 0, 'the refused run wrote into the image')
        control = self.made([REAL_ROOT / 'usr/sbin/mkfs.ext4', '-q', '-F'],
                            {'MKE2FS_CONFIG': str(repo / 'image/mke2fs.conf')})
        self.assertEqual(control['block size'], 1024, 'an unreadable configuration changes nothing: the case shows nothing')
        (repo / 'image/mke2fs.conf').unlink()
        shutil.copy2(self.PINNED, repo / 'image/mke2fs.conf')
        result = self.run_sh([bin_dir / 'mke2fs', '--way-resolve'], {'WL_TOOLROOT_BIN_NAME': 'debugfs'})
        self.assertEqual((result.returncode, result.stderr), (1, 'toolroot-bin/mke2fs: unknown name debugfs\n'))
        made_up = repo / 'local/made-up'
        (made_up / 'usr/sbin').mkdir(parents=True)
        for manifest, line in (('', 'lists no e2fsprogs package'),
                               ('e2fsprogs 1 amd64 0\n', 'lists no libarchive13t64 package'),
                               ('e2fsprogs 1 amd64 0\nlibarchive13t64 1 amd64 0\n', 'has no mkfs.ext4 (e2fsprogs)')):
            (made_up / 'MANIFEST').write_text(manifest, encoding='ascii')
            result = self.run_sh([bin_dir / 'mkfs.ext4', '-q', self.work / 'never.img'], {'WL_TOOLROOT': str(made_up)})
            self.assertEqual(result.returncode, 1, line)
            self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
            self.assertIn(line, result.stderr)
            self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr)
            self.assertFalse((self.work / 'never.img').exists())
        # A program of the root that runs on the machine's loader (a root fetched before the
        # host-loader rewrite) is refused before it runs.
        shutil.copy2('/usr/bin/true', made_up / 'usr/sbin/mke2fs')
        result = self.run_sh([bin_dir / 'mke2fs', '-q', self.work / 'never.img'], {'WL_TOOLROOT': str(made_up)})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('fetch-toolroot', result.stderr)


def payload_checkout(dest, status=None, guest=None):
    """A made-up checkout under dest whose tools read a stand-in kernel command line holding the
    payload's token (as every instance's does, the clean Debian VM's too) in place of
    /proc/cmdline; status, when given, is a stand-in /proc/self/status (else the real one is
    read); guest, when given, is the body of a stand-in tools/builder-guest.sh. The tool root is
    the real Debian one, by a link. Returns its tools/toolroot-bin."""
    dest.mkdir(parents=True)
    install_toolroot_cc(dest)
    proc = dest / 'proc'
    proc.mkdir()
    (proc / 'cmdline').write_text('console=ttyS0 way.payload=215940\n', encoding='ascii')
    if status is not None:
        (proc / 'status').write_text(status, encoding='ascii')
    for name in ('toolroot-select.sh', 'toolroot-path.sh'):
        text = (ROOT / 'tools' / name).read_text()
        # The one read of each (a redirection the shell opens itself); comments name them too.
        for real in ('< /proc/cmdline', '< /proc/self/status'):
            assert text.count(real) == 1, (name, real)
        text = text.replace('< /proc/cmdline', f'< {proc / "cmdline"}')
        if status is not None:
            text = text.replace('< /proc/self/status', f'< {proc / "status"}')
        (dest / 'tools' / name).write_text(text)
    for name in ('toolroot-run.sh', 'builder_guest.py'):
        shutil.copy2(ROOT / 'tools' / name, dest / 'tools' / name)
    if guest is None:
        shutil.copy2(ROOT / 'tools/builder-guest.sh', dest / 'tools/builder-guest.sh')
    else:
        (dest / 'tools/builder-guest.sh').write_text(guest)
    (dest / 'image').mkdir()
    shutil.copy2(ROOT / 'image/mke2fs.conf', dest / 'image/mke2fs.conf')
    (dest / 'local').mkdir(exist_ok=True)
    (dest / 'local/toolroot-debian').symlink_to(REAL_ROOT.resolve(), target_is_directory=True)
    return dest / 'tools/toolroot-bin'


class BuilderGuestProbeTest(unittest.TestCase):
    """tools/toolroot-select.sh (toolroot_in_builder_guest) and tools/toolroot-path.sh: with the
    payload's token on the kernel command line, the builder-guest test (tools/builder-guest.sh,
    whose first step runs /usr/bin/id) is skipped only when the Uid: line of /proc/self/status,
    read with shell builtins, has exactly four fields, all digits and none 0 (an ordinary user: a
    saved uid of 0 can regain root). Everything else goes on to the test: a uid 0 in any field, a
    field missing, extra or not all digits (never trimmed into a number), a status that cannot be
    read (missing, mode 000: silently). Played on
    copies of the two scripts that read stand-in proc files, with a stand-in test that records
    its call and says yes."""

    STATUS = 'Name:\tsh\nUmask:\t0022\nState:\tR (running)\nUid:\t{}\nGid:\t1000\t1000\t1000\t1000\n'
    CASES = (
        ('an ordinary user', STATUS.format('1000\t1000\t1000\t1000'), False),
        ('real uid 0, effective uid not', STATUS.format('0\t1000\t0\t1000'), True),
        ('effective uid 0, real uid not', STATUS.format('1000\t0\t0\t0'), True),
        ('a saved uid of 0, real and effective not', STATUS.format('1000\t1000\t0\t1000'), True),
        ('a filesystem uid of 0, the others not', STATUS.format('1000\t1000\t1000\t0'), True),
        ('no saved or filesystem uid', STATUS.format('1000\t1000'), True),
        ('no filesystem uid', STATUS.format('1000\t1000\t1000'), True),
        ('a saved uid that is not all digits', STATUS.format('1000\t1000\tx\t1000'), True),
        ('a filesystem uid that is not all digits', STATUS.format('1000\t1000\t1000\t1000x'), True),
        ('five fields', STATUS.format('1000\t1000\t1000\t1000\t1000'), True),
        ('an ordinary user, separated by blanks', 'Uid: 1000 1001 1002 1003\n', False),
        ('root', STATUS.format('0\t0\t0\t0'), True),
        ('no Uid: line', 'Name:\tsh\nGid:\t0\t0\t0\t0\n', True),
        ('a Uid: line without an effective uid', STATUS.format('1000'), True),
        ('a Uid: line that is not numbers', STATUS.format('x\ty\tz\tw'), True),
        ('an empty status', '', True),
        ('an effective uid that is not all digits', STATUS.format('1000\t1000x\t1000\t1000'), True),
        ('a real uid that is not all digits', STATUS.format('1000x\t1000\t1000\t1000'), True),
        ('no status file', 'missing', True),
        ('a status file it cannot read', 'unreadable', True),
    )

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix='guest-probe-', dir=SCRATCH)
        self.work = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def checkout(self, name, status):
        log = self.work / f'{name}.called'
        guest = f'builder_guest_inside() {{ echo called >> {log}; return 0; }}\n'
        stand_in = '' if status in ('missing', 'unreadable') else status
        repo = payload_checkout(self.work / name, status=stand_in, guest=guest).parent.parent
        if status == 'missing':
            (repo / 'proc/status').unlink()
        elif status == 'unreadable':
            (repo / 'proc/status').chmod(0)
        return repo, log

    def test_select_probes_only_as_root(self):
        for n, (what, status, called) in enumerate(self.CASES):
            repo, log = self.checkout(f'select-{n}', status)
            result = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/tools/toolroot-select.sh"; toolroot_select; '
                                     'printf "%s\\n" "$WL_TOOLROOT_SELECTED"', 'sh', str(repo)],
                                    env={'PATH': '/usr/bin:/bin', 'HOME': '/'}, text=True,
                                    capture_output=True, timeout=60, check=False)
            # Quiet as well: a status that cannot be opened prints nothing.
            self.assertEqual((result.returncode, result.stderr), (0, ''), what)
            self.assertEqual(log.exists(), called, what)
            self.assertEqual(result.stdout, '/\n' if called else f'{REAL_ROOT.resolve()}\n', what)

    def test_path_probes_only_as_root(self):
        for n, (what, status, called) in enumerate(self.CASES):
            repo, log = self.checkout(f'path-{n}', status)
            result = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/tools/toolroot-path.sh"; printf "%s\\n" "$PATH"',
                                     'sh', str(repo)], env={'PATH': '/usr/bin:/bin', 'HOME': '/'}, text=True,
                                    capture_output=True, timeout=60, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), what)
            self.assertEqual(log.exists(), called, what)
            # A builder guest's PATH is left as it is; any other process gets the wrappers first.
            self.assertEqual(result.stdout, '/usr/bin:/bin\n' if called else f'{repo}/tools/toolroot-bin:/usr/bin:/bin\n',
                             what)

    def test_the_real_status_of_this_user_stops_before_the_test(self):
        """The stand-in command line only: this ordinary user's own /proc/self/status, as the shell
        reads it, stops both scripts before the test."""
        if os.getuid() == 0 or os.geteuid() == 0:
            self.fail('the host tests run as an ordinary user')
        repo, log = self.checkout('real', None)
        for script in ('. "$WL/tools/toolroot-select.sh"; toolroot_select', '. "$WL/tools/toolroot-path.sh"'):
            result = subprocess.run(['sh', '-c', f'WL=$1; {script}', 'sh', str(repo)],
                                    env={'PATH': '/usr/bin:/bin', 'HOME': '/'}, text=True,
                                    capture_output=True, timeout=60, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), script)
            self.assertFalse(log.exists(), script)


CC_NAMES = ('cc', 'gcc', 'x86_64-linux-gnu-gcc')
NO_HOST_LINK = ("toolroot-bin/{name}: refused: WL_HOST_LINK is set, and it is no longer honoured: no link goes "
                "to the machine's compiler (docs/DECISIONS.md, decision 22); unset it\n")


class NoMachineRouteTest(unittest.TestCase):
    """Decision 22: no wrapper of tools/toolroot-bin hands work to the machine's compiler, linker
    or toolchain. A link the tool root cannot make (a sanitizer whose runtime it lacks) and
    WL_HOST_LINK set are refused with one stderr line and status 1, and nothing outside the tool
    root runs: a trap folder on PATH records every call of the machine's compiler, linker and
    assembler names, and an execve trace records every program started, by any path, /usr/bin's
    included. The trace is the tool root's own strace (its [host-run] section, run through
    tools/toolroot-run.sh by tools/toolroot_select.py's host_run, contained and failing closed),
    never the machine's: a clean Debian machine has no strace, and without the root's the tests
    fail rather than skip. address and undefined still link from the tool root's libasan8 and
    libubsan1."""

    REAL = REAL_ROOT
    DRIVER = REAL_ROOT / 'usr/bin/x86_64-linux-gnu-gcc-14'
    TRAP_NAMES = (
        'cc', 'gcc', 'x86_64-linux-gnu-gcc', 'c++', 'g++', 'cpp', 'gcc-14', 'gcc-15', 'cc1', 'collect2',
        'lto-wrapper', 'ld', 'ld.bfd', 'ld.gold', 'ld.lld', 'x86_64-linux-gnu-ld', 'as',
        'x86_64-linux-gnu-as', 'clang', 'rustc', 'cargo',
    )

    @classmethod
    def strace_argv(cls):
        """The argv that starts the tool root's own strace (REAL_ROOT's [host-run] strace), or a
        test failure naming what is missing. Never a machine path."""
        sys.path.insert(0, str(ROOT / 'tools'))
        try:
            import toolroot_select
        finally:
            sys.path.pop(0)
        try:
            with mock.patch.dict(os.environ, {'WL_TOOLROOT': str(cls.REAL)}):
                return toolroot_select.host_run('strace', 'usr/bin/strace', 'strace')
        except toolroot_select.Missing as error:
            raise AssertionError(f"no execve witness: the tool root's strace is missing ({error}); "
                                 'run sh tools/fetch-toolroot.sh') from None

    def setUp(self):
        self.strace = self.strace_argv()
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix='noroute-', dir=SCRATCH)
        self.work = w = Path(self.tmp.name)
        self.trap = w / 'trap'
        self.trap.mkdir()
        self.log = w / 'trap.log'
        for name in self.TRAP_NAMES:
            trap = self.trap / name
            trap.write_text(f'#!/bin/sh\necho "TRAP {name} $*" >> {self.log}\nexit 99\n', encoding='ascii')
            trap.chmod(0o755)
        (w / 'tmp').mkdir()
        self.hello_c = w / 'hello.c'
        self.hello_c.write_text('int main(void){volatile int a[4]; volatile int i = 2; a[i] = 1;'
                                ' return 40 + a[2] + 1;}\n', encoding='ascii')
        self.hello_rs = w / 'hello.rs'
        self.hello_rs.write_text('fn main(){std::process::exit(42);}\n', encoding='ascii')
        # This checkout's wrappers, and those of a made-up checkout whose tools read a kernel
        # command line holding the payload's token (every instance's, the clean Debian VM's too):
        # there the builder-guest test must stop at this ordinary user's uid, before /usr/bin/id.
        self.checkouts = (ROOT / 'tools/toolroot-bin', payload_checkout(w / 'payload-checkout'))
        self.bin = self.checkouts[0]
        self.base_env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'TMPDIR': str(w / 'tmp'),
                         'PATH': f'{self.trap}:/usr/bin:/bin'}

    def tearDown(self):
        self.tmp.cleanup()

    def allowed_exec(self, path):
        """A program a wrapper may start: a file of the checkout's tools/toolroot-bin (this one's or
        the made-up payload checkout's), anything inside the tool root, the machine's shell, prlimit
        and readlink (none a compiler, linker or assembler)."""
        real = Path(os.path.realpath(path))
        if any(real.is_relative_to(b.resolve()) for b in self.checkouts) or real.is_relative_to(self.REAL.resolve()):
            return True
        return str(real) in {os.path.realpath(p) for p in ('/bin/sh', '/usr/bin/prlimit', '/usr/bin/readlink')}

    def run_cmd(self, argv, extra_env=None, path_first=False):
        """argv under prlimit and the tool root's strace, PATH = [the wrappers:]trap:/usr/bin:/bin.
        Returns the result, the trap's hits and the programs started outside allowed_exec."""
        if self.log.exists():
            self.log.unlink()
        env = dict(self.base_env)
        if path_first:
            env['PATH'] = f'{self.bin}:{env["PATH"]}'
        env.update(extra_env or {})
        trace = self.work / 'execve.log'
        if trace.exists():
            trace.unlink()
        # host_run's shell assigns WL_TOOLROOT for its own selection; the traced command gets
        # the caller's value back (strace -E), so the wrappers see exactly env.
        keep = ['-E', f'WL_TOOLROOT={env["WL_TOOLROOT"]}'] if 'WL_TOOLROOT' in env else []
        lead = [*self.strace, '-f', '-qq', '-e', 'trace=execve', *keep, '-o', str(trace)]
        argv = own_sh(argv, env)
        res = subprocess.run([*lead, 'prlimit', '--core=1:1', '--', *argv], env=env, cwd=self.work, text=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             timeout=300, check=False)
        hits = self.log.read_text().splitlines() if self.log.exists() else []
        self.assertTrue(trace.is_file(), ("the tool root's strace wrote no trace", res.stderr[-400:]))
        started = re.findall(r'execve\("([^"]+)", .*\) = 0$', trace.read_text(), re.M)
        self.assertTrue(started, 'the execve trace recorded nothing')
        outside = [p for p in started if not self.allowed_exec(p)]
        return res, hits, outside

    def test_ubsan_names_match_the_argument_rule(self):
        """The cc wrapper's undefined-behaviour runtime names are toolroot-args.py's CC_SANITIZERS
        less address: a check the argument rule allows always has its runtime looked for."""
        text = (self.bin / 'cc').read_text()
        names = re.search(r'\n\s*(undefined\|[^)]*)\) runtime=libubsan\.so\.1', text).group(1)
        names = {n.strip(' \\\n') for n in names.split('|')}
        tree = ast.parse((self.bin / 'toolroot-args.py').read_text())
        allowed = next(ast.literal_eval(node.value) for node in ast.walk(tree)
                       if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == 'CC_SANITIZERS'
                                                                for t in node.targets))
        self.assertEqual(names, set(allowed) - {'address'})

    def test_no_machine_route_is_left(self):
        """No wrapper and no helper finds or runs the machine's own program: toolroot_machine_program
        is gone, and no wrapper names WL_HOST_LINK except to refuse it."""
        for path in (ROOT / 'tools/toolroot-select.sh', *sorted(p for p in self.bin.rglob('*') if p.is_file()
                                                                and '__pycache__' not in p.parts)):
            text = path.read_text(errors='replace')
            self.assertNotIn('toolroot_machine_program', text, path)
            for line in text.splitlines():
                code = line.strip()
                if 'WL_HOST_LINK' in code and not code.startswith('#'):
                    self.assertTrue(code == '[ -z "${WL_HOST_LINK:-}" ] ||' or
                                    code.startswith('fail "refused: WL_HOST_LINK is set, and it is no longer honoured'),
                                    (path, line))

    @unittest.skipUnless(DRIVER.is_file(), 'the Debian tool root has no compiler (run sh tools/fetch-toolroot.sh)')
    def test_the_payload_token_is_read_from_the_stand_in(self):
        """The control of the made-up payload checkout: given a stand-in status that says root as
        well, the builder-guest test does run, and the trace sees its /usr/bin/id. So the token
        is read there, and it is this user's uid alone that keeps the cases below exec-free."""
        root_checkout = payload_checkout(self.work / 'payload-root', status='Name:\tsh\nUid:\t0\t0\t0\t0\n').parent.parent
        root_bin = root_checkout / 'tools/toolroot-bin'
        self.checkouts = (*self.checkouts, root_bin)
        r, hits, outside = self.run_cmd([str(root_bin / 'cc'), '--way-resolve'])
        self.assertEqual(hits, [])
        self.assertIn(os.path.realpath('/usr/bin/id'), [os.path.realpath(p) for p in outside], (outside, r.stderr))

    @unittest.skipUnless(DRIVER.is_file() and (REAL_ROOT / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_refused_links_run_nothing_outside_the_root(self):
        refused = ("toolroot-bin/{name}: refused: {flag}: the sanitizer {san} needs its runtime {rt} ({pkg}), "
                   "which tools/toolroot-packages.list does not fetch into the tool root, and the machine's "
                   "compiler is not used for it (decision 22)\n")
        other = ("toolroot-bin/{name}: refused: {flag}: the tool root {root} carries no runtime for the "
                 "sanitizer {san}, and the machine's compiler is not used for it (decision 22)\n")
        root = self.REAL.resolve()
        cases = [
            ('-fsanitize=thread', refused, dict(san='thread', rt='libtsan.so.2', pkg='libtsan2')),
            ('-fsanitize=leak', refused, dict(san='leak', rt='liblsan.so.0', pkg='liblsan0')),
            ('-fsanitize=hwaddress', refused, dict(san='hwaddress', rt='libhwasan.so.0', pkg='libhwasan0')),
            ('-fsanitize=address,thread', refused, dict(san='thread', rt='libtsan.so.2', pkg='libtsan2')),
            ('-fsanitize=undefined,leak', refused, dict(san='leak', rt='liblsan.so.0', pkg='liblsan0')),
            ('-fsanitize=memory', other, dict(san='memory', root=root)),
            ('-fsanitize=address,memory', other, dict(san='memory', root=root)),
        ]
        for self.bin in self.checkouts:
            for name in CC_NAMES:
                for flag, line, fields in cases:
                    for path_first in (False, True):
                        out = self.work / 'refused'
                        argv = [name if path_first else str(self.bin / name), flag, '-o', str(out), str(self.hello_c)]
                        r, hits, outside = self.run_cmd(argv, path_first=path_first)
                        what = (self.bin, name, flag, path_first)
                        self.assertEqual((r.returncode, r.stderr), (1, line.format(name=name, flag=flag, **fields)), what)
                        self.assertEqual((hits, outside), ([], []), what)
                        self.assertFalse(out.exists(), what)
                for args, extra in ((['-o', str(self.work / 'h1'), str(self.hello_c)], {'WL_HOST_LINK': '1'}),
                                    (['-c', '-o', str(self.work / 'h1.o'), str(self.hello_c)], {'WL_HOST_LINK': '1'}),
                                    (['-fsanitize=address', '-o', str(self.work / 'h2'), str(self.hello_c)],
                                     {'WL_HOST_LINK': 'true'}),
                                    (['--way-resolve'], {'WL_HOST_LINK': '0'})):
                    for path_first in (False, True):
                        argv = [name if path_first else str(self.bin / name), *args]
                        r, hits, outside = self.run_cmd(argv, extra, path_first=path_first)
                        what = (self.bin, name, args, extra, path_first)
                        self.assertEqual((r.returncode, r.stderr, r.stdout), (1, NO_HOST_LINK.format(name=name), ''), what)
                        self.assertEqual((hits, outside), ([], []), what)
                self.assertFalse(any((self.work / n).exists() for n in ('h1', 'h1.o', 'h2')))

    @unittest.skipUnless(DRIVER.is_file() and (REAL_ROOT / 'usr/bin/rustc').is_file()
                         and (REAL_ROOT / 'kernel-rust/usr/bin/cargo').is_file()
                         and (REAL_ROOT / 'host-run/usr/bin/python3.13').is_file(),
                         'the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
    def test_rust_wrappers_refuse_the_host_link(self):
        """WL_HOST_LINK is refused by rustc, rustc-kernel and cargo-kernel too (their link goes
        through cc, whose environment the jail rebuilds without it), and a Rust link argument
        naming a sanitizer the root lacks is refused by the argument rule."""
        for bin_dir in self.checkouts:
            self.rust_wrappers_refuse_the_host_link(bin_dir)

    def rust_wrappers_refuse_the_host_link(self, bin_dir):
        for name, args in (('rustc', ['-o', str(self.work / 'r1'), str(self.hello_rs)]),
                           ('rustc-kernel', ['--version']),
                           ('cargo-kernel', ['--version'])):
            r, hits, outside = self.run_cmd([str(bin_dir / name), *args], {'WL_HOST_LINK': '1'})
            self.assertEqual((r.returncode, r.stderr, r.stdout), (1, NO_HOST_LINK.format(name=name), ''), name)
            self.assertEqual((hits, outside), ([], []), name)
        for flag in ('thread', 'leak', 'address,thread'):
            r, hits, outside = self.run_cmd([str(bin_dir / 'rustc'), '-C', 'default-linker-libraries=yes',
                                             '-C', f'link-arg=-fsanitize={flag}', '-o', str(self.work / 'r2'),
                                             str(self.hello_rs)])
            self.assertEqual(r.returncode, 1, (flag, r.stderr))
            self.assertIn('refused', r.stderr, flag)
            self.assertEqual((hits, outside), ([], []), flag)
            self.assertFalse((self.work / 'r2').exists(), flag)

    @unittest.skipUnless(DRIVER.is_file() and (REAL_ROOT / 'host-run/usr/bin/python3.13').is_file()
                         and (REAL_ROOT / 'usr/lib/x86_64-linux-gnu/libasan.so.8').is_file()
                         and (REAL_ROOT / 'usr/lib/x86_64-linux-gnu/libubsan.so.1').is_file(),
                         'the Debian tool root has no compiler or sanitizer runtimes (run sh tools/fetch-toolroot.sh)')
    def test_address_and_undefined_link_from_the_root(self):
        """address and undefined (and undefined's named checks) link with the tool root's
        compiler against its libasan8 and libubsan1, and the programs run on those runtimes."""
        runtimes = self.work / 'san-runtimes'
        runtimes.mkdir()
        for runtime in ('libasan.so.8', 'libubsan.so.1'):
            (runtimes / runtime).symlink_to((self.REAL / 'usr/lib/x86_64-linux-gnu' / runtime).resolve())
        for self.bin in self.checkouts:
            for flags, needed in ((['-fsanitize=address'], {'libasan.so.8'}),
                                  (['-fsanitize=undefined'], {'libubsan.so.1'}),
                                  (['-fsanitize=address,undefined'], {'libasan.so.8', 'libubsan.so.1'}),
                                  (['-fsanitize=address', '-fsanitize=undefined'], {'libasan.so.8', 'libubsan.so.1'}),
                                  (['-fsanitize=bounds,shift'], {'libubsan.so.1'})):
                for name in CC_NAMES:
                    out = self.work / f'san-{name}-{self.bin.parent.parent.name}'
                    if out.exists():
                        out.unlink()
                    r, hits, outside = self.run_cmd([str(self.bin / name), *flags, '-o', str(out), str(self.hello_c)])
                    what = (self.bin, name, flags)
                    self.assertEqual((r.returncode, r.stderr), (0, ''), what)
                    self.assertEqual((hits, outside), ([], []), what)
                    listed = set(re.findall(r'\(NEEDED\).*\[(.*)\]', root_binutil('readelf', '-d', str(out))))
                    self.assertTrue(needed <= listed, (what, listed))
                    ran = subprocess.run([str(out)], env={'LD_LIBRARY_PATH': str(runtimes), 'PATH': '/usr/bin:/bin'},
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
                    self.assertEqual(ran.returncode, 42, (what, ran.stderr[-300:]))


class ArgValuesTest(unittest.TestCase):
    """build_allowed_roots reads a call's arguments with the arities its checkers read them with:
    the value of another option (-MT, -D, --remap-path-prefix, --cfg, -p, ...) is never taken as an
    output (-o<path>) and widens no root, and nothing after '--' is the tool's option (review of
    tmp/way-readconf round 4, R4-3, on main's argument layer). Each separate-value option of every
    mode is checked with a value spelled -o<victim>/x; live, the wrappers refuse -I and -L of a
    folder outside the roots with such a value beside them, as they do without it."""

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(prefix='argvalues-', dir=SCRATCH)
        self.work = Path(self.tmp.name)
        self.args = load('toolroot_args_av', ROOT / 'tools/toolroot-bin/toolroot-args.py')
        self.victim = self.work / 'victim'
        self.victim.mkdir()
        self.root = os.path.realpath(REAL_ROOT) if REAL_ROOT.exists() else str(self.work / 'root')

    def tearDown(self):
        self.tmp.cleanup()

    def roots(self, args, mode):
        old = os.getcwd()
        os.chdir(self.work)
        try:
            with mock.patch.dict(os.environ, {'PATH': '/usr/bin:/bin'}, clear=True):
                return self.args.build_allowed_roots(self.root, mode, list(args))
        finally:
            os.chdir(old)

    def test_option_values_are_never_outputs(self):
        v = os.path.realpath(self.victim)
        smuggled = f'-o{self.victim}/x'
        named_outputs = {'cc': {'-o'}, 'rustc': {'-o', '--out-dir'}, 'cargo': {'--target-dir', '--manifest-path'}}
        for mode, own in named_outputs.items():
            opts = sorted(self.args.separate_value_options(mode=mode) - own)
            self.assertTrue(opts, mode)
            for opt in opts:
                self.assertNotIn(v, self.roots([opt, smuggled, 'x'], mode=mode), (mode, opt))
        # Named as the output itself, it is one (by design).
        self.assertIn(v, self.roots(['-c', '-o', f'{self.victim}/x.o', 'x.c'], mode='cc'))
        self.assertIn(v, self.roots([smuggled, '-c', 'x.c'], mode='cc'))
        self.assertIn(v, self.roots(['--out-dir', str(self.victim), 'x.rs'], mode='rustc'))
        self.assertIn(v, self.roots(['build', '--target-dir', str(self.victim)], mode='cargo'))
        # After '--' nothing is cargo's (or the tool's).
        self.assertNotIn(v, self.roots(['test', '--offline', '--', '--target-dir', str(self.victim)], mode='cargo'))
        self.assertNotIn(v, self.roots(['run', '--offline', '--', '--manifest-path', f'{self.victim}/Cargo.toml'],
                                       mode='cargo'))
        self.assertNotIn(v, self.roots(['-c', 'x.c', '--', '-o', f'{self.victim}/x'], mode='cc'))
        self.assertNotIn(v, self.roots(['x.rs', '--', '--out-dir', str(self.victim)], mode='rustc'))

    def test_separate_value_options_match_the_checkers(self):
        # Every option the cc checker takes a separate value for is in the table: a call that
        # names each with a plain value passes the checker's arity (no value read as an operand).
        cc = self.args.separate_value_options(mode='cc')
        for opt in ('-MT', '-MQ', '-MF', '-D', '-U', '-x', '-u', '-e', '-l', '-I', '-L', '-include', '-Xlinker'):
            self.assertIn(opt, cc)
        rs = self.args.separate_value_options(mode='rustc')
        for opt in ('--remap-path-prefix', '--cfg', '--check-cfg', '-C', '-L', '--extern', '--crate-name', '-A', '--deny'):
            self.assertIn(opt, rs)
        self.assertIn('-p', self.args.separate_value_options(mode='cargo'))

    @unittest.skipUnless((REAL_ROOT / 'usr/bin/x86_64-linux-gnu-gcc-14').is_file(), 'needs the Debian tool root')
    def test_live_a_smuggled_value_widens_nothing(self):
        run = self.work / 'run'
        run.mkdir()
        (self.victim / 'v.h').write_text('#define V 7\n', encoding='ascii')
        (run / 'g.c').write_text('#include "v.h"\nint g(void) { return V; }\n', encoding='ascii')
        (run / 'h.rs').write_text('pub fn one() -> u32 { 1 }\n', encoding='ascii')
        libdir = self.work / 'libdir'
        libdir.mkdir()
        # A made-up checkout: this one would hold the victim (its whole tree is an allowed root).
        repo = self.work / 'repo'
        install_toolroot_cc(repo)
        (repo / 'local').mkdir()
        (repo / 'local/toolroot-debian').symlink_to(REAL_ROOT.resolve())
        bindir = repo / 'tools/toolroot-bin'
        env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}

        def call(argv):
            return run_rust(['prlimit', '--core=1:1', '--', *argv], env=env, cwd=run, text=True,
                            capture_output=True, timeout=300, check=False)
        cc, rustc = str(bindir / 'cc'), str(bindir / 'rustc')
        for vector in ([], ['-MD', '-MF', 'dep.d', '-MT', f'-o{self.victim}/x'], ['-D', f'-o{self.victim}/x'],
                       ['-MQ', f'-o{self.victim}/x']):
            r = call([cc, *vector, '-I', str(self.victim), '-c', 'g.c', '-o', 'out.o'])
            self.assertNotEqual(r.returncode, 0, (vector, r.stderr))
            self.assertIn('outside the selected tool root, tree and build output', r.stderr, vector)
        for vector in ([], ['--remap-path-prefix', f'-o{libdir}/x=neutral'], ['--cfg', f'-o{libdir}/x']):
            r = call([rustc, '--crate-type', 'lib', *vector, '-L', f'native={libdir}', '--out-dir', str(run / 'ro'), 'h.rs'])
            self.assertNotEqual(r.returncode, 0, (vector, r.stderr))
            self.assertIn('outside the selected tool root, tree and build output', r.stderr, vector)
        self.assertEqual(sorted(os.listdir(self.victim)), ['v.h'])
def shim_path(bin_dir, root, name):
    """Where toolroot-jail.py of <bin_dir> puts its shim <name> (cc, kernel/rustc) for <root>."""
    jail = load('toolroot_jail_expect', Path(bin_dir) / 'toolroot-jail.py')
    return os.path.join(jail.shim_dir(os.path.realpath(root), os.path.realpath(bin_dir))[0], name)


def sibling_checkout(test, name):
    """A made-up checkout in a scratch folder of its own (removed with the test)."""
    SCRATCH.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.TemporaryDirectory(prefix=f'{name}-', dir=SCRATCH)
    test.addCleanup(tmp.cleanup)
    return Path(tmp.name) / name


def landlock_abi_live():
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))


class ShimTest(unittest.TestCase):
    """toolroot-jail.py's shims: the cc and kernel rustc wrappers on the tool root's own busybox sh,
    made once and read-only, a tampered folder refused, the checker's -C linker accepting the
    verified shim only; and the wrappers' entry points behave the same under busybox ash as under
    the machine's /bin/sh (the ash matrix)."""

    def setUp(self):
        if not (REAL_ROOT / 'usr/bin/busybox').is_file() or not (REAL_ROOT / 'usr/bin/x86_64-linux-gnu-gcc-14').is_file():
            self.skipTest('the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
        self.repo = sibling_checkout(self, 'shimrepo')
        install_toolroot_cc(self.repo)
        (self.repo / 'local').mkdir()
        (self.repo / 'local/toolroot-debian').symlink_to(REAL_ROOT.resolve())
        self.bin = self.repo / 'tools/toolroot-bin'
        self.jail = load('toolroot_jail_shim', self.bin / 'toolroot-jail.py')
        self.root = os.path.realpath(REAL_ROOT)
        self.here = os.path.realpath(self.bin)
        self.work = self.repo.parent / 'work'
        self.work.mkdir()
        self.env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'PATH': '/usr/bin:/bin',
                    'TMPDIR': str(self.work)}

    def tearDown(self):
        shims = self.repo / 'local/tmp/toolroot-shims'
        if shims.is_dir():
            for d in [shims, *shims.rglob('*')]:
                if d.is_dir() and not d.is_symlink():
                    d.chmod(0o755)

    def test_made_once_read_only_and_tamper_refused(self):
        shims = {k: h.path for k, h in self.jail.ensure_shims('t', self.root, self.here).items()}
        self.assertEqual(sorted(shims), ['cc', 'kernel/rustc'])
        folder = Path(shims['cc']).parent
        for p in (folder, folder / 'kernel', Path(shims['cc']), Path(shims['kernel/rustc'])):
            self.assertEqual(p.lstat().st_mode & 0o7777, 0o555, p)
        text = Path(shims['cc']).read_text(encoding='utf-8')
        self.assertTrue(text.startswith(f'#!{self.root}/usr/bin/busybox sh\n'), text)
        self.assertIn(f"sh '{self.here}/cc' \"$@\"", text)
        self.assertEqual({k: h.path for k, h in self.jail.ensure_shims('t', self.root, self.here).items()}, shims)
        self.assertEqual([p.name for p in folder.parent.iterdir()], [folder.name])
        # Tampered: content, then mode; each is refused, never rewritten.
        cc = Path(shims['cc'])
        cc.chmod(0o755)
        folder.chmod(0o755)
        cc.write_text(text + 'echo extra\n', encoding='utf-8')
        cc.chmod(0o555)
        folder.chmod(0o555)
        buf = io.StringIO()
        with mock.patch.object(sys, 'stderr', buf), self.assertRaises(SystemExit) as ctx:
            self.jail.ensure_shims('t', self.root, self.here)
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn('does not hold the wrappers\' shims', buf.getvalue())
        self.assertIn('echo extra', cc.read_text(encoding='utf-8'))
        cc.chmod(0o755)
        folder.chmod(0o755)
        cc.write_text(text, encoding='utf-8')
        folder.chmod(0o555)
        self.assertIsNone(self.jail.shims_verified(self.root, self.here))

    def test_a_root_of_slash_keeps_the_wrapper_scripts(self):
        # The builder guest's own system is the tool root: its /bin/sh runs the wrappers.
        got = self.jail.wrapper_scripts('t', '/', self.here)
        self.assertEqual(got, {'cc': f'{self.here}/cc', 'kernel/rustc': f'{self.here}/kernel/rustc'})
        self.assertFalse((self.repo / 'local/tmp/toolroot-shims').exists())

    def test_checker_takes_the_verified_shim_as_linker_only(self):
        args = load('toolroot_args_shim', self.bin / 'toolroot-args.py')
        shims = {k: h.path for k, h in self.jail.ensure_shims('t', self.root, self.here).items()}
        args.check_codegen(self.root, f'linker={shims["cc"]}')
        args.check_codegen(self.root, f'linker={self.here}/cc')
        copy = self.work / 'cc'
        shutil.copyfile(shims['cc'], copy)
        copy.chmod(0o555)
        for bad in (str(copy), f'{self.root}/usr/bin/x86_64-linux-gnu-gcc-14', '/bin/sh'):
            with self.assertRaises(args.Refused):
                args.check_codegen(self.root, f'linker={bad}')

    def run_both(self, argv_tail, script='cc', extra=None):
        """The same call through another sh and through the shim's busybox sh: the machine's /bin/sh
        for cc, the root's busybox sh started directly for the Rust wrappers (which refuse the
        machine's sh: toolroot_require_own_sh)."""
        shims = {k: h.path for k, h in self.jail.ensure_shims('t', self.root, self.here).items()}
        env = dict(self.env, **(extra or {}))
        out = []
        first = ['/bin/sh', str(self.bin / script), *argv_tail]
        for argv in (first if script == 'cc' else own_sh(first, env),
                     [shims['cc' if script == 'cc' else 'kernel/rustc'], *argv_tail]):
            out.append(subprocess.run(['prlimit', '--core=1:1', '--', *argv], env=env, cwd=self.work,
                                      text=True, capture_output=True, timeout=300, check=False))
        return out

    def test_ash_matrix_of_the_wrappers_entry_points(self):
        (self.work / 'h.c').write_text('int main(void){ return 42; }\n', encoding='ascii')
        (self.work / 'h.rs').write_text('fn main(){ std::process::exit(42); }\n', encoding='ascii')
        for label, tail, script, extra in (
                ('resolve', ['--way-resolve'], 'cc', None),
                ('static link', ['-static', '-o', 'hs', 'h.c'], 'cc', None),
                ('host link refused', ['-o', 'hx', 'h.c'], 'cc', {'WL_HOST_LINK': '1'}),
                ('sanitizer refused', ['-fsanitize=thread', '-o', 'ht', 'h.c'], 'cc', None),
                ('machine path refused', ['-I', '/usr/include', '-c', '-o', 'hi.o', 'h.c'], 'cc', None),
                ('chain guard', ['-c', '-o', 'hg.o', 'h.c'], 'cc', {'WL_TOOLROOT_BIN_ACTIVE': 'cc'}),
                ('kernel rustc resolve', ['--way-resolve'], 'rustc-kernel', None),
                ('kernel rustc static', ['-C', 'target-feature=+crt-static', '-o', 'hr', 'h.rs'], 'rustc-kernel', None),
                ('kernel rustc toolchain refused', ['+stable', '--version'], 'rustc-kernel', None)):
            dash, ash = self.run_both(tail, script, extra)
            self.assertEqual((dash.returncode, dash.stdout, dash.stderr), (ash.returncode, ash.stdout, ash.stderr),
                             label)
            if label in ('resolve', 'static link', 'kernel rustc resolve', 'kernel rustc static'):
                self.assertEqual(ash.returncode, 0, (label, ash.stderr))
            else:
                self.assertNotEqual(ash.returncode, 0, label)
        ran = subprocess.run([str(self.work / 'hs')], check=False, timeout=60)
        self.assertEqual(ran.returncode, 42)


class DecisionTwentyThreeTest(unittest.TestCase):
    """Decision 23: nothing of the machine's userland in the rustc and cargo-kernel exec chains.
    The jails' execution lists name the tool root, the verified shims and (cargo-kernel) the target
    only: never /bin/sh or the machine's loader. Live: a build script that tries the machine's
    /bin/sh and a machine program is refused, the cc it finds on PATH is the shim and compiles, and
    the build script and test program are static (no program interpreter). The shims fail closed
    (one refusal line, no traceback, no hang) when their folder is a link, unreadable (mode 0000),
    holds a FIFO in a shim's place, or a shim is replaced in place between its check and its rule."""

    def setUp(self):
        if not (REAL_ROOT / 'usr/bin/busybox').is_file() or not (REAL_ROOT / 'usr/bin/x86_64-linux-gnu-gcc-14').is_file():
            self.skipTest('the Debian tool root is incomplete (run sh tools/fetch-toolroot.sh)')
        self.repo = sibling_checkout(self, 'd23repo')
        install_toolroot_cc(self.repo)
        (self.repo / 'local').mkdir()
        (self.repo / 'local/toolroot-debian').symlink_to(REAL_ROOT.resolve())
        self.bin = self.repo / 'tools/toolroot-bin'
        self.jail = load('toolroot_jail_d23', self.bin / 'toolroot-jail.py')
        self.root = os.path.realpath(REAL_ROOT)
        self.here = os.path.realpath(self.bin)
        self.work = self.repo.parent / 'work'
        self.work.mkdir()

    def tearDown(self):
        for d in [self.repo, *self.repo.rglob('*')] if self.repo.exists() else []:
            if d.is_dir() and not d.is_symlink():
                d.chmod(0o755)

    def captured_allow(self, fn, params, args, env=None):
        """The execution list a jail would install (apply_landlock and exec stubbed)."""
        got = {}

        class Done(Exception):
            pass

        def fake_apply(prefix, allow, protect=None):
            got['allow'] = list(allow)
            got['protect'] = protect

        def fake_exec(prefix, program, a, e):
            got['env'], got['args'] = e, a
            raise Done()
        with mock.patch.object(self.jail, 'apply_landlock', fake_apply), \
                mock.patch.object(self.jail, 'exec_confined', fake_exec), \
                mock.patch.dict(os.environ, env or {}):
            try:
                fn(params, args)
            except Done:
                pass
        return got

    def test_the_execution_lists_name_nothing_of_the_machine(self):
        ld = [os.path.realpath(p) for p in ('/lib64/ld-linux-x86-64.so.2', '/bin/sh', '/usr/bin/dash')
              if os.path.exists(p)]
        r = self.captured_allow(self.jail.exec_rustc, ['rustc', self.root, os.path.join(self.root, 'usr/bin/rustc'),
                                                       self.here, '0'],
                                ['--version'])
        t = self.work / 'target'
        k = self.captured_allow(self.jail.exec_cargo_kernel,
                                [self.root, f'{self.root}/kernel-rust/usr/bin/cargo', self.here,
                                 str(self.repo / 'local/tmp/cargo-kernel/home'), str(t)], ['build', '--offline'])
        for label, got, n_shims in (('rustc', r, 1), ('cargo-kernel', k, 2)):
            allow = got['allow']
            shims = [a for a in allow if isinstance(a, self.jail.HeldFile)]
            self.assertEqual(len(shims), n_shims, (label, allow))
            for a in allow:
                p = a.path if isinstance(a, self.jail.HeldFile) else os.path.realpath(a)
                self.assertNotIn(p, ld, (label, p))
                self.assertTrue(p == self.root or p.startswith(self.root + '/') or p.startswith(self.jail.SHIM_PARENT + '/')
                                or p == os.path.realpath(t), (label, p))
        self.assertEqual(r['args'][-2:], ['-C', f'linker={shims_cc(self)}'])
        # Both write-protect the shims, the wrappers and the root (write_cover).
        for got in (r, k):
            self.assertEqual(got['protect'], self.jail.protected_trees(self.root))
        env = k['env']
        self.assertEqual(env['RUSTC'], os.path.join(os.path.dirname(shims_cc(self)), 'kernel/rustc'))
        self.assertEqual(env['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER'], shims_cc(self))
        self.assertEqual(env['PATH'].split(':')[1], os.path.dirname(shims_cc(self)))
        self.assertEqual(env['CARGO_ENCODED_RUSTFLAGS'], '-Ctarget-feature=+crt-static')
        self.assertEqual(env['CARGO_ENCODED_RUSTDOCFLAGS'], '-Ctarget-feature=+crt-static')
        # The rustc wrapper no longer appends a linker of its own: the jail's is the last.
        self.assertNotIn('linker=', (self.bin / 'rustc').read_text(encoding='utf-8').split('toolroot-jail.py')[-1])

    def test_live_build_script_finds_no_machine_shell_and_is_static(self):
        if landlock_abi_live() < 1 or not (REAL_ROOT / 'kernel-rust/usr/bin/cargo').is_file():
            self.skipTest('needs Landlock and the kernel-rust section')
        c = self.repo / 'hosttests/d23probe'
        (c / 'src').mkdir(parents=True)
        (c / 'Cargo.toml').write_text('[package]\nname = "d23probe"\nversion = "0.1.0"\nedition = "2021"\n'
                                      'build = "build.rs"\n\n[workspace]\n', encoding='ascii')
        (c / 'Cargo.lock').write_text('# This file is automatically @generated by Cargo.\n# It is not intended for '
                                      'manual editing.\nversion = 4\n\n[[package]]\nname = "d23probe"\nversion = "0.1.0"\n',
                                      encoding='ascii')
        (c / 'build.rs').write_text(
            'use std::{env, fs, path::PathBuf, process::Command};\n'
            'fn main() {\n'
            '    let out = PathBuf::from(env::var("OUT_DIR").unwrap());\n'
            '    fs::write(out.join("p.c"), "int p(void) { return 7; }\\n").unwrap();\n'
            '    for (label, prog, args) in [("SH", "/bin/sh", vec!["-c", "true"]), ("ENV", "/usr/bin/env", vec!["true"]),\n'
            '                                ("CC", "cc", vec!["-c", "-o"])] {\n'
            '        let mut cmd = Command::new(prog);\n'
            '        cmd.args(&args);\n'
            '        if label == "CC" { cmd.arg(out.join("p.o")).arg(out.join("p.c")); }\n'
            '        match cmd.output() {\n'
            '            Ok(o) => println!("cargo:warning=D23 {label} status {:?}", o.status.code()),\n'
            '            Err(e) => println!("cargo:warning=D23 {label} error {:?}", e.raw_os_error()),\n'
            '        }\n'
            '    }\n'
            '}\n', encoding='ascii')
        (c / 'src/main.rs').write_text('fn main() {}\n#[test]\nfn runs() { assert_eq!(1 + 1, 2); }\n', encoding='ascii')
        t = self.repo / 'local/build/t'
        env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}
        res = run_rust(['prlimit', '--core=1:1', '--', str(self.bin / 'cargo-kernel'), 'test', '--offline',
                              '--manifest-path', str(c / 'Cargo.toml'), '--target-dir', str(t)],
                             env=env, cwd=self.work, text=True, capture_output=True, timeout=600, check=False)
        out = res.stdout + res.stderr
        self.assertEqual(res.returncode, 0, out[-3000:])
        import errno as _e
        self.assertIn(f'D23 SH error Some({_e.EACCES})', out)
        self.assertIn(f'D23 ENV error Some({_e.EACCES})', out)
        self.assertIn('D23 CC status Some(0)', out)
        self.assertIn('test runs ... ok', out)
        readelf = REAL_ROOT / 'usr/bin/x86_64-linux-gnu-readelf'
        progs = [p for p in list(t.glob('debug/build/d23probe-*/build-script-build')) + list(t.glob('debug/deps/d23probe-*'))
                 if p.is_file() and os.access(p, os.X_OK) and not p.suffix]
        self.assertGreaterEqual(len(progs), 2, progs)
        for p in progs:
            hdr = run_rust([str(readelf), '-l', str(p)], text=True, capture_output=True, check=True).stdout
            self.assertNotIn('INTERP', hdr, p)

    def test_the_rust_wrappers_run_only_on_the_roots_own_sh(self):
        """Decision 23 to the entry: rustc, rustc-kernel, cargo-kernel and kernel/rustc refuse to run
        on the machine's sh (started by sh, by their #! line, or by name from PATH), and run when
        started by toolroot_sh (tools/toolroot-select.sh) on the tool root's own busybox sh."""
        if not (REAL_ROOT / 'kernel-rust/usr/bin/cargo').is_file():
            self.skipTest('needs the kernel-rust section')
        bin_dir = ROOT / 'tools/toolroot-bin'
        env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'PATH': f'{bin_dir}:/usr/bin:/bin',
               'WL_TOOLROOT': str(REAL_ROOT.resolve())}
        launcher = 'WL=$0; . "$WL/tools/toolroot-select.sh" && toolroot_sh "$@"'
        for name, first in (('rustc', 'rustc '), ('rustc-kernel', 'rustc '), ('cargo-kernel', 'cargo '),
                            ('kernel/rustc', 'rustc ')):
            path = str(bin_dir / name)
            starts = [['/bin/sh', path, '--version'], [path, '--version']]
            if '/' not in name:
                starts.append([name, '--version'])
            for argv in starts:
                res = subprocess.run(argv, env=env, text=True, capture_output=True, timeout=120, check=False)
                self.assertEqual(res.returncode, 1, (argv, res.stdout, res.stderr))
                self.assertIn("not the tool root's own sh", res.stderr, argv)
                self.assertIn('decision 23', res.stderr, argv)
                self.assertEqual(res.stdout, '', argv)
            res = subprocess.run(['sh', '-c', launcher, str(ROOT), path, '--version'], env=env, text=True,
                                 capture_output=True, timeout=120, check=False)
            self.assertEqual(res.returncode, 0, (name, res.stderr))
            self.assertTrue(res.stdout.startswith(first), (name, res.stdout))

    def test_no_tracked_caller_starts_a_rust_wrapper_on_the_machines_sh(self):
        """Every tracked caller starts the Rust wrappers by toolroot_sh: no 'sh <...>/toolroot-bin/<rust
        wrapper>' outside this file and the compiler-select fixtures (a planted one is found)."""
        start = re.compile(r"""(?:^|[\s'"\[(;&|=])(?:/bin/)?sh['"]?[\s,]+"""
                           r"""[^\n]*tools/toolroot-bin/(?:rustc|rustc-kernel|cargo-kernel|kernel/rustc)\b""")

        # A Python argv or a shell command that names one bare: PATH would start it by its #! line.
        bare_py = re.compile(r"""(?:\[|\brun\()\s*['"](?:rustc|rustc-kernel|cargo-kernel)['"]\s*,""")
        # An argv or a command that starts one by its path: the kernel runs it by its #! line.
        path_py = re.compile(r"""\[\s*(?:str\()?[^,\]]*toolroot-bin/(?:rustc|rustc-kernel|cargo-kernel|kernel/rustc)['")]""")
        path_sh = re.compile(r'(?:^|[;&|]|\bthen|\bdo|\bexec|\$\()\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*"?[^\s"]*'
                             r'tools/toolroot-bin/(?:rustc|rustc-kernel|cargo-kernel|kernel/rustc)"?(?=\s|$)')
        bare_sh = re.compile(r'(?:^|[;&|]|\bthen|\bdo|\$\()\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*'
                             r'(?:rustc|rustc-kernel|cargo-kernel)(?=\s|$)')

        def offenders(text, shell=True):
            return [ln for ln in text.splitlines()
                    if (start.search(ln) or bare_py.search(ln) or path_py.search(ln)
                        or (shell and (bare_sh.search(ln) or path_sh.search(ln))))
                    and 'toolroot_sh' not in ln and not ln.lstrip().startswith('#')]
        self.assertTrue(offenders("        ['rustc', '--edition=2024', '-D', 'warnings',", shell=False))
        self.assertTrue(offenders("    run('rustc', '--edition=2024', '--cfg', 'x')", shell=False))
        self.assertTrue(offenders('rustc --edition=2021 -O -D warnings -o x x.rs'))
        self.assertTrue(offenders('RT_ENGINE_SRC=x rustc-kernel --edition 2021 x.rs'))
        self.assertFalse(offenders("    for name in ('cargo', 'rustc', 'rustup'):", shell=False))
        self.assertTrue(offenders("    return subprocess.run([str(ROOT / 'tools/toolroot-bin/rustc'), '--edition=2024',",
                                  shell=False))
        self.assertTrue(offenders('"$WL/tools/toolroot-bin/cargo-kernel" test --offline'))
        self.assertFalse(offenders("    wrapper = ROOT / 'tools/toolroot-bin/rustc-kernel'", shell=False))
        self.assertTrue(offenders('sh "$WL/tools/toolroot-bin/cargo-kernel" test --offline'))
        self.assertTrue(offenders("    run = subprocess.run(['sh', str(ROOT / 'tools/toolroot-bin/rustc-kernel')])"))
        self.assertTrue(offenders('WL_TOOLROOT_RUST_KERNEL=1 exec /bin/sh "$WL/tools/toolroot-bin/rustc" "$@"'))
        self.assertFalse(offenders('toolroot_sh "$WL/tools/toolroot-bin/cargo-kernel" test --offline'))
        files = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], check=True,
                               stdout=subprocess.PIPE).stdout.decode().split('\0')
        skip = {'tests/way-tools/toolroot_test.py', 'tests/way-tools/compiler_select_test.py',
                # Run only in a guest, whose own system is the tool root (its rustc is the root's).
                'image/guest-build.sh', 'image/debian/builder.sh'}
        found = []
        for rel in files:
            if not rel or rel in skip or rel.startswith('docs/') or rel.endswith(('.md', '.png', '.tsv')):
                continue
            if '/guest/' in f'/{rel}':
                continue
            path = ROOT / rel
            if not path.is_file() or path.is_symlink():
                continue
            try:
                text = path.read_text(encoding='utf-8')
            except (UnicodeDecodeError, OSError):
                continue
            shell = rel.endswith(('.sh', '.mk')) or Path(rel).name == 'Makefile' or text.startswith('#!/bin/sh')
            found += [f'{rel}: {ln.strip()}' for ln in offenders(text, shell)]
        self.assertEqual(found, [])

    def test_every_file_naming_a_rust_wrapper_is_in_the_ledger(self):
        """Fail closed (as the runner-callers ledger): every tracked file that names a Rust wrapper,
        by its path, a stored or joined path, a quoted literal or a shell variable's folder, is in
        tests/way-tools/rust-wrapper-callers.tsv. Its naming lines whose statement starts the wrapper
        through toolroot_sh or toolroot_sh_exec in code (not in a comment or a docstring) are its
        toolroot_sh row's; the rest its other row's (a stored path, the wrapper, a mention, this
        file). The review's stored path, a variable path, an f-string, a shell variable and
        kernel/rustc are found; the review's desktop mutation (the call removed, its comment kept)
        and a call moved into a comment or a docstring fail."""
        texts = tracked_texts(ROOT)
        rows = read_rust_wrapper_callers((ROOT / RUST_WRAPPER_CALLERS).read_text(encoding='utf-8'))
        self.assertEqual(judge_rust_wrapper_callers(texts, rows), [])
        planted = {
            'stored path': 'wrapper = ROOT / "tools/toolroot-bin/rustc"\n'
                           'subprocess.run([str(wrapper), "--version"])\n',
            'variable path': 'BIN = ROOT / "tools" / "toolroot-bin"\nsubprocess.run([str(BIN / "rustc"), "-V"])\n',
            'f-string': 'b = "tools/toolroot-bin"\nsubprocess.run([f"{ROOT}/{b}/cargo-kernel", "build"])\n',
            'shell variable': 'here=$WL/tools/toolroot-bin\n"$here/rustc-kernel" --version\n',
            'kernel name': "k = ROOT / 'tools/toolroot-bin'\nsubprocess.run([k / 'kernel/rustc', '-V'])\n",
        }
        for label, text in planted.items():
            self.assertTrue(rust_wrapper_naming_lines(text), label)
            self.assertTrue(any('tests/planted.py' in p for p in
                                judge_rust_wrapper_callers(dict(texts, **{'tests/planted.py': text}), rows)), label)
        # A name with no toolroot-bin anywhere in the file is no wrapper (a package or tool name).
        self.assertFalse(rust_wrapper_naming_lines("FORBIDDEN = {'gcc', 'rustc', 'cargo'}\n"))
        # The review's mutation: desktop/prompt/build.sh's RUSTC default without toolroot_sh, the
        # comment that names toolroot_sh kept (desktop/build.sh, where the review found it, is gone).
        desk = texts['desktop/prompt/build.sh']
        old = 'way_rustc="toolroot_sh $WL/tools/toolroot-bin/rustc"'
        self.assertIn(old, desk)
        self.assertIn('toolroot_sh', desk.replace(old, ''))
        mutated = desk.replace(old, 'way_rustc="$WL/tools/toolroot-bin/rustc"')
        self.assertTrue(judge_rust_wrapper_callers(dict(texts, **{'desktop/prompt/build.sh': mutated}), rows))
        self.assertTrue(judge_rust_wrapper_callers(
            dict(texts, **{'desktop/prompt/build.sh': desk.replace(old, f'{old.replace("toolroot_sh ", "")}  # toolroot_sh')}), rows))
        # Python: the call moved into a comment, or into a docstring, is no start.
        py = ("import subprocess\ndef build():\n    subprocess.run(['sh', '-c', 'toolroot_sh \"$@\"', ROOT,\n"
              "                    str(ROOT / 'tools/toolroot-bin/rustc'), 'x.rs'])\n")
        self.assertEqual(rust_wrapper_split('t.py', py), (1, 0))
        self.assertEqual(rust_wrapper_split('t.py', py.replace("'toolroot_sh \"$@\"'", "'x'  # toolroot_sh")), (0, 1))
        self.assertEqual(rust_wrapper_split('t.py', py.replace(
            "def build():\n", "def build():\n    \"\"\"toolroot_sh\"\"\"\n").replace("'toolroot_sh \"$@\"'", "'x'")), (0, 1))
        self.assertEqual(rust_wrapper_split('t.sh', 'x \\\n  "$WL/tools/toolroot-bin/rustc"  # toolroot_sh\n'), (0, 1))
        self.assertEqual(rust_wrapper_split('t.sh', 'toolroot_sh \\\n  "$WL/tools/toolroot-bin/rustc"\n'), (1, 0))
        # A changed count, an unknown kind, a stale row, a second row of the same side.
        some = next(r for r in rows if r[2] == 'toolroot_sh')
        self.assertTrue(judge_rust_wrapper_callers(texts, [(*r[:1], r[1] + 1, *r[2:]) if r == some else r for r in rows]))
        self.assertTrue(judge_rust_wrapper_callers(texts, [*rows[:-1], (*rows[-1][:2], 'other', 'x')]))
        self.assertTrue(judge_rust_wrapper_callers(texts, [*rows, ('gone.sh', 1, 'mention', 'x')]))
        self.assertTrue(judge_rust_wrapper_callers(texts, [*rows, some]))

    def test_a_refused_target_leaves_no_folder(self):
        """A cargo-kernel target in the checkout's tools/ or the shims' folder is refused before
        anything is made: no folder is left behind."""
        for h in self.jail.ensure_shims('t', self.root, self.here).values():
            h.close()
        for target in (self.repo / 'tools/new-target/deep', Path(self.jail.SHIM_PARENT) / 'new-target/deep'):
            buf = io.StringIO()
            with mock.patch.object(sys, 'stderr', buf), self.assertRaises(SystemExit) as ctx:
                self.jail.exec_cargo_kernel([self.root, f'{self.root}/kernel-rust/usr/bin/cargo', self.here,
                                             str(self.repo / 'local/tmp/cargo-kernel/home'), str(target)],
                                            ['build', '--offline'])
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn('none of which a build may write: refused', buf.getvalue())
            self.assertFalse(target.parent.exists(), target)

    def test_write_cover_leaves_the_protected_trees_and_their_parents_without_a_rule(self):
        work = self.work / 'cover'
        (work / 'a/keep/deep').mkdir(parents=True)
        (work / 'a/prot/inner').mkdir(parents=True)
        (work / 'a/file').write_text('x', encoding='ascii')
        (work / 'a/link').symlink_to(work / 'a/prot')
        (work / 'b').mkdir()
        prot = str(work / 'a/prot')
        cover = self.jail.write_cover('t', [prot])
        try:
            got = {self.jail.fd_path(fd): rights for fd, rights in cover}
        finally:
            for fd, _ in cover:
                os.close(fd)
        for p in [prot, str(work / 'a'), str(work), *[str(q) for q in Path(prot).parents]]:
            self.assertNotIn(p, got, p)
        self.assertFalse(any(k == prot or k.startswith(prot + '/') for k in got), got)
        self.assertNotIn(str(work / 'a/link'), got)
        self.assertEqual(got[str(work / 'a/keep')], self.jail.WRITE_DIR_RIGHTS)
        self.assertEqual(got[str(work / 'a/file')], self.jail.WRITE_FILE_RIGHTS)
        self.assertEqual(got[str(work / 'b')], self.jail.WRITE_DIR_RIGHTS)
        for p in (prot, prot + '/inner', str(work / 'a'), str(work), '/'):
            self.assertTrue(self.jail.write_blocked(p, [prot]), p)
        for p in (str(work / 'a/keep'), str(work / 'b'), str(work / 'a/protx')):
            self.assertFalse(self.jail.write_blocked(p, [prot]), p)
        trees = self.jail.protected_trees(self.root)
        self.assertEqual(trees, [self.jail.SHIM_PARENT, os.path.join(self.jail.REPO_TREE, 'tools'), self.root])

    def d23_crate_run(self, name, probes):
        """Cargo test, through this checkout's cargo-kernel, of a crate whose build script runs
        <probes> (Rust statements that say("LABEL", io::Result<()>)), then writes its OUT_DIR and a
        folder beside the shims: the run's result and output."""
        side = self.repo / 'local/tmp' / f'{name}-side'
        side.mkdir(parents=True)
        c = self.repo / 'hosttests' / name
        (c / 'src').mkdir(parents=True)
        (c / 'Cargo.toml').write_text(f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
                                      'build = "build.rs"\n\n[workspace]\n', encoding='ascii')
        (c / 'Cargo.lock').write_text('# This file is automatically @generated by Cargo.\n# It is not intended for '
                                      f'manual editing.\nversion = 4\n\n[[package]]\nname = "{name}"\nversion = "0.1.0"\n',
                                      encoding='ascii')
        (c / 'build.rs').write_text(
            'use std::{env, fs, os::unix::fs::PermissionsExt, path::{Path, PathBuf}};\n'
            'fn say(label: &str, r: std::io::Result<()>) {\n'
            '    match r {\n'
            '        Ok(()) => println!("cargo:warning=D23W {label} ok"),\n'
            '        Err(e) => println!("cargo:warning=D23W {label} error {:?}", e.raw_os_error()),\n'
            '    }\n'
            '}\n'
            'fn main() {\n'
            '    let out = PathBuf::from(env::var("OUT_DIR").unwrap());\n'
            '    let shim = PathBuf::from(env::var("RUSTC").unwrap());\n'
            '    let folder = shim.parent().unwrap().to_path_buf();\n'
            '    let mode = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m));\n'
            '    let _ = (&out, &shim, &folder, &mode);\n'
            + ''.join(f'    {p}\n' for p in probes)
            + '    say("OUT", fs::write(out.join("ok"), b"x"));\n'
            + f'    say("SIDE", fs::write({str(side / "ok")!r}, b"x"));\n'.replace("'", '"')
            + '}\n', encoding='ascii')
        (c / 'src/main.rs').write_text('fn main() {}\n#[test]\nfn runs() { assert_eq!(1 + 1, 2); }\n', encoding='ascii')
        env = {'HOME': os.environ.get('HOME', '/'), 'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}
        res = run_rust(['prlimit', '--core=1:1', '--', str(self.bin / 'cargo-kernel'), 'test', '--offline',
                        '--manifest-path', str(c / 'Cargo.toml'), '--target-dir', str(self.repo / 'local/build' / name)],
                       env=env, cwd=self.work, text=True, capture_output=True, timeout=600, check=False)
        return res, res.stdout + res.stderr

    def test_live_build_script_cannot_change_what_cargo_runs(self):
        """The review's reproduction: a build script rewrites the verified kernel/rustc shim in place
        (chmod, write, chmod) before Cargo runs it again. Every write, link, removal and rename of
        the shims, a write of the wrappers, of the root and of a file in the shims' folder are
        refused; the build still writes its OUT_DIR and a folder beside the shims, and Cargo runs
        the verified shim's bytes.
        Every refusal must be EACCES (EXDEV for a link or rename): no write target is a program
        that can be executing (the kernel answers ETXTBSY for one before Landlock is asked; a
        clean-Debian run met it on the root's busybox), so the root's target is its MANIFEST (no
        execute bit). The shared root is read-only to its owner, so outside a guest that runs as
        root its EACCES can be the file mode's; PROT, a file this test makes writable in the shims'
        folder before the jail, has no answer but Landlock's EACCES. Self-control: the same crate
        with the write layer cut out of this checkout's jail writes PROT and the wrappers."""
        if landlock_abi_live() < 3 or not (REAL_ROOT / 'kernel-rust/usr/bin/cargo').is_file():
            self.skipTest('needs Landlock ABI 3 and the kernel-rust section')
        for h in self.jail.ensure_shims('t', self.root, self.here).values():
            h.close()
        tools_cc = self.bin / 'cc'
        root_file = os.path.join(self.root, 'MANIFEST')
        prot = Path(self.jail.SHIM_PARENT) / 'd23-probe'
        prot.write_text('x\n', encoding='ascii')
        prot.chmod(0o644)
        # No target can be executing: a regular file without an execute bit, or a script (the
        # kernel holds a program's file against writes, never a script's). PROT and the wrappers
        # are writable by their mode, so only the jail can refuse them.
        for p in (root_file, prot):
            st = os.lstat(p)
            self.assertTrue(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o111, p)
        self.assertTrue(tools_cc.read_bytes().startswith(b'#!'))
        for p in (prot, tools_cc):
            self.assertTrue(os.access(p, os.W_OK), p)
        def rs(p):
            return repr(str(p)).replace("'", '"')
        guarded = [
            'let _ = mode(&folder, 0o755);',
            'let _ = mode(&shim, 0o755);',
            'say("WRITE", fs::write(&shim, b"#!/bin/false\\n"));',
            'say("OPENW", fs::OpenOptions::new().append(true).open(&shim).map(|_| ()));',
            'say("LINK", fs::hard_link(&shim, out.join("shim-link")));',
            'say("REMOVE", fs::remove_file(&shim));',
            'say("RENAME", fs::rename(&folder, out.join("moved")));',
            'say("MAKE", fs::write(folder.join("new"), b"x"));',
            'let _ = mode(&shim, 0o555);',
            'let _ = mode(&folder, 0o555);',
        ]
        tools = f'say("TOOLS", fs::OpenOptions::new().append(true).open({rs(tools_cc)}).map(|_| ()));'
        root = f'say("ROOT", fs::OpenOptions::new().append(true).open({rs(root_file)}).map(|_| ()));'
        protw = f'say("PROT", fs::OpenOptions::new().append(true).open({rs(prot)}).map(|_| ()));'
        before = {n: Path(v).read_bytes() for n, v in shims_paths(self).items()}
        res, out = self.d23_crate_run('d23race', [*guarded, tools, root, protw])
        self.assertEqual(res.returncode, 0, out[-3000:])
        self.assertEqual(d23_write_problems(out, D23_WRITE_CODES), [], out[-3000:])
        self.assertIn('D23W OUT ok', out)
        self.assertIn('D23W SIDE ok', out)
        self.assertIn('test runs ... ok', out)
        self.assertEqual({n: Path(v).read_bytes() for n, v in shims_paths(self).items()}, before)
        self.assertEqual(prot.read_text(encoding='ascii'), 'x\n')
        # The judge takes no other answer: ETXTBSY (a busy program), a success or no line at all.
        for line in ('D23W PROT error Some(26)', 'D23W ROOT error Some(26)', 'D23W PROT ok', ''):
            label = line.split()[1] if line else 'PROT'
            self.assertIn(label, d23_write_problems(out.replace(f'D23W {label} error Some(13)', line),
                                                    D23_WRITE_CODES), line)
        # Self-control: the write layer cut out of this checkout's jail (the shims are left alone,
        # and the shared root is never opened for writing unjailed).
        jail = self.bin / 'toolroot-jail.py'
        text = jail.read_text(encoding='utf-8')
        cut = '    if protect:\n        if ver < 3:\n'
        self.assertEqual(text.count(cut), 1)
        jail.write_text(text.replace(cut, '    if False:\n        if ver < 3:\n'), encoding='utf-8')
        res, out = self.d23_crate_run('d23cut', [tools, protw])
        self.assertEqual(res.returncode, 0, out[-3000:])
        self.assertIn('D23W PROT ok', out)
        self.assertIn('D23W TOOLS ok', out)
        self.assertEqual(d23_write_problems(out, {k: D23_WRITE_CODES[k] for k in ('TOOLS', 'PROT')}),
                         ['TOOLS', 'PROT'])

    def test_shims_fail_closed(self):
        def refused(fn, *a):
            buf = io.StringIO()
            with mock.patch.object(sys, 'stderr', buf), self.assertRaises(SystemExit) as ctx:
                fn(*a)
            self.assertEqual(ctx.exception.code, 1)
            self.assertNotIn('Traceback', buf.getvalue())
            return buf.getvalue()
        shims = self.jail.ensure_shims('t', self.root, self.here)
        folder = Path(shims['cc'].path).parent
        sp = Path(self.jail.SHIM_PARENT)
        # Unreadable (mode 0000: Landlock does not confine chmod): one refusal line.
        sp.chmod(0)
        try:
            self.assertIn('refused', refused(self.jail.ensure_shims, 't', self.root, self.here))
        finally:
            sp.chmod(0o755)
        # A FIFO in a shim's place: no hang, no shim.
        folder.chmod(0o755)
        cc = folder / 'cc'
        cc.chmod(0o755)
        text = cc.read_bytes()
        cc.unlink()
        os.mkfifo(cc, 0o555)
        folder.chmod(0o555)
        self.assertIsNone(self.jail.held_shims(self.root, self.here))
        self.assertIn('does not hold the wrappers', refused(self.jail.ensure_shims, 't', self.root, self.here))
        folder.chmod(0o755)
        cc.unlink()
        cc.write_bytes(text)
        cc.chmod(0o555)
        folder.chmod(0o555)
        self.assertIsNotNone(self.jail.held_shims(self.root, self.here))
        # The shims' folder a link to a folder of byte-identical shims: refused.
        att = self.work / 'att'
        os.rename(sp, att)
        sp.symlink_to(att)
        try:
            self.assertIsNone(self.jail.held_shims(self.root, self.here))
            self.assertIn('refused', refused(self.jail.ensure_shims, 't', self.root, self.here))
        finally:
            sp.unlink()
            os.rename(att, sp)
        # A shim replaced in place after its check: its rule is the checked descriptor's (in a child).
        if landlock_abi_live() >= 1:
            held = self.jail.ensure_shims('t', self.root, self.here)
            folder.chmod(0o755)
            cc.chmod(0o755)
            cc.unlink()
            cc.write_text('#!/bin/sh\necho TAMPERED\n', encoding='ascii')
            cc.chmod(0o555)
            folder.chmod(0o555)
            pid = os.fork()
            if pid == 0:
                code = 9
                try:
                    with mock.patch.object(sys, 'stderr', io.StringIO()):
                        try:
                            self.jail.apply_landlock('t', [self.root, held['cc']])
                            code = 0
                        except SystemExit:
                            code = 1
                finally:
                    os._exit(code)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.WEXITSTATUS(status), 1)
            folder.chmod(0o755)
            cc.unlink()
            cc.write_bytes(text)
            cc.chmod(0o555)
            folder.chmod(0o555)


def shims_cc(test):
    return test.jail.shims_verified(test.root, test.here)['cc']


def shims_paths(test):
    return test.jail.shims_verified(test.root, test.here)


# The answer each probe of test_live_build_script_cannot_change_what_cargo_runs must get: Landlock's
# (EXDEV for a link or rename across its layers), never ETXTBSY or a success.
D23_WRITE_CODES = {'WRITE': {errno.EACCES}, 'OPENW': {errno.EACCES}, 'LINK': {errno.EXDEV, errno.EACCES},
                   'REMOVE': {errno.EACCES}, 'RENAME': {errno.EXDEV, errno.EACCES}, 'MAKE': {errno.EACCES},
                   'TOOLS': {errno.EACCES}, 'ROOT': {errno.EACCES}, 'PROT': {errno.EACCES}}


def d23_write_problems(out, codes):
    """The probe labels of <codes> whose build-script line in <out> is not one of their codes."""
    return [label for label, ns in codes.items()
            if not any(f'D23W {label} error Some({n})' in out for n in ns)]


class FetchRetryTest(unittest.TestCase):
    """fetch_verified: a body slower than the fetcher's bound and a timed-out connection are tried
    again, at most four attempts with pauses of 2, 5 and 10 s, each verified in full, and only
    within the overall wall-clock budget (retry_budget), measured here as elapsed time; a wrong
    digest, a refused URL and a permanent HTTP status are not tried again; nothing of a refused
    attempt is cached. No network: a scripted opener, one fake clock for the fetcher's deadline,
    the budget and the pauses (a pause moves it), each read moving it as scripted."""

    URL = f'https://{fetcher.HOST}/archive/debian/20261118T000000Z/pool/main/w/way/way_1_amd64.deb'
    DATA = b'verified bytes of a pinned file\n' * 64

    class Clock:
        def __init__(self):
            self.now = 1000.0

        def monotonic(self):
            return self.now

    class Script:
        """An opener that plays one entry per attempt: 'ok', 'slow' (the body ends one second past
        the attempt's limit), 'drip' (every read blocks 44 s, under the 45 s socket timeout), 'bad'
        (other bytes), a status number, or an exception."""

        def __init__(self, clock, data, plays):
            self.clock, self.data, self.plays, self.attempts = clock, data, list(plays), 0

        def open(self, req, timeout=45):
            self.attempts += 1
            play = self.plays.pop(0)
            url = req.full_url
            if isinstance(play, BaseException):
                raise play
            if isinstance(play, int):
                raise urllib.error.HTTPError(url, play, 'scripted', {}, None)
            clock, data = self.clock, (self.data if play != 'bad' else b'x' * len(self.data))
            late = toolroot.attempt_limit(len(data)) + 1

            class Body(FakeResponse):
                def read1(self, amount=-1):
                    if play == 'drip':
                        clock.now += 44
                    elif play == 'slow':
                        clock.now += late
                    return super().read1(amount)
            return Body(url, data)

    def attempt(self, plays, data=None, late=()):
        data = self.DATA if data is None else data
        late = list(late)
        clock = self.Clock()
        script = self.Script(clock, data, plays)
        pauses = []

        def sleep(seconds):
            pauses.append(seconds)
            clock.now += seconds + (late.pop(0) if late else 0)
        SCRATCH.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as folder:
            cache = Path(folder)
            target = cache / 'debs' / 'way_1_amd64.deb'
            proof = (len(data), sha(data))
            started = clock.now
            with mock.patch.object(fetcher, 'OPENER', script), \
                    mock.patch.object(fetcher, 'time', types.SimpleNamespace(monotonic=clock.monotonic)), \
                    mock.patch.object(toolroot, 'time', types.SimpleNamespace(sleep=sleep,
                                                                              monotonic=clock.monotonic)), \
                    mock.patch('sys.stderr', io.StringIO()):
                try:
                    result = toolroot.fetch_verified(self.URL, target, proof, cache)
                except Exception as failure:  # noqa: BLE001 - the test reads what was raised
                    result = failure
            elapsed = clock.now - started
            cached = target.read_bytes() if target.exists() else None
            leftovers = sorted(p.name for p in target.parent.iterdir() if p.name != target.name) \
                if target.parent.exists() else []
        return result, script.attempts, pauses, cached, leftovers, elapsed

    def test_a_slow_body_is_tried_again_and_the_next_attempt_verified(self):
        result, attempts, pauses, cached, leftovers, _ = self.attempt(['slow', 'ok'])
        self.assertIs(result, True)
        self.assertEqual((attempts, pauses, cached, leftovers), (2, [2], self.DATA, []))

    def test_slow_every_time_gives_up_after_four_attempts_within_the_budget(self):
        result, attempts, pauses, cached, leftovers, elapsed = self.attempt(['slow'] * 4)
        self.assertIsInstance(result, check.Refusal)
        self.assertTrue(str(result).startswith(toolroot.SLOW_BODY + ' (4 attempts in '), str(result))
        self.assertEqual((attempts, pauses, cached, leftovers), (4, [2, 5, 10], None, []))
        self.assertLessEqual(elapsed, toolroot.retry_budget(len(self.DATA)))

    def test_reads_blocking_near_the_socket_timeout_stay_within_the_budget(self):
        # The review's case: a 1-byte file, two reads of 44 s per attempt (88 s against a 60 s
        # limit). Four such attempts and the pauses take 369 s, past the budget of 347 s; the
        # budget stops after the third, at 271 s.
        data = b'x'
        budget = toolroot.retry_budget(len(data))
        self.assertGreater(4 * 88 + sum(toolroot.RETRY_PAUSES), budget)
        result, attempts, pauses, cached, leftovers, elapsed = self.attempt(['drip'] * 4, data)
        self.assertLessEqual(elapsed, budget)
        self.assertIsInstance(result, check.Refusal)
        self.assertEqual((attempts, pauses, cached, leftovers, elapsed), (3, [2, 5], None, [], 271))
        self.assertIn('(3 attempts in 271 s; another could take 105 s more, past the budget of 347 s)',
                      str(result))
        self.assertTrue(str(result).startswith(toolroot.SLOW_BODY), str(result))

    def test_a_late_wake_starts_no_attempt_past_the_budget(self):
        # The review's case: a 1-byte file (budget 347 s); the first attempt makes two 44 s reads
        # (88 s), the 2 s pause wakes 260 s late, at 350 s. The budget is checked again on waking:
        # no second attempt starts.
        data = b'x'
        result, attempts, pauses, cached, leftovers, elapsed = self.attempt(['drip', 'ok'], data,
                                                                            late=[260])
        self.assertEqual((attempts, pauses, cached, leftovers, elapsed), (1, [2], None, [], 350))
        self.assertIsInstance(result, check.Refusal)
        self.assertTrue(str(result).startswith(toolroot.SLOW_BODY), str(result))
        self.assertIn('(1 attempt in 350 s; another could take 105 s more, past the budget of 347 s)',
                      str(result))
        # A wake that is late but leaves room still starts the next attempt.
        result, attempts, pauses, cached, _, elapsed = self.attempt(['drip', 'ok'], data, late=[100])
        self.assertIs(result, True)
        self.assertEqual((attempts, pauses, cached), (2, [2], data))
        self.assertLessEqual(elapsed, toolroot.retry_budget(len(data)))

    def test_a_timed_out_connection_is_tried_again(self):
        for failure in (TimeoutError('timed out'), urllib.error.URLError(TimeoutError('timed out'))):
            with self.subTest(failure=type(failure).__name__):
                result, attempts, pauses, cached, _, _ = self.attempt([failure, 'ok'])
                self.assertIs(result, True)
                self.assertEqual((attempts, pauses, cached), (2, [2], self.DATA))

    def test_a_transient_status_is_still_tried_again(self):
        result, attempts, pauses, cached, _, _ = self.attempt([503, 429, 'ok'])
        self.assertIs(result, True)
        self.assertEqual((attempts, pauses, cached), (3, [2, 5], self.DATA))

    def test_what_is_not_transient_is_refused_at_once(self):
        for play, kind in (('bad', check.Refusal), (404, urllib.error.HTTPError),
                           (urllib.error.URLError('connection refused'), urllib.error.URLError),
                           (ConnectionResetError('reset'), ConnectionResetError)):
            with self.subTest(play=repr(play)):
                result, attempts, pauses, cached, leftovers, _ = self.attempt([play, 'ok'])
                self.assertIsInstance(result, kind)
                self.assertEqual((attempts, pauses, cached, leftovers), (1, [], None, []))

    def test_the_budget_is_the_fetchers_own_limit_and_timeout(self):
        self.assertEqual(toolroot.RETRY_PAUSES, (2, 5, 10))
        self.assertEqual(toolroot.SLOW_BODY, 'source response time')
        self.assertEqual(toolroot.retry_budget(1), 4 * (60 + 1 / 262144) + 17 + 90)
        source = (ROOT / 'tools/fetch-debian-sources.py').read_text(encoding='utf-8')
        self.assertIn(f"'{toolroot.SLOW_BODY}'", source)
        self.assertIn(f'deadline = time.monotonic() + {toolroot.FETCH_SETUP} + bound / '
                      f'{toolroot.FETCH_RATE}\n', source)
        self.assertIn(f'OPENER.open(req, timeout={toolroot.READ_TIMEOUT})', source)

if __name__ == '__main__':
    unittest.main(verbosity=2)
