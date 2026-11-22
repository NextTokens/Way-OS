#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host tests for tools/toolroot-closure.sh and tools/toolroot-closure.py: a program closed
inside a fixture tool root, a missing library failing by name, a library resolving outside
the tool root failing, the default tool root copying what the machine's ldd names, and the
real Debian tool root's TPM emulator (when that tool root is present)."""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test'))
MULTIARCH = 'x86_64-linux-gnu'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def make_elf(path, needed=(), runpath=None, interp=None):
    """A minimal ELF64 x86-64 file with a PT_LOAD over the whole file, an optional PT_INTERP
    and a PT_DYNAMIC holding DT_NEEDED and DT_RUNPATH entries (enough for the helper)."""
    strings = b'\0'
    offsets = []
    for text in list(needed) + ([runpath] if runpath else []):
        offsets.append(len(strings))
        strings += text.encode() + b'\0'
    phnum = 3 if interp else 2
    interp_bytes = (interp.encode() + b'\0') if interp else b''
    interp_off = 64 + 56 * phnum
    str_off = interp_off + len(interp_bytes)
    dyn_off = (str_off + len(strings) + 7) & ~7
    dyn = b''
    for index in range(len(needed)):
        dyn += struct.pack('<qQ', 1, offsets[index])
    if runpath:
        dyn += struct.pack('<qQ', 29, offsets[-1])
    dyn += struct.pack('<qQ', 5, str_off) + struct.pack('<qQ', 10, len(strings))
    dyn += struct.pack('<qQ', 0, 0)
    size = dyn_off + len(dyn)
    header = (b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8) +
              struct.pack('<HHIQQQIHHHHHH', 3, 62, 1, 0, 64, 0, 0, 64, 56, phnum, 64, 0, 0))
    phdrs = struct.pack('<IIQQQQQQ', 1, 5, 0, 0, 0, size, size, 0x1000)
    if interp:
        phdrs += struct.pack('<IIQQQQQQ', 3, 4, interp_off, interp_off, interp_off,
                             len(interp_bytes), len(interp_bytes), 1)
    phdrs += struct.pack('<IIQQQQQQ', 2, 6, dyn_off, dyn_off, dyn_off, len(dyn), len(dyn), 8)
    body = header + phdrs + interp_bytes + strings
    body += bytes(dyn_off - len(body)) + dyn
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    path.chmod(0o755)
    return path


class ToolrootClosureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(prefix='closure-', dir=SCRATCH)
        cls.base = Path(cls.tmp.name)
        cls.repo = cls.base / 'repo'
        (cls.repo / 'tools').mkdir(parents=True)
        for name in ('toolroot-closure.sh', 'toolroot-closure.py', 'toolroot-select.sh'):
            shutil.copy2(ROOT / 'tools' / name, cls.repo / 'tools' / name)
        (cls.repo / 'kernel/bpf/sched').mkdir(parents=True)
        shutil.copy2(ROOT / 'kernel/bpf/sched/Makefile', cls.repo / 'kernel/bpf/sched/Makefile')
        (cls.repo / 'local/toolroot').mkdir(parents=True)
        # The fixture tool root: a guest runtime with a C library, its loader, a library
        # reached by a link, one reached through RUNPATH only, and one host-part library.
        cls.debian = cls.repo / 'local/toolroot-debian'
        g = cls.debian / 'guest'
        lib = g / 'usr/lib' / MULTIARCH
        make_elf(lib / 'libc.so.6')
        make_elf(lib / 'ld-linux-x86-64.so.2')
        make_elf(lib / 'libfoo.so.1.2', needed=['libc.so.6'])
        os.symlink('libfoo.so.1.2', lib / 'libfoo.so.1')
        make_elf(lib / 'sub/libbar.so.0', needed=['libc.so.6'])
        make_elf(cls.debian / 'usr/lib' / MULTIARCH / 'libhost.so.3', needed=['libc.so.6'])
        make_elf(g / 'usr/bin/prog', interp='/lib64/ld-linux-x86-64.so.2',
                 needed=['libfoo.so.1', 'libbar.so.0', 'libhost.so.3', 'libc.so.6'],
                 runpath='/usr/lib/' + MULTIARCH + '/sub')
        (cls.debian / 'MANIFEST').write_text('host 1 amd64 ' + '0' * 64 + '\n', encoding='ascii')
        (g / 'MANIFEST').write_text('guest 1 amd64 ' + '1' * 64 + '\n', encoding='ascii')
        # Outside the tool root: a library the machine has anyway.
        cls.outside = make_elf(cls.base / 'outside/libout.so.1')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_helper(self, args, toolroot='local/toolroot-debian'):
        env = {k: v for k, v in os.environ.items() if k != 'WL_TOOLROOT'}
        if toolroot is not None:
            env['WL_TOOLROOT'] = toolroot
        return subprocess.run(['sh', str(self.repo / 'tools/toolroot-closure.sh')] + args,
                              env=env, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=120, check=False)

    def fresh(self, name):
        folder = self.base / 'out' / name
        if folder.exists():
            shutil.rmtree(folder)
        return folder

    def test_closes_inside_the_tool_root(self):
        into = self.fresh('inside')
        prog = self.run_helper(['--which', 'prog'])
        self.assertEqual(prog.returncode, 0, prog.stderr)
        self.assertEqual(prog.stdout.strip(), str(self.debian.resolve() / 'guest/usr/bin/prog'))
        result = self.run_helper([prog.stdout.strip(), '--into', str(into)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(os.listdir(into / 'lib')),
                         ['ld-linux-x86-64.so.2', 'libbar.so.0', 'libc.so.6', 'libfoo.so.1',
                          'libhost.so.3'])
        root = self.debian.resolve()
        lines = (into / '.way-closure').read_text(encoding='utf-8').splitlines()
        self.assertEqual(lines[0], f'# MANIFEST {sha(root / "MANIFEST")}')
        self.assertEqual(lines[1], f'# guest/MANIFEST {sha(root / "guest/MANIFEST")}')
        rows = {line.split()[1]: line.split() for line in lines[2:]}
        self.assertEqual(rows['prog'], ['toolroot', 'prog', sha(into / 'prog'), 'guest/usr/bin/prog'])
        self.assertEqual(rows['lib/libfoo.so.1'][3], f'guest/usr/lib/{MULTIARCH}/libfoo.so.1.2')
        self.assertEqual(rows['lib/libbar.so.0'][3], f'guest/usr/lib/{MULTIARCH}/sub/libbar.so.0')
        self.assertEqual(rows['lib/libhost.so.3'][3], f'usr/lib/{MULTIARCH}/libhost.so.3')
        self.assertEqual(rows['lib/ld-linux-x86-64.so.2'][3],
                         f'guest/usr/lib/{MULTIARCH}/ld-linux-x86-64.so.2')
        for name, row in rows.items():
            self.assertEqual(row[2], sha(into / name), name)
            self.assertEqual(row[2], sha(root / row[3]), name)
            self.assertIn(f'toolroot-closure: {name} sha256 {row[2]} from {row[3]}', result.stdout)

    def test_program_from_outside_with_separate_lib_folder(self):
        into, lib = self.fresh('built') / 'bin', self.base / 'out/built/lib'
        built = make_elf(self.base / 'built/broker', interp='/lib64/ld-linux-x86-64.so.2',
                         needed=['libhost.so.3'])
        result = self.run_helper([str(built), '--into', str(into), '--lib', str(lib)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(os.listdir(lib)),
                         ['ld-linux-x86-64.so.2', 'libc.so.6', 'libhost.so.3'])
        rows = [line.split() for line in (into / '.way-closure').read_text().splitlines()[2:]]
        self.assertIn(['program', 'broker', sha(built), '-'], rows)
        self.assertIn(['toolroot', '../lib/libc.so.6', sha(lib / 'libc.so.6'),
                       f'guest/usr/lib/{MULTIARCH}/libc.so.6'], rows)

    def test_missing_library_fails_by_name(self):
        # libz.so.1 is on the machine; the fixture tool root has none, so the helper fails.
        prog = make_elf(self.base / 'missing/prog', interp='/lib64/ld-linux-x86-64.so.2',
                        needed=['libc.so.6', 'libz.so.1'])
        result = self.run_helper([str(prog), '--into', str(self.fresh('missing'))])
        self.assertEqual(result.returncode, 1)
        self.assertIn('libz.so.1 (needed by', result.stderr)
        self.assertIn('is not in the tool root', result.stderr)
        # A missing loader fails too.
        loader = make_elf(self.base / 'missing/prog2', interp='/lib64/ld-elsewhere.so.1')
        result = self.run_helper([str(loader), '--into', str(self.fresh('missing2'))])
        self.assertEqual(result.returncode, 1)
        self.assertIn('the loader /lib64/ld-elsewhere.so.1 is not in the tool root', result.stderr)

    def test_library_resolving_outside_fails(self):
        lib = self.debian / 'guest/usr/lib' / MULTIARCH
        link = lib / 'libout.so.1'
        os.symlink(self.outside, link)
        try:
            prog = make_elf(self.base / 'out-prog/prog', needed=['libout.so.1'])
            result = self.run_helper([str(prog), '--into', str(self.fresh('outside'))])
        finally:
            link.unlink()
        self.assertEqual(result.returncode, 1)
        self.assertIn('libout.so.1 (needed by', result.stderr)
        self.assertIn('resolves outside the tool root', result.stderr)
        # An absolute RUNPATH is re-rooted, never searched on the machine.
        prog = make_elf(self.base / 'out-prog/prog2', needed=['libout.so.1'],
                        runpath=str(self.outside.parent))
        result = self.run_helper([str(prog), '--into', str(self.fresh('outside2'))])
        self.assertEqual(result.returncode, 1)
        self.assertIn('libout.so.1 (needed by', result.stderr)
        self.assertIn('is not in the tool root', result.stderr)
        # A --which name whose file leaves the tool root fails.
        tool = self.debian / 'usr/bin/leaves'
        tool.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(self.outside, tool)
        try:
            result = self.run_helper(['--which', 'leaves'])
        finally:
            tool.unlink()
        self.assertEqual(result.returncode, 1)
        self.assertIn('resolves outside the tool root', result.stderr)

    def test_default_tool_root_is_the_machines_ldd(self):
        program = os.path.realpath(shutil.which('true') or '/bin/true')
        listed = subprocess.run(['ldd', program], text=True, stdout=subprocess.PIPE, check=True).stdout
        expected = set()
        for line in listed.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == '=>' and parts[2].startswith('/'):
                expected.add(Path(parts[2]).name)
            elif parts and parts[0].startswith('/') and 'ld-linux' in parts[0]:
                expected.add(Path(parts[0]).name)
        self.assertIn('libc.so.6', expected)
        for toolroot in (None, '', 'local/toolroot', str(self.repo / 'local/./toolroot')):
            into = self.fresh('default')
            result = self.run_helper([program, '--into', str(into)], toolroot=toolroot)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(set(os.listdir(into / 'lib')), expected, toolroot)
            self.assertFalse((into / '.way-closure').exists())
            self.assertEqual(sha(into / Path(program).name), sha(program))
            which = self.run_helper(['--which', 'swtpm'], toolroot=toolroot)
            self.assertEqual(which.stdout, '/usr/bin/swtpm\n', toolroot)

    def test_include_folder_follows_the_tool_root(self):
        for toolroot in (None, '', 'local/toolroot'):
            result = self.run_helper(['--include'], toolroot=toolroot)
            self.assertEqual((result.returncode, result.stdout), (0, '/usr/include\n'), toolroot)
        result = self.run_helper(['--include'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('has no kernel headers', result.stderr)
        (self.debian / 'usr/include/linux').mkdir(parents=True)
        try:
            result = self.run_helper(['--include'])
        finally:
            (self.debian / 'usr/include/linux').rmdir()
        self.assertEqual((result.returncode, result.stdout),
                         (0, f'{self.debian.resolve()}/usr/include\n'))

    def test_tool_override_outside_the_tool_root_fails(self):
        # A machine TPM emulator named by WL_SWTPM is refused under a non-default tool root
        # (the suites pass it with --tool), and taken as before under the default one.
        machine = os.path.realpath(shutil.which('true') or '/bin/true')
        result = self.run_helper(['--tool', machine, '--into', str(self.fresh('tool-out'))])
        self.assertEqual(result.returncode, 1)
        self.assertIn(f'the tool {machine} resolves outside the tool root', result.stderr)
        self.assertFalse((self.base / 'out/tool-out/.way-closure').exists())
        inside = str(self.debian / 'guest/usr/bin/prog')
        result = self.run_helper(['--tool', inside, '--into', str(self.fresh('tool-in'))])
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_helper(['--tool', machine, '--into', str(self.fresh('tool-default'))],
                                 toolroot=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.base / 'out/tool-default' / Path(machine).name).is_file())

    def bpf_flags(self, toolroot, *extra):
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT', 'MULTIARCH_INCLUDE')}
        if toolroot is not None:
            env['WL_TOOLROOT'] = toolroot
        return subprocess.run(['make', '-s', '-C', str(self.base), '-f',
                               str(self.repo / 'kernel/bpf/sched/Makefile'),
                               '--eval', 'way-flags: ; @echo $(BPF_FLAGS)', 'way-flags',
                               'SRC=/none', 'OUT=/none'] + list(extra),
                              env=env, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60, check=False)

    def test_bpf_makefile_follows_the_selected_tool_root(self):
        for toolroot in (None, '', 'local/toolroot'):
            result = self.bpf_flags(toolroot)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f'-idirafter /usr/include/{MULTIARCH} ', result.stdout + ' ')
        # A non-default tool root without headers: the Makefile itself refuses.
        result = self.bpf_flags('local/toolroot-debian')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no C header folder for the selected tool root', result.stderr)
        include = self.debian / 'usr/include'
        (include / 'linux').mkdir(parents=True)
        try:
            result = self.bpf_flags('local/toolroot-debian')
            refused = self.bpf_flags('local/toolroot-debian', f'MULTIARCH_INCLUDE=/usr/include/{MULTIARCH}')
            escaped = self.bpf_flags('local/toolroot-debian',
                                     f'MULTIARCH_INCLUDE={include.resolve()}/../../../../../../../../../../usr/include')
        finally:
            (include / 'linux').rmdir()
            include.rmdir()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'-idirafter {include.resolve()}/{MULTIARCH} ', result.stdout + ' ')
        for bad in (refused, escaped):
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("lies outside the selected tool root's headers", bad.stderr)

    def test_selected_root_without_the_program_fails(self):
        result = self.run_helper(['--which', 'swtpm'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('has no swtpm', result.stderr)
        result = self.run_helper(['--which', 'x'], toolroot='local/none')
        self.assertEqual(result.returncode, 1)
        self.assertIn('is not a folder', result.stderr)

    def test_real_debian_tpm_emulator(self):
        real = ROOT / 'local/toolroot-debian'
        if not (real / 'guest/usr/bin/swtpm').is_file():
            self.skipTest('the Debian tool root with its guest runtime is not present')
        env = dict(os.environ, WL_TOOLROOT=str(real))
        helper = ['sh', str(ROOT / 'tools/toolroot-closure.sh')]
        swtpm = subprocess.check_output(helper + ['--which', 'swtpm'], env=env, text=True).strip()
        into = self.fresh('swtpm')
        subprocess.run(helper + [swtpm, '--into', str(into)], env=env, check=True,
                       stdout=subprocess.DEVNULL, timeout=120)
        root = real.resolve()
        for line in (into / '.way-closure').read_text().splitlines()[2:]:
            kind, name, digest, source = line.split()
            self.assertEqual(kind, 'toolroot')
            self.assertTrue(source.startswith('guest/'), line)
            self.assertEqual(digest, sha(root / source))
        # The tool root's own loader, confined to the copied folder, finds every library there.
        listed = subprocess.run(
            ['prlimit', '--core=1:1', '--', 'env', '-i', str(into / 'lib/ld-linux-x86-64.so.2'),
             '--library-path', str(into / 'lib'), '--list', str(into / 'swtpm')],
            text=True, stdout=subprocess.PIPE, check=True, timeout=60).stdout
        found = [line.split()[2] for line in listed.splitlines() if ' => ' in line]
        self.assertTrue(found)
        for path in found:
            self.assertTrue(path.startswith(str(into / 'lib') + '/') or path.endswith('ld-linux-x86-64.so.2'),
                            listed)
        self.assertNotIn('not found', listed)


if __name__ == '__main__':
    unittest.main(verbosity=2)
