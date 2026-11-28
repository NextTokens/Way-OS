#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host tests for tools/toolroot-closure.sh and tools/toolroot-closure.py: a program closed
inside a fixture tool root, a missing library failing by name, a library resolving outside
 the tool root failing, the default tool root closing Debian libraries, and the
real Debian tool root's TPM emulator (when that tool root is present). And for
tools/toolroot-loader.py: the host section's programs rewritten to the root's own loader and
libraries, the loader that searches nothing of the machine, and the wrappers that refuse a
program on any other loader (HostLoaderTest)."""
import hashlib
import importlib.util
import re
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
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
        (cls.repo / 'tools/toolroot-bin').mkdir(parents=True)
        shutil.copy2(ROOT / 'tools/toolroot-bin/toolroot-args.py',
                     cls.repo / 'tools/toolroot-bin/toolroot-args.py')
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

    def test_default_tool_root_closes_debian_libraries(self):
        program = str(self.debian / 'guest/usr/bin/prog')
        expected = {'ld-linux-x86-64.so.2', 'libbar.so.0', 'libc.so.6', 'libfoo.so.1', 'libhost.so.3'}
        for toolroot in (None, '', 'local/toolroot-debian', str(self.repo / 'local/./toolroot-debian')):
            into = self.fresh('default')
            result = self.run_helper([program, '--into', str(into)], toolroot=toolroot)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(set(os.listdir(into / 'lib')), expected, toolroot)
            self.assertTrue((into / '.way-closure').exists())
            self.assertEqual(sha(into / Path(program).name), sha(program))
            which = self.run_helper(['--which', 'prog'], toolroot=toolroot)
            self.assertEqual(which.stdout, program + '\n', toolroot)
        old = self.run_helper(['--which', 'prog'], toolroot='local/toolroot')
        self.assertNotEqual(old.returncode, 0)
        self.assertIn('has no prog', old.stderr)

    def test_include_folder_follows_the_tool_root(self):
        for toolroot in (None, '', 'local/toolroot-debian'):
            result = self.run_helper(['--include'], toolroot=toolroot)
            self.assertNotEqual(result.returncode, 0, toolroot)
            self.assertIn('has no kernel headers', result.stderr, toolroot)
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

    def test_header_links_to_the_machine_fail(self):
        include = self.debian / 'usr/include'
        include.mkdir(parents=True)
        # The machine's header folders, made here outside the tool root: the test must not depend
        # on the machine having them (the clean Debian VM has no /usr/include/linux).
        machine = Path(os.path.realpath(self.base / 'machine-include'))
        (machine / 'linux').mkdir(parents=True)
        (machine / MULTIARCH).mkdir()
        (machine / 'linux/types.h').write_text('/* the machine\'s */\n', encoding='ascii')
        try:
            # usr/include/linux inside the tool root, a link to the machine's folder.
            os.symlink(machine / 'linux', include / 'linux')
            result = self.run_helper(['--include'])
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(f'linux resolves outside the tool root ({machine}/linux)', result.stderr)
            os.unlink(include / 'linux')
            (include / 'linux').mkdir()
            # The multiarch folder as such a link: --include fails, so the Makefile stops.
            os.symlink(machine / MULTIARCH, include / MULTIARCH)
            result = self.run_helper(['--include'])
            self.assertEqual(result.returncode, 1)
            self.assertIn(f'{MULTIARCH} resolves outside the tool root', result.stderr)
            made = self.bpf_flags('local/toolroot-debian')
            self.assertNotEqual(made.returncode, 0)
            self.assertIn('no C header folder for the selected tool root', made.stderr)
            os.unlink(include / MULTIARCH)
            # A caller's MULTIARCH_INCLUDE under the headers that is a link to the machine's.
            os.symlink(machine / MULTIARCH, include / 'machine-link')
            made = self.bpf_flags('local/toolroot-debian', f'MULTIARCH_INCLUDE={include}/machine-link')
            self.assertNotEqual(made.returncode, 0)
            self.assertIn('is missing or resolves outside the selected tool root (links followed)', made.stderr)
            made = self.bpf_flags('local/toolroot-debian', f'MULTIARCH_INCLUDE={include}/linux')
            self.assertEqual(made.returncode, 0, made.stderr)
            # One header file that is a link (the red-team fallbacks check each with --inside).
            os.symlink(machine / 'linux/types.h', include / 'linux/types.h')
            result = self.run_helper(['--inside', str(include / 'linux/types.h')])
            self.assertEqual(result.returncode, 1)
            self.assertIn('resolves outside the tool root', result.stderr)
            (include / 'linux/real.h').write_text('/* fixture */\n', encoding='ascii')
            self.assertEqual(self.run_helper(['--inside', str(include / 'linux/real.h')]).returncode, 0)
            self.assertNotEqual(self.run_helper(['--inside', str(machine / 'linux/types.h')],
                                               toolroot=None).returncode, 0)
        finally:
            shutil.rmtree(include)
            shutil.rmtree(machine)

    def test_missing_manifest_fails(self):
        prog = str(self.debian / 'guest/usr/bin/prog')
        for manifest in ('MANIFEST', 'guest/MANIFEST'):
            path = self.debian / manifest
            saved = path.read_bytes()
            path.unlink()
            try:
                result = self.run_helper([prog, '--into', str(self.fresh('nomanifest'))])
            finally:
                path.write_bytes(saved)
            self.assertEqual(result.returncode, 1, manifest)
            self.assertIn(f'has no {manifest}: its provenance is incomplete', result.stderr)
            self.assertFalse((self.base / 'out/nomanifest/.way-closure').exists())

    def test_search_order_is_the_tool_roots_loader(self):
        """Two candidates of one name (the library path's and the run path's): the helper
        chooses what the tool root's own loader chooses for the same search."""
        loader = ROOT / 'local/toolroot-debian/guest/usr/lib' / MULTIARCH / 'ld-linux-x86-64.so.2'
        # The checkout's wrapper: the selected tool root's compiler, never the machine's.
        cc = ROOT / 'tools/toolroot-bin/cc'
        if not loader.is_file():
            self.skipTest('the Debian tool root with its loader is missing')
        work = self.base / 'order'
        root = work / 'root'
        lib = root / 'guest/usr/lib' / MULTIARCH
        lib.mkdir(parents=True)
        (root / 'usr/lib' / MULTIARCH).mkdir(parents=True)
        (root / 'MANIFEST').write_text('x\n', encoding='ascii')
        (root / 'guest/MANIFEST').write_text('x\n', encoding='ascii')
        shutil.copy2(loader, lib / 'ld-linux-x86-64.so.2')
        src = work / 'src'
        src.mkdir()
        (src / 'dup.c').write_text('int way_dup(void) { return 1; }\n', encoding='ascii')
        (src / 'only.c').write_text('int way_only(void) { return 2; }\n', encoding='ascii')
        (src / 'prog.c').write_text('int way_dup(void); int way_only(void);\n'
                                    'void _start(void) { way_dup(); way_only(); for (;;) ; }\n',
                                    encoding='ascii')
        env = dict(os.environ)
        run_dir = root / 'guest/usr/lib/way-run'
        run_dir.mkdir(parents=True)
        for name, folder in (('dup', lib), ('dup', run_dir), ('only', run_dir)):
            subprocess.run([str(cc), '-shared', '-fPIC', '-nostdlib', f'-Wl,-soname,lib{name}.so.1',
                            '-o', str(folder / f'lib{name}.so.1'), str(src / f'{name}.c')],
                           env=env, check=True, timeout=60)
        # The two copies of libdup.so.1 differ, so the choice is visible.
        with open(run_dir / 'libdup.so.1', 'ab') as handle:
            handle.write(b'run-path copy')
        prog = root / 'guest/usr/bin/prog'
        prog.parent.mkdir(parents=True)
        subprocess.run([str(cc), '-nostdlib', '-o', str(prog), str(src / 'prog.c'),
                        '-L', str(run_dir), '-l:libdup.so.1', '-l:libonly.so.1', '-Wl,--enable-new-dtags',
                        "-Wl,-rpath,$ORIGIN/../lib/way-run"], env=env, check=True, timeout=60)
        search = ':'.join(str(d) for d in (lib, root / 'guest/usr/lib', root / 'usr/lib' / MULTIARCH,
                                           root / 'usr/lib'))
        listed = subprocess.run(['prlimit', '--core=1:1', '--', 'env', '-i', str(lib / 'ld-linux-x86-64.so.2'),
                                 '--library-path', search, '--list', str(prog)],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                check=False, timeout=60).stdout
        chosen = {}
        for line in listed.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == '=>' and '/' not in parts[0]:
                chosen[parts[0]] = os.path.realpath(parts[2])
        self.assertEqual(chosen.get('libdup.so.1'), str((lib / 'libdup.so.1').resolve()), listed)
        self.assertEqual(chosen.get('libonly.so.1'), str((run_dir / 'libonly.so.1').resolve()), listed)
        into = self.fresh('order')
        result = subprocess.run(['prlimit', '--core=1:1', '--', 'python3', '-B',
                                 str(self.repo / 'tools/toolroot-closure.py'), '--root', str(root),
                                 str(prog), '--into', str(into)],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                check=False, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = {line.split()[1]: line.split()[3] for line in
                (into / '.way-closure').read_text().splitlines()[2:]}
        real_root = root.resolve()
        for name, path in chosen.items():
            self.assertEqual(str(real_root / rows[f'lib/{name}']), path, name)
            self.assertEqual(sha(into / 'lib' / name), sha(path), name)

    def test_tool_override_outside_the_tool_root_fails(self):
        # A machine TPM emulator named by WL_SWTPM is refused under every selection.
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
        self.assertEqual(result.returncode, 1)
        self.assertIn('resolves outside the tool root', result.stderr)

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
        for toolroot in (None, '', 'local/toolroot-debian'):
            result = self.bpf_flags(toolroot)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('no C header folder for the selected tool root', result.stderr)
        # A selected tool root without headers: the Makefile itself refuses.
        result = self.bpf_flags('local/toolroot-debian')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no C header folder for the selected tool root', result.stderr)
        include = self.debian / 'usr/include'
        (include / 'linux').mkdir(parents=True)
        (include / MULTIARCH).mkdir()
        try:
            result = self.bpf_flags('local/toolroot-debian')
            default = self.bpf_flags(None)
            refused = self.bpf_flags('local/toolroot-debian', f'MULTIARCH_INCLUDE=/usr/include/{MULTIARCH}')
            escaped = self.bpf_flags('local/toolroot-debian',
                                     f'MULTIARCH_INCLUDE={include.resolve()}/../../../../../../../../../../usr/include')
        finally:
            shutil.rmtree(include)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(default.returncode, 0, default.stderr)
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


def load_loader():
    spec = importlib.util.spec_from_file_location('toolroot_loader', ROOT / 'tools/toolroot-loader.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


loader = load_loader()
REAL = (ROOT / 'local/toolroot-debian').resolve()
REAL_GCC = REAL / 'usr/bin/x86_64-linux-gnu-gcc-14'
REAL_BUSYBOX = REAL / 'usr/bin/busybox'
CC_WRAPPER = ROOT / 'tools/toolroot-bin/cc'
GCC_WRAPPER = ROOT / 'tools/toolroot-bin/gcc'
AR_WRAPPER = ROOT / 'tools/toolroot-bin/ar'
JAIL = ROOT / 'tools/toolroot-bin/toolroot-jail.py'
HOST_RUN_LIBS = REAL / 'host-run/usr/lib' / MULTIARCH
HOST_RUN_LD = HOST_RUN_LIBS / 'ld-linux-x86-64.so.2'
HOST_RUN_PY = REAL / 'host-run/usr/bin/python3.13'
HOST_RUN_STRACE = REAL / 'host-run/usr/bin/strace'


def host_run(*argv):
    """A program of the root's host-run section, through that section's own loader (as
    tools/toolroot-select.sh's toolroot_python runs its python3.13)."""
    return [str(HOST_RUN_LD), '--inhibit-cache', '--library-path', str(HOST_RUN_LIBS),
            '--argv0', str(argv[0]), *map(str, argv)]


def jail(*argv):
    """tools/toolroot-bin/toolroot-jail.py <argv>, run on host-run's python3.13 as the wrappers run it."""
    return host_run(HOST_RUN_PY, '-B', '-I', '-S', JAIL, *argv)


def traced_opens(log, is_roots):
    """The files a strace -f log (openat, execve, clone, clone3, fork, vfork) shows opened by the
    processes whose program is_roots(path) accepts: each process from its successful execve() on,
    and a child from its creation until it runs a program of its own."""
    state, opened, pending = {}, [], {}
    for line in Path(log).read_text(errors='replace').splitlines():
        pid, _, call = line.partition(' ')
        # A call another process interrupted: its two halves joined.
        if call.endswith(' <unfinished ...>'):
            pending[pid] = call[:-len(' <unfinished ...>')]
            continue
        m = re.match(r'<\.\.\. \w+ resumed>(.*)$', call)
        if m:
            call = pending.pop(pid, '') + m.group(1)
        m = re.match(r'(clone3?|v?fork)\(.*\)\s+= (\d+)$', call)
        if m:
            # (a child's own execve() can be logged before its parent's clone returns)
            state.setdefault(m.group(2), state.get(pid, False))
            continue
        m = re.match(r'execve\("([^"]*)", .*\)\s+= 0$', call)
        if m:
            state[pid] = is_roots(m.group(1))
            continue
        m = re.match(r'openat\([^,]*, "([^"]*)", [^)]*\)\s+= \d+', call)
        if m and state.get(pid):
            opened.append(m.group(1))
    return opened


_ATTACH = None


def attach_host_run_python(root):
    """tests/way-tools/toolroot_test.py's fixture: host-run's python3.13 COPIED into a made-up root,
    which the wrappers run their argument rule and jail on."""
    global _ATTACH
    if _ATTACH is None:
        spec = importlib.util.spec_from_file_location('toolroot_test_fixtures', ROOT / 'tests/way-tools/toolroot_test.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _ATTACH = module.attach_host_run_python
    _ATTACH(root)


def elf_of(path):
    return loader.Elf(Path(path).read_bytes(), str(path))


class HostLoaderTest(unittest.TestCase):
    """The host section on the tool root's own loader (tools/toolroot-loader.py)."""

    @classmethod
    def setUpClass(cls):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(prefix='hostloader-', dir=SCRATCH)
        cls.base = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def build_c(self, name, source, *flags):
        """A program built by the real root's GCC (its sysroot, its binutils), naming the
        loader every Debian program names: /lib64/ld-linux-x86-64.so.2."""
        src = self.base / f'{name}.c'
        src.write_text(source, encoding='ascii')
        out = self.base / name
        subprocess.run([str(REAL_GCC), f'--sysroot={REAL}', f'-B{REAL}/usr/bin/', '-O1', '-o', str(out),
                        str(src), *flags], check=True, env={'PATH': f'{REAL}/usr/bin'},
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(elf_of(out).interp, '/lib64/ld-linux-x86-64.so.2')
        return out

    def relinked(self, program, rpath):
        data = loader.relink_program(program.read_bytes(), program.name, f'{REAL}/{loader.LOADER}', rpath)
        out = program.with_name(program.name + '.relinked')
        out.write_bytes(data)
        out.chmod(0o755)
        return out

    # --- The rewrite itself, on fixtures -----------------------------------------------------

    def test_library_run_path_becomes_rpath_only_when_origin_relative(self):
        lib = make_elf(self.base / 'libok.so', needed=('libc.so.6',), runpath='$ORIGIN/../lib')
        data = loader.runpath_as_rpath(lib.read_bytes(), 'libok.so')
        elf = loader.Elf(data, 'libok.so')
        self.assertEqual(elf.path_list(loader.DT_RPATH), ['$ORIGIN/../lib'])
        self.assertEqual(elf.path_list(loader.DT_RUNPATH), [])
        self.assertEqual(len(data), lib.stat().st_size)
        bad = make_elf(self.base / 'libbad.so', needed=('libc.so.6',), runpath='/usr/lib/x86_64-linux-gnu/x')
        with self.assertRaisesRegex(loader.Refusal, 'not \\$ORIGIN-relative'):
            loader.runpath_as_rpath(bad.read_bytes(), 'libbad.so')
        plain = make_elf(self.base / 'libplain.so', needed=('libc.so.6',))
        self.assertIsNone(loader.runpath_as_rpath(plain.read_bytes(), 'libplain.so'))

    def test_program_without_program_header_entry_is_refused(self):
        prog = make_elf(self.base / 'noph', needed=('libc.so.6',), interp='/lib64/ld-linux-x86-64.so.2')
        with self.assertRaisesRegex(loader.Refusal, 'PT_PHDR'):
            loader.relink_program(prog.read_bytes(), 'noph', '/x/ld.so', '/x')

    def test_loader_patch_needs_the_known_loader(self):
        for text in (b'', b'/etc/ld.so.cache\0', b'/etc/ld.so.cache\0/etc/ld.so.cache\0'):
            with self.assertRaisesRegex(loader.Refusal, 'not the loader this rewrite knows'):
                loader.patch_loader(text)
        for pattern, _count in loader.LOADER_PATCHES:
            blank = loader._blank(pattern)
            self.assertEqual(len(blank), len(pattern))
            for piece in blank.split(b'\0'):
                self.assertTrue(piece == b'' or piece.startswith(b'/dev/'), piece)

    def test_location_must_be_a_plain_absolute_path(self):
        for bad in ('relative/root', '/a/../b', '/a:b', '/$ORIGIN', '/a/'):
            with self.assertRaises(loader.Refusal, msg=bad):
                loader.check_location(bad)
        loader.check_location(str(self.base / 'root'))

    # --- The rewrite on real programs of the root's GCC ---------------------------------------

    @unittest.skipUnless(REAL_GCC.is_file() and (REAL / loader.LOADER).is_file(),
                         'no Debian tool root with a [host-loader] section (run sh tools/fetch-toolroot.sh)')
    def test_rewritten_program_runs_on_the_roots_loader_only(self):
        prog = self.build_c('hello', '#include <stdio.h>\n#include <math.h>\n'
                            'int main(int c, char **v) { printf("hello %.1f\\n", sqrt(c + 3.0)); return 0; }\n', '-lm')
        out = self.relinked(prog, f'{REAL}/{loader.LOADER_LIBS}')
        elf = elf_of(out)
        self.assertEqual(elf.interp, f'{REAL}/{loader.LOADER}')
        self.assertEqual(elf.path_list(loader.DT_RPATH), [f'{REAL}/{loader.LOADER_LIBS}'])
        self.assertEqual(elf.path_list(loader.DT_RUNPATH), [])
        self.assertEqual(elf.needed, elf_of(prog).needed)
        log = self.base / 'ld-debug'
        run = subprocess.run([str(out), 'x'], env={'LD_DEBUG': 'libs', 'LD_DEBUG_OUTPUT': str(log)},
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual((run.returncode, run.stdout), (0, 'hello 2.2\n'), run.stderr)
        text = ''.join(p.read_text(errors='replace') for p in self.base.glob('ld-debug.*'))
        self.assertNotIn('search cache', text)
        tried = re.findall(r'trying file=(\S+)', text)
        inits = re.findall(r'calling init: (\S+)', text)
        self.assertTrue(tried and inits)
        for path in tried + inits:
            self.assertTrue(path.startswith(f'{REAL}/'), path)
        self.assertIn(f'{REAL}/{loader.LOADER}', inits)
        # The root's own reader sees the moved headers whole.
        readelf = subprocess.run([str(REAL / 'usr/bin/x86_64-linux-gnu-readelf'), '-lW', '-SW', str(out)],
                                 env={}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(readelf.returncode, 0, readelf.stderr)
        self.assertNotIn('Warning', readelf.stdout + readelf.stderr)
        self.assertIn(f'[Requesting program interpreter: {REAL}/{loader.LOADER}]', readelf.stdout)

    @unittest.skipUnless(REAL_GCC.is_file() and (REAL / loader.LOADER).is_file(),
                         'no Debian tool root with a [host-loader] section (run sh tools/fetch-toolroot.sh)')
    def test_roots_loader_takes_nothing_from_the_machine(self):
        # A library the run path does not hold is missing, even where the machine has it: the
        # loader reads no /etc/ld.so.cache and searches no default folder.
        prog = self.build_c('needz', '#include <zlib.h>\nint main(void) { return zlibVersion()[0] == 0; }\n',
                            '-lz')
        out = self.relinked(prog, f'{REAL}/{loader.LOADER_LIBS}')
        run = subprocess.run([str(out)], env={}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(run.returncode, 127)
        self.assertIn('libz.so.1: cannot open shared object file', run.stderr)
        listed = subprocess.run([str(REAL / loader.LOADER), '--list', str(out)], env={},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertNotEqual(listed.returncode, 0)
        self.assertIn('libz.so.1: cannot open shared object file', listed.stderr)
        self.assertNotIn('/usr/lib/', listed.stdout + listed.stderr)
        data = (REAL / loader.LOADER).read_bytes()
        for pattern, _count in loader.LOADER_PATCHES:
            self.assertNotIn(pattern, data)
        # With the root's library folder on the run path it is the root's zlib.
        both = self.relinked(prog, f'{REAL}/usr/lib/{MULTIARCH}:{REAL}/{loader.LOADER_LIBS}')
        self.assertEqual(subprocess.run([str(both)], env={}).returncode, 0)

    # --- The real root: every program sealed, every library found inside ----------------------

    @unittest.skipUnless(REAL_GCC.is_file(), 'no Debian tool root (run sh tools/fetch-toolroot.sh)')
    def test_real_root_programs_run_on_its_own_loader(self):
        self.assertTrue((REAL / loader.SEALED).is_file(),
                        f'the Debian tool root {REAL} is not rewritten to its own loader: run sh tools/fetch-toolroot.sh')
        location, files = loader.read_sealed(REAL)
        self.assertEqual(location, str(REAL))
        self.assertIn(loader.LOADER, files)
        self.assertGreater(loader.check_closure(REAL, location), 300)
        programs = ['usr/bin/x86_64-linux-gnu-gcc-14', 'usr/libexec/gcc/x86_64-linux-gnu/14/cc1',
                    'usr/libexec/gcc/x86_64-linux-gnu/14/collect2', 'usr/bin/x86_64-linux-gnu-as',
                    'usr/bin/x86_64-linux-gnu-ld.bfd', 'usr/bin/rustc', 'usr/bin/pahole', 'usr/bin/bindgen',
                    'kernel-rust/usr/bin/rustc', 'kernel-rust/usr/bin/cargo',
                    'kernel-rust/usr/bin/clippy-driver']
        for rel in programs:
            path = REAL / rel
            self.assertIn(rel, files)
            self.assertEqual(elf_of(path).interp, f'{location}/{loader.LOADER}', rel)
            listed = subprocess.run([str(REAL / loader.LOADER), '--list', str(path)], env={},
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(listed.returncode, 0, (rel, listed.stderr))
            self.assertNotIn('not found', listed.stdout, rel)
            for found in re.findall(r'=> (\S+)', listed.stdout):
                self.assertTrue(found.startswith(f'{REAL}/'), (rel, found))
        version = subprocess.run([str(REAL / 'kernel-rust/usr/bin/cargo'), '--version'], env={},
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertTrue(version.stdout.startswith('cargo '))

    # --- The wrappers refuse a program on any other loader, failing closed ----------------------

    def fake_root(self, name, interp, busybox=True):
        """A made-up root whose compiler and binutils are small ELF programs naming <interp>, with
        a stand-in loader, the real root's static busybox and a SEALED that records them all."""
        root = self.base / name
        root.mkdir(parents=True, exist_ok=True)
        root = root.resolve()
        driver = make_elf(root / 'usr/bin/x86_64-linux-gnu-gcc-14', needed=('libc.so.6',), interp=interp)
        programs = ['usr/bin/x86_64-linux-gnu-gcc-14']
        for tool in ('as', 'ld', 'readelf', 'ar'):
            shutil.copy2(driver, root / f'usr/bin/x86_64-linux-gnu-{tool}')
            programs.append(f'usr/bin/x86_64-linux-gnu-{tool}')
        (root / 'usr/lib' / MULTIARCH).mkdir(parents=True, exist_ok=True)
        (root / 'MANIFEST').write_text('binutils-x86-64-linux-gnu 2.44-3 amd64 0\n', encoding='ascii')
        if busybox:
            shutil.copy2(REAL_BUSYBOX, root / 'usr/bin/busybox')
        attach_host_run_python(root)
        ld = root / loader.LOADER
        ld.parent.mkdir(parents=True, exist_ok=True)
        ld.write_bytes(b'stand-in loader\n')
        self.seal(root, programs)
        return root

    def seal(self, root, programs, location=None):
        lines = [f'location {location or root}\n', f'{sha(root / loader.LOADER)} 0 {loader.LOADER}\n']
        lines += [f'{sha(root / rel)} 0 {rel}\n' for rel in programs]
        (root / loader.SEALED).write_text(''.join(lines), encoding='utf-8')

    def resolve(self, wrapper, root):
        """What the wrapper (tools/toolroot-bin/<name>, by its path) resolves under <root>."""
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT_BIN_ACTIVE',)}
        env['WL_TOOLROOT'] = str(root)
        return subprocess.run(['sh', str(wrapper), '--way-resolve'], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def refused(self, root, reason, wrappers=(CC_WRAPPER,)):
        for wrapper in wrappers:
            result = self.resolve(wrapper, root)
            self.assertEqual((result.returncode, result.stdout), (1, ''), (wrapper.name, result.stderr))
            self.assertIn(reason, result.stderr, wrapper.name)
            self.assertIn('run sh tools/fetch-toolroot.sh', result.stderr, wrapper.name)

    def own(self, name):
        root = (self.base / name)
        root.mkdir(parents=True, exist_ok=True)
        return self.fake_root(name, f'{root.resolve()}/{loader.LOADER}')

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_wrappers_take_a_program_on_the_roots_own_loader(self):
        root = self.own('own-loader')
        for wrapper, rel in ((CC_WRAPPER, 'usr/bin/x86_64-linux-gnu-gcc-14'), (AR_WRAPPER, 'usr/bin/x86_64-linux-gnu-ar')):
            result = self.resolve(wrapper, root)
            self.assertEqual((result.returncode, result.stdout.strip()), (0, str(root / rel)), result.stderr)

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_wrappers_refuse_a_program_on_the_machines_loader(self):
        root = self.fake_root('machine-loader', '/lib64/ld-linux-x86-64.so.2')
        self.refused(root, 'that runs on the loader /lib64/ld-linux-x86-64.so.2, not the root\'s own',
                     (CC_WRAPPER, GCC_WRAPPER, AR_WRAPPER))

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_wrappers_refuse_a_missing_or_linked_loader(self):
        root = self.own('linked-loader')
        ld = root / loader.LOADER
        ld.unlink()
        self.refused(root, 'is not a regular file of the root (missing, or a link)', (CC_WRAPPER, AR_WRAPPER))
        # A link to guest/'s loader, which reads /etc/ld.so.cache and searches the machine's folders.
        guest_ld = root / 'guest/usr/lib' / MULTIARCH / 'ld-linux-x86-64.so.2'
        guest_ld.parent.mkdir(parents=True, exist_ok=True)
        guest_ld.write_bytes(b'stand-in loader\n')
        ld.symlink_to(guest_ld)
        self.refused(root, 'is not a regular file of the root (missing, or a link)', (CC_WRAPPER, AR_WRAPPER))
        # A link on the loader's folder is a link too.
        ld.unlink()
        real_dir = root / 'elsewhere'
        shutil.move(str(ld.parent), str(real_dir))
        ld.parent.symlink_to(real_dir)
        (real_dir / ld.name).write_bytes(b'stand-in loader\n')
        self.refused(root, 'is not a regular file of the root (missing, or a link)')

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_wrappers_refuse_without_the_roots_reader(self):
        # No od of the root: nothing of the machine's PATH is taken instead.
        root = self.fake_root('no-busybox', '/lib64/ld-linux-x86-64.so.2', busybox=False)
        self.refused(root, 'the root has no static busybox (usr/bin/busybox) to read it with', (CC_WRAPPER, AR_WRAPPER))
        (root / 'usr/bin/busybox').symlink_to(REAL_BUSYBOX)
        self.refused(root, 'the root has no static busybox')

    def test_wrappers_refuse_when_the_reader_fails(self):
        root = self.fake_root('failing-od', '/lib64/ld-linux-x86-64.so.2', busybox=False) \
            if not REAL_BUSYBOX.is_file() else self.fake_root('failing-od', '/lib64/ld-linux-x86-64.so.2')
        bb = root / 'usr/bin/busybox'
        if bb.exists():
            bb.unlink()
        bb.write_text('#!/bin/sh\nexit 1\n', encoding='ascii')
        bb.chmod(0o755)
        self.refused(root, "whose headers the root's busybox od cannot read")

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_wrappers_refuse_an_execute_only_program(self):
        root = self.fake_root('exec-only', '/lib64/ld-linux-x86-64.so.2')
        (root / 'usr/bin/x86_64-linux-gnu-gcc-14').chmod(0o111)
        try:
            self.refused(root, 'that cannot be read, so its loader cannot be checked')
        finally:
            (root / 'usr/bin/x86_64-linux-gnu-gcc-14').chmod(0o755)

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_wrappers_refuse_a_truncated_program(self):
        root = self.fake_root('truncated', '/lib64/ld-linux-x86-64.so.2')
        driver = root / 'usr/bin/x86_64-linux-gnu-gcc-14'
        whole = driver.read_bytes()
        for size, reason in ((4, 'is truncated or not an x86-64 ELF64 one'),
                             (40, 'is truncated or not an x86-64 ELF64 one'),
                             (64 + 30, 'whose program headers are truncated')):
            driver.write_bytes(whole[:size])
            self.refused(root, reason)
        # The loader's name cut short: its entry points past the end of the file.
        own = self.own('truncated-name')
        driver = own / 'usr/bin/x86_64-linux-gnu-gcc-14'
        data = driver.read_bytes()
        elf = loader.Elf(data, 'driver')
        start = next(p[2] for p in elf.phdrs if p[0] == loader.PT_INTERP)
        driver.write_bytes(data[:start + 5])
        self.refused(own, 'whose loader name is truncated')
        driver.write_bytes(b'\x01\x02binary, neither ELF nor a script\n')
        self.refused(own, 'that is neither a script nor an ELF program')

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_wrappers_refuse_what_sealed_does_not_record(self):
        root = self.own('unsealed')
        programs = ['usr/bin/x86_64-linux-gnu-gcc-14', 'usr/bin/x86_64-linux-gnu-ar']
        (root / loader.SEALED).unlink()
        self.refused(root, 'that host-loader/SEALED does not record as rewritten for this root\'s location')
        self.seal(root, programs, location='/somewhere/else')
        self.refused(root, 'does not record as rewritten for this root\'s location')
        self.seal(root, ['usr/bin/x86_64-linux-gnu-ar'])
        self.refused(root, 'does not record as rewritten')
        self.seal(root, programs)
        (root / loader.LOADER).write_bytes(b'another loader\n')
        self.refused(root, 'is not the one host-loader/SEALED records')

    @unittest.skipUnless(REAL_BUSYBOX.is_file(), 'no Debian tool root with busybox (run sh tools/fetch-toolroot.sh)')
    def test_scripts_and_static_programs_pass(self):
        root = self.own('stand-ins')
        driver = root / 'usr/bin/x86_64-linux-gnu-gcc-14'
        make_elf(driver, needed=())
        result = self.resolve(CC_WRAPPER, root)
        self.assertEqual(result.returncode, 0, result.stderr)
        (root / 'usr/bin/busybox').unlink()
        driver.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        result = self.resolve(CC_WRAPPER, root)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(REAL_GCC.is_file() and REAL_BUSYBOX.is_file(), 'no Debian tool root (run sh tools/fetch-toolroot.sh)')
    def test_check_holds_with_only_the_roots_programs_on_path(self):
        # As inside an execution jail of the root: PATH is the root's usr/bin, nothing else.
        own = self.own('jail-own')
        machine = self.fake_root('jail-machine', '/lib64/ld-linux-x86-64.so.2')
        for root, rel, status in ((REAL, 'usr/bin/x86_64-linux-gnu-gcc-14', 0), (REAL, 'usr/bin/x86_64-linux-gnu-ld', 0),
                                  (REAL, 'kernel-rust/usr/bin/cargo', 0), (own, 'usr/bin/x86_64-linux-gnu-gcc-14', 0),
                                  (machine, 'usr/bin/x86_64-linux-gnu-gcc-14', 1)):
            script = (f'WL={ROOT}; . "$WL/tools/toolroot-select.sh"; WL_TOOLROOT={root}; toolroot_select && '
                      f'toolroot_program {rel} program')
            result = subprocess.run(['/bin/sh', '-c', script], env={'PATH': f'{REAL}/usr/bin'},
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(result.returncode, status, (root, rel, result.stderr))
            self.assertNotIn('not found', result.stderr, (root, rel))
            if status == 0:
                self.assertEqual(result.stdout, f'{root}/{rel}\n')
            else:
                self.assertIn('not the root\'s own', result.stderr)

    def py_program(self, root, rel):
        """tools/toolroot_select.py's program(rel) under WL_TOOLROOT=<root>: (status, text)."""
        code = ('import sys; sys.path.insert(0, sys.argv[1]); import toolroot_select as t\n'
                'try:\n    print("OK " + t.program(sys.argv[2], "program"))\n'
                'except t.Missing as error:\n    print("REFUSED " + str(error)); sys.exit(1)\n')
        env = {k: v for k, v in os.environ.items() if k != 'WL_TOOLROOT'}
        env['WL_TOOLROOT'] = str(root)
        result = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(ROOT / 'tools'), rel], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return result.returncode, result.stdout.strip() + result.stderr

    def test_python_helper_takes_a_program_on_the_roots_own_loader(self):
        root = self.own('py-own')
        rel = 'usr/bin/x86_64-linux-gnu-ar'
        self.assertEqual(self.py_program(root, rel), (0, f'OK {root}/{rel}'))
        # A script and a static program name no loader; host-run (by its physical path) runs only
        # through its own loader by path (host_run), so a machine-loader program there passes.
        (root / 'usr/bin/script').write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        (root / 'usr/bin/script').chmod(0o755)
        make_elf(root / 'usr/bin/static', needed=())
        make_elf(root / 'host-run/usr/bin/hr', needed=('libc.so.6',), interp='/lib64/ld-linux-x86-64.so.2')
        for rel in ('usr/bin/script', 'usr/bin/static', 'host-run/usr/bin/hr'):
            status, text = self.py_program(root, rel)
            self.assertEqual(status, 0, (rel, text))
        # The builder guest's root, /, is not checked.
        self.assertEqual(self.py_program('/', 'bin/sh')[0], 0)

    def test_python_helper_refuses_a_program_off_the_roots_loader(self):
        rel = 'usr/bin/x86_64-linux-gnu-ar'
        machine = self.fake_root('py-machine', '/lib64/ld-linux-x86-64.so.2')
        status, text = self.py_program(machine, rel)
        self.assertEqual(status, 1, text)
        self.assertIn("that runs on the loader /lib64/ld-linux-x86-64.so.2, not the root's own", text)
        self.assertIn('run sh tools/fetch-toolroot.sh', text)
        # A moved root: its programs still name the first location's loader.
        own = self.own('py-moved-from')
        moved = self.base / 'py-moved-to'
        shutil.copytree(own, moved, symlinks=True)
        status, text = self.py_program(moved.resolve(), rel)
        self.assertEqual(status, 1, text)
        self.assertIn(f"that runs on the loader {own}/{loader.LOADER}, not the root's own", text)
        # Truncated, and neither a script nor an ELF program.
        broken = self.own('py-truncated')
        whole = (broken / rel).read_bytes()
        for data, reason in ((whole[:40], 'is truncated or not an x86-64 ELF64 one'),
                             (whole[:64 + 30], 'whose program headers are truncated'),
                             (b'\x01\x02 neither\n', 'that is neither a script nor an ELF program')):
            (broken / rel).write_bytes(data)
            status, text = self.py_program(broken, rel)
            self.assertEqual(status, 1, text)
            self.assertIn(reason, text)

    def test_python_helper_refuses_what_sealed_does_not_record(self):
        root = self.own('py-unsealed')
        rel = 'usr/bin/x86_64-linux-gnu-ar'
        programs = ['usr/bin/x86_64-linux-gnu-gcc-14', rel]
        for setup, reason in (
                (lambda: (root / loader.SEALED).unlink(), 'does not record as rewritten'),
                (lambda: self.seal(root, programs, location='/somewhere/else'), 'does not record as rewritten'),
                (lambda: self.seal(root, ['usr/bin/x86_64-linux-gnu-gcc-14']), 'does not record as rewritten'),
                (lambda: (self.seal(root, programs), (root / loader.LOADER).write_bytes(b'another loader\n')),
                 'is not the one host-loader/SEALED records')):
            setup()
            status, text = self.py_program(root, rel)
            self.assertEqual(status, 1, (reason, text))
            self.assertIn(reason, text)
        # The loader a link: refused as not a regular file of the root.
        (root / loader.LOADER).unlink()
        (root / loader.LOADER).symlink_to(root / 'usr/bin/x86_64-linux-gnu-ar')
        status, text = self.py_program(root, rel)
        self.assertEqual(status, 1, text)
        self.assertIn('is not a regular file of the root (missing, or a link)', text)

    def test_builder_guest_root_is_not_checked(self):
        # The builder guest selects / : every loader is inside it; the rule passes there.
        script = (f'WL={ROOT}; . "$WL/tools/toolroot-select.sh"; WL_TOOLROOT=/; toolroot_select && '
                  f'toolroot_own_loader /bin/sh shell && toolroot_host_env && echo "passed ${{GCONV_PATH:-unset}}"')
        result = subprocess.run(['sh', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env={k: v for k, v in os.environ.items() if k != 'GCONV_PATH'})
        self.assertEqual((result.returncode, result.stdout), (0, 'passed unset\n'), result.stderr)

    @unittest.skipUnless(REAL_GCC.is_file() and (REAL / loader.LOADER_LIBS / 'gconv/ISO8859-1.so').is_file()
                         and HOST_RUN_STRACE.is_file(),
                         'no Debian tool root with a [host-loader] section and strace (run sh tools/fetch-toolroot.sh)')
    def test_c_compiler_takes_the_roots_charset_modules(self):
        # A character set the C library does not build in: its module is the root's, not the one
        # the machine's gconv-modules.cache names. The wrapper's argument rule does not let
        # -finput-charset through, so the C compiler's jail is run directly (its environment
        # allowlist carries GCONV_PATH), under the root's own strace.
        work = self.base / 'charset'
        work.mkdir(exist_ok=True)
        (work / 'latin1.c').write_bytes(b'const char *s = "caf\xe9";\nint main(void) { return 0; }\n')
        env = {k: v for k, v in os.environ.items() if k not in ('WL_TOOLROOT_BIN_ACTIVE', 'GCONV_PATH')}
        env['WL_TOOLROOT'] = str(REAL)
        through = subprocess.run(['sh', str(CC_WRAPPER), '-finput-charset=ISO-8859-1', '-c', '-o', str(work / 'w.o'),
                                  str(work / 'latin1.c')], env=env, cwd=work,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(through.returncode, 1, through.stderr)
        self.assertIn('-finput-charset=ISO-8859-1', through.stderr)
        log = work / 'strace'
        result = subprocess.run(
            host_run(HOST_RUN_STRACE, '-f', '-qq', '-e', 'trace=openat,execve,clone,clone3,fork,vfork', '-o', log, *jail(
                '--cc', 'cc', REAL, REAL_GCC, '0', '', REAL / 'usr/bin/x86_64-linux-gnu-readelf', '--',
                '-finput-charset=ISO-8859-1', '-c', '-o', work / 'l.o', work / 'latin1.c')),
            env={'PATH': '/usr/bin:/bin', 'HOME': str(work), 'TMPDIR': str(work)}, cwd=work,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((work / 'l.o').is_file())
        # What the root's own processes opened: a process is the root's from its execve() of a program
        # of the host section on (the jail itself runs on host-run's python3.13 before that), and a
        # process it starts is the root's until it runs another program.
        opened = traced_opens(log, lambda path: path.startswith(f'{REAL}/') and not path.startswith(f'{REAL}/host-run/'))
        opened = [path for path in opened if 'gconv' in path]
        # The module loaded is the root's, and no machine gconv file is read: the C library's
        # built-in folder and cache name no file (tools/toolroot-loader.py).
        self.assertIn(f'{REAL}/{loader.LOADER_LIBS}/gconv/ISO8859-1.so', opened)
        for path in opened:
            self.assertTrue(path.startswith((f'{REAL}/{loader.LOADER_LIBS}/gconv/', '/dev/null/')), path)

    @unittest.skipUnless(REAL_GCC.is_file() and (REAL / loader.LOADER_LIBS / 'gconv/ISO8859-1.so').is_file()
                         and HOST_RUN_PY.is_file(),
                         'no Debian tool root with a [host-loader] section (run sh tools/fetch-toolroot.sh)')
    def test_roots_c_libraries_have_no_machine_charset_modules(self):
        # Both C libraries of the root (the host programs' and host-run's) have the character sets
        # they build in and no other without GCONV_PATH (their default module folder and cache name
        # no file), and the root's modules with it. host-run's python3.13 (the wrappers' checker and
        # jail) asks its C library through ctypes; a host program built by the root's compiler on
        # [host-loader]'s.
        sealed = loader.read_sealed(REAL)[1]
        for rel in loader.LIBCS:
            self.assertIn(rel, sealed)
            data = (REAL / rel).read_bytes()
            for pattern, _count in loader.LIBC_PATCHES:
                self.assertNotIn(pattern, data, rel)
        ask = ('import ctypes; c = ctypes.CDLL(None); c.iconv_open.restype = ctypes.c_void_p; '
               'h = c.iconv_open(b"IBM850", b"UTF-8"); print("converts" if h not in (None, 2 ** 64 - 1) else "none")')
        for env, says in (({}, 'none\n'), ({'GCONV_PATH': f'{REAL}/host-run/usr/lib/x86_64-linux-gnu/gconv'}, 'converts\n')):
            run = subprocess.run(host_run(HOST_RUN_PY, '-B', '-I', '-S', '-c', ask), env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual((run.returncode, run.stdout), (0, says), (env, run.stderr))
        prog = self.build_c('iconv', '#include <iconv.h>\n#include <stdio.h>\n'
                            'int main(void) { iconv_t c = iconv_open("ISO-8859-1", "UTF-8");'
                            ' puts(c == (iconv_t) -1 ? "none" : "converts"); return 0; }\n')
        out = self.relinked(prog, f'{REAL}/{loader.LOADER_LIBS}')
        for env, says in (({}, 'none\n'),
                          ({'GCONV_PATH': f'{REAL}/{loader.LOADER_LIBS}/gconv'}, 'converts\n')):
            run = subprocess.run([str(out)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual((run.returncode, run.stdout), (0, says), (env, run.stderr))

    def test_openssl_and_locale_patches_need_the_known_libraries(self):
        # The OpenSSL library's seven built-in folders and the C library's locale folders: each
        # exactly as often as listed, else the rewrite refuses; each blank names no file.
        good = b'x\0'.join(pattern * count for pattern, count in loader.CRYPTO_PATCHES)
        patched = loader.patch_crypto(good)
        self.assertEqual(len(patched), len(good))
        for pattern, _count in loader.CRYPTO_PATCHES:
            self.assertNotIn(pattern, patched)
        for bad in (b'', good + loader.CRYPTO_PATCHES[0][0], good.replace(loader.CRYPTO_PATCHES[-1][0], b'')):
            with self.assertRaisesRegex(loader.Refusal, 'not the OpenSSL library this rewrite knows'):
                loader.patch_crypto(bad)
        for pattern, _count in loader.CRYPTO_PATCHES + loader.LIBC_PATCHES:
            for piece in loader._blank(pattern).split(b'\0'):
                self.assertTrue(piece == b'' or piece.startswith(b'/dev/'), piece)
        self.assertEqual(loader.expected(good, loader.HOST_RUN_CRYPTO, '/x'), patched)
        self.assertEqual(loader.expected(good, loader.CRYPTO, '/x'), patched)  # not an ELF: blanked only
        self.assertIsNone(loader.expected(good, 'usr/lib/x86_64-linux-gnu/libother.so.3', '/x'))

    @unittest.skipUnless(HOST_RUN_PY.is_file() and (REAL / loader.HOST_RUN_CRYPTO).is_file()
                         and (REAL / loader.CRYPTO).is_file(),
                         'no Debian tool root with both OpenSSL libraries (run sh tools/fetch-toolroot.sh)')
    def test_roots_openssl_libraries_have_no_machine_folders(self):
        # Both OpenSSL libraries of the root are sealed with their built-in configuration,
        # certificate, provider and engine folders blanked: the root's openssl reports them as
        # /dev names, host-run's python3.13 loads no provider without OPENSSL_MODULES and the
        # section's own legacy provider with it, and maps nothing of the machine's /usr/lib/ssl
        # or provider folder.
        sealed = loader.read_sealed(REAL)[1]
        for rel in loader.CRYPTOS:
            self.assertIn(rel, sealed)
            data = (REAL / rel).read_bytes()
            for pattern, _count in loader.CRYPTO_PATCHES:
                self.assertNotIn(pattern, data, rel)
        for item in ('-configdir', '-modulesdir'):
            info = subprocess.run(['/bin/sh', str(ROOT / 'tools/toolroot-bin/openssl'), 'info', item],
                                  env={'PATH': '/usr/bin:/bin', 'WL_TOOLROOT': str(REAL)},
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(info.returncode, 0, info.stderr)
            self.assertTrue(info.stdout.strip().startswith('/dev/null/'), (item, info.stdout))
        ask = ('import ctypes, ssl; c = ctypes.CDLL("libcrypto.so.3"); c.OSSL_PROVIDER_load.restype = ctypes.c_void_p; '
               'p = c.OSSL_PROVIDER_load(None, b"legacy"); '
               'maps = [l.split()[-1] for l in open("/proc/self/maps") if "/" in l]; '
               'print("legacy" if p else "none", ssl.get_default_verify_paths().openssl_cafile.startswith("/dev/null"), '
               'sorted({m for m in maps if m.startswith(("/usr/lib/ssl", "/usr/lib/x86_64-linux-gnu/ossl-modules", '
               '"/usr/lib/x86_64-linux-gnu/engines-3"))}), '
               'sorted({m.rsplit("/", 1)[-1] for m in maps if "/ossl-modules/" in m}))')
        modules = f'{REAL}/host-run/usr/lib/x86_64-linux-gnu/ossl-modules'
        for env, says in (({}, 'none True [] []\n'),
                          ({'OPENSSL_MODULES': modules}, "legacy True [] ['legacy.so']\n")):
            run = subprocess.run(host_run(HOST_RUN_PY, '-B', '-I', '-S', '-c', ask), env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual((run.returncode, run.stdout), (0, says), (env, run.stderr))

    @unittest.skipUnless(HOST_RUN_PY.is_file() and (REAL / loader.HOST_RUN_LOADER).is_file(),
                         'no Debian tool root with a [host-run] section (run sh tools/fetch-toolroot.sh)')
    def test_host_run_loader_and_locale_take_nothing_from_the_machine(self):
        # host-run's loader is sealed like [host-loader]'s (no /etc/ld.so.preload, no cache, no
        # default folders): a library it is asked for by name that the section does not carry is
        # not found, even when the machine has it; and with LANG=C.UTF-8 nothing of the machine's
        # locale data is mapped (the C library's locale folders are blanked): the C locale.
        sealed = loader.read_sealed(REAL)[1]
        self.assertIn(loader.HOST_RUN_LOADER, sealed)
        data = (REAL / loader.HOST_RUN_LOADER).read_bytes()
        for pattern, _count in loader.LOADER_PATCHES:
            self.assertNotIn(pattern, data)
        machine = Path('/usr/lib/x86_64-linux-gnu')
        names = sorted(p.name for p in machine.glob('lib*.so.*')
                       if p.is_file() and not (HOST_RUN_LIBS / p.name).exists())[:3] if machine.is_dir() else []
        ask = ('import ctypes, locale, sys\n'
               'for name in sys.argv[1:]:\n'
               '    try:\n'
               '        ctypes.CDLL(name); print("LOADED", name)\n'
               '    except OSError:\n'
               '        pass\n'
               'maps = [l.split()[-1] for l in open("/proc/self/maps") if "/" in l]\n'
               'print(locale.setlocale(locale.LC_CTYPE), sys.flags.utf8_mode, '
               'sorted({m for m in maps if not m.startswith(sys.executable.rsplit("/host-run/", 1)[0] + "/")}))')
        run = subprocess.run(host_run(HOST_RUN_PY, '-B', '-I', '-S', '-c', ask, *names), env={'LANG': 'C.UTF-8'},
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual((run.returncode, run.stdout), (0, 'C 1 []\n'), (names, run.stderr))
        # The time zone with TZ unset: the C library's /etc/localtime is blanked, so UTC (the
        # machine's own zone is not read); a TZ naming a zone is read as a rule, not a zone file.
        for env, says in (({}, '0 0\n'), ({'TZ': 'UTC0'}, '0 0\n'), ({'TZ': 'Asia/Kolkata'}, '0 0\n')):
            zone = subprocess.run(host_run(HOST_RUN_PY, '-B', '-I', '-S', '-c',
                                           'import time; t = time.localtime(0); print(t.tm_hour, t.tm_min)'),
                                  env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual((zone.returncode, zone.stdout), (0, says), (env, zone.stderr))

    def traced_outside(self, argv, env, work):
        """The paths a run of <argv> opened, checked or stat()ed outside the root and <work>, by
        host-run's strace (every process), with their result."""
        out = work / 'strace.out'
        run = subprocess.run(host_run(HOST_RUN_STRACE, '-f', '-qq', '-s', '300', '-o', out, '-e',
                                      'trace=open,openat,stat,lstat,newfstatat,statx,access,faccessat,faccessat2',
                                      *argv),
                             env=env, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        seen = set()
        for line in out.read_text(encoding='utf-8', errors='replace').splitlines():
            match = re.search(r'"(/[^"]*)"', line)
            if not match:
                continue
            path = match.group(1)
            if path.startswith((f'{REAL}/', f'{work}/', '/dev/', '/proc/', '/sys/')) or path in (str(REAL), str(work)):
                continue
            seen.add((path, 'ENOENT' if 'ENOENT' in line else 'ENOTDIR' if 'ENOTDIR' in line else 'ok'))
        return run, seen

    @unittest.skipUnless(REAL_GCC.is_file() and HOST_RUN_STRACE.is_file() and (REAL / 'usr/bin/mtools').is_file()
                         and (REAL / 'usr/sbin/e2fsck').is_file(),
                         'no Debian tool root with mtools, e2fsprogs and host-run strace (run sh tools/fetch-toolroot.sh)')
    def test_root_programs_read_no_machine_configuration(self):
        # The configuration names mtools, busybox and GnuTLS build in are blanked and sealed; with
        # the root programs' environment (tools/toolroot_select.py config_env: MTOOLSRC the root's
        # own mtools.conf, E2FSCK_CONFIG, BLKID_FILE, BLKID_CONF /dev/null) mformat, e2fsck,
        # busybox, the GCC driver (its specs file is the root's) and GnuTLS open or probe nothing
        # of the machine's configuration; without the variables (the controls) the machine's
        # names are reached, so the variables are what keeps them out.
        sealed = loader.read_sealed(REAL)[1]
        for rel, patterns in loader.PROGRAM_PATCHES.items():
            if (REAL / rel).is_file():
                self.assertIn(rel, sealed)
                data = (REAL / rel).read_bytes()
                for pattern, *_rest in patterns:
                    self.assertNotIn(pattern, data, rel)
        sys.path.insert(0, str(ROOT / 'tools'))
        try:
            import toolroot_select
            pinned = toolroot_select.config_env(REAL)
        finally:
            sys.path.remove(str(ROOT / 'tools'))
        self.assertEqual(pinned['MTOOLSRC'], str(REAL / 'etc/mtools.conf'))
        work = self.base / 'config'
        work.mkdir(exist_ok=True)
        home = self.base / 'config-home'  # beside the work folder, whose paths the trace leaves out
        home.mkdir(exist_ok=True)
        (home / '.mtoolsrc').write_text('this is no mtools configuration\n', encoding='ascii')
        bare = {'PATH': '/usr/bin:/bin', 'HOME': str(home), 'LC_ALL': 'C', 'TZ': 'UTC0'}
        mformat = [REAL / 'usr/bin/mformat', '-C', '-i', work / 'fat.img', '-f', '1440', '::']
        for image in work.glob('*.img'):
            image.unlink()
        gconv = {'GCONV_PATH': str(REAL / loader.LOADER_LIBS / 'gconv')}
        run, seen = self.traced_outside(mformat, {**bare, **pinned, **gconv}, work)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual({p for p, _r in seen if p.startswith('/etc/')}, set(), seen)
        # Of the home folder only the folder itself, whose read gives no content: its .mtoolsrc
        # (here not mtools syntax) is never opened, whatever the environment.
        self.assertEqual({p for p, _r in seen if p.startswith(str(home))}, {f'{home}/'}, seen)
        (work / 'fat.img').unlink()
        run, seen = self.traced_outside(mformat, {**bare, **gconv}, work)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual({p for p, _r in seen if p.startswith(('/etc/', f'{home}/.'))}, set(), seen)
        # e2fsck on an ext4 image of the root's mke2fs (the tree's pinned configuration).
        subprocess.run([REAL / 'usr/sbin/mke2fs', '-q', '-F', '-t', 'ext4', work / 'e.img', '4M'],
                       env={**bare, 'MKE2FS_CONFIG': str(ROOT / 'image/mke2fs.conf')}, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        e2fsck = [REAL / 'usr/sbin/e2fsck', '-fn', work / 'e.img']
        run, seen = self.traced_outside(e2fsck, {**bare, **pinned}, work)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual({p for p, _r in seen if p.startswith(('/etc/', '/run/'))}, set(), seen)
        run, seen = self.traced_outside(e2fsck, bare, work)
        self.assertTrue({p for p, _r in seen} & {'/etc/e2fsck.conf', '/etc/blkid.conf'}, seen)
        # busybox, the GCC driver and GnuTLS (host-run's, loaded by its python3.13): nothing of the
        # machine's configuration, whatever the environment.
        run, seen = self.traced_outside([REAL_BUSYBOX, 'true'], bare, work)
        self.assertEqual((run.returncode, {p for p, _r in seen if p.startswith('/etc/')}), (0, set()), seen)
        # The GCC driver: of the machine's GCC folders only the specs file it checks by a name built
        # into its code (listed; the compile wrappers refuse when it exists: toolroot-jail.py
        # MACHINE_GCC_SPECS), and nothing under /etc.
        run, seen = self.traced_outside([REAL_GCC, '-v', '-E', '-x', 'c', '/dev/null', '-o', work / 'null.i'], bare, work)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual({p for p, _r in seen if p.startswith(('/usr/lib/gcc', '/usr/libexec/gcc', '/etc/'))},
                         {'/usr/lib/gcc/x86_64-linux-gnu/specs'}, seen)
        gnutls = [HOST_RUN_LD, '--inhibit-cache', '--library-path', HOST_RUN_LIBS, '--argv0', HOST_RUN_PY, HOST_RUN_PY,
                  '-B', '-I', '-S', '-c', 'import ctypes; ctypes.CDLL("libgnutls.so.30").gnutls_global_init()']
        run, seen = self.traced_outside(gnutls, bare, work)
        self.assertEqual((run.returncode, {p for p, _r in seen if p.startswith('/etc/gnutls')}), (0, set()), (run.stderr, seen))

    @unittest.skipUnless(HOST_RUN_PY.is_file() and HOST_RUN_STRACE.is_file(),
                         'no Debian tool root with a [host-run] section (run sh tools/fetch-toolroot.sh)')
    def test_host_run_python_prefix_search_ends_inside_the_root(self):
        # Python 3.13 searches up from its executable's folder for lib/python313.zip: the root's
        # empty archive there (a "generated" row of host-run/MANIFEST) ends the search at the
        # section's prefix, so no folder above the root is probed; the prefix is the section's.
        landmark = REAL / 'host-run/usr/lib/python313.zip'
        self.assertEqual(landmark.read_bytes(), b'PK\x05\x06' + b'\0' * 18)
        rows = (REAL / 'host-run/MANIFEST').read_text(encoding='ascii').splitlines()
        self.assertIn(f'generated usr/lib/python313.zip empty-zip {hashlib.sha256(landmark.read_bytes()).hexdigest()}', rows)
        work = self.base / 'prefix'
        work.mkdir(exist_ok=True)
        argv = [HOST_RUN_LD, '--inhibit-cache', '--library-path', HOST_RUN_LIBS, '--argv0', HOST_RUN_PY, HOST_RUN_PY,
                '-B', '-I', '-S', '-c', 'import sys; print(sys.prefix, sys.path[0])']
        run, seen = self.traced_outside(argv, {'PATH': '/usr/bin:/bin'}, work)
        self.assertEqual((run.returncode, run.stdout), (0, f'{REAL}/host-run/usr {landmark}\n'), run.stderr)
        self.assertEqual({p for p, _r in seen if 'python3' in p}, set(), seen)

    @unittest.skipUnless(HOST_RUN_PY.is_file() and HOST_RUN_STRACE.is_file(),
                         'no Debian tool root with a [host-run] section (run sh tools/fetch-toolroot.sh)')
    def test_no_machine_nss_module_is_loaded(self):
        # A user name the machine's files do not know sends glibc's NSS on to the next sources of
        # the machine's /etc/nsswitch.conf (a machine's systemd, sss or ldap module): host-run's
        # sealed loader searches no machine folder, so no module of the machine is opened or mapped.
        work = self.base / 'nss'
        work.mkdir(exist_ok=True)
        ask = ('import pwd, grp\n'
               'for f, n in ((pwd.getpwnam, "way-no-such-user"), (grp.getgrnam, "way-no-such-group")):\n'
               '    try:\n'
               '        f(n)\n'
               '    except KeyError:\n'
               '        pass\n'
               'print(sorted({l.split()[-1] for l in open("/proc/self/maps") if "libnss" in l}))')
        argv = [HOST_RUN_LD, '--inhibit-cache', '--library-path', HOST_RUN_LIBS, '--argv0', HOST_RUN_PY, HOST_RUN_PY,
                '-B', '-I', '-S', '-c', ask]
        run, seen = self.traced_outside(argv, {'PATH': '/usr/bin:/bin'}, work)
        self.assertEqual((run.returncode, run.stdout), (0, '[]\n'), run.stderr)
        self.assertEqual({p for p, _r in seen if 'libnss' in p or p.startswith(('/lib', '/usr/lib'))}, set(), seen)

    # --- The jails allow EXECUTE beneath the root only (tools/toolroot-bin/toolroot-jail.py) ----

    @unittest.skipUnless(REAL_GCC.is_file() and (REAL / loader.SEALED).is_file() and HOST_RUN_PY.is_file(),
                         'no Debian tool root with a [host-loader] section (run sh tools/fetch-toolroot.sh)')
    def test_jails_run_the_roots_programs_without_the_machines_loader(self):
        work = self.base / 'jail-real'
        work.mkdir(exist_ok=True)
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(work), 'TMPDIR': str(work)}
        for argv, says in (
                (('--ar', REAL, REAL / 'usr/bin/x86_64-linux-gnu-ar', '--', '--version'), 'GNU ar'),
                (('--cc', 'cc', REAL, REAL_GCC, '0', '', REAL / 'usr/bin/x86_64-linux-gnu-readelf', '--', '--version'),
                 'x86_64-linux-gnu-gcc-14'),
                (('--cargo-meta', REAL, REAL / 'kernel-rust/usr/bin/cargo', work / 'cargo-home', '--', '--version'),
                 'cargo ')):
            result = subprocess.run(jail(*argv), env=env, cwd=work,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(result.returncode, 0, (argv[0], result.stderr))
            self.assertIn(says, result.stdout, argv[0])

    @unittest.skipUnless(REAL_GCC.is_file() and HOST_RUN_PY.is_file() and Path('/lib64/ld-linux-x86-64.so.2').exists(),
                         'no Debian tool root, or no machine loader to refuse (run sh tools/fetch-toolroot.sh)')
    def test_jails_refuse_a_program_on_the_machines_loader(self):
        # Past the wrappers' own check (the jail called directly): a program of the root naming the
        # machine's loader cannot start, as the kernel opens the loader for execution as well.
        prog = self.build_c('jailhello', '#include <stdio.h>\nint main(void) { puts("hello"); return 0; }\n')
        control = subprocess.run([str(prog)], env={}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual((control.returncode, control.stdout), (0, 'hello\n'), control.stderr)
        root = (self.base / 'jail-machine-loader')
        for rel in ('usr/bin/x86_64-linux-gnu-ar', 'usr/bin/x86_64-linux-gnu-gcc-14',
                    'usr/bin/x86_64-linux-gnu-readelf', 'kernel-rust/usr/bin/cargo'):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(prog, root / rel)
        (root / 'usr/lib' / MULTIARCH).mkdir(parents=True, exist_ok=True)
        root = root.resolve()
        work = self.base / 'jail-work'
        work.mkdir(exist_ok=True)
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(work), 'TMPDIR': str(work)}
        for argv in (('--ar', root, root / 'usr/bin/x86_64-linux-gnu-ar', '--', 't'),
                     ('--cc', 'cc', root, root / 'usr/bin/x86_64-linux-gnu-gcc-14', '0', '',
                      root / 'usr/bin/x86_64-linux-gnu-readelf', '--', '-c', 'x.c'),
                     ('--cargo-meta', root, root / 'kernel-rust/usr/bin/cargo', work / 'cargo-home', '--', '--version')):
            result = subprocess.run(jail(*argv), env=env, cwd=work,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual((result.returncode, result.stdout), (126, ''), (argv[0], result.stderr))
            self.assertIn("refused (a program of the tool root runs only on the root's own loader", result.stderr, argv[0])
            self.assertIn('Permission denied', result.stderr, argv[0])


if __name__ == '__main__':
    unittest.main(verbosity=2)
