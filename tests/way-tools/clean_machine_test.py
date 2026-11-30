#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases: the programs a clean Debian 13 machine does not have are the selected tool root's,
and a tool root without one fails closed with a line; none is taken from the machine's PATH.

The programs: mtools (tools/instance/mk-seed.sh, image/secureboot/disk.py also as the release
builder guest's step runs it, image/brand-check.py), dosfstools (mk-seed.sh,
tests/way-release/fixtures.py), the TPM emulator (tools/run-vm.sh, through
tools/toolroot-bin/swtpm), dconf and GLib's schema compiler (the brand suite's fixtures,
tests/way-brand/check_test.py) and binutils (tests/way-linkpolicy/cases.py,
tests/way-interface/common.sh, tests/way-hook/compare-off.py, tests/way-engine/run.sh's register
check, which must also stop when the disassembly fails), and dosfstools' fsck.fat (image/reproducible.py's
check of a rewritten EFI partition), strace (tests/way-ask/serve_test.py's client system call
witness), and file, which tools/mk-initramfs.sh no longer asks whether BusyBox is static (the
root's readelf decides, tools/toolroot-select.sh's toolroot_static_program).

Containment: a made-up tool root whose program, or whose library folder, is a link out of it must be
refused by both selection helpers (tools/toolroot-select.sh's toolroot_program and toolroot_library,
tools/toolroot_select.py's program and library) before anything outside runs.

Every case runs with a trap folder first on PATH. It holds each of those names; a trap takes the
same name from a later PATH entry that is not one of the machine's folders (tools/toolroot-bin,
which tools/toolroot-path.sh puts before them), as a clean machine would leave it; else it records
its name and exits 127, as the missing program would. A case passes only when its trap record is
empty. A second case of each runs on a made-up tool root that lacks the program: it must stop
with the fetcher's line, the trap record again empty.

  python3 tests/way-tools/clean_machine_test.py
Uses the selected tool root (WL_TOOLROOT, else local/toolroot-debian). No other WL_* variable of
the caller reaches a case (the programs here read WL_KERNEL_SRC, WL_KERNEL_OUT, WL_VM_* and more):
each case sets the ones it needs, and the hook comparison's cases name WL_KERNEL_SRC and
WL_KERNEL_OUT each time. Scratch below local/tmp, removed at the end. The last line is the verdict.
"""
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
TRAPPED = ('mcopy', 'mmd', 'mdir', 'mtype', 'mformat', 'mtools', 'mkfs.vfat', 'mkfs.fat', 'fsck.fat', 'swtpm', 'strace', 'dconf',
           'glib-compile-schemas',
           'readelf', 'nm', 'objcopy', 'objdump', 'file')
TRAP = r'''#!/bin/sh
# A program this machine is taken not to have.
name=${0##*/}
here=$(CDPATH= cd -P -- "${0%/*}" && pwd -P)
machine=:
for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    p=$(CDPATH= cd -P -- "$d" 2>/dev/null && pwd -P) && machine=$machine$p:
done
rest=$PATH: past=
while [ -n "$rest" ]; do
    d=${rest%%:*}
    rest=${rest#*:}
    [ -n "$d" ] || continue
    p=$(CDPATH= cd -P -- "$d" 2>/dev/null && pwd -P) || continue
    if [ -z "$past" ]; then
        [ "$p" != "$here" ] || past=1
        continue
    fi
    case "$machine" in *":$p:"*) continue ;; esac
    if [ -f "$d/$name" ] && [ -x "$d/$name" ]; then exec "$d/$name" "$@"; fi
done
printf '%s\n' "$name" >> @LOG@
echo "trap: $name is not on this machine" >&2
exit 127
'''
failures = []
count = 0


def check(label, good, detail=''):
    global count
    count += 1
    if not good:
        failures.append(label)
    print(f"clean-machine test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {str(detail)[-900:]}'),
          flush=True)


def caller_environment():
    """The caller's environment without its WL_* variables (WL_TOOLROOT, this test's input, aside)
    and the loader's: a gate's WL_KERNEL_SRC or WL_VM_SECONDS must not change a verdict here."""
    return {k: v for k, v in os.environ.items()
            if not (k.startswith('WL_') and k != 'WL_TOOLROOT')
            and k not in ('LD_LIBRARY_PATH', 'LD_PRELOAD', 'LD_AUDIT')}


def selected_root():
    out = subprocess.run(['sh', '-c', 'WL=$1; . "$WL/tools/toolroot-select.sh"; toolroot_select && '
                          'printf "%s\\n" "$WL_TOOLROOT_SELECTED"', 'select', str(ROOT)],
                         env=caller_environment(), capture_output=True, text=True)
    if out.returncode:
        raise SystemExit(f'clean-machine test: FAIL no tool root: {out.stderr.strip()}')
    return Path(out.stdout.strip())


def listed(manifest, package):
    try:
        return any(line.split()[:1] == [package] for line in manifest.read_text().splitlines())
    except OSError:
        return False


def main():
    root = selected_root()
    work = ROOT / 'local/tmp' / ('clean-machine-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    trap = work / 'trap'
    trap.mkdir()
    log = work / 'trap.log'
    for name in TRAPPED:
        (trap / name).write_text(TRAP.replace('@LOG@', str(log)))
        (trap / name).chmod(0o755)
    # A tool root without any of the programs: its MANIFEST and nothing else.
    bare = work / 'bare-root'
    bare.mkdir()
    (bare / 'MANIFEST').write_text('m4 1.4.19-8 amd64 ' + '0' * 64 + '\n')
    machine_path = '/usr/local/bin:/usr/bin:/bin'
    base = {k: v for k, v in caller_environment().items() if k != 'WL_TOOLROOT'}
    base.update(PATH=f'{trap}:{machine_path}', PYTHONDONTWRITEBYTECODE='1', TMPDIR=str(work))
    if os.environ.get('WL_TOOLROOT'):
        # The root this test was given, by its physical path (a relative one would mean another
        # folder below the staged copy).
        base['WL_TOOLROOT'] = str(root)
    lib = f'{root}/usr/lib/x86_64-linux-gnu'

    def run(argv, extra=None, cwd=None, timeout=300):
        log.write_text('')
        env = dict(base)
        for name, value in (extra or {}).items():
            # A value of None unsets the variable.
            if value is None:
                env.pop(name, None)
            else:
                env[name] = value
        try:
            done = subprocess.run([str(a) for a in argv], env=env, cwd=cwd, capture_output=True, text=True,
                                  timeout=timeout)
            code, text = done.returncode, done.stdout + done.stderr
        except subprocess.TimeoutExpired as error:
            code, text = 'timeout', f'{error.stdout or ""}{error.stderr or ""}'
        return code, text, log.read_text().split()

    def refused(code, text, hits, *words):
        return code not in (0, 'timeout') and not hits and all(word in text for word in words)

    def root_tool(path, *args):
        # With the root's character set modules (its mtools needs codepage 850).
        return subprocess.run([str(root / path), *map(str, args)],
                              env=dict(base, LD_LIBRARY_PATH=lib,
                                       GCONV_PATH=str(root / 'host-loader/usr/lib/x86_64-linux-gnu/gconv')),
                              capture_output=True, text=True)

    try:
        # 0. What a case starts with: none of the caller's WL_* variables (a gate's WL_KERNEL_SRC,
        # WL_KERNEL_OUT, WL_VM_*), WL_TOOLROOT only when the test was given one, as its physical path.
        code, text, hits = run([sys.executable, '-B', '-c',
                                'import os\nprint(sorted(k for k in os.environ if k.startswith("WL_")))'])
        check("a case starts with none of the caller's WL_* variables, WL_TOOLROOT aside",
              code == 0 and not hits and text.strip() == str(['WL_TOOLROOT'] if 'WL_TOOLROOT' in base else []),
              f'status {code}, trapped {hits}: {text}')
        # 1a. The instance seed (tools/instance/mk-seed.sh) in a staged copy of the checkout's tools,
        # its local/toolroot-debian the selected tool root.
        stage = work / 'stage'
        (stage / 'tools').mkdir(parents=True)
        shutil.copytree(ROOT / 'tools/instance', stage / 'tools/instance', symlinks=True)
        shutil.copytree(ROOT / 'tools/toolroot-bin', stage / 'tools/toolroot-bin', symlinks=True)
        for name in ('toolroot-select.sh', 'toolroot-path.sh', 'toolroot-run.sh'):
            shutil.copy2(ROOT / 'tools' / name, stage / 'tools' / name)
        (stage / 'local').mkdir()
        (stage / 'local/toolroot-debian').symlink_to(root)
        seed = stage / 'local/build/instance-debian/seed.img'
        code, text, hits = run(['sh', stage / 'tools/instance/mk-seed.sh'], {'WL_INSTANCE_DIST': 'debian'})
        listing = root_tool('usr/bin/mdir', '-b', '-i', seed, '::way') if seed.is_file() else None
        guest = sorted(p.name for p in (ROOT / 'tools/instance/guest').iterdir() if p.is_file())
        check("mk-seed.sh makes the seed with the tool root's mtools, none from PATH",
              code == 0 and not hits and listing is not None and listing.returncode == 0 and
              all(f'::/way/{name}' in listing.stdout for name in guest),
              f'status {code}, trapped {hits}: {text}')
        seed.unlink(missing_ok=True)
        code, text, hits = run(['sh', stage / 'tools/instance/mk-seed.sh'],
                               {'WL_INSTANCE_DIST': 'debian', 'WL_TOOLROOT': str(bare)})
        check('mk-seed.sh refuses a tool root without dosfstools, before the seed',
              refused(code, text, hits, 'has no mkfs.vfat (dosfstools)', 'fetch-toolroot') and not seed.exists(),
              f'status {code}, trapped {hits}: {text}')
        # A root with dosfstools and no mtools.
        fat_only = work / 'fat-only-root'
        (fat_only / 'usr/sbin').mkdir(parents=True)
        # A stand-in (a script: a copy of the root's mkfs.fat would still name the root's own
        # loader, and a moved root's program is refused before the mtools are looked for).
        (fat_only / 'usr/sbin/mkfs.vfat').write_text('#!/bin/sh\nexit 0\n')
        (fat_only / 'usr/sbin/mkfs.vfat').chmod(0o755)
        code, text, hits = run(['sh', stage / 'tools/instance/mk-seed.sh'],
                               {'WL_INSTANCE_DIST': 'debian', 'WL_TOOLROOT': str(fat_only)})
        check('mk-seed.sh refuses a tool root without mtools, before the seed',
              refused(code, text, hits, 'has no mcopy (mtools)', 'fetch-toolroot') and not seed.exists(),
              f'status {code}, trapped {hits}: {text}')

        # 1b. The ESP of a raw disk (image/secureboot/disk.py): a GPT whose one partition is a FAT
        # file system made with the tool root's mkfs.fat.
        fat = work / 'esp.fat'
        made = root_tool('usr/sbin/mkfs.fat', '-C', fat, 8192)
        raw = work / 'disk.raw'
        first, sectors = 2048, 8192 * 2
        header = bytearray(512)
        header[:8] = b'EFI PART'
        struct.pack_into('<QII', header, 72, 2, 128, 128)
        entry = bytearray(128)
        entry[:16] = uuid.UUID('c12a7328-f81f-11d2-ba4b-00a0c93ec93b').bytes_le
        struct.pack_into('<QQ', entry, 32, first, first + sectors - 1)
        with raw.open('wb') as file:
            file.write(bytes(512) + header + entry + bytes(first * 512 - 1024 - 128))
            file.write(fat.read_bytes())
            file.write(bytes(34 * 512))
        source = work / 'in.txt'
        source.write_text('way\n')
        back = work / 'out.txt'
        script = ('import sys; sys.path.insert(0, sys.argv[1]); from disk import copy_in, copy_out\n'
                  'copy_in(sys.argv[2], sys.argv[3], "/IN.TXT"); copy_out(sys.argv[2], "/IN.TXT", sys.argv[4])\n')
        argv = [sys.executable, '-B', '-c', script, ROOT / 'image/secureboot', raw, source, back]
        code, text, hits = run(argv)
        check("disk.py writes and reads the ESP with the tool root's mcopy, none from PATH",
              made.returncode == 0 and code == 0 and not hits and back.is_file() and back.read_text() == 'way\n',
              f'mkfs.fat {made.returncode} {made.stderr}; status {code}, trapped {hits}: {text}')
        code, text, hits = run(argv, {'WL_TOOLROOT': str(bare)})
        check('disk.py refuses a tool root without mtools', refused(code, text, hits, 'has no mcopy (mtools)', 'fetch-toolroot'),
              f'status {code}, trapped {hits}: {text}')

        # 1c. The release builder guest's re-signing (tools/release/guest-release.sh): resign-image.py
        # with that step's own assignments, in a copy of the tree as the guest has it (tracked files
        # only, no local/): its ESP copies take the guest's own system (/) as the tool root.
        line = [text_line for text_line in (ROOT / 'tools/release/guest-release.sh').read_text().splitlines()
                if 'python3 tools/release/resign-image.py' in text_line]
        assigned = dict(re.findall(r'\b([A-Z][A-Z0-9_]*)=([^\s$][^\s]*)', line[0].split('python3', 1)[0])) if line else {}
        tree = work / 'guest-tree'
        (tree / 'image').mkdir(parents=True)
        shutil.copytree(ROOT / 'tools', tree / 'tools', symlinks=True)
        shutil.copytree(ROOT / 'image/secureboot', tree / 'image/secureboot', symlinks=True)
        script = ('import sys; sys.path.insert(0, "image/secureboot"); import disk\n'
                  'try:\n    print("program", disk.mcopy())\nexcept ValueError as error:\n    print("refused", error)\n')
        code, text, hits = run([sys.executable, '-B', '-c', script], assigned, cwd=tree)
        check("the release guest's re-signing takes the guest's own system as its tool root",
              len(line) == 1 and assigned.get('WL_TOOLROOT') == '/' and code == 0 and not hits and
              (text.startswith('program /usr/bin/mcopy') or text.startswith('refused the selected tool root / ')),
              f'line {line}, assigned {assigned}, status {code}, trapped {hits}: {text}')

        # 1d. The brand check's EFI partition reader (image/brand-check.py's run_tool, as esp_paths and
        # esp_file call it), on the ESP of 1b.
        offset = first * 512
        script = ('import importlib.util, os, sys\n'
                  'spec = importlib.util.spec_from_file_location("bc", sys.argv[1])\n'
                  'bc = importlib.util.module_from_spec(spec); spec.loader.exec_module(bc)\n'
                  'env = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}\n'
                  'try:\n'
                  '    listing = bc.run_tool(["mdir", "-i", sys.argv[2], "-/", "-b", "::/"], writes=0, cwd=sys.argv[3], env=env)\n'
                  '    data = bc.run_tool(["mtype", "-i", sys.argv[2], "::/IN.TXT"], writes=0, cwd=sys.argv[3], env=env)\n'
                  '    print("read", listing.decode().split(), repr(data))\n'
                  'except bc.Refused as error:\n'
                  '    print("refused", error)\n')
        argv = [sys.executable, '-B', '-c', script, ROOT / 'image/brand-check.py', f'{raw}@@{offset}', work]
        code, text, hits = run(argv)
        check("the brand check reads the EFI partition with the tool root's mdir and mtype, none from PATH",
              code == 0 and not hits and "::/IN.TXT" in text and "'way\\n'" in text, f'status {code}, trapped {hits}: {text}')
        code, text, hits = run(argv, {'WL_TOOLROOT': str(bare)})
        check('the brand check refuses a tool root without mtools',
              code == 0 and not hits and text.strip() == 'refused mdir is not in the selected tool root',
              f'status {code}, trapped {hits}: {text}')

        # 1e. The release fixtures' FAT file systems (tests/way-release/fixtures.py's fat_image, with no
        # member: its mkfs.vfat alone).
        script = ('import sys; sys.path.insert(0, sys.argv[1]); import fixtures\n'
                  'made = fixtures.fat_image(sys.argv[2], {}, size=34 * 1024 * 1024)\n'
                  'print("made", made.read_bytes()[82:90])\n')
        argv = [sys.executable, '-B', '-c', script, ROOT / 'tests/way-release', work / 'fixture.fat']
        code, text, hits = run(argv)
        check("the release fixtures make FAT file systems with the tool root's mkfs.vfat, none from PATH",
              code == 0 and not hits and "made b'FAT32   '" in text, f'status {code}, trapped {hits}: {text}')
        code, text, hits = run(argv, {'WL_TOOLROOT': str(bare)})
        check('the release fixtures refuse a tool root without dosfstools',
              refused(code, text, hits, 'has no mkfs.vfat (dosfstools)', 'fetch-toolroot'),
              f'status {code}, trapped {hits}: {text}')

        # 2. The TPM emulator of a WL_VM_TPM=1 run: run-vm.sh's own swtpm line, with its PATH
        # selection (tools/toolroot-path.sh), started in scratch; the socket must come up from the
        # tool root's emulator. Relative paths keep the socket's name short.
        line = [text_line.strip() for text_line in (ROOT / 'tools/run-vm.sh').read_text().splitlines()
                if text_line.strip().startswith('swtpm socket ') and text_line.strip().endswith('&')]
        tpm_case = work / 'tpm'
        tpm_case.mkdir()
        script = ('WL=$1; . "$WL/tools/toolroot-path.sh"; run=r; mkdir -p "$run/tpm"\n' + (line[0] if line else 'false &') + '\n'
                  'pid=$!; n=0\n'
                  'until [ -S r/tpm/sock ] || [ $n -ge 100 ] || ! kill -0 $pid 2>/dev/null; do sleep 0.1; n=$((n + 1)); done\n'
                  'if [ -S r/tpm/sock ]; then readlink /proc/$pid/exe; else echo "no TPM socket"; fi\n'
                  'kill $pid 2>/dev/null; wait $pid 2>/dev/null; exit 0\n')
        code, text, hits = run(['sh', '-c', script, 'run-vm-tpm', ROOT], cwd=tpm_case, timeout=60)
        check("run-vm.sh's swtpm is the tool root's (its own Debian loader), none from PATH",
              len(line) == 1 and code == 0 and not hits and
              text.strip().splitlines()[:1] == [f'{root}/host-run/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'],
              f'lines {line}, status {code}, trapped {hits}: {text}')
        code, text, hits = run(['sh', '-c', 'WL=$1; . "$WL/tools/toolroot-path.sh"; exec swtpm --version', 'x', ROOT],
                               {'WL_TOOLROOT': str(bare)})
        check('the name swtpm refuses a tool root without the emulator',
              refused(code, text, hits, 'lists no swtpm', 'host-run/MANIFEST', 'fetch-toolroot'),
              f'status {code}, trapped {hits}: {text}')

        # 3. The brand suite's compiled settings (tests/way-brand/check_test.py's own functions).
        script = ('import importlib.util, sys\n'
                  'spec = importlib.util.spec_from_file_location("check_test", sys.argv[1])\n'
                  'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                  'from pathlib import Path\n'
                  'import tempfile\n'
                  'here = Path(tempfile.mkdtemp(dir=sys.argv[2]))\n'
                  'files, links = m.debian_root()\n'
                  'out = m.compile_settings(here / "settings", files, links)\n'
                  'one = m.dconf_db("[org/gnome/desktop/interface]\\nclock-format=\'24h\'\\n", here)\n'
                  'blobs = [v for k, v in out.items() if k.endswith("gschemas.compiled") or k.startswith("etc/dconf/db/")]\n'
                  'assert len(blobs) >= 2 and all(b[:8] == b"GVariant" for b in blobs + [one]), sorted(out)\n'
                  'print("compiled", len(blobs) + 1)\n')
        argv = [sys.executable, '-B', '-c', script, ROOT / 'tests/way-brand/check_test.py', work]
        code, text, hits = run(argv)
        if listed(root / 'host-run/MANIFEST', 'dconf-cli'):
            check("the brand fixtures' settings are compiled by the tool root's dconf and glib-compile-schemas, none from PATH",
                  code == 0 and not hits and 'compiled' in text, f'status {code}, trapped {hits}: {text}')
        else:
            # The selected root predates dconf-cli in its [host-run] section: the same run must stop
            # at dconf with the fetcher's line, after the root's glib-compile-schemas ran.
            check('the brand fixtures stop at dconf on a tool root without dconf-cli (no machine dconf taken)',
                  refused(code, text, hits, 'lists no dconf-cli in host-run/MANIFEST', 'fetch-toolroot'),
                  f'status {code}, trapped {hits}: {text}')
            print(f'clean-machine test: note: {root} lists no dconf-cli (run sh tools/fetch-toolroot.sh); '
                  'the compiled-settings case ran as a refusal', flush=True)
        code, text, hits = run(argv, {'WL_TOOLROOT': str(bare)})
        check("the brand fixtures refuse a tool root without GLib's tools",
              refused(code, text, hits, 'lists no', 'host-run/MANIFEST', 'fetch-toolroot'),
              f'status {code}, trapped {hits}: {text}')

        # 4a. The link policy cases' start-file check (tests/way-linkpolicy/cases.py, at its import),
        # with the tool root's cc (tools/toolroot-bin, as tools/toolroot-path.sh puts it).
        script = ('import importlib.util, sys\n'
                  'spec = importlib.util.spec_from_file_location("cases", sys.argv[1])\n'
                  'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                  'print("marked", m.START_FILES_MARKED)\n')
        argv = [sys.executable, '-B', '-c', script, ROOT / 'tests/way-linkpolicy/cases.py']
        selected = {'PATH': f'{trap}:{ROOT}/tools/toolroot-bin:{machine_path}'}
        code, text, hits = run(argv, selected)
        notes = root_tool('usr/bin/x86_64-linux-gnu-readelf', '-n', f'{lib}/Scrt1.o')
        expected = notes.returncode == 0 and 'x86 feature: IBT, SHSTK' in notes.stdout
        check("the link policy cases read the start files with the tool root's readelf, none from PATH",
              code == 0 and not hits and f'marked {expected}' in text, f'status {code}, trapped {hits}: {text}')
        code, text, hits = run(argv, dict(selected, WL_TOOLROOT=str(bare)))
        check('the link policy cases refuse a tool root without readelf',
              refused(code, text, hits, 'has no readelf', 'fetch-toolroot'), f'status {code}, trapped {hits}: {text}')

        # 4b. The interface suite's symbol check (tests/way-interface/common.sh): the C library's
        # start object as a project object, its init object as each client.
        out = work / 'iface'
        out.mkdir()
        for name in ('gate_client', 'broker_client', 'consent_client'):
            shutil.copyfile(f'{lib}/crti.o', out / name)
        script = 'WL=$1 S=$2; . "$WL/tests/way-interface/common.sh"; iface_no_project_symbols "$2" "$3"'
        argv = ['sh', '-c', script, 'iface', ROOT, out, f'{lib}/crt1.o']
        code, text, hits = run(argv)
        syms = (out / 'project.syms').read_text().split() if (out / 'project.syms').is_file() else []
        check("the interface suite reads symbols with the tool root's nm, none from PATH",
              code == 0 and not hits and '_start' in syms, f'status {code}, symbols {syms}, trapped {hits}: {text}')
        code, text, hits = run(argv, {'WL_TOOLROOT': str(bare)})
        check('the interface suite refuses a tool root without nm',
              refused(code, text, hits, 'no nm of the selected tool root', 'has no nm', 'fetch-toolroot'),
              f'status {code}, trapped {hits}: {text}')

        # 4c. The hook's compiled-off comparison (tests/way-hook/compare-off.py): its readers of a
        # symbol, a section and the relocations, on the C library's start object.
        kernel_out = work / 'kernel-out'
        kernel_out.mkdir()

        def trees(source=None, out=kernel_out):
            """The hook comparison's two trees, named by each of its cases (None: unset), whatever
            the caller's environment holds."""
            return {'WL_KERNEL_SRC': None if source is None else str(source),
                    'WL_KERNEL_OUT': None if out is None else str(out)}
        script = ('import importlib.util, sys\n'
                  'from pathlib import Path\n'
                  'spec = importlib.util.spec_from_file_location("compare_off", sys.argv[1])\n'
                  'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                  'obj, temp = Path(sys.argv[2]), Path(sys.argv[3])\n'
                  'section, start, size = m.symbol(obj, "_start")\n'
                  'code = m.section(obj, section, temp)[start:start + size]\n'
                  'rows = m.relocations(obj, section, start, size, temp)\n'
                  'assert section == ".text" and len(code) == size > 0 and rows, (section, size, rows)\n'
                  'print("read", size, len(rows))\n')
        argv = [sys.executable, '-B', '-c', script, ROOT / 'tests/way-hook/compare-off.py', f'{lib}/crt1.o', work]
        code, text, hits = run(argv, trees())
        check("the hook comparison reads objects with the tool root's objdump and objcopy, none from PATH",
              code == 0 and not hits and 'read' in text, f'status {code}, trapped {hits}: {text}')
        code, text, hits = run(argv, {**trees(), 'WL_TOOLROOT': str(bare)})
        check('the hook comparison refuses a tool root without objdump',
              refused(code, text, hits, 'has no objdump', 'fetch-toolroot'), f'status {code}, trapped {hits}: {text}')

        # 4d. The engine's register check (tests/way-engine/run.sh, before its payload is built): in a
        # staged copy whose payload builder is a stub that says it was reached, on made-up modules
        # assembled here with the tool root's assembler.
        engine = work / 'engine'
        (engine / 'tests').mkdir(parents=True)
        shutil.copytree(ROOT / 'tools', engine / 'tools', symlinks=True)
        shutil.copytree(ROOT / 'tests/way-engine', engine / 'tests/way-engine', symlinks=True)
        (engine / 'tests/way-engine/build.sh').write_text('echo "stub: the payload build was reached" >&2\nexit 3\n')
        (engine / 'local').mkdir()
        (engine / 'local/toolroot-debian').symlink_to(root)
        engine_out = work / 'engine-out'
        (engine_out / 'arch/x86/boot').mkdir(parents=True)
        (engine_out / 'arch/x86/boot/bzImage').write_bytes(b'')
        (engine_out / 'drivers/way/engine').mkdir(parents=True)
        module = engine_out / 'drivers/way/engine/way_engine.ko'

        def guest_shaped():
            """The made-up output shaped as a guest build booted from the pinned image's own kernel
            (its manifest of every file, its fragment list, its record with that boot-kernel line),
            as tests/way-tools/run.sh shapes its stand-in kernel: the runners take no other."""
            files = sorted(str(path.relative_to(engine_out)) for path in engine_out.rglob('*')
                           if path.is_file() and not path.name.startswith('.way-'))
            manifest = ''.join(f'{hashlib.sha256((engine_out / name).read_bytes()).hexdigest()}  {name}\n'
                               for name in files)
            (engine_out / '.way-guest-manifest').write_text(manifest)
            (engine_out / '.way-fragments').write_text('')
            pins = subprocess.run(['sh', '-c', '. "$1"; printf "%s %s %s %s" "$WL_INSTANCE_SHA256" '
                                   '"$WL_INSTANCE_KERNEL_RELEASE" "$WL_INSTANCE_KERNEL_SHA256" "$WL_INSTANCE_INITRD_SHA256"',
                                   'pins', ROOT / 'tools/instance/debian/image.env'],
                                  env=base, capture_output=True, text=True, check=True).stdout.split()
            (engine_out / '.way-guest-built').write_text(
                'boot-kernel debian-image image={} release={} bzImage={} initrd={}\n'.format(*pins) +
                f'manifest {hashlib.sha256(manifest.encode()).hexdigest()}\n')
            return len(pins) == 4

        def assembled(source):
            (work / 'module.s').write_text(source)
            done = root_tool('usr/bin/x86_64-linux-gnu-as', '-o', module, work / 'module.s')
            return done.returncode == 0 and guest_shaped()

        argv = ['sh', engine / 'tests/way-engine/run.sh']
        cases = (
            ("the engine check finds a vector register with the tool root's objdump, none from PATH",
             '.text\n.globl f\nf:\n movaps %xmm0, %xmm1\n ret\n', None, 1, 'uses a floating-point or vector register'),
            ("the engine check passes an integer-only module with the tool root's objdump",
             '.text\n.globl f\nf:\n nop\n ret\n', None, 3, 'uses no floating-point or vector register'),
            ('the engine check stops when the disassembly fails (not an object), not judging it',
             None, None, 2, 'could not be disassembled'),
            ('the engine check refuses a tool root without objdump',
             '.text\n.globl f\nf:\n nop\n ret\n', str(bare), 2, 'has no objdump'),
        )
        for label, source, other_root, want, says in cases:
            ready = assembled(source) if source else (module.write_bytes(b'not an object\n' * 64), guest_shaped())[1]
            extra = {'WL_KERNEL_OUT': str(engine_out), **({'WL_TOOLROOT': other_root} if other_root else {})}
            code, text, hits = run(argv, extra)
            reached = 'stub: the payload build was reached' in text
            check(label, ready and code == want and not hits and says in text and reached == (want == 3),
                  f'status {code}, trapped {hits}: {text}')

        # 4e. The hook comparison's copy staged alone (as the builder guest gets it, no tools/ beside
        # it), run here by this non-root user: refused before anything beside it is read, and never
        # the machine's binutils. A fake tools/builder_guest.py beside it records that it ran and says
        # yes; it must not run. Each rule of the lone copy's gate is also reached on its own, with
        # this user standing in for root (lone_refusal's owner and euid, as its host tests give them).
        ran_guest = work / 'fake-guest-ran'
        fake_guest = (f'import pathlib\npathlib.Path({str(ran_guest)!r}).write_text("ran")\n'
                      'def inside(*args, **kwargs):\n    return True\n')
        targeted = ('import importlib.util, os, sys\n'
                    'spec = importlib.util.spec_from_file_location("compare_off", sys.argv[1])\n'
                    'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                    'print("reason", m.lone_refusal(os.path.dirname(sys.argv[1]), euid=0, owner=os.getuid()))\n')

        def lone_folder(name, guest_link=None, hard_link=False, folder_mode=0o755):
            folder = work / 'lone' / name
            folder.mkdir(parents=True)
            if hard_link:
                os.link(ROOT / 'tests/way-hook/compare-off.py', folder / 'compare-off.py')
            else:
                shutil.copyfile(ROOT / 'tests/way-hook/compare-off.py', folder / 'compare-off.py')
                (folder / 'compare-off.py').chmod(0o644)
            if guest_link:
                (folder / 'builder_guest.py').symlink_to(guest_link)
            else:
                (folder / 'builder_guest.py').write_text(fake_guest)
                (folder / 'builder_guest.py').chmod(0o644)
            folder.chmod(folder_mode)
            return folder

        fake_only = lone_folder('fake')
        for label, folder, says in (
                ('a fake tools/builder_guest.py beside it, as a non-root user', fake_only, None),
                ('a symlinked tools/builder_guest.py', lone_folder('symlink', guest_link=fake_only / 'builder_guest.py'),
                 'is not a regular file'),
                ("a hard link to the checkout's compare-off.py", lone_folder('hardlink', hard_link=True), 'links, not one'),
                ('a folder writable by its group', lone_folder('group-writable', folder_mode=0o775),
                 'writable by its group or others')):
            ran_guest.unlink(missing_ok=True)
            argv = [sys.executable, '-B', '-c', script, folder / 'compare-off.py', f'{lib}/crt1.o', work]
            code, text, hits = run(argv, trees())
            whole = (code not in (0, 'timeout') and not hits and not ran_guest.exists() and
                     'runs only as the builder guest' in text and 'this process is not root' in text)
            rule = ''
            if says:
                rcode, rule, rhits = run([sys.executable, '-B', '-c', targeted, folder / 'compare-off.py'],
                                         trees(out=None))
                whole = whole and rcode == 0 and not rhits and says in rule and not ran_guest.exists()
            check(f"the hook comparison's lone copy is refused with {label}, its builder_guest.py never run",
                  whole, f'status {code}, guest ran: {ran_guest.exists()}, trapped {hits}: {text}; rule: {rule}')
        (work / 'lone/hardlink/compare-off.py').unlink()
        # The loader of the gate (what the guest runs once the gate lets it on), with this user standing
        # in for root: it reads builder_guest.py from its descriptor and runs it, and refuses a link
        # (O_NOFOLLOW) before reading anything.
        loader = ('import importlib.util, os, sys\n'
                  'spec = importlib.util.spec_from_file_location("compare_off", sys.argv[1])\n'
                  'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                  'for folder in sys.argv[2:]:\n'
                  '    try:\n        print("loaded", m.builder_guest(folder, owner=os.getuid()).inside())\n'
                  '    except OSError as error:\n        print("refused", error.strerror)\n')
        ran_guest.unlink(missing_ok=True)
        code, text, hits = run([sys.executable, '-B', '-c', loader, fake_only / 'compare-off.py', fake_only,
                                work / 'lone/symlink'], trees(out=None))
        check("the lone copy's loader runs builder_guest.py from its descriptor and refuses a link to it",
              code == 0 and not hits and text.split('\n')[:2] == ['loaded True', 'refused Too many levels of symbolic links']
              and ran_guest.exists(), f'status {code}, trapped {hits}: {text}')
        # The payload's shape, emulated in scratch: a lone copy two folders deep (way/payload/), no
        # tools/ above it, so its ROOT is a folder and not None. Run whole with --tree and no tree
        # given, it is refused (here by the gate) with its line; with the gate stood in (lone_copy
        # taken as passed, what the guest's run reaches) and only WL_KERNEL_OUT given, it must refuse
        # to derive the kernel tree from where it lies (ROOT/linux).
        shaped = work / 'payload-shaped/way/payload'
        shaped.mkdir(parents=True)
        shutil.copyfile(ROOT / 'tests/way-hook/compare-off.py', shaped / 'compare-off.py')
        (shaped / 'builder_guest.py').write_text(fake_guest)
        ran_guest.unlink(missing_ok=True)
        whole_tree = ('import runpy, sys\nsys.argv = [sys.argv[1], "--tree"]\n'
                      'try:\n    runpy.run_path(sys.argv[0], run_name="__main__")\n'
                      'except SystemExit as error:\n    print("refused", error)\n')
        code, text, hits = run([sys.executable, '-B', '-c', whole_tree, shaped / 'compare-off.py'], trees(out=None))
        check("a payload-shaped lone copy (way/payload/, no tools/) run with --tree and no tree is refused with its line",
              code == 0 and not hits and text.startswith('refused compare-off:') and 'Traceback' not in text
              and not ran_guest.exists(), f'status {code}, trapped {hits}: {text}')
        stood_in = ('import importlib.util, sys\n'
                    'spec = importlib.util.spec_from_file_location("compare_off", sys.argv[1])\n'
                    'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                    'm.lone_copy = lambda: True\nsys.argv = [sys.argv[1], "--tree"]\n'
                    'try:\n    m.main()\nexcept SystemExit as error:\n    print("refused", error)\n')
        code, text, hits = run([sys.executable, '-B', '-c', stood_in, shaped / 'compare-off.py'], trees())
        check("the payload-shaped lone copy, its gate stood in, takes no kernel tree from where it lies",
              code == 0 and not hits and text.startswith('refused compare-off:') and 'WL_KERNEL_SRC' in text
              and 'Traceback' not in text, f'status {code}, trapped {hits}: {text}')
        # A path to a lone copy through a link and a ".." after it (which a lexical join drops), and a
        # uid map of a user namespace: each refused by its own rule.
        (work / 'dot-a/sub').mkdir(parents=True)
        shutil.copyfile(ROOT / 'tests/way-hook/compare-off.py', work / 'dot-a/compare-off.py')
        (work / 'dot-b').mkdir()
        (work / 'dot-b/link').symlink_to(work / 'dot-a/sub')
        dotted = ('import importlib.util, os, sys\n'
                  'spec = importlib.util.spec_from_file_location("compare_off", sys.argv[1])\n'
                  'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                  'print("folder", m.copy_folder(sys.argv[1]))\n'
                  'print("map", m.lone_refusal(sys.argv[2], euid=0, owner=os.getuid(), uid_map="0 1000 1"))\n')
        code, text, hits = run([sys.executable, '-B', '-c', dotted, f'{work}/dot-b/link/../compare-off.py', fake_only],
                               trees(out=None))
        check("a lone copy reached through a link and a '..', and a user namespace's uid map, are refused",
              code == 0 and not hits and 'is reached through a link' in text and 'not in the initial user namespace' in text,
              f'status {code}, trapped {hits}: {text}')
        # The shared test itself, when this tree has it: pointed at a made-up proc tree whose cmdline
        # holds the payload's token, as this non-root user, it says no (the real /proc cannot be
        # replaced without a mount namespace; its private _inside_tree() runs the same readers and rules
        # over a tree, as its host tests give it, while the public inside() takes no argument).
        shared_guest = ROOT / 'tools/builder_guest.py'
        if shared_guest.is_file():
            fake_proc = work / 'fake-proc'
            (fake_proc / 'self').mkdir(parents=True)
            (fake_proc / 'cmdline').write_text('console=ttyS0 way.payload=7140\n')
            (fake_proc / 'self/mounts').write_text('/dev/vda1 / ext4 rw 0 0\n/dev/vdb /way/payload ext4 ro 0 0\n')
            asked = ('import importlib.util, sys\n'
                     'spec = importlib.util.spec_from_file_location("builder_guest", sys.argv[1])\n'
                     'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                     'print("inside", m._inside_tree(sys.argv[2])[0])\n')
            code, text, hits = run([sys.executable, '-B', '-c', asked, shared_guest, fake_proc])
            check("the shared builder-guest test says no under a made-up /proc whose cmdline holds the token, "
                  "as a non-root user", code == 0 and not hits and text.strip() == 'inside False',
                  f'status {code}, trapped {hits}: {text}')
        else:
            print('clean-machine test: note: this tree has no tools/builder_guest.py (the shared builder-guest test); '
                  'the made-up /proc case needs the file', flush=True)
        # A copy too shallow to lie in a checkout (its path one folder below /), read without writing there.
        shallow = ('import sys\n'
                   'g = {"__file__": "/compare-off.py", "__name__": "compare_off_shallow"}\n'
                   'exec(compile(open(sys.argv[1]).read(), "/compare-off.py", "exec"), g)\n'
                   'try:\n    g["binutil"]("objdump")\nexcept SystemExit as error:\n    print("refused", error)\n')
        code, text, hits = run([sys.executable, '-B', '-c', shallow, ROOT / 'tests/way-hook/compare-off.py'],
                               trees(out=None))
        check("a copy of the hook comparison directly below / is refused with its line, no IndexError",
              code == 0 and not hits and text.startswith('refused compare-off:') and 'Traceback' not in text,
              f'status {code}, trapped {hits}: {text}')
        # The same copy run with --tree (the guest's mode), WL_KERNEL_SRC given: refused with its line.
        shallow_tree = ('import sys\n'
                        'source = open(sys.argv[1]).read()\n'
                        'sys.argv = ["compare-off.py", "--tree"]\n'
                        'g = {"__file__": "/compare-off.py", "__name__": "__main__"}\n'
                        'try:\n    exec(compile(source, "/compare-off.py", "exec"), g)\n'
                        'except SystemExit as error:\n    print("refused", error)\n')
        code, text, hits = run([sys.executable, '-B', '-c', shallow_tree, ROOT / 'tests/way-hook/compare-off.py'],
                               trees(work, work))
        check("a copy directly below / run with --tree is refused with its line, no TypeError",
              code == 0 and not hits and text.startswith('refused compare-off:') and 'Traceback' not in text,
              f'status {code}, trapped {hits}: {text}')
        # The staging: tools/build-kernel-guest.sh installs compare-off.py and tools/builder_guest.py
        # 0644 with one link (run-instance.sh then packs them owned by root, go-w), each checked byte for
        # byte against this tree's file, and both are a guest build's stamp inputs.
        staging = (ROOT / 'tools/build-kernel-guest.sh').read_text()
        stamp = (ROOT / 'tools/kernel-variant.sh').read_text()
        check('the builder guest gets compare-off.py and tools/builder_guest.py at 0644, one link, byte for byte, '
              'stamp inputs',
              'install -m 644 "$WL/tests/way-hook/compare-off.py" "$payload/compare-off.py"' in staging and
              'install -m 644 "$WL/tools/builder_guest.py" "$payload/builder_guest.py"' in staging and
              'cmp -s "$source" "$payload/$file"' in staging and '= "644 1" ] || fail' in staging and
              'tests/way-hook/compare-off.py tools/builder_guest.py' in stamp)

        # 5. The EFI partition check of a rewritten disk (image/reproducible.py check_rewritten_filesystems,
        # its fsck.fat), on the ESP of 1b.
        esp_part = work / 'esp.part'
        with raw.open('rb') as stream:
            stream.seek(first * 512)
            esp_part.write_bytes(stream.read(sectors * 512))
        script = ('import importlib.util, sys\n'
                  'from pathlib import Path\n'
                  'sys.path.insert(0, sys.argv[2])\n'
                  'spec = importlib.util.spec_from_file_location("reproducible", sys.argv[1])\n'
                  'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                  'm.check_rewritten_filesystems({}, Path(sys.argv[3]), Path(sys.argv[4]), '
                  '{"esp": (int(sys.argv[5]), int(sys.argv[6]))})\n')
        argv = [sys.executable, '-B', '-c', script, ROOT / 'image/reproducible.py', ROOT / 'image', esp_part, raw,
                first * 512, sectors * 512]
        code, text, hits = run(argv)
        check("the rewritten disk's EFI partition is checked with the tool root's fsck.fat, none from PATH",
              code == 0 and not hits and 'EFI FAT post-UUID fsck PASS' in text, f'status {code}, trapped {hits}: {text}')
        code, text, hits = run(argv, {'WL_TOOLROOT': str(bare)})
        check('the rewritten-disk check refuses a tool root without fsck.fat',
              refused(code, text, hits, 'has no fsck.fat (dosfstools)', 'fetch-toolroot'), f'status {code}, trapped {hits}: {text}')

        # 6. Containment of both selection helpers: made-up roots whose program, or whose library
        # folder, is a link out of the root. The program outside records that it ran.
        ran = work / 'outside-ran'
        outside = work / 'outside'
        outside.mkdir()
        (outside / 'tool').write_text(f'#!/bin/sh\necho "$0" >> {ran}\nexit 0\n')
        (outside / 'tool').chmod(0o755)

        def escaping(name, programs, library_out):
            made = work / name
            (made / 'usr/bin').mkdir(parents=True)
            (made / 'MANIFEST').write_text((bare / 'MANIFEST').read_text())
            for tool in programs:
                target = made / 'usr/bin' / f'x86_64-linux-gnu-{tool}'
                if library_out:
                    # A stand-in script: a copied program of the root would name that root's
                    # loader, which the own-loader check refuses before the library folder.
                    target.write_text('#!/bin/sh\nexit 0\n')
                    target.chmod(0o755)
                else:
                    target.symlink_to(outside / 'tool')
            if library_out:
                (made / 'usr/lib').mkdir(parents=True)
                (made / 'usr/lib/x86_64-linux-gnu').symlink_to(lib)
            else:
                (made / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True)
            return made

        program_out = escaping('escape-program', ('nm', 'objdump', 'readelf', 'objcopy'), False)
        library_out = escaping('escape-library', ('nm', 'objdump', 'readelf', 'objcopy'), True)
        shell_argv = ['sh', '-c', 'WL=$1 S=$2; . "$WL/tests/way-interface/common.sh"; iface_nm -g "$3"',
                      'iface', ROOT, work, f'{lib}/crt1.o']
        python_argv = [sys.executable, '-B', '-c',
                       'import importlib.util, sys\n'
                       'spec = importlib.util.spec_from_file_location("compare_off", sys.argv[1])\n'
                       'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                       'print(m.output("objdump", "-t", sys.argv[2]))\n',
                       ROOT / 'tests/way-hook/compare-off.py', f'{lib}/crt1.o']
        for label, argv, made, says in (
                ("the shell helper (toolroot_program) refuses a program that links out of the tool root",
                 shell_argv, program_out, 'outside the selected tool root'),
                ("the shell helper (toolroot_library) refuses a library folder that links out of the tool root",
                 shell_argv, library_out, 'outside the selected tool root'),
                ("the Python helper (program) refuses a program that links out of the tool root",
                 python_argv, program_out, 'outside the selected tool root'),
                ("the Python helper (library) refuses a library folder that links out of the tool root",
                 python_argv, library_out, 'outside the selected tool root')):
            ran.unlink(missing_ok=True)
            code, text, hits = run(argv, {**trees(), 'WL_TOOLROOT': str(made)})
            check(label, code not in (0, 'timeout') and says in text and not hits and not ran.exists(),
                  f'status {code}, ran outside: {ran.exists()}, trapped {hits}: {text}')
        # The seed, through the shared helper: its mkfs.vfat a link out of the root.
        seed_out = work / 'escape-seed'
        (seed_out / 'usr/sbin').mkdir(parents=True)
        (seed_out / 'usr/sbin/mkfs.vfat').symlink_to(outside / 'tool')
        ran.unlink(missing_ok=True)
        code, text, hits = run(['sh', stage / 'tools/instance/mk-seed.sh'],
                               {'WL_INSTANCE_DIST': 'debian', 'WL_TOOLROOT': str(seed_out)})
        check('mk-seed.sh refuses a mkfs.vfat that links out of the tool root (the shared helper)',
              code not in (0, 'timeout') and 'outside the selected tool root' in text and not hits and not ran.exists(),
              f'status {code}, trapped {hits}: {text}')

        # Trailing-newline sibling escape (B-1): a link inside <root> to a sibling folder named
        # '<root>\n' must be refused under both dash and bash (command substitution must not strip
        # trailing newlines from resolved directory or file paths), and toolroot_static_program
        # must never run the outside readelf.
        nl_root = work / 'R2'
        nl_sib = work / 'R2\n'
        (nl_root / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True)
        nl_sib.mkdir()
        nl_marker = work / 'nl-outside-readelf-ran'
        nl_readelf = nl_sib / 'x86_64-linux-gnu-readelf'
        nl_readelf.write_text(f'#!/bin/sh\necho OUTSIDE-READELF-RAN > "{nl_marker}"\nexit 0\n', encoding='ascii')
        nl_readelf.chmod(0o755)
        # Decoy executable at <root>/x86_64-linux-gnu-readelf satisfies -f/-x if '\n' were stripped.
        nl_decoy = nl_root / 'x86_64-linux-gnu-readelf'
        nl_decoy.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        nl_decoy.chmod(0o755)
        (nl_root / 'usr/bin').symlink_to('../../R2\n')
        (nl_root / 'dir-nl').symlink_to('../R2\n')
        nl_probe = work / 'nl-probe'
        nl_probe.write_bytes(b'\x7fELF')
        for sh_name, sh_bin in (('dash', '/bin/dash'), ('bash', '/bin/bash')):
            nl_marker.unlink(missing_ok=True)
            nl_script = (
                '. "$1"; WL_TOOLROOT_SELECTED=$2\n'
                'toolroot_program usr/bin/x86_64-linux-gnu-readelf readelf; rc1=$?\n'
                'toolroot_static_program "$3"; rc2=$?\n'
                'toolroot_library dir-nl libdir; rc3=$?\n'
                'printf "RCS %s %s %s\\n" "$rc1" "$rc2" "$rc3"\n'
            )
            code, text, hits = run([sh_bin, '-c', nl_script, 'nl',
                                    ROOT / 'tools/toolroot-select.sh', nl_root, nl_probe])
            check(f'toolroot_program/library/static_program refuse a trailing-newline sibling link under {sh_name}',
                  code == 0 and 'RCS 1 1 1' in text and 'outside the selected tool root' in text
                  and not hits and not nl_marker.exists(),
                  f'status {code}, marker {nl_marker.exists()}, trapped {hits}: {text}')
        nl_py = (
            'import sys; sys.path.insert(0, sys.argv[1]); import toolroot_select\n'
            'ok = 0\n'
            'for fn, arg in ((toolroot_select.program, "usr/bin/x86_64-linux-gnu-readelf"),\n'
            '                (toolroot_select.library, "dir-nl")):\n'
            '    try:\n'
            '        fn(arg, "x")\n'
            '    except toolroot_select.Missing as e:\n'
            '        if "outside the selected tool root" in str(e):\n'
            '            ok += 1\n'
            'print("PY_NL_OK", ok)\n'
        )
        code, text, hits = run([sys.executable, '-B', '-c', nl_py, ROOT / 'tools'], {'WL_TOOLROOT': str(nl_root)})
        check('toolroot_select.py (program and library) refuses a trailing-newline sibling link',
              code == 0 and 'PY_NL_OK 2' in text and not hits and not nl_marker.exists(),
              f'status {code}, marker {nl_marker.exists()}, trapped {hits}: {text}')

        # Library-folder trailing-newline capture (r2 B-1): <root>/usr/lib/x86_64-linux-gnu -> L\n
        # inside the root while <root>/usr/lib/L -> outside. Neither toolroot_static_program nor
        # tools/toolroot-bin/openssl may strip the trailing newline and load from outside.
        lib_root = work / 'NL_LIB'
        lib_out = work / 'NL_LIB_OUT'
        (lib_root / 'usr/bin').mkdir(parents=True)
        (lib_root / 'usr/lib/L\n').mkdir(parents=True)
        (lib_root / 'etc/ssl').mkdir(parents=True)
        (lib_root / 'etc/ssl/openssl.cnf').write_text('# test\n', encoding='ascii')
        (lib_root / 'MANIFEST').write_text('openssl 0 amd64 0\n', encoding='ascii')
        lib_out.mkdir()
        (lib_root / 'usr/lib/x86_64-linux-gnu').symlink_to('L\n')
        (lib_root / 'usr/lib/L').symlink_to(lib_out)
        lib_spy_out = work / 'nl-lib-spy.out'
        spy_re = lib_root / 'usr/bin/x86_64-linux-gnu-readelf'
        spy_re.write_text(f'#!/bin/sh\nprintf "%s" "$LD_LIBRARY_PATH" > "{lib_spy_out}"\necho "  Type: EXEC"\n',
                          encoding='ascii')
        spy_re.chmod(0o755)
        ssl_spy_out = work / 'nl-ssl-spy.out'
        spy_ssl = lib_root / 'usr/bin/openssl'
        spy_ssl.write_text(f'#!/bin/sh\nprintf "%s" "$LD_LIBRARY_PATH" > "{ssl_spy_out}"\necho fake-openssl\n',
                           encoding='ascii')
        spy_ssl.chmod(0o755)
        want_lib_dir = f'{lib_root.resolve()}/usr/lib/L\n'
        for sh_name, sh_bin in (('dash', '/bin/dash'), ('bash', '/bin/bash')):
            lib_spy_out.unlink(missing_ok=True)
            ssl_spy_out.unlink(missing_ok=True)
            c1, t1, h1 = run([sh_bin, '-c', '. "$1"; WL_TOOLROOT_SELECTED=$2; toolroot_static_program "$3"',
                              'nl', ROOT / 'tools/toolroot-select.sh', lib_root, nl_probe])
            got1 = lib_spy_out.read_text(encoding='utf-8') if lib_spy_out.is_file() else ''
            c2, t2, h2 = run([sh_bin, ROOT / 'tools/toolroot-bin/openssl', 'version'],
                             {'WL_TOOLROOT': str(lib_root)})
            got2 = ssl_spy_out.read_text(encoding='utf-8') if ssl_spy_out.is_file() else ''
            check(f'toolroot_static_program and openssl keep trailing-newline library folders under {sh_name}',
                  c1 == 0 and got1 == want_lib_dir and c2 == 0 and got2 == want_lib_dir and not h1 and not h2,
                  f'static rc={c1} got={got1!r}; openssl rc={c2} got={got2!r}; want={want_lib_dir!r}; {t1} {t2}')

        # 7. The AI setup client's system call witness (tests/way-ask/serve_test.py, whole): its test
        # builds made as tests/way-tools/socket_paths_test.py makes them (the tool root's compilers,
        # tools/toolroot-bin first), then the test itself, the trap still first on PATH.
        build = work / 'ask'
        build.mkdir()
        steps = [
            ['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-DWAY_AI_SETUP_TEST', '-c',
             ROOT / 'image/ai_setup_peer.c', '-o', build / 'peer.o'],
            ['/bin/sh', '-c', 'WL=$0; . "$WL/tools/toolroot-select.sh" && toolroot_sh "$WL/tools/toolroot-bin/rustc" "$@"', ROOT,
             '--edition=2024', '-D', 'warnings', '--cfg', 'way_ai_setup_test',
             '-C', f'link-arg={build / "peer.o"}', ROOT / 'image/ai_setup.rs', '-o', build / 'setup'],
            ['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-DWAY_AI_SETUP_TEST',
             ROOT / 'image/ai_setup_client.c', '-o', build / 'client'],
            ['make', '-s', '-C', ROOT / 'services', '-f', 'broker/Makefile', 'way-ask', f'OUT_ROOT={build / "out"}',
             'TEST_MOCK=0', 'SAN=0', 'EXTRA_CFLAGS=-Werror'],
        ]
        # tools/toolroot-bin first, as a Python file that compiles must put it (the compiler selection's
        # rule, tests/way-tools/compiler_select_test.py), the trap right after it, before every machine
        # folder: toolroot-bin holds no strace, so the witness's strace still meets the trap first.
        compilers = {'PATH': f'{ROOT}/tools/toolroot-bin:{trap}:{machine_path}'}
        built = ''
        for step in steps:
            code, text, hits = run(step, compilers, timeout=900)
            if code != 0:
                built = f'{step[0]} failed ({code}): {text[-400:]}'
                break
        code, text, hits = run([sys.executable, '-B', ROOT / 'tests/way-ask/serve_test.py', build / 'out/product/bin',
                                build / 'setup', build / 'client', work / 'serve'], compilers, timeout=900)
        last = (text.strip().splitlines() or [''])[-1]
        if listed(root / 'host-run/MANIFEST', 'strace'):
            check("the AI setup client's system call witness is the tool root's strace, none from PATH",
                  not built and code == 0 and not hits and last.startswith('PASS way-ai-setup service host contract'),
                  f'{built}; {text[-600:]}; status {code}, trapped {hits}')
        else:
            # The selected root predates strace in its [host-run] section: the witness must fail with
            # the fetcher's line and take no strace of the machine.
            check('the system call witness fails on a tool root without strace (no machine strace taken)',
                  not built and code not in (0, 'timeout') and not hits and
                  "needs the tool root's strace: the selected tool root" in text and 'fetch-toolroot' in text,
                  f'{built}; {text[-600:]}; status {code}, trapped {hits}')
            print(f'clean-machine test: note: {root} lists no strace (run sh tools/fetch-toolroot.sh); '
                  'the system call witness case ran as a refusal', flush=True)
        script = ('import sys; sys.path.insert(0, sys.argv[1]); import toolroot_select\n'
                  'try:\n    toolroot_select.host_run("strace", "usr/bin/strace", "strace")\n'
                  'except toolroot_select.Missing as error:\n    print("refused", error)\n')
        code, text, hits = run([sys.executable, '-B', '-c', script, ROOT / 'tools'], {'WL_TOOLROOT': str(bare)})
        check("the witness's strace is refused on a tool root without it",
              code == 0 and not hits and text.startswith('refused the selected tool root') and 'has no strace' in text,
              f'status {code}, trapped {hits}: {text}')

        # 8. The small guests' initramfs (tools/mk-initramfs.sh) in a staged copy of the checkout's
        # tools, its local/toolroot-debian the selected tool root, no kernel output: BusyBox is judged
        # static by the root's readelf (tools/toolroot-select.sh's toolroot_static_program), never by
        # the machine's file; the first process is built by the root's compiler.
        istage = work / 'initramfs-stage'
        shutil.copytree(ROOT / 'tools', istage / 'tools', symlinks=True)
        shutil.copy2(ROOT / 'env.sh', istage / 'env.sh')
        (istage / 'kernel').mkdir()
        shutil.copy2(ROOT / 'kernel/base.env', istage / 'kernel/base.env')
        (istage / 'local').mkdir()
        (istage / 'local/toolroot-debian').symlink_to(root)
        image = istage / 'local/build/initramfs-clean-machine.cpio.gz'
        argv = ['sh', istage / 'tools/mk-initramfs.sh', 'clean-machine']
        pack = {'WL_GUEST_MODULES': 'none', 'WL_KERNEL_OUT': str(work / 'no-kernel-output')}
        code, text, hits = run(argv, pack)
        check("mk-initramfs.sh judges BusyBox static with the tool root's readelf, no file from PATH",
              code == 0 and not hits and image.is_file() and f'mk-initramfs: busybox {root}/usr/bin/busybox ' in text,
              f'status {code}, trapped {hits}: {text}')
        image.unlink(missing_ok=True)
        code, text, hits = run(argv, dict(pack, WL_BUSYBOX=str(root / 'usr/bin/mtools')))
        check('mk-initramfs.sh refuses a dynamically linked BusyBox, before the image',
              refused(code, text, hits, 'not a statically linked executable', 'is not a static binary') and not image.exists(),
              f'status {code}, trapped {hits}: {text}')
        # A root with BusyBox and no binutils.
        busybox_only = work / 'busybox-only-root'
        (busybox_only / 'usr/bin').mkdir(parents=True)
        shutil.copy2(root / 'usr/bin/busybox', busybox_only / 'usr/bin/busybox')
        code, text, hits = run(argv, dict(pack, WL_TOOLROOT=str(busybox_only)))
        check('mk-initramfs.sh refuses a tool root without readelf, before the image',
              refused(code, text, hits, 'has no readelf (binutils)', 'fetch-toolroot', 'is not a static binary')
              and not image.exists(), f'status {code}, trapped {hits}: {text}')
        # The builder guest's form: its own system (/) is the root, and its readelf the judge.
        script = 'WL=$1; . "$WL/tools/toolroot-select.sh"; toolroot_select && toolroot_static_program "$2" && echo static'
        # Run by dash and by bash: both must take a program of the root / as inside it.
        for shell in ('/bin/dash', '/bin/bash'):
            name = shell.rsplit('/', 1)[1]
            code, text, hits = run([shell, '-c', script, 'static', ROOT, root / 'usr/bin/busybox'], {'WL_TOOLROOT': '/'})
            if Path('/usr/bin/x86_64-linux-gnu-readelf').is_file():
                check(f"the static check ({name}) takes the system's own readelf where the root is / (a builder guest)",
                      code == 0 and not hits and text.strip() == 'static', f'status {code}, trapped {hits}: {text}')
            else:
                check(f'the static check ({name}) on the root / without binutils fails closed (no other readelf taken)',
                      refused(code, text, hits, 'has no readelf (binutils)', 'fetch-toolroot'),
                      f'status {code}, trapped {hits}: {text}')
                print(f'clean-machine test: note: this system has no binutils; the root / static case ({name}) ran as a refusal',
                      flush=True)
        # The static check with a PATH of the tool root's usr/bin alone and a trap after it, as in the
        # tool-root jail: it starts no program by name that the root lacks (grep, sed, awk and the
        # rest are trapped), on a static program (the root's BusyBox), a dynamic one (the root's
        # mtools) and a static-pie one (built here by the root's compiler), the last two refused.
        jail = work / 'jail-trap'
        jail.mkdir()
        for name in ('grep', 'egrep', 'fgrep', 'sed', 'awk', 'mawk', 'gawk', 'cut', 'tr', 'head', 'tail', 'cat',
                     'wc', 'sort', 'uniq', 'expr', 'od', 'env', 'file', 'readelf', 'x86_64-linux-gnu-readelf',
                     'readlink', 'realpath', 'dirname', 'basename'):
            (jail / name).write_text(TRAP.replace('@LOG@', str(log)))
            (jail / name).chmod(0o755)
        source = work / 'static-pie.c'
        source.write_text('int main(void) { return 0; }\n')
        spie = work / 'static-pie'
        code, text, hits = run(['sh', ROOT / 'tools/toolroot-bin/cc', '-static-pie', '-fPIE', '-O2', '-o', spie, source],
                               {'PATH': f'{ROOT}/tools/toolroot-bin:{trap}:{machine_path}'})
        header = root_tool('usr/bin/x86_64-linux-gnu-readelf', '-W', '-h', '-l', '-d', spie) if spie.is_file() else None
        check("the root's compiler builds a static-pie program (type DYN, PIE, no interpreter, no needed library)",
              code == 0 and not hits and header is not None and header.returncode == 0 and
              re.search(r'^ +Type: +DYN ', header.stdout, re.M) is not None and
              re.search(r'\(FLAGS_1\) +Flags: .*\bPIE\b', header.stdout, re.M) is not None and
              '(NEEDED)' not in header.stdout and re.search(r'^ +INTERP ', header.stdout, re.M) is None,
              f'status {code}, trapped {hits}: {text}; {header and header.stdout[-400:]}')
        jailed = {'PATH': f'{root}/usr/bin:{jail}'}
        for label, program, good in (('a static program', root / 'usr/bin/busybox', True),
                                     ('a dynamic program', root / 'usr/bin/mtools', False),
                                     ('a static-pie program', spie, False)):
            code, text, hits = run(['/bin/sh', '-c', script, 'static', ROOT, program], jailed)
            if good:
                verdict = code == 0 and not hits and text.strip() == 'static'
            else:
                verdict = refused(code, text, hits, 'not a statically linked executable') and 'not found' not in text
            check(f"the static check with PATH the root's usr/bin alone {'takes' if good else 'refuses'} {label}, "
                  'nothing trapped', verdict, f'status {code}, trapped {hits}: {text}')
        # The parser fails safe: readelf's lines as a made-up root's readelf prints them (its output
        # from WAY_TEST_READELF_OUT), with tabs, carriage returns and mixed blanks. A sign of a
        # linked program anywhere refuses; an indented "Type: EXEC" with any blanks is taken. Run
        # by dash and by bash, PATH the made-up root's usr/bin and the trap alone.
        crafted = work / 'crafted-readelf-root'
        (crafted / 'usr/lib/x86_64-linux-gnu').mkdir(parents=True)
        (crafted / 'usr/bin').mkdir(parents=True)
        (crafted / 'usr/bin/x86_64-linux-gnu-readelf').write_text('#!/bin/sh\nprintf %s "$WAY_TEST_READELF_OUT"\n')
        (crafted / 'usr/bin/x86_64-linux-gnu-readelf').chmod(0o755)
        header = ('ELF Header:\n  Magic:   7f 45 4c 46 02 01 01 03 00 00 00 00 00 00 00 00\n'
                  '  Class:                             ELF64\n{type}\n'
                  '  Machine:                           Advanced Micro Devices X86-64\n\n'
                  'Elf file type is EXEC (Executable file)\nProgram Headers:\n'
                  '  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align\n'
                  '  LOAD           0x000000 0x0000000000400000 0x0000000000400000 0x0006e0 0x0006e0 R   0x1000\n'
                  '{extra}\n Section to Segment mapping:\n  Segment Sections...\n   00     {sections}\n\n{dynamic}\n')
        exec_type = '  Type:                              EXEC (Executable file)'
        static = dict(type=exec_type, extra='', sections='.note.gnu.property .init .text',
                      dynamic='There is no dynamic section in this file.')
        def output(**change):
            return header.format(**dict(static, **change))
        needed = ('Dynamic section at offset 0x2de0 contains 2 entries:\n  Tag        Type                         Name/Value\n'
                  '{line}\n 0x0000000000000000 (NULL)                       0x0\n')
        crafted_cases = (
            ('an untouched static listing', output(), True),
            ("a Type line with tabs", output(type='\tType:\tEXEC\t(Executable file)'), True),
            ("a Type line with blanks mixed and a carriage return", output(type=' \t Type: \t EXEC (Executable file)\r'), True),
            ("a Type line ending at EXEC", output(type='  Type:\tEXEC'), True),
            ('a tab before INTERP', output(extra='\tINTERP         0x000318 0x0000000000400318'), False),
            ('a space and a tab before INTERP', output(extra=' \tINTERP 0x000318 0x0000000000400318'), False),
            ('a tab after INTERP', output(extra='  INTERP\t0x000318 0x0000000000400318'), False),
            ('an INTERP line ending in a carriage return', output(extra='  INTERP\r'), False),
            ('an unindented INTERP', output(extra='INTERP'), False),
            ('tabs around (NEEDED)', output(dynamic=needed.format(line='\t0x0000000000000001\t(NEEDED)\tShared library: [libc.so.6]')), False),
            ('a (NEEDED) line ending in a carriage return', output(dynamic=needed.format(line=' 0x0000000000000001 (NEEDED)\r')), False),
            ('a section named INTERP in a static listing (refused: the safe way)', output(sections='.text INTERP'), False),
            ('a Type line of DYN with tabs', output(type='\tType:\tDYN (Position-Independent Executable file)'), False),
            ('a Type line not indented', output(type='Type: EXEC (Executable file)'), False),
            ('an empty listing', '', False))
        for shell in ('/bin/dash', '/bin/bash'):
            for label, listing, good in crafted_cases:
                code, text, hits = run([shell, '-c', script, 'static', ROOT, root / 'usr/bin/busybox'],
                                       {'PATH': f'{crafted}/usr/bin:{jail}', 'WL_TOOLROOT': str(crafted),
                                        'WAY_TEST_READELF_OUT': listing})
                if good:
                    verdict = code == 0 and not hits and text.strip() == 'static'
                else:
                    verdict = refused(code, text, hits, 'not a statically linked executable') and 'not found' not in text
                check(f"the static check ({shell.rsplit('/', 1)[1]}) {'takes' if good else 'refuses'} {label}",
                      verdict, f'status {code}, trapped {hits}: {text!r}')
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f'clean-machine test: {"PASS" if not failures else "FAIL"} ({count} cases'
          + (f', failed: {"; ".join(failures)}' if failures else '') + ')')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
