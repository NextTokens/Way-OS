#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copy programs with the shared libraries and the loader they need, all taken from
one selected tool root, into a guest payload (called through tools/toolroot-closure.sh,
which selects the tool root; the default tool root never reaches this file).

Every library is resolved INSIDE the tool root by reading the programs' and libraries'
ELF dynamic sections (DT_NEEDED, DT_RUNPATH/DT_RPATH, PT_INTERP): nothing is run and no
search of the machine's folders is made. A needed library the tool root lacks fails by
name; a file whose real path lies outside the tool root fails.

Search order for a needed name, inside the tool root only, as the guest's loader will
search at run time. The suites start a closed program with the copied loader and
--library-path <payload lib folder>, and that folder holds exactly what this helper chose
from the tool root's library folders; glibc's loader searches --library-path BEFORE a
DT_RUNPATH. So the order is the loader's for `--library-path <L> --list`, where <L> is:
  1. <root>/guest/usr/lib/<multiarch>, <root>/guest/usr/lib, <root>/usr/lib/<multiarch>,
     <root>/usr/lib (the guest runtime first: it holds the C library and its loader, which
     the host part never carries);
  2. then the needing object's DT_RUNPATH, or its DT_RPATH when it has no RUNPATH
     (absolute entries re-rooted under the object's sysroot, $ORIGIN as its folder).
A DT_RPATH comes after the library path here although glibc searches it first: in the
guest an RPATH names a folder of the guest, not of the payload, so the copy follows the
library path; tests/way-tools/toolroot_closure_test.py compares this order with the tool
root's own loader for two candidates of one name.

Containment is physical: a path counts as inside the tool root only when its real path
(links and '..' followed) lies under the tool root's real path, by the function
tools/toolroot-bin/toolroot-args.py uses for the compiler's arguments (one rule).
Under a non-default tool root the tool root's MANIFEST (and guest/MANIFEST when the guest
runtime exists) must be there: provenance without them is refused.

Output: one line per copied file on stdout, and <into>/.way-closure, one line a file:
  <kind> <path relative to the --into folder> <sha256> <source>
where kind is 'toolroot' (source: the real path relative to the tool root) or 'program'
(a program given from outside the tool root: source '-'), after two header lines with
the sha256 of the tool root's MANIFEST files.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import sys

MULTIARCH = 'x86_64-linux-gnu'
ELF_LIMIT = 512 * 1024 * 1024
PT_DYNAMIC, PT_INTERP, PT_LOAD = 2, 3, 1
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_RPATH, DT_RUNPATH = 0, 1, 5, 10, 15, 29
EM_X86_64 = 62


class Refusal(Exception):
    pass


def _load_args_rule():
    path = Path(__file__).resolve().parent / 'toolroot-bin/toolroot-args.py'
    spec = importlib.util.spec_from_file_location('toolroot_args', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ARGS_RULE = _load_args_rule()


def physically_inside(path, root):
    """The real path of path when it lies inside root (a real path), else None."""
    real = os.path.realpath(path)
    return Path(real) if ARGS_RULE.inside(real, str(root)) else None


def require(condition, message):
    if not condition:
        raise Refusal(message)


class Elf:
    """The few dynamic-linking facts of one ELF64 little-endian x86-64 file."""

    def __init__(self, path):
        self.path = path
        with open(path, 'rb') as handle:
            data = handle.read(ELF_LIMIT + 1)
        require(len(data) <= ELF_LIMIT, f'{path}: larger than the limit')
        require(data[:4] == b'\x7fELF', f'{path}: not an ELF file')
        require(data[4] == 2 and data[5] == 1, f'{path}: not a 64-bit little-endian ELF file')
        require(len(data) >= 64, f'{path}: truncated ELF header')
        machine, = struct.unpack_from('<H', data, 18)
        self.x86_64 = machine == EM_X86_64
        phoff, = struct.unpack_from('<Q', data, 32)
        phentsize, phnum = struct.unpack_from('<HH', data, 54)
        require(phentsize >= 56 and phoff + phentsize * phnum <= len(data),
                f'{path}: program headers outside the file')
        self.interp = None
        loads, dynamic = [], None
        for index in range(phnum):
            p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
                '<IIQQQQ', data, phoff + index * phentsize)
            require(p_offset + p_filesz <= len(data), f'{path}: segment outside the file')
            if p_type == PT_INTERP:
                raw = data[p_offset:p_offset + p_filesz].split(b'\0', 1)[0]
                self.interp = raw.decode('ascii')
            elif p_type == PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == PT_DYNAMIC:
                dynamic = (p_offset, p_filesz)
        self.needed, self.runpath, self.rpath = [], [], []
        if dynamic is None:
            return
        entries, strtab, strsz = [], None, None
        offset, end = dynamic[0], dynamic[0] + dynamic[1]
        while offset + 16 <= end:
            tag, value = struct.unpack_from('<qQ', data, offset)
            offset += 16
            if tag == DT_NULL:
                break
            if tag == DT_STRTAB:
                strtab = value
            elif tag == DT_STRSZ:
                strsz = value
            entries.append((tag, value))
        if not any(tag in (DT_NEEDED, DT_RPATH, DT_RUNPATH) for tag, _ in entries):
            return
        require(strtab is not None and strsz is not None, f'{path}: dynamic section without strings')
        base = None
        for vaddr, foff, filesz in loads:
            if vaddr <= strtab < vaddr + filesz:
                base = foff + (strtab - vaddr)
        require(base is not None and base + strsz <= len(data), f'{path}: string table outside the file')
        table = data[base:base + strsz]

        def text(index):
            require(index < len(table), f'{path}: string index outside the table')
            return table[index:].split(b'\0', 1)[0].decode('utf-8')

        for tag, value in entries:
            if tag == DT_NEEDED:
                self.needed.append(text(value))
            elif tag == DT_RUNPATH:
                self.runpath.extend(p for p in text(value).split(':') if p)
            elif tag == DT_RPATH:
                self.rpath.extend(p for p in text(value).split(':') if p)


class Closure:
    def __init__(self, root):
        self.root = Path(os.path.realpath(root))
        require(self.root.is_dir(), f'the tool root {root} is not a folder')
        self.guest = self.root / 'guest'
        self.sysroots = [s for s in (self.guest, self.root) if s.is_dir()]
        self.defaults = []
        for sysroot in self.sysroots:
            self.defaults += [sysroot / 'usr/lib' / MULTIARCH, sysroot / 'usr/lib']

    def inside(self, path):
        return physically_inside(path, self.root)

    def sysroot_of(self, real):
        return self.guest if (self.guest in real.parents) else self.root

    def checked(self, candidate, what):
        """The real path of an existing candidate, which must lie inside the tool root."""
        real = self.inside(candidate)
        require(real is not None,
                f'{what}: {candidate} resolves outside the tool root ({os.path.realpath(candidate)})')
        return real

    def rerooted(self, entry, obj_real, sysroots):
        if '$ORIGIN' in entry or '${ORIGIN}' in entry:
            folder = str(obj_real.parent)
            return [Path(entry.replace('${ORIGIN}', folder).replace('$ORIGIN', folder))]
        if entry.startswith('/'):
            return [s / entry.lstrip('/') for s in sysroots]
        return []

    def find(self, name, obj, obj_real, in_root):
        sysroots = [self.sysroot_of(obj_real)] if in_root else self.sysroots
        if '/' in name:
            candidates = self.rerooted(name, obj_real, sysroots) if name.startswith('/') else []
        else:
            # The library path first, then the object's run path (see the header).
            dirs = list(self.defaults)
            for entry in (obj.runpath or obj.rpath):
                dirs += self.rerooted(entry, obj_real, sysroots)
            candidates = [d / name for d in dirs]
        for candidate in candidates:
            if not (os.path.lexists(candidate) and os.path.exists(candidate)):
                if os.path.lexists(candidate):
                    # A dangling link: its target is not in the tool root.
                    self.checked(candidate, f'{name} (needed by {obj.path})')
                continue
            real = self.checked(candidate, f'{name} (needed by {obj.path})')
            if real.is_file() and Elf(real).x86_64:
                return real
        raise Refusal(f'{name} (needed by {obj.path}) is not in the tool root {self.root}')

    def loader(self, interp, obj_real, in_root):
        sysroots = [self.sysroot_of(obj_real)] if in_root else self.sysroots
        base = interp.rsplit('/', 1)[-1]
        candidates = []
        for sysroot in sysroots:
            candidates += [sysroot / interp.lstrip('/'), sysroot / 'usr' / interp.lstrip('/'),
                           sysroot / 'usr/lib' / MULTIARCH / base]
        for sysroot in self.sysroots:
            candidates.append(sysroot / 'usr/lib' / MULTIARCH / base)
        for candidate in candidates:
            if os.path.lexists(candidate):
                real = self.checked(candidate, f'the loader {interp}')
                if real.is_file():
                    return base, real
        raise Refusal(f'the loader {interp} is not in the tool root {self.root}')

    def close(self, programs, tools=()):
        """[(kind, real source, destination name, subfolder)] for every file to copy.
        A program in tools must itself lie inside the tool root."""
        files, libs = [], {}
        for program in programs:
            require(os.path.isfile(program), f'no program at {program}')
            real = Path(os.path.realpath(program))
            in_root = self.inside(program) is not None
            require(in_root or program not in tools,
                    f'the tool {program} resolves outside the tool root ({real}): '
                    f'a program of the machine is not taken under this tool root')
            elf = Elf(real)
            require(elf.x86_64, f'{program}: not an x86-64 program')
            files.append(('toolroot' if in_root else 'program', real, Path(program).name, 'program'))
            if elf.interp:
                base, loader = self.loader(elf.interp, real, in_root)
                libs.setdefault(base, loader)
            queue = [(elf, real, in_root)]
            seen = set()
            while queue:
                obj, obj_real, obj_in_root = queue.pop(0)
                for name in obj.needed:
                    lib = self.find(name, obj, obj_real, obj_in_root)
                    dest = name.rsplit('/', 1)[-1]
                    if dest in libs:
                        require(libs[dest] == lib,
                                f'{dest}: two different files ({libs[dest]}, {lib})')
                    libs[dest] = lib
                    if lib not in seen:
                        seen.add(lib)
                        queue.append((Elf(lib), lib, True))
        for dest, lib in sorted(libs.items()):
            files.append(('toolroot', lib, dest, 'lib'))
        return files


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def check_inside(root, paths):
    """--check-inside: every path must exist and lie physically inside the tool root."""
    real_root = os.path.realpath(root)
    for path in paths:
        require(os.path.exists(path), f'no {path}')
        require(physically_inside(path, real_root) is not None,
                f'{path} resolves outside the tool root ({os.path.realpath(path)})')
    return 0


def main(argv):
    args = list(argv)
    if len(args) >= 4 and args[0] == '--root' and args[2] == '--check-inside':
        return check_inside(args[1], args[3:])
    root = into = lib_dir = None
    programs, tools = [], []
    while args:
        arg = args.pop(0)
        if arg == '--tool':
            require(bool(args), '--tool needs a program')
            tools.append(args[0])
            programs.append(args.pop(0))
        elif arg in ('--root', '--into', '--lib'):
            require(bool(args), f'{arg} needs a folder')
            value = args.pop(0)
            if arg == '--root':
                root = value
            elif arg == '--into':
                into = value
            else:
                lib_dir = value
        else:
            programs.append(arg)
    require(root is not None and into is not None and programs,
            'usage: toolroot-closure.py --root <tool root> [--tool] <program>... --into <folder> [--lib <folder>]')
    into = Path(into)
    lib_dir = Path(lib_dir) if lib_dir else into / 'lib'
    closure = Closure(root)
    lines = []
    for manifest in ('MANIFEST', 'guest/MANIFEST'):
        if manifest == 'guest/MANIFEST' and not closure.guest.is_dir():
            lines.append(f'# {manifest} -\n')
            continue
        path = closure.root / manifest
        require(path.is_file() and not path.is_symlink() and closure.inside(path) is not None,
                f'the tool root {closure.root} has no {manifest}: its provenance is incomplete '
                '(run sh tools/fetch-toolroot.sh)')
        lines.append(f'# {manifest} {sha256(path)}\n')
    files = closure.close(programs, tools)
    into.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)
    for kind, source, dest, where in files:
        target = (into if where == 'program' else lib_dir) / dest
        if os.path.lexists(target):
            os.unlink(target)
        shutil.copyfile(source, target)
        os.chmod(target, 0o755)
        digest = sha256(target)
        relative = str(source.relative_to(closure.root)) if kind == 'toolroot' else '-'
        shown = os.path.relpath(target, into)
        print(f'toolroot-closure: {shown} sha256 {digest} from {relative if kind == "toolroot" else source}')
        lines.append(f'{kind} {shown} {digest} {relative}\n')
    (into / '.way-closure').write_text(''.join(lines), encoding='utf-8')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (Refusal, OSError, UnicodeError, struct.error) as failure:
        print(f'toolroot-closure: refused: {failure}', file=sys.stderr)
        raise SystemExit(1)
