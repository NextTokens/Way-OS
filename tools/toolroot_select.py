# SPDX-License-Identifier: GPL-3.0-or-later
"""Which tool root is selected, for Python scripts that run its programs by path: the rule of
tools/toolroot-select.sh, with nothing done on import (tools/toolroot_path.py is the selection
by name, through PATH).

  selected()                the selected tool root by physical path: WL_TOOLROOT (relative:
                            under the checkout); unset or empty, the guest's own system (/) in a
                            Debian builder guest (tools/builder_guest.py's test, when the tree
                            has it), else local/toolroot-debian. Missing: the line names the fetcher.
  program(relative, what)   that root's <relative> file, a program resolving physically inside
                            the root (the path is kept, so a multi-call program sees its name)
                            and running on the root's own loader (own_loader); Missing with the
                            fetcher's line otherwise. Never the machine's PATH.
  own_loader(root, path, what)
                            as tools/toolroot-select.sh's toolroot_own_loader, fail closed: a
                            script (#!) or a static ELF passes; any other file must be an ELF64
                            x86-64 program whose one PT_INTERP is exactly
                            <root>/host-loader/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2, a
                            regular file with no link on its path whose SHA-256 host-loader/SEALED
                            records, SEALED's location being <root> and SEALED listing the program
                            by its physical path inside the root. A root of / is not checked, nor
                            a program lying physically in <root>/host-run (host_run() runs those
                            through that section's own loader by path).
  library(relative, what)   the physical path of a folder of that root (a library folder a
                            program is run with), lying inside it; Missing otherwise.
  host_run(package, relative, name)
                            the argv that runs <root>/host-run/<relative>, a program of the
                            [host-run] section's <package>, through tools/toolroot-run.sh (the
                            section's own loader and C library, its MANIFEST and library list
                            checked), after program() has checked it; it starts /bin/sh by path
                            and names the selected root, so it runs the same in a caller's short
                            environment, and leaves no Debian GCONV_PATH or LOCPATH to what the
                            program starts.
  host_env(env=None)        a copy of <env> (default: os.environ) for a run of the selected root's
                            host programs alone (mtools, dosfstools), as tools/toolroot-select.sh's
                            toolroot_host_env: GCONV_PATH names <root>/host-loader's gconv folder.
                            The root's C library has no default module folder (tools/toolroot-loader.py),
                            so without it mtools has no codepage 850; a root of / is left alone.
As tools/toolroot-select.sh's toolroot_program and toolroot_library: every link followed, the
result under the resolved root, a program an executable regular file.
"""
import hashlib
import importlib.util
import os
import struct
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


class Missing(ValueError):
    """The selected tool root, or the program asked of it, is not there."""


def in_builder_guest():
    """tools/builder_guest.py's test, beside this file (absent: no builder guest)."""
    path = Path(__file__).resolve().parent / 'builder_guest.py'
    if not path.is_file():
        return False
    spec = importlib.util.spec_from_file_location('builder_guest', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return bool(module.inside())


def selected():
    value = os.environ.get('WL_TOOLROOT') or ('/' if in_builder_guest() else str(REPO / 'local/toolroot-debian'))
    root = Path(value) if os.path.isabs(value) else REPO / value
    real = os.path.realpath(root)
    if not os.path.isdir(real):
        raise Missing(f'the selected tool root {root} is not a folder: run sh tools/fetch-toolroot.sh')
    return Path(real)


def program(relative, what):
    root = selected()
    path = root / relative
    real = os.path.realpath(path)
    if not (os.path.isfile(real) and os.access(real, os.X_OK)):
        raise Missing(f'the selected tool root {root} has no {what} ({relative}): run sh tools/fetch-toolroot.sh')
    if os.path.commonpath([str(root), real]) != str(root):
        raise Missing(f'the {what} {path} resolves to {real}, outside the selected tool root {root}: refused')
    own_loader(root, path, what)
    return str(path)


LOADER = 'host-loader/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'
SEALED = 'host-loader/SEALED'


def own_loader(root, path, what):
    root = Path(root)
    if str(root) == '/':
        return
    real = os.path.realpath(path)
    if os.path.commonpath([str(root / 'host-run'), real]) == str(root / 'host-run'):
        return

    def refuse(reason):
        raise Missing(f'the selected tool root {root} has a {what} ({path}) {reason}: run sh tools/fetch-toolroot.sh')

    try:
        with open(real, 'rb') as file:
            data = file.read(64)
            if data[:2] == b'#!':
                return
            if data[:4] != b'\x7fELF':
                refuse('that is neither a script nor an ELF program')
            if len(data) < 64 or data[4:6] != b'\x02\x01' or struct.unpack_from('<H', data, 18)[0] != 62 \
                    or struct.unpack_from('<H', data, 54)[0] != 56:
                refuse('whose ELF header is truncated or not an x86-64 ELF64 one')
            phoff = struct.unpack_from('<Q', data, 32)[0]
            phnum = struct.unpack_from('<H', data, 56)[0]
            file.seek(phoff)
            table = file.read(56 * phnum)
            if len(table) != 56 * phnum:
                refuse('whose program headers are truncated')
            interps = [struct.unpack_from('<IIQQQQ', table, 56 * i) for i in range(phnum)
                       if struct.unpack_from('<I', table, 56 * i)[0] == 3]
            if not interps:
                return
            if len(interps) > 1:
                refuse('that names more than one loader')
            _type, _flags, offset, _vaddr, _paddr, size = interps[0]
            if not 2 <= size <= 4096:
                refuse('whose loader entry is out of bounds')
            file.seek(offset)
            named = file.read(size)
    except OSError:
        refuse('that cannot be read, so its loader cannot be checked')
    loader = f'{root}/{LOADER}'
    if len(named) != size:
        refuse('whose loader name is truncated')
    if named != loader.encode() + b'\0':
        shown = named.rstrip(b'\0').decode('ascii', 'replace')
        refuse(f"that runs on the loader {shown}, not the root's own ({loader})")
    if os.path.realpath(os.path.dirname(loader)) != os.path.dirname(loader) or os.path.islink(loader) \
            or not os.path.isfile(loader):
        refuse(f'whose loader {loader} is not a regular file of the root (missing, or a link)')
    sealed = root / SEALED
    rel = os.path.relpath(real, root)
    try:
        if sealed.is_symlink() or not sealed.is_file():
            raise OSError
        lines = sealed.read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeDecodeError):
        lines = []
    recorded = {}
    for line in lines[1:]:
        parts = line.split(' ', 2)
        if len(parts) == 3:
            recorded[parts[2]] = parts[0]
    if not lines or lines[0] != f'location {root}' or LOADER not in recorded or rel not in recorded:
        refuse("that host-loader/SEALED does not record as rewritten for this root's location")
    try:
        with open(loader, 'rb') as file:
            digest = hashlib.sha256(file.read()).hexdigest()
    except OSError:
        digest = None
    if digest != recorded[LOADER]:
        refuse(f'whose loader {loader} is not the one host-loader/SEALED records')


def library(relative, what):
    root = selected()
    path = root / relative
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        raise Missing(f'the selected tool root {root} has no {what} ({relative}): run sh tools/fetch-toolroot.sh')
    if os.path.commonpath([str(root), real]) != str(root):
        raise Missing(f'the {what} {path} resolves to {real}, outside the selected tool root {root}: refused')
    return real


def config_env(root):
    """The pinned configuration variables of the root's programs (tools/toolroot-select.sh's
    toolroot_host_env sets the same)."""
    mtools = Path(root) / 'etc/mtools.conf'
    return {'E2FSCK_CONFIG': '/dev/null', 'BLKID_FILE': '/dev/null', 'BLKID_CONF': '/dev/null',
            'MTOOLSRC': str(mtools) if mtools.is_file() and not mtools.is_symlink() else '/dev/null'}


def host_env(env=None):
    env = dict(os.environ if env is None else env)
    root = selected()
    gconv = root / 'host-loader/usr/lib/x86_64-linux-gnu/gconv'
    if str(root) != '/':
        # UTC by rule for the root's programs (no machine /etc/localtime or zone file is read).
        env['TZ'] = 'UTC0'
        # Machine configuration the root's programs would read by name: none for e2fsck and
        # libblkid, the root's own Debian file for mtools (MTOOLSRC: no ~/.mtoolsrc either).
        env.update(config_env(root))
    if str(root) != '/' and gconv.is_dir() and not gconv.is_symlink():
        env['GCONV_PATH'] = str(gconv)
    return env


HOST_RUN = ('WL=$1 WL_TOOLROOT=$2; shift 2; . "$WL/tools/toolroot-select.sh"; toolroot_select || exit 1; '
            '. "$WL/tools/toolroot-run.sh"; TOOLROOT_RUN_KEEP_DATA_ENV=1; toolroot_run "$@"')


def host_run(package, relative, name):
    program(f'host-run/{relative}', name)
    return ['/bin/sh', '-c', HOST_RUN, 'toolroot-run', str(REPO), str(selected()), package, relative, name]
