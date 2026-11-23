#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The argument rule of tools/toolroot-bin/cc and tools/toolroot-bin/rustc under a
NON-DEFAULT tool root.

Usage: toolroot-args.py <root> [compiler arguments...]            (cc, gcc)
       toolroot-args.py --rustc <root> [rustc arguments...]       (rustc)

Refuses (status 1, one line naming the argument) any path the caller gives the compiler
that resolves PHYSICALLY (links and '..' followed) into the machine's own system folders
and not into the selected tool root. The machine's system folders are /usr, /lib, /lib32,
/lib64, /libx32, /opt and /etc: every folder the machine's GCC searches by default
(`gcc -v -E -` and `gcc -print-search-dirs`: /usr/lib/gcc/..., /usr/local/include,
/usr/include, /usr/lib/<multiarch>, /lib/<multiarch>, ...) lies under them. Paths anywhere
else (the project tree, scratch folders) are allowed.

Which programs run is the wrapper's alone. The wrapper runs the driver with PATH set to the tool
root's usr/bin alone, so the driver and collect2 find cc1, as, collect2, ld, lto-wrapper and the
LTO plugin inside the root and nothing from the caller's PATH, whatever option names a program.
This rule refuses the options that would choose one besides: a -fuse-ld= other than bfd (the
root carries usr/bin/ld and ld.bfd only), also inside -Wl, and -Xlinker, where collect2 reads it
too; --ld-path=,
-wrapper (a program run around every step), a -B, --prefix, -specs (a spec can name another
linker), -fplugin= or -iplugindir= not inside the tool root, and a linker plugin (-Wl,-plugin,
-Xlinker -plugin) not inside the tool root. GCC_EXEC_PREFIX and COMPILER_PATH, the variables that
add program folders, are unset by the wrapper. A -dynamic-linker only writes the program
interpreter's name into the output (nothing runs it during the link); a machine folder there is
refused by the path rule below.

Checked: -I -isystem -idirafter -iquote -L -B (joined or separate), -include -imacros,
-specs= / -specs, -T, -Wl,... (-L, -rpath-link, -T, --sysroot, -dynamic-linker inside it; a
run path -rpath / --rpath / -R only $ORIGIN-relative or a guest library folder),
-Xlinker pairs (the same), and every input operand (sources, objects, archives, libraries
by path). A caller's --sysroot or -isysroot is refused (the wrapper sets the only one). An
@file is expanded here (shell-like quoting, as GCC reads it) and its content checked by the
same rule, recursively; it is passed on unchanged.

In rustc mode the same rule holds for rustc's own path arguments, which rustc reads (crates,
native libraries) before its linker runs: -L in every form (-L path, -Lpath, -L kind=path),
--extern name=path, --target given as a file, every input operand, and -C/--codegen
link-arg= and link-args= (their values checked as the C compiler's arguments, by the rule
above), -C profile-use= (a profile is an input that shapes the code). A caller's --sysroot
and -C linker= are refused (the wrapper sets the only ones; -C linker= naming exactly the cc beside
this file, the one it sets itself, is accepted), -C linker-flavor= and -C link-self-contained= (the
link goes through that cc, as the C compiler's rule above holds it), -C linker-plugin-lto= naming
a plugin not inside the tool root, and -C incremental= (a cache
read as well as written). -Z options are not read here: the pinned compiler is a stable one,
which refuses them itself, and the wrapper unsets RUSTC_BOOTSTRAP, which would allow them.
Outputs (-o, --out-dir, --emit) are not checked. An @file (one argument a line, as rustc
reads it; @shell:file with shell quoting) is expanded and checked; it is passed on
unchanged. rustc mode prints nothing on success.

The four search variables (C_INCLUDE_PATH, CPATH, CPLUS_INCLUDE_PATH, LIBRARY_PATH) are
filtered by physical path: an entry resolving into the machine's folders is dropped and the
dropped entries are named once on stderr. Output on stdout: shell assignments for the
filtered variables (`export NAME='value'` or `unset NAME`).
"""
import os
import shlex
import sys

MACHINE = ('/usr', '/lib', '/lib32', '/lib64', '/libx32', '/opt', '/etc')
VARIABLES = ('C_INCLUDE_PATH', 'CPATH', 'CPLUS_INCLUDE_PATH', 'LIBRARY_PATH')
PATH_OPTIONS = ('-I', '-isystem', '-idirafter', '-iquote', '-L', '-B', '-include', '-imacros', '-T')
# Options whose separate value is not a path (skipped, so the value is not an operand).
VALUE_OPTIONS = {'-o', '-x', '-D', '-U', '-l', '-MF', '-MT', '-MQ', '-Xassembler',
                 '-Xpreprocessor', '-u', '-e', '-aux-info', '--param', '-dumpdir',
                 '-dumpbase', '-dumpbase-ext'}


class Refused(Exception):
    pass


def inside(path, folder):
    return path == folder or path.startswith(folder.rstrip('/') + '/')


def machine_path(root, value):
    """True when value resolves physically into the machine's folders, not into root."""
    real = os.path.realpath(value)
    if inside(real, root):
        return False
    return any(inside(real, folder) for folder in MACHINE)


def check_path(root, value, what):
    if value and machine_path(root, value):
        raise Refused(f'{what} {value} resolves to {os.path.realpath(value)}, '
                      'a folder of the development machine, not of the selected tool root')


def check_inside(root, value, what, why):
    """A path that names a program, plugin or spec the compiler takes: inside the tool root only."""
    check_path(root, value, what)
    if not inside(os.path.realpath(value), root):
        raise Refused(f'{what} {value}: {why}, which must lie inside the selected tool root {root}')


def check_plugin(root, value, what):
    check_inside(root, value, what, 'a linker plugin is a program the linker loads')


def check_runpath(value, what):
    """A run path the caller gives (-rpath, -R): each entry $ORIGIN-relative or a guest
    library folder (/usr/lib..., /lib..., /usr/lib64..., /lib64...), without '..'; never a
    folder of this machine (the tool root, the checkout, a scratch folder) that would be
    written into a guest program."""
    for entry in value.split(':'):
        if entry in ('$ORIGIN', '${ORIGIN}') or entry.startswith(('$ORIGIN/', '${ORIGIN}/')):
            continue
        if '..' not in entry.split('/') and any(
                entry == top or entry.startswith(top + '/') for top in ('/usr/lib', '/lib', '/usr/lib64', '/lib64')):
            continue
        raise Refused(f'{what} {entry}: a run path must be $ORIGIN-relative or a guest library folder')


def check_linker(root, items, what):
    """Check linker arguments (from -Wl, or -Xlinker), as a list."""
    i = 0
    while i < len(items):
        item = items[i]
        nxt = items[i + 1] if i + 1 < len(items) else None
        if item in ('-rpath', '--rpath', '-R'):
            if nxt is not None:
                check_runpath(nxt, f'{what} {item}')
            i += 2
            continue
        if item.startswith(('-fuse-ld', '--fuse-ld')) and item != '-fuse-ld=bfd':
            raise Refused(f"{what} {item}: the wrapper sets the only linker (the tool root's ld.bfd; "
                          '-fuse-ld=bfd alone is accepted)')
        if item in ('-plugin', '--plugin'):
            if nxt is None:
                raise Refused(f'{what} {item}: a linker plugin is named with its path')
            check_plugin(root, nxt, f'{what} {item}')
            i += 2
            continue
        if item.startswith(('-plugin=', '--plugin=')):
            check_plugin(root, item.split('=', 1)[1], f'{what} {item.split("=", 1)[0]}')
            i += 1
            continue
        if item.startswith(('-rpath=', '--rpath=')):
            check_runpath(item.split('=', 1)[1], f'{what} {item.split("=", 1)[0]}')
            i += 1
            continue
        if item.startswith('-R') and len(item) > 2 and not item.startswith('-Rpath'):
            check_runpath(item[2:], f'{what} -R')
            i += 1
            continue
        for prefix in ('--sysroot',):
            if item == prefix or item.startswith(prefix + '='):
                raise Refused(f'{what} {item}: the wrapper sets the only sysroot')
        if item in ('-L', '-rpath-link', '--rpath-link', '-T', '--script', '-dynamic-linker',
                    '--dynamic-linker'):
            if nxt is not None:
                check_path(root, nxt, f'{what} {item}')
            i += 2
            continue
        for prefix in ('-L', '-rpath-link=', '--rpath-link=', '-T', '--script=',
                       '-dynamic-linker=', '--dynamic-linker=', '-rpath-link,'):
            if item.startswith(prefix) and len(item) > len(prefix):
                check_path(root, item[len(prefix):], f'{what} {item}')
                break
        else:
            if item.startswith('/'):
                check_path(root, item, what)
        i += 1


def check_args(root, args, depth=0):
    if depth > 8:
        raise Refused('@file nested too deeply')
    i = 0
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if arg.startswith('@') and len(arg) > 1:
            name = arg[1:]
            check_path(root, name, '@file')
            if os.path.isfile(name):
                with open(name, encoding='utf-8', errors='replace') as handle:
                    check_args(root, shlex.split(handle.read()), depth + 1)
            i += 1
            continue
        if arg in ('--sysroot', '-isysroot') or arg.startswith('--sysroot=') or \
                (arg.startswith('-isysroot') and arg != '-isysroot'):
            raise Refused(f'{arg}: the wrapper sets the only sysroot')
        if arg.startswith(('-fuse-ld', '--fuse-ld')):
            if arg != '-fuse-ld=bfd':
                raise Refused(f"{arg}: the wrapper sets the only linker (the tool root's ld.bfd; "
                              '-fuse-ld=bfd alone is accepted)')
            i += 1
            continue
        if arg.startswith(('--ld-path', '-ld-path')):
            raise Refused(f'{arg}: the wrapper sets the only linker')
        if arg == '-wrapper' or arg.startswith('-wrapper='):
            raise Refused(f'{arg}: the wrapper alone chooses the programs the compiler runs')
        if arg in ('-B', '--prefix'):
            if nxt is not None:
                check_inside(root, nxt, arg, 'a program prefix')
            i += 2
            continue
        if (arg.startswith('-B') and len(arg) > 2) or arg.startswith('--prefix='):
            value = arg[2:] if arg.startswith('-B') else arg.split('=', 1)[1]
            check_inside(root, value, '-B' if arg.startswith('-B') else '--prefix', 'a program prefix')
            i += 1
            continue
        if arg.startswith(('-fplugin=', '-iplugindir=')):
            check_inside(root, arg.split('=', 1)[1], arg.split('=', 1)[0], 'a compiler plugin is a program the compiler loads')
            i += 1
            continue
        if arg in PATH_OPTIONS:
            if nxt is not None:
                check_path(root, nxt, arg)
            i += 2
            continue
        matched = False
        for option in PATH_OPTIONS:
            if arg.startswith(option) and len(arg) > len(option) and \
                    not (option == '-I' and arg.startswith('-iquote')):
                check_path(root, arg[len(option):], option)
                matched = True
                break
        if matched:
            i += 1
            continue
        if arg.startswith('-specs=') or arg.startswith('--specs='):
            check_inside(root, arg.split('=', 1)[1], '-specs', 'a spec file can name another linker')
        elif arg in ('-specs', '--specs'):
            if nxt is not None:
                check_inside(root, nxt, arg, 'a spec file can name another linker')
            i += 2
            continue
        elif arg.startswith('-Wl,'):
            check_linker(root, arg[4:].split(','), '-Wl')
        elif arg == '-Xlinker':
            if nxt is not None:
                pair = [nxt]
                if nxt in ('-L', '-rpath-link', '--rpath-link', '-T', '--script', '-dynamic-linker',
                           '--dynamic-linker', '-rpath', '--rpath', '-R', '-plugin', '--plugin') \
                        and i + 3 < len(args) and args[i + 2] == '-Xlinker':
                    pair.append(args[i + 3])
                    i += 2
                check_linker(root, pair, '-Xlinker')
            i += 2
            continue
        elif arg in VALUE_OPTIONS:
            i += 2
            continue
        elif arg == '-' or not arg.startswith('-'):
            check_path(root, arg, 'input')
        i += 1


RUST_LIB_KINDS = ('dependency', 'crate', 'native', 'framework', 'all')
# rustc options whose separate value is not a path (skipped, so the value is not an operand),
# and the outputs, which are not checked.
RUST_VALUE_OPTIONS = {'--edition', '--crate-type', '--crate-name', '--cfg', '--check-cfg',
                      '-l', '-A', '-W', '-D', '-F', '--allow', '--warn', '--deny', '--forbid',
                      '--cap-lints', '--force-warn', '--print', '--explain', '--error-format',
                      '--json', '--color', '--remap-path-prefix', '--diagnostic-width',
                      '-o', '--out-dir', '--emit', '-Z'}


def rust_search_path(root, value, what):
    """-L's value: [kind=]path."""
    kind, sep, rest = value.partition('=')
    check_path(root, rest if sep and kind in RUST_LIB_KINDS else value, what)


def check_codegen(root, value):
    key, sep, rest = value.partition('=')
    # rustc reads '_' and '-' in a -C key alike (link_args is link-args).
    key = key.replace('_', '-')
    if key == 'linker':
        # The one linker that is accepted is the wrapper's own cc (beside this file), which the
        # wrapper sets last in any case; cargo-kernel names it as cargo's target linker so that
        # clippy's driver, which links build scripts in-process, takes it too.
        own = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cc'))
        given = value.partition('=')[2]
        if not given or os.path.realpath(given) != own:
            raise Refused(f'-C {value}: the wrapper sets the only linker')
    if key in ('linker-flavor', 'link-self-contained'):
        raise Refused(f'-C {value}: the wrapper links through its cc, which sets the only linker')
    if key == 'linker-plugin-lto' and sep and rest not in ('yes', 'y', 'on', 'true', 'no', 'n', 'off', 'false'):
        check_plugin(root, rest, '-C linker-plugin-lto')
    if key == 'incremental':
        raise Refused(f'-C {value}: a compiler cache is read as well as written, and one another '
                      'compiler made is an input nobody checked')
    if key == 'profile-use' and sep:
        check_path(root, rest, '-C profile-use')
    elif key == 'link-arg' and sep:
        check_args(root, [rest])
    elif key == 'link-args' and sep:
        check_args(root, rest.split())


def check_rustc(root, args, depth=0):
    if depth > 8:
        raise Refused('@file nested too deeply')
    i = 0
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if arg.startswith('@') and len(arg) > 1:
            shell = arg.startswith('@shell:')
            name = arg[len('@shell:'):] if shell else arg[1:]
            check_path(root, name, '@file')
            if os.path.isfile(name):
                with open(name, encoding='utf-8', errors='replace') as handle:
                    text = handle.read()
                check_rustc(root, shlex.split(text) if shell else text.splitlines(), depth + 1)
            i += 1
            continue
        if arg == '--sysroot' or arg.startswith('--sysroot='):
            raise Refused(f'{arg}: the wrapper sets the only sysroot')
        if arg == '-L':
            if nxt is not None:
                rust_search_path(root, nxt, '-L')
            i += 2
            continue
        if arg.startswith('-L'):
            rust_search_path(root, arg[2:], '-L')
        elif arg == '--extern':
            if nxt is not None and '=' in nxt:
                check_path(root, nxt.split('=', 1)[1], '--extern')
            i += 2
            continue
        elif arg.startswith('--extern='):
            value = arg[len('--extern='):]
            if '=' in value:
                check_path(root, value.split('=', 1)[1], '--extern')
        elif arg in ('-C', '--codegen'):
            if nxt is not None:
                check_codegen(root, nxt)
            i += 2
            continue
        elif arg.startswith('--codegen='):
            check_codegen(root, arg[len('--codegen='):])
        elif arg.startswith('-C'):
            check_codegen(root, arg[2:])
        elif arg == '--target':
            if nxt is not None and ('/' in nxt or nxt.endswith('.json')):
                check_path(root, nxt, '--target')
            i += 2
            continue
        elif arg.startswith('--target='):
            value = arg[len('--target='):]
            if '/' in value or value.endswith('.json'):
                check_path(root, value, '--target')
        elif arg in RUST_VALUE_OPTIONS:
            i += 2
            continue
        elif arg == '-' or not arg.startswith('-'):
            check_path(root, arg, 'input')
        i += 1


def main(argv):
    rust = len(argv) > 1 and argv[1] == '--rustc'
    if rust:
        argv = argv[:1] + argv[2:]
    if len(argv) < 2:
        print('usage: toolroot-args.py [--rustc] <root> [arguments...]', file=sys.stderr)
        return 2
    root = os.path.realpath(argv[1])
    try:
        if rust:
            check_rustc(root, argv[2:])
            return 0
        check_args(root, argv[2:])
    except Refused as refusal:
        print(f'toolroot-{"bin/rustc" if rust else "cc"}: refused: {refusal}', file=sys.stderr)
        return 1
    dropped = []
    for name in VARIABLES:
        value = os.environ.get(name)
        if value is None:
            continue
        kept = []
        for entry in value.split(':'):
            if not entry:
                continue
            if machine_path(root, entry):
                dropped.append(f'{name}={entry}')
            else:
                kept.append(entry)
        if kept:
            print(f'export {name}={shlex.quote(":".join(kept))}')
        else:
            print(f'unset {name}')
    if dropped:
        print('toolroot-cc: dropped search entries of the development machine: ' + ' '.join(dropped),
              file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
