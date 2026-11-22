#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The argument rule of tools/toolroot-bin/cc under a NON-DEFAULT tool root.

Usage: toolroot-args.py <root> [compiler arguments...]

Refuses (status 1, one line naming the argument) any path the caller gives the compiler
that resolves PHYSICALLY (links and '..' followed) into the machine's own system folders
and not into the selected tool root. The machine's system folders are /usr, /lib, /lib32,
/lib64, /libx32, /opt and /etc: every folder the machine's GCC searches by default
(`gcc -v -E -` and `gcc -print-search-dirs`: /usr/lib/gcc/..., /usr/local/include,
/usr/include, /usr/lib/<multiarch>, /lib/<multiarch>, ...) lies under them. Paths anywhere
else (the project tree, scratch folders) are allowed.

Checked: -I -isystem -idirafter -iquote -L -B (joined or separate), -include -imacros,
-specs= / -specs, -T, -Wl,... (-L, -rpath-link, -T, --sysroot, -dynamic-linker inside it),
-Xlinker pairs (the same), and every input operand (sources, objects, archives, libraries
by path). A caller's --sysroot or -isysroot is refused (the wrapper sets the only one). An
@file is expanded here (shell-like quoting, as GCC reads it) and its content checked by the
same rule, recursively; it is passed on unchanged.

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
                 '-Xpreprocessor', '-u', '-e', '-wrapper', '-aux-info', '--param', '-dumpdir',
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


def check_linker(root, items, what):
    """Check linker arguments (from -Wl, or -Xlinker), as a list."""
    i = 0
    while i < len(items):
        item = items[i]
        nxt = items[i + 1] if i + 1 < len(items) else None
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
            check_path(root, arg.split('=', 1)[1], '-specs')
        elif arg in ('-specs', '--specs'):
            if nxt is not None:
                check_path(root, nxt, arg)
            i += 2
            continue
        elif arg.startswith('-Wl,'):
            check_linker(root, arg[4:].split(','), '-Wl')
        elif arg == '-Xlinker':
            if nxt is not None:
                pair = [nxt]
                if nxt in ('-L', '-rpath-link', '--rpath-link', '-T', '--script', '-dynamic-linker') \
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


def main(argv):
    if len(argv) < 2:
        print('usage: toolroot-args.py <root> [arguments...]', file=sys.stderr)
        return 2
    root = os.path.realpath(argv[1])
    try:
        check_args(root, argv[2:])
    except Refused as refusal:
        print(f'toolroot-cc: refused: {refusal}', file=sys.stderr)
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
