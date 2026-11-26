#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile a tool-root section's Python trees to bytecode, at fetch time, before sealing.

Usage (run by the section's OWN python3.13, through its own loader; tools/fetch-toolroot.py
starts it so, with PYTHONHASHSEED=0 and nothing else in the environment):
    python3.13 -P -s -S -B toolroot-bytecode.py <section folder> <tree>...

Each <tree> is a folder relative to <section folder> (usr/lib/python3.13,
usr/lib/python3/dist-packages). Every regular .py file under it, never a symbolic link and never
a file under a linked folder, is compiled to its __pycache__/<name>.cpython-313.pyc with the
invalidation mode UNCHECKED_HASH: the interpreter loads it without comparing it to its source,
so a read-only root needs no writable cache and no call ever compiles the standard library.
The file name compiled into the code is the source's path relative to the section folder (the
import system puts the real path in at load time), so the bytes do not depend on where the root
is fetched: the same sources compile to the same bytes, in sorted order, one file at a time.
A source that does not compile is left without bytecode and named on stderr.

Output: one line per written file, "<pyc relative to the section folder>", sorted; exit status
0, or 1 with the reason on stderr (nothing is cleaned up: the caller drops the staging root).
"""
import importlib.util
import os
import py_compile
import stat
import sys


def compile_tree(section, tree, written, skipped):
    top = os.path.join(section, tree)
    st = os.lstat(top)
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f'toolroot-bytecode: {tree} is not a folder')
    for here, dirs, files in os.walk(top, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__' and
                         not os.path.islink(os.path.join(here, d)))
        for name in sorted(files):
            if not name.endswith('.py'):
                continue
            source = os.path.join(here, name)
            if not stat.S_ISREG(os.lstat(source).st_mode):
                continue
            rel = os.path.relpath(source, section)
            cfile = importlib.util.cache_from_source(source)
            try:
                py_compile.compile(source, cfile=cfile, dfile=rel, doraise=True, optimize=0,
                                   invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
            except py_compile.PyCompileError as error:
                skipped.append(f'{rel}: {error.exc_type_name}')
                continue
            written.append(os.path.relpath(cfile, section))


def main(argv):
    if len(argv) < 2:
        print('usage: toolroot-bytecode.py <section folder> <tree>...', file=sys.stderr)
        return 2
    if sys.implementation.cache_tag != 'cpython-313':
        print(f'toolroot-bytecode: run by {sys.implementation.cache_tag}, not the section\'s '
              'python3.13', file=sys.stderr)
        return 1
    if sys.flags.optimize or os.environ.get('PYTHONHASHSEED') != '0':
        print('toolroot-bytecode: needs PYTHONHASHSEED=0 and no -O', file=sys.stderr)
        return 1
    os.umask(0o022)
    section = os.path.realpath(argv[0])
    written, skipped = [], []
    for tree in argv[1:]:
        if os.path.isabs(tree) or '..' in tree.split('/'):
            print(f'toolroot-bytecode: {tree} is not a folder inside the section', file=sys.stderr)
            return 1
        compile_tree(section, tree, written, skipped)
    for line in skipped:
        print(f'toolroot-bytecode: not compiled: {line}', file=sys.stderr)
    for rel in sorted(written):
        print(rel)
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
