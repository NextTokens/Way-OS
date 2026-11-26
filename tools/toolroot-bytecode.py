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

    python3.13 -P -s -S -B -X pycache_prefix=<empty folder> toolroot-bytecode.py --verify \
        <section folder> <pyc>...
compiles, in memory, the source of each <pyc> (relative to the section folder; the source is
the regular .py beside its __pycache__ folder) exactly as the fetch did, and prints
"<pyc> <sha256 of those bytes>" for each ("<pyc> -" when it has no regular source), writing nothing (tools/toolroot-origin.py compares the
digest with the file's). The pycache prefix names an empty folder, so this interpreter imports
its own standard library from source as the fetch-time one did (its bytecode did not exist
yet): the bytes compiled for a module can depend on how the compiler's own modules were loaded.
"""
import importlib.machinery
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


def verify(section, rels):
    """The digest of the bytes the fetch writes for each <pyc> (relative to <section>)."""
    import hashlib
    out = []
    for rel in rels:
        head, name = os.path.split(rel)
        stem = name[:-len('.cpython-313.pyc')] if name.endswith('.cpython-313.pyc') else ''
        if os.path.basename(head) != '__pycache__' or not stem or os.path.isabs(rel) or \
                '..' in rel.split('/'):
            raise SystemExit(f'toolroot-bytecode: {rel} is not bytecode of the section')
        source_rel = os.path.join(os.path.dirname(head), stem + '.py')
        source = os.path.join(section, source_rel)
        try:
            regular = stat.S_ISREG(os.lstat(source).st_mode)
        except OSError:
            regular = False
        if not regular:
            out.append(f'{rel} -')  # no regular source: nothing it could be the bytecode of
            continue
        with open(source, 'rb') as handle:
            data = handle.read()
        # What py_compile.compile() does with these arguments, without writing the file.
        loader = importlib.machinery.SourceFileLoader('<py_compile>', source)
        code = loader.source_to_code(data, source_rel, _optimize=0)
        pyc = importlib._bootstrap_external._code_to_hash_pyc(
            code, importlib.util.source_hash(data), False)
        out.append(f'{rel} {hashlib.sha256(pyc).hexdigest()}')
    return out


def main(argv):
    if argv[:1] == ['--verify']:
        if len(argv) < 3 or sys.implementation.cache_tag != 'cpython-313' or sys.flags.optimize or \
                os.environ.get('PYTHONHASHSEED') != '0' or not sys.dont_write_bytecode or \
                not sys.pycache_prefix or os.listdir(sys.pycache_prefix):
            print('toolroot-bytecode: --verify needs the section\'s python3.13 with -B, no -O, '
                  'PYTHONHASHSEED=0 and -X pycache_prefix=<an empty folder>', file=sys.stderr)
            return 1
        for line in verify(os.path.realpath(argv[1]), argv[2:]):
            print(line)
        return 0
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
