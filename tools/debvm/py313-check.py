# SPDX-License-Identifier: GPL-3.0-or-later
"""Every tracked Python file of a checkout, compiled by the interpreter that runs this (in the
clean Debian 13 VM, Debian's python3, 3.13), without writing a byte-code file; and the imports of
modules this interpreter does not have (compression.zstd came with 3.14), each named with its
file and line (a finding to report: the file may still run where it adds a stand-in to its path).
Prints one line per finding and a total; exits 1 when a file does not compile.

    python3 -I -B py313-check.py <checkout>
"""
import ast
import importlib.util
import subprocess
import sys

# Standard modules newer than 3.13: 3.13's list of standard names does not hold them yet.
NEWER = {'compression', 'annotationlib'}


def missing(name):
    """True when the top module of an absolute import cannot be found by this interpreter."""
    try:
        return importlib.util.find_spec(name) is None
    except (ImportError, ValueError):
        return True


def main():
    root = sys.argv[1]
    files = subprocess.run(['git', '-C', root, 'ls-files', '-z', '--', '*.py'], check=True,
                           capture_output=True).stdout.decode().split('\0')
    files = [f for f in files if f]
    broken = absent = 0
    for name in files:
        try:
            with open(f'{root}/{name}', 'rb') as handle:
                tree = ast.parse(handle.read(), name)
        except (SyntaxError, ValueError) as error:
            print(f'py313: does not compile: {name}: {error}')
            broken += 1
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for module in names:
                # Only the standard library's own packages: a project module is found by its path.
                top = module.split('.')[0]
                if (top in sys.stdlib_module_names or top in NEWER) and missing(module):
                    print(f'py313: no module {module} in Python {sys.version.split()[0]}: {name}:{node.lineno}')
                    absent += 1
    print(f'py313: {len(files)} files, {broken} do not compile, {absent} imports of missing standard modules'
          f' (Python {sys.version.split()[0]})')
    return 1 if broken else 0


if __name__ == '__main__':
    sys.exit(main())
