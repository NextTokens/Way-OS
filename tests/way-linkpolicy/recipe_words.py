#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The Debian measurement builds each recipe as the image does: its link words are the image's.

  python3 -I tests/way-linkpolicy/recipe_words.py [<measurement payload> [<image build>]]

The defaults are tests/way-linkpolicy/guest/run.sh (the payload of tests/way-linkpolicy/debian.sh)
and image/guest-build.sh (the image's own build in the builder guest). In each file every
`recipe <name> ...` call is read (its continued lines joined, split as sh splits words), and its
link words are taken: the assignments LINK=, OPENSSL_ROOT=, CRYPTO= and CRYPTO_LIBS=, which
decide how a recipe links (static or dynamic, and against which crypto library). Each recipe the
image build calls must be called by the measurement with exactly the same link words: a
measurement that leaves out LINK=dynamic, or forces a static crypto library, measures a build the
image does not ship (the ten rows of a run-B step). A recipe of the image build the measurement
does not call is a fault too. One line per recipe, "ok <name> <words>" or "FAIL <name>: ...";
exit status 0 when none failed, 1 otherwise, 2 when a file cannot be read or holds no recipe.
"""
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEYS = ('LINK', 'OPENSSL_ROOT', 'CRYPTO', 'CRYPTO_LIBS')


def recipes(path):
    """{name: sorted link words} of every recipe call in the shell file <path>."""
    try:
        text = Path(path).read_text(encoding='utf-8')
    except OSError as error:
        sys.exit(f'recipe-words: {path} cannot be read ({error.strerror})')
    lines, joined = [], ''
    for line in text.splitlines():
        if line.rstrip().endswith('\\'):
            joined += line.rstrip()[:-1] + ' '
            continue
        lines.append(joined + line)
        joined = ''
    found = {}
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith('recipe ') or stripped.startswith('recipe()'):
            continue
        try:
            words = shlex.split(stripped, comments=True)
        except ValueError as error:
            sys.exit(f'recipe-words: {path}: a recipe line sh cannot split ({error}): {stripped}')
        if len(words) < 2:
            continue
        name = words[1]
        if name in found:
            sys.exit(f'recipe-words: {path}: the recipe {name} is called twice')
        found[name] = sorted(w for w in words[2:] if w.split('=', 1)[0] in KEYS and '=' in w)
    if not found:
        sys.exit(f'recipe-words: {path} calls no recipe')
    return found


def main():
    if len(sys.argv) > 3:
        sys.exit(__doc__.split('\n\n')[1])
    measurement = sys.argv[1] if len(sys.argv) > 1 else ROOT / 'tests/way-linkpolicy/guest/run.sh'
    image = sys.argv[2] if len(sys.argv) > 2 else ROOT / 'image/guest-build.sh'
    measured, shipped = recipes(measurement), recipes(image)
    failed = 0
    for name in sorted(shipped):
        want = shipped[name]
        if name not in measured:
            print(f'recipe-words: FAIL {name}: the image build calls it, the measurement does not')
            failed += 1
        elif measured[name] != want:
            print(f'recipe-words: FAIL {name}: the measurement links with {measured[name] or "no link word"}, '
                  f'the image build with {want or "no link word"}')
            failed += 1
        else:
            print(f'recipe-words: ok {name} {" ".join(want) or "(no link word)"}')
    print(f'recipe-words: {failed} of {len(shipped)} recipes differ')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
