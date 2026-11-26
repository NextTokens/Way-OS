#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=${WL_AGENTIC_TEST_SCRATCH:-$WL/local/tmp/way-agentic} PYTHONDONTWRITEBYTECODE=1
export WL_AGENTIC_IMAGE_OUT=${WL_AGENTIC_IMAGE_OUT:-$WL/local/build/way-agentic/image}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# Run the existing image acceptance assertions in private scratch. Check
# that its card walk still waits for the visibly armed button, then exercise
# the Ask Bar action in another installed disk.
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
r,w=map(Path,sys.argv[1:])
def replace_one(source, old, new):
    count=source.count(old)
    if count != 1:
        raise SystemExit(f'image walker changed: expected one {old!r}, found {count}')
    return source.replace(old,new,1)
s=(r/'tests/way-image/walk.py').read_text()
s=replace_one(s,'ROOT = Path(__file__).resolve().parents[2]',f'ROOT = Path({str(r)!r})')
# The copy runs from scratch: a path it still took from its own place would point there, not
# into the checkout (tools/, for toolroot_path, once did), so after the swap no code may use
# __file__. Read from the parsed copy: a comment or a string that names it is no use (an
# f-string's field is code, and counts); a copy that does not parse is refused.
import ast
try:
    tree=ast.parse(s)
except SyntaxError as error:
    raise SystemExit(f'image walker changed: its copy does not parse ({error.msg}, line {error.lineno})')
if any(isinstance(node,ast.Name) and node.id=='__file__' for node in ast.walk(tree)):
    raise SystemExit('image walker changed: its copy still takes a path from its own place (__file__)')
if s.count("boot.wait_noun_armed('06-armed')") != 1 or \
   s.count('self.noun_visible(im, noun) and') != 1 or \
   s.count('g > r + 20 and g > b + 15') != 1:
    raise SystemExit('image walker no longer waits for visible consent arming')
(w/'image-walk.py').write_text(s)
PY
# The walk's scratch is this suite's (the walker reads WL_IMAGE_SCRATCH, on either base).
WL_IMAGE_SCRATCH=$TMPDIR python3 "$TMPDIR/image-walk.py" "$WL_AGENTIC_IMAGE_OUT/way-agentic.qcow2"
python3 "$WL/tests/way-agentic/image-action.py"
