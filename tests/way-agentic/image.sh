#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-agentic PYTHONDONTWRITEBYTECODE=1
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
s=replace_one(s,"ROOT / 'local/tmp/way-image'", "ROOT / 'local/tmp/way-agentic'")
armed="shot = boot.shot('06-armed')"
if s.count(armed) != 1 or s.count('consent button never became visibly armed') != 1 or \
   s.count('if g > r + 20 and g > b + 15:') != 1:
    raise SystemExit('image walker no longer waits for visible consent arming')
(w/'image-walk.py').write_text(s)
PY
python3 "$TMPDIR/image-walk.py" "$WL/local/build/way-agentic/image/way-agentic.qcow2"
python3 "$WL/tests/way-agentic/image-action.py"
