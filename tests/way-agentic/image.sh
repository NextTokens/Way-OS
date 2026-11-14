#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-agentic PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# First run the existing image acceptance assertions unchanged, changing only
# scratch paths. Then exercise the new Ask Bar action in another installed disk.
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
r,w=map(Path,sys.argv[1:])
s=(r/'tests/way-image/walk.py').read_text().replace('ROOT = Path(__file__).resolve().parents[2]',f'ROOT = Path({str(r)!r})')
s=s.replace("ROOT / 'local/tmp/way-image'", "ROOT / 'local/tmp/way-agentic'")
(w/'image-walk.py').write_text(s)
PY
python3 "$TMPDIR/image-walk.py" "$WL/local/build/way-agentic/image/way-agentic.qcow2"
python3 "$WL/tests/way-agentic/image-action.py"
