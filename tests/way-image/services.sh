#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing W1 assertions and broker scenarios, with private drivers and outputs.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export WAY_IMAGE_ROOT=$WL WAY_IMAGE_WORK=$WL/local/tmp/way-image/services-$$
export TMPDIR=$WAY_IMAGE_WORK
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
mkdir -p "$TMPDIR"
python3 - <<'PY'
import os
import sys
from pathlib import Path
root, work = map(Path, (os.environ['WAY_IMAGE_ROOT'], os.environ['WAY_IMAGE_WORK']))
sys.path.insert(0, str(root / 'tools'))
from rewrite import Rewrites
rw = Rewrites('tests/way-image/services.sh')
s = (root / 'tests/way-w1/build.sh').read_text()
s = rw.sub(s, 'WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}', 'WL="$WAY_IMAGE_ROOT"')
s = rw.sub(s, '$WL/local/tmp/way-w1', '$WAY_IMAGE_WORK/w1')
s = rw.sub(s, 'BACKEND=kernel KERNEL_SRC=', 'BACKEND=kernel OUT="$WAY_IMAGE_WORK/w1-build" KERNEL_SRC=')
s = rw.sub(s, '"$WL"/local/build/way-services/kernel/bin/*', '"$WAY_IMAGE_WORK"/w1-build/bin/*')
s = rw.sub(s, 'HEADERS=$WL/local/build/way-services/kernel/include', 'HEADERS=$WAY_IMAGE_WORK/w1-build/include')
rw.check()
(work / 'w1-build.sh').write_text(s)
PY
payload=$(sh "$TMPDIR/w1-build.sh")
# The W1 payload passes on its own lines (tools/instance/payloads/way-w1/test.sh,
# tests/way-w1/probe.c: its fixed PASS lines, the last after the instance gate), the runner's
# output kept in w1.log (tools/instance/guest-lines.sh).
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE='way-image services' INSTANCE_FAILED='WAY-W1 FAILED' GUEST_LINES_OUT=$TMPDIR/w1.log
instance_boot way-image-services-w1 "$payload" 'WAY-W1 PASS real card, approval, redemption, systemd restart and repeated poll
WAY-W1 PASS agent identity, forged rights, device authority and Landlock isolation
WAY-W1 PASS TasksMax refuses fork at the cgroup boundary
WAY-W1 PASS MemoryMax kills the allocation worker; supervisor survives
WAY-W1 PASS Way refuses module, BPF, cross-principal signal/trace with root capabilities
WAY-W1 PASS trusted negative controls succeed
WAY-W1 PASS unapproved, foreign-requester and replay redemption refused; executor remains closed
WAY-W1 PASS chain contains all transitions and refusal kinds; records=[0-9]+
WAY-W1 PASS full instance gate; TPM VERIFIED' > /dev/null
GUEST_LINES_OUT=
# The AI suite runs as it is (no copy to rewrite), with this run's build folder. Its scratch is
# its own (local/tmp/way-ask/run-<pid>, private to the run): its test socket lies in it, and a
# Unix socket's path is at most 107 bytes, which a scratch inside this run's folder can exceed.
WAY_ASK_OUT_ROOT=$WAY_IMAGE_WORK/ask-build \
    sh "$WL/tests/way-ask/run.sh" > "$TMPDIR/ask.log" 2>&1 || { cat "$TMPDIR/ask.log"; exit 1; }
grep -E 'PASS|VERIFIED' "$TMPDIR/w1.log" "$TMPDIR/ask.log"
echo "way-image services: PASS ($instance_console, $TMPDIR)"
