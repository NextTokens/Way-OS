#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=$WL/local/tmp/way-agentic
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
python3 - "$WL" "$TMPDIR" <<'PY'
from pathlib import Path
import sys
r,w=map(Path,sys.argv[1:])
sys.path.insert(0,str(r/'tools'))
from rewrite import Rewrites
rw=Rewrites('tests/way-agentic/w1.sh')
s=rw.sub((r/'tests/way-w1/build.sh').read_text(),'WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}',f'WL="{r}"')
s=rw.sub(s,'$WL/local/tmp/way-w1','$WL/local/tmp/way-agentic/w1')
s=rw.sub(s,'BACKEND=kernel KERNEL_SRC=','BACKEND=kernel OUT="$WL/local/build/way-agentic/existing-w1" KERNEL_SRC=')
s=rw.sub(s,'"$WL"/local/build/way-services/kernel/bin/*','"$WL"/local/build/way-agentic/existing-w1/bin/*')
s=rw.sub(s,'HEADERS=$WL/local/build/way-services/kernel/include','HEADERS=$WL/local/build/way-agentic/existing-w1/include')
rw.check()
(w/'w1-build.sh').write_text(s)
PY
payload=$(sh "$TMPDIR/w1-build.sh")
# The W1 payload's own lines (tools/instance/payloads/way-w1/test.sh, tests/way-w1/probe.c): its
# fixed PASS lines, the last after the instance gate (tools/instance/guest-lines.sh).
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-agentic-w1 INSTANCE_FAILED='WAY-W1 FAILED'
instance_boot way-agentic-w1 "$payload" 'WAY-W1 PASS real card, approval, redemption, systemd restart and repeated poll
WAY-W1 PASS agent identity, forged rights, device authority and Landlock isolation
WAY-W1 PASS TasksMax refuses fork at the cgroup boundary
WAY-W1 PASS MemoryMax kills the allocation worker; supervisor survives
WAY-W1 PASS Way refuses module, BPF, cross-principal signal/trace with root capabilities
WAY-W1 PASS trusted negative controls succeed
WAY-W1 PASS unapproved, foreign-requester and replay redemption refused; executor remains closed
WAY-W1 PASS chain contains all transitions and refusal kinds; records=[0-9]+
WAY-W1 PASS full instance gate; TPM VERIFIED'
printf 'way-agentic-w1: PASS (%s)\n' "$instance_console"
