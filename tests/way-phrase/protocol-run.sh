#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/env.sh"
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=${WL_PHRASE_SCRATCH:-$WL/local/tmp/way-phrase}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
payload=$TMPDIR/protocol-payload
out=$WL/local/build/way-phrase/w1
mkdir -p "$payload" "$out"
# way-phrase as its recipe builds it (desktop/prompt/build.sh, image/programs.policy).
sh desktop/prompt/build.sh OUT="$WL/local/build/way-phrase/prompt" KERNEL_SRC="$WL_KERNEL_SRC" >/dev/null
cp "$WL/local/build/way-phrase/prompt/pam/way-phrase" "$payload/way-phrase"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror \
    tests/way-phrase/agent-probe.c -o "$payload/phrase-agent-probe"
make -C services BACKEND=kernel OUT="$out" KERNEL_SRC="$WL_KERNEL_SRC" >/dev/null
cp "$out/bin/way-launch" "$payload/way-launch"
awk '/^auth required pam_faillock.so preauth/{copy=1} copy {if ($0=="PAM") exit; print}' \
    image/guest/provision-prompt.sh > "$payload/way-phrase.pam"
test -s "$payload/way-phrase.pam"
cp tests/way-phrase/protocol.py tests/way-phrase/protocol-test.sh "$payload/"
cp tests/way-phrase/bases "$payload/"
cp desktop/prompt/way-phrase.service "$payload/"
cp "$payload/protocol-test.sh" "$payload/test.sh"
printf '#!/bin/sh\nset -eu\ncd /way/payload\nexec sh ./test.sh\n' > "$payload/run.sh"
WL_INSTANCE_BASE=desktop WL_VM_SECONDS=180 sh tools/instance/run-instance.sh "$payload"
