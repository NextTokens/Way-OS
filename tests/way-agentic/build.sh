#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
cd "$WL"
export TMPDIR=${WL_AGENTIC_TEST_SCRATCH:-$WL/local/tmp/way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
payload=$TMPDIR/payload
out=${WL_AGENTIC_TEST_OUT:-$WL/local/build/way-agentic}
export WL_AGENTIC_SCRATCH=$TMPDIR WL_AGENTIC_OUT=$out/kernel
mkdir -p "$payload/bin" "$payload/agentic/examples" "$payload/systemd" "$payload/swtpm/lib"
sh services/agentic/build.sh kernel >&2
make -s -C services/auditlog OUT="$out/auditlog" KERNEL_SRC="$WL_KERNEL_SRC" >&2
make -s -C services BACKEND=kernel KERNEL_SRC="$WL_KERNEL_SRC" OUT="$out/gate-kernel" >&2
# The CLI itself is static and needs no provider transport library.
cc -static -O2 -g -std=gnu11 -Wall -Wextra -Werror -o "$payload/bin/ai" \
 services/ask/ai.c services/broker/protocol.c services/broker/questions.c services/compat/way_ipc.c services/compat/way_proc.c
cp "$out/kernel/bin/way-agentic" "$payload/agentic/"
cp "$out/auditlog/way-auditlog" "$payload/agentic/"
cp services/auditlog/way-auditlog.service services/auditlog/way-auditlog.sysusers "$payload/agentic/"
cp "$out/gate-kernel/bin/"* "$payload/bin/"
cp services/tools/way-agent-run "$payload/bin/"
cp services/systemd/way-w1-*.service "$payload/systemd/"
cp services/agentic/*.service services/agentic/way-action services/agentic/user-start services/agentic/user-runtime-clean services/agentic/user-failed services/agentic/50-way-agentic.rules services/agentic/install-guest.sh "$payload/agentic/"
cp services/agentic/examples/* "$payload/agentic/examples/"
cc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -I "$out/gate-kernel/include" \
 -o "$payload/bin/way-audit-verify" tests/way-audit/verify/*.c
cc -static -O2 -Wall -Wextra -Werror -I "$out/gate-kernel/include" \
 -o "$payload/bin/agentic-refusals" tests/way-agentic/refusals.c services/compat/way_rights_kernel.c services/compat/way_proc.c
cc -static -O2 -Wall -Wextra -Werror \
 -o "$payload/bin/agentic-pressure" tests/way-agentic/pressure.c
# No-provider answer route requires no curl, so use a static protocol server fixture.
cc -static -O2 -std=gnu11 -Wall -Wextra -Werror -o "$payload/bin/way-askd" \
 services/ask/ask.c services/broker/server.c services/broker/protocol.c services/broker/questions.c services/compat/way_ipc.c services/compat/way_proc.c
cc -static -O2 -std=gnu11 -Wall -Wextra -Werror -o "$payload/bin/no-provider-broker" \
 tests/way-agentic/no_provider.c services/broker/server.c services/broker/protocol.c services/broker/questions.c services/compat/way_ipc.c services/compat/way_proc.c
swtpm=${WL_SWTPM:-$(sh tools/toolroot-closure.sh --which swtpm)}
sh tools/toolroot-closure.sh --tool "$swtpm" --into "$payload/swtpm" >&2
cp tools/instance/payloads/way-agentic/*.sh "$payload/"
cp tools/instance/payloads/way-agentic/bases "$payload/"
cp tests/way-agentic/user-test.sh "$payload/"
chmod 755 "$payload/bin/"* "$payload/"*.sh
printf '%s\n' "$payload"
