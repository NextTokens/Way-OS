#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The build precedes the lane lock; each instance boot takes it once.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$(sh "$WL/tests/way-redteam3/new-run-dir.sh" answer-restarts)
echo "way-redteam3 run dir: $TMPDIR"
mkdir -p "$TMPDIR/payload/bin" "$TMPDIR/payload/lib"
make -C "$WL/services" -f broker/Makefile way-ask TEST_MOCK=1 \
	OUT_ROOT="$WL/local/build/way-redteam3-ask" EXTRA_CFLAGS=-Werror
cp "$WL/tools/instance/payloads/way-ask/"* "$TMPDIR/payload/"
cp "$WL/tests/way-redteam3/answer-restart-test.sh" "$TMPDIR/payload/test.sh"
# The shared way-ask payload's run.sh also installs the AI setup service (helper, client,
# launcher, polkit action and rule, socket units) and gives the broker a test CA: staged here as
# tests/way-ask/instance.sh stages them. The CA's key never leaves this folder.
kernel_src=${WL_KERNEL_SRC:-$WL/linux}
trap 'rm -f "${TMPDIR:?}/payload/ca.key"' EXIT
cp "$WL/image/49-way-ai-setup.rules" "$WL/image/org.waylinux.ai-setup.policy" \
	"$WL/image/guest/way-ai-setup.socket" "$WL/image/guest/way-ai-setup@.service" "$TMPDIR/payload/"
make -C "$WL/services" BACKEND=kernel OUT="$TMPDIR/w1" KERNEL_SRC="$kernel_src" > "$TMPDIR/w1-build.log" 2>&1 ||
	{ cat "$TMPDIR/w1-build.log"; exit 1; }
cp "$TMPDIR/w1/bin/way-launch" "$TMPDIR/payload/bin/"
"$WL/tools/toolroot-bin/openssl" req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=way-ai-test-ca \
	-keyout "$TMPDIR/payload/ca.key" -out "$TMPDIR/payload/ca.pem" > "$TMPDIR/certificate.log" 2>&1
rm -f "$TMPDIR/payload/ca.key"
cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-cpp -I "$kernel_src/include/uapi" \
	-c "$WL/services/compat/way_audit_kernel.c" -o "$TMPDIR/ai_setup_audit.o"
cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-cpp -I "$kernel_src/include/uapi" \
	-c "$WL/image/ai_setup_peer.c" -o "$TMPDIR/ai_setup_peer.o"
# The C objects as an archive, as image/programs.sh links them: rustc places a native library
# before the C library, which a static link with GNU ld needs (an object given as a link
# argument comes after it).
mkdir -p "$TMPDIR/aisetup-lib"
rm -f "$TMPDIR/aisetup-lib/libaisetup.a"
ar rcs "$TMPDIR/aisetup-lib/libaisetup.a" "$TMPDIR/ai_setup_audit.o" "$TMPDIR/ai_setup_peer.o"
toolroot_sh "$WL/tools/toolroot-bin/rustc" --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static \
	-L "$TMPDIR/aisetup-lib" -l static=aisetup "$WL/image/ai_setup.rs" \
	-o "$TMPDIR/payload/bin/way-ai-setup"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror "$WL/image/ai_setup_client.c" \
	-o "$TMPDIR/payload/bin/way-ai-setup-client"
ask_bin="$WL/local/build/way-redteam3-ask/plain/bin"
sh "$WL/tools/toolroot-closure.sh" "$ask_bin/wayllm-broker" "$ask_bin/way-askd" "$ask_bin/ai" \
	--into "$TMPDIR/payload/bin" --lib "$TMPDIR/payload/lib" >&2
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
for mode in route broker; do
	printf '%s\n' "$mode" > "$TMPDIR/payload/mode"
	{ flock "$WL/local/locks/lane-heavy.lock" \
		sh "$WL/tools/instance/run-instance.sh" "$TMPDIR/payload" 2>&1 || echo $? > "$TMPDIR/$mode.status"; } |
		sh "$WL/tools/copy-stream.sh" "$TMPDIR/$mode.log"
	[ ! -s "$TMPDIR/$mode.status" ] || exit "$(cat "$TMPDIR/$mode.status")"
done
sh "$WL/tests/way-redteam3/judge.sh" answer-restarts "$TMPDIR/route.log" "$TMPDIR/broker.log"
