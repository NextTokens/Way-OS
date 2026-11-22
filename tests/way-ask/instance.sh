#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Stage artifacts as files; installation and service changes happen only in QEMU.
# The guest needs polkitd (pkcheck), which the instance desktop layer carries from the archive
# snapshot (tools/instance/payloads/desktop): the suite boots that layer unless WL_INSTANCE_BASE
# names another. It installs the setup socket and service as the image does
# (tests/way-ask/guest_modes.py, docs/interfaces/way-ai-modes.md).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
WL=$root
. "$WL/env.sh"
kernel_src=${WL_KERNEL_SRC:-$root/linux}
work="${WAY_ASK_SCRATCH:-$root/local/tmp/way-ask}/instance-$$"
mkdir -p "$work/payload/bin" "$work/payload/lib"
trap 'rm -f "${work:?}/payload/ca.key" "${work:?}/payload/server.key"' EXIT
export TMPDIR="$work"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
make -C "$root/services" -f broker/Makefile way-ask TEST_MOCK=0 EXTRA_CFLAGS=-Werror
cp "$root/tools/instance/payloads/way-ask/"* "$work/payload/"
cp "$root/tests/way-ask/guest_modes.py" "$work/payload/"
cp "$root/tests/way-ask/scan_readable.py" "$work/payload/"
cp "$root/image/49-way-ai-setup.rules" "$root/image/org.waylinux.ai-setup.policy" \
    "$root/image/guest/way-ai-setup.socket" "$root/image/guest/way-ai-setup@.service" "$work/payload/"
make -C "$root/services" BACKEND=kernel OUT="$work/w1" KERNEL_SRC="$kernel_src" > "$work/w1-build.log" 2>&1 ||
    { cat "$work/w1-build.log"; exit 1; }
cp "$work/w1/bin/way-launch" "$work/payload/bin/"
cc -static -O2 -Wall -Wextra -Werror "$root/tests/way-ask/trace_execs.c" \
    -o "$work/payload/bin/trace-execs"
"$root/tools/toolroot-bin/openssl" req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=way-ai-test-ca \
    -keyout "$work/payload/ca.key" -out "$work/payload/ca.pem" > "$work/certificate.log" 2>&1
"$root/tools/toolroot-bin/openssl" req -newkey rsa:2048 -nodes -subj /CN=localhost \
    -keyout "$work/payload/server.key" -out "$work/payload/server.csr" >> "$work/certificate.log" 2>&1
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$work/payload/extensions"
"$root/tools/toolroot-bin/openssl" x509 -req -in "$work/payload/server.csr" -CA "$work/payload/ca.pem" \
    -CAkey "$work/payload/ca.key" -CAcreateserial -days 1 -extfile "$work/payload/extensions" \
    -out "$work/payload/server.pem" >> "$work/certificate.log" 2>&1
# The setup service, its client and the audit verifier as their recipe builds them
# (image/programs.sh, image/programs.policy).
sh "$root/image/programs.sh" OUT="$work/image" KERNEL_SRC="$kernel_src" > "$work/image-build.log" 2>&1 ||
    { cat "$work/image-build.log"; exit 1; }
cp "$work/image/bin/way-ai-setup" "$work/image/bin/way-ai-setup-client" "$work/image/bin/way-audit-verify" \
    "$work/payload/bin/"
# Their shared libraries and loader from the selected tool root (tools/toolroot-closure.sh).
product="$root/local/build/way-ask/product/bin"
sh "$root/tools/toolroot-closure.sh" "$product/wayllm-broker" "$product/way-askd" "$product/ai" \
    --into "$work/payload/bin" --lib "$work/payload/lib" >&2
WL=$root
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export WL_INSTANCE_BASE=${WL_INSTANCE_BASE:-desktop}
flock "$root/local/locks/lane-heavy.lock" \
    sh "$root/tools/instance/run-instance.sh" "$work/payload"
