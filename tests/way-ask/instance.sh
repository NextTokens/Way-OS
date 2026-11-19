#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Stage artifacts as files; installation and service changes happen only in QEMU.
# The guest needs pkexec, which the instance desktop layer carries from the archive snapshot
# (tools/instance/payloads/desktop): the suite boots that layer unless WL_INSTANCE_BASE names
# another, and fails by design on a base without pkexec (tests/way-ask/guest_modes.py).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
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
cp "$root/image/49-way-ai-setup.rules" "$root/image/way-ai-setup-wrapper.sh" "$work/payload/"
cc -static -O2 -Wall -Wextra -Werror "$root/tests/way-ask/trace_execs.c" \
    -o "$work/payload/bin/trace-execs"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=way-ai-test-ca \
    -keyout "$work/payload/ca.key" -out "$work/payload/ca.pem" > "$work/certificate.log" 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost \
    -keyout "$work/payload/server.key" -out "$work/payload/server.csr" >> "$work/certificate.log" 2>&1
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$work/payload/extensions"
openssl x509 -req -in "$work/payload/server.csr" -CA "$work/payload/ca.pem" \
    -CAkey "$work/payload/ca.key" -CAcreateserial -days 1 -extfile "$work/payload/extensions" \
    -out "$work/payload/server.pem" >> "$work/certificate.log" 2>&1
cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-cpp -I "$kernel_src/include/uapi" \
    -c "$root/services/compat/way_audit_kernel.c" -o "$work/ai_setup_audit.o"
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static \
    -C link-arg="$work/ai_setup_audit.o" "$root/image/ai_setup.rs" \
    -o "$work/payload/bin/way-ai-setup"
cc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-cpp -I "$kernel_src/include/uapi" \
    -o "$work/payload/bin/way-audit-verify" "$root/tests/way-audit/verify/"*.c
for name in wayllm-broker way-askd ai; do
    binary="$root/local/build/way-ask/product/bin/$name"
    cp "$binary" "$work/payload/bin/"
    ldd "$binary" | awk '$2 == "=>" && $3 ~ /^\// {print $3}
                         $1 ~ /^\/.*ld-linux/ {print $1}' |
    while IFS= read -r library; do cp -L "$library" "$work/payload/lib/"; done
done
WL=$root
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
export WL_INSTANCE_BASE=${WL_INSTANCE_BASE:-desktop}
flock "$root/local/locks/lane-heavy.lock" \
    sh "$root/tools/instance/run-instance.sh" "$work/payload"
