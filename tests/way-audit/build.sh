#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the guest payload for the Way audit chain tests: the verifier, the
# static test program and the guest's entry script.
#
# Usage: sh tests/way-audit/build.sh [normal|tamper|notpm]
#   WL_KERNEL_SRC   kernel tree that has the audit chain (default linux/)
#   WL_TEST_OUT     where to put the payload
#                   (default local/tmp/way-audit/payload-<mode>)
#   WL_SWTPM        the TPM emulator to put in the guest (default: the selected tool
#                   root's; under a non-default tool root it must lie inside it)
# Prints the payload directory. tests/way-audit/run.sh does the rest.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE="$WL/tests/way-audit"
MODE="${1:-normal}"
case "$MODE" in
normal|tamper|notpm) ;;
*) echo "build: mode must be normal, tamper or notpm" >&2; exit 2 ;;
esac
SRC="${WL_KERNEL_SRC:-$WL/linux}"
PAYLOAD="${WL_TEST_OUT:-$WL/local/tmp/way-audit/payload-$MODE}"
HEADERS="$WL/local/tmp/way-audit/include-$MODE"
TMPDIR="$WL/local/tmp/way-audit/compiler-$MODE"
mkdir -p "$TMPDIR"
export TMPDIR

fail() { echo "build: $*" >&2; exit 1; }
grep -q WAY_IOC_AUDIT_READ "$SRC/include/uapi/linux/way.h" 2>/dev/null ||
    fail "no audit chain in $SRC/include/uapi/linux/way.h (set WL_KERNEL_SRC)"

# Compiled against this fork's interface, not the host's: the two headers
# that define it are put in front of the host's kernel headers.
rm -rf "$PAYLOAD" "$HEADERS"
mkdir -p "$PAYLOAD" "$HEADERS/linux"
cp "$SRC/include/uapi/linux/way.h" "$SRC/include/uapi/linux/lsm.h" "$HEADERS/linux/"

CFLAGS="-static -O2 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-parameter -I $HEADERS -I $HERE/verify"

# The verifier: the tool an administrator runs, and the one the tests run.
# shellcheck disable=SC2086
gcc $CFLAGS -o "$PAYLOAD/way-audit-verify" "$HERE"/verify/*.c

# The test program shares the verifier's reading and checking code, and
# takes the security module's calls from the header its own tests use.
LIBRARY=$(ls "$HERE"/verify/*.c | grep -v way_audit_verify.c)
# shellcheck disable=SC2086
gcc $CFLAGS -pthread -I "$WL/tests/way-lsm/guest" -o "$PAYLOAD/way_audit_guest" \
    "$HERE"/guest/*.c $LIBRARY

# A TPM for the guest: the TPM emulator and the libraries it loads, copied
# in as files, the way mk-initramfs.sh copies BusyBox. It is started by
# test.sh and runs only inside the guest, behind the kernel's virtual TPM
# proxy; nothing of it runs on the host.
if [ "$MODE" != notpm ]; then
    SWTPM="${WL_SWTPM:-$(sh "$WL/tools/toolroot-closure.sh" --which swtpm)}"
    [ -x "$SWTPM" ] || fail "no TPM emulator at $SWTPM (set WL_SWTPM)"
    sh "$WL/tools/toolroot-closure.sh" --tool "$SWTPM" --into "$PAYLOAD/swtpm" >&2 ||
        fail "could not copy $SWTPM with its libraries from the selected tool root"
    [ -f "$PAYLOAD/swtpm/lib/ld-linux-x86-64.so.2" ] ||
        fail "could not find the dynamic loader $SWTPM needs"
    chmod -R a+rX "$PAYLOAD/swtpm"
fi

cp "$HERE/test.sh" "$PAYLOAD/"
echo "$MODE" > "$PAYLOAD/mode"
chmod 755 "$PAYLOAD" "$PAYLOAD/way-audit-verify" "$PAYLOAD/way_audit_guest" "$PAYLOAD/test.sh"
chmod 644 "$PAYLOAD/mode"
echo "$PAYLOAD"
