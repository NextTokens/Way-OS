#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing judges; only private scratch/output names differ, to avoid collisions.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-desktop
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
mkdir -p "$TMPDIR"
WL_SERVICE_TEST_ROOT=$TMPDIR sh "$WL/tests/way-services/run.sh" > "$TMPDIR/services.log" 2>&1 || { cat "$TMPDIR/services.log"; exit 1; }
# The answer suite has a fixed scratch path. Preserve its commands and cases;
# relocate only its root lookup and scratch, as the kernel regression fixtures do.
export WL_DESKTOP_SOURCE_ROOT=$WL
sed -e 's@^root=.*@root=$WL_DESKTOP_SOURCE_ROOT@' \
    -e 's@local/tmp/way-ask/run-@local/tmp/way-desktop/a-@' \
    "$WL/tests/way-ask/run.sh" > "$TMPDIR/ask-run.sh"
sh "$TMPDIR/ask-run.sh" > "$TMPDIR/ask.log" 2>&1 || { cat "$TMPDIR/ask.log"; exit 1; }
stage=$TMPDIR/regressions-$$
mkdir -p "$stage/tests" "$stage/tools/guest" "$stage/local/build"
# The staged suites boot through tools/instance/guest-lines.sh, which keeps the runner's output
# with tools/copy-stream.sh. Every file they source or run is in the stage, also those of the
# paths these runs do not take: the pinned image's own kernel (tools/kernel-guest-verify.sh) and
# the TPM emulator's copy (tests/way-audit/build.sh). tests/way-tools/run.sh checks the list.
mkdir -p "$stage/tools/instance/debian"
cp "$WL/tools/instance/guest-lines.sh" "$WL/tools/instance/base.sh" "$stage/tools/instance/"
cp "$WL/tools/instance/debian/image-kernel.sh" "$stage/tools/instance/debian/"
cp "$WL/tools/copy-stream.sh" "$WL/tools/toolroot-closure.sh" "$stage/tools/"
cp -R "$WL/tests/way-lsm" "$WL/tests/way-audit" "$WL/tests/way-consent" "$stage/tests/"
cp "$WL/tools/run-vm.sh" "$WL/tools/kernel-guest-verify.sh" "$WL/tools/copy-stream.py" "$WL/tools/run-session.py" "$WL/tools/run-session.sh" "$WL/tools/run-reasons.sh" "$WL/tools/judge-boot.sh" "$WL/tools/judge-log.sh" "$WL/tools/kernel-log.allow" \
    "$WL/tools/mk-initramfs.sh" "$WL/tools/kernel-out.sh" "$WL/tools/toolroot-select.sh" "$WL/tools/toolroot-path.sh" "$WL/tools/toolroot-run.sh" "$stage/tools/"
# The boot check's own inputs (tools/kernel-guest-verify.sh --boot, which the staged runners call):
# the builder's rule and the image pins of the boot kernel chain.
mkdir -p "$stage/tools/instance/debian"
cp "$WL/tools/kernel-builder.sh" "$stage/tools/"
cp "$WL/tools/instance/base.sh" "$stage/tools/instance/"
cp "$WL/tools/instance/debian/image.env" "$WL/tools/instance/debian/image-kernel.sh" "$stage/tools/instance/debian/"
cp -R "$WL/tools/toolroot-bin" "$stage/tools/"
# The staged wrappers select the same Debian tool root as this checkout.
[ ! -d "$WL/local/toolroot-debian" ] || ln -s "$(cd "$WL/local/toolroot-debian" && pwd -P)" "$stage/local/toolroot-debian"
# The stage's builders source env.sh and take the selected tool root's compilers, as the
# checkout's do: its copy, with the selected root named by its absolute path.
cp "$WL/env.sh" "$stage/"
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
export WL_TOOLROOT="$WL_TOOLROOT_SELECTED"
cp "$WL/tools/guest/init" "$WL/tools/guest/handover.c" "$stage/tools/guest/"
cd "$stage"
sh tests/way-lsm/run.sh normal > "$stage/lsm.log" 2>&1 || { cat "$stage/lsm.log"; exit 1; }
sh tests/way-audit/run.sh notpm > "$stage/audit.log" 2>&1 || { cat "$stage/audit.log"; exit 1; }
sh tests/way-consent/run.sh normal > "$stage/consent.log" 2>&1 || { cat "$stage/consent.log"; exit 1; }
for log in "$TMPDIR/services.log" "$TMPDIR/ask.log" "$stage/lsm.log" "$stage/audit.log" "$stage/consent.log"; do
    echo "Results: $log"
    tail -4 "$log"
done
printf 'Desktop regressions: PASS (%s)\n' "$stage"
