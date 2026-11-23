#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Preserve the existing assertions with private initramfs and build paths.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out secureboot
export WL_KERNEL_OUT
export TMPDIR=$WL/local/tmp/way-secureboot
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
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
for pair in 'way-lsm normal' 'way-audit notpm' 'way-consent normal'; do
    set -- $pair
    sh "tests/$1/run.sh" "$2" > "$stage/$1.log" 2>&1 || { cat "$stage/$1.log"; exit 1; }
    grep -E 'WAY-.*(PASS|passed|tests|UNANCHORED)|run-vm: PASS' "$stage/$1.log"
done
echo "way-secureboot regressions: PASS ($stage)"
