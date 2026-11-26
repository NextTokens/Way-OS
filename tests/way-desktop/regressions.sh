#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Existing judges; only private scratch/output names differ, to avoid collisions.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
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
# The stage holds the whole tracked tools/ tree of this checkout, modes kept: a staged suite
# cannot lack a file of it, whatever form its reference takes. Of tests/, only the folders of
# the suites it runs (tests/way-tools/run.sh, section 18, checks both).
git -C "$WL" ls-files --error-unmatch tools/run-vm.sh > /dev/null
git -C "$WL" ls-files -z tools | tar -C "$WL" --null -T - -cf - | tar -C "$stage" -xpf -
[ -f "$stage/tools/run-vm.sh" ]
cp -R "$WL/tests/way-lsm" "$WL/tests/way-audit" "$WL/tests/way-consent" "$stage/tests/"
# The staged wrappers select the same Debian tool root as this checkout.
if [ -d "$WL/local/toolroot-debian" ]; then
    _tr=$(CDPATH= cd -P -- "$WL/local/toolroot-debian" && pwd -P && echo .)
    _tr=${_tr%?}; _tr=${_tr%?}
    ln -s "$_tr" "$stage/local/toolroot-debian"
fi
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
