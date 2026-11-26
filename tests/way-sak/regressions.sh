#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run existing kernel and desktop cases unchanged, with this unit's scratch.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-sak}
export WL_PROMPT_SCRATCH=$TMPDIR/prompt-regression
export WL_PROMPT_OUT=${WL_PROMPT_OUT:-$WL/local/build/way-sak-prompt-regression}
export WL_PROMPT_DESKTOP_OUT=${WL_PROMPT_DESKTOP_OUT:-local/build/way-sak-desktop-regression}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$WL_PROMPT_SCRATCH"
sh "$WL/tests/way-prompt/regressions.sh"
sh "$WL/tests/way-prompt/desktop-regression.sh"
sh "$WL/tests/way-prompt/run.sh"
sh "$WL/tests/way-sak/image-guard.sh"
