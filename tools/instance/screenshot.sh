#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Take a picture of a running instance's display, from outside the instance.
#
# The instance must have been started with WL_INSTANCE_DISPLAY=1, which leaves
# QEMU's control socket (qmp.sock) next to its serial log. QEMU writes the
# picture itself; nothing is shown on this machine and no window is involved.
# Usage: sh tools/instance/screenshot.sh <run directory> <file.png>
set -eu

fail() { echo "screenshot: $*" >&2; exit 1; }
[ $# -eq 2 ] || fail "usage: screenshot.sh <run directory> <file.png>"
SOCKET="$1/qmp.sock"
FILE="$2"
case "$FILE" in /*) ;; *) FILE="$PWD/$FILE" ;; esac
case "$FILE" in *[\"\\]*) fail "the file name must not contain quotes or backslashes" ;; esac
[ -S "$SOCKET" ] || fail "no control socket at $SOCKET (start the instance with WL_INSTANCE_DISPLAY=1)"

# socat waits two seconds after the last command for QEMU's answers; it connects from inside the
# run folder, whose own path may be longer than a Unix socket's address holds (107 bytes).
answers=$(printf '%s\n' '{"execute":"qmp_capabilities"}' \
    "{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"$FILE\",\"format\":\"png\"}}" |
    (cd "$1" && socat -t 2 - UNIX-CONNECT:qmp.sock))
case "$answers" in *'"error"'*) fail "QEMU refused: $answers" ;; esac
[ -s "$FILE" ] || fail "QEMU wrote no picture to $FILE"
echo "screenshot: $FILE"
