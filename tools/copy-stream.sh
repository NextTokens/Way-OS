#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copy standard input to standard output and to a file, in place of tee: byte for byte and line
# by line, by GNU sed, for the host's tee does not always copy a stream whole.
# Usage: <command> | sh tools/copy-stream.sh FILE
# Exit status: 0 when the whole input reached both; otherwise the copy's own, with its reason on
# standard error. A copy that failed still reads its input to the end, so that the command that
# writes it is not stopped by a closed pipe in the middle of its work.
set -u
[ "$#" -eq 1 ] || { echo "copy-stream: usage: copy-stream.sh FILE" >&2; exit 2; }
status=0
LC_ALL=C sed -u -n -e p -e 'w /dev/fd/3' 3> "$1" || status=$?
[ "$status" -ne 0 ] || exit 0
echo "copy-stream: the copy to $1 ended with status $status: it is not the whole stream" >&2
cat > /dev/null || true
exit "$status"
