#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copy standard input to standard output and to a file, in place of tee: tools/copy-stream.py,
# byte for byte as it arrives, in bounded memory (the host's tee does not always copy a stream
# whole).
# Usage: <command> | sh tools/copy-stream.sh FILE
# Exit status: 0 when the whole input reached both; otherwise not 0, with the reason on standard
# error. A copy that failed still reads its input to the end, so that the command that writes it
# is not stopped by a closed pipe in the middle of its work.
here=$(dirname -- "$0" && echo .)
here=${here%?}; here=${here%?}
exec python3 -I -B "$here/copy-stream.py" "$@"
