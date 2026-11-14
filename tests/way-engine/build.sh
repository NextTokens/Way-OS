#!/bin/sh
# Build the guest payload for the small-model engine tests: the static test
# programs, the model files with their golden vectors, and test.sh.
#
# Usage: sh tests/way-engine/build.sh [test|measure]
#   WL_KERNEL_SRC   kernel tree with the engine (default linux/, then
#                   .worktrees/way-engine)
#   WL_TEST_OUT     where to put the payload
#                   (default local/tmp/way-engine/payload-<mode>)
#   WL_HARM_PASSES  passes of the harm measurement (default 3)
#   WL_HARM_SECONDS seconds per measurement (default 5)
# Prints the payload directory. tests/way-engine/run.sh does the rest.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tests/way-engine"
MODE="${1:-test}"
case "$MODE" in
test|measure) ;;
*) echo "build: mode must be test or measure" >&2; exit 2 ;;
esac

fail() { echo "build: $*" >&2; exit 1; }
SRC="${WL_KERNEL_SRC:-}"
if [ -z "$SRC" ]; then
    SRC="$WL/linux"
    [ -f "$SRC/include/uapi/linux/way_engine.h" ] || SRC="$WL/.worktrees/way-engine"
fi
[ -f "$SRC/include/uapi/linux/way_engine.h" ] ||
    fail "no include/uapi/linux/way_engine.h in $SRC (set WL_KERNEL_SRC)"
WL_KERNEL_SRC="$SRC"
export WL_KERNEL_SRC

PAYLOAD="${WL_TEST_OUT:-$WL/local/tmp/way-engine/payload-$MODE}"
HEADERS="$WL/local/tmp/way-engine/include"
MODELS="$WL/local/build/way-engine/models"

# The models and golden vectors come from the host side, which computes the
# expected outputs with its reference implementation, not with the engine.
sh "$WL/hosttests/way-engine/run.sh" models >/dev/null

# The programs are compiled against this fork's interface: its two headers
# are put where the host's kernel headers are looked up last.
rm -rf "$PAYLOAD" "$HEADERS"
mkdir -p "$PAYLOAD/models" "$HEADERS/linux"
cp "$SRC/include/uapi/linux/way_engine.h" "$HEADERS/linux/"
cp "$SRC/drivers/way/engine/way_engine_test.h" "$HEADERS/"

for program in engine_test engine_bench engine_harm; do
    gcc -static -O2 -Wall -Wextra -pthread -idirafter "$HEADERS" \
        -o "$PAYLOAD/$program" "$HERE/guest/$program.c"
done

cp "$WL"/models/small/*.waym "$WL"/models/small/*.wayv "$PAYLOAD/models/"
cp "$MODELS"/* "$PAYLOAD/models/"
cp "$HERE/test.sh" "$PAYLOAD/"
echo "$MODE" > "$PAYLOAD/mode"
echo "${WL_HARM_PASSES:-3}" > "$PAYLOAD/passes"
echo "${WL_HARM_SECONDS:-5}" > "$PAYLOAD/seconds"
chmod 755 "$PAYLOAD" "$PAYLOAD/test.sh" "$PAYLOAD"/engine_*
echo "$PAYLOAD"
