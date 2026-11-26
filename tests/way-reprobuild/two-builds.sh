#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Two builds of the standard image from one commit, and their comparison (docs/interfaces/
# way-reprobuild.md, "Two builds, one image"). On the Debian base (WL_INSTANCE_DIST unset or debian;
# the earlier base has left the tree and is refused):
#     sh tests/way-reprobuild/two-builds.sh
#         builds the image twice, each in its own scratch and output folder
#         (local/tmp/way-repro-<base>-a|b, local/build/way-repro-<base>-a|b), then compares them
#     sh tests/way-reprobuild/two-builds.sh --compare FIRST.qcow2 SECOND.qcow2 STAGE
#         compares two image files already there (one file given twice, by any name, is refused);
#         STAGE is the first one's payload folder. Its verdict is a comparison's,
#         "two-builds: comparison PASS <sha256>": it proves the two files equal, not that they
#         came from two builds
# The comparison, with nothing excluded: the SHA-256 of both images, cmp of their bytes, qemu-img
# compare of their contents, the packages and versions of both (tests/way-reprobuild/packages.py)
# and the path scan of the first (tests/way-reprobuild/run.sh). Only the two-build mode, after
# its two builds, prints "two-builds: PASS <sha256>", and only when its comparison passed with
# that digest. Each build and the comparison take the shared lane's lock
# (local/locks/lane-heavy.lock) themselves, one at a time; run the driver itself without it.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
LOCK=$WL/local/locks/lane-heavy.lock
fail() { echo "two-builds: FAIL $*"; exit 1; }

compare() {
    first=$1 second=$2 stage=$3
    [ -f "$first" ] && [ -f "$second" ] && [ -d "$stage" ] || { echo "two-builds: ERROR missing image or stage" >&2; exit 2; }
    # Two builds are two files: one file given twice (by any name) compares nothing.
    ! [ "$first" -ef "$second" ] || { echo "two-builds: ERROR the same file given twice: $first" >&2; exit 2; }
    a=$(sha256sum "$first" | cut -d' ' -f1)
    b=$(sha256sum "$second" | cut -d' ' -f1)
    echo "two-builds: sha256 first=$a second=$b"
    cmp "$first" "$second" || fail "the images' bytes differ"
    qemu-img compare -U "$first" "$second" || fail 'qemu-img compare finds a difference'
    mkdir -p "$WL/local/tmp/way-reprobuild"
    TMPDIR=$WL/local/tmp/way-reprobuild python3 -B tests/way-reprobuild/packages.py "$first" "$second" ||
        fail 'the packages differ'
    stage_dir=$(dirname -- "$stage" && echo .)
    stage_dir=${stage_dir%?}; stage_dir=${stage_dir%?}
    TMPDIR=$WL/local/tmp/way-reprobuild WL_IMAGE_SCRATCH=$stage_dir WL_REPRO_IMAGE=$first \
        sh tests/way-reprobuild/run.sh || fail 'the path scan of the first image'
    echo "two-builds: comparison PASS $a (cmp, qemu-img compare, packages, path scan; nothing excluded)"
}

if [ "${1:-}" = --compare ]; then
    [ $# -eq 4 ] || { echo 'usage: two-builds.sh --compare FIRST SECOND STAGE' >&2; exit 2; }
    compare "$2" "$3" "$4"
    exit 0
fi
[ $# -eq 0 ] || { echo 'usage: two-builds.sh | two-builds.sh --compare FIRST SECOND STAGE' >&2; exit 2; }
base=${WL_INSTANCE_DIST:-debian}
case "$base" in debian) ;; *) echo "two-builds: WL_INSTANCE_DIST is debian, not $base: the earlier base's image has left the tree" >&2; exit 2 ;; esac
for side in a b; do
    scratch=$WL/local/tmp/way-repro-$base-$side
    out=$WL/local/build/way-repro-$base-$side
    mkdir -p "$scratch"
    echo "two-builds: build $side of the $base image ($out)"
    WL_IMAGE_SCRATCH=$scratch WL_IMAGE_OUT=$out flock "$LOCK" sh image/build.sh > "$scratch/build.log" 2>&1 ||
        { tail -n 20 "$scratch/build.log"; fail "build $side failed (see $scratch/build.log)"; }
    grep '^way-image: built ' "$scratch/build.log" | sed 's/^/two-builds: /'
done
compared=$WL/local/tmp/way-repro-$base-a/compare.log
status=0
flock "$LOCK" sh "$0" --compare "$WL/local/build/way-repro-$base-a/way-test.qcow2" \
    "$WL/local/build/way-repro-$base-b/way-test.qcow2" "$WL/local/tmp/way-repro-$base-a/builder" > "$compared" 2>&1 ||
    status=$?
cat "$compared"
[ "$status" -eq 0 ] || exit "$status"
sum=$(sed -n 's/^two-builds: comparison PASS \([0-9a-f]\{64\}\) .*/\1/p' "$compared")
[ -n "$sum" ] || fail 'the comparison of the two builds printed no verdict'
echo "two-builds: PASS $sum (two builds of the $base image, a and b, each in its own folders; cmp, qemu-img compare, packages, path scan; nothing excluded)"
