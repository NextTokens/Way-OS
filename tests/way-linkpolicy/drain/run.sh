#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-linkpolicy/drain.sh): the agentic image's first-boot console drain, as
# its recipe builds it for the image (a dynamic position-independent executable), run as its first-boot
# drop-in runs it: as root, its output on a terminal, starting /usr/lib/way-image/way-firstboot.
# A stand-in takes that program's place; it prints where its parent is loaded and ends with
# status 7, which the drain must pass on once its terminal is drained.
set -u
here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}
work=/run/way-drain
mkdir -p "$work" /usr/lib/way-image
cp "$here/console-drain" "$work/console-drain"
chmod 755 "$work/console-drain"
cat > /usr/lib/way-image/way-firstboot <<'STANDIN'
#!/bin/sh
base=$(grep -m1 ' /run/way-drain/console-drain$' "/proc/$PPID/maps" | cut -d- -f1)
echo "WAY-DRAIN-CHILD parent-base=$base"
exit 7
STANDIN
chmod 755 /usr/lib/way-image/way-firstboot
failed=0
bases=
for round in 1 2; do
    status=0
    script -q -e -c "$work/console-drain" "$work/out-$round" > /dev/null 2>&1 || status=$?
    base=$(tr -d '\r' < "$work/out-$round" | sed -n 's/^WAY-DRAIN-CHILD parent-base=//p')
    echo "WAY-DRAIN run $round on a terminal: status=$status parent-base=$base"
    [ "$status" -eq 7 ] || { echo "WAY-DRAIN FAILED run $round: the first-boot program's status 7 was not passed on"; failed=1; }
    [ -n "$base" ] || { echo "WAY-DRAIN FAILED run $round: the first-boot program did not run"; failed=1; }
    bases="$bases $base"
done
set -- $bases
if [ $# -eq 2 ] && [ "$1" != "$2" ]; then
    echo "WAY-DRAIN loaded at two addresses ($1, $2): position-independent"
else
    echo "WAY-DRAIN FAILED the two runs were not loaded at two addresses:$bases"; failed=1
fi
status=0
"$work/console-drain" > "$work/out-pipe" 2>&1 < /dev/null || status=$?
echo "WAY-DRAIN run with its output on a file: status=$status"
[ "$status" -eq 1 ] || { echo "WAY-DRAIN FAILED a drain of a non-terminal must fail with status 1"; failed=1; }
[ "$failed" -eq 0 ] && echo 'WAY-DRAIN PASS'
exit "$failed"
