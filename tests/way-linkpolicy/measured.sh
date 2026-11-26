#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judge the files a measurement brought back (tests/way-linkpolicy/debian.sh): each row of the
# policy against its target, and, where the row has one, against its host expectation.
#   sh tests/way-linkpolicy/measured.sh RESULTS VERDICTS [POLICY]
# RESULTS holds out/<recipe>/<built> per row; the verdicts are written to VERDICTS. The files
# were written by a guest: tools/linkpolicy.py reads each under a core limit of 1 byte.
# Exit status and last line:
#   0  every target row held;
#   1  N rows fail their target (M of them only where the temporary host expectation differs:
#      against that expectation they hold, or are not judged);
#   4  no row fails its target, N rows not judged on this compiler (never "held").
set -eu
[ $# -ge 2 ] || { echo 'usage: measured.sh RESULTS VERDICTS [POLICY]' >&2; exit 2; }
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
results=$1 verdicts=$2
policy=${3:-$WL/image/programs.policy}
mkdir -p "$verdicts"
failed=0 linkage=0 unjudged=0 failures= notjudged=
python3 -I "$WL/tools/linkpolicy.py" --policy "$policy" --rows > "$verdicts/rows"
while IFS="$(printf '\t')" read -r name recipe built; do
    file=$results/out/$recipe/$built
    if [ ! -f "$file" ] || [ -L "$file" ]; then
        echo "way-linkpolicy: measured: $name: not built"
        failed=$((failed + 1)) failures="$failures $name(not-built)"
        continue
    fi
    rc=0
    prlimit --core=1:1 -- python3 -I "$WL/tools/linkpolicy.py" --policy "$policy" --expect target \
        --forbid /var/tmp/way-build "$name" "$file" > "$verdicts/$name.target" 2>&1 || rc=$?
    tail -n 1 "$verdicts/$name.target"
    host=0
    prlimit --core=1:1 -- python3 -I "$WL/tools/linkpolicy.py" --policy "$policy" --expect host \
        --forbid /var/tmp/way-build "$name" "$file" > "$verdicts/$name.host" 2>&1 || host=$?
    case $rc in
        0) ;;
        4) unjudged=$((unjudged + 1)) notjudged="$notjudged $name" ;;
        *) failed=$((failed + 1))
           failures="$failures $name($(sed -n 's/^linkpolicy: FAIL [^:]*: //p; s/^linkpolicy: REFUSED [^:]*: /refused: /p' "$verdicts/$name.target" | tr ' ' ','))"
           if grep -q 'against the host expectation' "$verdicts/$name.host" && [ "$host" -ne 1 ] && [ "$host" -ne 3 ]; then
               linkage=$((linkage + 1))
           fi ;;
    esac
done < "$verdicts/rows"
if [ "$failed" -gt 0 ]; then
    echo "way-linkpolicy: measured: $failed row(s) fail their target ($linkage of them only where their temporary host expectation differs; against that expectation they hold or are not judged):$failures; $unjudged not judged on this compiler:$notjudged"
    exit 1
fi
if [ "$unjudged" -gt 0 ]; then
    echo "way-linkpolicy: measured: no row fails its target; $unjudged row(s) not judged on this compiler:$notjudged"
    exit 4
fi
echo 'way-linkpolicy: measured: every target row held'
