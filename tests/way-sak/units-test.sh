#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host test of the suite's check of failed units, no guest: units.sh on lists in the form
# `systemctl list-units --failed --no-pager` writes them, and the EXIT traps of both guest
# scripts (test.sh, runtime.sh) run with a stub systemctl, so the list is shown to be taken
# by the payload itself whatever way it ends. A list that is missing, empty, cut short or
# miscounted must fail; only a whole list without a failed unit of the base system passes.
# Usage: sh tests/way-sak/units-test.sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
base=${TMPDIR:-$WL/local/tmp/way-sak}
mkdir -p "$base"
SCRATCH=$(mktemp -d "$base/units-test-XXXXXX")
trap 'rm -rf "${SCRATCH:?}"' EXIT
failures=0
bad() { echo "units-test: FAIL $*"; failures=$((failures + 1)); }

# Lists in systemd's own layout (bullet, header, legend, count).
legend='
Legend: LOAD   → Reflects whether the unit definition was properly loaded.
        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.
        SUB    → The low-level unit activation state, values depend on unit type.
'
list() { # <directory> <count> <rows...>
    dir=$1 count=$2; shift 2
    mkdir -p "$dir"
    {
        if [ "$count" -eq 0 ]; then
            echo '  UNIT LOAD ACTIVE SUB DESCRIPTION'
        else
            echo '  UNIT                       LOAD   ACTIVE SUB    DESCRIPTION'
            for row in "$@"; do printf '● %s\n' "$row"; done
            printf '%s' "$legend"
        fi
        echo
        echo "$count loaded units listed."
    } > "$dir/failed-units.log"
}
expect() { # <pass|fail> <name> <text the verdict must hold> <directory>
    out=$(sh "$WL/tests/way-sak/units.sh" "$4" 2>&1) && got=pass || got=fail
    case "$got:$out" in
    "$1:"*"$3"*) echo "units-test: $2: $got as expected: $out" ;;
    *) bad "$2: expected $1 with '$3', got $got: $out" ;;
    esac
}

list "$SCRATCH/base-failed" 3 \
    'colord.service             loaded failed failed Manage, Install and Generate Color Profiles' \
    'multipathd.service         loaded failed failed Device-Mapper Multipath Device Controller' \
    'way-sak-agent.service      loaded failed failed way-sak agent'
expect fail 'a base unit failed' 'base units failed: colord.service multipathd.service' "$SCRATCH/base-failed"
list "$SCRATCH/not-found" 1 'gone.service               not-found failed failed gone.service'
expect fail 'a failed base unit that is not-found' 'base units failed: gone.service' "$SCRATCH/not-found"
list "$SCRATCH/clean" 0
expect pass 'a clean list' "of the project's own: 0" "$SCRATCH/clean"
list "$SCRATCH/own" 2 \
    'way-sak-kiosk.service      loaded failed failed way-sak kiosk' \
    'wayllm-broker.service      loaded failed failed broker'
expect pass "only the project's own units failed" "of the project's own: 2" "$SCRATCH/own"
mkdir -p "$SCRATCH/missing"
expect fail 'no list' 'no ' "$SCRATCH/missing"
mkdir -p "$SCRATCH/empty"; : > "$SCRATCH/empty/failed-units.log"
expect fail 'an empty list' 'is empty' "$SCRATCH/empty"
list "$SCRATCH/cut" 1 'colord.service loaded failed failed Color'
sed -i '/loaded units listed/d' "$SCRATCH/cut/failed-units.log"
expect fail 'a list cut short' 'cut short' "$SCRATCH/cut"
list "$SCRATCH/miscount" 2 'colord.service loaded failed failed Color'
expect fail 'a list whose rows disagree with its count' 'lists 2 units, 1 of them read' "$SCRATCH/miscount"
mkdir -p "$SCRATCH/twice"; list "$SCRATCH/a" 0; list "$SCRATCH/b" 0
cat "$SCRATCH/a/failed-units.log" "$SCRATCH/b/failed-units.log" > "$SCRATCH/twice/failed-units.log"
expect fail 'two lists in one file' 'not one list' "$SCRATCH/twice"
printf 'Failed to connect to bus: No such file or directory\n' > "$SCRATCH/empty/failed-units.log"
expect fail 'systemctl could not list' 'cut short' "$SCRATCH/empty"

# The guest scripts' EXIT traps, with stubs for what they call, each exit status kept.
mkdir -p "$SCRATCH/bin"
cat > "$SCRATCH/bin/systemctl" <<'STUB'
#!/bin/sh
case "$*" in
'list-units --failed --no-pager') printf '  UNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n' ;;
esac
STUB
printf '#!/bin/sh\nexit 0\n' > "$SCRATCH/bin/journalctl"
chmod 755 "$SCRATCH/bin/systemctl" "$SCRATCH/bin/journalctl"
for script in test.sh runtime.sh; do
    awk '/^finish\(\) \{$/ { on = 1 } on { print } on && /^\}$/ { exit }' \
        "$WL/tests/way-sak/$script" > "$SCRATCH/finish-$script"
    grep -q 'list-units --failed --no-pager > "$WAY_RESULTS/failed-units.log"' "$SCRATCH/finish-$script" ||
        bad "$script: its EXIT trap does not write the failed units"
    for status in 0 1; do
        results=$SCRATCH/trap-$script-$status
        mkdir -p "$results"
        rc=0
        PATH=$SCRATCH/bin:$PATH WAY_RESULTS=$results sh -c \
            '. "$1"; trap finish EXIT; set -eu; exit "$2"' sh "$SCRATCH/finish-$script" "$status" || rc=$?
        [ "$rc" -eq "$status" ] || bad "$script: the trap changed exit status $status to $rc"
        out=$(sh "$WL/tests/way-sak/units.sh" "$results" 2>&1) ||
            bad "$script: after exit $status the trap's list did not pass: $out"
        echo "units-test: $script, exit $status: the trap wrote the list: $out"
    done
done

[ "$failures" -eq 0 ] || { echo "units-test: FAILED ($failures)"; exit 1; }
echo 'units-test: PASS'
