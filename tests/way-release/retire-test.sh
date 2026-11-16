#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Private test keys do not outlive a step that fails or is interrupted, whatever
# WL_RELEASE_KEEP_TEST_KEYS asks. Host only: no kernel build and no guest runs.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
base=$WL/local/tmp/way-releasekeys/retire-$$
scratch=$base/s
mkdir -p "$base"
work=
fail() {
    echo "way-release retire: FAIL $*" >&2
    # Whatever went wrong, this test leaves no key behind either.
    find "$base" ${work:+"$work"} -type f \( -name '*.key' -o -name '*.pem' \) -delete 2>/dev/null || :
    exit 1
}
private_keys() { grep -rl 'PRIVATE KEY-----' "$1/release" "$1/keys" 2>/dev/null || :; }

# The shared lifetime code, with stand-ins for keys: every way a step can end.
plant() {
    mkdir -p "$scratch/release" "$scratch/keys"
    for name in release/approval.key release/kernel.key keys/project.key keys/module.pem; do
        printf -- '-----BEGIN PRIVATE KEY-----\nstand-in, not a key\n' > "$scratch/$name"
    done
}
ending() {
    status=0
    WL_SECUREBOOT_SCRATCH=$scratch WL_RELEASE_KEEP_TEST_KEYS=$2 sh -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        release_key_lifetime
        case $2 in
        ok) exit 0 ;;
        fail) false ;;
        term) kill -TERM $$; sleep 5 ;;
        int) kill -INT $$; sleep 5 ;;
        hup) kill -HUP $$; sleep 5 ;;
        esac' ending "$WL" "$1" 2>/dev/null || status=$?
    echo "$status"
}
for case in 'ok 1 0 kept' 'ok 0 0 retired' 'fail 1 1 retired' 'fail 0 1 retired' \
    'term 1 143 retired' 'int 1 130 retired' 'hup 1 129 retired'; do
    # shellcheck disable=SC2086
    set -- $case
    plant
    [ "$(ending "$1" "$2")" = "$3" ] || fail "a step ending in $1 did not exit $3"
    left=$(private_keys "$scratch")
    if [ "$4" = kept ]; then
        [ -n "$left" ] || fail 'a successful step that was asked to keep the keys retired them'
    else
        [ -z "$left" ] || fail "keys outlived a step ending in $1 with keep=$2: $left"
    fi
done
rm -f "$scratch/release/"* "$scratch/keys/"* "$scratch/keys.lock"
rmdir "$scratch/release" "$scratch/keys" "$scratch"

# The build itself: it makes real keys, then fails for want of a kernel tree.
if WL_SECUREBOOT_SCRATCH=$scratch WL_SECUREBOOT_OUT=$base/image WL_KERNEL_OUT=$base/kernel \
    WL_KERNEL_SRC=$base/no-kernel-tree WL_RELEASE_KEEP_TEST_KEYS=1 \
    sh tools/release/build-test-image.sh > "$base/build.log" 2>&1; then
    fail 'the build succeeded without a kernel tree'
fi
grep -q 'created test release hierarchy' "$base/build.log" || fail 'the build made no keys to retire'
grep -q 'private test keys retired' "$base/build.log" || fail 'the failed build did not say it retired its keys'
[ -f "$scratch/release/kernel.crt" ] || fail 'the failed build left no certificate either'
left=$(private_keys "$scratch")
[ -z "$left" ] || fail "keys outlived a failed build that was asked to keep them: $left"
# The later steps refuse a scratch without keys instead of running half-way.
for step in quote.sh run.sh; do
    if WL_SECUREBOOT_SCRATCH=$scratch sh "tests/way-release/$step" > "$base/$step.log" 2>&1; then
        fail "$step ran without keys"
    fi
    grep -q 'keys of this scratch are retired' "$base/$step.log" || fail "$step did not name the retired keys"
done

# The host test: interrupted while its own throwaway hierarchy exists.
ls -d "$WL"/local/tmp/way-releasekeys/host-* 2>/dev/null | sort > "$base/before" || :
python3 tests/way-release/host.py > "$base/host.log" 2>&1 &
host=$!
n=0
while [ "$n" -lt 600 ]; do
    work=$(ls -d "$WL"/local/tmp/way-releasekeys/host-* 2>/dev/null | sort | comm -13 "$base/before" - | head -1)
    [ -z "$work" ] || [ ! -f "$work/keys/kernel-next.key" ] || break
    kill -0 "$host" 2>/dev/null || fail 'the host test ended before it could be interrupted'
    n=$((n + 1))
    sleep .1
done
[ "$n" -lt 600 ] || { kill "$host" 2>/dev/null || :; fail 'the host test made no keys in 60 s'; }
kill -TERM "$host"
status=0
wait "$host" || status=$?
[ "$status" -eq 143 ] || fail "the interrupted host test exited $status, not 143"
left=$(grep -rl 'PRIVATE KEY-----' "$work" 2>/dev/null || :)
[ -z "$left" ] || fail "keys outlived the interrupted host test: $left"
case "$work" in "$WL"/local/tmp/way-releasekeys/host-*) rm -rf "$work" ;; esac
case "$base" in "$WL"/local/tmp/way-releasekeys/retire-*) rm -rf "$base" ;; esac
echo 'way-release retire: PASS (ok, failure, TERM, INT and HUP endings; a failed build; steps without keys; an interrupted host test)'
