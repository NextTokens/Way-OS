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
holder=
fail() {
    echo "way-release retire: FAIL $*" >&2
    # A stand-in user of the keys still running is told to end.
    if [ -n "$holder" ]; then : > "$base/stop"; wait "$holder" 2>/dev/null || :; fi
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
    : > "$scratch/keys-complete"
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

# A user of the keys (a stand-in for quote.sh or run.sh) holds keys.lock shared for as long as
# it uses them; retirement never removes a key under it.
grep -q '^release_hold_keys$' tests/way-release/quote.sh || fail 'quote.sh does not hold the keys'
grep -q '^release_hold_keys$' tests/way-release/run.sh || fail 'run.sh does not hold the keys'
hold() {
    rm -f "$base/held" "$base/stop"
    WL_SECUREBOOT_SCRATCH=$scratch WL_RELEASE_KEEP_TEST_KEYS=1 sh -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        release_key_lifetime
        release_hold_keys
        : > "$2/held"
        while [ ! -e "$2/stop" ]; do sleep .1; done' holder "$WL" "$base" 2>/dev/null &
    holder=$!
    n=0
    until [ -e "$base/held" ]; do
        n=$((n + 1))
        [ "$n" -lt 100 ] || fail 'the stand-in user never held the keys'
        sleep .1
    done
}
release_holder() {
    : > "$base/stop"
    status=0
    wait "$holder" || status=$?
    holder=
    [ "$status" -eq 0 ] || fail 'the stand-in user failed'
}
keys_intact() { [ "$(private_keys "$scratch" | wc -l)" -eq 4 ]; }

# Retirement that cannot get the lock in time removes nothing, fails, and leaves the keys due.
plant
hold
status=$(WL_RELEASE_RETIRE_WAIT=1 ending ok 0)
[ "$status" -eq 1 ] || fail "retirement under a user of the keys exited $status, not 1"
keys_intact || fail 'retirement removed keys under a user of them'
[ -e "$scratch/retire-pending" ] || fail 'a failed retirement left no record that the keys are due'
# The next step to start retires them first, but not while the user still holds them.
status=$(WL_RELEASE_RETIRE_WAIT=1 ending ok 1)
[ "$status" -eq 1 ] || fail "a step started under a user of due keys exited $status, not 1"
keys_intact || fail 'a starting step removed due keys under a user of them'
release_holder
status=$(ending ok 1)
[ "$status" -eq 0 ] || fail "the next step after the user ended exited $status"
[ -z "$(private_keys "$scratch")" ] || fail 'the next step did not retire the due keys'
[ ! -e "$scratch/retire-pending" ] || fail 'retired keys are still recorded as due'

# Retirement that waits removes the keys only once the user has ended.
plant
hold
WL_RELEASE_RETIRE_WAIT=30 ending fail 1 > "$base/waited" &
retiring=$!
sleep 1
kill -0 "$retiring" 2>/dev/null || fail 'retirement did not wait for the user of the keys'
keys_intact || fail 'waiting retirement removed keys under a user of them'
release_holder
wait "$retiring"
[ "$(cat "$base/waited")" -eq 1 ] || fail "the failing step exited $(cat "$base/waited"), not 1"
[ -z "$(private_keys "$scratch")" ] || fail 'retirement did not remove the keys once the user ended'

# A child of the step inherits its shared hold with descriptor 3 and still reads the keys after
# the step has ended: retirement waits for the child, on a fresh open of keys.lock.
plant
rm -f "$base/stop" "$base/child"
WL_SECUREBOOT_SCRATCH=$scratch WL_RELEASE_KEEP_TEST_KEYS=0 WL_RELEASE_RETIRE_WAIT=30 sh -c '
    set -eu
    WL=$1
    cd "$WL"
    . tools/release/common.sh
    release_key_lifetime
    release_hold_keys
    (
        : > "$2/child"
        while [ ! -e "$2/stop" ]; do cat "$3/release/approval.key" > /dev/null; sleep .1; done
    ) > /dev/null 2>&1 &
    until [ -e "$2/child" ]; do sleep .1; done' parent "$WL" "$base" "$scratch" 2>/dev/null &
holder=$!
n=0
until [ -e "$base/child" ]; do
    n=$((n + 1))
    [ "$n" -lt 100 ] || fail 'the stand-in step never started its child'
    sleep .1
done
sleep 1
kill -0 "$holder" 2>/dev/null || fail 'retirement did not wait for a child still holding the keys'
keys_intact || fail 'retirement removed keys under a child of the step that inherited its hold'
: > "$base/stop"
status=0
wait "$holder" || status=$?
holder=
[ "$status" -eq 0 ] || fail "the step whose child ended exited $status"
[ -z "$(private_keys "$scratch")" ] || fail 'retirement did not remove the keys once the child ended'

# A removal that fails is no retirement: the step fails, retire-pending stays, the next step
# refuses until the keys are gone.
plant
chmod 500 "$scratch/release"
status=$(ending ok 0)
[ "$status" -eq 1 ] || { chmod 700 "$scratch/release"; fail "a retirement that could not remove a key exited $status, not 1"; }
[ -e "$scratch/retire-pending" ] || { chmod 700 "$scratch/release"; fail 'a failed removal left no retire-pending'; }
[ -n "$(private_keys "$scratch")" ] || { chmod 700 "$scratch/release"; fail 'the unwritable release keys are gone'; }
status=$(ending ok 1)
chmod 700 "$scratch/release"
[ "$status" -eq 1 ] || fail "a step started with keys due that could not be removed exited $status, not 1"
status=$(ending ok 1)
[ "$status" -eq 0 ] || fail "the next step once the keys could be removed exited $status"
[ -z "$(private_keys "$scratch")" ] || fail 'the next step did not retire the due keys'
[ ! -e "$scratch/retire-pending" ] || fail 'retired keys are still recorded as due'
# A private key under another name is not retired either until it is gone.
plant
printf -- '-----BEGIN RSA PRIVATE KEY-----\nstand-in, not a key\n' > "$scratch/stray.der.txt"
[ "$(ending ok 0)" -eq 0 ] || fail 'retirement of a scratch with a stray key failed'
[ ! -e "$scratch/stray.der.txt" ] || fail 'a stray private key outlived retirement'

# A release step that starts while the build makes the hierarchy waits for keys-complete or
# refuses; it never enters a half-made hierarchy.
grep -q '^release_create_keys \$tool$' tools/release/build-test-image.sh ||
    fail 'build-test-image.sh does not make its keys through release_create_keys'
cat > "$base/slow-tool.sh" <<'TOOL'
# Stand-in for tools/release/release.py: init writes one key, pauses, then the others.
key() { printf -- '-----BEGIN PRIVATE KEY-----\nstand-in, not a key\n' > "$1"; }
case $1 in
init) mkdir -p "$2"; key "$2/approval.key"; : > "$CREATING"; sleep 2
      for name in root boot kernel module model; do key "$2/$name.key"; done ;;
issue) key "$2/$3.key" ;;
esac
TOOL
rm -f "$base/creating"
mkdir -p "$scratch"
CREATING=$base/creating WL_SECUREBOOT_SCRATCH=$scratch sh -c '
    set -eu
    WL=$1
    cd "$WL"
    . tools/release/common.sh
    exec 3>>"$WL_SECUREBOOT_SCRATCH/keys.lock"
    flock -s 3
    release_create_keys sh "$2/slow-tool.sh"' builder "$WL" "$base" > "$base/creator.log" 2>&1 &
creator=$!
n=0
until [ -e "$base/creating" ]; do
    n=$((n + 1))
    [ "$n" -lt 100 ] || { cat "$base/creator.log" >&2; fail 'the stand-in build never started making keys'; }
    sleep .1
done
entered=0
WL_SECUREBOOT_SCRATCH=$scratch WL_RELEASE_KEEP_TEST_KEYS=1 sh -c '
    set -eu
    WL=$1
    cd "$WL"
    . tools/release/common.sh
    release_key_lifetime
    release_hold_keys
    if [ -f "$WL_SECUREBOOT_SCRATCH/release/kernel-next.key" ]; then echo complete; else echo partial; fi' \
    run "$WL" > "$base/entered" 2>/dev/null || entered=$?
wait "$creator" || { cat "$base/creator.log" >&2; fail 'the stand-in build failed to make its keys'; }
if [ "$entered" -eq 0 ]; then
    [ "$(cat "$base/entered")" = complete ] || fail 'a release step entered a hierarchy still being made'
else
    [ "$entered" -eq 1 ] || fail "a release step during key creation exited $entered"
fi
[ -e "$scratch/keys-complete" ] || fail 'key creation wrote no keys-complete'

rm -f "$scratch/release/"* "$scratch/keys/"* "$scratch/keys.lock" "$scratch/retire-pending" \
    "$scratch/keys-complete"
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
echo 'way-release retire: PASS (ok, failure, TERM, INT and HUP endings; retirement waits for or fails under a user of the keys or a child it started and the next step retires them; failed removals and stray keys are no retirement; no step enters keys being made; a failed build; steps without keys; an interrupted host test)'
