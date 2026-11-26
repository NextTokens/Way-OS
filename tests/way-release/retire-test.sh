#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Private test keys do not outlive a step that fails or is interrupted, whatever
# WL_RELEASE_KEEP_TEST_KEYS asks. Host only: no kernel build and no guest runs.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
# A shell cannot trap a signal it was started ignoring, and a detached runner often ignores INT
# and HUP. The test starts again with default dispositions, so the endings below are the same
# whoever runs it; what a step does under a caller that ignores them is one case of its own.
if [ "${WL_RETIRE_TEST_DISPOSITIONS:-}" != default ]; then
    WL_RETIRE_TEST_DISPOSITIONS=default exec python3 -c '
import os, signal, sys
for number in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT, signal.SIGPIPE):
    signal.signal(number, signal.SIG_DFL)
os.execvp("sh", ["sh", *sys.argv[1:]])' "$0" "$@"
fi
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
    chmod -R u+rwX "$base" 2>/dev/null || :
    find "$base" ${work:+"$work"} -type f \( -name '*.key' -o -name '*.pem' \) -delete 2>/dev/null || :
    grep -rlZ 'PRIVATE KEY-----' "$base" 2>/dev/null | xargs -0r rm -f -- || :
    exit 1
}
private_keys() { grep -rl 'PRIVATE KEY-----' "$1/release" "$1/keys" 2>/dev/null || :; }

# The shared lifetime code, with stand-ins for keys: every way a step can end.
# A complete release hierarchy (every key and certificate of release_hierarchy_names) and the
# keys of prepare.sh: 9 private keys.
hierarchy='root approval boot kernel kernel-next module model'
planted=9
plant() {
    mkdir -p "$scratch/release" "$scratch/keys"
    for name in $hierarchy; do
        printf -- '-----BEGIN PRIVATE KEY-----\nstand-in, not a key\n' > "$scratch/release/$name.key"
        printf -- '-----BEGIN CERTIFICATE-----\nstand-in\n' > "$scratch/release/$name.crt"
    done
    for name in keys/project.key keys/module.pem; do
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
        unheard) kill -INT $$; kill -HUP $$; exit 0 ;;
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

# Under a caller that ignores INT and HUP the step is not ended by them (it could not trap them
# either): it ends as it would have, keeping or retiring as asked, and TERM still retires.
for case in 'unheard 1 0 kept' 'unheard 0 0 retired' 'fail 1 1 retired' 'term 1 143 retired'; do
    # shellcheck disable=SC2086
    set -- $case
    plant
    [ "$(trap '' INT HUP; ending "$1" "$2")" = "$3" ] ||
        fail "under a caller ignoring INT and HUP, a step ending in $1 did not exit $3"
    left=$(private_keys "$scratch")
    if [ "$4" = kept ]; then
        [ -n "$left" ] || fail 'a step that INT and HUP could not reach retired the keys it was asked to keep'
    else
        [ -z "$left" ] || fail "under a caller ignoring INT and HUP, keys outlived a step ending in $1: $left"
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
keys_intact() { [ "$(private_keys "$scratch" | wc -l)" -eq "$planted" ]; }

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
grep -q '^release_create_keys \$issuer$' tools/release/build-test-image.sh ||
    fail 'build-test-image.sh does not make its keys through release_create_keys'
cat > "$base/slow-tool.sh" <<'TOOL'
# Stand-in for tools/release/release.py: init writes one key, pauses, then the others.
key() {
    printf -- '-----BEGIN PRIVATE KEY-----\nstand-in, not a key\n' > "$1.key"
    printf -- '-----BEGIN CERTIFICATE-----\nstand-in\n' > "$1.crt"
}
case $1 in
init) mkdir -p "$2"; key "$2/approval"; : > "$CREATING"; sleep 2
      for name in root boot kernel module model; do key "$2/$name"; done ;;
issue) key "$2/$3" ;;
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

# A part of the scratch the scan cannot read may hide a key: that is no retirement.
plant
mkdir -p "$scratch/hidden"
printf -- '-----BEGIN PRIVATE KEY-----\nstand-in, not a key\n' > "$scratch/hidden/stray.txt"
chmod 000 "$scratch/hidden"
status=$(ending ok 0)
chmod 700 "$scratch/hidden"
[ "$status" -eq 1 ] || fail "retirement with an unreadable directory in the scratch exited $status, not 1"
[ -e "$scratch/retire-pending" ] || fail 'a scan that could not read the scratch cleared retire-pending'
[ -e "$scratch/hidden/stray.txt" ] || fail 'the hidden stand-in key is gone'
status=$(ending ok 1)
[ "$status" -eq 0 ] || fail "the next step once the scratch could be read exited $status"
[ ! -e "$scratch/hidden/stray.txt" ] || fail 'the next step did not retire the key it can now read'
[ ! -e "$scratch/retire-pending" ] || fail 'retired keys are still recorded as due'
rmdir "$scratch/hidden"

# Paths with spaces: a scratch whose path has one, and a stray key named with spaces.
spaced="$base/with space/s"
saved=$scratch
scratch=$spaced
plant
mkdir -p "$scratch/a sub dir"
printf -- '-----BEGIN PRIVATE KEY-----\nstand-in, not a key\n' > "$scratch/a sub dir/stray key file.txt"
status=$(ending ok 0)
[ "$status" -eq 0 ] || fail "retirement in a scratch with spaces in its path exited $status"
[ -z "$(private_keys "$scratch")" ] || fail 'keys outlived retirement in a scratch with spaces in its path'
[ ! -e "$scratch/a sub dir/stray key file.txt" ] || fail 'a stray key named with spaces outlived retirement'
[ ! -e "$scratch/retire-pending" ] || fail 'retirement of keys with spaces in their paths kept retire-pending'
rm -rf "$base/with space"
scratch=$saved

# Trailing-newline scratch names: scratches 's' and 's\n' side by side under dash and bash.
# Retiring 's\n' must retire only 's\n' and leave sibling 's' untouched (and vice versa).
nl='
'
nl_dir=$base/trailing-nl
s_plain=$nl_dir/s
s_nl="$nl_dir/s$nl"
for sh_bin in /bin/dash /bin/bash; do
    [ -x "$sh_bin" ] || fail "required shell missing: $sh_bin"
    rm -rf "$nl_dir"
    scratch=$s_plain; plant
    scratch=$s_nl; plant
    status=0
    WL_SECUREBOOT_SCRATCH=$s_nl WL_RELEASE_KEEP_TEST_KEYS=0 "$sh_bin" -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        release_key_lifetime
        release_hold_keys' retire-nl "$WL" 2>/dev/null || status=$?
    [ "$status" -eq 0 ] || fail "($sh_bin) retirement of scratch s\\n exited $status"
    [ -z "$(private_keys "$s_nl")" ] || fail "($sh_bin) keys outlived retirement in scratch s\\n"
    [ ! -e "$s_nl/keys-complete" ] && [ ! -e "$s_nl/retire-pending" ] ||
        fail "($sh_bin) retirement of s\\n left keys-complete or retire-pending"
    [ -e "$s_nl/keys.lock" ] || fail "($sh_bin) retirement of s\\n did not lock s\\n/keys.lock"
    [ "$(private_keys "$s_plain" | wc -l)" -eq "$planted" ] ||
        fail "($sh_bin) retiring scratch s\\n removed keys from its sibling s"
    [ -e "$s_plain/keys-complete" ] && [ ! -e "$s_plain/keys.lock" ] ||
        fail "($sh_bin) retiring scratch s\\n touched its sibling s"
    # Symmetry: retiring 's' leaves 's\n' intact.
    rm -rf "$nl_dir"
    scratch=$s_plain; plant
    scratch=$s_nl; plant
    status=0
    WL_SECUREBOOT_SCRATCH=$s_plain WL_RELEASE_KEEP_TEST_KEYS=0 "$sh_bin" -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        release_key_lifetime
        release_hold_keys' retire-plain "$WL" 2>/dev/null || status=$?
    [ "$status" -eq 0 ] || fail "($sh_bin) retirement of sibling scratch s exited $status"
    [ -z "$(private_keys "$s_plain")" ] || fail "($sh_bin) keys outlived retirement in sibling scratch s"
    nl_count=$(grep -rlZ 'PRIVATE KEY-----' "$s_nl/release" "$s_nl/keys" 2>/dev/null | tr -dc '\0' | wc -c)
    [ "$nl_count" -eq "$planted" ] ||
        fail "($sh_bin) retiring scratch s removed keys from its sibling s\\n ($nl_count != $planted)"
    [ -e "$s_nl/keys-complete" ] && [ ! -e "$s_nl/keys.lock" ] ||
        fail "($sh_bin) retiring scratch s touched its sibling s\\n"
done
rm -rf "$nl_dir"
scratch=$saved

# Key creation interrupted after approval.key and before approval.crt: no step enters it, and the
# next creation makes a new hierarchy instead of finishing the old one.
cat > "$base/cut-tool.sh" <<'TOOL'
# Stand-in for tools/release/release.py init, cut off part way: the root, then approval.key only.
case $1 in
init) mkdir -p "$2"
      printf -- '-----BEGIN PRIVATE KEY-----\ninterrupted\n' > "$2/root.key"
      printf -- '-----BEGIN CERTIFICATE-----\ninterrupted\n' > "$2/root.crt"
      printf -- '-----BEGIN PRIVATE KEY-----\ninterrupted\n' > "$2/approval.key"
      exit 1 ;;
*) exit 1 ;;
esac
TOOL
cat > "$base/whole-tool.sh" <<'TOOL'
# Stand-in for tools/release/release.py: every key and certificate.
key() {
    printf -- '-----BEGIN PRIVATE KEY-----\nnew\n' > "$1.key"
    printf -- '-----BEGIN CERTIFICATE-----\nnew\n' > "$1.crt"
}
case $1 in
init) mkdir -p "$2"; for name in root approval boot kernel module model; do key "$2/$name"; done ;;
issue) key "$2/$3" ;;
esac
TOOL
create() {
    WL_SECUREBOOT_SCRATCH=$scratch sh -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        exec 3>>"$WL_SECUREBOOT_SCRATCH/keys.lock"
        flock -s 3
        release_create_keys sh "$2"' creator "$WL" "$1" > "$base/create.log" 2>&1
}
entry() {
    WL_SECUREBOOT_SCRATCH=$scratch WL_RELEASE_KEEP_TEST_KEYS=1 sh -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        release_key_lifetime
        release_hold_keys' entry "$WL" > /dev/null 2>&1
}
mkdir -p "$scratch"
rm -rf "$scratch/release" "$scratch/keys-complete" "$scratch/keys-creating"
if create "$base/cut-tool.sh"; then fail 'the cut-off key creation succeeded'; fi
[ ! -e "$scratch/keys-complete" ] || fail 'an interrupted creation wrote keys-complete'
if entry; then fail 'a release step entered an interrupted key creation'; fi
create "$base/whole-tool.sh" || { cat "$base/create.log" >&2; fail 'key creation after an interrupted one failed'; }
[ -e "$scratch/keys-complete" ] && [ ! -e "$scratch/keys-creating" ] ||
    fail 'key creation after an interrupted one did not end complete'
for name in $hierarchy; do
    [ -s "$scratch/release/$name.key" ] && [ -s "$scratch/release/$name.crt" ] ||
        fail "the hierarchy made after an interrupted creation lacks $name.key or $name.crt"
done
! grep -q interrupted "$scratch/release/"* || fail 'the interrupted hierarchy was finished, not replaced'
entry || fail 'a release step refused the complete hierarchy'
# A scratch marked complete that lacks a certificate is refused too.
rm -f "$scratch/release/approval.crt"
if entry; then fail 'a release step entered a hierarchy that lacks approval.crt'; fi

rm -rf "$scratch/release"
rm -f "$scratch/keys/"* "$scratch/keys.lock" "$scratch/retire-pending" "$scratch/keys-complete" \
    "$scratch/keys-creating"
rmdir "$scratch/keys" "$scratch"

# A scratch must lie strictly under local/tmp/way-releasekeys once resolved: no .., no symbolic
# link, nothing outside. Decoys outside it (under local/tmp) show that nothing is removed.
decoy=$WL/local/tmp/way-release-decoy-$$
decoy_plant() {
    mkdir -p "$decoy/s/release"
    printf 'decoy\n' > "$decoy/s/release/keep"
    : > "$decoy/s/keys-creating"
}
contained_refused() {
    status=0
    WL_SECUREBOOT_SCRATCH=$1 sh -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        [ "${3:-}" = create ] || exit 0
        exec 3>>"$WL_SECUREBOOT_SCRATCH/keys.lock"
        flock -s 3
        release_create_keys sh "$2/whole-tool.sh"' contained "$WL" "$base" "${2:-}" > "$base/contained.log" 2>&1 ||
        status=$?
    [ "$status" -ne 0 ] || fail "a scratch at $1 was accepted"
    grep -q 'must be a path strictly under local/tmp/way-releasekeys' "$base/contained.log" ||
        fail "the refusal of $1 did not say why"
}
# The review's example: it resolves to the repository's tools/ (only checked, never created into).
contained_refused "$WL/local/tmp/way-releasekeys/../../../tools"
decoy_plant
contained_refused "$WL/local/tmp/way-releasekeys/../way-release-decoy-$$/s" create
[ -e "$decoy/s/release/keep" ] || fail 'a scratch spelled with .. removed a hierarchy outside local/tmp/way-releasekeys'
ln -s "$decoy" "$base/link"
contained_refused "$base/link/s" create
[ -e "$decoy/s/release/keep" ] || fail 'a scratch through a symbolic link removed a hierarchy outside local/tmp/way-releasekeys'
# The link several folders down, and with more folders after it.
mkdir -p "$base/deep/a/b"
ln -s "$decoy" "$base/deep/a/b/link"
contained_refused "$base/deep/a/b/link/s" create
[ -e "$decoy/s/release/keep" ] || fail 'a scratch through a link several folders down removed a hierarchy outside local/tmp/way-releasekeys'
contained_refused "$base/deep/a/b/link/s/further/down" create
[ ! -e "$decoy/s/further" ] || fail 'a refused scratch below a link was created'
rm "$base/deep/a/b/link"
rmdir "$base/deep/a/b" "$base/deep/a" "$base/deep"
contained_refused "$decoy/s" create
[ -e "$decoy/s/release/keep" ] || fail 'a scratch outside local/tmp/way-releasekeys had its hierarchy removed'
contained_refused "/nonexistent-way-release-$$/s"
[ ! -e "/nonexistent-way-release-$$" ] || fail 'a refused scratch outside the project was created'
contained_refused "$WL/local/tmp/way-releasekeys"
contained_refused "$WL/local/tmp/way-releasekeys/./s"
# A hierarchy folder that is a link out of the scratch is not removed through either.
mkdir -p "$scratch"
ln -s "$decoy/s/release" "$scratch/release"
: > "$scratch/keys-creating"
if WL_SECUREBOOT_SCRATCH=$scratch sh -c '
    set -eu
    WL=$1
    cd "$WL"
    . tools/release/common.sh
    exec 3>>"$WL_SECUREBOOT_SCRATCH/keys.lock"
    flock -s 3
    release_create_keys sh "$2/whole-tool.sh"' linked "$WL" "$base" > "$base/linked.log" 2>&1; then
    fail 'key creation went through a hierarchy folder that links out of the scratch'
fi
[ -e "$decoy/s/release/keep" ] || fail 'key creation removed a hierarchy through a link'
rm -f "$scratch/release" "$scratch/keys-creating" "$scratch/keys.lock" "$base/link"
rmdir "$scratch"
rm -f "$decoy/s/release/keep" "$decoy/s/keys-creating" "$decoy/s/keys.lock"
rmdir "$decoy/s/release" "$decoy/s" "$decoy"

# The reset of a retired or interrupted hierarchy happens under the exclusive keys lock: a build
# starting while another creates the hierarchy does not remove it.
cat > "$base/paced-tool.sh" <<'TOOL'
# Stand-in for tools/release/release.py: init writes approval first, pauses, then the rest.
key() {
    printf -- '-----BEGIN PRIVATE KEY-----\n%s\n' "$WHO" > "$1.key"
    printf -- '-----BEGIN CERTIFICATE-----\n%s\n' "$WHO" > "$1.crt"
}
case $1 in
init) echo "$WHO" >> "$INITS"; mkdir -p "$2"; key "$2/approval"; : > "$CREATING"; sleep "${PAUSE:-2}"
      for name in root boot kernel module model; do key "$2/$name"; done ;;
issue) key "$2/$3" ;;
esac
TOOL
paced() {
    WHO=$1 PAUSE=$2 INITS=$base/inits CREATING=$base/creating-$1 WL_SECUREBOOT_SCRATCH=$scratch sh -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        exec 3>>"$WL_SECUREBOOT_SCRATCH/keys.lock"
        flock -s 3
        # A barrier: every creator holds the lock shared and finds the scratch incomplete before
        # any can take it exclusively (that waits for every shared hold).
        if [ -n "${BARRIER:-}" ]; then
            : > "$BARRIER-$WHO"
            for peer in $PEERS; do
                until [ -e "$BARRIER-$peer" ]; do sleep .05; done
            done
            if release_keys_ready "$WL_SECUREBOOT_SCRATCH"; then exit 3; fi
            : > "$BARRIER-saw-incomplete-$WHO"
        fi
        release_create_keys sh "$2/paced-tool.sh"
        [ -e "$WL_SECUREBOOT_SCRATCH/keys-complete" ]' paced "$WL" "$base" > "$base/paced-$1.log" 2>&1
}
rm -f "$base/inits" "$base"/creating-*
mkdir -p "$scratch"
paced first 5 &
first=$!
n=0
until [ -e "$base/creating-first" ]; do
    n=$((n + 1))
    [ "$n" -lt 100 ] || fail 'the stand-in creator never started'
    sleep .1
done
# A real build on the same scratch; it fails later for want of a kernel tree.
WL_SECUREBOOT_SCRATCH=$scratch WL_SECUREBOOT_OUT=$base/image WL_KERNEL_OUT=$base/kernel \
    WL_KERNEL_SRC=$base/no-kernel-tree WL_RELEASE_KEEP_TEST_KEYS=1 \
    sh tools/release/build-test-image.sh > "$base/racing-build.log" 2>&1 &
racing=$!
status=0
wait "$first" || status=$?
[ "$status" -eq 0 ] || { cat "$base/paced-first.log" >&2; fail 'a build starting during key creation removed the hierarchy being made'; }
wait "$racing" && fail 'the racing build succeeded without a kernel tree'
[ "$(wc -l < "$base/inits")" -eq 1 ] || fail 'the racing build made the hierarchy again'
grep -q 'private test keys retired' "$base/racing-build.log" || fail 'the racing build did not retire the keys it failed with'
rm -rf "$scratch"

# Two creators on one scratch: the second, once it holds the lock, finds the first's hierarchy
# complete and uses it; one hierarchy, made once, intact.
rm -f "$base/inits" "$base"/creating-* "$base"/ready-*
mkdir -p "$scratch"
BARRIER=$base/ready PEERS='one two' paced one 2 &
one=$!
BARRIER=$base/ready PEERS='one two' paced two 2 &
two=$!
wait "$one" || { cat "$base/paced-one.log" >&2; fail 'the first of two creators failed'; }
wait "$two" || { cat "$base/paced-two.log" >&2; fail 'the second of two creators failed'; }
[ "$(wc -l < "$base/inits")" -eq 1 ] || fail "two creators made the hierarchy $(wc -l < "$base/inits") times"
maker=$(cat "$base/inits")
for name in $hierarchy; do
    [ -s "$scratch/release/$name.key" ] && [ -s "$scratch/release/$name.crt" ] ||
        fail "the hierarchy of two creators lacks $name.key or $name.crt"
    grep -q "^$maker\$" "$scratch/release/$name.key" || fail "$name.key is not from the one creation"
done
[ -e "$scratch/keys-complete" ] && [ ! -e "$scratch/keys-creating" ] || fail 'two creators did not end complete'
[ -e "$base/ready-saw-incomplete-one" ] && [ -e "$base/ready-saw-incomplete-two" ] ||
    fail 'the two creators did not both find the scratch incomplete before either made it'
rm -rf "$scratch"

# Retirement never goes through a link. A release entry linking to another scratch's hierarchy,
# or to a folder outside local/, retired by the build's own retirement trap: nothing at the link
# target is removed, and retirement fails loudly with retire-pending kept.
other=$WL/local/tmp/way-releasekeys/retire-$$-other
mkdir -p "$other/release"
for name in $hierarchy; do
    printf -- '-----BEGIN PRIVATE KEY-----\nanother scratch, not a key\n' > "$other/release/$name.key"
done
outside=$WL/kernel/configs
[ -z "$(find "$outside" -maxdepth 1 \( -name '*.key' -o -name '*.pem' \))" ] ||
    fail "$outside holds key-named files; it cannot serve as the outside folder"
outside_before=$(ls -la "$outside" | sha256sum)
linked_build() {
    rm -rf "$scratch"
    mkdir -p "$scratch"
    ln -s "$1" "$scratch/release"
    status=0
    WL_SECUREBOOT_SCRATCH=$scratch WL_SECUREBOOT_OUT=$base/image WL_KERNEL_OUT=$base/kernel \
        WL_KERNEL_SRC=$base/no-kernel-tree WL_RELEASE_KEEP_TEST_KEYS=1 \
        sh tools/release/build-test-image.sh > "$base/linked-build.log" 2>&1 || status=$?
    [ "$status" -ne 0 ] || fail "a build with release linking to $1 succeeded"
    grep -q 'private test keys NOT retired' "$base/linked-build.log" ||
        fail "retirement with release linking to $1 did not fail loudly"
    grep -q 'is a symbolic link, not this scratch' "$base/linked-build.log" ||
        fail "retirement with release linking to $1 did not name the link"
    [ -e "$scratch/retire-pending" ] || fail "retirement with release linking to $1 cleared retire-pending"
    [ -L "$scratch/release" ] || fail "the release link to $1 is gone"
    rm "$scratch/release"
}
linked_build "$other/release"
[ "$(private_keys "$other" | wc -l)" -eq 7 ] ||
    fail "retirement removed another scratch's keys through a release link"
linked_build "$outside"
[ "$(ls -la "$outside" | sha256sum)" = "$outside_before" ] ||
    fail "retirement changed $outside through a release link"
# A key file that is itself a link, in a real release folder, is not removed either.
plant
ln -s "$other/release/root.key" "$scratch/release/linked.key"
[ "$(ending ok 0)" -eq 1 ] || fail 'retirement of a scratch holding a linked key file did not fail'
[ -s "$other/release/root.key" ] || fail 'retirement removed the target of a linked key file'
rm -f "$scratch/release/linked.key"
[ "$(ending ok 1)" -eq 0 ] || fail 'the next step after the linked key file went failed'
# Links several folders down in the scratch, in the release folder and beside it. A folder link
# is never entered: what lies behind it is not this scratch's and stays. A key-named link is
# not removed, is named, and fails the retirement, as one directly in the release folder does;
# the scratch's own key beside it, at the same depth, goes.
plant
mkdir -p "$scratch/release/sub/deeper" "$scratch/work/a/b"
ln -s "$other/release" "$scratch/release/sub/deeper/folder"
ln -s "$other/release" "$scratch/work/a/b/folder"
printf -- '-----BEGIN PRIVATE KEY-----\nstand-in, not a key\n' > "$scratch/work/a/b/own.txt"
[ "$(ending ok 0)" -eq 0 ] || fail 'retirement of a scratch with folder links several folders down failed'
[ ! -e "$scratch/work/a/b/own.txt" ] || fail 'a key several folders down outlived retirement'
[ -z "$(private_keys "$scratch")" ] || fail 'keys outlived retirement beside folder links'
[ "$(private_keys "$other" | wc -l)" -eq 7 ] ||
    fail "retirement removed another scratch's keys through a folder link several folders down"
plant
for linked in release/sub/deeper/linked.key work/a/b/linked.pem; do
    ln -s "$other/release/root.key" "$scratch/$linked"
    status=0
    WL_SECUREBOOT_SCRATCH=$scratch WL_RELEASE_KEEP_TEST_KEYS=0 sh -c '
        set -eu
        WL=$1
        cd "$WL"
        . tools/release/common.sh
        release_key_lifetime' deep "$WL" > "$base/deep.log" 2>&1 || status=$?
    [ "$status" -eq 1 ] || fail "retirement of a scratch holding the key link $linked exited $status, not 1"
    grep -q "not removing $scratch/$linked: not a regular file" "$base/deep.log" ||
        fail "retirement did not name the key link $linked"
    [ -e "$scratch/retire-pending" ] || fail "retirement with the key link $linked cleared retire-pending"
    [ -L "$scratch/$linked" ] || fail "the key link $linked was removed"
    [ -s "$other/release/root.key" ] || fail "retirement removed the target of the key link $linked"
    rm "$scratch/$linked"
    [ "$(ending ok 1)" -eq 0 ] || fail "the next step after the key link $linked went failed"
    plant
done
[ "$(private_keys "$other" | wc -l)" -eq 7 ] || fail "another scratch's keys did not survive the link cases"
rm -rf "$scratch" "$other"

# The build itself. On Debian (the default) its keys are issued in a builder guest
# (tools/release/guest-issue.sh, tools/release/guest-step-run.sh), which this host test does not
# start: the build is given a complete hierarchy as that issuance leaves it in the scratch, is asked
# to keep it, and fails before its kernel (its builder kernel is not there): it must retire every key, and
# none may be anywhere the Debian path puts a copy (the runner's run folders, the issuance's own).
mkdir -p "$scratch"
plant
if env -u WL_KERNEL_BUILDER WL_KERNEL_GUEST_BOOT=$base/no-kernel WL_INSTANCE_DIST=debian WL_SECUREBOOT_SCRATCH=$scratch \
    WL_SECUREBOOT_OUT=$base/image WL_KERNEL_OUT=$base/kernel WL_KERNEL_SRC=$base/no-kernel-tree \
    WL_RELEASE_KEEP_TEST_KEYS=1 sh tools/release/build-test-image.sh > "$base/build.log" 2>&1; then
    fail 'the Debian build succeeded without its builder kernel'
fi
grep -q 'private test keys retired' "$base/build.log" || fail 'the failed Debian build did not say it retired its keys'
! grep -q 'created test release hierarchy' "$base/build.log" || fail 'the Debian build issued keys on this machine'
left=$(private_keys "$scratch")
[ -z "$left" ] || fail "keys outlived a failed Debian build that was asked to keep them: $left"
left=$(find "$scratch" -name '*.key' -type f 2>/dev/null)
[ -z "$left" ] || fail "keys outlived a failed Debian build: $left"
[ ! -e "$scratch/keys-complete" ] || fail 'the failed Debian build left its keys marked complete'
# The later steps refuse a scratch without keys instead of running half-way.
for step in quote.sh run.sh; do
    if WL_SECUREBOOT_SCRATCH=$scratch sh "tests/way-release/$step" > "$base/$step.log" 2>&1; then
        fail "$step ran without keys"
    fi
    grep -q 'keys of this scratch are retired' "$base/$step.log" || fail "$step did not name the retired keys"
done

# The host test on Debian runs whole in a builder guest, given public material only: without a
# builder kernel it fails, and nothing private was ever staged for it here.
ls -d "$WL"/local/tmp/way-releasekeys/host-guest-* 2>/dev/null | sort > "$base/before-guest" || :
status=0
env -u WL_KERNEL_GUEST_BOOT -u WL_GUEST_STEP_KERNEL WL_INSTANCE_DIST=debian WL_KERNEL_OUT=$base/no-kernel \
    python3 tests/way-release/host.py > "$base/host-guest.log" 2>&1 || status=$?
[ "$status" -ne 0 ] || fail 'the Debian host test passed without a builder kernel'
staged=$(ls -d "$WL"/local/tmp/way-releasekeys/host-guest-* 2>/dev/null | sort | comm -13 "$base/before-guest" -)
[ -z "$staged" ] || fail "the Debian host test left its staged folder: $staged"
# The earlier base's host test, which made a throwaway hierarchy here, has left the tree: an explicit
# selection of it is refused before any key is made, naming the removal.
ls -d "$WL"/local/tmp/way-releasekeys/host-* 2>/dev/null | sort > "$base/before" || :
status=0
env WL_INSTANCE_DIST=ubuntu python3 tests/way-release/host.py > "$base/host.log" 2>&1 || status=$?
[ "$status" -ne 0 ] || fail 'the host test ran with WL_INSTANCE_DIST=ubuntu'
grep -q "the earlier base's release path has left the tree" "$base/host.log" ||
    fail 'the host test did not name the removal of the earlier base'
made=$(ls -d "$WL"/local/tmp/way-releasekeys/host-* 2>/dev/null | sort | comm -13 "$base/before" -)
[ -z "$made" ] || fail "the refused host test made a folder: $made"
case "$base" in "$WL"/local/tmp/way-releasekeys/retire-*) rm -rf "$base" ;; esac
echo 'way-release retire: PASS (ok, failure, TERM, INT and HUP endings; retirement waits for or fails under a user of the keys or a child it started and the next step retires them; failed removals, stray keys and unreadable parts of the scratch are no retirement; paths with spaces; trailing-newline scratch names under dash and bash; no step enters keys being made or an interrupted creation, which the next creation replaces; scratches with .., a link or outside local/tmp/way-releasekeys refused with nothing removed; no reset under a creation in progress; two creators past a barrier make one hierarchy; retirement through a linked release folder or key file, also several folders down, refused with nothing at the target removed; a caller ignoring INT and HUP; a failed Debian build retiring its keys, none issued here; steps without keys; the Debian host test staging nothing private; the earlier base refused)'
