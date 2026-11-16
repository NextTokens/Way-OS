#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host self-test of tools/kernel-variant.sh, tools/kernel-out.sh and image/secureboot/keys.sh.
# It copies them into a throwaway checkout under local/tmp with a fake tools/build-kernel.sh and
# a fake image/secureboot/prepare.sh that record what they are asked to do, so no kernel is
# built and no key is made. Checks: what makes an output stale (fragment contents at the same
# path, a touched fragment, uncommitted and untracked changes in the tree, a build script's
# signing material); that an absent WL_KERNEL_OUT is refused unless WL_KERNEL_BUILD=1; that
# every build and --make sits behind the output lock and the disk guard; that a build waits for
# a suite holding the output and is refused under its own holder; per-scratch outputs; and that
# key preparation waits for a holder of the keys and only runs when a file is missing.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
SCRATCH=$WL/local/tmp/way-variants
T=$SCRATCH/checkout
case "$T" in "$WL"/local/tmp/*) ;; *) exit 2 ;; esac
rm -rf "$T"
mkdir -p "$T/tools" "$T/kernel/configs" "$T/image/secureboot" "$T/local/build" "$T/local/tmp"
export TMPDIR=$SCRATCH

fail() { echo "way-variants: FAIL $*" >&2; exit 1; }
pass() { echo "way-variants: ok $*"; }

cp "$WL/tools/kernel-variant.sh" "$WL/tools/kernel-out.sh" "$T/tools/"
cp "$WL/image/secureboot/keys.sh" "$WL/image/secureboot/build-kernel.sh" "$T/image/secureboot/"
printf 'CONFIG_LOCALVERSION="-way"\n' > "$T/kernel/configs/way-dev.config"
printf 'CONFIG_ALPHA=y\n' > "$T/kernel/configs/alpha.config"
cat > "$T/kernel/variants.conf" <<'EOF'
dev
alpha  kernel/configs/alpha.config
fake   @tools/fake-builder.sh kernel/configs/alpha.config
EOF

# Records each build. A build is only valid while its output's lock is held exclusively.
cat > "$T/tools/build-kernel.sh" <<'EOF'
#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
out=$WL_KERNEL_OUT
mkdir -p "$out/arch/x86/boot"
if [ "${FAKE_REQUIRE_LOCK:-x}" = x ] && flock -n -s "$out.lock" true; then
    echo "fake build-kernel: $out.lock is not held exclusively" >&2; exit 9
fi
[ -n "${FAKE_BUILD_SLEEP:-}" ] && sleep "$FAKE_BUILD_SLEEP"
printf '%s\n' "$WL/kernel/configs/way-$1.config" ${WL_KERNEL_FRAGMENTS:-} > "$out/.way-fragments"
shift
if [ $# -eq 0 ] || [ ! -f "$out/.config" ]; then : > "$out/.config"; fi
: > "$out/arch/x86/boot/bzImage"
echo "build $*" >> "$out/builds.log"
EOF
cat > "$T/tools/fake-builder.sh" <<'EOF'
#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
case "${1:-}" in
--scope) printf '%s' "${FAKE_SCOPE:-}"; exit 0 ;;
--stamp) echo "material=${FAKE_MATERIAL:-one}"; exit 0 ;;
esac
[ "${WL_KERNEL_VARIANT_BUILD:-0}" = 1 ] || exit 8
WL_KERNEL_FRAGMENTS="$WL/kernel/configs/alpha.config" sh "$WL/tools/build-kernel.sh" dev
EOF
# Makes every file keys.sh requires and records the run; refuses to run unlocked.
cat > "$T/image/secureboot/prepare.sh" <<'EOF'
#!/bin/sh
set -eu
s=$WL_SECUREBOOT_SCRATCH
[ "${WL_SECUREBOOT_KEYS_LOCKED:-0}" = 1 ] || exit 7
flock -n -s "$s/keys.lock" true && { echo "fake prepare: keys.lock not exclusive" >&2; exit 7; }
mkdir -p "$s/keys" "$s/firmware" "$s/tools/usr/bin"
for n in pk kek project rogue model; do
    [ -s "$s/keys/$n.key" ] || echo "$n-key-$(date +%s%N)" > "$s/keys/$n.key"
    [ -s "$s/keys/$n.crt" ] || echo "$n-crt" > "$s/keys/$n.crt"
done
cat "$s/keys/project.key" "$s/keys/project.crt" > "$s/keys/module.pem"
echo 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"' > "$s/signing.config"
for f in firmware/code.fd firmware/blank.fd firmware/enrolled.fd firmware/enrolled.json \
         tools/swtpm tools/usr/bin/virt-fw-vars; do echo x > "$s/$f"; done
echo run >> "$s/prepare-runs"
EOF

# The kernel tree: a git repository of its own.
SRC=$T/src
mkdir -p "$SRC"
echo 'all:' > "$SRC/Makefile"
echo one > "$SRC/file.c"
git -C "$SRC" init -q -b main
git -C "$SRC" -c user.name=test -c user.email=test@invalid add -A
git -C "$SRC" -c user.name=test -c user.email=test@invalid commit -q -m tree
export WL_KERNEL_SRC=$SRC
KV="sh $T/tools/kernel-variant.sh"
builds() { cat "$1/builds.log" 2>/dev/null | wc -l | tr -d ' '; }

# 3: the stamp.
out=$($KV alpha)
[ "$out" = "$T/local/build/kernel-alpha-src" ] || fail "output name $out"
[ "$(builds "$out")" = 1 ] || fail 'first request did not build'
$KV alpha > /dev/null
[ "$(builds "$out")" = 1 ] || fail 'an unchanged request rebuilt'
pass 'an unchanged tree and fragments reuse the output'
printf 'CONFIG_ALPHA=m\n' > "$T/kernel/configs/alpha.config"
$KV alpha > /dev/null
[ "$(builds "$out")" = 2 ] || fail 'a fragment edited at the same path did not rebuild'
pass 'a fragment edited at the same path rebuilds'
sleep 1; touch "$T/kernel/configs/alpha.config"
$KV alpha > /dev/null
[ "$(builds "$out")" = 3 ] || fail 'a touched fragment did not rebuild'
pass 'a fragment newer than .config rebuilds'
echo two > "$SRC/file.c"
$KV alpha > /dev/null
[ "$(builds "$out")" = 4 ] || fail 'an uncommitted change did not rebuild'
echo three > "$SRC/file.c"
$KV alpha > /dev/null
[ "$(builds "$out")" = 5 ] || fail 'a second uncommitted change did not rebuild'
$KV alpha > /dev/null
[ "$(builds "$out")" = 5 ] || fail 'the same uncommitted change rebuilt'
echo new > "$SRC/new.c"
$KV alpha > /dev/null
[ "$(builds "$out")" = 6 ] || fail 'an untracked file did not rebuild'
echo newer > "$SRC/new.c"
$KV alpha > /dev/null
[ "$(builds "$out")" = 7 ] || fail 'an edited untracked file did not rebuild'
pass 'uncommitted and untracked changes in the tree rebuild, unchanged ones do not'
fout=$($KV fake)
FAKE_MATERIAL=two $KV fake > /dev/null
[ "$(builds "$fout")" = 2 ] || fail "a build script's new signing material did not rebuild"
pass "a build script's signing material is part of the stamp"
sout=$(FAKE_SCOPE=abcd1234 $KV fake)
[ "$sout" = "$T/local/build/kernel-fake-abcd1234-src" ] || fail "scoped output $sout"
pass 'a build script scope gets an output of its own'

# 4: explicit outputs, the disk guard and --make.
. "$T/tools/kernel-out.sh"
WL=$T
( WL_KERNEL_OUT=$T/local/build/absent; kernel_out alpha ) 2>/dev/null &&
    fail 'an absent WL_KERNEL_OUT was accepted'
[ ! -e "$T/local/build/absent/arch" ] || fail 'an absent WL_KERNEL_OUT was built silently'
( WL_KERNEL_OUT=$T/local/build/explicit WL_KERNEL_BUILD=1; kernel_out alpha;
  [ "$WL_KERNEL_OUT" = "$T/local/build/explicit" ] ) || fail 'WL_KERNEL_BUILD=1 did not build there'
[ "$(builds "$T/local/build/explicit")" = 1 ] || fail 'the explicit build count'
pass 'an absent WL_KERNEL_OUT is refused; WL_KERNEL_BUILD=1 builds the variant there'
echo four > "$SRC/file.c"
WL_KERNEL_DISK_LIMIT=0 $KV alpha 2>/dev/null && fail 'the disk guard let a build through'
WL_KERNEL_DISK_LIMIT=0 $KV --into "$T/local/build/other" alpha 2>/dev/null &&
    fail 'the disk guard let an --into build through'
WL_KERNEL_DISK_LIMIT=0 $KV --make "$out" W=1 2>/dev/null && fail 'the disk guard let --make through'
WL_KERNEL_DISK_LIMIT=99 $KV alpha > /dev/null || fail 'a limit above 85% was not capped (or failed)'
pass 'the disk guard covers builds, --into and --make; a limit cannot be raised past 85%'
before=$(builds "$out")
$KV --make "$out" W=1 > /dev/null 2>&1 || fail '--make on a current output'
[ "$(builds "$out")" = $((before + 1)) ] || fail '--make did not build'
[ ! -f "$out/.way-stamp" ] || fail '--make left the stamp of the build it changed'
$KV alpha > /dev/null
FAKE_REQUIRE_LOCK=s $KV --make "$out" M="$SCRATCH/module" modules > /dev/null 2>&1 ||
    fail '--make of an external module'
[ -f "$out/.way-stamp" ] || fail 'an external module build dropped the stamp'
pass '--make runs under the output lock; only an external module keeps the stamp'

# 5: a build waits for a suite using the output, and is refused under its own holder.
(
    WL_KERNEL_OUT=$out
    kernel_out alpha
    touch "$SCRATCH/holding"
    sleep 4
) &
holder=$!
n=0; while [ ! -f "$SCRATCH/holding" ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'holder'; sleep .05; done
rm -f "$SCRATCH/holding"
echo five > "$SRC/file.c"
before=$(builds "$out")
started=$(date +%s)
$KV alpha > /dev/null
waited=$(( $(date +%s) - started ))
wait "$holder"
[ "$waited" -ge 2 ] || fail "a rebuild did not wait for the suite holding the output (${waited}s)"
[ "$(builds "$out")" = $((before + 1)) ] || fail 'the rebuild after the holder'
pass "a rebuild waits for a suite that holds the output (${waited}s)"
(
    WL_KERNEL_OUT=$out
    kernel_out alpha
    echo six > "$SRC/file.c"
    WL_KERNEL_OUT=
    kernel_out alpha
) 2>"$SCRATCH/held.err" && fail 'a rebuild under its own holder was not refused'
grep -q 'in use by this run' "$SCRATCH/held.err" || fail 'the holder refusal names its reason'
pass 'a rebuild of an output this run holds is refused, not deadlocked'
(
    WL_KERNEL_OUT=$out
    kernel_out alpha
    FAKE_REQUIRE_LOCK=s $KV --make "$out" M="$SCRATCH/module" modules > /dev/null 2>&1
) || fail 'an external module build under a holder of the output'
pass 'an external module builds while the output is held'

# 6: the Secure Boot scratch keys.
. "$T/image/secureboot/keys.sh"
sb=$T/local/tmp/way-secureboot
( secureboot_keys ) || fail 'first keys'
[ "$(wc -l < "$sb/prepare-runs")" = 1 ] || fail 'prepare did not run for an empty scratch'
( secureboot_keys ) || fail 'second keys'
[ "$(wc -l < "$sb/prepare-runs")" = 1 ] || fail 'prepare ran for a complete scratch'
for missing in keys/project.crt keys/module.pem signing.config firmware/enrolled.fd; do
    rm "$sb/$missing"
    ( secureboot_keys ) || fail "keys without $missing"
    [ -s "$sb/$missing" ] || fail "prepare did not restore $missing"
done
[ "$(wc -l < "$sb/prepare-runs")" = 5 ] || fail 'prepare runs for missing files'
echo other > "$sb/keys/module.pem"
( secureboot_keys ) || fail 'keys with a stale module.pem'
[ "$(wc -l < "$sb/prepare-runs")" = 6 ] || fail 'a module.pem of another key was not remade'
pass 'prepare runs only when a required file is missing or module.pem is not the project key'
(
    secureboot_keys
    touch "$SCRATCH/keys-holding"
    sleep 4
) &
holder=$!
n=0; while [ ! -f "$SCRATCH/keys-holding" ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'keys holder'; sleep .05; done
rm -f "$SCRATCH/keys-holding" "$sb/keys/module.pem"
started=$(date +%s)
( secureboot_keys ) || fail 'keys after the holder'
waited=$(( $(date +%s) - started ))
wait "$holder"
[ "$waited" -ge 2 ] || fail "key preparation did not wait for a holder of the keys (${waited}s)"
pass "key preparation waits for a run that holds the keys (${waited}s)"
[ -z "$(WL_SECUREBOOT_SCRATCH=$sb sh "$T/image/secureboot/build-kernel.sh" --scope)" ] ||
    fail 'the default scratch has a scope'
other=$T/local/tmp/other-scratch
scope=$(WL_SECUREBOOT_SCRATCH=$other sh "$T/image/secureboot/build-kernel.sh" --scope)
[ ${#scope} -eq 8 ] || fail "another scratch's scope '$scope'"
s1=$(WL_SECUREBOOT_SCRATCH=$sb sh "$T/image/secureboot/build-kernel.sh" --stamp)
rm "$sb/keys/project.key" "$sb/keys/module.pem"
s2=$(WL_SECUREBOOT_SCRATCH=$sb sh "$T/image/secureboot/build-kernel.sh" --stamp)
[ "$s1" != "$s2" ] || fail 'new Secure Boot keys did not change the stamp'
pass 'the Secure Boot build script names an output per scratch and stamps its keys'

rm -rf "$T"
echo 'way-variants selftest: PASS'
