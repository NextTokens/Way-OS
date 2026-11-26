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
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
# WL becomes the throwaway checkout below; REPO stays the repository under test.
REPO=$WL
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# WL_VARIANTS_SCRATCH: a private folder for the run (under local/tmp).
SCRATCH=${WL_VARIANTS_SCRATCH:-$WL/local/tmp/way-variants}
T=$SCRATCH/checkout
case "$T" in "$WL"/local/tmp/*) ;; *) exit 2 ;; esac
rm -rf "$T"
mkdir -p "$T/tools/release" "$T/kernel/configs" "$T/image/secureboot" "$T/local/build" "$T/local/tmp"
export TMPDIR=$SCRATCH
# The cases are builds on this machine by stand-ins (no kernel): the development mode, by name
# (tools/kernel-builder.sh); the default builder, the Debian builder guest, has cases of its own
# (tests/way-reprobuild/kernel_builder_test.py). A kernel built here is booted and packed nowhere
# (tools/kernel-guest-verify.sh --boot), so the stand-in build shapes its output as a guest build
# booted from the pinned image's own kernel (its record, below), which kernel_out takes as any.
export WL_KERNEL_BUILDER=host-development

fail() { echo "way-variants: FAIL $*" >&2; exit 1; }
pass() { echo "way-variants: ok $*"; }

cp "$WL/tools/kernel-variant.sh" "$WL/tools/kernel-out.sh" "$WL/tools/kernel-guest-verify.sh" \
    "$WL/tools/toolroot-select.sh" "$WL/tools/kernel-builder.sh" "$WL/tools/toolroot-path.sh" "$T/tools/"
# What the boot check reads for a guest build's chain: the image pins, through base.sh.
mkdir -p "$T/tools/instance/debian"
cp "$WL/tools/instance/base.sh" "$T/tools/instance/"
cp "$WL/tools/instance/debian/image.env" "$T/tools/instance/debian/"
# The Debian base's Secure Boot scratch takes its TPM emulator from a Debian tool root with its
# MANIFEST (keys.sh, secureboot_swtpm_root): the checkout gets the repository's, by the same link
# the unit worktrees have (local/toolroot-debian), selected for the key steps below.
toolroot=$(CDPATH= cd -P -- "$WL/local/toolroot-debian" 2>/dev/null && pwd -P && echo .) &&
    { toolroot=${toolroot%?}; toolroot=${toolroot%?}; [ -f "$toolroot/MANIFEST" ]; } || {
    echo "way-variants: FAIL no Debian tool root with its MANIFEST at $WL/local/toolroot-debian (tools/fetch-toolroot.sh)" >&2; exit 1; }
ln -s "$toolroot" "$T/local/toolroot-debian"
cp "$WL/image/secureboot/keys.sh" "$WL/image/secureboot/build-kernel.sh" \
    "$WL/image/secureboot/boot-entries.sh" "$T/image/secureboot/"
cp "$WL/env.sh" "$T/"
cp "$WL/kernel/base.env" "$T/kernel/"
cp "$WL/tools/release/common.sh" "$T/tools/release/"
printf 'CONFIG_LOCALVERSION="-way"\n' > "$T/kernel/configs/way-dev.config"
printf 'CONFIG_ALPHA=y\n' > "$T/kernel/configs/alpha.config"
cat > "$T/kernel/variants.conf" <<'EOF'
dev
alpha  kernel/configs/alpha.config
lane   kernel/configs/alpha.config
fake   @tools/fake-builder.sh kernel/configs/alpha.config
always @tools/always-builder.sh kernel/configs/alpha.config
keyed  @tools/keyed-builder.sh kernel/configs/alpha.config
EOF

# Records each build. A build is only valid while its output's lock is held exclusively.
cat > "$T/tools/build-kernel.sh" <<'EOF'
#!/bin/sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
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
# The output's guest record (as tests/way-tools/standin-kernel.sh writes it, keeping the fragment
# list this build wrote): a manifest of every file, the pinned image's kernel as its boot kernel.
. "$WL/tools/instance/debian/image.env"
cd "$out"
find . -type f ! -name '.way-*' | sed 's@^\./@@' | LC_ALL=C sort | while IFS= read -r file; do
    printf '%s  %s\n' "$(sha256sum < "$file" | cut -d ' ' -f 1)" "$file"
done > .way-guest-manifest
{
    printf 'boot-kernel debian-image image=%s release=%s bzImage=%s initrd=%s\nmanifest %s\n' \
        "$WL_INSTANCE_SHA256" "$WL_INSTANCE_KERNEL_RELEASE" "$WL_INSTANCE_KERNEL_SHA256" "$WL_INSTANCE_INITRD_SHA256" \
        "$(sha256sum < .way-guest-manifest | cut -d ' ' -f 1)"
    while IFS= read -r fragment; do
        printf 'fragment %s  %s\n' "$(sha256sum < "$fragment" | cut -d ' ' -f 1)" "$fragment"
    done < .way-fragments
} > .way-guest-built
EOF
cat > "$T/tools/fake-builder.sh" <<'EOF'
#!/bin/sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
case "${1:-}" in
--scope) printf '%s' "${FAKE_SCOPE:-}"; exit 0 ;;
--stamp) echo "material=${FAKE_MATERIAL:-one}"; exit 0 ;;
esac
[ "${WL_KERNEL_VARIANT_BUILD:-0}" = 1 ] || exit 8
WL_KERNEL_FRAGMENTS="$WL/kernel/configs/alpha.config" sh "$WL/tools/build-kernel.sh" dev
EOF
# Always builds (as the release build does), under the output lock.
cat > "$T/tools/always-builder.sh" <<'EOF'
#!/bin/sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
case "${1:-}" in --scope) exit 0 ;; --stamp) echo always-build; exit 0 ;; esac
WL_KERNEL_FRAGMENTS="$WL/kernel/configs/alpha.config" sh "$WL/tools/build-kernel.sh" dev
EOF
# Builds holding the output, then takes the Secure Boot keys of its scratch, as the Secure Boot
# build does; it removes module.pem first, so it needs them exclusively (prepare).
cat > "$T/tools/keyed-builder.sh" <<'EOF'
#!/bin/sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
case "${1:-}" in --scope) exit 0 ;; --stamp) echo "keyed=${FAKE_MATERIAL:-one}"; exit 0 ;; esac
. "$WL/image/secureboot/keys.sh"
rm -f "$(secureboot_scratch)/keys/module.pem"
secureboot_keys
WL_KERNEL_FRAGMENTS="$WL/kernel/configs/alpha.config" sh "$WL/tools/build-kernel.sh" dev
EOF
# Makes every file keys.sh requires and records the run; refuses to run unlocked. That includes
# the TPM emulator as the real prepare.sh makes it: the selected tool root's
# (keys.sh secureboot_swtpm_root refuses any other), here one file of its closure, copied byte for
# byte with the closure list, the digest list, the wrapper and the record keys.sh checks.
cat > "$T/image/secureboot/prepare.sh" <<'EOF'
#!/bin/sh
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
s=$WL_SECUREBOOT_SCRATCH
[ "${WL_SECUREBOOT_KEYS_LOCKED:-0}" = 1 ] || exit 7
flock -n -s "$s/keys.lock" true && { echo "fake prepare: keys.lock not exclusive" >&2; exit 7; }
. "$WL/image/secureboot/keys.sh"
secureboot_swtpm_root || exit 1
mkdir -p "$s/keys" "$s/firmware" "$s/tools/usr/bin"
for n in pk kek project rogue model; do
    [ -s "$s/keys/$n.key" ] || echo "$n-key-$(date +%s%N)" > "$s/keys/$n.key"
    [ -s "$s/keys/$n.crt" ] || echo "$n-crt" > "$s/keys/$n.crt"
done
cat "$s/keys/project.key" "$s/keys/project.crt" > "$s/keys/module.pem"
echo 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"' > "$s/signing.config"
for f in firmware/code.fd firmware/blank.fd firmware/enrolled.fd firmware/enrolled.json \
         tools/swtpm tools/usr/bin/virt-fw-vars; do echo x > "$s/$f"; done
p=$(CDPATH= cd -P -- "$s" && pwd -P && echo .)
p=${p%?}; p=${p%?}
c=$p/tools/swtpm-closure.fake
rm -rf "$c"
mkdir -p "$c"
cp "$_sb_root/guest/usr/bin/swtpm" "$c/swtpm"
printf '# MANIFEST %s\ntoolroot swtpm %s guest/usr/bin/swtpm\n' "$_sb_manifest" "$(sha256sum < "$c/swtpm" | cut -d' ' -f1)" > "$c/.way-closure"
(cd "$c" && sha256sum .way-closure swtpm) > "$p/tools/sums.new"
mv "$p/tools/sums.new" "$c/.way-sums"
secureboot_swtpm_wrapper "$c" > "$s/tools/swtpm"
printf 'root %s\nmanifest %s\nguest-manifest %s\nclosure %s\nsums %s\n' "$_sb_root" "$_sb_manifest" \
    "$_sb_guest_manifest" "$c" "$(sha256sum < "$c/.way-sums" | cut -d' ' -f1)" > "$s/tools/swtpm.record"
prep_dir=$(dirname -- "$0" && echo .)
prep_dir=${prep_dir%?}; prep_dir=${prep_dir%?}
sh "$prep_dir/boot-entries.sh" --stamp > "$s/firmware/boot-entries"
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
# Physical paths: the tree through a link, or through '..' after a link (a decoy sits where a
# logical change of directory would land), is the tree itself and gets its output; an output
# spelled through a link is given, held and locked as its target.
ln -s "$SRC" "$T/src-link"
[ "$(WL_KERNEL_SRC=$T/src-link $KV alpha)" = "$out" ] || fail 'the tree through a link got another output'
mkdir -p "$T/far/inner" "$T/tree"
echo 'all:' > "$T/tree/Makefile"
ln -s "$T/far/inner" "$T/near"
ln -s "$SRC" "$T/far/tree"
[ "$(WL_KERNEL_SRC=$T/near/../tree $KV alpha)" = "$out" ] ||
    fail "'..' after a link did not reach the link target's tree"
[ ! -e "$T/local/build/kernel-alpha-tree" ] || fail "'..' after a link built the decoy tree"
ln -s "$out" "$T/out-link"
[ "$($KV --into "$T/out-link" alpha)" = "$out" ] || fail 'an output through a link was not given as its target'
[ ! -e "$T/out-link.lock" ] || fail 'an output through a link was locked under another name'
[ "$(. "$T/tools/kernel-out.sh"; kernel_hold "$T/out-link"; printf '%s' "$WL_KERNEL_HELD")" = "$out" ] ||
    fail 'kernel_hold held an output through a link under another name'
[ "$(builds "$out")" = 1 ] || fail 'a spelling through a link rebuilt the output'
pass 'a tree or an output through a link, or .. after a link, is its target: one output, one lock'
# CDPATH does not redirect a relative output, and an output named with a leading '-' is a name.
mkdir -p "$T/cdpath-decoy/rel-out"
[ "$(cd "$T" && CDPATH=$T/cdpath-decoy $KV --into rel-out alpha 2> /dev/null)" = "$T/rel-out" ] ||
    fail 'CDPATH redirected a relative output'
[ "$(cd "$T" && CDPATH=$T/cdpath-decoy sh -c '. "$1/tools/kernel-out.sh"; kernel_hold rel-out; printf "%s" "$WL_KERNEL_HELD"' sh "$T")" = "$T/rel-out" ] ||
    fail 'CDPATH redirected kernel_hold'
[ "$(cd "$T" && $KV --into -dash-out alpha 2> /dev/null)" = "$T/-dash-out" ] ||
    fail "an output named with a leading '-' was not built there"
pass "CDPATH does not redirect an output, and a leading '-' names one"
# A Secure Boot scratch through a link is its target: the same output scope.
mkdir -p "$T/sb-real"
ln -s "$T/sb-real" "$T/sb-link"
[ "$(WL_SECUREBOOT_SCRATCH=$T/sb-link sh "$T/image/secureboot/build-kernel.sh" --scope)" = \
  "$(WL_SECUREBOOT_SCRATCH=$T/sb-real sh "$T/image/secureboot/build-kernel.sh" --scope)" ] ||
    fail 'a Secure Boot scratch through a link got another scope'
pass 'a Secure Boot scratch through a link has its target'"'"'s scope'
# Under the heavy lane (an ancestor is "flock <...>/lane-heavy.lock <command>") an output
# that is current is given as ever, and one that would have to be built is refused, with
# the command to run first; a variant that says it cannot be built earlier is built.
lane=$T/lane-heavy.lock
[ "$(flock "$lane" $KV alpha)" = "$out" ] || fail 'a current output was not given under the lane'
if flock "$lane" $KV lane > "$T/lane.out" 2>&1; then fail 'a kernel was built under the lane'; fi
grep -q 'outside the lane: sh tools/kernel-variant.sh lane' "$T/lane.out" ||
    fail "the refusal under the lane does not name the command to run first: $(cat "$T/lane.out")"
[ ! -e "$T/local/build/kernel-lane-src/builds.log" ] || fail 'the refused build ran all the same'
if WL_HEAVY_LANE=held $KV lane > "$T/lane.out" 2>&1; then fail 'a kernel was built by a script that says it holds the lane'; fi
WL_KERNEL_BUILD_IN_LANE=lane flock "$lane" $KV lane > /dev/null || fail 'a variant that cannot be built earlier was refused'
pass 'no kernel is built under the heavy lane, but the one that says it must be'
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
sb=$T/local/tmp/way-secureboot-debian
# A selected folder without a tool-root manifest is refused before any key is written.
mkdir -p "$T/local/empty-root"
( WL_TOOLROOT=$T/local/empty-root WL_SECUREBOOT_SCRATCH=$T/local/tmp/no-root-scratch secureboot_keys ) 2>"$SCRATCH/no-root.err" &&
    fail 'keys were prepared from a folder without a tool-root manifest'
grep -q 'has no MANIFEST' "$SCRATCH/no-root.err" || fail "the refusal names the missing manifest: $(tail -n 1 "$SCRATCH/no-root.err")"
[ ! -e "$T/local/tmp/no-root-scratch/keys/project.key" ] || fail 'a key was written from a folder without a tool-root manifest'
pass 'the Debian base refuses key preparation from a folder without a tool-root manifest'
export WL_TOOLROOT=$T/local/toolroot-debian
( secureboot_keys ) || fail 'first keys'
[ "$(wc -l < "$sb/prepare-runs")" = 1 ] || fail 'prepare did not run for an empty scratch'
( secureboot_keys ) || fail 'second keys'
[ "$(wc -l < "$sb/prepare-runs")" = 1 ] || fail 'prepare ran for a complete scratch'
for missing in keys/project.crt keys/module.pem signing.config tools/swtpm.record; do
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


# Build inputs that tools/build-kernel.sh sources are part of the stamp.
out=$($KV alpha)
before=$(builds "$out")
echo '# edited' >> "$T/env.sh"
$KV alpha > /dev/null
[ "$(builds "$out")" = $((before + 1)) ] || fail 'an edited env.sh did not rebuild'
echo '# edited' >> "$T/kernel/base.env"
$KV alpha > /dev/null
[ "$(builds "$out")" = $((before + 2)) ] || fail 'an edited kernel/base.env did not rebuild'
$KV alpha > /dev/null
[ "$(builds "$out")" = $((before + 2)) ] || fail 'unchanged build inputs rebuilt'
pass 'env.sh and kernel/base.env, which tools/build-kernel.sh sources, are part of the stamp'

# A build script that cannot describe its signing builds on every request, under the lock.
aout=$($KV always)
$KV always > /dev/null
[ "$(builds "$aout")" = 2 ] || fail 'an always-build variant was reused'
[ ! -f "$aout/.way-stamp" ] || fail 'an always-build variant wrote a stamp'
pass 'an always-build variant builds on every request and leaves no stamp'

# Lock order: an output before the keys. Holding keys and asking for an output is refused at
# once; the order the suites use completes while a build holds the output and waits for keys.
(
    secureboot_keys
    WL_KERNEL_OUT=
    kernel_out alpha
) 2>"$SCRATCH/order.err" && fail 'an output was taken while holding keys'
grep -q 'lock order' "$SCRATCH/order.err" || fail 'the lock order refusal names its reason'
(
    secureboot_keys
    $KV alpha
) > /dev/null 2>"$SCRATCH/order2.err" && fail 'the helper took an output while its caller held keys'
grep -q 'lock order' "$SCRATCH/order2.err" || fail 'the helper lock order refusal names its reason'
pass 'asking for an output while holding Secure Boot keys is refused, not left to deadlock'
kout=$($KV keyed)
(
    WL_KERNEL_OUT=$kout
    kernel_out keyed
    secureboot_keys
    touch "$SCRATCH/order-holding"
    sleep 3
) &
holder=$!
n=0; while [ ! -f "$SCRATCH/order-holding" ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'order holder'; sleep .05; done
rm -f "$SCRATCH/order-holding"
before=$(builds "$kout")
FAKE_MATERIAL=two timeout 60 sh "$T/tools/kernel-variant.sh" keyed > /dev/null ||
    fail 'a build holding the output and needing the keys did not finish (deadlock?)'
wait "$holder"
[ "$(builds "$kout")" = $((before + 1)) ] || fail 'the keyed rebuild'
pass 'a suite holding output then keys and a build holding the output then wanting keys both finish'

# One scratch per run: a second one is refused and the first stays held.
(
    secureboot_keys
    WL_SECUREBOOT_SCRATCH=$T/local/tmp/second-scratch
    export WL_SECUREBOOT_SCRATCH
    if secureboot_keys 2>"$SCRATCH/second.err"; then exit 9; fi
    grep -q 'one scratch per run' "$SCRATCH/second.err" || exit 8
    flock -n -x "$sb/keys.lock" true && exit 7
    exit 0
) || fail "a second scratch in one run (status $?)"
pass 'a second scratch in one run is refused and the first stays held'

# The disk check comes before prepare.sh writes anything.
runs=$(wc -l < "$sb/prepare-runs")
rm "$sb/keys/module.pem"
( WL_KERNEL_DISK_LIMIT=0 secureboot_keys ) 2>/dev/null && fail 'keys were prepared above the disk limit'
[ "$(wc -l < "$sb/prepare-runs")" = "$runs" ] || fail 'prepare ran above the disk limit'
( secureboot_keys ) || fail 'keys after the disk check'
pass 'prepare.sh does not run above the disk limit'
# The tool root was selected for the key steps only: the steps below run as they always did.
unset WL_TOOLROOT

# A suite killed by a signal gives its outputs up; one run can hold two outputs at once.
(
    WL_KERNEL_OUT=$out
    kernel_out alpha
    WL_KERNEL_OUT=$aout
    kernel_out always
    touch "$SCRATCH/two-holding"
    exec sleep 30
) &
holder=$!
n=0; while [ ! -f "$SCRATCH/two-holding" ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'two holder'; sleep .05; done
rm -f "$SCRATCH/two-holding"
flock -n -x "$out.lock" true && fail 'the first of two held outputs was not held'
flock -n -x "$aout.lock" true && fail 'the second of two held outputs was not held'
kill -TERM "$holder"
wait "$holder" 2>/dev/null || :
flock -n -x "$out.lock" true || fail 'a terminated suite still holds its first output'
flock -n -x "$aout.lock" true || fail 'a terminated suite still holds its second output'
pass 'one run holds two outputs; a terminated suite releases both'

# An owned output: the owner builds it without locking again, everyone else waits until the
# owner's run ends.
own=$T/local/build/owned
(
    WL_KERNEL_OUT=$own
    kernel_own
    WL_KERNEL_OUT=$(timeout 60 sh "$T/tools/kernel-variant.sh" --into "$WL_KERNEL_OUT" always) || exit 9
    WL_KERNEL_OUT=$own
    kernel_out always || exit 8
    touch "$SCRATCH/own-holding"
    sleep 3
) &
holder=$!
n=0; while [ ! -f "$SCRATCH/own-holding" ]; do
    n=$((n+1)); [ "$n" -lt 200 ] || fail 'owner did not build its output'; sleep .05
done
rm -f "$SCRATCH/own-holding"
started=$(date +%s)
( WL_KERNEL_OUT=$own; kernel_out always ) || fail 'a suite after the owner'
waited=$(( $(date +%s) - started ))
wait "$holder" || fail "the owner's run (status $?)"
[ "$waited" -ge 2 ] || fail "a suite did not wait for the owner of an output (${waited}s)"
pass "an owned output is built by its owner without a second lock; others wait (${waited}s)"

# Key retirement (release builds) takes the scratch's keys lock exclusively.
rs=$T/local/tmp/way-releasekeys/build
mkdir -p "$rs/keys" "$rs/release"
for k in keys/project.key keys/module.pem release/approval.key; do echo stand-in > "$rs/$k"; done
(
    exec 3>>"$rs/keys.lock"
    flock -s 3
    touch "$SCRATCH/retire-holding"
    sleep 3
) &
holder=$!
n=0; while [ ! -f "$SCRATCH/retire-holding" ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'retire holder'; sleep .05; done
rm -f "$SCRATCH/retire-holding"
started=$(date +%s)
( cd "$T"; WL_SECUREBOOT_SCRATCH=$rs; . "$T/tools/release/common.sh"; release_retire_keys ) ||
    fail 'release_retire_keys'
waited=$(( $(date +%s) - started ))
wait "$holder"
[ "$waited" -ge 2 ] || fail "key retirement did not wait for a holder of the keys (${waited}s)"
[ -z "$(find "$rs" -name '*.key' -o -name '*.pem')" ] || fail 'keys outlived their retirement'
pass "release key retirement waits for the keys lock, then retires (${waited}s)"

# Two external module builds side by side on one output, through the real tools/build-kernel.sh
# (with a fake make, a fake merge_config.sh and no user scope): both succeed, and neither
# rewrites the output's fragment record.
T2=$SCRATCH/real
rm -rf "$T2"
mkdir -p "$T2/tools" "$T2/kernel/configs" "$T2/local/build" "$T2/bin" "$T2/src/scripts/kconfig"
ln -s "$toolroot" "$T2/local/toolroot-debian"
cp "$REPO/tools/kernel-variant.sh" "$REPO/tools/build-kernel.sh" "$REPO/tools/kernel-guest-verify.sh" \
    "$REPO/tools/kernel-builder.sh" "$T2/tools/"
cp "$REPO/env.sh" "$T2/"
cp "$REPO/kernel/base.env" "$T2/kernel/"
printf 'CONFIG_LOCALVERSION="-way"\n' > "$T2/kernel/configs/way-dev.config"
printf 'CONFIG_ALPHA=y\n' > "$T2/kernel/configs/alpha.config"
printf 'alpha kernel/configs/alpha.config\n' > "$T2/kernel/variants.conf"
cat > "$T2/bin/make" <<'EOF'
#!/bin/sh
out= module=
for arg; do case "$arg" in O=*) out=${arg#O=} ;; M=*) module=${arg#M=} ;; esac; done
for arg; do
    case "$arg" in
    defconfig) printf '#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 fake Kernel Configuration\n#\n' > "$out/.config" ;;
    bzImage) mkdir -p "$out/arch/x86/boot"; : > "$out/arch/x86/boot/bzImage" ;;
    esac
done
if [ -n "$module" ]; then sleep 1; : > "$module/probe-$$.ko"; fi
EOF
printf '#!/bin/sh\nexit 1\n' > "$T2/bin/systemd-run"
cat > "$T2/src/scripts/kconfig/merge_config.sh" <<'EOF'
#!/bin/sh
shift 3
base=$1
shift
cat "$@" >> "$base"
EOF
chmod 755 "$T2/bin/make" "$T2/bin/systemd-run" "$T2/src/scripts/kconfig/merge_config.sh"
echo 'all:' > "$T2/src/Makefile"
git -C "$T2/src" init -q -b main
git -C "$T2/src" -c user.name=test -c user.email=test@invalid add -A
git -C "$T2/src" -c user.name=test -c user.email=test@invalid commit -q -m tree
mkdir -p "$T2/module"
# rustc for the real build script, as for the fail-closed cases below: a stub of rustup's proxy
# over a stub rustup home made here. A clean machine has neither (no rustc on PATH, no
# ~/.rustup), and the real proxy must never run with a home of its own choosing.
. "$T2/kernel/base.env"
T2_TOOLCHAIN=$T2/rustup/toolchains/$WL_RUST_TOOLCHAIN-x86_64-unknown-linux-gnu
mkdir -p "$T2_TOOLCHAIN/bin" "$T2_TOOLCHAIN/lib/rustlib"
for t2_record in rust-installer-version multirust-channel-manifest.toml multirust-config.toml \
        manifest-rustc-x86_64-unknown-linux-gnu; do
    echo 3 > "$T2_TOOLCHAIN/lib/rustlib/$t2_record"
done
printf 'rustc-x86_64-unknown-linux-gnu\nrust-src\n' > "$T2_TOOLCHAIN/lib/rustlib/components"
printf 'version = "12"\n' > "$T2/rustup/settings.toml"
printf '%s\n' '#!/bin/sh' '[ "$*" = "--print sysroot" ] || exit 1' 'cd -P -- "${0%"${0##*/}"}.." && pwd -P' > "$T2_TOOLCHAIN/bin/rustc"
printf '#!/bin/sh\n[ -n "${RUSTUP_HOME:-}" ] || exit 1\nexec "$RUSTUP_HOME/toolchains/$RUSTUP_TOOLCHAIN-x86_64-unknown-linux-gnu/bin/rustc" "$@"\n' > "$T2/bin/rustc"
chmod 755 "$T2_TOOLCHAIN/bin/rustc" "$T2/bin/rustc"
rout=$(PATH="$T2/bin:$PATH" RUSTUP_HOME=$T2/rustup WL_KERNEL_SRC=$T2/src sh "$T2/tools/kernel-variant.sh" alpha) ||
    fail 'the real build-kernel.sh with a fake make'
record=$(stat -c '%i %Y' "$rout/.way-fragments")
sleep 1
for n in 1 2 3 4; do
    PATH="$T2/bin:$PATH" RUSTUP_HOME=$T2/rustup sh "$T2/tools/kernel-variant.sh" --make "$rout" M="$T2/module" modules \
        > "$SCRATCH/make-$n.log" 2>&1 &
done
status=0
for n in 1 2 3 4; do wait %$n || status=1; done
[ "$status" = 0 ] || { cat "$SCRATCH"/make-*.log >&2; fail 'simultaneous external module builds'; }
[ "$(ls "$T2/module" | grep -c '^probe-')" = 4 ] || fail 'not every module build ran'
[ "$(stat -c '%i %Y' "$rout/.way-fragments")" = "$record" ] ||
    fail 'an external module build rewrote the fragment record'
[ -z "$(ls "$rout" | grep '^\.way-fragments\.new' || :)" ] || fail 'a fragment record draft was left'
pass 'four external module builds side by side on one output; the fragment record is untouched'
rm -rf "$T2"

# The validation fails closed (review round 5): the real tools/build-kernel.sh with a fake make
# whose scratch resolutions of the hardening dependant check go wrong in turn. Each case is a
# fresh output, so the check runs. The control case passes; a scratch resolution that fails,
# one that leaves nothing, one that leaves a truncated file, and a truncated resolution with the
# fragment each fail the build. The fake make also records its environment: an inherited
# KBUILD_EXTMOD must not reach it. The fake make reads its mode from a file, since no variable
# of this shell reaches it.
T3=$SCRATCH/closed
case "$T3" in "$REPO"/local/tmp/*) ;; *) fail 'the fail-closed fixture must be under local/tmp' ;; esac
rm -rf "$T3"
mkdir -p "$T3/tools" "$T3/kernel/configs" "$T3/local" "$T3/bin" "$T3/src/scripts/kconfig"
ln -s "$toolroot" "$T3/local/toolroot-debian"
cp "$REPO/tools/build-kernel.sh" "$REPO/tools/kernel-builder.sh" "$T3/tools/"
cp "$REPO/env.sh" "$T3/"
cp "$REPO/kernel/base.env" "$T3/kernel/"
printf 'CONFIG_LOCALVERSION="-way"\n' > "$T3/kernel/configs/way-dev.config"
printf 'CONFIG_HARD=y\n# Dependants:\nCONFIG_HARD_DEP=y\n' > "$T3/kernel/configs/way-hardening.config"
printf 'CONFIG_ALPHA=y\n' > "$T3/kernel/configs/alpha.config"
{
    printf '#!/bin/sh\n'
    printf 'fixture=%s\n' "$T3"
    cat <<'FAKE'
mode=$(cat "$fixture/mode")
env > "$fixture/make-env"
out=
for arg; do case "$arg" in O=*) out=${arg#O=} ;; esac; done
side=output
case "$out" in */.way-hardening-check.*/with) side=with ;; */.way-hardening-check.*/without) side=without ;; esac
for arg; do
    case "$arg" in
    defconfig)
        [ "$mode $side" != "fail without" ] || exit 1
        printf '#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 fake Kernel Configuration\n#\nCONFIG_BASE=y\nCONFIG_LATE=y\n' > "$out/.config" ;;
    olddefconfig)
        case "$mode $side" in
        "empty without") : > "$out/.config" ;;
        "truncated without"|"truncated-with with")
            head -n 5 "$out/.config" > "$out/.config.t" && mv "$out/.config.t" "$out/.config" ;;
        esac ;;
    kernelrelease)
        [ "$mode" != postmake ] || printf 'CONFIG_SYNCED=y\n' >> "$out/.config" ;;
    esac
done
exit 0
FAKE
} > "$T3/bin/make"
printf '#!/bin/sh\nexit 1\n' > "$T3/bin/systemd-run"
printf '#!/bin/sh\nshift 3\nbase=$1\nshift\ncat "$@" >> "$base"\n' > "$T3/src/scripts/kconfig/merge_config.sh"
chmod 755 "$T3/bin/make" "$T3/bin/systemd-run" "$T3/src/scripts/kconfig/merge_config.sh"
# rustc for the real build script: a stub of rustup's proxy over a stub rustup home, so the real
# proxy is never run with the fixture's home (it would create one and download a toolchain).
. "$T3/kernel/base.env"
T3_TOOLCHAIN=$T3/rustup/toolchains/$WL_RUST_TOOLCHAIN-x86_64-unknown-linux-gnu
mkdir -p "$T3_TOOLCHAIN/bin" "$T3_TOOLCHAIN/lib/rustlib"
# What rustup and its installer leave in an installed toolchain (tools/build-kernel.sh checks it).
for t3_record in rust-installer-version multirust-channel-manifest.toml multirust-config.toml \
        manifest-rustc-x86_64-unknown-linux-gnu; do
    echo 3 > "$T3_TOOLCHAIN/lib/rustlib/$t3_record"
done
printf 'rustc-x86_64-unknown-linux-gnu\nrust-src\n' > "$T3_TOOLCHAIN/lib/rustlib/components"
printf 'version = "12"\n' > "$T3/rustup/settings.toml"
printf '%s\n' '#!/bin/sh' '[ "$*" = "--print sysroot" ] || exit 1' 'cd -P -- "${0%"${0##*/}"}.." && pwd -P' > "$T3_TOOLCHAIN/bin/rustc"
printf '#!/bin/sh\n[ -n "${RUSTUP_HOME:-}" ] || exit 1\nexec "$RUSTUP_HOME/toolchains/$RUSTUP_TOOLCHAIN-x86_64-unknown-linux-gnu/bin/rustc" "$@"\n' > "$T3/bin/rustc"
chmod 755 "$T3_TOOLCHAIN/bin/rustc" "$T3/bin/rustc"
# build-kernel.sh saves the caller's PATH before env.sh prepends the Debian root, then
# chooses the host Rust proxy from that saved PATH for this fixture's kernel build.
[ "$(PATH="$T3/bin:$PATH" sh -c 'command -v rustc')" = "$T3/bin/rustc" ] ||
    fail 'the fixture caller path would select another rustc than its stub'
echo 'all:' > "$T3/src/Makefile"
closed() {
    printf '%s\n' "$1" > "$T3/mode"
    rm -rf "$T3/out-$1"
    KBUILD_EXTMOD=$T3/extmod PATH="$T3/bin:$PATH" RUSTUP_HOME=$T3/rustup WL_KERNEL_SRC=$T3/src WL_KERNEL_OUT=$T3/out-$1 \
        WL_KERNEL_FRAGMENTS="$T3/kernel/configs/way-hardening.config $T3/kernel/configs/alpha.config" \
        sh "$T3/tools/build-kernel.sh" dev kernelrelease > "$SCRATCH/closed-$1.log" 2>&1
}
closed pass || { cat "$SCRATCH/closed-pass.log" >&2; fail 'the control case of the fail-closed validation'; }
grep -q '^build-kernel: validated 4 fragment options; dependants checked (pass with=6 without=4 named=2)$' \
    "$SCRATCH/closed-pass.log" ||
    { cat "$SCRATCH/closed-pass.log" >&2; fail 'the control case did not run the whole dependant check'; }
if grep -q '^KBUILD_EXTMOD=' "$T3/make-env"; then fail 'an inherited KBUILD_EXTMOD reached make'; fi
pass 'fail-closed validation: the control case passes and its dependant check ran; KBUILD_EXTMOD does not reach make'
for case in 'fail:resolving the configuration in .*/without: defconfig kvm_guest.config failed' \
            'empty:the scratch resolution without way-hardening.config left no configuration' \
            'truncated:way-hardening.config changes these symbols without naming them: ' \
            'truncated-with:the scratch resolution with way-hardening.config lacks what the fragments ask for: ' \
            'postmake:the configuration make left does not match its fragments'; do
    name=${case%%:*}
    if closed "$name"; then cat "$SCRATCH/closed-$name.log" >&2; fail "the $name scratch resolution passed"; fi
    grep -q "^build-kernel: ${case#*:}" "$SCRATCH/closed-$name.log" ||
        { cat "$SCRATCH/closed-$name.log" >&2; fail "the $name scratch resolution failed without saying why"; }
    if grep -q '^build-kernel: done' "$SCRATCH/closed-$name.log"; then fail "the $name case still reached make"; fi
    pass "fail-closed validation: a $name case fails the build, saying why"
done
# An output configured before the tree changed (its .config no longer what the fragments
# resolve to, the fragments unchanged): configured afresh and validated, not refused.
closed pass || fail 'configuring the fixture output'
printf 'CONFIG_FROM_AN_OLDER_TREE=y\n' >> "$T3/out-pass/.config"
printf 'pass\n' > "$T3/mode"
KBUILD_EXTMOD=$T3/extmod PATH="$T3/bin:$PATH" RUSTUP_HOME=$T3/rustup WL_KERNEL_SRC=$T3/src WL_KERNEL_OUT=$T3/out-pass \
    WL_KERNEL_FRAGMENTS="$T3/kernel/configs/way-hardening.config $T3/kernel/configs/alpha.config" \
    sh "$T3/tools/build-kernel.sh" dev kernelrelease > "$SCRATCH/closed-older.log" 2>&1 ||
    { cat "$SCRATCH/closed-older.log" >&2; fail 'an output from an older tree was not configured afresh'; }
grep -q "^build-kernel: configuring $T3/out-pass afresh$" "$SCRATCH/closed-older.log" ||
    { cat "$SCRATCH/closed-older.log" >&2; fail 'an output from an older tree passed without being configured afresh'; }
if grep -q '^CONFIG_FROM_AN_OLDER_TREE=' "$T3/out-pass/.config"; then fail 'the older configuration survived'; fi
pass 'fail-closed validation: an output whose configuration predates the tree is configured afresh, then validated'
rm -rf "$T3"

rm -rf "$T"
echo 'way-variants selftest: PASS'
