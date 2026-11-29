#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the preview download tools: tools/preview/package, sign and verify.
#
# Throwaway OpenSSH keys stand in for the custodian's key, the backup holder's key and
# a stranger's; they are made in scratch at test time and deleted however the test ends,
# and the last case scans the scratch for private-key material that stayed behind. No
# network, no guest. Every tool run must end with exactly one verdict line, and it must
# be the last line: "<tool>: PASS ..." when the case expects success, "<tool>: FAIL ..."
# naming the expected check when it expects a refusal. Every check in verify and sign
# has a case here that fails when the check is taken out.
#
#  - the round trip on a small synthetic image: the default form (one qcow2 asset with
#    zstd-compressed clusters, plus the firmware variable file), determinism (two runs,
#    identical bytes), the asset holds the same disk bytes as the input, sign, verify,
#    and verify with a bare public key file;
#  - the split fallback, forced with a lowered gate: numbered parts, determinism,
#    verify reassembles the input's exact bytes, also into the default output path;
#  - the signers file: a bare key and an allowed_signers file without a last line end,
#    options on a line (their fingerprints still listed), another principal, another
#    namespace (in the file and in the signature), two bare keys, an empty file;
#  - every tampering that must fail, in both forms: altered, truncated, missing,
#    swapped, linked and unreadable assets, an altered manifest, a signature by another
#    key or over another manifest, a truncated signature;
#  - validly signed manifests that are still refused: every line kind malformed, names
#    that are paths, '..', begin with a dash or hold pattern characters (also run from
#    the release folder, where a pattern would match), duplicate assets and groups (and
#    near-duplicates that must pass), counts that do not add up, a missing or extra
#    line, a last line without a line end, a byte that is not printable ASCII, an image
#    that unpacks to other bytes or another size, parts in the wrong order;
#  - the output path of the split form: one that exists, a link that points nowhere, a
#    planted link at the old fixed temporary name, a missing or read-only folder, the
#    mode the image gets, nothing left behind on a refusal or a signal;
#  - the tools' last line when a command under them breaks, or a signal comes (sent to
#    the tool's own PID at a point a stand-in marks, never found by a search);
#  - a case that cannot run here is named and counted on the last line, never passed;
#  - sign: a stale signature is replaced, a link at the signature path is never
#    written through, a folder there is refused, a file that is not a whole printable
#    manifest is refused; a key inside the repository is refused whether it is named
#    directly, through a link to the repository, through a link to the key, inside the
#    main worktree while the tool runs from a linked one, inside a separate git
#    directory, or in a copy of the tools with no git; the test-only key folder switch
#    accepts only its own folder under local/tmp/;
#  - package: refusals of a version or gate with a line end, an image with a backing
#    file, a folder that is not empty; a path that begins with a dash.
#
# Usage: sh tests/way-tools/preview.sh    (run by tests/way-tools/run.sh)
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
LC_ALL=C
export LC_ALL
WL=$(CDPATH= cd -P -- "${0%"${0##*/}"}../.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/preview
KEYS=$SCRATCH/keys
# Places inside the repository for the key refusals: one in the untracked local/tmp/,
# one at the top of the checkout (untracked, removed on the spot and again at the end).
INREPO=$WL/local/tmp/preview-sign-test.$$
TOP=$WL/preview-sign-test.$$
die() { echo "preview-test: FAIL $*" >&2; exit 2; }

for tool in qemu-img ssh-keygen zstd sha256sum dd od tr head cmp find xargs grep sed truncate git stat env ln mkfifo; do
    command -v "$tool" > /dev/null || die "$tool is needed to test the preview tools"
done
REALSK=$(command -v ssh-keygen)
# The tools never reach the caller's ssh-agent from here.
unset SSH_AUTH_SOCK

rm -rf "${SCRATCH:?}"
mkdir -p "$SCRATCH" "$KEYS" "$SCRATCH/tmp" "$INREPO" "$TOP"
SCRATCH=$(CDPATH= cd -P -- "$SCRATCH" && pwd -P && echo .)
SCRATCH=${SCRATCH%?}; SCRATCH=${SCRATCH%?}
KEYS=$SCRATCH/keys
export TMPDIR="$SCRATCH/tmp"

# The throwaway keys go however the test ends.
cleanup() {
    chmod -R u+rwX "${SCRATCH:?}" 2>/dev/null || true
    rm -rf "${KEYS:?}" "${INREPO:?}" "${TOP:?}"
    rm -rf "${SCRATCH:?}/fake" "${SCRATCH:?}/plain"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

cases=0
wrong=0
notrun=0
expect() {
    cases=$((cases + 1))
    if [ "$1" = "$2" ]; then
        echo "preview-test: ok $3 ($2)"
    else
        wrong=$((wrong + 1))
        echo "preview-test: WRONG $3: $2, expected $1" >&2
    fi
}
alter_byte() {
    byte=$(dd if="$1" bs=1 skip="$2" count=1 status=none | od -An -tu1)
    [ -n "$byte" ] || die "no byte at offset $2"
    printf "\\$(printf '%03o' "$((byte ^ 1))")" |
        dd of="$1" bs=1 seek="$2" conv=notrunc status=none
}
printf X > "$SCRATCH/alter-byte.fixture"
alter_byte "$SCRATCH/alter-byte.fixture" 0
expect Y "$(cat "$SCRATCH/alter-byte.fixture")" "byte alteration changes the existing byte"
# verdicts <output>: the tool's verdict lines (PASS or FAIL), one per line.
verdicts() { printf '%s\n' "$1" | grep -E '^(package|sign|verify): (PASS|FAIL)( |$)' || true; }
# run_ok <name> <command...>: the command must succeed, and its one verdict line, its
# last line, must be PASS.
run_ok() {
    name=$1
    shift
    status=0
    out=$("$@" 2>&1 < /dev/null) || status=$?
    cases=$((cases + 1))
    v=$(verdicts "$out")
    last=$(printf '%s\n' "$out" | tail -n 1)
    if [ "$status" -eq 0 ] && [ "$(printf '%s\n' "$v" | grep -c .)" -eq 1 ] && [ "$v" = "$last" ] &&
        printf '%s\n' "$last" | grep -Eq '^[a-z]+: PASS'; then
        echo "preview-test: ok $name"
    else
        wrong=$((wrong + 1))
        echo "preview-test: WRONG $name: exit $status, last line: $last" >&2
    fi
}
# run_fail <name> <words> <command...>: the command must refuse; its one verdict line,
# its last line, must be FAIL and hold the given words.
run_fail() {
    name=$1
    said=$2
    shift 2
    status=0
    out=$("$@" 2>&1 < /dev/null) || status=$?
    cases=$((cases + 1))
    v=$(verdicts "$out")
    last=$(printf '%s\n' "$out" | tail -n 1)
    if [ "$status" -ne 0 ] && [ "$(printf '%s\n' "$v" | grep -c .)" -eq 1 ] && [ "$v" = "$last" ] &&
        printf '%s\n' "$last" | grep -Eq '^[a-z]+: FAIL ' && printf '%s\n' "$last" | grep -qF -- "$said"; then
        echo "preview-test: ok $name (refused: $last)"
    else
        wrong=$((wrong + 1))
        echo "preview-test: WRONG $name: exit $status, last line: $last (expected FAIL with: $said)" >&2
    fi
}
says() { if printf '%s\n' "$out" | grep -qF -- "$1"; then echo yes; else echo no; fi; }
# fresh <source> <destination>: a fresh copy of a packaged bundle, for the cases that
# spoil one.
fresh() {
    rm -rf "${SCRATCH:?}/$2"
    cp -r "${SCRATCH:?}/$1" "${SCRATCH:?}/$2"
}
# manifest <bundle> <line>...: a manifest of exactly these lines, validly signed by the
# custodian's key with ssh-keygen itself (so that verify alone judges it).
signraw() {
    rm -f "${SCRATCH:?}/$1/MANIFEST.sig"
    "$REALSK" -Y sign -f "$KEYS/custodian" -n way-preview "$SCRATCH/$1/MANIFEST" < /dev/null > /dev/null 2>&1 ||
        die "could not sign the crafted manifest of $1"
}
manifest() {
    b=$1
    shift
    printf '%s\n' "$@" > "$SCRATCH/$b/MANIFEST"
    signraw "$b"
}
# bin <folder> <tool to leave out>...: a PATH folder with every tool the tools use,
# but the ones named.
bin() {
    d=$SCRATCH/$1
    shift
    mkdir -p "$d"
    for t in sh ssh-keygen sha256sum awk wc tr cut head tail cat mktemp dirname basename chmod mv rm zstd sed realpath git ls cp mkdir split qemu-img; do
        skip=no
        for x in "$@"; do [ "$t" != "$x" ] || skip=yes; done
        [ "$skip" = yes ] || ln -sf "$(command -v "$t")" "$d/$t"
    done
}
# shorten <bytes> <file>: cut bytes off the end (no relative truncate -s, which not
# every truncate has).
shorten() { truncate -s "$(($(wc -c < "$2") - $1))" "$2"; }
# applet <tool>: true when the sh that runs the tools carries the tool itself (BusyBox
# ash runs its own applets first), so that a PATH without it, or with a stand-in for
# it, does not reach the tool. The cases that need that are skipped there.
applet() { env PATH=/nonexistent sh -c "command -v $1" > /dev/null 2>&1; }
# notrun <case> <reason>: a case that cannot run here. It is named with its reason and
# counted, and the last line says how many did not run: never a silent pass.
notrun() {
    notrun=$((notrun + 1))
    echo "preview-test: (not run: $1: $2)"
}
skipped() { notrun "$2" "this sh carries its own $1"; }
# signal_at <command...>: runs the command, a tool run, and sends it TERM at the exact
# point a stand-in under it marks. The stand-in runs AT_POINT there: it says "ready"
# into the FIFO $SIGNAL/ready and waits on the FIFO $SIGNAL/go. The test then sends TERM
# to the tool's own process, whose PID it knows because it started it (the command
# execs in place, so the PID it wrote is the tool's), and only then lets the stand-in
# go on. kill returns once the signal is pending, and a pending signal is taken before
# the tool runs on, so the signal always lands while the work it is meant to interrupt
# is still under way, whatever the load, and never reaches another process. No sleep,
# no search through the process tree. A command that ends without reaching the point
# is sent no signal. The output and the exit status are the command's.
SIGNAL=$SCRATCH/signal
AT_POINT='echo ready > "$SIGNAL/ready"; read -r go < "$SIGNAL/go"'
signal_at() {
    rm -rf "${SIGNAL:?}"
    mkdir "$SIGNAL"
    mkfifo "$SIGNAL/ready" "$SIGNAL/go"
    (
        export SIGNAL
        st=0
        sh -c 'printf "%s\n" "$$" > "$0/pid"; exec "$@"' "$SIGNAL" "$@" || st=$?
        echo done > "$SIGNAL/ready"
        exit "$st"
    ) &
    sub=$!
    while :; do
        at=
        read -r at < "$SIGNAL/ready" || :
        case "$at" in
        ready) kill -TERM "$(cat "$SIGNAL/pid")" || :; echo go > "$SIGNAL/go" ;;
        done) break ;;
        esac
    done
    st=0
    wait "$sub" || st=$?
    return "$st"
}
# standin <folder> <tool> <script>: a stand-in for one tool, first on PATH.
standin() {
    mkdir -p "$SCRATCH/$1"
    printf '#!/bin/sh\n%s\n' "$3" > "$SCRATCH/$1/$2"
    chmod +x "$SCRATCH/$1/$2"
}

ssh-keygen -q -t ed25519 -N '' -C way-preview-test-custodian -f "$KEYS/custodian"
ssh-keygen -q -t ed25519 -N '' -C way-preview-test-backup -f "$KEYS/backup"
ssh-keygen -q -t ed25519 -N '' -C way-preview-test-stranger -f "$KEYS/stranger"
printf 'way-preview %s\n' "$(cat "$KEYS/custodian.pub")" > "$SCRATCH/signers-custodian"
printf 'way-preview %s\nway-preview %s\n' "$(cat "$KEYS/custodian.pub")" "$(cat "$KEYS/backup.pub")" > "$SCRATCH/signers-both"
CFP=$(ssh-keygen -lf "$KEYS/custodian.pub" | cut -d' ' -f2)
# The host cases' keys lie in the repository's untracked local/tmp/ (the default
# scratch): the test-only switch names their folder.
export WL_PREVIEW_TEST_KEYDIR="$KEYS"
S=$SCRATCH/signers-custodian

# A stand-in for a built image: 6 MiB of incompressible data and 18 MiB of a
# filesystem-like pattern, as an uncompressed qcow2, the form the image build leaves.
RAW=$SCRATCH/disk.raw
qemu-img create -q -f raw "$RAW" 24M
dd if=/dev/urandom of="$RAW" bs=1M count=6 conv=notrunc status=none
head -c $((18 * 1024 * 1024)) /dev/zero | tr '\000' W |
    dd of="$RAW" bs=1M seek=6 conv=notrunc status=none
IMG=$SCRATCH/way-test.qcow2
qemu-img convert -O qcow2 "$RAW" "$IMG"
VARS=$SCRATCH/vars.fd
head -c 540672 /dev/urandom > "$VARS"
P=$WL/tools/preview
# On the Debian base the package runs itself in a builder guest (its assets ship). Here it runs from
# a throwaway checkout whose guest runner (tools/release/guest-step-run.sh), guest test
# (tools/builder-guest.sh) and guest writer (tools/guest-qemu-img.sh) are stand-ins: the stand-in
# guest is this machine, its writer the tool root's qemu-img by its path. First in PATH for every
# run of the package, a qemu-img that refuses to convert or create and logs it (the trap): no
# asset may be written here by a qemu-img the package runs.
G=$SCRATCH/checkout
mkdir -p "$G/tools/preview" "$G/tools/release" "$G/local" "$SCRATCH/trap-bin"
cp "$P/package" "$G/tools/preview/package"
cp "$WL/tools/toolroot-path.sh" "$WL/tools/toolroot-select.sh" "$WL/tools/guest-qemu-utils.sh" "$G/tools/"
ln -s "$WL/tools/toolroot-bin" "$G/tools/toolroot-bin"
ln -s "$WL/local/toolroot-debian" "$G/local/toolroot-debian"
REALQEMU=$WL/tools/toolroot-bin/qemu-img
TRAPLOG=$SCRATCH/trap.log
: > "$TRAPLOG"
printf '%s\n' 'builder_guest_inside() { [ "${PREVIEW_TEST_GUEST:-0}" = 1 ]; }' > "$G/tools/builder-guest.sh"
cat > "$G/tools/guest-qemu-img.sh" <<EOF
set -eu
[ "\$1" = ship ] && [ "\${PREVIEW_TEST_GUEST:-0}" = 1 ] || exit 2
record=\$2 version=\$3
shift 3
for out do :; done
"$REALQEMU" convert "\$@"
printf 'sha256 %s size %s qemu-utils %s\n' "\$(sha256sum "\$out" | cut -d' ' -f1)" "\$(wc -c < "\$out" | tr -d ' ')" "\$(cat "\$version")" > "\$record"
printf '%s\n' "\${out##*/}" >> "$SCRATCH/guest-writes"
echo "WAY-QCOW2 shipped qcow2 made in the guest: \${out##*/} sha256 \$(sha256sum "\$out" | cut -d' ' -f1) qemu-utils \$(cat "\$version") seconds=1"
EOF
cat > "$G/tools/release/guest-step-run.sh" <<'EOF'
set -eu
G=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); G=${G%?}; G=${G%?}
folder=$2
[ -f "$folder/steps.sh" ] && [ ! -e "$folder/out" ] || exit 1
mkdir "$folder/out" "$folder/work"
sh "$G/tools/guest-qemu-utils.sh" > "$folder/qemu-utils.version"
(cd "$G" && env IN="$folder/in" OUT="$folder/out" WORK="$folder/work" PREVIEW_TEST_GUEST=1 \
    WL_GUEST_QEMU_UTILS="$folder/qemu-utils.version" sh "$folder/steps.sh") > "$folder/steps.log" 2>&1 ||
    { echo "way-guest-step: the step $1 failed in the stand-in guest" >&2; exit 1; }
# The console: the step's WAY-QCOW2 lines, as the guest prints them.
grep -E '^WAY-QCOW2 ' "$folder/steps.log" > "$folder/guest.log" || :
case "${PREVIEW_TEST_TAMPER:-}" in
asset) for f in "$folder"/out/assets/*.qcow2; do printf x >> "$f"; done ;;
record) sed -i 's/qemu-utils .*/qemu-utils 1:0.0/' "$folder/out/assets.qcow2.sha256" ;;
extra) printf x > "$folder/out/assets/extra" ;;
console) sed -i 's/ sha256 [0-9a-f]* / sha256 0000 /' "$folder/guest.log" ;;
noconsole) : > "$folder/guest.log" ;;
twice) cat "$folder/guest.log" "$folder/guest.log" > "$folder/guest.log.2"; mv "$folder/guest.log.2" "$folder/guest.log" ;;
form) sed -i 's/^form qcow2$/form split/' "$folder/out/assets/MANIFEST" ;;
norecord) rm -f "$folder/out/assets.qcow2.sha256" ;;
esac
echo "way-guest-step: $1 done in the builder guest (stand-in)" >&2
EOF
cat > "$SCRATCH/trap-bin/qemu-img" <<EOF
#!/bin/sh
case "\$1" in convert|create) printf '%s\n' "\$*" >> "$TRAPLOG"; echo 'qemu-img trap: a write on this machine' >&2; exit 99 ;; esac
exec "$REALQEMU" "\$@"
EOF
chmod 755 "$SCRATCH/trap-bin/qemu-img"
PKG=$G/tools/preview/package
TRAPPATH=$SCRATCH/trap-bin:$PATH

# --- the default form -----------------------------------------------------------------------
run_ok "package: the default form on a small image" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out1" alpha1
expect "MANIFEST
way-preview-alpha1-vars.fd
way-preview-alpha1.qcow2" "$(ls -A "$SCRATCH/out1")" \
    "package: the default form writes the two assets and the manifest, nothing else"
expect "qcow2" "$(sed -n 's/^form //p' "$SCRATCH/out1/MANIFEST")" \
    "package: the manifest says the qcow2 form"
expect "2" "$(sed -n 's/^groups //p' "$SCRATCH/out1/MANIFEST")" \
    "package: the manifest names its two groups"
expect "$(sed -n 's/^asset //p' "$SCRATCH/out1/MANIFEST" | head -n 1)" \
    "way-preview-alpha1.qcow2 $(wc -c < "$SCRATCH/out1/way-preview-alpha1.qcow2") $(sha256sum "$SCRATCH/out1/way-preview-alpha1.qcow2" | cut -d' ' -f1)" \
    "package: the image record is the one image asset"
status=0
qemu-img check "$SCRATCH/out1/way-preview-alpha1.qcow2" > "$SCRATCH/check.out" 2>&1 || status=$?
expect 0 "$status" "package: the image asset passes qemu-img check"
if grep -Eq '[1-9][0-9.]*% compressed clusters' "$SCRATCH/check.out"; then clusters=compressed; else clusters="not compressed"; fi
expect compressed "$clusters" "package: the image asset holds compressed clusters"
if [ "$(wc -c < "$SCRATCH/out1/way-preview-alpha1.qcow2")" -lt "$(wc -c < "$IMG")" ]; then smaller=yes; else smaller=no; fi
expect yes "$smaller" "package: the compressed qcow2 asset is smaller than the built image"

run_ok "package: determinism, a second run" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out2" alpha1
same=yes
for f in $(ls -A "$SCRATCH/out1"); do
    cmp -s "$SCRATCH/out1/$f" "$SCRATCH/out2/$f" || same="no ($f differs)"
done
expect yes "$same" "package: two runs give the same bytes (default form)"

status=0
qemu-img compare -q "$IMG" "$SCRATCH/out1/way-preview-alpha1.qcow2" || status=$?
expect 0 "$status" "package: qemu-img compare finds the image asset identical to the input (the custodian's check)"
qemu-img convert -O raw "$SCRATCH/out1/way-preview-alpha1.qcow2" "$SCRATCH/back.raw"
if cmp -s "$SCRATCH/back.raw" "$RAW"; then fidelity="the same disk bytes"; else fidelity="other disk bytes"; fi
expect "the same disk bytes" "$fidelity" "package: the image asset holds the input image's disk bytes"

run_ok "sign: the custodian's key signs the manifest" \
    sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian"
expect "MANIFEST
MANIFEST.sig
way-preview-alpha1-vars.fd
way-preview-alpha1.qcow2" "$(ls -A "$SCRATCH/out1")" \
    "sign: writes the detached signature and nothing else"

run_ok "verify: the signed default form" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$S"
expect yes "$(says "256 $CFP")" "verify: lists the fingerprint of the published key"
run_ok "verify: a bare public key file instead of allowed_signers" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian.pub"

# The lines of the default bundle, for the crafted manifests below.
REC=$(sed -n '/^image /p' "$SCRATCH/out1/MANIFEST")
A_IMG=$(sed -n '/^asset way-preview-alpha1.qcow2 /p' "$SCRATCH/out1/MANIFEST")
A_VARS=$(sed -n '/^asset way-preview-alpha1-vars.fd /p' "$SCRATCH/out1/MANIFEST")
VSIZE=$(wc -c < "$VARS")
VSHA=$(sha256sum "$VARS" | cut -d' ' -f1)
HEAD="WAYPREVIEW01
version alpha1
form qcow2
$REC"
# hd: the four head lines (a manifest takes "$HEAD" as one argument of four lines).
hd() { printf '%s\n' "$HEAD"; }

# --- the signers file -----------------------------------------------------------------------
printf '%s' "$(cat "$KEYS/custodian.pub")" > "$SCRATCH/bare-nonl.pub"
run_ok "verify: a bare public key file without a last line end" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/bare-nonl.pub"
printf 'way-preview %s' "$(cat "$KEYS/custodian.pub")" > "$SCRATCH/signers-nonl"
run_ok "verify: an allowed_signers file without a last line end" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-nonl"
printf 'way-preview namespaces="way-preview" %s\n' "$(cat "$KEYS/custodian.pub")" > "$SCRATCH/signers-options"
run_ok "verify: an allowed_signers line with options" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-options"
expect yes "$(says "256 $CFP")" "verify: lists the fingerprint of a key whose line has options"
printf 'way-preview namespaces="other" %s\n' "$(cat "$KEYS/custodian.pub")" > "$SCRATCH/signers-othernamespace"
run_fail "verify: the key allowed for another namespace only" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-othernamespace"
printf 'someone-else %s\n' "$(cat "$KEYS/custodian.pub")" > "$SCRATCH/signers-otherprincipal"
run_fail "verify: the key under another principal" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-otherprincipal"
cat "$KEYS/custodian.pub" "$KEYS/stranger.pub" > "$SCRATCH/two-bare.pub"
run_fail "verify: a file of two bare keys" "begins with a bare key but holds 2 lines" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/two-bare.pub"
: > "$SCRATCH/signers-empty"
run_fail "verify: an empty signers file" "is empty" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-empty"
run_fail "verify: a signers path with a line end in it; the FAIL line stays one line" "is not there" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers
verify: PASS forged"
run_fail "verify: a signers file that is not there" "public key file '$SCRATCH/signers-absent' is not there" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-absent"
fresh out1 ns-git
rm -f "$SCRATCH/ns-git/MANIFEST.sig"
"$REALSK" -Y sign -f "$KEYS/custodian" -n git "$SCRATCH/ns-git/MANIFEST" < /dev/null > /dev/null 2>&1
run_fail "verify: a signature by the right key in another namespace (git)" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/ns-git/MANIFEST" "$S"

# --- the arguments and the files around the manifest ----------------------------------------
run_fail "verify: called with one argument" "usage" sh "$P/verify" "$SCRATCH/out1/MANIFEST"
run_fail "verify: a manifest that is not there" "the manifest '$SCRATCH/absent/MANIFEST' is not there" \
    sh "$P/verify" "$SCRATCH/absent/MANIFEST" "$S"
run_fail "verify: a file that is not a manifest" "is not a preview manifest" \
    sh "$P/verify" "$VARS" "$S"
fresh out1 nosig
rm -f "$SCRATCH/nosig/MANIFEST.sig"
run_fail "verify: no signature file" "signature file" sh "$P/verify" "$SCRATCH/nosig/MANIFEST" "$S"
fresh out1 unsigned-garbage
printf 'WAYPREVIEW01\nthis line is not a version line\n' > "$SCRATCH/unsigned-garbage/MANIFEST"
"$REALSK" -Y sign -f "$KEYS/stranger" -n way-preview "$SCRATCH/unsigned-garbage/MANIFEST" < /dev/null > /dev/null 2>&1 || true
run_fail "verify: a malformed manifest by another key fails on its signature, before it is read" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/unsigned-garbage/MANIFEST" "$S"
mkdir -p "$SCRATCH/dash"
fresh out1 dash/-bundle
run_ok "verify: a manifest path that begins with a dash" \
    sh -c 'cd "$1" && exec sh "$2" -bundle/MANIFEST "$3"' _ "$SCRATCH/dash" "$P/verify" "$S"
run_fail "verify: a work folder that cannot be made" "no private work folder" \
    env TMPDIR="$SCRATCH/no-such-folder" sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$S"
if applet sha256sum; then
    skipped sha256sum "verify: a tool it needs is missing (sha256sum)"
else
    bin bin-nosha sha256sum
    run_fail "verify: a tool it needs is missing (sha256sum)" "sha256sum is needed" \
        env PATH="$SCRATCH/bin-nosha" sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$S"
fi
if applet awk; then
    skipped awk "verify: a command under it breaks; the last line is still FAIL"
else
    standin bin-brokenawk awk 'exit 3'
    run_fail "verify: a command under it breaks; the last line is still FAIL" "stopped unexpectedly while reading the public key file" \
        env PATH="$SCRATCH/bin-brokenawk:$PATH" sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$S"
fi

# --- tampering with the default form ---------------------------------------------------------
fresh out1 d-altered
alter_byte "$SCRATCH/d-altered/way-preview-alpha1.qcow2" 70000
run_fail "verify: an altered image asset (default form)" "asset 'way-preview-alpha1.qcow2' has SHA-256" \
    sh "$P/verify" "$SCRATCH/d-altered/MANIFEST" "$S"
fresh out1 d-varsaltered
alter_byte "$SCRATCH/d-varsaltered/way-preview-alpha1-vars.fd" 100
run_fail "verify: an altered firmware variable file" "asset 'way-preview-alpha1-vars.fd' has SHA-256" \
    sh "$P/verify" "$SCRATCH/d-varsaltered/MANIFEST" "$S"
fresh out1 d-varstrunc
shorten 1 "$SCRATCH/d-varstrunc/way-preview-alpha1-vars.fd"
run_fail "verify: a truncated firmware variable file" "bytes; the manifest says" \
    sh "$P/verify" "$SCRATCH/d-varstrunc/MANIFEST" "$S"
fresh out1 d-varsmissing
rm -f "$SCRATCH/d-varsmissing/way-preview-alpha1-vars.fd"
run_fail "verify: a missing firmware variable file" "is missing" \
    sh "$P/verify" "$SCRATCH/d-varsmissing/MANIFEST" "$S"
fresh out1 d-link
cp "$SCRATCH/d-link/way-preview-alpha1-vars.fd" "$SCRATCH/vars-elsewhere.fd"
rm -f "$SCRATCH/d-link/way-preview-alpha1-vars.fd"
ln -s "$SCRATCH/vars-elsewhere.fd" "$SCRATCH/d-link/way-preview-alpha1-vars.fd"
run_fail "verify: an asset replaced by a link to the same bytes elsewhere" "symbolic link" \
    sh "$P/verify" "$SCRATCH/d-link/MANIFEST" "$S"
if [ "$(id -u)" -ne 0 ]; then
    fresh out1 d-unreadable
    chmod 000 "$SCRATCH/d-unreadable/way-preview-alpha1-vars.fd"
    run_fail "verify: an asset that cannot be read" "cannot be read" \
        sh "$P/verify" "$SCRATCH/d-unreadable/MANIFEST" "$S"
    chmod 644 "$SCRATCH/d-unreadable/way-preview-alpha1-vars.fd"
else
    notrun "verify: an asset that cannot be read" "it does not run as root, who reads every file"
fi

# --- validly signed manifests that are refused ----------------------------------------------
c() { fresh out1 "$1"; }
c m-dup; manifest m-dup "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 2" "$A_VARS" "$A_VARS"
run_fail "verify: the same asset twice in one group" "names the asset 'way-preview-alpha1-vars.fd' twice" \
    sh "$P/verify" "$SCRATCH/m-dup/MANIFEST" "$S"
c m-dupx; manifest m-dupx "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 2" "$A_VARS" "$A_IMG"
run_fail "verify: the same asset in two groups" "names the asset 'way-preview-alpha1.qcow2' twice" \
    sh "$P/verify" "$SCRATCH/m-dupx/MANIFEST" "$S"
c m-near
printf 'one' > "$SCRATCH/m-near/fileXb"
printf 'two' > "$SCRATCH/m-near/file.b"
manifest m-near "$HEAD" "groups 3" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS" \
    "group extra" "assets 2" "asset fileXb 3 $(sha256sum "$SCRATCH/m-near/fileXb" | cut -d' ' -f1)" \
    "asset file.b 3 $(sha256sum "$SCRATCH/m-near/file.b" | cut -d' ' -f1)"
run_ok "verify: two names that differ where a pattern's dot would match (fileXb, file.b)" \
    sh "$P/verify" "$SCRATCH/m-near/MANIFEST" "$S"
c m-empty; manifest m-empty "$HEAD" "groups 3" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS" "group extra" "assets 0"
run_ok "verify: a further group with no asset" sh "$P/verify" "$SCRATCH/m-empty/MANIFEST" "$S"
c m-path; mkdir -p "$SCRATCH/m-path/sub"; cp "$VARS" "$SCRATCH/m-path/sub/x"
manifest m-path "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset sub/x $VSIZE $VSHA"
run_fail "verify: an asset name that is a path" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-path/MANIFEST" "$S"
c m-dotdot; manifest m-dotdot "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset .. $VSIZE $VSHA"
run_fail "verify: the asset name '..'" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-dotdot/MANIFEST" "$S"
c m-dash; cp "$VARS" "$SCRATCH/m-dash/-x"
manifest m-dash "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset -x $VSIZE $VSHA"
run_fail "verify: an asset name that begins with a dash" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-dash/MANIFEST" "$S"
c m-glob; manifest m-glob "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset way-preview-alpha1-vars.* $VSIZE $VSHA"
run_fail "verify: an asset name with pattern characters, run from the release folder" "is not a name, a size and a SHA-256" \
    sh -c 'cd "$1" && exec sh "$2" MANIFEST "$3"' _ "$SCRATCH/m-glob" "$P/verify" "$S"
c m-space2; manifest m-space2 WAYPREVIEW01 "version  alpha1" form\ qcow2 "$REC" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: two spaces between fields" "is not in the manifest's form" \
    sh "$P/verify" "$SCRATCH/m-space2/MANIFEST" "$S"
c m-trail; manifest m-trail "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS "
run_fail "verify: a space after the last field" "is not in the manifest's form" \
    sh "$P/verify" "$SCRATCH/m-trail/MANIFEST" "$S"
c m-zero; manifest m-zero "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset way-preview-alpha1-vars.fd 0$VSIZE $VSHA"
run_fail "verify: a size with a leading zero" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-zero/MANIFEST" "$S"
c m-sizex; manifest m-sizex "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset way-preview-alpha1-vars.fd ${VSIZE}x $VSHA"
run_fail "verify: a size that is not a number" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-sizex/MANIFEST" "$S"
c m-sizelong; manifest m-sizelong "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset way-preview-alpha1-vars.fd 1234567890123456789 $VSHA"
run_fail "verify: a size of 19 digits" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-sizelong/MANIFEST" "$S"
c m-shaup; manifest m-shaup "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset way-preview-alpha1-vars.fd $VSIZE $(printf '%s' "$VSHA" | tr abcdef ABCDEF)"
run_fail "verify: a SHA-256 in capitals" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-shaup/MANIFEST" "$S"
c m-shashort; manifest m-shashort "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset way-preview-alpha1-vars.fd $VSIZE $(printf '%s' "$VSHA" | cut -c2-)"
run_fail "verify: a SHA-256 of 63 digits" "is not a name, a size and a SHA-256" \
    sh "$P/verify" "$SCRATCH/m-shashort/MANIFEST" "$S"
c m-ver; manifest m-ver WAYPREVIEW01 "ver alpha1" "form qcow2" "$REC" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: a version line with another word" "is not a version line" sh "$P/verify" "$SCRATCH/m-ver/MANIFEST" "$S"
c m-verword; manifest m-verword WAYPREVIEW01 "version a/b" "form qcow2" "$REC" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: a version that is not a plain word" "version that is not a plain word" sh "$P/verify" "$SCRATCH/m-verword/MANIFEST" "$S"
c m-form; manifest m-form WAYPREVIEW01 "version alpha1" "form raw" "$REC" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: an unknown form" "is not a form line" sh "$P/verify" "$SCRATCH/m-form/MANIFEST" "$S"
c m-imgline; manifest m-imgline WAYPREVIEW01 "version alpha1" "form qcow2" "image way-preview-alpha1.qcow2 1" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: an image line with too few fields" "is not an image line" sh "$P/verify" "$SCRATCH/m-imgline/MANIFEST" "$S"
c m-imgrec; manifest m-imgrec WAYPREVIEW01 "version alpha1" "form qcow2" "image way-preview-alpha1.qcow2 1 nothex" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: an image record that is not a name, a size and a SHA-256" "image record that is not" sh "$P/verify" "$SCRATCH/m-imgrec/MANIFEST" "$S"
c m-groupsx; manifest m-groupsx "$HEAD" "groups 2x" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: a groups line that is not a count" "is not a groups line" sh "$P/verify" "$SCRATCH/m-groupsx/MANIFEST" "$S"
c m-groups0; manifest m-groups0 "$HEAD" "groups 0" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: no group" "names no group" sh "$P/verify" "$SCRATCH/m-groups0/MANIFEST" "$S"
c m-grpline; manifest m-grpline "$HEAD" "groups 2" "grp image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: a group line with another word" "is not a group line" sh "$P/verify" "$SCRATCH/m-grpline/MANIFEST" "$S"
c m-grpname; manifest m-grpname "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group va*rs" "assets 1" "$A_VARS"
run_fail "verify: a group name that is not a plain word" "group name that is not a plain word" sh "$P/verify" "$SCRATCH/m-grpname/MANIFEST" "$S"
c m-first; manifest m-first "$HEAD" "groups 2" "group vars" "assets 1" "$A_VARS" "group image" "assets 1" "$A_IMG"
run_fail "verify: a first group that is not the image" "first group of assets must be the image" sh "$P/verify" "$SCRATCH/m-first/MANIFEST" "$S"
c m-img2; manifest m-img2 "$HEAD" "groups 3" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS" "group image" "assets 0"
run_fail "verify: a second group named image" "names the group 'image' twice" sh "$P/verify" "$SCRATCH/m-img2/MANIFEST" "$S"
c m-grpdup; cp "$VARS" "$SCRATCH/m-grpdup/second.fd"
manifest m-grpdup "$HEAD" "groups 3" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS" "group vars" "assets 1" "asset second.fd $VSIZE $VSHA"
run_fail "verify: the same group name twice" "names the group 'vars' twice" sh "$P/verify" "$SCRATCH/m-grpdup/MANIFEST" "$S"
c m-assetsx; manifest m-assetsx "$HEAD" "groups 2" "group image" "assets one" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: an assets line that is not a count" "is not an assets line" sh "$P/verify" "$SCRATCH/m-assetsx/MANIFEST" "$S"
c m-noimg; manifest m-noimg "$HEAD" "groups 2" "group image" "assets 0" "group vars" "assets 1" "$A_VARS"
run_fail "verify: an image group with no asset (default form)" "the image group holds no asset" sh "$P/verify" "$SCRATCH/m-noimg/MANIFEST" "$S"
c m-two; cp "$SCRATCH/out1/way-preview-alpha1.qcow2" "$SCRATCH/m-two/other.qcow2"
manifest m-two "$HEAD" "groups 2" "group image" "assets 2" "asset other.qcow2 ${A_IMG#asset way-preview-alpha1.qcow2 }" "$A_IMG" "group vars" "assets 1" "$A_VARS"
run_fail "verify: two image assets in the default form" "exactly one image asset" sh "$P/verify" "$SCRATCH/m-two/MANIFEST" "$S"
c m-assetline; manifest m-assetline "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "asset way-preview-alpha1-vars.fd $VSIZE"
run_fail "verify: an asset line with too few fields" "is not an asset line" sh "$P/verify" "$SCRATCH/m-assetline/MANIFEST" "$S"
c m-extra; manifest m-extra "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS" "asset more 1 $VSHA"
run_fail "verify: a line after the last asset" "stands after the manifest's last asset" sh "$P/verify" "$SCRATCH/m-extra/MANIFEST" "$S"
c m-short; manifest m-short "$HEAD" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1"
run_fail "verify: a manifest that ends before its last asset" "ends before its last asset" sh "$P/verify" "$SCRATCH/m-short/MANIFEST" "$S"
c m-nonl; { hd; printf '%s\n' "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1"; printf '%s' "$A_VARS"; } > "$SCRATCH/m-nonl/MANIFEST"; signraw m-nonl
run_fail "verify: a last line without a line end" "last line has no line end" sh "$P/verify" "$SCRATCH/m-nonl/MANIFEST" "$S"
c m-nul; { printf 'WAYPREVIEW01\nversion alp\000ha1\n'; printf '%s\n' "form qcow2" "$REC" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"; } > "$SCRATCH/m-nul/MANIFEST"; signraw m-nul
run_fail "verify: a NUL byte in a line (a shell's read would drop it)" "not printable ASCII" sh "$P/verify" "$SCRATCH/m-nul/MANIFEST" "$S"
c m-utf8; { printf 'WAYPREVIEW01\nversion alpha\303\251\n'; printf '%s\n' "form qcow2" "$REC" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"; } > "$SCRATCH/m-utf8/MANIFEST"; signraw m-utf8
run_fail "verify: a byte that is not ASCII" "not printable ASCII" sh "$P/verify" "$SCRATCH/m-utf8/MANIFEST" "$S"
c m-hashmagic; { printf 'WAYPREVIEW01#garbage\n'; printf '%s\n' "version alpha1" "form qcow2" "$REC" "groups 2" "group image" "assets 1" "$A_IMG" "group vars" "assets 1" "$A_VARS"; } > "$SCRATCH/m-hashmagic/MANIFEST"; signraw m-hashmagic
run_fail "verify: a first line of the magic word followed by '#' and more" "is not a preview manifest" \
    sh "$P/verify" "$SCRATCH/m-hashmagic/MANIFEST" "$S"
c m-big; { printf 'WAYPREVIEW01\n'; head -c 1048576 /dev/zero | tr '\000' a; printf '\n'; } > "$SCRATCH/m-big/MANIFEST"
run_fail "verify: a manifest larger than 1 MiB" "larger than a preview manifest can be" \
    sh "$P/verify" "$SCRATCH/m-big/MANIFEST" "$S"
if [ "$(id -u)" -ne 0 ]; then
    c m-noread; chmod 000 "$SCRATCH/m-noread/MANIFEST"
    run_fail "verify: a manifest that cannot be read" "cannot be read" sh "$P/verify" "$SCRATCH/m-noread/MANIFEST" "$S"
    chmod 644 "$SCRATCH/m-noread/MANIFEST"
else
    notrun "verify: a manifest that cannot be read" "it does not run as root, who reads every file"
fi
# The manifest is replaced right after its signature verified (a stand-in ssh-keygen
# does it): verify goes on with the private copy it verified, not with the new file.
c m-swap
printf 'WAYPREVIEW01\nthis is not the manifest that was signed\n' > "$SCRATCH/swap-manifest"
standin bin-sk-swap ssh-keygen 'case " $* " in *" -Y verify "*) "$REALSK" "$@"; st=$?; cp "$SWAP" "$SWAPTARGET"; exit $st ;; esac; exec "$REALSK" "$@"'
run_ok "verify: a manifest replaced after its signature verified; the verified copy is read" \
    env REALSK="$REALSK" SWAP="$SCRATCH/swap-manifest" SWAPTARGET="$SCRATCH/m-swap/MANIFEST" PATH="$SCRATCH/bin-sk-swap:$PATH" \
    sh "$P/verify" "$SCRATCH/m-swap/MANIFEST" "$S"
expect replaced "$(if cmp -s "$SCRATCH/swap-manifest" "$SCRATCH/m-swap/MANIFEST"; then echo replaced; else echo "not replaced"; fi)" \
    "verify: (the stand-in did replace the manifest file)"
fresh out1 tamper-record
sed -i "s/^image way-preview-alpha1.qcow2 /image way-preview-alpha1.qcow2.broken /" "$SCRATCH/tamper-record/MANIFEST"
signraw tamper-record
run_fail "verify: an image record that matches no asset" "no asset matches the manifest's image record" \
    sh "$P/verify" "$SCRATCH/tamper-record/MANIFEST" "$S"

# --- the split fallback, forced with a lowered gate -----------------------------------------
run_ok "package: the split fallback under a lowered gate" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/sout1" alpha2 1048576
expect "split" "$(sed -n 's/^form //p' "$SCRATCH/sout1/MANIFEST")" \
    "package: the manifest says the split form"
nparts=$(ls -A "$SCRATCH/sout1" | grep -c '^way-preview-alpha2\.qcow2\.zst\.part[0-9][0-9][0-9]$')
if [ "$nparts" -ge 3 ]; then got="at least 3"; else got="only $nparts"; fi
expect "at least 3" "$got" "package: the image is split into numbered parts"
expect "$nparts" "$(sed -n 's/^assets //p' "$SCRATCH/sout1/MANIFEST" | head -n 1)" \
    "package: the manifest names every part"
expect "image way-preview-alpha2.qcow2 $(wc -c < "$IMG") $(sha256sum "$IMG" | cut -d' ' -f1)" \
    "$(sed -n '/^image /p' "$SCRATCH/sout1/MANIFEST")" \
    "package: the image record is the image the tester must end up with"
run_ok "package: determinism, a second run of the split form" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/sout2" alpha2 1048576
same=yes
for f in $(ls -A "$SCRATCH/sout1"); do
    cmp -s "$SCRATCH/sout1/$f" "$SCRATCH/sout2/$f" || same="no ($f differs)"
done
expect yes "$same" "package: two runs give the same bytes (split form)"

sh "$P/sign" "$SCRATCH/sout1/MANIFEST" "$KEYS/custodian" > "$SCRATCH/sign.out" 2>&1 < /dev/null ||
    die "signing the split bundle failed: $(tail -n 1 "$SCRATCH/sign.out")"
run_ok "verify: the split form, assembled into a named path" \
    sh -c 'umask 022 && exec sh "$@"' _ "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/assembled.qcow2"
if cmp -s "$SCRATCH/assembled.qcow2" "$IMG"; then assembled="the built image's bytes"; else assembled="other bytes"; fi
expect "the built image's bytes" "$assembled" "verify: the assembled image is the built image again"
expect 644 "$(stat -c %a "$SCRATCH/assembled.qcow2")" "verify: the assembled image has the mode the umask gives"
fresh sout1 sout-default
run_ok "verify: the split form into its default output path" \
    sh "$P/verify" "$SCRATCH/sout-default/MANIFEST" "$S"
if cmp -s "$SCRATCH/sout-default/way-preview-alpha2.qcow2" "$IMG"; then defout="the built image's bytes"; else defout="other bytes"; fi
expect "the built image's bytes" "$defout" "verify: the default output path holds the image"

# --- tampering with the split form ---------------------------------------------------------
fresh sout1 tamper-altered
alter_byte "$SCRATCH/tamper-altered/way-preview-alpha2.qcow2.zst.part002" 99
run_fail "verify: an altered part" "part002" \
    sh "$P/verify" "$SCRATCH/tamper-altered/MANIFEST" "$S" "$SCRATCH/t1.qcow2"
fresh sout1 tamper-truncated
shorten 100 "$SCRATCH/tamper-truncated/way-preview-alpha2.qcow2.zst.part003"
run_fail "verify: a truncated part" "part003" \
    sh "$P/verify" "$SCRATCH/tamper-truncated/MANIFEST" "$S" "$SCRATCH/t2.qcow2"
fresh sout1 tamper-missing
rm -- "$SCRATCH/tamper-missing/way-preview-alpha2.qcow2.zst.part004"
run_fail "verify: a missing part" "part004" \
    sh "$P/verify" "$SCRATCH/tamper-missing/MANIFEST" "$S" "$SCRATCH/t3.qcow2"
fresh sout1 tamper-swapped
cp -- "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part001" "$SCRATCH/swap-one"
cp -- "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part002" "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part001"
cp -- "$SCRATCH/swap-one" "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part002"
run_fail "verify: parts swapped" "part001" \
    sh "$P/verify" "$SCRATCH/tamper-swapped/MANIFEST" "$S" "$SCRATCH/t4.qcow2"
fresh sout1 tamper-manifest
sed -i 's/^version alpha2$/version forged/' "$SCRATCH/tamper-manifest/MANIFEST"
run_fail "verify: an altered manifest" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/tamper-manifest/MANIFEST" "$S" "$SCRATCH/t5.qcow2"
fresh sout1 tamper-otherkey
run_ok "sign: the stranger's key signs the manifest (for the refusal below)" \
    sh "$P/sign" "$SCRATCH/tamper-otherkey/MANIFEST" "$KEYS/stranger"
run_fail "verify: a signature by another key" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/tamper-otherkey/MANIFEST" "$S" "$SCRATCH/t6.qcow2"
fresh sout1 tamper-othersig
cp -- "$SCRATCH/out1/MANIFEST.sig" "$SCRATCH/tamper-othersig/MANIFEST.sig"
run_fail "verify: a signature that belongs to another manifest" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/tamper-othersig/MANIFEST" "$S" "$SCRATCH/t7.qcow2"
fresh sout1 tamper-shortsig
truncate -s 40 "$SCRATCH/tamper-shortsig/MANIFEST.sig"
run_fail "verify: a truncated signature" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/tamper-shortsig/MANIFEST" "$S" "$SCRATCH/t8.qcow2"

# Manifests that lie about the image the tester ends up with, validly signed: every
# asset checks out, the signature is good, and the result is still refused, with
# nothing left behind.
fresh sout1 tamper-lies
sed -i "s/^image way-preview-alpha2.qcow2 [0-9]* [0-9a-f]*$/image way-preview-alpha2.qcow2 $(wc -c < "$IMG") $VSHA/" "$SCRATCH/tamper-lies/MANIFEST"
signraw tamper-lies
run_fail "verify: an image that unpacks to other bytes" "assembled image has SHA-256" \
    sh "$P/verify" "$SCRATCH/tamper-lies/MANIFEST" "$S" "$SCRATCH/t9.qcow2"
fresh sout1 tamper-size
sed -i "s/^image way-preview-alpha2.qcow2 [0-9]* /image way-preview-alpha2.qcow2 $(($(wc -c < "$IMG") + 1)) /" "$SCRATCH/tamper-size/MANIFEST"
signraw tamper-size
run_fail "verify: an image that unpacks to another size" "assembled image has $(wc -c < "$IMG") bytes" \
    sh "$P/verify" "$SCRATCH/tamper-size/MANIFEST" "$S"
expect "" "$(ls -A "$SCRATCH/tamper-size" | grep unfinished || true)" "verify: a refused assembly leaves no unfinished file"
fresh sout1 tamper-order
awk '/^asset way-preview-alpha2.qcow2.zst.part001 /{ held = $0; next } { print } /^asset way-preview-alpha2.qcow2.zst.part002 /{ print held }' \
    "$SCRATCH/sout1/MANIFEST" > "$SCRATCH/tamper-order/MANIFEST"
signraw tamper-order
run_fail "verify: parts named in the wrong order" "do not form one valid zstd stream" \
    sh "$P/verify" "$SCRATCH/tamper-order/MANIFEST" "$S" "$SCRATCH/t10.qcow2"
fresh sout1 s-noimg
awk '/^asset way-preview-alpha2.qcow2.zst.part/ { next } /^assets / && !done { print "assets 0"; done = 1; next } { print }' \
    "$SCRATCH/sout1/MANIFEST" > "$SCRATCH/s-noimg/MANIFEST"
signraw s-noimg
run_fail "verify: an image group with no asset (split form)" "the image group holds no asset" \
    sh "$P/verify" "$SCRATCH/s-noimg/MANIFEST" "$S" "$SCRATCH/t11.qcow2"

# --- the output path of the split form -------------------------------------------------------
run_fail "verify: an output path that exists already" "exists already" \
    sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/assembled.qcow2"
ln -s "$SCRATCH/nowhere.qcow2" "$SCRATCH/dangling.qcow2"
run_fail "verify: an output path that is a link pointing nowhere" "exists already" \
    sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/dangling.qcow2"
expect no "$(if [ -e "$SCRATCH/nowhere.qcow2" ]; then echo yes; else echo no; fi)" "verify: nothing is written through that link"
printf 'victim\n' > "$SCRATCH/victim"
ln -s "$SCRATCH/victim" "$SCRATCH/planted.qcow2.unfinished"
run_ok "verify: a link planted at the old fixed temporary name" \
    sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/planted.qcow2"
expect victim "$(cat "$SCRATCH/victim")" "verify: the planted link's target is untouched"
run_ok "verify: an output path that begins with a dash" \
    sh -c 'cd "$1" && exec sh "$2" "$3" "$4" -assembled.qcow2' _ "$SCRATCH/dash" "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S"
expect "the built image's bytes" "$(if cmp -s "$SCRATCH/dash/-assembled.qcow2" "$IMG"; then echo "the built image's bytes"; else echo "other bytes"; fi)" \
    "verify: the image is written to that path"
run_fail "verify: an output folder that is not there" "is not there" \
    sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/no-such-folder/x.qcow2"
if [ "$(id -u)" -ne 0 ]; then
    mkdir -p "$SCRATCH/readonly"
    chmod 555 "$SCRATCH/readonly"
    run_fail "verify: an output folder it cannot write" "no file could be made" \
        sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/readonly/x.qcow2"
    chmod 755 "$SCRATCH/readonly"
else
    notrun "verify: an output folder it cannot write" "it does not run as root, who writes every folder"
fi
bin bin-nozstd zstd
run_fail "verify: the split form without zstd" "zstd is needed" \
    env PATH="$SCRATCH/bin-nozstd" sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/t12.qcow2"
standin bin-signal zstd "$AT_POINT; cat > /dev/null; exit 0"
mkdir -p "$SCRATCH/sigout"
run_fail "verify: a signal while assembling" "stopped by a signal while assembling" \
    signal_at env PATH="$SCRATCH/bin-signal:$PATH" sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$S" "$SCRATCH/sigout/x.qcow2"
expect "" "$(ls -A "$SCRATCH/sigout")" "verify: a signal leaves nothing behind"

# --- rotation and the two holders -----------------------------------------------------------
fresh sout1 rotate-backup
run_ok "sign: the backup holder's own key signs the manifest" \
    sh "$P/sign" "$SCRATCH/rotate-backup/MANIFEST" "$KEYS/backup"
run_ok "verify: the backup holder's signature under the signers file with both keys" \
    sh "$P/verify" "$SCRATCH/rotate-backup/MANIFEST" "$SCRATCH/signers-both" "$SCRATCH/r1.qcow2"
run_ok "verify: the custodian's signature under the signers file with both keys" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-both"
run_fail "verify: the backup holder's signature once its line is gone (rotation done)" "signature does not verify" \
    sh "$P/verify" "$SCRATCH/rotate-backup/MANIFEST" "$S" "$SCRATCH/r2.qcow2"

# --- sign --------------------------------------------------------------------------------------
run_fail "sign: called with one argument" "usage" sh "$P/sign" "$SCRATCH/out1/MANIFEST"
run_fail "sign: a manifest that is not there" "the manifest '$SCRATCH/absent/MANIFEST' is not there" sh "$P/sign" "$SCRATCH/absent/MANIFEST" "$KEYS/custodian"
run_fail "sign: a file that is not a manifest" "not a preview manifest" sh "$P/sign" "$VARS" "$KEYS/custodian"
fresh out1 s-nul
printf 'WAYPREVIEW01\nversion alp\000ha1\n' > "$SCRATCH/s-nul/MANIFEST"
run_fail "sign: a manifest with a byte that is not printable ASCII" "not printable ASCII" \
    sh "$P/sign" "$SCRATCH/s-nul/MANIFEST" "$KEYS/custodian"
fresh out1 s-nonl
printf 'WAYPREVIEW01\nversion alpha1' > "$SCRATCH/s-nonl/MANIFEST"
run_fail "sign: a manifest whose last line has no line end" "has no line end" \
    sh "$P/sign" "$SCRATCH/s-nonl/MANIFEST" "$KEYS/custodian"
fresh out1 dash/-signme
run_ok "sign: a manifest path that begins with a dash" \
    sh -c 'cd "$1" && exec sh "$2" -signme/MANIFEST "$3"' _ "$SCRATCH/dash" "$P/sign" "$KEYS/custodian"
run_ok "verify: the manifest signed through that path" sh "$P/verify" "$SCRATCH/dash/-signme/MANIFEST" "$S"
fresh out1 s-hashmagic
printf 'WAYPREVIEW01#garbage\nversion alpha1\n' > "$SCRATCH/s-hashmagic/MANIFEST"
run_fail "sign: a first line of the magic word followed by '#' and more" "not a preview manifest" \
    sh "$P/sign" "$SCRATCH/s-hashmagic/MANIFEST" "$KEYS/custodian"
fresh out1 s-hashlast
printf 'WAYPREVIEW01\nversion alpha1#' > "$SCRATCH/s-hashlast/MANIFEST"
run_fail "sign: a manifest ending in '#' with no line end" "has no line end" \
    sh "$P/sign" "$SCRATCH/s-hashlast/MANIFEST" "$KEYS/custodian"
NLDIR="$SCRATCH/nl
sign: PASS forged"
mkdir -p "$NLDIR"
cp "$SCRATCH/out1/MANIFEST" "$NLDIR/MANIFEST"
run_ok "sign: a manifest path with a line end in it; ssh-keygen's own lines stay folded" \
    sh "$P/sign" "$NLDIR/MANIFEST" "$KEYS/custodian"
expect yes "$(says "sign: ssh-keygen: Signing file")" "sign: ssh-keygen's message is shown, folded into one line"
rm -rf "${NLDIR:?}"
cp -- "$KEYS/custodian" "$KEYS/-dashkey"
fresh out1 s-dashkey
run_ok "sign: a key path that begins with a dash" \
    sh -c 'cd "$1" && exec sh "$2" "$3" -dashkey' _ "$KEYS" "$P/sign" "$SCRATCH/s-dashkey/MANIFEST"
rm -f "$KEYS/-dashkey"
run_fail "sign: a key path with a line end in it; the FAIL line stays one line" "is not there" \
    sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/absent
sign: PASS forged"
run_fail "sign: a key that is not there" "the key file '$KEYS/absent' is not there" sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/absent"
fresh out1 s-notkey
printf 'not a key\n' > "$KEYS/notakey"
run_fail "sign: a file that is not a key given as the key" "could not sign" sh "$P/sign" "$SCRATCH/s-notkey/MANIFEST" "$KEYS/notakey"
bin bin-nosk ssh-keygen
run_fail "sign: without ssh-keygen" "ssh-keygen is needed" \
    env PATH="$SCRATCH/bin-nosk" sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian"

fresh out1 s-stale
sh "$P/sign" "$SCRATCH/s-stale/MANIFEST" "$KEYS/stranger" > /dev/null 2>&1 < /dev/null || die "the stranger could not sign"
run_ok "sign: a manifest that carries an older signature" sh "$P/sign" "$SCRATCH/s-stale/MANIFEST" "$KEYS/custodian"
run_ok "verify: the older signature was replaced, not kept" sh "$P/verify" "$SCRATCH/s-stale/MANIFEST" "$S"
fresh out1 s-dangling
rm -f "$SCRATCH/s-dangling/MANIFEST.sig"
mkdir -p "$SCRATCH/s-elsewhere"
ln -s "$SCRATCH/s-elsewhere/target.sig" "$SCRATCH/s-dangling/MANIFEST.sig"
run_ok "sign: a link pointing nowhere at the signature path" sh "$P/sign" "$SCRATCH/s-dangling/MANIFEST" "$KEYS/custodian"
expect "no link, a file; nothing elsewhere" \
    "$(if [ -L "$SCRATCH/s-dangling/MANIFEST.sig" ]; then printf 'a link'; else printf 'no link, a file'; fi; if [ -e "$SCRATCH/s-elsewhere/target.sig" ]; then printf '; a file elsewhere'; else printf '; nothing elsewhere'; fi)" \
    "sign: the signature is written in place, never through the link"
fresh out1 s-sigdir
rm -f "$SCRATCH/s-sigdir/MANIFEST.sig"
mkdir "$SCRATCH/s-sigdir/MANIFEST.sig"
run_fail "sign: a folder at the signature path" "is a folder" sh "$P/sign" "$SCRATCH/s-sigdir/MANIFEST" "$KEYS/custodian"
standin bin-sk-nothing ssh-keygen 'case " $* " in *" -Y sign "*) exit 0 ;; esac; exec "$REALSK" "$@"'
fresh out1 s-nothing
rm -f "$SCRATCH/s-nothing/MANIFEST.sig"
run_fail "sign: ssh-keygen that exits 0 and writes nothing" "wrote no signature file" \
    env REALSK="$REALSK" PATH="$SCRATCH/bin-sk-nothing:$PATH" sh "$P/sign" "$SCRATCH/s-nothing/MANIFEST" "$KEYS/custodian"
standin bin-sk-other ssh-keygen 'case " $* " in *" -Y sign "*) for last; do :; done; cp "$OTHERSIG" "$last.sig"; exit 0 ;; esac; exec "$REALSK" "$@"'
fresh out1 s-other
run_fail "sign: a signature over other bytes" "does not cover the manifest's bytes" \
    env REALSK="$REALSK" OTHERSIG="$SCRATCH/sout1/MANIFEST.sig" PATH="$SCRATCH/bin-sk-other:$PATH" sh "$P/sign" "$SCRATCH/s-other/MANIFEST" "$KEYS/custodian"
standin bin-sk-signal ssh-keygen "case \" \$* \" in *\" -Y sign \"*) $AT_POINT; exit 0 ;; esac; exec \"\$REALSK\" \"\$@\""
fresh out1 s-signal
run_fail "sign: a signal while signing" "stopped by a signal while signing" \
    signal_at env REALSK="$REALSK" PATH="$SCRATCH/bin-sk-signal:$PATH" sh "$P/sign" "$SCRATCH/s-signal/MANIFEST" "$KEYS/custodian"
if applet dirname; then
    skipped dirname "sign: a command under it breaks; the last line is still FAIL"
else
    standin bin-brokendirname dirname 'exit 3'
    run_fail "sign: a command under it breaks; the last line is still FAIL" "stopped unexpectedly while deciding where the key lies" \
        env PATH="$SCRATCH/bin-brokendirname:$PATH" sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian"
fi

# The key refusal. Every key here is a copy of a throwaway key.
cp -- "$KEYS/custodian" "$TOP/key"
run_fail "sign: a key inside the repository" "inside the repository" \
    sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$TOP/key"
ln -s "$WL" "$SCRATCH/repolink"
run_fail "sign: a key inside the repository, tool and key named through a link to the repository" "inside the repository" \
    sh "$SCRATCH/repolink/tools/preview/sign" "$SCRATCH/out1/MANIFEST" "$SCRATCH/repolink/${TOP##*/}/key"
ln -s "$TOP/key" "$KEYS/link-to-repo-key"
run_fail "sign: a link in the test key folder to a key inside the repository" "inside the repository" \
    sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/link-to-repo-key"
rm -f "$KEYS/link-to-repo-key"
run_fail "sign: the test-only switch naming a folder outside local/tmp/" "inside the repository" \
    env WL_PREVIEW_TEST_KEYDIR="$TOP" sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$TOP/key"
rm -f "${TOP:?}/key"
mkdir -p "$INREPO/keys" "$INREPO/other"
cp -- "$KEYS/custodian" "$INREPO/keys/key"
cp -- "$KEYS/custodian" "$INREPO/other/key"
fresh out1 scratch-sign
run_ok "sign: a key in the test-only key folder under local/tmp/" \
    env WL_PREVIEW_TEST_KEYDIR="$INREPO/keys" sh "$P/sign" "$SCRATCH/scratch-sign/MANIFEST" "$INREPO/keys/key"
run_fail "sign: the same key without the test-only switch" "inside the repository" \
    env -u WL_PREVIEW_TEST_KEYDIR sh "$P/sign" "$SCRATCH/scratch-sign/MANIFEST" "$INREPO/keys/key"
run_fail "sign: a key under local/tmp/ outside the folder the switch names" "inside the repository" \
    env WL_PREVIEW_TEST_KEYDIR="$INREPO/keys" sh "$P/sign" "$SCRATCH/scratch-sign/MANIFEST" "$INREPO/other/key"
run_fail "sign: the test-only switch naming no folder" "is not a folder" \
    env WL_PREVIEW_TEST_KEYDIR="$INREPO/absent" sh "$P/sign" "$SCRATCH/scratch-sign/MANIFEST" "$INREPO/keys/key"
rm -rf "${INREPO:?}/keys" "${INREPO:?}/other"

# Repositories of the tests' own, in scratch: a main worktree with a linked one, a
# repository with a separate git directory, and a copy of the tools with no git.
G="git -c user.name=preview-test -c user.email=preview-test@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null -c init.defaultBranch=main"
F=$SCRATCH/fake
mkdir -p "$F"
$G init -q "$F/main"
$G -C "$F/main" commit -q --allow-empty -m "test repository"
$G -C "$F/main" worktree add -q --detach "$F/linked"
mkdir -p "$F/linked/tools/preview"
cp -- "$P/sign" "$F/linked/tools/preview/sign"
cp -- "$KEYS/custodian" "$F/main/key"
run_fail "sign: run from a linked worktree, a key inside the main worktree" "inside the repository" \
    sh "$F/linked/tools/preview/sign" "$SCRATCH/out1/MANIFEST" "$F/main/key"
$G init -q "$F/other"
run_fail "sign: run from a linked worktree with the caller's GIT_DIR naming another repository, a key inside the main worktree" "inside the repository" \
    env GIT_DIR="$F/other/.git" sh "$F/linked/tools/preview/sign" "$SCRATCH/out1/MANIFEST" "$F/main/key"
# A checkout registered under its parent's local/tmp/ still has committable files.
# The test-only switch must use that checkout's own local/tmp/, not its parent list entry.
N=$F/main/local/tmp/nested
mkdir -p "$F/main/local/tmp"
$G -C "$F/main" worktree add -q --detach "$N"
mkdir -p "$N/tools/preview" "$N/tools/keys" "$N/local/tmp/keys"
cp -- "$P/sign" "$N/tools/preview/sign"
cp -- "$KEYS/custodian" "$N/tools/keys/key"
cp -- "$KEYS/custodian" "$N/local/tmp/keys/key"
expect '?? tools/keys/key' "$(git -C "$N" status --short -- tools/keys/key)" \
    "sign: the nested checkout's key path is committable"
fresh out1 nested-sign
run_fail "sign: a committable key in a checkout nested under local/tmp/" "inside the repository" \
    env WL_PREVIEW_TEST_KEYDIR="$N" sh "$N/tools/preview/sign" "$SCRATCH/nested-sign/MANIFEST" "$N/tools/keys/key"
run_ok "sign: a test key under the nested checkout's own local/tmp/" \
    env WL_PREVIEW_TEST_KEYDIR="$N/local/tmp/keys" sh "$N/tools/preview/sign" "$SCRATCH/nested-sign/MANIFEST" "$N/local/tmp/keys/key"
run_fail "sign: the nested test key without the test-only switch" "inside the repository" \
    env -u WL_PREVIEW_TEST_KEYDIR sh "$N/tools/preview/sign" "$SCRATCH/nested-sign/MANIFEST" "$N/local/tmp/keys/key"
git -C "$N" status --ignored --short > "$SCRATCH/nested-status"
rm -rf "$N/tools" "$N/local"
[ -z "$(git -C "$N" status --ignored --short)" ] || die "the nested test checkout is not clean"
git -C "$F/main" worktree remove "$N"
$G init -q --separate-git-dir="$F/sep.git" "$F/sep"
mkdir -p "$F/sep/tools/preview"
cp -- "$P/sign" "$F/sep/tools/preview/sign"
cp -- "$KEYS/custodian" "$F/sep.git/key"
run_fail "sign: a key inside a separate git directory of the repository" "inside the repository" \
    sh "$F/sep/tools/preview/sign" "$SCRATCH/out1/MANIFEST" "$F/sep.git/key"
standin bin-git-half git 'case " $* " in *" --show-toplevel "*) exec "$REALGIT" "$@" ;; esac; exit 1'
run_fail "sign: git that finds the repository but cannot list it" "git cannot name the git directory and the worktrees" \
    env REALGIT="$(command -v git)" PATH="$SCRATCH/bin-git-half:$PATH" sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian"
run_fail "sign: run from standard input, not by its path" "run this tool by its path" \
    sh -c 'f=$1; shift; exec sh -s -- "$@" < "$f"' _ "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian"
bin bin-nogit git
# This case needs the suite to run from a git checkout (sign looks for .git at the top of
# the tree it runs from); from a copy without one, it is not run, and says so.
if [ -e "$WL/.git" ]; then
    run_fail "sign: a git checkout and no git to read it" "git is needed" \
        env PATH="$SCRATCH/bin-nogit" sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian"
else
    notrun "sign: a git checkout and no git to read it" "the suite does not run from a git checkout ('$WL' has no .git)"
fi
mkdir -p "$SCRATCH/plain/tools/preview"
cp -- "$P/sign" "$SCRATCH/plain/tools/preview/sign"
cp -- "$KEYS/custodian" "$SCRATCH/plain/key"
ln -s "$SCRATCH/plain" "$SCRATCH/plainlink"
run_fail "sign: a copy of the tools without git, called through a link, a key inside it" "inside the repository" \
    env PATH="$SCRATCH/bin-nogit" sh "$SCRATCH/plainlink/tools/preview/sign" "$SCRATCH/out1/MANIFEST" "$SCRATCH/plain/key"
rm -rf "${F:?}" "${SCRATCH:?}/plain"

# --- package's own refusals -----------------------------------------------------------------
run_fail "package: an output directory that is not empty" "not empty" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out1" alpha3
run_fail "package: a version that is not a plain word" "version" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out3" "alpha 3"
run_fail "package: a version with a line end in it" "version" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out3" "alpha3
evil"
run_fail "package: a version that begins with a dash" "version" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out3" "-alpha3"
run_fail "package: a gate with a line end in it" "gate" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out3" alpha3 "1048576
1"
run_fail "package: a gate with a leading zero" "gate" \
    env PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/out3" alpha3 01048576
qemu-img create -q -f qcow2 -b "$IMG" -F qcow2 "$SCRATCH/overlay.qcow2"
run_fail "package: an image with a backing file" "backing" \
    env PATH="$TRAPPATH" sh "$PKG" "$SCRATCH/overlay.qcow2" "$VARS" "$SCRATCH/out4" alpha4
run_ok "package: an output path that begins with a dash" \
    env PATH="$TRAPPATH" sh -c 'cd "$1" && exec sh "$2" "$3" "$4" -out alpha5' _ "$SCRATCH/dash" "$PKG" "$IMG" "$VARS"
expect "" "$(ls -A "$SCRATCH/dash/-out" | grep unfinished || true)" "package: no unfinished manifest is left"

# --- the assets are the guest's ---------------------------------------------------------------
expect "" "$(cat "$TRAPLOG")" "package: no qemu-img convert or create ran on this machine (the trap)"
status=0
env PATH="$TRAPPATH" qemu-img create -q -f qcow2 "$SCRATCH/trap-control.qcow2" 1M 2>/dev/null || status=$?
expect "99 no" "$status $([ -e "$SCRATCH/trap-control.qcow2" ] && echo yes || echo no)" \
    "package: the trap refuses a qemu-img create on this machine (its control)"
: > "$TRAPLOG"
expect yes "$(grep -qx 'way-preview-alpha1.qcow2' "$SCRATCH/guest-writes" && echo yes || echo no)" \
    "package: the qcow2 asset was written by the (stand-in) guest's writer"
for tamper in asset record extra console noconsole twice form norecord; do
    run_fail "package: an asset the guest did not write as recorded is refused ($tamper)" "guest" \
        env PREVIEW_TEST_TAMPER=$tamper PATH="$TRAPPATH" sh "$PKG" "$IMG" "$VARS" "$SCRATCH/guest-tamper-$tamper" alpha6
    expect "" "$(ls -A "$SCRATCH/guest-tamper-$tamper")" "package: nothing is left in the output when the guest's assets are refused ($tamper)"
done
expect "" "$(ls -d "$G"/local/tmp/preview-package.* 2>/dev/null)" "package: no guest step folder is left"

# --- no key stays behind ----------------------------------------------------------------------
rm -rf "${KEYS:?}"
left=$({ find "$SCRATCH" "$INREPO" "$TOP" -type f -size -64k -print0 2>/dev/null |
    xargs -0 -r grep -l 'PRIVATE KEY'; } || true)
expect "" "$left" "no private key material is left in scratch"

if [ "$wrong" -ne 0 ]; then
    echo "preview-test: FAIL ($wrong of $cases cases gave another verdict than expected)" >&2
    exit 1
fi
if [ "$notrun" -ne 0 ]; then
    echo "preview-test: PASS ($cases cases; $notrun more not run here, named above)"
else
    echo "preview-test: PASS ($cases cases)"
fi
