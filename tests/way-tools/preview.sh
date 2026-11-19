#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the preview download tools: tools/preview/package, sign and verify.
#
# Throwaway OpenSSH keys stand in for the custodian's key, the backup holder's key and
# a stranger's; they are made in scratch at test time and deleted however the test ends,
# and the last case scans the scratch for private-key material that stayed behind. No
# network, no guest.
#
#  - the round trip on a small synthetic image: the default form (one qcow2 asset with
#    zstd-compressed clusters, plus the firmware variable file), determinism (two runs,
#    identical bytes), the asset holds the same disk bytes as the input, sign, verify,
#    and verify with a bare public key file;
#  - the split fallback, forced with a lowered gate: numbered parts, determinism,
#    verify reassembles the input's exact bytes, also into the default output path;
#  - every tampering that must fail: an altered part, a truncated part, a missing part,
#    parts swapped, an altered manifest, a signature by another key, a signature that
#    belongs to another manifest, a truncated signature, an image that unpacks to other
#    bytes (a manifest that lies although it is validly signed), a manifest whose image
#    record matches no asset, an output path that exists already;
#  - rotation: a signers file with two keys accepts a signature by either, and stops
#    accepting one once its line is gone;
#  - the tools' own refusals: sign with a key inside the repository and with a file that
#    is not a manifest; package into a directory that is not empty and with a version
#    that is not a plain word. A key in the repository's untracked local/ scratch signs,
#    which is where the project's own tests keep their throwaway keys.
#
# Usage: sh tests/way-tools/preview.sh    (run by tests/way-tools/run.sh)
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/preview
KEYS=$SCRATCH/keys
die() { echo "preview-test: FAIL $*" >&2; exit 2; }

for tool in qemu-img ssh-keygen zstd sha256sum dd tr head cmp find xargs grep sed truncate; do
    command -v "$tool" > /dev/null || die "$tool is needed to test the preview tools"
done

rm -rf "${SCRATCH:?}"
mkdir -p "$SCRATCH" "$KEYS" "$SCRATCH/tmp"
export TMPDIR="$SCRATCH/tmp"

# The throwaway keys go however the test ends; the one case that needs a key at a
# tracked path inside the repository removes it on the spot, and here again.
cleanup() {
    rm -rf "${KEYS:?}"
    rm -f "${WL:?}/preview-test-throwaway-key"
    rm -rf "${WL:?}/local/tmp/preview-test-scratch"
}
trap cleanup EXIT HUP INT TERM

cases=0
wrong=0
expect() {
    cases=$((cases + 1))
    if [ "$1" = "$2" ]; then
        echo "preview-test: ok $3 ($2)"
    else
        wrong=$((wrong + 1))
        echo "preview-test: WRONG $3: $2, expected $1" >&2
    fi
}
# run_ok <name> <command...>: the command must succeed.
run_ok() {
    name=$1
    shift
    status=0
    out=$("$@" 2>&1) || status=$?
    cases=$((cases + 1))
    if [ "$status" -eq 0 ]; then
        echo "preview-test: ok $name"
    else
        wrong=$((wrong + 1))
        echo "preview-test: WRONG $name: exit $status, said: $(printf '%s\n' "$out" | head -n 1)" >&2
    fi
}
# run_fail <name> <a sentence it must say> <command...>: the command must refuse, and
# say FAIL and the given words while doing so.
run_fail() {
    name=$1
    said=$2
    shift 2
    status=0
    out=$("$@" 2>&1) || status=$?
    cases=$((cases + 1))
    if [ "$status" -ne 0 ] && printf '%s\n' "$out" | grep -q FAIL && printf '%s\n' "$out" | grep -q -F -- "$said"; then
        echo "preview-test: ok $name (refused: $(printf '%s\n' "$out" | grep FAIL | head -n 1))"
    else
        wrong=$((wrong + 1))
        echo "preview-test: WRONG $name: exit $status, said: $(printf '%s\n' "$out" | grep FAIL | head -n 1)" >&2
    fi
}
# fresh <source directory> <destination name>: a fresh copy of a packaged bundle, for
# the cases that spoil one.
fresh() {
    rm -rf "${SCRATCH:?}/$2"
    cp -r "${SCRATCH:?}/$1" "${SCRATCH:?}/$2"
}

ssh-keygen -q -t ed25519 -N '' -C way-preview-test-custodian -f "$KEYS/custodian"
ssh-keygen -q -t ed25519 -N '' -C way-preview-test-backup -f "$KEYS/backup"
ssh-keygen -q -t ed25519 -N '' -C way-preview-test-stranger -f "$KEYS/stranger"
printf 'way-preview %s\n' "$(cat "$KEYS/custodian.pub")" > "$SCRATCH/signers-custodian"
printf 'way-preview %s\nway-preview %s\n' "$(cat "$KEYS/custodian.pub")" "$(cat "$KEYS/backup.pub")" > "$SCRATCH/signers-both"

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

# --- the default form -----------------------------------------------------------------------
run_ok "package: the default form on a small image" \
    sh "$P/package" "$IMG" "$VARS" "$SCRATCH/out1" alpha1
expect "MANIFEST
way-preview-alpha1-vars.fd
way-preview-alpha1.qcow2" "$(ls "$SCRATCH/out1" | sort)" \
    "package: the default form writes the two assets and the manifest"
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
    sh "$P/package" "$IMG" "$VARS" "$SCRATCH/out2" alpha1
same=yes
for f in $(ls "$SCRATCH/out1"); do
    cmp -s "$SCRATCH/out1/$f" "$SCRATCH/out2/$f" || same="no ($f differs)"
done
expect yes "$same" "package: two runs give the same bytes (default form)"

qemu-img convert -O raw "$SCRATCH/out1/way-preview-alpha1.qcow2" "$SCRATCH/back.raw"
if cmp -s "$SCRATCH/back.raw" "$RAW"; then fidelity="the same disk bytes"; else fidelity="other disk bytes"; fi
expect "the same disk bytes" "$fidelity" "package: the image asset holds the input image's disk bytes"

run_ok "sign: the custodian's key signs the manifest" \
    sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian"
expect "MANIFEST
MANIFEST.sig
way-preview-alpha1-vars.fd
way-preview-alpha1.qcow2" "$(ls "$SCRATCH/out1" | sort)" \
    "sign: writes the detached signature and nothing else"

run_ok "verify: the signed default form" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$SCRATCH/signers-custodian"
run_ok "verify: a bare public key file instead of allowed_signers" \
    sh "$P/verify" "$SCRATCH/out1/MANIFEST" "$KEYS/custodian.pub"

# --- the split fallback, forced with a lowered gate -----------------------------------------
run_ok "package: the split fallback under a lowered gate" \
    sh "$P/package" "$IMG" "$VARS" "$SCRATCH/sout1" alpha2 1048576
expect "split" "$(sed -n 's/^form //p' "$SCRATCH/sout1/MANIFEST")" \
    "package: the manifest says the split form"
nparts=$(ls "$SCRATCH/sout1" | grep -c '^way-preview-alpha2\.qcow2\.zst\.part[0-9]\{3\}$')
if [ "$nparts" -ge 3 ]; then got="at least 3"; else got="only $nparts"; fi
expect "at least 3" "$got" "package: the image is split into numbered parts"
expect "image way-preview-alpha2.qcow2 $(wc -c < "$IMG") $(sha256sum "$IMG" | cut -d' ' -f1)" \
    "$(sed -n '/^image /p' "$SCRATCH/sout1/MANIFEST")" \
    "package: the image record is the image the tester must end up with"
run_ok "package: determinism, a second run of the split form" \
    sh "$P/package" "$IMG" "$VARS" "$SCRATCH/sout2" alpha2 1048576
same=yes
for f in $(ls "$SCRATCH/sout1"); do
    cmp -s "$SCRATCH/sout1/$f" "$SCRATCH/sout2/$f" || same="no ($f differs)"
done
expect yes "$same" "package: two runs give the same bytes (split form)"

sh "$P/sign" "$SCRATCH/sout1/MANIFEST" "$KEYS/custodian" > "$SCRATCH/sign.out" 2>&1 ||
    die "signing the split bundle failed: $(head -n 1 "$SCRATCH/sign.out")"
run_ok "verify: the split form, assembled into a named path" \
    sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/assembled.qcow2"
if cmp -s "$SCRATCH/assembled.qcow2" "$IMG"; then assembled="the built image's bytes"; else assembled="other bytes"; fi
expect "the built image's bytes" "$assembled" "verify: the assembled image is the built image again"
fresh sout1 sout-default
run_ok "verify: the split form into its default output path" \
    sh "$P/verify" "$SCRATCH/sout-default/MANIFEST" "$SCRATCH/signers-custodian"
if cmp -s "$SCRATCH/sout-default/way-preview-alpha2.qcow2" "$IMG"; then defout="the built image's bytes"; else defout="other bytes"; fi
expect "the built image's bytes" "$defout" "verify: the default output path holds the image"

# --- the tamperings that must fail ----------------------------------------------------------
fresh sout1 tamper-altered
printf 'X' | dd of="$SCRATCH/tamper-altered/way-preview-alpha2.qcow2.zst.part002" bs=1 seek=99 conv=notrunc status=none
run_fail "verify: an altered part" "part002" \
    sh "$P/verify" "$SCRATCH/tamper-altered/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t1.qcow2"

fresh sout1 tamper-truncated
truncate -s -100 "$SCRATCH/tamper-truncated/way-preview-alpha2.qcow2.zst.part003"
run_fail "verify: a truncated part" "part003" \
    sh "$P/verify" "$SCRATCH/tamper-truncated/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t2.qcow2"

fresh sout1 tamper-missing
rm -- "$SCRATCH/tamper-missing/way-preview-alpha2.qcow2.zst.part004"
run_fail "verify: a missing part" "part004" \
    sh "$P/verify" "$SCRATCH/tamper-missing/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t3.qcow2"

fresh sout1 tamper-swapped
cp -- "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part001" "$SCRATCH/swap-one"
cp -- "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part002" "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part001"
cp -- "$SCRATCH/swap-one" "$SCRATCH/tamper-swapped/way-preview-alpha2.qcow2.zst.part002"
run_fail "verify: parts swapped" "FAIL" \
    sh "$P/verify" "$SCRATCH/tamper-swapped/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t4.qcow2"

fresh sout1 tamper-manifest
sed -i 's/^version alpha2$/version forged/' "$SCRATCH/tamper-manifest/MANIFEST"
run_fail "verify: an altered manifest" "signature" \
    sh "$P/verify" "$SCRATCH/tamper-manifest/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t5.qcow2"

fresh sout1 tamper-otherkey
run_ok "sign: the stranger's key signs the manifest (for the refusal below)" \
    sh "$P/sign" "$SCRATCH/tamper-otherkey/MANIFEST" "$KEYS/stranger"
run_fail "verify: a signature by another key" "signature" \
    sh "$P/verify" "$SCRATCH/tamper-otherkey/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t6.qcow2"

fresh sout1 tamper-othersig
cp -- "$SCRATCH/out1/MANIFEST.sig" "$SCRATCH/tamper-othersig/MANIFEST.sig"
run_fail "verify: a signature that belongs to another manifest" "signature" \
    sh "$P/verify" "$SCRATCH/tamper-othersig/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t7.qcow2"

fresh sout1 tamper-shortsig
truncate -s 40 "$SCRATCH/tamper-shortsig/MANIFEST.sig"
run_fail "verify: a truncated signature" "signature" \
    sh "$P/verify" "$SCRATCH/tamper-shortsig/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t8.qcow2"

# A manifest that lies about the image the tester ends up with, signed with the real
# key: every asset checks out, the signature is good, and the result is still refused.
fresh sout1 tamper-lies
lie=$(sha256sum "$VARS" | cut -d' ' -f1)
sed -i "s/^image way-preview-alpha2.qcow2 [0-9]* [0-9a-f]*$/image way-preview-alpha2.qcow2 $(wc -c < "$IMG") $lie/" "$SCRATCH/tamper-lies/MANIFEST"
run_ok "sign: the lying manifest, validly signed by the real key (for the refusal below)" \
    sh "$P/sign" "$SCRATCH/tamper-lies/MANIFEST" "$KEYS/custodian"
run_fail "verify: an image that unpacks to other bytes" "assembled image has SHA-256" \
    sh "$P/verify" "$SCRATCH/tamper-lies/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/t9.qcow2"

fresh out1 tamper-record
sed -i "s/^image way-preview-alpha1.qcow2 /image way-preview-alpha1.qcow2.broken /" "$SCRATCH/tamper-record/MANIFEST"
run_ok "sign: the record that names no asset, validly signed (for the refusal below)" \
    sh "$P/sign" "$SCRATCH/tamper-record/MANIFEST" "$KEYS/custodian"
run_fail "verify: an image record that matches no asset" "image record" \
    sh "$P/verify" "$SCRATCH/tamper-record/MANIFEST" "$SCRATCH/signers-custodian"

run_fail "verify: an output path that exists already" "exists already" \
    sh "$P/verify" "$SCRATCH/sout1/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/assembled.qcow2"

# --- rotation --------------------------------------------------------------------------------
fresh sout1 rotate-backup
run_ok "sign: the backup holder's key signs the manifest" \
    sh "$P/sign" "$SCRATCH/rotate-backup/MANIFEST" "$KEYS/backup"
run_ok "verify: the backup holder's signature under a signers file with both keys" \
    sh "$P/verify" "$SCRATCH/rotate-backup/MANIFEST" "$SCRATCH/signers-both" "$SCRATCH/r1.qcow2"
run_fail "verify: the same signature once the key's line is gone (rotation done)" "signature" \
    sh "$P/verify" "$SCRATCH/rotate-backup/MANIFEST" "$SCRATCH/signers-custodian" "$SCRATCH/r2.qcow2"

# --- the tools' own refusals ------------------------------------------------------------------
cp -- "$KEYS/custodian" "$WL/preview-test-throwaway-key"
run_fail "sign: a key inside the repository" "inside the repository" \
    sh "$P/sign" "$SCRATCH/out1/MANIFEST" "$WL/preview-test-throwaway-key"
rm -f "${WL:?}/preview-test-throwaway-key"
run_fail "sign: a file that is not a manifest" "not a preview manifest" \
    sh "$P/sign" "$VARS" "$KEYS/custodian"
mkdir -p "$WL/local/tmp/preview-test-scratch"
cp -- "$KEYS/custodian" "$WL/local/tmp/preview-test-scratch/key"
fresh out1 scratch-sign
run_ok "sign: a key in the repository's untracked local/ scratch" \
    sh "$P/sign" "$SCRATCH/scratch-sign/MANIFEST" "$WL/local/tmp/preview-test-scratch/key"
rm -f "${WL:?}/local/tmp/preview-test-scratch/key"

run_fail "package: an output directory that is not empty" "not empty" \
    sh "$P/package" "$IMG" "$VARS" "$SCRATCH/out1" alpha3
run_fail "package: a version that is not a plain word" "version" \
    sh "$P/package" "$IMG" "$VARS" "$SCRATCH/out3" "alpha 3"

# --- no key stays behind ----------------------------------------------------------------------
rm -rf "${KEYS:?}"
left=$({ find "$SCRATCH" "$WL/local/tmp/preview-test-scratch" -type f -size -64k -print0 2>/dev/null |
    xargs -0 -r grep -l 'PRIVATE KEY'; } || true)
expect "" "$left" "no private key material is left in scratch"

if [ "$wrong" -ne 0 ]; then
    echo "preview-test: FAIL ($wrong of $cases cases gave another verdict than expected)" >&2
    exit 1
fi
echo "preview-test: PASS ($cases cases)"
