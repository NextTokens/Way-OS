#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Files only. No firmware utility here ever targets the running machine.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
case "${WL_INSTANCE_DIST:-debian}" in
ubuntu) export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot} ;;
*) export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot-debian} ;;
esac
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR/tools/debs" "$TMPDIR/keys" "$TMPDIR/firmware"
chmod 700 "$TMPDIR/keys"
# Keys and templates are written holding the scratch's keys.lock exclusively, and every file
# lands by rename. secureboot_keys (keys.sh) holds the lock shared while they are used and
# takes it exclusively before it runs this script (WL_SECUREBOOT_KEYS_LOCKED=1).
scratch=$(cd "$TMPDIR" && pwd)
if [ "${WL_SECUREBOOT_KEYS_LOCKED:-0}" != 1 ]; then
    case ":${WL_SECUREBOOT_KEYS_HELD:-}:" in
    *":$scratch:"*) echo "prepare: $scratch is in use by this run; keys are not rewritten under it" >&2
                    exit 2 ;;
    esac
    exec 3>>"$TMPDIR/keys.lock"
    flock -x 3
fi
TOOLS=$TMPDIR/tools
# The Debian base takes no firmware tool or file from this machine: its Secure Boot build makes the
# firmware files in its builder guest from Debian's packages of the pinned snapshot (unit B7.2).
debian=0
[ "${WL_INSTANCE_DIST:-debian}" = ubuntu ] || debian=1
# On Debian the TPM emulator is a Debian tool root's (keys.sh, secureboot_swtpm_root): checked
# before anything is written; WL_SWTPM is taken only when its physical path lies inside that root.
if [ "$debian" = 1 ]; then
    . "$WL/image/secureboot/keys.sh"
    secureboot_swtpm_root || exit 1
    swtpm=${WL_SWTPM:-$(sh "$WL/tools/toolroot-closure.sh" --which swtpm)}
    swtpm_physical=$(realpath -e -- "$swtpm") || { echo "prepare: no TPM emulator at $swtpm" >&2; exit 1; }
    case "$swtpm_physical" in
    "$_sb_root"/*) ;;
    *) echo "prepare: the TPM emulator $swtpm is not inside the tool root $_sb_root (by its physical path $swtpm_physical): refused" >&2
       exit 1 ;;
    esac
fi
if [ "$debian" = 0 ] && [ ! -f "$TOOLS/usr/bin/virt-fw-vars" ]; then
    (cd "$TOOLS/debs" && apt-get download python3-virt-firmware python3-pefile python3-cryptography)
    for deb in "$TOOLS"/debs/*.deb; do dpkg-deb -x "$deb" "$TOOLS"; done
fi
export PYTHONPATH=$TOOLS/usr/lib/python3/dist-packages
# Keep keys for this test build together. Remove the scratch directory to rotate
# all of them, then rebuild the kernel, modules, image and variable template.
umask 077
missing=
for name in pk kek project rogue model; do
    [ -s "$TMPDIR/keys/$name.key" ] && [ -s "$TMPDIR/keys/$name.crt" ] && continue
    missing="$missing $name"
done
if [ -n "$missing" ] && [ "$debian" = 1 ]; then
    # Owner decision 10: on Debian the test keys are issued in a builder guest
    # (tools/release/guest-step-run.sh), with Debian's openssl from the pinned snapshot; only the
    # keys and their certificates come back, into the scratch's keys folder (mode 600).
    issue=$(mktemp -d "$TMPDIR/keys-issue.XXXXXXXX")
    # The issued keys' copies in this folder are shredded on any ending, the keys folder's own kept.
    trap 'find "$issue" -type f \( -name "*.key" -o -name "*.new" \) -exec shred -u -- {} + 2>/dev/null; rm -rf -- "$issue"; find "$TMPDIR/keys" -name "*.new" -type f -exec shred -u -- {} + 2>/dev/null' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    trap 'exit 129' HUP
    {
        echo 'set -eu'
        for name in $missing; do
            printf 'openssl req -newkey rsa:3072 -nodes -x509 -sha256 -days 7 -subj "/CN=Way ephemeral %s/" -keyout "$OUT/%s.key" -out "$OUT/%s.crt" 2>/dev/null\n' \
                "$name" "$name" "$name"
        done
    } > "$issue/steps.sh"
    WL_GUEST_STEP_KEYS_BACK=1 WL_GUEST_STEP_RESULTS_SIZE=64M sh "$WL/tools/release/guest-step-run.sh" test-keys "$issue"
    for name in $missing; do
        [ -s "$issue/out/$name.key" ] && [ -s "$issue/out/$name.crt" ] || { echo "prepare: the guest issued no $name key" >&2; exit 1; }
        # Reads: the key is the certificate's.
        [ "$("$WL/tools/toolroot-bin/openssl" pkey -in "$issue/out/$name.key" -pubout)" = \
          "$("$WL/tools/toolroot-bin/openssl" x509 -in "$issue/out/$name.crt" -noout -pubkey)" ] ||
            { echo "prepare: the issued $name key is not its certificate's" >&2; exit 1; }
        install -m 600 "$issue/out/$name.key" "$TMPDIR/keys/$name.key.new"
        install -m 644 "$issue/out/$name.crt" "$TMPDIR/keys/$name.crt.new"
        mv "$TMPDIR/keys/$name.crt.new" "$TMPDIR/keys/$name.crt"
        mv "$TMPDIR/keys/$name.key.new" "$TMPDIR/keys/$name.key"
    done
    find "$issue" -type f -name '*.key' -exec shred -u -- {} +
    rm -rf -- "$issue"
    trap - EXIT TERM INT HUP
    echo "prepare: test keys issued in the builder guest:$missing" >&2
else
    for name in $missing; do
        "$WL/tools/toolroot-bin/openssl" req -newkey rsa:3072 -nodes -x509 -sha256 -days 7 \
            -subj "/CN=Way ephemeral $name/" \
            -keyout "$TMPDIR/keys/$name.key.new" -out "$TMPDIR/keys/$name.crt.new" 2>/dev/null
        mv "$TMPDIR/keys/$name.crt.new" "$TMPDIR/keys/$name.crt"
        mv "$TMPDIR/keys/$name.key.new" "$TMPDIR/keys/$name.key"
    done
fi
cat "$TMPDIR/keys/project.key" "$TMPDIR/keys/project.crt" > "$TMPDIR/keys/module.pem.new"
mv "$TMPDIR/keys/module.pem.new" "$TMPDIR/keys/module.pem"
printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$TMPDIR/signing.config.new"
mv "$TMPDIR/signing.config.new" "$TMPDIR/signing.config"
if [ "$debian" = 0 ]; then
cp /usr/share/OVMF/OVMF_CODE_4M.secboot.fd "$TMPDIR/firmware/code.fd.new"
mv "$TMPDIR/firmware/code.fd.new" "$TMPDIR/firmware/code.fd"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$TMPDIR/firmware/blank.fd.new"
mv "$TMPDIR/firmware/blank.fd.new" "$TMPDIR/firmware/blank.fd"
guid=9ee20b23-c64d-4cdb-a0b1-6db8c8510aad
python3 "$TOOLS/usr/bin/virt-fw-vars" -i "$TMPDIR/firmware/blank.fd" \
    --set-pk "$guid" "$TMPDIR/keys/pk.crt" \
    --add-kek "$guid" "$TMPDIR/keys/kek.crt" \
    --add-db "$guid" "$TMPDIR/keys/project.crt" --sb \
    $(sh "$WL/image/secureboot/boot-entries.sh") \
    -o "$TMPDIR/firmware/enrolled.fd.new" \
    --output-json "$TMPDIR/firmware/enrolled.json.new"
mv "$TMPDIR/firmware/enrolled.json.new" "$TMPDIR/firmware/enrolled.json"
mv "$TMPDIR/firmware/enrolled.fd.new" "$TMPDIR/firmware/enrolled.fd"
# Which boot entries the template carries: a template made before them is made again.
sh "$WL/image/secureboot/boot-entries.sh" --stamp > "$TMPDIR/firmware/boot-entries.new"
mv "$TMPDIR/firmware/boot-entries.new" "$TMPDIR/firmware/boot-entries"
fi
# A private emulator executable keeps all of its state and sockets in unit
# scratch; no host TPM device or privileged daemon is opened.
# On the Debian base the emulator is Debian's, the selected tool root's (its guest runtime),
# copied with its libraries and loader by tools/toolroot-closure.sh as the TPM suites copy it, and
# started through that loader (tools/swtpm is a wrapper of two lines); never the machine's.
if [ "$debian" = 1 ]; then
    tools_dir=$(cd -P "$TMPDIR/tools" && pwd -P)
    closure=$(mktemp -d "$tools_dir/swtpm-closure.XXXXXXXX")
    sh "$WL/tools/toolroot-closure.sh" --tool "$swtpm_physical" --into "$closure" >&2
    [ -x "$closure/swtpm" ] && [ -f "$closure/lib/ld-linux-x86-64.so.2" ] ||
        { echo 'prepare: the closure of the tool root'"'"'s swtpm has no program or loader' >&2; exit 1; }
    (cd "$closure" && find . -type f | sed 's@^\./@@' | LC_ALL=C sort | xargs sha256sum) > "$TMPDIR/tools/swtpm-sums.new"
    mv "$TMPDIR/tools/swtpm-sums.new" "$closure/.way-sums"
    secureboot_swtpm_wrapper "$closure" > "$TMPDIR/tools/swtpm.new"
    chmod 700 "$TMPDIR/tools/swtpm.new"
    "$TMPDIR/tools/swtpm.new" --version >&2
    printf 'root %s\nmanifest %s\nguest-manifest %s\nclosure %s\nsums %s\n' "$_sb_root" "$_sb_manifest" \
        "$_sb_guest_manifest" "$closure" "$(sha256sum < "$closure/.way-sums" | cut -d ' ' -f 1)" > "$TMPDIR/tools/swtpm.record.new"
else
    cp /usr/bin/swtpm "$TMPDIR/tools/swtpm.new"
fi
mv "$TMPDIR/tools/swtpm.new" "$TMPDIR/tools/swtpm"
[ "$debian" = 0 ] || mv "$TMPDIR/tools/swtpm.record.new" "$TMPDIR/tools/swtpm.record"
if [ "$debian" = 1 ]; then
    echo 'way-secureboot: test signing material and the tool root'"'"'s TPM emulator ready (the firmware files are made in the builder guest)'
else
    echo 'way-secureboot: fresh guest variable template and test signing material ready'
fi
