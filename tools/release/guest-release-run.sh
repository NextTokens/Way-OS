#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The release steps that sign or finalise, on the Debian base, in a builder guest
# (tools/release/guest-release.sh): the gate's approval of the guest-signed modules, the release
# image re-signed through the manifest gate, the release firmware variables enrolled. Run by
# tools/release/build-test-image.sh after the staging image is built, holding what it holds (the
# release kernel's output, the scratch's keys, the heavy lane). This machine only stages the
# inputs, runs the builder and checks what comes back: every returned file against the guest's
# digest list, no private byte of any staged key in the results, the console's lines; then it
# copies the release image, the gate's files and the variable store into place. Signing and
# finalising happen in the guest only.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
: "${WL_SECUREBOOT_SCRATCH:?}" "${WL_SECUREBOOT_OUT:?}" "${WL_KERNEL_OUT:?}"
release=$WL_SECUREBOOT_SCRATCH/release
gate=$WL_SECUREBOOT_SCRATCH/gate
fail() { echo "way-release: $*" >&2; exit 1; }
[ -f "$WL_SECUREBOOT_OUT/way-test.qcow2" ] && [ -f "$WL_SECUREBOOT_OUT/manifest" ] || fail 'no staging image to sign'
[ -f "$WL_SECUREBOOT_SCRATCH/firmware/blank.fd" ] || fail "no blank variable store from the image's builder guest"
payload=$(mktemp -d "$WL_SECUREBOOT_SCRATCH/guest-release.XXXXXXXX")
trap 'rm -f -- "$payload"/release/*.key' EXIT
mkdir "$payload/staging" "$payload/release" "$payload/modules" "$payload/firmware" "$payload/keys"
cp tools/release/guest-release.sh "$payload/run.sh"
printf 'debian\n' > "$payload/bases"
# The tracked tree at this commit: the release scripts the guest runs, nothing untracked.
# Files 0644 and folders 0755 (not git archive's default 0664 and 0775): the builder guest test
# runs only files owned by root and writable by no one else (tools/builder-guest.sh).
git -c tar.umask=0022 archive --format=tar HEAD > "$payload/tree.tar"
# The qemu-utils the guest writes the release qcow2 with: the tool root's [host-run] version.
sh tools/guest-qemu-utils.sh > "$payload/qemu-utils.version"
cp "$WL_SECUREBOOT_OUT/way-test.qcow2" "$WL_SECUREBOOT_OUT/manifest" "$payload/staging/"
# The release hierarchy's certificates, and the keys of the roles the guest signs with.
cp "$release"/*.crt "$payload/release/"
for role in approval boot kernel module; do
    install -m 600 "$release/$role.key" "$payload/release/$role.key"
done
# The release kernel's modules, signed in its own guest build, by their names.
while read -r obj; do
    ko=$WL_KERNEL_OUT/${obj%.o}.ko
    [ ! -e "$payload/modules/${ko##*/}" ] || fail "two modules named ${ko##*/}"
    cp "$ko" "$payload/modules/"
done < "$WL_KERNEL_OUT/modules.order"
cp "$WL_SECUREBOOT_SCRATCH/firmware/blank.fd" "$payload/firmware/blank.fd"
cp "$WL_SECUREBOOT_SCRATCH/keys/pk.crt" "$WL_SECUREBOOT_SCRATCH/keys/kek.crt" "$payload/keys/"
sh image/secureboot/boot-entries.sh > "$payload/boot-entries.args"
cp "$WL_SECUREBOOT_SCRATCH/builder/kernel/source-date-epoch" "$payload/source-date-epoch"
log=$WL_SECUREBOOT_SCRATCH/guest-release.log
WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=base WL_INSTANCE_NET=1 WL_INSTANCE_SCRATCH_SIZE=24G \
    WL_INSTANCE_RESULTS_SIZE=6144M WL_VM_MEMORY=8192 WL_VM_SECONDS=2400 \
    sh tools/instance/run-instance.sh "$payload" > "$log" 2>&1 || {
    grep -E 'WAY-|run-instance:' "$log" | tail -n 20 >&2; fail 'the release guest failed'; }
rm -f -- "$payload"/release/*.key
grep -E '^WAY-(RELEASE|ARCHIVE) ' "$log"
for line in 'WAY-RELEASE module manifest approved in the guest' 'WAY-RELEASE image re-signed in the guest through the manifest gate' \
            'WAY-RELEASE firmware variables enrolled in the guest' 'WAY-RELEASE signed and finalised in the guest'; do
    [ "$(grep -c "^$line" "$log")" = 1 ] || fail "the console has not exactly one line '$line'"
done
results=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$log" | tail -n 1)
case "$results" in "$WL"/local/tmp/*) ;; *) fail 'invalid release results folder' ;; esac
out=$results/release
(cd "$out" && prlimit --core=1:1 -- sha256sum --quiet --strict -c release.sha256) || fail 'a returned file does not match the guest digest list'
listed=$(awk '{ print $2 }' "$out/release.sha256" | sed 's@^\./@@' | LC_ALL=C sort)
found=$(cd "$out" && find . -type f ! -name release.sha256 | sed 's@^\./@@' | LC_ALL=C sort)
[ "$listed" = "$found" ] || fail 'the guest returned files its digest list does not name'
for role in approval boot kernel module root; do
    [ ! -f "$release/$role.key" ] || toolroot_python_core --site tools/key-absent.py "$release/$role.key" "$results" > /dev/null ||
        fail "the $role key's private bytes are in what the guest returned"
done
echo 'way-release: no private byte of a release key in what the guest returned'
mkdir -p "$gate"
for file in "$out"/gate/*; do cp "$file" "$gate/"; done
cp "$out/enrolled.fd" "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd.new"
mv "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd.new" "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd"
# The release qcow2 the guest wrote (tools/guest-qemu-img.sh), its record checked, moved into place.
rm -f "$WL_SECUREBOOT_OUT/way-release.qcow2"
toolroot_python image/reproducible.py guest-qcow2 "$out/way-release.qcow2" "$out/way-release.qcow2.sha256" \
    "$payload/qemu-utils.version" "$WL_SECUREBOOT_OUT/way-release.qcow2" "$log"
echo "way-release: release image signed and its variables enrolled in the builder guest ($(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$results/tools.tsv"))"
