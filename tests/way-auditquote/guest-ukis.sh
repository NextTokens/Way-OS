#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base: the test UKIs of the audit-quote and release-quote walks,
# assembled (and, where asked, signed with the project test key) in a builder guest
# (tests/way-auditquote/guest-ukis-run.sh stages this as the payload's run.sh). With Debian's
# tools from the pinned snapshot (systemd-ukify, systemd-boot-efi, python3-pefile, sbsigntool),
# installed here by name from the pinned indexes and recorded with their versions:
#   - each line of ukis.tsv (name, initramfs file, os-release ID, signed or unsigned, command
#     line): a UKI assembled by ukify with Debian's stub around the staged kernel, then signed
#     with the project test key when the line says signed;
#   - each file under sign/: signed as it is with the project test key (the image's loader).
# The project key travels on the read-only payload disk (deleted by the runner when the run ends)
# only when something is to be signed, and is copied to a tmpfs of this guest (refused unless
# /run is one), removed before anything is written to the results. Results (ukis/): <name>.efi
# for every line and file, tools.tsv and ukis.sha256, the digests of every .efi returned.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-UKIS FAILED refusing to run outside the builder guest'; exit 2;
}
fail() { echo "WAY-UKIS FAILED $*"; exit 1; }
here=/way/payload
export DEBIAN_FRONTEND=noninteractive
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || fail 'no network for the archive snapshot (WL_INSTANCE_NET=1)'
sh "$here/.way-apt-snapshot.sh" || fail 'the archive snapshot could not be used'
tools='systemd-ukify systemd-boot-efi python3-pefile sbsigntool'
# shellcheck disable=SC2086  # one package name a word
apt-get install -y --no-install-recommends $tools > "$WAY_RESULTS/apt-install.log" 2>&1 ||
    { tail -n 25 "$WAY_RESULTS/apt-install.log"; fail 'the UKI tools could not be installed'; }
apt-get clean
ukify=/usr/lib/systemd/ukify
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
for tool in "$ukify" "$stub" /usr/bin/sbsign /usr/bin/sbverify; do
    [ -f "$tool" ] || fail "no $tool after the install"
done
out=$WAY_RESULTS/ukis
mkdir -p "$out"
# shellcheck disable=SC2086
dpkg-query -W -f='${Package}\t${Version}\n' $tools > "$out/tools.tsv"
echo "WAY-UKIS tools in the guest: $(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$out/tools.tsv")"

signing=0
if grep -q "$(printf '\tsigned\t')" "$here/ukis.tsv" || [ -n "$(ls -A "$here/sign" 2>/dev/null)" ]; then
    signing=1
fi
keys=
if [ "$signing" = 1 ]; then
    [ -f "$here/keys/project.key" ] && [ -f "$here/keys/project.crt" ] || fail 'something is to be signed and no project test key was staged'
    [ "$(findmnt -n -o FSTYPE /run)" = tmpfs ] || fail '/run is not a tmpfs: the test key goes on no disk'
    keys=$(mktemp -d /run/way-uki-keys.XXXXXXXX)
    trap 'rm -rf -- "$keys"' EXIT
    install -m 600 "$here/keys/project.key" "$keys/"
fi
w=$(mktemp -d /var/tmp/way-ukis.XXXXXXXX)
release=$(cat "$here/kernel.release")
count=0
tab=$(printf '\t')
while IFS=$tab read -r name initrd os_id mode cmdline; do
    case "$name" in ''|'#'*) continue ;; */*|.*) fail "a UKI name that is not a plain name: $name" ;; esac
    [ -f "$here/$initrd" ] || fail "$name: no initramfs $initrd on the payload"
    "$ukify" build --stub="$stub" --linux="$here/bzImage" --initrd="$here/$initrd" \
        --cmdline="$cmdline" --uname="$release" --os-release="ID=$os_id" \
        --output="$w/$name.efi" > "$WAY_RESULTS/ukify-$name.log" 2>&1 ||
        { cat "$WAY_RESULTS/ukify-$name.log"; fail "ukify ($name)"; }
    case "$mode" in
    signed)
        sbsign --key "$keys/project.key" --cert "$here/keys/project.crt" --output "$out/$name.efi" "$w/$name.efi" \
            > /dev/null 2>&1 || fail "sbsign ($name)"
        sbverify --cert "$here/keys/project.crt" "$out/$name.efi" > /dev/null 2>&1 || fail "$name does not verify" ;;
    unsigned) cp "$w/$name.efi" "$out/$name.efi" ;;
    *) fail "$name: neither signed nor unsigned: $mode" ;;
    esac
    count=$((count + 1))
    echo "WAY-UKIS $name assembled in the guest ($mode)"
done < "$here/ukis.tsv"
if [ -d "$here/sign" ]; then
    for file in "$here"/sign/*.efi; do
        [ -f "$file" ] || continue
        name=$(basename -- "$file" .efi && echo .)
        name=${name%?}; name=${name%?}
        sbsign --key "$keys/project.key" --cert "$here/keys/project.crt" --output "$out/$name.signed.efi" "$file" \
            > /dev/null 2>&1 || fail "sbsign ($name)"
        sbverify --cert "$here/keys/project.crt" "$out/$name.signed.efi" > /dev/null 2>&1 || fail "$name does not verify"
        count=$((count + 1))
        echo "WAY-UKIS $name signed in the guest"
    done
fi
[ "$count" -gt 0 ] || fail 'nothing to make'

if [ -n "$keys" ]; then
    rm -rf -- "$keys"
    trap - EXIT
    [ ! -e "$keys" ] || fail 'the test key was not removed from the tmpfs'
fi
rm -rf -- "$w"
(cd "$out" && sha256sum -- *.efi) > "$WAY_RESULTS/ukis.sha256"
mv "$WAY_RESULTS/ukis.sha256" "$out/ukis.sha256"
sync
echo "WAY-UKIS made in the guest: $count, ukify $(dpkg-query -W -f='${Version}' systemd-ukify)"
