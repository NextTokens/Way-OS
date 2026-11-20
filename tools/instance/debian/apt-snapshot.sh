#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base. Make Debian's two archives, as the snapshot service holds them
# at the moment named in tools/instance/debian/image.env, the instance's only package sources,
# each accepted only when signed by its own key, and fetch their indexes.
# tools/instance/run-instance.sh puts this script on every payload disk of the base as
# /way/payload/.way-apt-snapshot.sh, next to the values (.way-archive) and the keyring tool
# (.way-apt-keyring.py); a payload that installs packages runs it first:
#     sh /way/payload/.way-apt-snapshot.sh
# It prints "WAY-ARCHIVE index <file> sha256=<hash> date=<its Date field> signer=<key>" for each
# signed index APT accepted, after checking once more with sqv that the archive's own key signed
# it (and writes them to archive-indexes.txt in the results), then
# "WAY-ARCHIVE snapshot=<id>"; "WAY-ARCHIVE FAILED ..." (exit 1) when an archive could not be
# used. The seam for the full pin: when WL_ARCHIVE_INDEX_PINS is set ("<file>=<sha256>" words),
# the accepted indexes must be exactly those pairs (check_pins).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
failed() { echo "WAY-ARCHIVE FAILED $*"; exit 1; }
# check_pins <accepted> <scratch folder>: every word of WL_ARCHIVE_INDEX_PINS is
# <index file>=<64 lowercase hex digits>, no index is pinned twice, and the accepted indexes
# ("<file> <sha256> ..." lines) are exactly the pinned pairs, compared as text, not as patterns.
check_pins() {
    : > "$2/way-pins.txt"
    for pin in $WL_ARCHIVE_INDEX_PINS; do
        file=${pin%%=*} sum=${pin#*=}
        case "$file" in
        ""|*[!A-Za-z0-9._-]*) failed "the index pin $pin does not name an index file" ;;
        esac
        case "$sum" in
        *[!0-9a-f]*|"") failed "the index pin $pin is not <file>=<sha256>" ;;
        esac
        [ ${#sum} -eq 64 ] || failed "the index pin $pin is not <file>=<sha256>"
        printf '%s %s\n' "$file" "$sum" >> "$2/way-pins.txt"
    done
    [ -z "$(cut -d' ' -f1 "$2/way-pins.txt" | sort | uniq -d)" ] || failed "an index is pinned more than once"
    sort "$2/way-pins.txt" > "$2/way-pins.sorted"
    cut -d' ' -f1,2 "$1" | sort > "$2/way-accepted.sorted"
    cmp -s "$2/way-pins.sorted" "$2/way-accepted.sorted" ||
        failed "the accepted indexes are not exactly the pinned ones: $(diff "$2/way-pins.sorted" "$2/way-accepted.sorted" | grep '^[<>]' | tr '\n' ' ')"
}
# On the host, for its cases (tests/way-tools/run.sh), the comparison alone; it changes nothing.
if [ "${1:-}" = --check-pins ]; then
    check_pins "$2" "$3"
    echo "WAY-ARCHIVE pins match"
    exit 0
fi
[ "$(id -u)" = 0 ] && grep -q 'way.payload' /proc/cmdline || {
    echo 'WAY-ARCHIVE FAILED refusing to change package sources outside an instance'; exit 2;
}
. "$here/.way-archive"
case "$WL_ARCHIVE_SNAPSHOT" in
[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
*) failed 'no valid snapshot identifier' ;;
esac
for url in "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SECURITY_URL"; do
    case "$url" in
    *[!a-zA-Z0-9:./_-]*|*..*) failed "invalid archive address $url" ;;
    https://*) ;;
    *) failed "the archive address $url is not https" ;;
    esac
done
for key in "$WL_ARCHIVE_KEY" "$WL_ARCHIVE_SECURITY_KEY"; do
    case "$key" in
    *[!0-9A-F]*|"") failed "invalid key fingerprint $key" ;;
    esac
    [ ${#key} -eq 40 ] || [ ${#key} -eq 64 ] || failed "invalid key fingerprint $key"
done
out=${WAY_RESULTS:-/run}
log=$out/apt-snapshot.log
# One keyring per archive, holding its one key, cut out of the keyrings the image carries.
mkdir -p /etc/apt/keyrings
python3 -I "$here/.way-apt-keyring.py" "$WL_ARCHIVE_KEY" /etc/apt/keyrings/way-archive.pgp \
    /usr/share/keyrings/debian-archive-keyring.pgp /usr/share/keyrings/debian-archive-keyring.gpg \
    /etc/apt/trusted.gpg.d/* > "$out/archive-keys.txt" 2>&1 || failed "no keyring of the image holds the archive key $WL_ARCHIVE_KEY"
python3 -I "$here/.way-apt-keyring.py" "$WL_ARCHIVE_SECURITY_KEY" /etc/apt/keyrings/way-security.pgp \
    /usr/share/keyrings/debian-archive-keyring.pgp /usr/share/keyrings/debian-archive-keyring.gpg \
    /etc/apt/trusted.gpg.d/* >> "$out/archive-keys.txt" 2>&1 || failed "no keyring of the image holds the security key $WL_ARCHIVE_SECURITY_KEY"
# Every other source goes: nothing the base disk configured may add versions.
find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1 -exec rm -f {} +
printf '# The package sources of this instance are in /etc/apt/sources.list.d/.\n' > /etc/apt/sources.list
{
    printf "# Debian's archives as they were at %s, each under its own key.\n" "$WL_ARCHIVE_SNAPSHOT"
    printf 'Types: deb\nURIs: %s/%s/\n' "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SNAPSHOT"
    printf 'Suites: %s\nComponents: %s\n' "$WL_ARCHIVE_SUITES" "$WL_ARCHIVE_COMPONENTS"
    printf 'Signed-By: /etc/apt/keyrings/way-archive.pgp\nCheck-Valid-Until: no\n\n'
    printf 'Types: deb\nURIs: %s/%s/\n' "$WL_ARCHIVE_SECURITY_URL" "$WL_ARCHIVE_SNAPSHOT"
    printf 'Suites: %s\nComponents: %s\n' "$WL_ARCHIVE_SECURITY_SUITES" "$WL_ARCHIVE_COMPONENTS"
    printf 'Signed-By: /etc/apt/keyrings/way-security.pgp\nCheck-Valid-Until: no\n'
} > /etc/apt/sources.list.d/way-snapshot.sources
printf '%s\n' 'Acquire::Languages "none";' 'Acquire::Retries "3";' > /etc/apt/apt.conf.d/50way-snapshot
find /var/lib/apt/lists -mindepth 1 -maxdepth 1 -type f ! -name lock -delete
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
started=$(date +%s)
if ! apt-get update > "$log" 2>&1 || grep -Eq '^(W|E): ' "$log"; then
    tail -15 "$log"
    failed "the snapshot $WL_ARCHIVE_SNAPSHOT could not be used (see $log)"
fi
echo "WAY-ARCHIVE update seconds=$(( $(date +%s) - started ))"
# What APT accepted: one signed index per suite. Each must be there, or a suite went missing.
: > "$out/archive-indexes.txt"
count=0
for index in /var/lib/apt/lists/*_InRelease; do
    [ -f "$index" ] || continue
    name=$(basename "$index")
    sum=$(sha256sum "$index" | cut -d' ' -f1)
    case "$name" in
    *_debian-security_*) keyring=/etc/apt/keyrings/way-security.pgp key=$WL_ARCHIVE_SECURITY_KEY ;;
    *) keyring=/etc/apt/keyrings/way-archive.pgp key=$WL_ARCHIVE_KEY ;;
    esac
    # sqv writes the signed text out and will not overwrite a file.
    rm -f /run/way-index.txt
    signer=$(sqv --keyring="$keyring" --output=/run/way-index.txt --cleartext "$index" 2>> "$log") || {
        tail -5 "$log"
        failed "$name does not verify against its archive's key alone"
    }
    printf '%s\n' "$signer" | grep -qx "$key" || failed "$name is signed by $signer, not $key"
    # The Date field of the text the signature covers (sqv's output), not of the file as fetched.
    date=$(sed -n 's/^Date: //p' /run/way-index.txt | head -n 1 | tr ' ' '_')
    echo "WAY-ARCHIVE index $name sha256=$sum date=$date signer=$key"
    printf '%s %s %s %s\n' "$name" "$sum" "$date" "$key" >> "$out/archive-indexes.txt"
    count=$((count + 1))
done
want=$(echo $WL_ARCHIVE_SUITES $WL_ARCHIVE_SECURITY_SUITES | wc -w)
[ "$count" -eq "$want" ] || failed "$count signed indexes for $want suites"
[ -z "${WL_ARCHIVE_INDEX_PINS:-}" ] || check_pins "$out/archive-indexes.txt" /run
echo "WAY-ARCHIVE snapshot=$WL_ARCHIVE_SNAPSHOT"
