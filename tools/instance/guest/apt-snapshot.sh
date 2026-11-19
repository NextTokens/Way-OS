#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. Make the archive snapshot of tools/instance/image.env the instance's only
# package source, and fetch its indexes. tools/instance/run-instance.sh puts this script
# on every payload disk as /way/payload/.way-apt-snapshot.sh, next to the values
# (.way-archive); a payload that installs packages runs it first:
#     sh /way/payload/.way-apt-snapshot.sh
# It prints "WAY-ARCHIVE snapshot=<id>" once apt has fetched and verified the snapshot's
# indexes, and "WAY-ARCHIVE FAILED ..." (exit 1) when the snapshot service could not be used.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] && grep -q 'way.payload' /proc/cmdline || {
    echo 'WAY-ARCHIVE FAILED refusing to change package sources outside an instance'; exit 2;
}
. "$here/.way-archive"
case "$WL_ARCHIVE_SNAPSHOT" in
[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
*) echo 'WAY-ARCHIVE FAILED no valid snapshot identifier'; exit 1 ;;
esac
case "$WL_ARCHIVE_URL" in
*[!a-zA-Z0-9:./_-]*|*..*) echo 'WAY-ARCHIVE FAILED invalid archive address'; exit 1 ;;
https://*) ;;
*) echo 'WAY-ARCHIVE FAILED the archive address is not https'; exit 1 ;;
esac
log=${WAY_RESULTS:-/run}/apt-snapshot.log
# Every other source goes: nothing the base disk configured may add versions.
find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1 ! -name ubuntu.sources -exec rm -f {} +
printf '# The package sources of this instance are in /etc/apt/sources.list.d/.\n' > /etc/apt/sources.list
{
    printf "# Builder guest: the distributor's archive as it was at %s.\n" "$WL_ARCHIVE_SNAPSHOT"
    printf 'Types: deb\nURIs: %s/%s/\n' "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SNAPSHOT"
    printf 'Suites: %s\nComponents: %s\n' "$WL_ARCHIVE_SUITES" "$WL_ARCHIVE_COMPONENTS"
    printf 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\nCheck-Valid-Until: no\n'
} > /etc/apt/sources.list.d/ubuntu.sources
# Phased updates are offered by a hash of the machine's identity: every package of the
# snapshot is taken instead, so the result does not depend on which disk ran the build.
printf '%s\n' 'APT::Get::Always-Include-Phased-Updates "true";' 'Acquire::Languages "none";' \
    'Acquire::Retries "3";' > /etc/apt/apt.conf.d/50way-snapshot
find /var/lib/apt/lists -mindepth 1 -maxdepth 1 -type f ! -name lock -delete
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
if ! apt-get update > "$log" 2>&1 || grep -Eq '^(W|E): ' "$log"; then
    tail -15 "$log"
    echo "WAY-ARCHIVE FAILED the snapshot $WL_ARCHIVE_SNAPSHOT could not be used (see $log)"
    exit 1
fi
echo "WAY-ARCHIVE snapshot=$WL_ARCHIVE_SNAPSHOT"
