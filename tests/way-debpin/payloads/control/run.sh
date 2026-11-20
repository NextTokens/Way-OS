#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-debpin/run.sh control <name>): one negative control of the Debian base's
# package-source step (the file "control" names it).
#
# The step's own faults: the step itself is run unchanged, from a copy of the payload disk's
# three files in which the record (.way-archive) is changed as the control says; each must fail
# with a line that names the index. After the failure the payload checks that nothing can be
# installed: no package source or list is left, and "apt-get update" followed by an install of
# a package the disk does not have fails ("WAY-DEBPIN withdrawn: ..."; "WAY-DEBPIN FAILED ..."
# when anything is left or the install works).
#   other-snapshot   the indexes of another snapshot time served under these pins (the pins'
#                    time is moved with the request, their digests and imports are not)
#   other-key        the security archive's source answered with an index of the main archive,
#                    validly signed by the main archive's key
#   security-missing the security archive's index not fetched (simulated: the record does not
#                    ask for it; the service cannot be made to withhold it)
#   no-match         a pin whose digest the fetched index does not have
#   malformed        a pin line that is not of the form (fails before any network use)
#   duplicate        an index pinned twice (fails before any network use)
#   abort            the step stopped under set -e: its results go to a file system too small
#                    for the first index's copy, so the copy fails
# Runs the host must fail although the guest prints no fault:
#   no-step          packages installed from the image's own sources, the step never run
#   hidden-unpinned  the pinned step, then the step's --unpinned mode with its output and its
#                    results sent elsewhere than the console and the results disk
set -eu
here=$(cd "$(dirname "$0")" && pwd)
control=$(cat "$here/control")
package=sl
# withdrawn: nothing to install from is left once the step has failed.
withdrawn() {
    left=$(find /etc/apt/sources.list.d -mindepth 1 | head -n 3 | tr '\n' ' ')
    left="$left$(grep -v -e '^#' -e '^[[:space:]]*$' /etc/apt/sources.list 2>/dev/null | head -n 1)"
    lists=$(find /var/lib/apt/lists -mindepth 1 ! -name lock ! -name partial | head -n 3 | tr '\n' ' ')
    debs=$(find /var/cache/apt/archives -name '*.deb' | head -n 3 | tr '\n' ' ')
    [ -z "$left" ] || echo "WAY-DEBPIN FAILED package sources left after the step failed: $left"
    [ -z "$lists" ] || echo "WAY-DEBPIN FAILED lists left after the step failed: $lists"
    [ -z "$debs" ] || echo "WAY-DEBPIN FAILED downloaded packages left after the step failed: $debs"
    if dpkg -s "$package" > /dev/null 2>&1; then
        echo "WAY-DEBPIN FAILED $package is installed already: the install proves nothing"
    elif apt-get update > /run/way-update.log 2>&1 &&
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$package" > /run/way-install.log 2>&1; then
        echo "WAY-DEBPIN FAILED $package installed after the step failed"
    else
        echo "WAY-DEBPIN withdrawn: no source, list or package left; apt-get update, then an install of $package: $(grep -h '^E:' /run/way-update.log /run/way-install.log | head -n 1)"
    fi
}
case "$control" in
no-step)
    apt-get update > /run/way-update.log 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$package" > /run/way-install.log 2>&1
    echo "WAY-DEBPIN control no-step: $package $(dpkg-query -W -f '${Version}' "$package") installed from the image's own sources, the step never run"
    exit 0 ;;
hidden-unpinned)
    sh "$here/.way-apt-snapshot.sh"
    mkdir -p /run/way-hidden
    # The command run under the unpinned sources: none is needed here (a step without that
    # argument, before it existed, takes the time alone).
    if grep -q -e '--unpinned <time> <command>' "$here/.way-apt-snapshot.sh"; then set -- true; else set --; fi
    WAY_RESULTS=/run/way-hidden sh "$here/.way-apt-snapshot.sh" --unpinned 20261101T000000Z "$@" > /run/way-hidden/out.log 2>&1
    echo "WAY-DEBPIN control hidden-unpinned: the unpinned step ran, its output and record kept off the console and the results disk"
    exit 0 ;;
esac
rm -rf /run/way-control
mkdir /run/way-control
cp "$here/.way-archive" "$here/.way-apt-snapshot.sh" "$here/.way-apt-keyring.py" /run/way-control/
. "$here/.way-archive"
pins=$WL_ARCHIVE_INDEX_PINS
results=${WAY_RESULTS:-/way/results}
case "$control" in
other-snapshot)
    other=20261101T000000Z
    set -- "WL_ARCHIVE_SNAPSHOT=$other" "WL_ARCHIVE_INDEX_PINS=$(printf '%s\n' "$pins" | sed "s/^snapshot .*/snapshot $other/")" ;;
other-key)
    set -- "WL_ARCHIVE_SUITES=trixie" "WL_ARCHIVE_SECURITY_URL=$WL_ARCHIVE_URL" "WL_ARCHIVE_SECURITY_SUITES=trixie-updates" ;;
security-missing)
    set -- "WL_ARCHIVE_SECURITY_SUITES=" ;;
no-match)
    set -- "WL_ARCHIVE_INDEX_PINS=$(printf '%s\n' "$pins" | sed 's|^\(index debian/trixie [^ ]* \).|\1f|')" ;;
malformed)
    set -- "WL_ARCHIVE_INDEX_PINS=$(printf '%s\n' "$pins" | sed 's|^index debian/trixie-updates [^ ]* |index debian/trixie-updates |')" ;;
duplicate)
    set -- "WL_ARCHIVE_INDEX_PINS=$(printf '%s\n%s\n' "$pins" "$(printf '%s\n' "$pins" | grep '^index debian/trixie ')")" ;;
abort)
    mkdir -p /run/way-small
    mount -t tmpfs -o size=96k way-small /run/way-small
    results=/run/way-small
    set -- ;;
*) echo "WAY-DEBPIN FAILED no control named $control"; exit 2 ;;
esac
for assignment in "$@"; do
    printf '%s="%s"\n' "${assignment%%=*}" "${assignment#*=}"
done >> /run/way-control/.way-archive
echo "WAY-DEBPIN control $control: the step, given:"
for assignment in "$@"; do
    printf '%s\n' "$assignment" | sed 's/^/WAY-DEBPIN   /'
done
status=0
WAY_RESULTS=$results sh /run/way-control/.way-apt-snapshot.sh || status=$?
if [ "$status" -eq 0 ]; then
    echo "WAY-DEBPIN FAILED the step passed under the control $control"
    exit 1
fi
withdrawn
exit "$status"
