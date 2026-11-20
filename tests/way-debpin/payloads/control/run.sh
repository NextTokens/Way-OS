#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-debpin/run.sh control-<name>): one negative control of the Debian base's
# package-source step. The step itself is run unchanged, from a copy of the payload disk's
# three files in which the record (.way-archive) is changed as the control says (the file
# "control" names it); each control must fail the run with a line that names the index:
#   other-snapshot   the indexes of another snapshot time served under these pins (the pins'
#                    time is moved with the request, their digests and imports are not)
#   other-key        the security archive's source answered with an index of the main archive,
#                    validly signed by the main archive's key
#   security-missing the security archive's index not fetched
#   no-match         a pin whose digest the fetched index does not have
#   malformed        a pin line that is not of the form
#   duplicate        an index pinned twice
set -eu
here=$(cd "$(dirname "$0")" && pwd)
control=$(cat "$here/control")
rm -rf /run/way-control
mkdir /run/way-control
cp "$here/.way-archive" "$here/.way-apt-snapshot.sh" "$here/.way-apt-keyring.py" /run/way-control/
. "$here/.way-archive"
pins=$WL_ARCHIVE_INDEX_PINS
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
*) echo "WAY-DEBPIN FAILED no control named $control"; exit 2 ;;
esac
for assignment in "$@"; do
    printf '%s="%s"\n' "${assignment%%=*}" "${assignment#*=}"
done >> /run/way-control/.way-archive
echo "WAY-DEBPIN control $control: the step, given:"
for assignment in "$@"; do
    printf '%s\n' "$assignment" | sed 's/^/WAY-DEBPIN   /'
done
sh /run/way-control/.way-apt-snapshot.sh
