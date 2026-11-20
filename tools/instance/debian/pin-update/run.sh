#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY: the payload of tools/instance/debian/pin-update.sh, which adds the files
# new-snapshot (the time to move the pin to) and packages (names, maybe none) to a copy of this
# folder. In the instance:
#  1. the pinned snapshot, compared with its pins as in every run (sh .way-apt-snapshot.sh);
#     if that fails, nothing else is done: the old pins must hold for "old" to mean anything;
#  2. the candidate version of every package of the installed set: what the base disk has
#     installed, and the named packages with what they would pull in (old-versions.txt);
#  3. the new time, fetched and checked as the step checks every snapshot, and compared with no
#     pin (.way-apt-snapshot.sh --unpinned, its record under new/ in the results);
#  4. the same set's candidate versions there (new-versions.txt).
# The host's check then fails the run, as it fails every run that used an unpinned snapshot;
# pin-update.sh reads the results all the same and writes the proposal for review.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
new=$(cat "$here/new-snapshot")
packages=$(cat "$here/packages")
results=${WAY_RESULTS:-/way/results}
# versions <file>: "<package> <candidate version>" lines for the installed set, sorted.
versions() {
    {
        dpkg-query -W -f '${Package}\n'
        if [ -n "$packages" ]; then
            # shellcheck disable=SC2086  # package names, one word each
            apt-get -s install --no-install-recommends $packages > /run/way-simulated 2>&1 ||
                echo "WAY-PINUPDATE note: the named packages cannot all be installed here: $(tail -n 1 /run/way-simulated)" >&2
            sed -n 's/^Inst \([^ ]*\) .*/\1/p' /run/way-simulated
        fi
    } | LC_ALL=C sort -u > /run/way-set
    xargs apt-cache policy < /run/way-set |
        awk '/^[^ ].*:$/ { name = substr($0, 1, length($0) - 1) } /^  Candidate: / { print name, $2 }' | LC_ALL=C sort > "$1"
}
sh "$here/.way-apt-snapshot.sh"
versions "$results/old-versions.txt"
echo "WAY-PINUPDATE old set=$(wc -l < "$results/old-versions.txt")"
WAY_RESULTS=$results/new sh "$here/.way-apt-snapshot.sh" --unpinned "$new"
versions "$results/new-versions.txt"
echo "WAY-PINUPDATE new set=$(wc -l < "$results/new-versions.txt")"
echo "WAY-PINUPDATE done"
