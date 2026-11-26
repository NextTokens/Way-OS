#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY: the payload of tools/instance/debian/pin-update.sh, which adds the files
# new-snapshot (the time to move the pin to) and packages (names, maybe none) to a copy of this
# folder. In the instance:
#  1. the pinned snapshot, compared with its pins as in every run (sh .way-apt-snapshot.sh);
#     if that fails, nothing else is done: the old pins must hold for "old" to mean anything;
#  2. the installed set's versions under it (versions.sh: what the base disk has installed, and
#     the named packages with what they would pull in; the highest version the sources offer):
#     old-versions.txt;
#  3. the new time, fetched and checked as the step checks every snapshot, and compared with no
#     pin (.way-apt-snapshot.sh --unpinned, its record under new/ in the results), with
#     versions.sh as the command run under it: new-versions.txt; then the step withdraws every
#     package source and list.
# The step leaves the mark of an unpinned snapshot, and the host's check then fails the run, as
# it fails every run that used one; pin-update.sh reads the results all the same, checks the
# copies of the new indexes itself and writes the proposal for review. A package in one set only
# (a dependency that only one side's sources pull in) is shown as not in the set on the other.
set -eu
here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}
new=$(cat "$here/new-snapshot")
packages=$(cat "$here/packages")
results=${WAY_RESULTS:-/way/results}
sh "$here/.way-apt-snapshot.sh"
# shellcheck disable=SC2086  # package names, one word each
sh "$here/versions.sh" "$results/old-versions.txt" $packages
echo "WAY-PINUPDATE old set=$(wc -l < "$results/old-versions.txt")"
# shellcheck disable=SC2086  # package names, one word each
WAY_RESULTS=$results/new sh "$here/.way-apt-snapshot.sh" --unpinned "$new" sh "$here/versions.sh" "$results/new-versions.txt" $packages
echo "WAY-PINUPDATE new set=$(wc -l < "$results/new-versions.txt")"
echo "WAY-PINUPDATE done"
