#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, for tools/instance/debian/pin-update/run.sh: sh versions.sh <output> [package...]
# Writes "<package> <version>" lines, sorted, for the installed set under the package sources in
# place: what the disk has installed, and the named packages with what they would pull in under
# these sources. The version is the highest one the sources offer (the first of apt-cache
# policy's table, highest first, that an https source offers), "(none)" when they offer none;
# not APT's candidate, which stays the installed version when that is newer.
# It installs nothing (apt-get -s) and runs only under the sources of the package-source step,
# .way-apt-snapshot.sh (after it, or as the command of its --unpinned mode): it refuses to run
# when any other source is there.
set -eu
output=$1
shift
others=$(find /etc/apt/sources.list.d -mindepth 1 ! -name way-snapshot.sources | head -n 3)
if [ ! -f /etc/apt/sources.list.d/way-snapshot.sources ] || [ -n "$others" ] ||
    grep -q -v -e '^#' -e '^[[:space:]]*$' /etc/apt/sources.list 2>/dev/null; then
    echo "WAY-PINUPDATE FAILED versions.sh runs only under the sources of .way-apt-snapshot.sh"
    exit 1
fi
{
    dpkg-query -W -f '${Package}\n'
    if [ $# -gt 0 ]; then
        apt-get -s install --no-install-recommends -- "$@" > /run/way-simulated 2>&1 ||
            echo "WAY-PINUPDATE note: the named packages cannot all be installed here: $(tail -n 1 /run/way-simulated)" >&2
        sed -n 's/^Inst \([^ ]*\) .*/\1/p' /run/way-simulated
    fi
} | LC_ALL=C sort -u > /run/way-set
xargs apt-cache policy -- < /run/way-set | awk '
    function flush() { if (name != "" && !done) print name, "(none)" }
    /^[^ ].*:$/ { flush(); name = substr($0, 1, length($0) - 1); done = 0; version = ""; next }
    /^ \*\*\* / || /^     [^ ]/ { version = $(NF - 1); next }
    /^        [0-9-]+ / { if (!done && version != "" && $2 ~ /^https:/) { print name, version; done = 1 } }
    END { flush() }' | LC_ALL=C sort > "$output"
