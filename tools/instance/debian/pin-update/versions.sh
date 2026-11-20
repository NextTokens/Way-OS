#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, for tools/instance/debian/pin-update/run.sh: sh versions.sh <output> [package...]
# Writes "<package> <version>" lines, sorted, for the installed set under the package sources in
# place: what the disk has installed, and the named packages with what they would pull in under
# these sources. The version is the highest one the sources offer (the first of apt-cache
# policy's table, highest first, that an https source offers), "(none)" when they offer none;
# not APT's candidate, which stays the installed version when that is newer.
set -eu
output=$1
shift
{
    dpkg-query -W -f '${Package}\n'
    if [ $# -gt 0 ]; then
        apt-get -s install --no-install-recommends "$@" > /run/way-simulated 2>&1 ||
            echo "WAY-PINUPDATE note: the named packages cannot all be installed here: $(tail -n 1 /run/way-simulated)" >&2
        sed -n 's/^Inst \([^ ]*\) .*/\1/p' /run/way-simulated
    fi
} | LC_ALL=C sort -u > /run/way-set
xargs apt-cache policy < /run/way-set | awk '
    function flush() { if (name != "" && !done) print name, "(none)" }
    /^[^ ].*:$/ { flush(); name = substr($0, 1, length($0) - 1); done = 0; version = ""; next }
    /^ \*\*\* / || /^     [^ ]/ { version = $(NF - 1); next }
    /^        [0-9-]+ / { if (!done && version != "" && $2 ~ /^https:/) { print name, version; done = 1 } }
    END { flush() }' | LC_ALL=C sort > "$output"
