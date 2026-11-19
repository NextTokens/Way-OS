#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The guard of guest/boot-purge.sh, apart so that it is tested on the host
# (tests/way-image/purge_plan_test.py). It reads apt-get's simulated purge and names every
# package the plan would remove that is not on the purge list, whichever way apt prints it:
#   - an action line "Remv <pkg> ..." or "Purg <pkg> ..." (any :arch suffix dropped);
#   - a name in the block under "The following packages will be REMOVED:" (a trailing *
#     marks a purge), up to the first line not indented;
#   - the summary "<n> to remove": the plan must name at least n distinct packages.
# It fails closed: a plan that removes something it cannot name, that installs, upgrades or
# configures anything (an action line of another kind, or a non-zero "upgraded" or "newly
# installed" count), or that has no summary line, is refused.
# Usage: sh purge-plan.sh <sorted purge list> <apt-get -s purge output>
# Exit: 0 the plan removes only listed packages; 1 it would do more (named on stdout); 2 the
# plan cannot be read.
set -u
list=${1:?purge list}
plan=${2:?plan}
[ -r "$list" ] && [ -r "$plan" ] || { echo "purge-plan: cannot read $list or $plan"; exit 2; }
LC_ALL=C awk -v listfile="$list" '
BEGIN {
    while ((getline line < listfile) > 0) if (line != "") listed[line] = 1
    close(listfile)
    status = 0; block = 0; summary = 0
}
function note(name) {
    sub(/\*$/, "", name); sub(/:[a-z0-9]+$/, "", name)
    if (name == "") return
    named[name] = 1
}
block && /^  / { n = split($0, words, /[ \t]+/); for (i = 1; i <= n; i++) note(words[i]); next }
{ block = 0 }
/^The following packages will be REMOVED:/ { block = 1; next }
/^(Remv|Purg) / { note($2); next }
/^(Inst|Conf) / {
    print "plan also does: " $1 " " $2; status = 1; next
}
/ upgraded, .* newly installed, .* to remove/ {
    summary = 1
    if ($1 + 0 != 0 || $3 + 0 != 0) { print "plan also installs or upgrades: " $0; status = 1 }
    for (i = 1; i < NF; i++) if ($(i + 1) == "to" && $(i + 2) == "remove") toremove = $i + 0
}
END {
    count = 0
    for (name in named) {
        count++
        if (!(name in listed)) { print "plan also removes: " name; status = 1 }
    }
    if (!summary) { print "plan has no summary line"; exit 2 }
    if (count < toremove) { print "plan removes " toremove " packages and names only " count; exit 2 }
    exit status
}' "$plan"
