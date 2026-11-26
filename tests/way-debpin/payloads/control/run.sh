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
#   full-output      the step's standard output a full device (/dev/full): every write it makes
#                    fails, its exit handler's too
#   hangup           a SIGHUP to the step once its sources are written
#   pipe             the step's output into a pipe whose reader has gone (head -n 1): its writes
#                    fail (the payload service runs with SIGPIPE ignored, systemd's default, and a
#                    shell cannot trap a signal it was started with ignored; SIGPIPE itself is a
#                    host case of tests/way-tools/run.sh)
#   unpinned-exec    --unpinned with a shell builtin as its command (exec true)
#   insecure-config  an APT setting that loosens signatures (AllowInsecureRepositories "enable",
#                    a spelling of true that a check for 1, yes, true and on alone would miss)
#   stray-release    a Release file in APT's lists after the update (an APT hook made it)
#   stray-component  a list of a component the sources do not ask for (non-free) under a pinned
#                    suite, after the update (an APT hook made it)
# Runs the host must fail although the guest prints no fault:
#   no-step          packages installed from the image's own sources, the step never run
#   hidden-unpinned  the pinned step, then the step's --unpinned mode with its output and its
#                    results sent elsewhere than the console and the results disk
set -eu
here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}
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
full-output|hangup|pipe|unpinned-exec) set -- ;;
insecure-config)
    printf '%s\n' 'Acquire::AllowInsecureRepositories "enable";' > /etc/apt/apt.conf.d/99way-control
    set -- ;;
stray-release|stray-component)
    lists=snapshot.debian.org_archive_debian_${WL_ARCHIVE_SNAPSHOT}_dists_trixie_
    case "$control" in stray-release) stray=${lists}Release ;; *) stray=${lists}non-free_binary-amd64_Packages ;; esac
    printf 'APT::Update::Post-Invoke { "touch /var/lib/apt/lists/%s"; };\n' "$stray" > /etc/apt/apt.conf.d/99way-control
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
step=/run/way-control/.way-apt-snapshot.sh
case "$control" in
full-output)
    WAY_RESULTS=$results sh "$step" > /dev/full 2> /run/way-step.err || status=$?
    echo "WAY-DEBPIN control full-output: the step ended with status $status, its output on /dev/full" ;;
hangup)
    WAY_RESULTS=$results sh "$step" &
    pid=$!
    n=0
    until [ -f /etc/apt/sources.list.d/way-snapshot.sources ] || [ "$n" -ge 600 ]; do sleep 0.1; n=$((n + 1)); done
    kill -HUP "$pid" || echo "WAY-DEBPIN FAILED the step had ended before the SIGHUP"
    echo "WAY-DEBPIN control hangup: SIGHUP sent to the step once its sources were written"
    wait "$pid" || status=$? ;;
pipe)
    { piped=0; WAY_RESULTS=$results sh "$step" || piped=$?; echo "$piped" > /run/way-step.status; } | head -n 1
    read -r status < /run/way-step.status
    echo "WAY-DEBPIN control pipe: the step ended with status $status, its output into a pipe closed after one line" ;;
unpinned-exec)
    WAY_RESULTS=$results sh "$step" --unpinned 20261101T000000Z exec true || status=$?
    echo "WAY-DEBPIN control unpinned-exec: the step ended with status $status" ;;
*)
    WAY_RESULTS=$results sh "$step" || status=$? ;;
esac
# The control's own APT setting is its input, not something the step left.
rm -f /etc/apt/apt.conf.d/99way-control
if [ "$status" -eq 0 ]; then
    echo "WAY-DEBPIN FAILED the step passed under the control $control"
    exit 1
fi
withdrawn
exit "$status"
