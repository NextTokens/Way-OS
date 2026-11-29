#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# CONTAINER ONLY: the hosted CI's Debian 13 container (.github/workflows/host.yml, decision 23).
# Refuses to do anything anywhere else: it changes package sources and makes an account, which
# no development machine may have done to it (CLAUDE.md, rule 1).
#
#   sh tools/ci/container.sh setup
#     As root, once, first in a job: makes Debian's archives, as the snapshot service holds them
#     at the imports tools/instance/debian/archive-pins names, the container's only package
#     sources; accepts the indexes only when each signed index (InRelease) APT fetched is the
#     pinned file (its SHA-256 and import) and every pinned one was fetched; installs, without
#     recommends, the packages of tools/debvm/packages.list (the clean Debian 13 VM's list:
#     what the default path calls outside the tool root) and of tools/ci/packages.list (what a
#     hosted job needs beyond it), and fails unless each listed package comes from the snapshot;
#     records every installed package and version; makes the ordinary account the checks run
#     as, `wl` and eight hexadecimal digits of the kernel's random source (as
#     tools/debvm/provision.sh does, for the same reason: the export's verifier and the publish
#     check search what is published for the account they run as), in the group of /dev/kvm
#     when the job passes one in. Nothing else is fetched here: the compilers are the tool
#     root's (tools/fetch-toolroot.py, decision 22), fetched by the job as that account.
#   sh tools/ci/container.sh own <folder>
#     As root: gives <folder> (the job's checkout) to that account.
#   sh tools/ci/container.sh run <command>...
#     As root: runs <command> as that account (runuser), with the job's environment and the
#     system's PATH.
#
# Prints WAY-CI lines; any fault prints "WAY-CI FAILED <reason>" and exits 1; outside the
# container, "WAY-CI REFUSED ..." and exit 2, with nothing changed.
set -eu
script_dir=$(dirname -- "$0" && echo .) || exit 1
script_dir=${script_dir%?}; script_dir=${script_dir%?}
WL=$(CDPATH= cd -- "$script_dir/../.." && pwd && echo .) || exit 1
WL=${WL%?}; WL=${WL%?}
say() { echo "WAY-CI $*"; }
die() { echo "WAY-CI FAILED $*"; exit 1; }
refuse() { echo "WAY-CI REFUSED $*"; exit 2; }
STATE=/etc/way-ci

# in_container: the job's container and nothing else. GitHub's runner starts it with
# WL_CI_CONTAINER=1 from the workflow, GITHUB_ACTIONS=true, as root, from a Docker image
# (/.dockerenv), and the image is Debian 13.
in_container() {
    [ "${WL_CI_CONTAINER:-}" = 1 ] || refuse "not in the hosted CI container (WL_CI_CONTAINER is not 1)"
    [ "${GITHUB_ACTIONS:-}" = true ] || refuse "not in the hosted CI container (GITHUB_ACTIONS is not true)"
    [ "$(id -u)" = 0 ] || refuse "not root in the hosted CI container"
    [ -f /.dockerenv ] || refuse "not in a container (/.dockerenv is missing)"
    [ -r /etc/os-release ] || refuse "no /etc/os-release"
    os_id=$(. /etc/os-release && printf '%s' "${ID:-}")
    os_version=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
    [ "$os_id" = debian ] && [ "$os_version" = 13 ] || refuse "the container is $os_id $os_version, not Debian 13"
}

account() {
    [ -f "$STATE/account" ] || die "no account yet (run setup first)"
    name=$(cat "$STATE/account")
    case "$name" in
    wl[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) printf '%s\n' "$name" ;;
    *) die "the recorded account $name is not of the form wl<8 hex>" ;;
    esac
}

# list_names <file>: the first word of each line that is not a comment or empty.
list_names() {
    awk '!/^[[:space:]]*(#|$)/ { print $1 }' "$1"
}

setup() {
    DEBIAN_FRONTEND=noninteractive
    export DEBIAN_FRONTEND
    pins=$WL/tools/instance/debian/archive-pins
    env_file=$WL/tools/instance/debian/image.env
    [ -f "$pins" ] || die "no pin file $pins"
    [ -f "$env_file" ] || die "no $env_file"
    # shellcheck disable=SC1090
    . "$env_file"
    [ ! -e "$STATE" ] || die "setup ran already in this container"
    for url in "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SECURITY_URL"; do
        case "$url" in
        *[!a-zA-Z0-9:./_-]*|*..*|*/) die "invalid archive address $url" ;;
        https://*) ;;
        *) die "the archive address $url is not https" ;;
        esac
    done
    # The image's own keyring of Debian's archive keys. The pinned digest of every signed index
    # is what ties the sources to the snapshot; APT's signature check comes on top.
    keyring=""
    for candidate in /usr/share/keyrings/debian-archive-keyring.pgp /usr/share/keyrings/debian-archive-keyring.gpg; do
        if [ -f "$candidate" ]; then keyring=$candidate; break; fi
    done
    [ -n "$keyring" ] || die "the image carries no Debian archive keyring"

    # 1. The pins: "snapshot <time>" once, then "index <archive>/<suite> <import> <sha256>".
    work=$(mktemp -d) || die "no work folder"
    : > "$work/indexes"
    snapshots=0
    while read -r kind a b c rest; do
        case "$kind" in
        ''|'#'*) continue ;;
        snapshot)
            case "$a" in
            [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
            *) die "pin line: invalid snapshot time $a" ;;
            esac
            [ -z "$b" ] || die "pin line: snapshot $a has more words"
            snapshots=$((snapshots + 1)) ;;
        index)
            [ -z "$rest" ] || die "pin line: index $a has more words"
            case "$a" in
            debian/*) base=$WL_ARCHIVE_URL ;;
            debian-security/*) base=$WL_ARCHIVE_SECURITY_URL ;;
            *) die "pin line: index of an unknown archive $a" ;;
            esac
            archive=${a%%/*}; suite=${a#*/}
            [ "${base##*/}" = "$archive" ] || die "pin line: archive $archive is not the last part of $base"
            case "$suite" in *[!a-z0-9-]*|'') die "pin line: invalid suite $suite" ;; esac
            case "$b" in
            [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
            *) die "pin line: invalid import $b for $a" ;;
            esac
            case "$c" in
            *[!0-9a-f]*) die "pin line: invalid SHA-256 for $a" ;;
            esac
            [ ${#c} -eq 64 ] || die "pin line: invalid SHA-256 for $a"
            ! grep -q "^$a " "$work/indexes" || die "pin line: index $a twice"
            # The file APT keeps it in: the address without its scheme, / as _.
            file=$(printf '%s/%s/dists/%s/InRelease' "${base#https://}" "$b" "$suite" | tr / _)
            printf '%s %s %s %s %s %s\n' "$a" "$base" "$b" "$suite" "$c" "$file" >> "$work/indexes" ;;
        *) die "pin line: unknown kind $kind" ;;
        esac
    done < "$pins"
    [ "$snapshots" -eq 1 ] || die "the pin file names $snapshots snapshot times, not one"
    [ -s "$work/indexes" ] || die "the pin file names no index"

    # 2. The sources: those imports only, `main` only, under the image's keyring.
    find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    printf '# The package sources of this container are in /etc/apt/sources.list.d/.\n' > /etc/apt/sources.list
    while read -r index base import suite sha file; do
        printf 'Types: deb\nURIs: %s/%s/\nSuites: %s\nComponents: %s\nSigned-By: %s\nCheck-Valid-Until: no\n\n' \
            "$base" "$import" "$suite" "$WL_ARCHIVE_COMPONENTS" "$keyring"
    done < "$work/indexes" > /etc/apt/sources.list.d/way-snapshot.sources
    printf '%s\n' 'Acquire::Languages "none";' 'Acquire::Retries "3";' > /etc/apt/apt.conf.d/50way-snapshot
    find /var/lib/apt/lists -mindepth 1 -maxdepth 1 ! -name lock ! -name partial -exec rm -rf {} +
    rm -f /var/cache/apt/*.bin

    # 3. The indexes, through APT; any warning or error fails.
    if ! apt-get update > "$work/update.log" 2>&1 || grep -Eq '^(W|E|Err):' "$work/update.log"; then
        tail -n 25 "$work/update.log"
        die "apt-get update"
    fi

    # 4. Each signed index APT keeps is a pinned one, with its pinned SHA-256; each pinned one is there.
    while read -r index base import suite sha file; do
        [ -f "/var/lib/apt/lists/$file" ] || die "the pinned index $index ($import) was not fetched"
        have=$(sha256sum "/var/lib/apt/lists/$file" | cut -d' ' -f1)
        [ "$have" = "$sha" ] || die "the index $index ($import) is not the pinned one: have $have, pinned $sha"
        say "index $index import=$import sha256=$have"
    done < "$work/indexes"
    for list in /var/lib/apt/lists/*Release*; do
        [ -e "$list" ] || continue
        awk -v f="${list##*/}" '$6 == f { found = 1 } END { exit !found }' "$work/indexes" ||
            die "APT keeps a signed index no pin names: ${list##*/}"
    done

    # 5. The packages, in one transaction, without recommends.
    packages=$( { list_names "$WL/tools/debvm/packages.list"; list_names "$WL/tools/ci/packages.list"; } | LC_ALL=C sort -u)
    [ -n "$packages" ] || die "empty package list"
    for p in $packages; do
        case "$p" in *[!a-z0-9+.-]*) die "invalid package name $p" ;; esac
    done
    start=$(date +%s)
    # One package name a word.
    # shellcheck disable=SC2086
    if ! apt-get install -y --no-install-recommends $packages > "$work/install.log" 2>&1; then
        tail -n 25 "$work/install.log"
        die "apt-get install"
    fi
    say "install seconds=$(( $(date +%s) - start ))"
    grep -E '^Need to get|^After this operation|newly installed' "$work/install.log" | sed 's/^/WAY-CI apt: /' || true
    apt-get clean
    mkdir -p "$STATE"
    # shellcheck disable=SC2086
    apt-cache policy $packages > "$STATE/policy.txt" 2>&1
    if grep -E '^ +[0-9]+ https?://' "$STATE/policy.txt" | grep -v ' https://snapshot\.debian\.org/' > "$work/foreign"; then
        cat "$work/foreign"
        die "a listed package has a source outside the snapshot"
    fi
    for p in $packages; do
        v=$(dpkg-query -W -f '${Version}' "$p" 2>/dev/null) || die "the listed package $p is not installed"
        say "package $p $v"
    done
    dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\n' | LC_ALL=C sort > "$STATE/packages.tsv"
    say "system debian_version=$(cat /etc/debian_version) packages=$(wc -l < "$STATE/packages.tsv") $(python3 --version 2>&1)"

    # 6. The account, and /dev/kvm's group when the job passes the device in.
    name=wl$(od -A n -N 4 -t x1 /dev/urandom | tr -d ' \n')
    case "$name" in
    wl[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) die "no name for the account" ;;
    esac
    ! getent passwd "$name" > /dev/null || die "the account $name exists already"
    useradd --create-home --user-group "$name" || die "useradd $name"
    if [ -c /dev/kvm ]; then
        gid=$(stat -c %g /dev/kvm)
        group=$(getent group "$gid" | cut -d: -f1)
        if [ -z "$group" ]; then
            group=kvm
            ! getent group kvm > /dev/null || group=wlkvm
            groupadd -g "$gid" "$group" || die "groupadd $group"
        fi
        usermod -a -G "$group" "$name" || die "usermod $name"
        runuser -u "$name" -- test -w /dev/kvm || die "/dev/kvm is not writable by the group $group ($(stat -c '%A %g' /dev/kvm))"
        say "kvm group=$group"
    fi
    printf '%s\n' "$name" > "$STATE/account"
    say "account uid=$(id -u "$name") groups=$(id -nG "$name" | tr ' ' ,)"
    rm -rf "$work"
    say "READY"
}

[ $# -ge 1 ] || refuse "usage: container.sh setup | own <folder> | run <command>..."
in_container
case "$1" in
setup)
    [ $# -eq 1 ] || die "usage: container.sh setup"
    setup ;;
own)
    [ $# -eq 2 ] && [ -d "$2" ] || die "usage: container.sh own <folder>"
    name=$(account)
    chown -R "$name:$name" "$2" || die "chown $2"
    say "owned $2" ;;
run)
    shift
    [ $# -ge 1 ] || die "usage: container.sh run <command>..."
    name=$(account)
    # runuser sets HOME, SHELL, USER and LOGNAME for the account and keeps the job's other
    # variables; PATH is the system's (the checks add the tool root's themselves, env.sh).
    exec runuser -u "$name" -- env PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin "$@" ;;
*) refuse "usage: container.sh setup | own <folder> | run <command>..." ;;
esac
