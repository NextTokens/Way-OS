#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base. Make Debian's two archives, as the snapshot service holds them
# at the moment the pin file names (tools/instance/debian/archive-pins), the instance's only
# package sources, each accepted only when signed by its own key, and accept their indexes only
# when they are the pinned ones. tools/instance/run-instance.sh puts this script on every payload
# disk of the base as /way/payload/.way-apt-snapshot.sh, next to the values (.way-archive: the
# WL_ARCHIVE_* of tools/instance/debian/image.env, and WL_ARCHIVE_SNAPSHOT and
# WL_ARCHIVE_INDEX_PINS from the pin file) and the keyring tool (.way-apt-keyring.py); a payload
# that installs packages runs it first:
#     sh /way/payload/.way-apt-snapshot.sh
# In order, failing closed at each step ("WAY-ARCHIVE FAILED ...", exit 1):
#  1. the pins: every line "snapshot <time>" (once, the time asked for) or
#     "index <archive>/<suite> <import> <sha256>", at least one index, no index twice; a fault
#     names the line;
#  2. the sources: each archive with a keyring of its one key (keyring.py), `main` only; APT
#     reads its sources and keeps its lists and caches in the usual places only, and no setting
#     that would accept an unsigned or weakly signed archive is anything but plainly false;
#  3. apt-get update; an index APT refused is named with APT's own line;
#  4. every index that the sources ask for is there and no other, sqv finds it signed by its own
#     archive's key, and every list APT keeps is a regular file of one of them and of a component
#     the sources ask for (no Release, Release.gpg, folder, link or any other file);
#  5. the import the service resolved the time to, for each archive (the service answers a
#     dated folder with a redirect to the import), and for each index that the service, asked
#     for that import, names the very bytes APT accepted (its redirect carries their SHA-1);
#  6. each index against its pin: the same SHA-256 and import, every pinned index fetched,
#     every fetched index pinned; each fault names the index.
# It prints "WAY-ARCHIVE index <archive>/<suite> import=<import> sha256=<hash> date=<Date of the
# signed text> signer=<key>" for each index, writes the same to archive-indexes.txt in the
# results with a copy of each index under archive-indexes/ (the host compares both with the
# pins again: tools/instance/debian/check-run.sh), then "WAY-ARCHIVE pin snapshot=<time>
# age-days=<days>" and "WAY-ARCHIVE snapshot=<time>".
#
# Every exit in an instance that is not the end of a completed pinned run (a fault, a step that
# stopped under set -e, a usage fault, the end of --unpinned, a HUP, INT, QUIT, PIPE or TERM)
# withdraws every package source (all of /etc/apt/sources.list.d and sources.list, the image's
# own too, and those of any other place APT is configured to read), every list APT fetched
# (partial ones too), APT's caches and the downloaded packages, and then says so ("WAY-ARCHIVE
# withdrawn ..."): after it, no package can be installed until the step has run again and passed.
# The withdrawal comes first in the exit's handler and depends on no write succeeding (a full or
# closed output). What no handler can catch: the step killed outright (SIGKILL), or the machine
# stopped, in the middle; the payload that runs the step is the one that could do that.
#
#     sh .way-apt-snapshot.sh --unpinned <time> <command>...
#   For tools/instance/debian/pin-update.sh only: steps 2 to 5 for another time, no pin compared;
#   the command runs with those sources, as a program of its own (not in this shell, so no
#   builtin of it can undo the handler), then everything is withdrawn. It leaves the mark of an
#   unpinned snapshot where the host always looks: the line "WAY-ARCHIVE unpinned
#   snapshot=<time>" on its output and as a record of the kernel log (written to /dev/kmsg, which
#   the hand-over passes on whole), and the file .way-archive-unpinned on the results disk
#   (/way/results, whatever WAY_RESULTS says). The host fails every run with any of them: a run
#   that used an unpinned snapshot never passes.
#     sh .way-apt-snapshot.sh --recheck <step>
#   In an instance, after a pinned run and immediately before a package transaction of <step> (a
#   word): step 1, then the lists in use, with nothing fetched: the list folder holds what step 4
#   allows, every pinned index's list is there with its pinned SHA-256, and every other list is
#   the file that its pinned index names (its SHA-256 in that index's signed text, of the file
#   or, kept compressed, of its text); APT's caches are dropped, to be made again from those
#   lists. It prints "WAY-ARCHIVE recheck <step>: <n> indexes as pinned, <m> lists as they name
#   them: <archive>/<suite>=<sha256> ..." (the host compares those digests with the record:
#   tools/instance/debian/check-run.sh). A fault withdraws everything, as above. A pinned list
#   that is gone is a fault: no step of a build fetches the indexes again after the proof.
#     sh apt-snapshot.sh --check-pins <pin file> <record> <scratch folder>
#   On the host: steps 1 and 6 alone, on a pin file and a record (archive-indexes.txt); it
#   changes nothing.
set -eu
script_dir=$(dirname -- "$0" && echo .) || exit 1
script_dir=${script_dir%?}; script_dir=${script_dir%?}
here=$(CDPATH= cd -- "$script_dir" && pwd && echo .) || exit 1
here=${here%?}; here=${here%?}
faults=0
completed=""
reported=""
# clear_lists: every list APT keeps, partial ones too (not its lock and the folder partial/).
clear_lists() {
    find /var/lib/apt/lists -mindepth 1 -maxdepth 1 ! -name lock ! -name partial -exec rm -rf {} + 2>/dev/null || true
    find /var/lib/apt/lists/partial -mindepth 1 -exec rm -rf {} + 2>/dev/null || true
}
# apt_dirs: the places APT is configured to read its sources from and keep its lists and caches
# in (way_parts, way_list, way_lists, way_cache, way_archives, way_pkgcache, way_srcpkgcache);
# the usual ones, and status 1, when apt-config cannot say.
apt_dirs() {
    way_parts=/etc/apt/sources.list.d/ way_list=/etc/apt/sources.list way_lists=/var/lib/apt/lists/
    way_cache=/var/cache/apt/ way_archives=/var/cache/apt/archives/
    way_pkgcache=/var/cache/apt/pkgcache.bin way_srcpkgcache=/var/cache/apt/srcpkgcache.bin
    way_dirs=$(apt-config shell way_parts Dir::Etc::sourceparts/d way_list Dir::Etc::sourcelist/f \
        way_lists Dir::State::lists/d way_cache Dir::Cache/d way_archives Dir::Cache::archives/d \
        way_pkgcache Dir::Cache::pkgcache/f way_srcpkgcache Dir::Cache::srcpkgcache/f 2>/dev/null) || return 1
    eval "$way_dirs"
}
# withdraw: no package source, list, cache or downloaded package is left to install from: the
# usual places whole, and in any other place APT is configured to use, what APT would read
# there (sources *.list and *.sources, lists *_*, caches *.bin, packages *.deb).
withdraw() {
    rm -f "$out/archive-list-files" 2>/dev/null || true
    find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
    printf '# No package source: the package-source step withdrew every one.\n' > /etc/apt/sources.list 2>/dev/null || true
    clear_lists
    rm -f /var/cache/apt/*.bin 2>/dev/null || true
    find /var/cache/apt/archives -mindepth 1 \( -name '*.deb' -o -path '*/partial/*' \) -exec rm -rf {} + 2>/dev/null || true
    apt_dirs || return 0
    [ "$way_parts" = /etc/apt/sources.list.d/ ] ||
        find "$way_parts" -mindepth 1 -maxdepth 1 \( -name '*.list' -o -name '*.sources' \) -exec rm -rf {} + 2>/dev/null || true
    if [ "$way_list" != /etc/apt/sources.list ] && [ -f "$way_list" ]; then
        printf '# No package source: the package-source step withdrew every one.\n' > "$way_list" 2>/dev/null || true
    fi
    if [ "$way_lists" != /var/lib/apt/lists/ ]; then
        find "$way_lists" -mindepth 1 -maxdepth 1 -name '*_*' ! -type d -exec rm -f {} + 2>/dev/null || true
        find "$way_lists/partial" "$way_lists/auxfiles" -mindepth 1 -maxdepth 1 ! -type d -exec rm -f {} + 2>/dev/null || true
    fi
    [ "$way_cache" = /var/cache/apt/ ] || find "$way_cache" -mindepth 1 -maxdepth 1 -name '*.bin' ! -type d -exec rm -f {} + 2>/dev/null || true
    for cache in "$way_pkgcache" "$way_srcpkgcache"; do
        [ ! -f "$cache" ] || rm -f "$cache" 2>/dev/null || true
    done
    [ "$way_archives" = /var/cache/apt/archives/ ] ||
        find "$way_archives" "$way_archives/partial" -mindepth 1 -maxdepth 1 -name '*.deb' ! -type d -exec rm -f {} + 2>/dev/null || true
}
failed() {
    echo "WAY-ARCHIVE FAILED $*"
    reported=1
    exit 1
}
# finish: the trap of every exit in an instance (installed once the instance is known, before
# anything else can end the step). The withdrawal first, whatever happens to the output after
# it: no set -e here, and no signal stops it half-way.
finish() {
    status=$?
    set +e
    trap '' HUP INT QUIT PIPE TERM
    if [ "$completed" = pinned ]; then
        exit 0
    fi
    withdraw
    if [ "$completed" != unpinned ] && [ -z "$reported" ]; then
        echo "WAY-ARCHIVE FAILED the step stopped before its end (exit status $status)"
    fi
    echo "WAY-ARCHIVE withdrawn: no package source, list, cache or downloaded package is left"
    [ "$completed" = unpinned ] || [ "$status" -ne 0 ] || status=1
    exit "$status"
}
fault() { echo "WAY-ARCHIVE FAILED $*"; faults=$((faults + 1)); }
settle() { [ "$faults" -eq 0 ] || failed "$*"; }
is_time() {
    case "$1" in
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) return 0 ;;
    esac
    return 1
}
is_sha256() {
    case "$1" in *[!0-9a-f]*|"") return 1 ;; esac
    [ ${#1} -eq 64 ]
}
# A name of an archive or a suite: lowercase letters, digits, ".", "+" and "-", not beginning
# with "-" or "." and without "..".
is_name() {
    case "$1" in ""|-*|.*|*..*|*[!a-z0-9.+-]*) return 1 ;; esac
}

# list_shape: every list APT keeps is a regular file of an index asked for ($work/wanted) or of
# a component the sources ask for of one (step 4, and --recheck); a fault for each other one.
list_shape() {
    find /var/lib/apt/lists -mindepth 1 -maxdepth 1 ! -name lock ! -name partial > "$work/lists"
    find /var/lib/apt/lists/partial -mindepth 1 >> "$work/lists" 2>/dev/null ||
        failed "list partial: its contents cannot be read"
    while IFS= read -r list; do
        name=${list##*/}
        if [ -d "$list" ] && [ ! -L "$list" ] && [ "$name" = auxfiles ]; then
            first=$(find "$list" -mindepth 1 -print -quit) || failed "list $name: cannot read its entries"
            [ -n "$first" ] || continue
        fi
        case "$list" in
        */partial/*) fault "list $name: a partial download was left by APT"; continue ;;
        esac
        if [ ! -f "$list" ] || [ -L "$list" ]; then
            fault "list $name: not a regular file (a folder, a link or another kind of file)"
            continue
        fi
        case "$name" in
        *_Release|*_Release.gpg) fault "list $name: a Release file, not a signed index, was fetched"; continue ;;
        *_InRelease)
            way_f=$name awk '$NF == ENVIRON["way_f"] { found = 1 } END { exit !found }' "$work/wanted" ||
                fault "index file $name was fetched and no source asks for it"
            continue ;;
        esac
        way_f=$name way_c=$WL_ARCHIVE_COMPONENTS awk '
            BEGIN { n = split(ENVIRON["way_c"], component, " ") }
            { p = $NF; sub(/InRelease$/, "", p); for (k = 1; k <= n; k++) if (index(ENVIRON["way_f"], p component[k] "_") == 1) found = 1 }
            END { exit !found }' "$work/wanted" ||
            fault "list $name was fetched and belongs to no component ($WL_ARCHIVE_COMPONENTS) of an index the sources ask for"
    done < "$work/lists"
}

# 1. parse_pins <scratch>: WL_ARCHIVE_INDEX_PINS into <scratch>/way-pins, one
# "<archive>/<suite> <import> <sha256>" line per pin; a fault for each line that is not one of
# the two forms written exactly, for a second snapshot line or one for another time than
# WL_ARCHIVE_SNAPSHOT, and for an index pinned twice.
parse_pins() {
    scratch=$1
    : > "$scratch/way-pins"
    snapshots=0
    if [ -z "${WL_ARCHIVE_INDEX_PINS:-}" ]; then
        fault "no index pins: the pin file is empty or missing"
        return 0
    fi
    printf '%s\n' "$WL_ARCHIVE_INDEX_PINS" > "$scratch/way-pins.lines"
    while IFS= read -r line; do
        set -f
        # shellcheck disable=SC2086  # the words of the line
        set -- $line
        set +f
        case "${1:-}" in
        snapshot)
            if [ $# -ne 2 ] || [ "$line" != "snapshot $2" ] || ! is_time "$2"; then
                fault "pin line '$line' is not 'snapshot <time>'"
                continue
            fi
            snapshots=$((snapshots + 1))
            [ "$snapshots" -eq 1 ] || fault "pin line '$line': the snapshot is pinned more than once"
            [ "$2" = "$WL_ARCHIVE_SNAPSHOT" ] ||
                fault "pin line '$line': the pins are for $2, the step asks for $WL_ARCHIVE_SNAPSHOT"
            ;;
        index)
            if [ $# -ne 4 ] || [ "$line" != "index $2 $3 $4" ] || ! is_name "${2%%/*}" || ! is_name "${2#*/}" ||
                [ "${2%%/*}/${2#*/}" != "$2" ] || ! is_time "$3" || ! is_sha256 "$4"; then
                fault "pin line '$line' is not 'index <archive>/<suite> <import time> <sha256>'"
                continue
            fi
            if cut -d' ' -f1 "$scratch/way-pins" | grep -qx -F -e "$2"; then
                fault "index $2 is pinned twice (pin line '$line')"
                continue
            fi
            printf '%s %s %s\n' "$2" "$3" "$4" >> "$scratch/way-pins"
            ;;
        *)
            fault "pin line '$line' is neither 'snapshot <time>' nor 'index <archive>/<suite> <import time> <sha256>'"
            ;;
        esac
    done < "$scratch/way-pins.lines"
    [ "$snapshots" -ne 0 ] || fault "the pins name no snapshot time"
    [ -s "$scratch/way-pins" ] || fault "the pins name no index"
}

# 6. compare_pins <record> <scratch>: the record ("<archive>/<suite> <import> <sha256> ..." lines)
# against <scratch>/way-pins; one fault for each index that differs, is missing or is unpinned.
compare_pins() {
    awk -v pins="$2/way-pins" '
        BEGIN {
            while ((getline line < pins) > 0) {
                split(line, f, " ")
                n++; order[n] = f[1]; pin_import[f[1]] = f[2]; pin_sum[f[1]] = f[3]; owner[f[3]] = f[1]
            }
        }
        NF > 0 {
            seen[$1]++; got_import[$1] = $2; got_sum[$1] = $3
            if (seen[$1] == 1) { m++; fetched[m] = $1 }
        }
        END {
            for (k = 1; k <= n; k++) {
                x = order[k]
                if (!(x in seen)) { print "WAY-ARCHIVE FAILED index " x ": pinned and not fetched"; bad++; continue }
                if ((got_sum[x] "") != (pin_sum[x] "")) {
                    if (got_sum[x] in owner)
                        print "WAY-ARCHIVE FAILED index " x ": fetched sha256 " got_sum[x] ", the pin of " owner[got_sum[x]] ", not its own " pin_sum[x]
                    else
                        print "WAY-ARCHIVE FAILED index " x ": fetched sha256 " got_sum[x] ", which matches no pin (pinned " pin_sum[x] ")"
                    bad++
                }
                if ((got_import[x] "") != (pin_import[x] "")) {
                    print "WAY-ARCHIVE FAILED index " x ": the service resolved the time to the import " got_import[x] ", not the pinned " pin_import[x]
                    bad++
                }
            }
            for (k = 1; k <= m; k++) {
                x = fetched[k]
                if (!(x in pin_sum)) { print "WAY-ARCHIVE FAILED index " x ": fetched and not pinned (sha256 " got_sum[x] ", import " got_import[x] ")"; bad++ }
                if (seen[x] > 1) { print "WAY-ARCHIVE FAILED index " x ": recorded " seen[x] " times"; bad++ }
            }
            exit (bad > 0 ? 1 : 0)
        }' "$1"
}

# On the host (tests/way-tools/run.sh, tools/instance/debian/check-run.sh): steps 1 and 6.
if [ "${1:-}" = --check-pins ]; then
    [ $# -eq 4 ] || { echo "usage: apt-snapshot.sh --check-pins <pin file> <record> <scratch>" >&2; exit 2; }
    WL_ARCHIVE_INDEX_PINS=$(sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$2" 2>/dev/null) || WL_ARCHIVE_INDEX_PINS=""
    if [ -f "$2" ]; then
        WL_ARCHIVE_SNAPSHOT=$(awk '/^snapshot / {print substr($0, 10); exit}' "$2") || failed "the snapshot pin cannot be read"
    else
        WL_ARCHIVE_SNAPSHOT=""
    fi
    parse_pins "$4"
    [ -f "$3" ] || fault "no record of the indexes ($3)"
    settle "the pins or the record cannot be compared"
    compare_pins "$3" "$4" || exit 1
    echo "WAY-ARCHIVE pins match"
    exit 0
fi
uid=$(id -u) || failed "the guest identity cannot be read"
[ "$uid" = 0 ] && grep -q 'way.payload' /proc/cmdline || {
    echo 'WAY-ARCHIVE FAILED refusing to change package sources outside an instance'; exit 2;
}
out=${WAY_RESULTS:-/run}
# From here on every exit withdraws (finish), a usage fault too.
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 131' QUIT
trap 'exit 141' PIPE
trap 'exit 143' TERM
unpinned=""
recheck=""
if [ "${1:-}" = --unpinned ]; then
    { [ $# -ge 3 ] && is_time "$2"; } || failed "usage: .way-apt-snapshot.sh --unpinned <time> <command>..."
    unpinned=$2
    shift 2
    # "$@" is now the command, run with the unpinned sources (nothing below sets the positionals).
elif [ "${1:-}" = --recheck ]; then
    { [ $# -eq 2 ] && is_name "$2"; } || failed "usage: .way-apt-snapshot.sh --recheck <step>"
    recheck=$2
fi
. "$here/.way-archive"
[ -z "$unpinned" ] || WL_ARCHIVE_SNAPSHOT=$unpinned
is_time "$WL_ARCHIVE_SNAPSHOT" || failed 'no valid snapshot identifier'
when=$(awk -v time="$WL_ARCHIVE_SNAPSHOT" 'BEGIN {print substr(time,1,4) "-" substr(time,5,2) "-" substr(time,7,2) " " substr(time,10,2) ":" substr(time,12,2) ":" substr(time,14,2) " UTC"}') || failed "the snapshot time cannot be read"
snapshot_seconds=$(date -u -d "$when" +%s 2>/dev/null) || failed "the snapshot time $WL_ARCHIVE_SNAPSHOT is no date"
for url in "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SECURITY_URL"; do
    case "$url" in
    *[!a-zA-Z0-9:./_-]*|*..*|*/) failed "invalid archive address $url" ;;
    https://*) ;;
    *) failed "the archive address $url is not https" ;;
    esac
done
for key in "$WL_ARCHIVE_KEY" "$WL_ARCHIVE_SECURITY_KEY"; do
    case "$key" in
    *[!0-9A-F]*|"") failed "invalid key fingerprint $key" ;;
    esac
    [ ${#key} -eq 40 ] || [ ${#key} -eq 64 ] || failed "invalid key fingerprint $key"
done
for suite in $WL_ARCHIVE_SUITES $WL_ARCHIVE_SECURITY_SUITES; do
    is_name "$suite" || failed "invalid suite name $suite"
done
log=$out/apt-snapshot.log
work=/run/way-archive
rm -rf /run/way-archive
mkdir -p "$work" "$out"
[ -n "$unpinned" ] || parse_pins "$work"
settle "the index pins cannot be used"

# The indexes the sources ask for, one line each: <archive>/<suite> <address> <suite> <keyring>
# <key> <the file APT keeps it in>.
: > "$work/wanted"
for suite in $WL_ARCHIVE_SUITES; do
    file=$(awk -v path="${WL_ARCHIVE_URL#https://}/$WL_ARCHIVE_SNAPSHOT/dists/$suite/InRelease" 'BEGIN {gsub(/\//, "_", path); print path}') ||
        failed "index $suite: its list name cannot be formed"
    printf '%s/%s %s %s /etc/apt/keyrings/way-archive.pgp %s %s\n' "${WL_ARCHIVE_URL##*/}" "$suite" "$WL_ARCHIVE_URL" "$suite" \
        "$WL_ARCHIVE_KEY" "$file"
done >> "$work/wanted"
for suite in $WL_ARCHIVE_SECURITY_SUITES; do
    file=$(awk -v path="${WL_ARCHIVE_SECURITY_URL#https://}/$WL_ARCHIVE_SNAPSHOT/dists/$suite/InRelease" 'BEGIN {gsub(/\//, "_", path); print path}') ||
        failed "index $suite: its list name cannot be formed"
    printf '%s/%s %s %s /etc/apt/keyrings/way-security.pgp %s %s\n' "${WL_ARCHIVE_SECURITY_URL##*/}" "$suite" \
        "$WL_ARCHIVE_SECURITY_URL" "$suite" "$WL_ARCHIVE_SECURITY_KEY" "$file"
done >> "$work/wanted"
[ -s "$work/wanted" ] || failed "no suite to fetch"

# --recheck <step>: immediately before a package transaction, the lists in use are the proven
# ones. Nothing is fetched: a pinned index that is gone is a fault, never fetched again.
if [ -n "$recheck" ]; then
    list_shape
    while read -r index rest; do
        way_i=$index awk '$1 == ENVIRON["way_i"] { found = 1 } END { exit !found }' "$work/wanted" ||
            fault "index $index: pinned, and no source asks for it"
    done < "$work/way-pins"
    : > "$work/rechecked"
    pairs=""
    while read -r index address suite keyring key file; do
        list=/var/lib/apt/lists/$file
        if [ ! -f "$list" ] || [ -L "$list" ]; then
            fault "index $index: its list $file is gone (the indexes are proved once and never fetched again)"
            continue
        fi
        sum=$(sha256sum < "$list") || failed "index $index: its list $file cannot be read"
        sum=${sum%% *}
        pin=$(way_i=$index awk '$1 == ENVIRON["way_i"] { print $3 }' "$work/way-pins") || failed "index $index: its pin cannot be read"
        if [ "$sum" != "$pin" ]; then
            owner=$(way_s=$sum awk '$3 == ENVIRON["way_s"] { print $1 }' "$work/way-pins") || failed "index $index: the digest owner cannot be read"
            fault "index $index: the list in use has sha256 $sum${owner:+, the pin of $owner,} not its pin ${pin:-(none)}"
            continue
        fi
        printf '%s %s\n' "$index" "$file" >> "$work/rechecked"
        pairs="$pairs $index=$sum"
    done < "$work/wanted"
    settle "the package indexes in use before $recheck are not the pinned ones"
    # Every other list is the file its pinned index names (its SHA-256 there, as fetched or, for
    # a list APT keeps compressed, of its text). The signed text is the part the signature covers.
    if ! lists=$(python3 -I -c '
import hashlib, subprocess, sys, urllib.parse
from pathlib import Path
LISTS = Path("/var/lib/apt/lists")
PROOF = Path(sys.argv[2])
SUFFIXES = (".gz", ".xz", ".lz4", ".zst", ".bz2", ".lzma")
faults, count, owners = [], 0, []
if not PROOF.is_file() or PROOF.is_symlink():
    faults.append(f"list record {PROOF}: missing since the proof")
else:
    recorded = PROOF.read_text().splitlines()
    actual = sorted(path.name for path in LISTS.iterdir()
                    if path.is_file() and path.name != "lock")
    if recorded != sorted(set(recorded)):
        faults.append(f"list record {PROOF}: names are not a sorted unique set")
    for name in sorted(set(recorded) - set(actual)):
        faults.append(f"list {name}: missing since the proof")
    for name in sorted(set(actual) - set(recorded)):
        faults.append(f"list {name}: appeared since the proof")
for line in Path(sys.argv[1]).read_text().splitlines():
    index, name = line.split(" ")
    text = (LISTS / name).read_text(errors="replace")
    signed = text.split("-----BEGIN PGP SIGNATURE-----", 1)[0]
    entries, section = {}, None
    for row in signed.splitlines():
        if row and not row[0].isspace():
            section = row.split(":", 1)[0]
        elif section == "SHA256" and row.strip():
            digest, _, path = row.split()
            entries[path] = digest
    owners.append((name[:-len("InRelease")], index, entries))
for path in sorted(LISTS.iterdir()):
    name = path.name
    if name in ("lock", "partial", "auxfiles") or name.endswith("_InRelease"):
        continue
    match = [owner for owner in owners if name.startswith(owner[0])]
    if len(match) != 1:
        faults.append(f"list {name}: of no pinned index")
        continue
    prefix, index, entries = match[0]
    wanted = urllib.parse.unquote(name[len(prefix):].replace("_", "/"))
    data = path.read_bytes()
    if entries.get(wanted) == hashlib.sha256(data).hexdigest():
        count += 1
        continue
    plain = wanted
    for suffix in SUFFIXES:
        if wanted.endswith(suffix):
            plain = wanted[:-len(suffix)]
            break
    if plain != wanted and plain in entries:
        done = subprocess.run(["/usr/lib/apt/apt-helper", "cat-file", str(path)], capture_output=True)
        if done.returncode:
            faults.append(f"list {name}: apt-helper could not read it (exit {done.returncode})")
            continue
        if entries[plain] == hashlib.sha256(done.stdout).hexdigest():
            count += 1
            continue
    faults.append(f"list {name}: not the file {wanted} that the pinned index {index} names")
if faults:
    print("; ".join(faults[:5]) + (f" (and {len(faults) - 5} more)" if len(faults) > 5 else ""))
    sys.exit(1)
print(count)
' "$work/rechecked" "$out/archive-list-files"); then
        failed "the package lists in use before $recheck are not those of the pinned indexes: ${lists:-the check did not run}"
    fi
    # APT's caches are made again from the lists just checked.
    rm -f /var/cache/apt/pkgcache.bin /var/cache/apt/srcpkgcache.bin
    checked_count=$(wc -l < "$work/rechecked") || failed "the recheck count could not be read"
    line="WAY-ARCHIVE recheck $recheck: $checked_count indexes as pinned, $lists lists as they name them:$pairs"
    printf '%s\n' "$line" >> "$out/archive-rechecks.txt" || failed "the recheck record could not be written"
    printf '\n%s\n' "$line"
    completed=pinned
    exit 0
fi

# 2. One keyring per archive, holding its one key, cut out of the keyrings the image carries.
mkdir -p /etc/apt/keyrings
python3 -I "$here/.way-apt-keyring.py" "$WL_ARCHIVE_KEY" /etc/apt/keyrings/way-archive.pgp \
    /usr/share/keyrings/debian-archive-keyring.pgp /usr/share/keyrings/debian-archive-keyring.gpg \
    /etc/apt/trusted.gpg.d/* > "$out/archive-keys.txt" 2>&1 || failed "no keyring of the image holds the archive key $WL_ARCHIVE_KEY"
python3 -I "$here/.way-apt-keyring.py" "$WL_ARCHIVE_SECURITY_KEY" /etc/apt/keyrings/way-security.pgp \
    /usr/share/keyrings/debian-archive-keyring.pgp /usr/share/keyrings/debian-archive-keyring.gpg \
    /etc/apt/trusted.gpg.d/* >> "$out/archive-keys.txt" 2>&1 || failed "no keyring of the image holds the security key $WL_ARCHIVE_SECURITY_KEY"
# APT reads its sources and keeps its lists and caches in the usual places only (what the step
# clears and checks), and accepts no unsigned or weakly signed archive (a setting of the base
# disk's apt.conf.d could otherwise add, keep or loosen one).
apt_dirs || failed "apt-config cannot say where APT reads its sources and keeps its lists"
[ "$way_parts" = /etc/apt/sources.list.d/ ] && [ "$way_list" = /etc/apt/sources.list ] ||
    failed "APT reads its sources from $way_list and $way_parts, not from /etc/apt/sources.list and /etc/apt/sources.list.d/"
[ "$way_lists" = /var/lib/apt/lists/ ] && [ "$way_cache" = /var/cache/apt/ ] && [ "$way_archives" = /var/cache/apt/archives/ ] &&
    [ "$way_pkgcache" = /var/cache/apt/pkgcache.bin ] && [ "$way_srcpkgcache" = /var/cache/apt/srcpkgcache.bin ] ||
    failed "APT keeps its lists in $way_lists and its caches in $way_cache ($way_archives, $way_pkgcache, $way_srcpkgcache), not in /var/lib/apt/lists/ and /var/cache/apt/"
# Every setting whose last name is one of these switches, wherever in the tree: only a plainly
# false value passes (APT takes 1, yes, true, with, on, enable and numbers such as 0x1 for true).
apt-config dump > "$work/apt-config" 2>&1 || failed "apt-config cannot show APT's configuration"
loose=$(awk '
    BEGIN { split("allowinsecurerepositories allowweakrepositories allowdowngradetoinsecurerepositories allowunauthenticated trusted trustcdrom", k, " ")
            for (i in k) switch_name[k[i]] = 1
            split("0 no false without off disable", f, " "); for (i in f) plainly_false[f[i]] = 1 }
    {
        key = $1; value = $0; sub(/^[^ ]* */, "", value); sub(/;$/, "", value); gsub(/^"|"$/, "", value)
        last = key; sub(/::$/, "", last); sub(/.*::/, "", last)
        if (tolower(last) in switch_name && !(tolower(value) in plainly_false)) print key " " value
    }' "$work/apt-config") || failed "APT's security settings cannot be read"
[ -z "$loose" ] ||
    failed "an APT setting accepts unsigned or weakly signed archives (only a plainly false value passes): $loose"
# Every other source goes: nothing the base disk configured may add versions.
find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1 -exec rm -rf {} +
printf '# The package sources of this instance are in /etc/apt/sources.list.d/.\n' > /etc/apt/sources.list
{
    printf "# Debian's archives as they were at %s, each under its own key.\n" "$WL_ARCHIVE_SNAPSHOT"
    if [ -n "$WL_ARCHIVE_SUITES" ]; then
        printf 'Types: deb\nURIs: %s/%s/\n' "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SNAPSHOT"
        printf 'Suites: %s\nComponents: %s\n' "$WL_ARCHIVE_SUITES" "$WL_ARCHIVE_COMPONENTS"
        printf 'Signed-By: /etc/apt/keyrings/way-archive.pgp\nCheck-Valid-Until: no\n\n'
    fi
    if [ -n "$WL_ARCHIVE_SECURITY_SUITES" ]; then
        printf 'Types: deb\nURIs: %s/%s/\n' "$WL_ARCHIVE_SECURITY_URL" "$WL_ARCHIVE_SNAPSHOT"
        printf 'Suites: %s\nComponents: %s\n' "$WL_ARCHIVE_SECURITY_SUITES" "$WL_ARCHIVE_COMPONENTS"
        printf 'Signed-By: /etc/apt/keyrings/way-security.pgp\nCheck-Valid-Until: no\n'
    fi
} > /etc/apt/sources.list.d/way-snapshot.sources
printf '%s\n' 'Acquire::Languages "none";' 'Acquire::Retries "3";' > /etc/apt/apt.conf.d/50way-snapshot
clear_lists
rm -f /var/cache/apt/*.bin
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
started=$(date +%s) || failed "the snapshot start time cannot be read"

# 3. The indexes, through APT. An index APT refused is named with APT's own line about it.
if ! apt-get update > "$log" 2>&1 || grep -Eq '^(W|E): ' "$log"; then
    while read -r index address suite keyring key file; do
        said=$(awk -v source="$address/$WL_ARCHIVE_SNAPSHOT $suite " '
            /^(W|E|Err)/ && index($0, source) { print substr($0, 1, 300); exit }' "$log") ||
            failed "index $index: APT's error line cannot be read"
        [ -z "$said" ] || fault "index $index (under the key $key): APT refused it: $said"
    done < "$work/wanted"
    tail -15 "$log"
    failed "the snapshot $WL_ARCHIVE_SNAPSHOT could not be used (see $log)"
fi
finished=$(date +%s) || failed "the snapshot end time cannot be read"
echo "WAY-ARCHIVE update seconds=$(( finished - started ))"

# 4. Every index asked for, no other, each signed by its own archive's key; every list APT keeps
# is a regular file (no folder but an empty auxfiles/, no link) of an index asked for and of a
# component the sources ask for (its name begins as that index's does, then the component), and
# none is a Release or Release.gpg (an index signed apart from its text). Names reach awk as
# data (ENVIRON), never as program text.
list_shape
: > "$work/accepted"
while read -r index address suite keyring key file; do
    if [ ! -f "/var/lib/apt/lists/$file" ]; then
        fault "index $index: not fetched (no $file)"
        continue
    fi
    # sqv writes the signed text out and will not overwrite a file.
    rm -f "$work/text"
    if ! signer=$(sqv --keyring="$keyring" --output="$work/text" --cleartext "/var/lib/apt/lists/$file" 2>> "$log"); then
        fault "index $index: it does not verify against its archive's key $key alone"
        continue
    fi
    if ! printf '%s\n' "$signer" | grep -qx "$key"; then
        fault "index $index: signed by $signer, not $key"
        continue
    fi
    # The Date field of the text the signature covers (sqv's output), not of the file as fetched.
    date=$(awk '/^Date: / {value = substr($0, 7); gsub(/ /, "_", value); print value; exit}' "$work/text") ||
        failed "index $index: its signed date cannot be read"
    printf '%s %s %s %s %s %s\n' "$index" "$address" "$suite" "${date:-none}" "$key" "$file" >> "$work/accepted"
done < "$work/wanted"
settle "the snapshot $WL_ARCHIVE_SNAPSHOT is not served as its sources ask"

# 5. The import each archive's time resolves to, and that import's index is the accepted one.
# probe <address>: "<status> <Location>" of one request, redirects not followed; for a
# response with a body and no Location, "<status> sha256:<hash of the body>"; "error <reason>"
# when there is no answer. A Location that is not a plain path of the service, a body over
# 16 MiB and any malformed answer are errors too: what the service says is data, read whole.
probe() {
    python3 -I -c '
import hashlib, http.client, re, sys, time, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
reason = "no attempt"
for attempt in range(3):
    try:
        c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=60)
        c.request("GET", u.path, headers={"User-Agent": "way-archive-check"})
        r = c.getresponse()
        location = r.getheader("Location")
        body = r.read(16 * 1024 * 1024 + 1)
        if location is not None:
            if not re.fullmatch(r"/[A-Za-z0-9/._+-]{1,500}", location):
                print("error a-location-that-is-not-a-plain-path")
                sys.exit(0)
            print(r.status, location)
        elif len(body) > 16 * 1024 * 1024:
            print("error a-body-over-16-MiB")
        else:
            print(r.status, "sha256:" + hashlib.sha256(body).hexdigest())
        sys.exit(0)
    except (OSError, http.client.HTTPException, ValueError) as error:
        reason = type(error).__name__
        time.sleep(2)
print("error", reason)
' "$1" || echo "error the-probe-did-not-run"
}
: > "$work/imports"
: > "$out/archive-indexes.txt"
rm -rf "${out:?}/archive-indexes"
mkdir -p "$out/archive-indexes"
while read -r index address suite date key file; do
    archive=${index%%/*}
    import=$(awk -v name="$archive" '$1 == name {print $2; exit}' "$work/imports") ||
        failed "index $index: its import record cannot be read"
    if [ -z "$import" ]; then
        reply=$(probe "$address/$WL_ARCHIVE_SNAPSHOT/dists/") || failed "index $index: the import probe failed"
        code=${reply%% *} where=${reply#* }
        case "$code:$where" in
        30[1278]:/archive/"$archive"/*/dists/) import=${where#/archive/"$archive"/}; import=${import%/dists/} ;;
        200:*) import=$WL_ARCHIVE_SNAPSHOT ;;
        *) import="" ;;
        esac
        if ! is_time "$import"; then
            fault "index $index: the service did not say which import $WL_ARCHIVE_SNAPSHOT is (it answered $reply)"
            continue
        fi
        printf '%s %s\n' "$archive" "$import" >> "$work/imports"
    fi
    sha1=$(sha1sum "/var/lib/apt/lists/$file") || failed "index $index: its SHA-1 cannot be read"
    sha1=${sha1%% *}
    sum=$(sha256sum "/var/lib/apt/lists/$file") || failed "index $index: its SHA-256 cannot be read"
    sum=${sum%% *}
    reply=$(probe "$address/$import/dists/$suite/InRelease") || failed "index $index: the index probe failed"
    code=${reply%% *} where=${reply#* }
    case "$code:$where" in
    30[1278]:/file/"$sha1"/*|200:sha256:"$sum") ;;
    *) fault "index $index: the import $import serves another index ($reply) than the one APT accepted (sha1 $sha1)"; continue ;;
    esac
    echo "WAY-ARCHIVE index $index import=$import sha256=$sum date=$date signer=$key"
    printf '%s %s %s %s %s %s\n' "$index" "$import" "$sum" "$date" "$key" "$file" >> "$out/archive-indexes.txt"
    cp "/var/lib/apt/lists/$file" "$out/archive-indexes/$file"
done < "$work/accepted"
settle "the imports of the snapshot $WL_ARCHIVE_SNAPSHOT do not serve what APT accepted"

if [ -n "$unpinned" ]; then
    # The mark the host always sees, whatever becomes of this output; no mark, no unpinned use.
    echo "WAY-ARCHIVE unpinned snapshot=$WL_ARCHIVE_SNAPSHOT: compared with no pin, so this run does not pass"
    printf '<14>WAY-ARCHIVE unpinned snapshot=%s\n' "$WL_ARCHIVE_SNAPSHOT" > /dev/kmsg ||
        failed "the mark of the unpinned snapshot could not be written to the kernel log"
    printf 'snapshot=%s\n' "$WL_ARCHIVE_SNAPSHOT" >> /way/results/.way-archive-unpinned ||
        failed "the mark of the unpinned snapshot could not be written to the results disk"
    completed=unpinned
    # The command as a program of its own: a builtin (exec, eval, trap) cannot reach this shell.
    status=0
    env -- "$@" || status=$?
    exit "$status"
fi
# 6. Against the pins.
compare_pins "$out/archive-indexes.txt" "$work" || failed "the indexes of the snapshot $WL_ARCHIVE_SNAPSHOT are not the pinned ones"
# The set APT fetched at this proof is fixed until another proof. Package transactions do not
# add or remove list files; a later recheck requires these names as well as their signed bytes.
python3 -I -c '
from pathlib import Path
folder = Path("/var/lib/apt/lists")
print("\n".join(sorted(path.name for path in folder.iterdir()
                       if path.is_file() and path.name != "lock")))
' > "$work/list-files" || failed "the list names could not be recorded"
install -m 644 "$work/list-files" "$out/archive-list-files" || failed "the list record could not be installed"
# The expiry check is off for a snapshot (Check-Valid-Until: no): the age of the pin is shown.
now=$(date -u +%s) || failed "the current time cannot be read"
echo "WAY-ARCHIVE pin snapshot=$WL_ARCHIVE_SNAPSHOT age-days=$(( (now - snapshot_seconds) / 86400 ))"
echo "WAY-ARCHIVE snapshot=$WL_ARCHIVE_SNAPSHOT"
completed=pinned
