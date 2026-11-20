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
# In order, failing closed at each step ("WAY-ARCHIVE FAILED ...", exit 1, the sources it wrote
# and the indexes it fetched removed again, so nothing can be installed from them):
#  1. the pins: every line "snapshot <time>" (once, the time asked for) or
#     "index <archive>/<suite> <import> <sha256>", no index twice; a fault names the line;
#  2. the sources: each archive with a keyring of its one key (keyring.py), `main` only;
#  3. apt-get update; an index APT refused is named with APT's own line;
#  4. every index that the sources ask for is there and no other, and sqv finds it signed by its
#     own archive's key;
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
#     sh .way-apt-snapshot.sh --unpinned <time>
#   For tools/instance/debian/pin-update.sh only: steps 2 to 5 for another time, no pin compared;
#   it ends with "WAY-ARCHIVE unpinned snapshot=<time>", and the host fails every run that
#   prints that line: a run that used an unpinned snapshot never passes.
#     sh apt-snapshot.sh --check-pins <pin file> <record> <scratch folder>
#   On the host: steps 1 and 6 alone, on a pin file and a record (archive-indexes.txt); it
#   changes nothing.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
faults=0
written=""
# Nothing fetched under sources this step wrote is left to install from once it has failed.
withdraw() {
    rm -f /etc/apt/sources.list.d/way-snapshot.sources
    find /var/lib/apt/lists -mindepth 1 -maxdepth 1 -type f ! -name lock -delete 2>/dev/null || true
}
failed() {
    echo "WAY-ARCHIVE FAILED $*"
    [ -z "$written" ] || withdraw
    exit 1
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
is_name() {
    case "$1" in ""|*[!a-z0-9.+-]*) return 1 ;; esac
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
            if cut -d' ' -f1 "$scratch/way-pins" | grep -qx -F "$2"; then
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
                if (got_sum[x] != pin_sum[x]) {
                    if (got_sum[x] in owner)
                        print "WAY-ARCHIVE FAILED index " x ": fetched sha256 " got_sum[x] ", the pin of " owner[got_sum[x]] ", not its own " pin_sum[x]
                    else
                        print "WAY-ARCHIVE FAILED index " x ": fetched sha256 " got_sum[x] ", which matches no pin (pinned " pin_sum[x] ")"
                    bad++
                }
                if (got_import[x] != pin_import[x]) {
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
    WL_ARCHIVE_SNAPSHOT=$(printf '%s\n' "$WL_ARCHIVE_INDEX_PINS" | sed -n 's/^snapshot //p' | head -n 1)
    parse_pins "$4"
    [ -f "$3" ] || fault "no record of the indexes ($3)"
    settle "the pins or the record cannot be compared"
    compare_pins "$3" "$4" || exit 1
    echo "WAY-ARCHIVE pins match"
    exit 0
fi
unpinned=""
if [ "${1:-}" = --unpinned ]; then
    { [ $# -eq 2 ] && is_time "$2"; } || failed "usage: .way-apt-snapshot.sh --unpinned <time>"
    unpinned=$2
fi
[ "$(id -u)" = 0 ] && grep -q 'way.payload' /proc/cmdline || {
    echo 'WAY-ARCHIVE FAILED refusing to change package sources outside an instance'; exit 2;
}
. "$here/.way-archive"
[ -z "$unpinned" ] || WL_ARCHIVE_SNAPSHOT=$unpinned
is_time "$WL_ARCHIVE_SNAPSHOT" || failed 'no valid snapshot identifier'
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
out=${WAY_RESULTS:-/run}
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
    printf '%s/%s %s %s /etc/apt/keyrings/way-archive.pgp %s %s\n' "${WL_ARCHIVE_URL##*/}" "$suite" "$WL_ARCHIVE_URL" "$suite" \
        "$WL_ARCHIVE_KEY" "$(printf '%s' "${WL_ARCHIVE_URL#https://}/$WL_ARCHIVE_SNAPSHOT/dists/$suite/InRelease" | tr / _)"
done >> "$work/wanted"
for suite in $WL_ARCHIVE_SECURITY_SUITES; do
    printf '%s/%s %s %s /etc/apt/keyrings/way-security.pgp %s %s\n' "${WL_ARCHIVE_SECURITY_URL##*/}" "$suite" \
        "$WL_ARCHIVE_SECURITY_URL" "$suite" "$WL_ARCHIVE_SECURITY_KEY" \
        "$(printf '%s' "${WL_ARCHIVE_SECURITY_URL#https://}/$WL_ARCHIVE_SNAPSHOT/dists/$suite/InRelease" | tr / _)"
done >> "$work/wanted"
[ -s "$work/wanted" ] || failed "no suite to fetch"

# 2. One keyring per archive, holding its one key, cut out of the keyrings the image carries.
mkdir -p /etc/apt/keyrings
python3 -I "$here/.way-apt-keyring.py" "$WL_ARCHIVE_KEY" /etc/apt/keyrings/way-archive.pgp \
    /usr/share/keyrings/debian-archive-keyring.pgp /usr/share/keyrings/debian-archive-keyring.gpg \
    /etc/apt/trusted.gpg.d/* > "$out/archive-keys.txt" 2>&1 || failed "no keyring of the image holds the archive key $WL_ARCHIVE_KEY"
python3 -I "$here/.way-apt-keyring.py" "$WL_ARCHIVE_SECURITY_KEY" /etc/apt/keyrings/way-security.pgp \
    /usr/share/keyrings/debian-archive-keyring.pgp /usr/share/keyrings/debian-archive-keyring.gpg \
    /etc/apt/trusted.gpg.d/* >> "$out/archive-keys.txt" 2>&1 || failed "no keyring of the image holds the security key $WL_ARCHIVE_SECURITY_KEY"
# Every other source goes: nothing the base disk configured may add versions.
written=1
find /etc/apt/sources.list.d -mindepth 1 -maxdepth 1 -exec rm -f {} +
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
find /var/lib/apt/lists -mindepth 1 -maxdepth 1 -type f ! -name lock -delete
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
started=$(date +%s)

# 3. The indexes, through APT. An index APT refused is named with APT's own line about it.
if ! apt-get update > "$log" 2>&1 || grep -Eq '^(W|E): ' "$log"; then
    while read -r index address suite keyring key file; do
        said=$(grep -E '^(W|E|Err)' "$log" | grep -F "$address/$WL_ARCHIVE_SNAPSHOT $suite " | head -n 1 | cut -c1-300)
        [ -z "$said" ] || fault "index $index (under the key $key): APT refused it: $said"
    done < "$work/wanted"
    tail -15 "$log"
    failed "the snapshot $WL_ARCHIVE_SNAPSHOT could not be used (see $log)"
fi
echo "WAY-ARCHIVE update seconds=$(( $(date +%s) - started ))"

# 4. Every index asked for, no other, each signed by its own archive's key.
for index in /var/lib/apt/lists/*_InRelease; do
    [ -f "$index" ] || continue
    awk -v f="$(basename "$index")" '$NF == f { found = 1 } END { exit !found }' "$work/wanted" || fault "index file $(basename "$index") was fetched and no source asks for it"
done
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
    date=$(sed -n 's/^Date: //p' "$work/text" | head -n 1 | tr ' ' '_')
    printf '%s %s %s %s %s %s\n' "$index" "$address" "$suite" "${date:-none}" "$key" "$file" >> "$work/accepted"
done < "$work/wanted"
settle "the snapshot $WL_ARCHIVE_SNAPSHOT is not served as its sources ask"

# 5. The import each archive's time resolves to, and that import's index is the accepted one.
# probe <address>: "<status> <Location>" of one request, redirects not followed; for a
# response with a body and no Location, "<status> sha256:<hash of the body>".
probe() {
    python3 -I -c '
import hashlib, http.client, sys, time, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
reason = "no attempt"
for attempt in range(3):
    try:
        c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=60)
        c.request("GET", u.path, headers={"User-Agent": "way-archive-check"})
        r = c.getresponse()
        location = r.getheader("Location")
        body = r.read()
        print(r.status, location if location else "sha256:" + hashlib.sha256(body).hexdigest())
        sys.exit(0)
    except OSError as error:
        reason = error
        time.sleep(2)
print("error", str(reason).replace(" ", "_"))
' "$1"
}
: > "$work/imports"
: > "$out/archive-indexes.txt"
rm -rf "${out:?}/archive-indexes"
mkdir -p "$out/archive-indexes"
while read -r index address suite date key file; do
    archive=${index%%/*}
    import=$(sed -n "s|^$archive ||p" "$work/imports")
    if [ -z "$import" ]; then
        # shellcheck disable=SC2046  # status and location, two words
        set -- $(probe "$address/$WL_ARCHIVE_SNAPSHOT/dists/")
        case "${1:-}:${2:-}" in
        30[1278]:/archive/"$archive"/*/dists/) import=${2#/archive/"$archive"/}; import=${import%/dists/} ;;
        200:*) import=$WL_ARCHIVE_SNAPSHOT ;;
        *) import="" ;;
        esac
        if ! is_time "$import"; then
            fault "index $index: the service did not say which import $WL_ARCHIVE_SNAPSHOT is (it answered ${1:-nothing} ${2:-})"
            continue
        fi
        printf '%s %s\n' "$archive" "$import" >> "$work/imports"
    fi
    sha1=$(sha1sum "/var/lib/apt/lists/$file" | cut -d' ' -f1)
    sum=$(sha256sum "/var/lib/apt/lists/$file" | cut -d' ' -f1)
    # shellcheck disable=SC2046  # status and location, two words
    set -- $(probe "$address/$import/dists/$suite/InRelease")
    case "${1:-}:${2:-}" in
    30[1278]:/file/"$sha1"/*|200:sha256:"$sum") ;;
    *) fault "index $index: the import $import serves another index ($*) than the one APT accepted (sha1 $sha1)"; continue ;;
    esac
    echo "WAY-ARCHIVE index $index import=$import sha256=$sum date=$date signer=$key"
    printf '%s %s %s %s %s %s\n' "$index" "$import" "$sum" "$date" "$key" "$file" >> "$out/archive-indexes.txt"
    cp "/var/lib/apt/lists/$file" "$out/archive-indexes/$file"
done < "$work/accepted"
settle "the imports of the snapshot $WL_ARCHIVE_SNAPSHOT do not serve what APT accepted"

if [ -n "$unpinned" ]; then
    echo "WAY-ARCHIVE unpinned snapshot=$WL_ARCHIVE_SNAPSHOT: compared with no pin, so this run does not pass"
    exit 0
fi
# 6. Against the pins.
compare_pins "$out/archive-indexes.txt" "$work" || failed "the indexes of the snapshot $WL_ARCHIVE_SNAPSHOT are not the pinned ones"
# The expiry check is off for a snapshot (Check-Valid-Until: no): the age of the pin is shown.
when=$(printf '%s' "$WL_ARCHIVE_SNAPSHOT" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3 \4:\5:\6 UTC/')
echo "WAY-ARCHIVE pin snapshot=$WL_ARCHIVE_SNAPSHOT age-days=$(( ($(date -u +%s) - $(date -u -d "$when" +%s)) / 86400 ))"
echo "WAY-ARCHIVE snapshot=$WL_ARCHIVE_SNAPSHOT"
