#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The release test hierarchy issued in a Debian builder guest (owner decision 10), with the
# interface tools/release/common.sh's release_create_keys gives its tool:
#   sh tools/release/guest-issue.sh init <folder>         the root, its roles and the next kernel
#                                                         subkey (kernel-next), in one guest session
#   sh tools/release/guest-issue.sh issue <folder> <name> confirms <name>'s key and certificate are
#                                                         there (issued with the hierarchy by init)
# In the guest, tools/release/release.py init and issue run with Debian's openssl from the pinned
# snapshot (tools/release/guest-step-run.sh); the keys and certificates come back into <folder>
# (mode 700, keys 600), nothing else.
set -eu
umask 077
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
fail() { echo "way-release: $*" >&2; exit 1; }
case "${1:-}" in
init)
    [ $# -eq 2 ] || fail 'usage: guest-issue.sh init <folder>'
    dest=$2
    [ ! -e "$dest" ] && [ ! -L "$dest" ] || fail "$dest exists already"
    parent=$(dirname -- "$dest" && echo .)
    parent=${parent%?}; parent=${parent%?}
    issue=$(mktemp -d "$parent/release-issue.XXXXXXXX")
    # The issued keys' copies here and a half-made hierarchy are shredded on any ending.
    trap 'find "$issue" "$dest.new" -type f -name "*.key" -exec shred -u -- {} + 2>/dev/null; rm -rf -- "$issue" "$dest.new"' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    trap 'exit 129' HUP
    cat > "$issue/steps.sh" <<'STEPS'
set -eu
umask 077
python3 tools/release/release.py init "$WORK/release"
python3 tools/release/release.py issue "$WORK/release" kernel-next
cp -a "$WORK/release" "$OUT/release"
openssl version > "$OUT/openssl.version"
STEPS
    WL_GUEST_STEP_KEYS_BACK=1 WL_GUEST_STEP_RESULTS_SIZE=64M sh tools/release/guest-step-run.sh release-keys "$issue"
    mkdir -m 700 "$dest.new"
    for file in "$issue"/out/release/*; do
        case "$file" in
        *.key) install -m 600 "$file" "$dest.new/${file##*/}" ;;
        *.crt) install -m 644 "$file" "$dest.new/${file##*/}" ;;
        *) fail "the guest returned another file than keys and certificates: ${file##*/}" ;;
        esac
    done
    mv -T "$dest.new" "$dest"
    openssl_version=$(cat "$issue/out/openssl.version")
    find "$issue" -type f -name '*.key' -exec shred -u -- {} +
    rm -rf -- "$issue"
    trap - EXIT TERM INT HUP
    echo "way-release: test release hierarchy issued in the builder guest ($openssl_version)"
    ;;
issue)
    [ $# -eq 3 ] || fail 'usage: guest-issue.sh issue <folder> <name>'
    [ -s "$2/$3.key" ] && [ -s "$2/$3.crt" ] || fail "no $3 subkey in $2: the guest issues the subkeys with the hierarchy (init)"
    ;;
*) fail 'usage: guest-issue.sh init <folder> | issue <folder> <name>' ;;
esac
