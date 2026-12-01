#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The host side of tests/way-auditquote/guest-ukis.sh (owner decision 10): the test UKIs of the
# audit-quote and release-quote walks are assembled, and signed, in a Debian builder guest; this
# machine stages, checks what comes back and copies it.
#
# Usage: sh tests/way-auditquote/guest-ukis-run.sh <stage> <dest> [<key> <certificate>]
#   <stage>  a folder this caller made below the checkout's local/tmp, holding ukis.tsv (one UKI a
#            line: name, initramfs file name in <stage>, os-release ID, signed or unsigned, command
#            line; tab-separated), the initramfs files, bzImage and kernel.release, and optionally
#            sign/<name>.efi, files signed as they are (returned as <name>.signed.efi)
#   <dest>   the folder the returned .efi files are copied to (made when absent)
#   <key> <certificate>  the project test key, staged for the guest only when something is to be
#            signed, and the certificate every signed file is checked against here
# The builder guest boots WL_KERNEL_OUT, which the caller holds (tools/kernel-out.sh). A tool the
# guest cannot install, a file that does not match the guest's digest list, a signed file this
# certificate does not verify, an unsigned one that carries a signature, or a private byte of the
# key in anything returned fails the run loudly. Prints the guest's WAY-UKIS lines and one line
# naming the tools at their Debian versions.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
fail() { echo "way-auditquote UKIs: $*" >&2; exit 1; }
[ $# -eq 2 ] || [ $# -eq 4 ] || fail 'usage: guest-ukis-run.sh <stage> <dest> [<key> <certificate>]'
stage=$(CDPATH= cd -- "$1" && pwd && echo .) || fail "no stage folder $1"
stage=${stage%?}; stage=${stage%?}
case "$stage" in "$WL"/local/tmp/?*) ;; *) fail "the stage $stage is not below local/tmp" ;; esac
dest=$2
key=${3:-}
cert=${4:-}
[ -f "$stage/ukis.tsv" ] && [ -f "$stage/bzImage" ] && [ -f "$stage/kernel.release" ] ||
    fail "the stage $stage lacks ukis.tsv, bzImage or kernel.release"
for tool in sbverify sha256sum; do
    command -v "$tool" > /dev/null || fail "no $tool on this machine: the returned files cannot be checked"
done
signed=$(awk -F '\t' '$4 == "signed" { print $1 ".efi" }' "$stage/ukis.tsv")
unsigned=$(awk -F '\t' '$4 == "unsigned" { print $1 ".efi" }' "$stage/ukis.tsv")
if [ -d "$stage/sign" ]; then
    for file in "$stage"/sign/*.efi; do
        if [ -f "$file" ]; then
            file_base=$(basename -- "$file" .efi && echo .)
            file_base=${file_base%?}; file_base=${file_base%?}
            signed="$signed
$file_base.signed.efi"
        fi
    done
fi
signed=$(printf '%s\n' "$signed" | sed '/^$/d')
if [ -n "$signed" ]; then
    [ -f "$key" ] && [ -f "$cert" ] || fail 'something is to be signed and no project test key and certificate were given'
fi
mkdir -p "$stage/keys"
trap 'rm -f -- "$stage/keys/project.key"' EXIT
if [ -n "$signed" ]; then
    cp "$cert" "$stage/keys/project.crt"
    install -m 600 "$key" "$stage/keys/project.key"
fi
cp tests/way-auditquote/guest-ukis.sh "$stage/run.sh"
printf 'debian\n' > "$stage/bases"
log=$stage.guest.log
WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=base WL_INSTANCE_NET=1 WL_INSTANCE_RESULTS_SIZE=768M \
    WL_VM_MEMORY=3072 WL_VM_SECONDS=1200 sh tools/instance/run-instance.sh "$stage" > "$log" 2>&1 || {
    grep -E 'WAY-|run-instance:' "$log" | tail -n 20 >&2; fail "the builder guest failed (its log: $log)"; }
rm -f -- "$stage/keys/project.key"
grep -E '^WAY-UKIS ' "$log"
[ "$(grep -c '^WAY-UKIS made in the guest' "$log")" = 1 ] || fail "the builder guest did not end its work (its log: $log)"
results=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$log" | tail -n 1)
case "$results" in "$WL"/local/tmp/*) ;; *) fail 'invalid results folder' ;; esac
(cd "$results/ukis" && prlimit --core=1:1 -- sha256sum --quiet --strict -c ukis.sha256) ||
    fail 'a returned file does not match the guest digest list'
for name in $signed $unsigned; do
    grep -q "  $name\$" "$results/ukis/ukis.sha256" || fail "$name did not come back"
done
if [ -n "$signed" ]; then
    toolroot_python_core --site tools/key-absent.py "$key" "$results" > /dev/null ||
        fail "the project test key's private bytes are in what the guest returned"
fi
for name in $signed; do
    sbverify --cert "$cert" "$results/ukis/$name" > /dev/null 2>&1 || fail "$name is not signed by the project key"
done
for name in $unsigned; do
    ! sbverify --list "$results/ukis/$name" 2>&1 | grep -q '^signature [0-9]' || fail "$name came back signed"
done
mkdir -p "$dest"
for name in $signed $unsigned; do
    cp "$results/ukis/$name" "$dest/$name.new"
    mv "$dest/$name.new" "$dest/$name"
done
echo "way-auditquote UKIs: made in the builder guest ($(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$results/ukis/tools.tsv" | sed 's/ $//'))"
