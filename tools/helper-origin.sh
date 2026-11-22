#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Says, for each ELF file, which compiler made it: one line per file,
#   <file>: debian <compiler strings>    every GCC string of .comment is Debian's
#   <file>: machine <compiler strings>   any other (the development machine's, or none)
# and exits non-zero when any file is not Debian's.
#
# What it checks: the .comment section, which every object a GCC compiles carries and the
# linker merges, so a static program names its own compiler AND the one the C library's
# objects were made with (libc.a, start files). It reads no signature: a file whose
# .comment was rewritten can lie. For a static file it also refuses one whose strings name
# a machine compiler's library folder (/usr/lib/gcc/x86_64-linux-gnu/<n>/, outside a tool
# root), which a debug or assertion string can carry.
#
# Usage: sh tools/helper-origin.sh <elf>...
set -u
[ $# -ge 1 ] || { echo "usage: helper-origin.sh <elf>..." >&2; exit 2; }
status=0
for file in "$@"; do
    if ! head -c 4 -- "$file" 2>/dev/null | od -An -c | tr -d ' \n' | grep -q '^177ELF$'; then
        echo "$file: machine (not an ELF file)"
        status=1
        continue
    fi
    comment=$(prlimit --core=1:1 -- readelf -p .comment -- "$file" 2>/dev/null |
        sed -n 's/^ *\[ *[0-9a-f]*\] *//p' | grep '^GCC: ' | LC_ALL=C sort -u | tr '\n' ';')
    comment=${comment%;}
    verdict=debian
    [ -n "$comment" ] || { verdict=machine; comment="no GCC string in .comment"; }
    old_ifs=$IFS
    IFS=';'
    for line in $comment; do
        case "$line" in "GCC: (Debian "*) ;; *) verdict=machine ;; esac
    done
    IFS=$old_ifs
    if [ "$verdict" = debian ] && LC_ALL=C grep -aqE '(^|[^-a-z0-9_./])/usr/lib/gcc/x86_64-linux-gnu/[0-9]+/' -- "$file"; then
        verdict=machine
        comment="$comment; names a machine compiler folder in its strings"
    fi
    echo "$file: $verdict $comment"
    [ "$verdict" = debian ] || status=1
done
exit "$status"
