#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Says, for each ELF file, which toolchain made it, from its .comment section (every object a
# GCC or rustc compiles carries its compiler's string there and the linker merges them, so a
# static program names its own compiler AND the ones its C library and static libraries were
# made with). One line per file, every distinct string after the verdict:
#   <file>: debian | <string> | ...    every string matches tools/helper-origin.debian
#   <file>: machine | <string> | ...   a string matches none (the development machine's or
#                                      another toolchain), any string begins 'Linker:' (a
#                                      linker that names itself there, as the machine's
#                                      Rust toolchain's does), or the file is not ELF
#   <file>: unknown                    no .comment string at all (stripped of it, or not made
#                                      by a compiler that writes one): never counted Debian's
# Exit status 0 only when every file is debian.
#
# What it can honestly check: the strings, nothing signed (a rewritten .comment can lie). A
# debian verdict also needs the file's strings to name no machine compiler's own folder
# (/usr/lib/gcc/x86_64-linux-gnu/<n>/ outside a tool root), which a debug or assertion
# string can carry.
#
# The .comment section is read with the selected tool root's readelf (tools/toolroot-select.sh,
# as the wrappers choose their programs), never the machine's: a clean machine may have none.
#
# Usage: sh tools/helper-origin.sh <elf>...
set -u
[ $# -ge 1 ] || { echo "usage: helper-origin.sh <elf>..." >&2; exit 2; }
HERE=$(CDPATH= cd -- "${0%"${0##*/}"}." && pwd && echo .)
HERE=${HERE%?}; HERE=${HERE%?}
PATTERNS=${WL_HELPER_ORIGIN_PATTERNS:-$HERE/helper-origin.debian}
[ -f "$PATTERNS" ] || { echo "helper-origin: $PATTERNS is missing" >&2; exit 2; }
WL=$(CDPATH= cd -- "$HERE/.." && pwd && echo .)
WL=${WL%?}; WL=${WL%?}
. "$HERE/toolroot-select.sh"
toolroot_select || exit 2
readelf=$(toolroot_program usr/bin/x86_64-linux-gnu-readelf readelf && echo .) || exit 2
readelf=${readelf%?}; readelf=${readelf%?}
readelf_libs=$(toolroot_library usr/lib/x86_64-linux-gnu "library folder" && echo .) || exit 2
readelf_libs=${readelf_libs%?}; readelf_libs=${readelf_libs%?}

debian_string() {
    while IFS= read -r pattern; do
        case "$pattern" in ''|'#'*) continue ;; esac
        # shellcheck disable=SC2254
        case "$1" in $pattern) return 0 ;; esac
    done < "$PATTERNS"
    return 1
}

status=0
for file in "$@"; do
    if ! head -c 4 -- "$file" 2>/dev/null | od -An -c | tr -d ' \n' | grep -q '^177ELF$'; then
        echo "$file: machine | not an ELF file"
        status=1
        continue
    fi
    strings_file=$(mktemp) || exit 2
    LD_LIBRARY_PATH=$readelf_libs prlimit --core=1:1 -- "$readelf" -p .comment -- "$file" 2>/dev/null |
        sed -n 's/^ *\[ *[0-9a-f]*\] *//p' | LC_ALL=C sort -u > "$strings_file"
    verdict=unknown
    line=
    while IFS= read -r string; do
        [ -n "$string" ] || continue
        line="$line | $string"
        case "$string" in Linker:*) verdict=machine; continue ;; esac
        if debian_string "$string"; then
            [ "$verdict" = machine ] || verdict=debian
        else
            verdict=machine
        fi
    done < "$strings_file"
    rm -f -- "$strings_file"
    if [ "$verdict" = debian ] &&
        LC_ALL=C grep -aqE '(^|[^-a-z0-9_./])/usr/lib/gcc/x86_64-linux-gnu/[0-9]+/' -- "$file"; then
        verdict=machine
        line="$line | (its strings name a machine compiler folder)"
    fi
    echo "$file: $verdict$line"
    [ "$verdict" = debian ] || status=1
done
exit "$status"
