#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copy programs with the shared libraries and the ELF loader they need into a guest
# payload, all from the selected tool root (WL_TOOLROOT, resolved as env.sh resolves it).
#
#   sh tools/toolroot-closure.sh [--tool] <program>... --into <folder> [--lib <folder>]
#       each program goes into <folder>, its libraries and loader into --lib
#       (default <folder>/lib); one line per copied file with its sha256. A program
#       after --tool is a tool-root program (the TPM emulator, even when a caller names
#       another file): under a non-default tool root it must lie inside that tool root,
#       or the copy fails; a program without --tool is one the suite built.
#   sh tools/toolroot-closure.sh --which <name>
#       prints the program of that name to close: the selected tool root's (its guest
#       runtime first), or /usr/bin/<name> under the default tool root.
#   sh tools/toolroot-closure.sh --include
#       prints the C header folder of the selected tool root (<root>/usr/include, which
#       must exist, with its linux/ and multiarch folders lying PHYSICALLY inside the
#       tool root), or /usr/include under the default tool root: where a build takes
#       the kernel headers its kernel tree does not export.
#   sh tools/toolroot-closure.sh --inside <path>...
#       under a non-default tool root, fails unless every path exists and resolves
#       physically (links and '..' followed) inside it; under the default one, only
#       that the paths exist.
#
# The DEFAULT tool root (tools/toolroot-select.sh: WL_TOOLROOT unset or empty, or the same
# folder as local/toolroot by physical path) copies what the machine's ldd names, as the suites did before this
# helper. ANY OTHER tool root goes through tools/toolroot-closure.py: libraries are
# resolved inside that tool root only (never the machine's search), the copy fails when
# a needed library is missing there (by name) or a file resolves outside it, and
# <folder>/.way-closure lists every copied file with its sha256 and tool-root path.
set -eu

here=$(cd "$(dirname -- "$0")" && pwd -P)
WL=$(cd "$here/.." && pwd)
fail() { echo "toolroot-closure: $*" >&2; exit 1; }

# The selection rule of every tool-root fallback (tools/toolroot-select.sh).
. "$WL/tools/toolroot-select.sh"
toolroot_select 2>/dev/null || {
    echo "toolroot-closure: $(toolroot_select 2>&1 >/dev/null)" >&2
    exit 1
}
root=
[ "$WL_TOOLROOT_DEFAULT" = 1 ] || root=$WL_TOOLROOT_SELECTED

# Physical containment (links and '..' followed), by the rule of toolroot-args.py.
inside() {
    prlimit --core=1:1 -- python3 -B "$here/toolroot-closure.py" --root "$root" --check-inside "$@" ||
        exit 1
}

if [ "${1:-}" = --inside ]; then
    [ $# -ge 2 ] || fail "usage: toolroot-closure.sh --inside <path>..."
    shift
    if [ -z "$root" ]; then
        for path in "$@"; do [ -e "$path" ] || fail "no $path"; done
        exit 0
    fi
    inside "$@"
    exit 0
fi

if [ "${1:-}" = --include ]; then
    [ $# -eq 1 ] || fail "usage: toolroot-closure.sh --include"
    if [ -z "$root" ]; then echo /usr/include; exit 0; fi
    [ -d "$root/usr/include/linux" ] ||
        fail "the selected tool root $root has no kernel headers (usr/include/linux): run sh tools/fetch-toolroot.sh"
    set -- "$root/usr/include" "$root/usr/include/linux"
    [ ! -e "$root/usr/include/x86_64-linux-gnu" ] || set -- "$@" "$root/usr/include/x86_64-linux-gnu"
    inside "$@"
    echo "$root/usr/include"
    exit 0
fi

if [ "${1:-}" = --which ]; then
    [ $# -eq 2 ] || fail "usage: toolroot-closure.sh --which <name>"
    case "$2" in */*|'') fail "--which takes a program name" ;; esac
    if [ -z "$root" ]; then echo "/usr/bin/$2"; exit 0; fi
    for candidate in "$root/guest/usr/bin/$2" "$root/usr/bin/$2"; do
        if [ -f "$candidate" ]; then
            real=$(readlink -f -- "$candidate")
            case "$real" in "$root"/*) echo "$candidate"; exit 0 ;; esac
            fail "$candidate resolves outside the tool root ($real)"
        fi
    done
    fail "the selected tool root $root has no $2: run sh tools/fetch-toolroot.sh"
fi

if [ -n "$root" ]; then
    exec prlimit --core=1:1 -- python3 -B "$here/toolroot-closure.py" --root "$root" "$@"
fi

# The default tool root: the machine's ldd, as before.
into= lib= programs=
while [ $# -gt 0 ]; do
    case "$1" in
        --into) [ $# -ge 2 ] || fail "--into needs a folder"; into=$2; shift 2 ;;
        --lib) [ $# -ge 2 ] || fail "--lib needs a folder"; lib=$2; shift 2 ;;
        --tool) [ $# -ge 2 ] || fail "--tool needs a program"; shift ;;
        *) programs="$programs$1
"; shift ;;
    esac
done
[ -n "$into" ] && [ -n "$programs" ] ||
    fail "usage: toolroot-closure.sh <program>... --into <folder> [--lib <folder>]"
lib=${lib:-$into/lib}
mkdir -p "$into" "$lib"
printf '%s' "$programs" | while IFS= read -r program; do
    [ -f "$program" ] || fail "no program at $program"
    cp "$program" "$into/"
    echo "toolroot-closure: ${program##*/} sha256 $(sha256sum < "$program" | cut -d' ' -f1) from $program"
    ldd "$program" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }
                          $1 ~ /^\/.*ld-linux/ { print $1 }' |
    while IFS= read -r library; do
        cp -L "$library" "$lib/"
        echo "toolroot-closure: lib/${library##*/} sha256 $(sha256sum < "$library" | cut -d' ' -f1) from $library"
    done
done
