#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copy programs with the shared libraries and the ELF loader they need into a guest
# payload, all from the selected tool root (WL_TOOLROOT, resolved as env.sh resolves it).
#
#   sh tools/toolroot-closure.sh [--tool] <program>... --into <folder> [--lib <folder>]
#       each program goes into <folder>, its libraries and loader into --lib
#       (default <folder>/lib); one line per copied file with its sha256. A program
#       after --tool is a tool-root program (the TPM emulator, even when a caller names
#       another file): it must lie inside the selected tool root,
#       or the copy fails; a program without --tool is one the suite built.
#   sh tools/toolroot-closure.sh --which <name>
#       prints the program of that name to close from the selected tool root (its guest
#       runtime first).
#   sh tools/toolroot-closure.sh --include
#       prints the C header folder of the selected tool root (<root>/usr/include, which
#       must exist, with its linux/ and multiarch folders lying PHYSICALLY inside the
#       tool root): where a build takes
#       the kernel headers its kernel tree does not export.
#   sh tools/toolroot-closure.sh --inside <path>...
#       fails unless every path exists and resolves physically (links and '..' followed)
#       inside the selected tool root.
#
# Every selection goes through tools/toolroot-closure.py: libraries are
# resolved inside that tool root only (never the machine's search), the copy fails when
# a needed library is missing there (by name) or a file resolves outside it, and
# <folder>/.way-closure lists every copied file with its sha256 and tool-root path.
set -eu

here=$(CDPATH= cd -P -- "${0%"${0##*/}"}." && pwd -P && echo .)
here=${here%?}; here=${here%?}
WL=$(CDPATH= cd -P -- "$here/.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
fail() { echo "toolroot-closure: $*" >&2; exit 1; }

# The shared tool-root selection rule (tools/toolroot-select.sh).
. "$WL/tools/toolroot-select.sh"
toolroot_select 2>/dev/null || {
    echo "toolroot-closure: $(toolroot_select 2>&1 >/dev/null)" >&2
    exit 1
}
root=$WL_TOOLROOT_SELECTED

# Physical containment (links and '..' followed), by the rule of toolroot-args.py.
inside() {
    prlimit --core=1:1 -- python3 -B "$here/toolroot-closure.py" --root "$root" --check-inside "$@" ||
        exit 1
}

if [ "${1:-}" = --inside ]; then
    [ $# -ge 2 ] || fail "usage: toolroot-closure.sh --inside <path>..."
    shift
    inside "$@"
    exit 0
fi

if [ "${1:-}" = --include ]; then
    [ $# -eq 1 ] || fail "usage: toolroot-closure.sh --include"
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
    for candidate in "$root/guest/usr/bin/$2" "$root/usr/bin/$2"; do
        if [ -f "$candidate" ]; then
            real=$(readlink -f -- "$candidate" && echo .) || fail "$candidate cannot be resolved"
            real=${real%?}; real=${real%?}
            case "$real" in "$root"/*) echo "$candidate"; exit 0 ;; esac
            fail "$candidate resolves outside the tool root ($real)"
        fi
    done
    fail "the selected tool root $root has no $2: run sh tools/fetch-toolroot.sh"
fi

exec prlimit --core=1:1 -- python3 -B "$here/toolroot-closure.py" --root "$root" "$@"
