# SPDX-License-Identifier: GPL-3.0-or-later
# Which tool root is selected: the one rule for
# scripts that need its programs (BusyBox, cc, gcc, and tools/toolroot-bin/).
# Sourced once WL is the repository root; not run.
#
# toolroot_select
#   Resolves WL_TOOLROOT as env.sh does (unset or empty: local/toolroot-debian, but the guest's own
#   system, /, in a Debian builder guest by tools/builder-guest.sh's test when the tree has it;
#   relative: under WL) and sets
#     WL_TOOLROOT_SELECTED  the selected tool root by physical path (links and '.' followed);
#                           fails when the selected root does not exist
#   A selected tool root that is not a folder: a line on stderr, status 1.
#   Every selected root supplies its own programs or the caller fails (toolroot_program).
# toolroot_program <path inside the tool root> <what>
#   Prints the selected tool root's file (the path as asked, so a multi-call program sees its
#   name), once it resolves PHYSICALLY (every link followed, by the machine's /usr/bin/readlink:
#   a caller's PATH may be a test's short list) inside the selected root and is an executable
#   regular file there; fails (one stderr line, status 1) otherwise: the fetcher's line when
#   it is not there, a refusal naming both paths when it resolves outside the root.
# toolroot_library <folder inside the tool root> <what>
#   Prints the PHYSICAL path of a folder of the selected tool root (a library folder a program
#   is run with), once it lies inside the root; fails as toolroot_program does.
# toolroot_static_program <file>
#   Status 0 when <file> is a statically linked ELF executable, as the selected tool root's own
#   readelf (binutils, by toolroot_program, with that root's library folder; the guest's own in a
#   builder guest, whose root is /) reads it: type EXEC, no program interpreter (PT_INTERP) and no
#   needed library (DT_NEEDED). Never the machine's file or readelf: a clean Debian machine has
#   neither. A static-pie program (type DYN) is not static here, as file did not call it
#   "statically linked". readelf runs with LC_ALL=C and its output is read with shell builtins
#   alone, so a PATH holding only the root's usr/bin is enough; INTERP or (NEEDED) anywhere in it
#   refuses, so odd formatting can only refuse. Fails (one stderr line, status 1)
#   when the root has no readelf, when readelf cannot read the file or complains about it, and
#   when the file is not static.
# toolroot_machine_program <name> [folder to skip]
#   Prints the machine's <name> from PATH, as the PATH entry (not its link target), skipping
#   every candidate whose PHYSICAL path is in the given folder (a wrapper's own, also
#   through a link from elsewhere), in the selected tool root, or in any checkout's
#   tools/toolroot-bin.

# toolroot_in_builder_guest: tools/builder-guest.sh's test, run only when the tree has it and the
# payload's token is on the kernel command line (shell builtins up to there, as off a guest).
toolroot_in_builder_guest() {
    [ -f "$WL/tools/builder-guest.sh" ] || return 1
    read -r toolroot_cmdline < /proc/cmdline 2>/dev/null || return 1
    case " $toolroot_cmdline " in
        *" way.payload "* | *" way.payload="*) ;;
        *) return 1 ;;
    esac
    . "$WL/tools/builder-guest.sh"
    builder_guest_inside
}

toolroot_select() {
    toolroot_default_path="$WL/local/toolroot-debian"
    [ -n "${WL_TOOLROOT:-}" ] || ! toolroot_in_builder_guest || toolroot_default_path=/
    toolroot_path="${WL_TOOLROOT:-$toolroot_default_path}"
    case "$toolroot_path" in
        /*) ;;
        *) toolroot_path="$WL/$toolroot_path" ;;
    esac
    WL_TOOLROOT_SELECTED=$(cd "$toolroot_path" 2>/dev/null && pwd -P) || {
        echo "the selected tool root $toolroot_path is not a folder: run sh tools/fetch-toolroot.sh" >&2
        return 1
    }
    return 0
}

# toolroot_inside <path inside the tool root> <what>: sets toolroot_real to its physical path when
# it exists and lies inside the selected root; fails with the line otherwise.
toolroot_inside() {
    toolroot_real=$(/usr/bin/readlink -e -- "${WL_TOOLROOT_SELECTED%/}/$1" 2>/dev/null) || {
        echo "the selected tool root $WL_TOOLROOT_SELECTED has no $2 ($1): run sh tools/fetch-toolroot.sh" >&2
        return 1
    }
    # The root's prefix with its one slash ("/" for the root /), in a variable: bash matches no
    # path against "${WL_TOOLROOT_SELECTED%/}"/* when that expansion is empty.
    toolroot_prefix=${WL_TOOLROOT_SELECTED%/}/
    case "$toolroot_real" in
        "$toolroot_prefix"*) return 0 ;;
    esac
    echo "the $2 ${WL_TOOLROOT_SELECTED%/}/$1 resolves to $toolroot_real, outside the selected tool root $WL_TOOLROOT_SELECTED: refused" >&2
    return 1
}

toolroot_program() {
    toolroot_inside "$1" "$2" || return 1
    if [ ! -f "$toolroot_real" ] || [ ! -x "$toolroot_real" ]; then
        echo "the $2 ${WL_TOOLROOT_SELECTED%/}/$1 is not an executable regular file ($toolroot_real): refused" >&2
        return 1
    fi
    printf '%s\n' "${WL_TOOLROOT_SELECTED%/}/$1"
}

toolroot_library() {
    toolroot_inside "$1" "$2" || return 1
    if [ ! -d "$toolroot_real" ]; then
        echo "the $2 ${WL_TOOLROOT_SELECTED%/}/$1 is not a folder ($toolroot_real): refused" >&2
        return 1
    fi
    printf '%s\n' "$toolroot_real"
}

toolroot_static_program() {
    toolroot_readelf=$(toolroot_program usr/bin/x86_64-linux-gnu-readelf 'readelf (binutils)') || return 1
    toolroot_readelf_lib=$(toolroot_library usr/lib/x86_64-linux-gnu 'library folder') || return 1
    toolroot_elf=$(LC_ALL=C LD_LIBRARY_PATH=$toolroot_readelf_lib "$toolroot_readelf" -W -h -l -d -- "$1" 2>&1) || {
        echo "$1: not read as an ELF file by $toolroot_readelf: refused" >&2
        return 1
    }
    case "$toolroot_elf" in
        *"readelf: "*) echo "$1: $toolroot_readelf complains about it: refused" >&2; return 1 ;;
    esac
    # Read with the shell's own builtins (case, read, parameter expansion), no grep, sed or awk: a
    # caller's PATH may hold the tool root's usr/bin alone, which has none. Fail safe: odd
    # formatting can only refuse. The two signs of a linked program match ANYWHERE in the output,
    # unanchored: "INTERP" (a PT_INTERP program header) and "(NEEDED)" (a DT_NEEDED entry), whatever
    # blanks, tabs or carriage returns surround them. A static program can meet them only in a name
    # (a section named INTERP in the segment mapping, a path), and then it is refused: the safe way.
    case "$toolroot_elf" in
        *INTERP* | *"(NEEDED)"*)
            echo "$1: not a statically linked executable (by $toolroot_readelf: it has a program interpreter or a needed library)" >&2
            return 1 ;;
    esac
    # The one sign of an executable: an indented line "Type:" then "EXEC" (the ELF header's type),
    # any spaces, tabs or carriage return around the fields.
    toolroot_exec=
    while IFS= read -r toolroot_line; do
        toolroot_rest=${toolroot_line#"${toolroot_line%%[![:space:]]*}"}
        [ "$toolroot_rest" != "$toolroot_line" ] || continue
        case "$toolroot_rest" in
            Type:[[:space:]]*)
                toolroot_rest=${toolroot_rest#Type:}
                case "${toolroot_rest#"${toolroot_rest%%[![:space:]]*}"}" in
                    EXEC | EXEC[[:space:]]*) toolroot_exec=1 ;;
                esac ;;
        esac
    done <<EOF
$toolroot_elf
EOF
    [ -n "$toolroot_exec" ] || {
        echo "$1: not a statically linked executable (by $toolroot_readelf: type EXEC, no PT_INTERP, no DT_NEEDED)" >&2
        return 1
    }
}

toolroot_machine_program() {
    toolroot_skip=
    [ -z "${2:-}" ] || toolroot_skip=$(cd "$2" 2>/dev/null && pwd -P) || toolroot_skip=
    # Every PATH component in order, as the shell searches them: an empty one (leading,
    # trailing or doubled colon) is the current folder. Split by hand: field splitting on ':'
    # drops a trailing empty field.
    toolroot_rest=$PATH:
    while [ -n "$toolroot_rest" ]; do
        toolroot_dir=${toolroot_rest%%:*}
        toolroot_rest=${toolroot_rest#*:}
        [ -n "$toolroot_dir" ] || toolroot_dir=.
        [ -f "$toolroot_dir/$1" ] && [ -x "$toolroot_dir/$1" ] || continue
        # Each candidate by physical path: one that is, or leads to, a file of the skipped
        # folder (the wrapper's own folder, also as the current folder or through a link from
        # another folder) is skipped.
        toolroot_real=$(readlink -f -- "$toolroot_dir/$1") || continue
        case "$toolroot_real" in "$WL_TOOLROOT_SELECTED"/*) continue ;; esac
        # No checkout's tools/toolroot-bin is the machine's (another checkout's wrapper, reached
        # through a PATH that selects the tool root, would lead back into a wrapper).
        case "$toolroot_real" in */tools/toolroot-bin/*) continue ;; esac
        if [ -n "$toolroot_skip" ]; then
            case "$toolroot_real" in "$toolroot_skip"/*) continue ;; esac
        fi
        # The PATH entry as found, not its target: a multi-call program picks its behaviour
        # from the name it is run by.
        printf '%s\n' "$toolroot_dir/$1"
        return 0
    done
    echo "no $1 in PATH" >&2
    return 1
}
