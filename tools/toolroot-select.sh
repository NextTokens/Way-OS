# SPDX-License-Identifier: GPL-3.0-or-later
# Which tool root is selected: the one rule for
# scripts that need its programs (BusyBox, cc, gcc, and tools/toolroot-bin/).
# Sourced once WL is the repository root; not run.
#
# toolroot_select
#   Resolves WL_TOOLROOT as env.sh does (unset or empty: local/toolroot-debian, but the guest's own
#   system, /, in a Debian builder guest by tools/builder-guest.sh's test when the tree has it;
#   relative: under WL) and sets
#     WL_TOOLROOT_SELECTED  the selected tool root by physical path (CDPATH= cd -P --, following
#                           every symlink and '..' physically like open() and toolroot_select.py's
#                           os.path.realpath, preserving trailing newlines); fails when the
#                           selected root does not exist
#   A selected tool root that is not a folder: a line on stderr, status 1.
#   Every selected root supplies its own programs or the caller fails (toolroot_program).
# toolroot_program <path inside the tool root> <what>
#   Prints the selected tool root's file (the path as asked, so a multi-call program sees its
#   name), once it resolves PHYSICALLY (every link followed, by the machine's /usr/bin/readlink:
#   a caller's PATH may be a test's short list) inside the selected root and is an executable
#   regular file there, and, physically outside host-run/ (whose programs run only through host-run's own
#   loader by path, toolroot_python), runs on the root's own loader (toolroot_own_loader); fails
#   (one stderr line, status 1) otherwise: the fetcher's line when it is not there, a refusal
#   naming both paths when it resolves outside the root.
# toolroot_sh <script> [args...] / toolroot_sh_exec <script> [args...]
#   Run (or exec) a tools/toolroot-bin script on the selected tool root's own static busybox sh,
#   never the machine's sh (decision 23: nothing of the machine on the Rust build path); a root of
#   / (the builder guest, whose own system is the tool root) runs it on its own /bin/sh. Selects the
#   root first. The Rust wrappers (rustc, rustc-kernel, cargo-kernel) refuse any other shell
#   (toolroot_require_own_sh), so every caller starts them this way.
# toolroot_require_own_sh <name>
#   Status 0 when the shell running the caller is the selected root's busybox (the same file, by
#   device and inode of /proc/<shell>/exe), or the root is /; one refusal line, status 1, otherwise.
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
# toolroot_own_loader <file> <what>
#   A program of the selected tool root runs on the root's own loader, or not at all. A script
#   (its first line begins with #!) and a static ELF program name no loader and pass. Any other
#   file must be an ELF64 x86-64 program whose loader (PT_INTERP, which the kernel loads for it)
#   is exactly <root>/host-loader/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2, a regular file
#   (no link on its path) whose SHA-256 host-loader/SEALED records, with SEALED's location the
#   selected root and SEALED listing the program by its own path inside the root (a link
#   followed: tools/fetch-toolroot.py and
#   tools/toolroot-loader.py rewrite the host section so). Everything else fails CLOSED (stderr
#   line naming the fetcher, status 1): the machine's loader (a root fetched before that
#   rewrite), a moved root, a link to another loader of the root (guest/'s and host-run/'s
#   search the machine's folders), a file it cannot read (execute-only, truncated), a reader
#   that fails. The file is read with the root's own static busybox (usr/bin/busybox: od,
#   sha256sum) by its absolute path and shell builtins, never a program of the machine or of
#   PATH, so the check holds with PATH=<root>/usr/bin and inside an execution jail of the root;
#   nothing of the program runs. A root of / (the builder guest's own system) holds every loader
#   and is not checked.
# toolroot_host_env
#   The character set modules of the selected root's host programs are the root's own:
#   GCONV_PATH names <root>/host-loader's gconv folder. Without it the root's C library has only
#   the character sets it builds in (its built-in module folder and cache name no file:
#   tools/toolroot-loader.py), so mtools has no codepage 850. Only for a run whose
#   every program is the root's (the C compiler and what it starts, ar, openssl): a program of
#   the machine given it would load Debian's modules into the machine's C library. A root of /
#   is left alone.
# There is no helper that finds the machine's own program: no wrapper hands work to the
#   machine's compiler, linker or toolchain (docs/DECISIONS.md, decision 22).

# Clear inherited shell functions (e.g. bash BASH_FUNC_cd%% / BASH_FUNC_pwd%% /
# BASH_FUNC_readlink%%) that could override builtins or commands this helper relies on, and clear
# every internal helper variable on source so inherited environment state cannot skip validation
# or steer the tool-root Python fallback.
case "${BASH_VERSION:-}" in
    ?*)
        builtin unset -f unset command cd pwd readlink realpath grep echo printf read return exec exit test '[' true builder_guest_inside 2>/dev/null || true
        command unset -f builtin unset command cd pwd readlink realpath grep echo printf read return exec exit test '[' true builder_guest_inside 2>/dev/null || true ;;
    *)
        unset -f command cd pwd readlink realpath grep echo printf read return exec exit test '[' true builder_guest_inside 2>/dev/null || true ;;
esac
unset toolroot_cmdline toolroot_default_path toolroot_path \
    toolroot_target toolroot_real toolroot_dir toolroot_base toolroot_rdir \
    toolroot_rc toolroot_inside_py toolroot_py_ok toolroot_prefix \
    toolroot_readelf toolroot_readelf_lib toolroot_elf toolroot_exec \
    toolroot_line toolroot_rest \
    toolroot_py_ready toolroot_py_root toolroot_py_hphys toolroot_py_prefix \
    toolroot_py_has_libc toolroot_py_has_py toolroot_py_has_crypto toolroot_py_pkg \
    toolroot_py_bdir toolroot_py_libs toolroot_py_ddir toolroot_py_dir \
    toolroot_py_bin toolroot_py_loader toolroot_py_conf toolroot_py_modules \
    toolroot_py_engines toolroot_py_crypto_root toolroot_py_site toolroot_py_obj toolroot_py_list \
    toolroot_py_lib toolroot_py_arrow toolroot_py_path \
    toolroot_root toolroot_first toolroot_bb toolroot_bb_dir toolroot_hdr toolroot_file \
    toolroot_what toolroot_prog_real toolroot_phoff toolroot_phnum toolroot_ph toolroot_interps \
    toolroot_ioff toolroot_isize toolroot_loader toolroot_named toolroot_want toolroot_shown \
    toolroot_ldir toolroot_phys toolroot_sealed toolroot_rel toolroot_seal_loc toolroot_seal_ld \
    toolroot_seal_prog toolroot_new toolroot_old toolroot_sum toolroot_text toolroot_byte \
    toolroot_gconv toolroot_uid_key toolroot_uid_a toolroot_uid_b toolroot_uid_c toolroot_uid_d \
    toolroot_uid_more toolroot_uid_one toolroot_uid_ordinary

# toolroot_in_builder_guest: tools/builder-guest.sh's test, run only when the tree has it, the
# payload's token is on the kernel command line, and this process may be root (shell builtins up
# to there, as off a guest). Every instance carries the token (the clean Debian VM too, whose steps
# run as its ordinary user), and the test's first step runs /usr/bin/id: a process whose four uids
# are all not 0 (the Uid: line of /proc/self/status, which the shell opens itself) is no builder
# guest, and stops before it. Anything else leaves the decision to the test, as before.
toolroot_in_builder_guest() {
    [ -f "$WL/tools/builder-guest.sh" ] || return 1
    read -r toolroot_cmdline < /proc/cmdline 2>/dev/null || return 1
    case " $toolroot_cmdline " in
        *" way.payload "* | *" way.payload="*) ;;
        *) return 1 ;;
    esac
    # The early stop is taken ONLY on a Uid: line of exactly four fields (real, effective, saved,
    # filesystem uid), each all digits and none of them 0: a saved uid of 0 can regain root.
    # Anything else (a status that cannot be read, no Uid: line, a field missing, extra or not all
    # digits, any uid 0) goes on to the full test. Errors are redirected first, so a status that
    # cannot be opened says nothing.
    toolroot_uid_ordinary=
    { while read -r toolroot_uid_key toolroot_uid_a toolroot_uid_b toolroot_uid_c toolroot_uid_d toolroot_uid_more; do
          [ "$toolroot_uid_key" = Uid: ] || continue
          if [ -z "$toolroot_uid_more" ]; then
              toolroot_uid_ordinary=1
              for toolroot_uid_one in "$toolroot_uid_a" "$toolroot_uid_b" "$toolroot_uid_c" "$toolroot_uid_d"; do
                  case "$toolroot_uid_one" in
                      '' | *[!0-9]*) toolroot_uid_ordinary= ;;
                      *[1-9]*) ;;
                      *) toolroot_uid_ordinary= ;;
                  esac
              done
          fi
          break
      done; } 2>/dev/null < /proc/self/status || toolroot_uid_ordinary=
    [ -z "$toolroot_uid_ordinary" ] || return 1
    . "$WL/tools/builder-guest.sh"
    builder_guest_inside "$WL/tools"
}

toolroot_select() {
    toolroot_default_path="$WL/local/toolroot-debian"
    [ -n "${WL_TOOLROOT:-}" ] || ! toolroot_in_builder_guest || toolroot_default_path=/
    toolroot_path="${WL_TOOLROOT:-$toolroot_default_path}"
    case "$toolroot_path" in
        /*) ;;
        *) toolroot_path="$WL/$toolroot_path" ;;
    esac
    WL_TOOLROOT_SELECTED=$(CDPATH= cd -P -- "$toolroot_path" 2>/dev/null && pwd -P && echo .) || {
        echo "the selected tool root $toolroot_path is not a folder: run sh tools/fetch-toolroot.sh" >&2
        return 1
    }
    WL_TOOLROOT_SELECTED=${WL_TOOLROOT_SELECTED%?}
    WL_TOOLROOT_SELECTED=${WL_TOOLROOT_SELECTED%?}
    return 0
}

# toolroot_inside <path inside the tool root> <what>: sets toolroot_real to its physical path when
# it exists and lies inside the selected root; fails with the line otherwise.
# Directories and non-symlink regular entries resolve via shell builtins (cd -P / pwd -P) so no
# host program is spawned; symlinks use /usr/bin/readlink -e, or the tool root's own host-run
# python3.13 when an enclosing Landlock jail blocks /usr/bin/readlink (status 126). Every command
# substitution appends a sentinel line ('.') and strips the last two characters so trailing
# newlines in directory or file names are never stripped.
toolroot_inside() {
    toolroot_target="${WL_TOOLROOT_SELECTED%/}/$1"
    toolroot_real=
    if [ -d "$toolroot_target" ]; then
        if toolroot_real=$(CDPATH= cd -P -- "$toolroot_target" 2>/dev/null && pwd -P && echo .); then
            toolroot_real=${toolroot_real%?}
            toolroot_real=${toolroot_real%?}
        else
            toolroot_real=
        fi
    elif [ ! -L "$toolroot_target" ] && [ -e "$toolroot_target" ]; then
        toolroot_dir=${toolroot_target%/*}
        toolroot_base=${toolroot_target##*/}
        if toolroot_rdir=$(CDPATH= cd -P -- "${toolroot_dir:-/}" 2>/dev/null && pwd -P && echo .); then
            toolroot_rdir=${toolroot_rdir%?}
            toolroot_rdir=${toolroot_rdir%?}
            toolroot_real="${toolroot_rdir%/}/$toolroot_base"
        fi
    else
        toolroot_rc=0
        toolroot_real=$(/usr/bin/readlink -e -- "$toolroot_target" 2>/dev/null && echo .) || toolroot_rc=$?
        if [ "$toolroot_rc" -eq 0 ]; then
            toolroot_real=${toolroot_real%?}
            toolroot_real=${toolroot_real%?}
        else
            toolroot_real=
        fi
        if [ "$toolroot_rc" -eq 126 ] && [ "${toolroot_inside_py:-0}" != 1 ]; then
            toolroot_inside_py=1
            toolroot_py_ok=0
            if { [ "${toolroot_py_ready:-0}" = 1 ] && [ "${toolroot_py_root:-}" = "$WL_TOOLROOT_SELECTED" ]; } ||
                toolroot_python_prepare 2>/dev/null; then
                toolroot_py_ok=1
            fi
            toolroot_inside_py=0
            if [ "$toolroot_py_ok" = 1 ]; then
                if toolroot_real=$(toolroot_python -c '
import os, sys
try:
    sys.stdout.write(os.path.realpath(sys.argv[1], strict=True) + "\n.\n")
except OSError:
    sys.exit(1)
' "$toolroot_target" 2>/dev/null); then
                    toolroot_real=${toolroot_real%?}
                    toolroot_real=${toolroot_real%?}
                else
                    toolroot_real=
                fi
            fi
        fi
    fi
    if [ -z "$toolroot_real" ]; then
        echo "the selected tool root $WL_TOOLROOT_SELECTED has no $2 ($1): run sh tools/fetch-toolroot.sh" >&2
        return 1
    fi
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
    # host-run/ by its physical path (toolroot_inside's toolroot_real), not by the name asked.
    case "$toolroot_real" in
        "${WL_TOOLROOT_SELECTED%/}/host-run/"*) ;;
        *) toolroot_own_loader "${WL_TOOLROOT_SELECTED%/}/$1" "$2" || return 1 ;;
    esac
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
    toolroot_readelf=$(toolroot_program usr/bin/x86_64-linux-gnu-readelf 'readelf (binutils)' && echo .) || return 1
    toolroot_readelf=${toolroot_readelf%?}; toolroot_readelf=${toolroot_readelf%?}
    toolroot_readelf_lib=$(toolroot_library usr/lib/x86_64-linux-gnu 'library folder' && echo .) || return 1
    toolroot_readelf_lib=${toolroot_readelf_lib%?}; toolroot_readelf_lib=${toolroot_readelf_lib%?}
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

toolroot_own_loader_fail() { # <file> <what> <reason>
    echo "the selected tool root $WL_TOOLROOT_SELECTED has a $2 ($1) $3: run sh tools/fetch-toolroot.sh" >&2
    return 1
}

toolroot_own_loader_text() { # <decimal bytes...>: the printable ASCII they spell up to a NUL
    toolroot_text=
    for toolroot_byte do
        [ "$toolroot_byte" != 0 ] || break
        if [ "$toolroot_byte" -ge 32 ] && [ "$toolroot_byte" -le 126 ]; then
            toolroot_text=$toolroot_text$(printf "\\$(printf '%03o' "$toolroot_byte")")
        else
            toolroot_text="$toolroot_text?"
        fi
    done
    printf '%s' "$toolroot_text"
}

toolroot_own_loader_phys() { # <folder>: its physical path in toolroot_phys, a trailing newline kept
    toolroot_phys=$(CDPATH= cd -P -- "$1" 2>/dev/null && pwd -P && echo .) || toolroot_phys=
    [ -z "$toolroot_phys" ] || { toolroot_phys=${toolroot_phys%?}; toolroot_phys=${toolroot_phys%?}; }
    [ -n "$toolroot_phys" ] || return 1
}

toolroot_own_loader() {
    [ "$WL_TOOLROOT_SELECTED" != / ] || return 0
    toolroot_root=$WL_TOOLROOT_SELECTED
    if [ ! -f "$1" ] || [ ! -r "$1" ]; then
        toolroot_own_loader_fail "$1" "$2" "that cannot be read, so its loader cannot be checked"
        return 1
    fi
    toolroot_first=
    IFS= read -r toolroot_first < "$1" || :
    case "$toolroot_first" in '#!'*) return 0 ;; esac
    # The root's own reader: a regular file in the root's usr/bin, no link on its path.
    toolroot_bb=$toolroot_root/usr/bin/busybox
    toolroot_bb_dir=
    ! toolroot_own_loader_phys "$toolroot_root/usr/bin" || toolroot_bb_dir=$toolroot_phys
    if [ "$toolroot_bb_dir" != "$toolroot_root/usr/bin" ] || [ ! -f "$toolroot_bb" ] || [ -L "$toolroot_bb" ] ||
       [ ! -x "$toolroot_bb" ]; then
        toolroot_own_loader_fail "$1" "$2" "that cannot be checked: the root has no static busybox (usr/bin/busybox) to read it with"
        return 1
    fi
    # The ELF header: magic, ELF64, little-endian, x86-64, the program header table.
    toolroot_hdr=$("$toolroot_bb" od -An -v -t u1 -N 64 -- "$1" 2>/dev/null) || {
        toolroot_own_loader_fail "$1" "$2" "whose headers the root's busybox od cannot read"
        return 1
    }
    set -- "$1" "$2" $toolroot_hdr
    [ $# -ge 6 ] && [ "$3 $4 $5 $6" = "127 69 76 70" ] || {
        toolroot_own_loader_fail "$1" "$2" "that is neither a script nor an ELF program"
        return 1
    }
    [ $# -eq 66 ] && [ "$7 $8" = "2 1" ] && [ "${21} ${22}" = "62 0" ] &&
        [ "${39}${40}${41}${42}" = 0000 ] && [ "${57} ${58}" = "56 0" ] || {
        toolroot_own_loader_fail "$1" "$2" "whose ELF header is truncated or not an x86-64 ELF64 one"
        return 1
    }
    toolroot_file=$1 toolroot_what=$2
    # The program's own path (a link followed), inside the root: the name SEALED lists.
    # (busybox realpath takes no '--'; the path is absolute, so no option can be read from it)
    toolroot_prog_real=
    case "$toolroot_file" in
        /*) toolroot_prog_real=$("$toolroot_bb" realpath "$toolroot_file" 2>/dev/null && echo .) || toolroot_prog_real=
            toolroot_prog_real=${toolroot_prog_real%?}; toolroot_prog_real=${toolroot_prog_real%?} ;;
    esac
    case "$toolroot_prog_real" in
        "$toolroot_root"/*) ;;
        *) toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "that does not resolve inside the root ($toolroot_prog_real)"
           return 1 ;;
    esac
    toolroot_phoff=$(( ${35} + ${36} * 256 + ${37} * 65536 + ${38} * 16777216 ))
    toolroot_phnum=$(( ${59} + ${60} * 256 ))
    toolroot_ph=$("$toolroot_bb" od -An -v -t u4 -j "$toolroot_phoff" -N $((toolroot_phnum * 56)) -- "$toolroot_file" 2>/dev/null) || {
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "whose program headers the root's busybox od cannot read"
        return 1
    }
    set -- $toolroot_ph
    [ $# -eq $((toolroot_phnum * 14)) ] || {
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "whose program headers are truncated"
        return 1
    }
    toolroot_interps=0 toolroot_ioff= toolroot_isize=
    while [ $# -ge 14 ]; do
        if [ "$1" = 3 ]; then
            toolroot_interps=$((toolroot_interps + 1))
            [ "$4" = 0 ] && [ "${10}" = 0 ] && [ "$9" -ge 2 ] && [ "$9" -le 4096 ] || {
                toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "whose loader entry is out of bounds"
                return 1
            }
            toolroot_ioff=$3 toolroot_isize=$9
        fi
        shift 14
    done
    [ "$toolroot_interps" -le 1 ] || {
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "that names more than one loader"
        return 1
    }
    # A static program loads nothing.
    [ "$toolroot_interps" = 1 ] || return 0
    toolroot_loader=$toolroot_root/host-loader/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
    toolroot_named=$("$toolroot_bb" od -An -v -t u1 -j "$toolroot_ioff" -N "$toolroot_isize" -- "$toolroot_file" 2>/dev/null) || {
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "whose loader name the root's busybox od cannot read"
        return 1
    }
    toolroot_want=$(printf '%s' "$toolroot_loader" | "$toolroot_bb" od -An -v -t u1 2>/dev/null) || {
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "that cannot be checked: the root's busybox od fails"
        return 1
    }
    set -- $toolroot_named
    [ $# -eq "$toolroot_isize" ] || {
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "whose loader name is truncated"
        return 1
    }
    # $(echo ...) joins both byte lists with single spaces; the name ends in one NUL.
    if [ "$(echo $toolroot_named)" != "$(echo $toolroot_want) 0" ]; then
        toolroot_shown=$(toolroot_own_loader_text $toolroot_named)
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "that runs on the loader $toolroot_shown, not the root's own ($toolroot_loader)"
        return 1
    fi
    # The loader: a regular file, no link on its path, the one SEALED records.
    toolroot_ldir=
    ! toolroot_own_loader_phys "${toolroot_loader%/*}" || toolroot_ldir=$toolroot_phys
    if [ "$toolroot_ldir" != "${toolroot_loader%/*}" ] || [ ! -f "$toolroot_loader" ] || [ -L "$toolroot_loader" ]; then
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "whose loader $toolroot_loader is not a regular file of the root (missing, or a link)"
        return 1
    fi
    toolroot_sealed=$toolroot_root/host-loader/SEALED
    toolroot_rel=${toolroot_prog_real#"$toolroot_root"/}
    toolroot_seal_loc= toolroot_seal_ld= toolroot_seal_prog=
    if [ -f "$toolroot_sealed" ] && [ ! -L "$toolroot_sealed" ]; then
        { IFS= read -r toolroot_seal_loc || :
          while read -r toolroot_new toolroot_old toolroot_path; do
              [ "$toolroot_path" != host-loader/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 ] || toolroot_seal_ld=$toolroot_new
              [ "$toolroot_path" != "$toolroot_rel" ] || toolroot_seal_prog=1
          done; } < "$toolroot_sealed"
    fi
    if [ "$toolroot_seal_loc" != "location $toolroot_root" ] || [ -z "$toolroot_seal_ld" ] || [ -z "$toolroot_seal_prog" ]; then
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "that host-loader/SEALED does not record as rewritten for this root's location"
        return 1
    fi
    toolroot_sum=$("$toolroot_bb" sha256sum -- "$toolroot_loader" 2>/dev/null) || toolroot_sum=
    if [ -z "$toolroot_sum" ] || [ "${toolroot_sum%% *}" != "$toolroot_seal_ld" ]; then
        toolroot_own_loader_fail "$toolroot_file" "$toolroot_what" "whose loader $toolroot_loader is not the one host-loader/SEALED records"
        return 1
    fi
    return 0
}

toolroot_host_env() {
    [ "$WL_TOOLROOT_SELECTED" != / ] || return 0
    # The time zone of the root's programs: UTC, named by rule (no file is read), whatever the
    # caller set: their C library would read the machine's /etc/localtime, or a zone file of the
    # machine's /usr/share/zoneinfo for a TZ that names one.
    TZ=UTC0
    export TZ
    # Machine configuration the root's programs would read by name: none for e2fsck and libblkid,
    # the root's own Debian file for mtools (MTOOLSRC: no ~/.mtoolsrc either).
    E2FSCK_CONFIG=/dev/null BLKID_FILE=/dev/null BLKID_CONF=/dev/null MTOOLSRC=/dev/null
    [ ! -f "$WL_TOOLROOT_SELECTED/etc/mtools.conf" ] || [ -L "$WL_TOOLROOT_SELECTED/etc/mtools.conf" ] ||
        MTOOLSRC=$WL_TOOLROOT_SELECTED/etc/mtools.conf
    export E2FSCK_CONFIG BLKID_FILE BLKID_CONF MTOOLSRC
    toolroot_gconv=$WL_TOOLROOT_SELECTED/host-loader/usr/lib/x86_64-linux-gnu/gconv
    [ -d "$toolroot_gconv" ] && [ ! -L "$toolroot_gconv" ] || return 0
    GCONV_PATH=$toolroot_gconv
    export GCONV_PATH
}

# toolroot_python_prepare
#   Locates the selected tool root's own [host-run] Python 3.13 and its Debian ELF loader
#   through the contained toolroot_library and toolroot_program helpers (zero PATH lookup; never
#   /usr/bin/python3 or a caller's venv). Verifies host-run/MANIFEST lists libc6 and python3.13,
#   that host-run/usr/bin, host-run/usr/lib/x86_64-linux-gnu, host-run/usr/lib/python3.13/lib-dynload,
#   python3.13 and ld-linux-x86-64.so.2 resolve physically inside <root>/host-run as regular
#   non-symlink executables, and that ld.so --list resolves every shared library inside
#   <root>/host-run. Fails closed otherwise.
toolroot_python_prepare() {
    toolroot_py_ready=0
    toolroot_py_root=
    toolroot_py_crypto_root=
    toolroot_py_bin=
    toolroot_py_loader=
    toolroot_py_libs=
    toolroot_py_hphys=
    toolroot_py_hphys=$(toolroot_library host-run "host-run folder" && echo .) || return 1
    toolroot_py_hphys=${toolroot_py_hphys%?}
    toolroot_py_hphys=${toolroot_py_hphys%?}
    toolroot_py_prefix=${WL_TOOLROOT_SELECTED%/}/
    case "$toolroot_py_hphys" in
        "${toolroot_py_prefix}host-run") ;;
        *) echo "host-run (${toolroot_py_prefix}host-run) resolves outside $WL_TOOLROOT_SELECTED: refused" >&2; return 1 ;;
    esac
    if [ ! -f "$toolroot_py_hphys/MANIFEST" ] || [ -L "$toolroot_py_hphys/MANIFEST" ]; then
        echo "the selected tool root $WL_TOOLROOT_SELECTED has no host-run/MANIFEST (needed for python3.13): run sh tools/fetch-toolroot.sh" >&2
        return 1
    fi
    toolroot_py_has_libc=0 toolroot_py_has_py=0
    while read -r toolroot_py_pkg _rest; do
        [ "$toolroot_py_pkg" != libc6 ] || toolroot_py_has_libc=1
        [ "$toolroot_py_pkg" != python3.13 ] || toolroot_py_has_py=1
    done < "$toolroot_py_hphys/MANIFEST"
    if [ "$toolroot_py_has_libc" != 1 ] || [ "$toolroot_py_has_py" != 1 ]; then
        echo "the selected tool root $WL_TOOLROOT_SELECTED lacks libc6 or python3.13 in host-run/MANIFEST: run sh tools/fetch-toolroot.sh" >&2
        return 1
    fi
    toolroot_py_bdir=$(toolroot_library host-run/usr/bin "host-run/usr/bin" && echo .) || return 1
    toolroot_py_bdir=${toolroot_py_bdir%?}; toolroot_py_bdir=${toolroot_py_bdir%?}
    toolroot_py_libs=$(toolroot_library host-run/usr/lib/x86_64-linux-gnu "host-run library folder" && echo .) || return 1
    toolroot_py_libs=${toolroot_py_libs%?}; toolroot_py_libs=${toolroot_py_libs%?}
    toolroot_py_ddir=$(toolroot_library host-run/usr/lib/python3.13/lib-dynload "host-run python3.13 lib-dynload" && echo .) || return 1
    toolroot_py_ddir=${toolroot_py_ddir%?}; toolroot_py_ddir=${toolroot_py_ddir%?}
    for toolroot_py_dir in "$toolroot_py_bdir" "$toolroot_py_libs" "$toolroot_py_ddir"; do
        case "$toolroot_py_dir" in
            "$toolroot_py_hphys"/*) ;;
            *) echo "host-run folder $toolroot_py_dir resolves outside $toolroot_py_hphys: refused" >&2; return 1 ;;
        esac
    done
    toolroot_py_bin=$(toolroot_program host-run/usr/bin/python3.13 "host-run python3.13" && echo .) || return 1
    toolroot_py_bin=${toolroot_py_bin%?}; toolroot_py_bin=${toolroot_py_bin%?}
    toolroot_py_loader=$(toolroot_program host-run/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "host-run Debian loader" && echo .) || return 1
    toolroot_py_loader=${toolroot_py_loader%?}; toolroot_py_loader=${toolroot_py_loader%?}
    if [ -L "$toolroot_py_bin" ]; then
        echo "the host-run python3.13 $toolroot_py_bin is a symbolic link: refused" >&2
        return 1
    fi
    if [ -L "$toolroot_py_loader" ]; then
        echo "the host-run Debian loader $toolroot_py_loader is a symbolic link: refused" >&2
        return 1
    fi
    # Verify ld.so --list closure for python3.13 AND every C extension module imported by
    # toolroot-args.py, toolroot-jail.py and the wrappers (_ctypes -> libffi, _bz2 -> libbz2,
    # _lzma -> liblzma) so the Debian loader cannot fall back to a host system shared library.
    for toolroot_py_obj in \
        "$toolroot_py_bin" \
        "$toolroot_py_ddir/_ctypes.cpython-313-x86_64-linux-gnu.so" \
        "$toolroot_py_ddir/_bz2.cpython-313-x86_64-linux-gnu.so" \
        "$toolroot_py_ddir/_lzma.cpython-313-x86_64-linux-gnu.so"; do
        if [ ! -f "$toolroot_py_obj" ] || [ -L "$toolroot_py_obj" ]; then
            echo "the selected tool root $WL_TOOLROOT_SELECTED lacks host-run python3.13 file $toolroot_py_obj: run sh tools/fetch-toolroot.sh" >&2
            return 1
        fi
        toolroot_py_list=$(PYTHONHOME= PYTHONPATH= "$toolroot_py_loader" --inhibit-cache \
            --library-path "$toolroot_py_libs" --list "$toolroot_py_obj" 2>&1) || {
            echo "the selected tool root's Debian loader cannot load $toolroot_py_obj: $toolroot_py_list" >&2
            return 1
        }
        while read -r toolroot_py_lib toolroot_py_arrow toolroot_py_path _rest; do
            [ -n "$toolroot_py_lib" ] || continue
            case "$toolroot_py_lib $toolroot_py_arrow $toolroot_py_path $_rest" in
                *"not found"*)
                    echo "host-run python3.13 ($toolroot_py_obj) is missing $toolroot_py_lib: refused" >&2
                    return 1 ;;
            esac
            if [ "$toolroot_py_arrow" = '=>' ]; then
                case "$toolroot_py_path" in
                    "$toolroot_py_hphys"/*) ;;
                    *) echo "host-run python3.13 ($toolroot_py_obj) would load $toolroot_py_lib from $toolroot_py_path, outside $toolroot_py_hphys: refused" >&2; return 1 ;;
                esac
            else
                case "$toolroot_py_lib" in
                    /*)
                        case "$toolroot_py_lib" in
                            "$toolroot_py_hphys"/*) ;;
                            *) echo "host-run python3.13 ($toolroot_py_obj) would load $toolroot_py_lib, outside $toolroot_py_hphys: refused" >&2; return 1 ;;
                        esac ;;
                esac
            fi
        done <<EOF
$toolroot_py_list
EOF
    done
    toolroot_py_root=$WL_TOOLROOT_SELECTED
    toolroot_py_ready=1
    return 0
}

# Only callers that opt into the root's site packages can import cryptography.
# Those callers also need this root's own OpenSSL configuration and providers.
toolroot_python_site_prepare() {
    { [ "${toolroot_py_ready:-0}" = 1 ] && [ "${toolroot_py_root:-}" = "${WL_TOOLROOT_SELECTED:-}" ]; } ||
        toolroot_python_prepare || return 1
    [ "${toolroot_py_crypto_root:-}" != "$WL_TOOLROOT_SELECTED" ] || return 0
    toolroot_py_has_crypto=0
    while read -r toolroot_py_pkg _rest; do
        [ "$toolroot_py_pkg" != python3-cryptography ] || toolroot_py_has_crypto=1
    done < "$toolroot_py_hphys/MANIFEST"
    if [ "$toolroot_py_has_crypto" != 1 ]; then
        echo "the selected tool root $WL_TOOLROOT_SELECTED lacks python3-cryptography in host-run/MANIFEST: run sh tools/fetch-toolroot.sh" >&2
        return 1
    fi
    toolroot_inside host-run/usr/lib/python3/dist-packages/cryptography/__init__.py "host-run python3-cryptography" || return 1
    [ -f "$toolroot_real" ] || {
        echo "the selected tool root $WL_TOOLROOT_SELECTED lacks host-run python3-cryptography: run sh tools/fetch-toolroot.sh" >&2
        return 1
    }
    toolroot_inside usr/lib/ssl/openssl.cnf "OpenSSL configuration" || return 1
    [ -f "$toolroot_real" ] || { echo "OpenSSL configuration $toolroot_real is not a regular file: refused" >&2; return 1; }
    toolroot_py_conf=$toolroot_real
    toolroot_py_modules=$(toolroot_library host-run/usr/lib/x86_64-linux-gnu/ossl-modules "host-run OpenSSL providers" && echo .) || return 1
    toolroot_py_modules=${toolroot_py_modules%?}; toolroot_py_modules=${toolroot_py_modules%?}
    toolroot_py_engines=$(toolroot_library host-run/usr/lib/x86_64-linux-gnu/engines-3 "host-run OpenSSL engines" && echo .) || return 1
    toolroot_py_engines=${toolroot_py_engines%?}; toolroot_py_engines=${toolroot_py_engines%?}
    for toolroot_py_dir in "$toolroot_py_modules" "$toolroot_py_engines"; do
        case "$toolroot_py_dir" in
            "$toolroot_py_hphys"/*) ;;
            *) echo "host-run OpenSSL folder $toolroot_py_dir resolves outside $toolroot_py_hphys: refused" >&2; return 1 ;;
        esac
    done
    toolroot_py_crypto_root=$WL_TOOLROOT_SELECTED
}

toolroot_python() {
    if [ "${1:-}" = --site ]; then
        shift
        toolroot_python_site_prepare || return 1
        PYTHONHOME= PYTHONPATH= OPENSSL_CONF="$toolroot_py_conf" \
            OPENSSL_MODULES="$toolroot_py_modules" OPENSSL_ENGINES="$toolroot_py_engines" \
            "$toolroot_py_loader" --inhibit-cache --library-path "$toolroot_py_libs" \
            --argv0 "$toolroot_py_bin" "$toolroot_py_bin" -B -I "$@"
        return $?
    fi
    { [ "${toolroot_py_ready:-0}" = 1 ] && [ "${toolroot_py_root:-}" = "${WL_TOOLROOT_SELECTED:-}" ]; } ||
        toolroot_python_prepare || return 1
    PYTHONHOME= PYTHONPATH= "$toolroot_py_loader" --inhibit-cache \
        --library-path "$toolroot_py_libs" --argv0 "$toolroot_py_bin" \
        "$toolroot_py_bin" -B -I -S "$@"
}

# As toolroot_python, with the one-byte core limit used when checking private
# signing material. prlimit needs an executable, so name the verified loader and
# interpreter directly instead of handing it the caller's machine python3.
toolroot_python_core() {
    if [ "${1:-}" = --site ]; then
        shift
        toolroot_python_site_prepare || return 1
        PYTHONHOME= PYTHONPATH= OPENSSL_CONF="$toolroot_py_conf" \
            OPENSSL_MODULES="$toolroot_py_modules" OPENSSL_ENGINES="$toolroot_py_engines" \
            prlimit --core=1:1 -- "$toolroot_py_loader" --inhibit-cache \
            --library-path "$toolroot_py_libs" --argv0 "$toolroot_py_bin" \
            "$toolroot_py_bin" -B -I "$@"
        return $?
    fi
    { [ "${toolroot_py_ready:-0}" = 1 ] && [ "${toolroot_py_root:-}" = "${WL_TOOLROOT_SELECTED:-}" ]; } ||
        toolroot_python_prepare || return 1
    PYTHONHOME= PYTHONPATH= prlimit --core=1:1 -- "$toolroot_py_loader" --inhibit-cache \
        --library-path "$toolroot_py_libs" --argv0 "$toolroot_py_bin" \
        "$toolroot_py_bin" -B -I -S "$@"
}

toolroot_python_exec() {
    if [ "${1:-}" = --site ]; then
        shift
        toolroot_python_site_prepare || exit 1
        unset PYTHONHOME PYTHONPATH
        OPENSSL_CONF=$toolroot_py_conf OPENSSL_MODULES=$toolroot_py_modules OPENSSL_ENGINES=$toolroot_py_engines
        export OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES
        exec "$toolroot_py_loader" --inhibit-cache --library-path "$toolroot_py_libs" \
            --argv0 "$toolroot_py_bin" "$toolroot_py_bin" -B -I "$@"
    fi
    { [ "${toolroot_py_ready:-0}" = 1 ] && [ "${toolroot_py_root:-}" = "${WL_TOOLROOT_SELECTED:-}" ]; } ||
        toolroot_python_prepare || exit 1
    unset PYTHONHOME PYTHONPATH
    exec "$toolroot_py_loader" --inhibit-cache \
        --library-path "$toolroot_py_libs" --argv0 "$toolroot_py_bin" \
        "$toolroot_py_bin" -B -I -S "$@"
}

toolroot_sh_busybox() {
    toolroot_select || return 1
    if [ "$WL_TOOLROOT_SELECTED" = / ]; then
        toolroot_sh_bin=/bin/sh toolroot_sh_arg=
        return 0
    fi
    toolroot_inside usr/bin/busybox busybox || return 1
    if [ ! -f "$toolroot_real" ] || [ ! -x "$toolroot_real" ]; then
        echo "the busybox ${WL_TOOLROOT_SELECTED%/}/usr/bin/busybox is not an executable regular file ($toolroot_real): refused" >&2
        return 1
    fi
    toolroot_sh_bin="${WL_TOOLROOT_SELECTED%/}/usr/bin/busybox" toolroot_sh_arg=sh
}

toolroot_sh() {
    toolroot_sh_busybox || return 1
    "$toolroot_sh_bin" ${toolroot_sh_arg:+"$toolroot_sh_arg"} "$@"
}

toolroot_sh_exec() {
    toolroot_sh_busybox || exit 1
    exec "$toolroot_sh_bin" ${toolroot_sh_arg:+"$toolroot_sh_arg"} "$@"
}

toolroot_require_own_sh() {
    [ "${WL_TOOLROOT_SELECTED:-}" != / ] || return 0
    toolroot_python -c '
import os, sys
bb, name = sys.argv[1], sys.argv[2]
shell = "/proc/%d/exe" % os.getppid()
try:
    got, want = os.stat(shell), os.stat(bb)
    where = os.readlink(shell)
except OSError as exc:
    sys.exit("toolroot-bin/%s: cannot tell which shell runs it (%s): refused" % (name, exc.strerror))
if (got.st_dev, got.st_ino) != (want.st_dev, want.st_ino):
    sys.exit("toolroot-bin/%s: run by %s, not the tool root'"'"'s own sh %s: start it with toolroot_sh "
             "(tools/toolroot-select.sh), never on the machine'"'"'s sh (decision 23): refused" % (name, where, bb))
' "${WL_TOOLROOT_SELECTED%/}/usr/bin/busybox" "$1"
}
