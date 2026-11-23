# SPDX-License-Identifier: GPL-3.0-or-later
# The selection of the tool root's host programs by NAME: puts tools/toolroot-bin in PATH just
# before the first entry that IS one of the machine's program folders (/usr/local/sbin,
# /usr/local/bin, /usr/sbin, /usr/bin, /sbin, /bin), compared by physical path, so that
# /usr/bin/, /usr//bin, /usr/bin/. or /usr/bin/../bin count as /usr/bin, and /bin as /usr/bin on
# a merged /usr. A script naming qemu-img (and every other program that folder carries) then
# runs the selected tool root's program, never the machine's.
# - A folder a caller put earlier (a test's stand-ins) still comes first.
# - A PATH with none of the machine's folders (a test's closed list of programs) is left as it
#   is: the machine's programs cannot be reached through it, and a program it leaves out on
#   purpose stays missing.
# - Nothing changes when tools/toolroot-bin is already before those folders. Empty entries
#   (the current folder) are kept where they are.
# Sourced once WL is the repository root (env.sh puts the folder first for the scripts that
# source it); Python scripts use tools/toolroot_path.py. Not run. Shell builtins only.
toolroot_path_bin=$WL/tools/toolroot-bin
toolroot_path_binp=$(CDPATH= cd -P -- "$toolroot_path_bin" 2>/dev/null && pwd -P) || toolroot_path_binp=$toolroot_path_bin
toolroot_path_machine=:
for toolroot_path_dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    toolroot_path_p=$(CDPATH= cd -P -- "$toolroot_path_dir" 2>/dev/null && pwd -P) &&
        toolroot_path_machine=$toolroot_path_machine$toolroot_path_p:
done
toolroot_path_rest=$PATH:
toolroot_path_new=
toolroot_path_first=1
toolroot_path_done=
while [ -n "$toolroot_path_rest" ]; do
    toolroot_path_dir=${toolroot_path_rest%%:*}
    toolroot_path_rest=${toolroot_path_rest#*:}
    if [ -z "$toolroot_path_done" ] && [ -n "$toolroot_path_dir" ]; then
        toolroot_path_p=$(CDPATH= cd -P -- "$toolroot_path_dir" 2>/dev/null && pwd -P) || toolroot_path_p=
        if [ -n "$toolroot_path_p" ]; then
            if [ "$toolroot_path_p" = "$toolroot_path_binp" ]; then
                toolroot_path_done=1
            else
                case "$toolroot_path_machine" in
                    *":$toolroot_path_p:"*)
                        if [ -n "$toolroot_path_first" ]; then
                            toolroot_path_new=$toolroot_path_bin
                            toolroot_path_first=
                        else
                            toolroot_path_new=$toolroot_path_new:$toolroot_path_bin
                        fi
                        toolroot_path_done=1 ;;
                esac
            fi
        fi
    fi
    if [ -n "$toolroot_path_first" ]; then
        toolroot_path_new=$toolroot_path_dir
        toolroot_path_first=
    else
        toolroot_path_new=$toolroot_path_new:$toolroot_path_dir
    fi
done
PATH=$toolroot_path_new
export PATH
unset toolroot_path_bin toolroot_path_binp toolroot_path_machine toolroot_path_rest toolroot_path_new \
    toolroot_path_first toolroot_path_done toolroot_path_dir toolroot_path_p
