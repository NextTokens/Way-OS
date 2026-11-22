# SPDX-License-Identifier: GPL-3.0-or-later
# The selection of the tool root's host programs by NAME: puts tools/toolroot-bin in PATH before
# the first of the machine's program folders (/usr/local/sbin, /usr/local/bin, /usr/sbin,
# /usr/bin, /sbin, /bin), so that a script naming qemu-img (and every other program that folder
# carries) runs the selected tool root's program, never the machine's. A folder a caller put
# earlier (a test's stand-ins) still comes first. Nothing changes when tools/toolroot-bin is
# already before those folders. Sourced once WL is the repository root (env.sh puts the folder
# first for the scripts that source it); Python scripts use tools/toolroot_path.py. Not run.
# Shell builtins only.
toolroot_path_bin=$WL/tools/toolroot-bin
toolroot_path_rest=$PATH:
toolroot_path_new=
toolroot_path_done=
while [ -n "$toolroot_path_rest" ]; do
    toolroot_path_dir=${toolroot_path_rest%%:*}
    toolroot_path_rest=${toolroot_path_rest#*:}
    if [ -z "$toolroot_path_done" ]; then
        case "$toolroot_path_dir" in
            "$toolroot_path_bin") toolroot_path_done=1 ;;
            /usr/local/sbin|/usr/local/bin|/usr/sbin|/usr/bin|/sbin|/bin|/usr/local/sbin/|/usr/local/bin/|/usr/sbin/|/usr/bin/|/sbin/|/bin/)
                toolroot_path_new=${toolroot_path_new:+$toolroot_path_new:}$toolroot_path_bin
                toolroot_path_done=1 ;;
        esac
    fi
    toolroot_path_new=${toolroot_path_new:+$toolroot_path_new:}$toolroot_path_dir
done
[ -n "$toolroot_path_done" ] || toolroot_path_new=${toolroot_path_new:+$toolroot_path_new:}$toolroot_path_bin
PATH=$toolroot_path_new
export PATH
unset toolroot_path_bin toolroot_path_rest toolroot_path_new toolroot_path_done toolroot_path_dir
