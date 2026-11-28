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
# - In a Debian builder guest (tools/builder-guest.sh) PATH is left as it is: the programs there are
#   Debian's own, of the pinned snapshot, and the tool root is the build machine's, not in the
#   guest's tree. Off a guest that is decided by shell builtins (the payload's token is not on the
#   kernel command line); only with the token present, only when the tree has that file (a
#   fixture checkout of a test may not), and only for a process that the Uid: line of
#   /proc/self/status (read by the shell itself) does not show to be an ordinary user (exactly
#   four uids, all digits, none 0), does the guest's full test run, as in tools/toolroot-select.sh. Every instance carries the token (the clean Debian
#   VM too, whose steps run here as its ordinary user): the full test (builder_guest_inside) is
#   what tells a builder guest from any other instance, and its first step runs /usr/bin/id, so
#   an ordinary user stops before it, with builtins. Any other status (unreadable, odd, a uid 0,
#   a saved uid of 0 among them) leaves the decision to the test.
# Sourced once WL is the repository root (env.sh puts the folder first for the scripts that
# source it); Python scripts use tools/toolroot_path.py. Not run. Shell builtins only, off a guest.
toolroot_path_guest=
if read -r toolroot_path_cmdline < /proc/cmdline 2>/dev/null; then
    case " $toolroot_path_cmdline " in
    *" way.payload "* | *" way.payload="*)
        # The early stop is taken ONLY on a Uid: line of exactly four fields (real, effective, saved,
        # filesystem uid), each all digits and none of them 0: a saved uid of 0 can regain root.
        # Anything else (a status that cannot be read, no Uid: line, a field missing, extra or not all
        # digits, any uid 0) goes on to the full test. Errors are redirected first, so a status that
        # cannot be opened says nothing.
        toolroot_path_ordinary=
        { while read -r toolroot_path_key toolroot_path_a toolroot_path_b toolroot_path_c toolroot_path_d toolroot_path_more; do
              [ "$toolroot_path_key" = Uid: ] || continue
              if [ -z "$toolroot_path_more" ]; then
                  toolroot_path_ordinary=1
                  for toolroot_path_one in "$toolroot_path_a" "$toolroot_path_b" "$toolroot_path_c" "$toolroot_path_d"; do
                      case "$toolroot_path_one" in
                          '' | *[!0-9]*) toolroot_path_ordinary= ;;
                          *[1-9]*) ;;
                          *) toolroot_path_ordinary= ;;
                      esac
                  done
              fi
              break
          done; } 2>/dev/null < /proc/self/status || toolroot_path_ordinary=
        toolroot_path_root=1
        [ -z "$toolroot_path_ordinary" ] || toolroot_path_root=
        if [ -n "$toolroot_path_root" ] && [ -f "$WL/tools/builder-guest.sh" ]; then
            . "$WL/tools/builder-guest.sh"
            ! builder_guest_inside "$WL/tools" || toolroot_path_guest=1
        fi ;;
    esac
fi
if [ -z "$toolroot_path_guest" ]; then
toolroot_path_bin=$WL/tools/toolroot-bin
if toolroot_path_binp=$(CDPATH= cd -P -- "$toolroot_path_bin" 2>/dev/null && pwd -P && echo .); then
    toolroot_path_binp=${toolroot_path_binp%?}; toolroot_path_binp=${toolroot_path_binp%?}
else
    toolroot_path_binp=$toolroot_path_bin
fi
toolroot_path_machine=:
for toolroot_path_dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    if toolroot_path_p=$(CDPATH= cd -P -- "$toolroot_path_dir" 2>/dev/null && pwd -P && echo .); then
        toolroot_path_p=${toolroot_path_p%?}; toolroot_path_p=${toolroot_path_p%?}
        toolroot_path_machine=$toolroot_path_machine$toolroot_path_p:
    fi
done
toolroot_path_rest=$PATH:
toolroot_path_new=
toolroot_path_first=1
toolroot_path_done=
while [ -n "$toolroot_path_rest" ]; do
    toolroot_path_dir=${toolroot_path_rest%%:*}
    toolroot_path_rest=${toolroot_path_rest#*:}
    if [ -z "$toolroot_path_done" ] && [ -n "$toolroot_path_dir" ]; then
        if toolroot_path_p=$(CDPATH= cd -P -- "$toolroot_path_dir" 2>/dev/null && pwd -P && echo .); then
            toolroot_path_p=${toolroot_path_p%?}; toolroot_path_p=${toolroot_path_p%?}
        else
            toolroot_path_p=
        fi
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
fi
unset toolroot_path_bin toolroot_path_binp toolroot_path_machine toolroot_path_rest toolroot_path_new \
    toolroot_path_first toolroot_path_done toolroot_path_dir toolroot_path_p toolroot_path_guest toolroot_path_cmdline \
    toolroot_path_key toolroot_path_a toolroot_path_b toolroot_path_c toolroot_path_d toolroot_path_more \
    toolroot_path_one toolroot_path_ordinary toolroot_path_root
