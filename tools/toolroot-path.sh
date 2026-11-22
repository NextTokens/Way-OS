# SPDX-License-Identifier: GPL-3.0-or-later
# The selection of the tool root's host programs by NAME: puts tools/toolroot-bin first in PATH
# (unless PATH already holds it), so that a script naming qemu-img (and every other program
# that folder carries) runs the selected tool root's program, never the machine's. Sourced
# once WL is the repository root (env.sh does the same for the scripts that source it);
# Python scripts use tools/toolroot_path.py. Not run.
case ":$PATH:" in
    *":$WL/tools/toolroot-bin:"*) ;;
    *) PATH="$WL/tools/toolroot-bin${PATH:+:$PATH}"; export PATH ;;
esac
