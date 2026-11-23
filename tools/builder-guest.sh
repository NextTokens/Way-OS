# SPDX-License-Identifier: GPL-3.0-or-later
# builder_guest_inside: true only in a Debian builder guest, by the guest's own test
# (tools/release/guest-step.sh, tools/builder_guest.py): root, the payload's mark on the kernel
# command line and the guest's root file system on /dev/vda1. The build machine runs nothing as
# root, so no setting of the environment there makes it true. Sourced, not run.
builder_guest_inside() {
    [ "$(id -u)" = 0 ] && grep -q 'way.payload' /proc/cmdline 2>/dev/null &&
        [ "$(findmnt -n -o SOURCE / 2>/dev/null)" = /dev/vda1 ]
}
