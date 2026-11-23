# SPDX-License-Identifier: GPL-3.0-or-later
# builder_guest_inside: true only in a Debian builder guest, by the guest's own test (as
# tools/builder_guest.py inside): root; /proc a real procfs (its magic, 9fa0); the payload's exact
# token on the kernel command line (way.payload or way.payload=<seconds>); the root file system on
# /dev/vda1, a real block device; and the payload mounted read-only at /way/payload from a real block
# device, holding the .way-base record tools/instance/run-instance.sh stages. The build machine runs
# nothing as root, so no setting of the environment there makes it true. Sourced, not run.
builder_guest_inside() {
    [ "$(id -u)" = 0 ] && [ "$(stat -f -c %t /proc 2>/dev/null)" = 9fa0 ] &&
        tr ' ' '\n' < /proc/cmdline 2>/dev/null | grep -Eqx 'way\.payload(=[0-9]+)?' &&
        [ -b /dev/vda1 ] && [ "$(findmnt -n -o SOURCE / 2>/dev/null)" = /dev/vda1 ] &&
        [ -b "$(findmnt -n -o SOURCE /way/payload 2>/dev/null)" ] &&
        findmnt -n -o OPTIONS /way/payload 2>/dev/null | tr , '\n' | grep -qx ro &&
        [ -f /way/payload/.way-base ] && [ ! -L /way/payload/.way-base ]
}
