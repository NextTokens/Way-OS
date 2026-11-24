# SPDX-License-Identifier: GPL-3.0-or-later
# builder_guest_inside: true only in a Debian builder guest, by the same rules as tools/builder_guest.py
# inside() (its docstring says why each one):
#   - root (real and effective uid 0) in the initial user namespace (/proc/self/uid_map is exactly
#     "0 0 4294967295") and in the initial mount namespace (/proc/self/ns/mnt is /proc/1/ns/mnt);
#   - /proc/cmdline, /proc/self/uid_map and /proc/self/mountinfo each read from one descriptor whose
#     file system is a real procfs (stat -f through /proc/self/fd: a file bound over one is refused);
#   - the payload's exact token on the kernel command line (way.payload or way.payload=<seconds>);
#   - the root mounted at its own root from the block device /dev/vda1, by device number;
#   - the payload mounted read-only at /way/payload at its own root, from a block device other than
#     the root's, named by its mount and equal by device number, holding a regular .way-base.
# The body runs in a subshell: nothing of it is left in the shell that sources this file (its two
# helpers read and parse; they decide nothing). The build
# machine runs nothing as root, so no setting of the environment there makes it true. Sourced, not
# run (also by tools/guest-qemu-img.sh, beside it in the tree and in the image builder's payload).
# builder_guest_procfs_text <file>: the text of a procfs file, read from one descriptor that lies on
# a real procfs; fails for a file of any other file system (in a subshell: its descriptor is closed).
builder_guest_procfs_text() (
    exec 9< "$1" || exit 1
    [ "$(stat -f -c %t /proc/self/fd/9 2>/dev/null)" = 9fa0 ] || exit 1
    cat <&9
)
# builder_guest_mount_field <mountinfo text> <mount point> <n>: one field of the last mount at the
# point: 1 major:minor, 2 mount root, 3 mount options, 4 source.
builder_guest_mount_field() {
    printf '%s\n' "$1" | awk -v point="$2" -v n="$3" '
        { for (i = 7; i <= NF; i++) if ($i == "-") break
          if (i <= NF - 2 && $5 == point) { f[1] = $3; f[2] = $4; f[3] = $6; f[4] = $(i + 2); last = f[n] } }
        END { print last }'
}
builder_guest_inside() (
    procfs_text() { builder_guest_procfs_text "$1"; }
    mount_field() { builder_guest_mount_field "$mountinfo" "$1" "$2"; }
    [ "$(id -u)" = 0 ] && [ "$(id -ru)" = 0 ] || exit 1
    cmdline=$(procfs_text /proc/cmdline 2>/dev/null) && uid_map=$(procfs_text /proc/self/uid_map 2>/dev/null) &&
        mountinfo=$(procfs_text /proc/self/mountinfo 2>/dev/null) || exit 1
    [ "$(printf '%s\n' "$uid_map" | awk '{ $1 = $1; print }')" = '0 0 4294967295' ] || exit 1
    own=$(readlink /proc/self/ns/mnt 2>/dev/null) && init=$(readlink /proc/1/ns/mnt 2>/dev/null) &&
        [ -n "$own" ] && [ "$own" = "$init" ] || exit 1
    printf '%s\n' "$cmdline" | tr ' \t' '\n\n' | grep -Eqx 'way\.payload(=[0-9]+)?' || exit 1
    root_dev=$(mount_field / 1)
    [ -b /dev/vda1 ] && [ -n "$root_dev" ] && [ "$(mount_field / 2)" = / ] &&
        [ "$root_dev" = "$(stat -c %Hr:%Lr /dev/vda1)" ] && [ "$root_dev" = "$(stat -c %Hd:%Ld /)" ] || exit 1
    payload_dev=$(mount_field /way/payload 1) payload_src=$(mount_field /way/payload 4)
    [ -n "$payload_dev" ] && [ "$(mount_field /way/payload 2)" = / ] &&
        [ "$payload_dev" = "$(stat -c %Hd:%Ld /way/payload 2>/dev/null)" ] || exit 1
    mount_field /way/payload 3 | tr , '\n' | grep -qx ro || exit 1
    [ "$payload_dev" != "$root_dev" ] && [ "${payload_dev%%:*}" != 0 ] && [ -b "$payload_src" ] &&
        [ "$(stat -c %Hr:%Lr "$payload_src")" = "$payload_dev" ] || exit 1
    [ -f /way/payload/.way-base ] && [ ! -L /way/payload/.way-base ] || exit 1
)
