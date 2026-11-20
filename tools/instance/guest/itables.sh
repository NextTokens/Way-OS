# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by install.sh in the instance's first boot (and by tests/way-tools/run.sh on the host,
# with stand-ins for dumpe2fs, mount and sleep). Needs say() from the script that sources it.
#
# ext4 zeroes in the background the inode tables a file system has not zeroed yet (the kernel
# thread ext4lazyinit), one group at a time with a pause of ten times as long after each, from
# a few seconds after the mount on. Both bases' images come with most groups not zeroed, and
# the groups the first boot's grow added are not either. Every later boot starts from the
# prepared disk again, so on a disk left like that every boot did the same zeroing anew, and a
# request of it in flight at an instance's power-off failed ("I/O error, dev vda, sector ...
# op 0x9:(WRITE_ZEROES)"). So it is done in the first boot, once, without the pause, and
# checked: every group of every writable ext4 file system must say ITABLE_ZEROED before the
# disk is kept.

# group_lines <device>: its file system's group descriptor lines, as dumpe2fs gives them, read
# once; fails when dumpe2fs fails (also after some lines: what it did not read may be a group
# still to zero; it exits 0 on every mounted file system of both bases) or gives no group line:
# no whole answer is never taken for "no group left to zero".
group_lines() {
    _table=$(dumpe2fs "$1" 2>/dev/null) || return 1
    printf '%s\n' "$_table" | grep '^Group [0-9]'
}

# zero_inode_tables <file of "target source" lines> <seconds>: zeroes them all, or says
# "WAY-PREPARE FAILED ..." and returns 1.
zero_inode_tables() {
    while read -r target source; do
        lines=$(group_lines "$source") || { say "PREPARE FAILED no group descriptors read from $source"; return 1; }
        groups=$(printf '%s\n' "$lines" | wc -l)
        before=$(printf '%s\n' "$lines" | grep -vc 'ITABLE_ZEROED' || true)
        mount -o remount,init_itable=0 "$target" || { say "PREPARE FAILED $target could not be remounted to zero its inode tables"; return 1; }
        waited=0
        while :; do
            lines=$(group_lines "$source") ||
                { say "PREPARE FAILED no group descriptors read from $source after ${waited}s of zeroing"; return 1; }
            [ "$(printf '%s\n' "$lines" | grep -vc 'ITABLE_ZEROED' || true)" -gt 0 ] || break
            [ "$waited" -lt "$2" ] || { say "PREPARE FAILED the inode tables of $target are not all zeroed after $2 s"; return 1; }
            sleep 1
            waited=$((waited + 1))
        done
        say "PREPARE inode tables $target ($source): $groups groups, $before zeroed now, in ${waited}s"
    done < "$1"
}
