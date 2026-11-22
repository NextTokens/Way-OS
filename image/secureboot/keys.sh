# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced once WL is the repository root:
#     . "$WL/image/secureboot/keys.sh"
#     secureboot_keys
#
# The scratch WL_SECUREBOOT_SCRATCH (default local/tmp/way-secureboot) holds a test key set,
# the firmware variable template enrolled with it and the tools that made them. prepare.sh
# writes them holding <scratch>/keys.lock exclusively. secureboot_keys holds it shared on
# descriptor 3 for the rest of the calling shell and its children, so nothing rewrites the
# keys while they sign a kernel, modules or an image, or while a guest boots with them. When
# any required file is missing it runs prepare.sh first, under the exclusive lock, and only
# while the drive is at most 85% full.
#
# One scratch per run: descriptor 3 holds it, so a second scratch is refused rather than
# silently releasing the first. WL_SECUREBOOT_KEYS_HELD names the scratch this run holds.
# Lock order: a kernel output's lock (tools/kernel-out.sh) before this one, never after.

secureboot_scratch() {
    # The Debian base's Secure Boot image has a scratch of its own (its firmware files are made in
    # its builder guest, unit B7.2).
    case "${WL_INSTANCE_DIST:-debian}" in
    ubuntu) _sb_scratch=${WL_SECUREBOOT_SCRATCH:-${WL:?}/local/tmp/way-secureboot} ;;
    *) _sb_scratch=${WL_SECUREBOOT_SCRATCH:-${WL:?}/local/tmp/way-secureboot-debian} ;;
    esac
    mkdir -p -- "$_sb_scratch"
    # Physical, as tools/kernel-variant.sh names outputs: a scratch through a link is its target.
    (CDPATH= cd -P -- "$_sb_scratch" && pwd -P)
}

# Every file prepare.sh makes, and module.pem made of this project key. On the Debian base the
# firmware files are not prepare.sh's: the Secure Boot build makes them in its builder guest from
# Debian's OVMF and writes them into the scratch (unit B7.2).
secureboot_keys_complete() {
    for _sb_file in keys/pk.key keys/pk.crt keys/kek.key keys/kek.crt keys/project.key \
                    keys/project.crt keys/rogue.key keys/rogue.crt keys/model.key keys/model.crt \
                    keys/module.pem signing.config tools/swtpm; do
        [ -s "$1/$_sb_file" ] || return 1
    done
    if [ "${WL_INSTANCE_DIST:-debian}" = ubuntu ]; then
        for _sb_file in firmware/code.fd firmware/blank.fd firmware/enrolled.fd firmware/enrolled.json \
                        firmware/boot-entries tools/usr/bin/virt-fw-vars; do
            [ -s "$1/$_sb_file" ] || return 1
        done
        sh "${WL:?}/image/secureboot/boot-entries.sh" --stamp | cmp -s - "$1/firmware/boot-entries" || return 1
    else
        # The emulator is the tool root's (prepare.sh): a scratch with the machine's copy is made again.
        grep -q 'ld-linux-x86-64.so.2' "$1/tools/swtpm" 2>/dev/null || return 1
    fi
    cat "$1/keys/project.key" "$1/keys/project.crt" | cmp -s - "$1/keys/module.pem"
}

secureboot_keys() {
    _sb_dir=$(secureboot_scratch) || return 1
    case "${WL_SECUREBOOT_KEYS_HELD:-}" in
    "$_sb_dir")
        secureboot_keys_complete "$_sb_dir" && return 0
        echo "secureboot_keys: $_sb_dir is held by this run but incomplete" >&2
        return 1 ;;
    ?*)
        echo "secureboot_keys: this run already holds $WL_SECUREBOOT_KEYS_HELD; one scratch per run" >&2
        return 1 ;;
    esac
    exec 3>>"$_sb_dir/keys.lock"
    flock -s 3
    if ! secureboot_keys_complete "$_sb_dir"; then
        # Converting gives the lock up first, so two runs asking at once cannot deadlock;
        # whoever gets it second finds the scratch complete.
        flock -x 3
        if ! secureboot_keys_complete "$_sb_dir"; then
            # WL_KERNEL_DISK_LIMIT lowers the limit (the self-test uses it); it never raises it.
            _sb_limit=${WL_KERNEL_DISK_LIMIT:-85}
            [ "$_sb_limit" -le 85 ] || _sb_limit=85
            _sb_used=$(df -P "$_sb_dir" | awk 'NR == 2 { gsub(/%/, "", $5); print $5 }')
            if [ "$_sb_used" -gt "$_sb_limit" ]; then
                echo "secureboot_keys: the drive is ${_sb_used}% full; not preparing $_sb_dir" >&2
                return 1
            fi
            WL_SECUREBOOT_KEYS_LOCKED=1 WL_SECUREBOOT_SCRATCH=$_sb_dir \
                sh "$WL/image/secureboot/prepare.sh" >&2 || return 1
            secureboot_keys_complete "$_sb_dir" || {
                echo "secureboot_keys: prepare.sh left $_sb_dir incomplete" >&2
                return 1
            }
        fi
        flock -s 3
    fi
    WL_SECUREBOOT_KEYS_HELD=$_sb_dir
    export WL_SECUREBOOT_KEYS_HELD
}
