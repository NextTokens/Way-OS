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
# any required file is missing it runs prepare.sh first, under the exclusive lock.
# WL_SECUREBOOT_KEYS_HELD lists the scratches this run holds.

secureboot_scratch() {
    _sb_scratch=${WL_SECUREBOOT_SCRATCH:-${WL:?}/local/tmp/way-secureboot}
    mkdir -p "$_sb_scratch"
    (cd "$_sb_scratch" && pwd)
}

# Every file prepare.sh makes, and module.pem made of this project key.
secureboot_keys_complete() {
    for _sb_file in keys/pk.key keys/pk.crt keys/kek.key keys/kek.crt keys/project.key \
                    keys/project.crt keys/rogue.key keys/rogue.crt keys/model.key keys/model.crt \
                    keys/module.pem signing.config firmware/code.fd firmware/blank.fd \
                    firmware/enrolled.fd firmware/enrolled.json tools/swtpm \
                    tools/usr/bin/virt-fw-vars; do
        [ -s "$1/$_sb_file" ] || return 1
    done
    cat "$1/keys/project.key" "$1/keys/project.crt" | cmp -s - "$1/keys/module.pem"
}

secureboot_keys() {
    _sb_dir=$(secureboot_scratch) || return 1
    case ":${WL_SECUREBOOT_KEYS_HELD:-}:" in
    *":$_sb_dir:"*)
        secureboot_keys_complete "$_sb_dir" && return 0
        echo "secureboot_keys: $_sb_dir is held by this run but incomplete" >&2
        return 1 ;;
    esac
    exec 3>>"$_sb_dir/keys.lock"
    flock -x 3
    if ! secureboot_keys_complete "$_sb_dir"; then
        WL_SECUREBOOT_KEYS_LOCKED=1 WL_SECUREBOOT_SCRATCH=$_sb_dir \
            sh "$WL/image/secureboot/prepare.sh" >&2 || return 1
        secureboot_keys_complete "$_sb_dir" || {
            echo "secureboot_keys: prepare.sh left $_sb_dir incomplete" >&2
            return 1
        }
    fi
    flock -s 3
    WL_SECUREBOOT_KEYS_HELD=${WL_SECUREBOOT_KEYS_HELD:+$WL_SECUREBOOT_KEYS_HELD:}$_sb_dir
    export WL_SECUREBOOT_KEYS_HELD
}
