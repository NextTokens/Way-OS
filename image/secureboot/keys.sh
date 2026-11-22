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

# The Debian base's TPM emulator (prepare.sh): the swtpm of a non-default tool root that has its
# MANIFEST, copied with its libraries and loader (tools/toolroot-closure.sh) into a closure folder
# of the scratch, started by tools/swtpm, and recorded in tools/swtpm.record: the tool root's
# physical path, the digests of its MANIFEST and guest/MANIFEST, the closure folder and the digest
# of the closure's list of its files' digests (.way-sums).
# secureboot_swtpm_root: the selected tool root, or 1 with the line that says what to set.
secureboot_swtpm_root() {
    . "${WL:?}/tools/toolroot-select.sh"
    toolroot_select || return 1
    if [ "$WL_TOOLROOT_DEFAULT" = 1 ] || [ ! -f "$WL_TOOLROOT_SELECTED/MANIFEST" ]; then
        echo "secureboot: the Debian base's TPM emulator is a Debian tool root's: set WL_TOOLROOT to a tool root with its MANIFEST (local/toolroot-debian, made by tools/fetch-toolroot.sh); the machine's emulator is not used" >&2
        return 1
    fi
    _sb_root=$WL_TOOLROOT_SELECTED
    _sb_manifest=$(sha256sum < "$_sb_root/MANIFEST" | cut -d ' ' -f 1)
    _sb_guest_manifest=-
    [ ! -e "$_sb_root/guest" ] || _sb_guest_manifest=$(sha256sum < "$_sb_root/guest/MANIFEST" | cut -d ' ' -f 1) || return 1
}
# secureboot_swtpm_wrapper <closure>: the text of tools/swtpm.
secureboot_swtpm_wrapper() {
    printf '#!/bin/sh\nd=%s\nexec "$d/lib/ld-linux-x86-64.so.2" --library-path "$d/lib" "$d/swtpm" "$@"\n' "$1"
}
# secureboot_swtpm_current <scratch>: the scratch's emulator is the one its record names, from the
# tool root selected now; any difference makes the scratch incomplete (prepare.sh makes it again).
secureboot_swtpm_current() (
    _sb_record=$1/tools/swtpm.record
    [ -f "$1/tools/swtpm" ] && [ ! -L "$1/tools/swtpm" ] && [ -f "$_sb_record" ] && [ ! -L "$_sb_record" ] || exit 1
    secureboot_swtpm_root 2>/dev/null || exit 1
    [ "$(sed -n 's/^root //p' "$_sb_record")" = "$_sb_root" ] || exit 1
    [ "$(sed -n 's/^manifest //p' "$_sb_record")" = "$_sb_manifest" ] || exit 1
    [ "$(sed -n 's/^guest-manifest //p' "$_sb_record")" = "$_sb_guest_manifest" ] || exit 1
    _sb_closure=$(sed -n 's/^closure //p' "$_sb_record")
    case "$_sb_closure" in "$1"/tools/swtpm-closure.*) ;; *) exit 1 ;; esac
    case "${_sb_closure#"$1"/tools/}" in */*) exit 1 ;; esac
    [ -d "$_sb_closure" ] && [ ! -L "$_sb_closure" ] && [ -z "$(find "$_sb_closure" -type l)" ] || exit 1
    secureboot_swtpm_wrapper "$_sb_closure" | cmp -s - "$1/tools/swtpm" || exit 1
    [ "$(sed -n 's/^sums //p' "$_sb_record")" = "$(sha256sum < "$_sb_closure/.way-sums" | cut -d ' ' -f 1)" ] || exit 1
    (cd "$_sb_closure" && sha256sum --quiet --strict -c .way-sums) > /dev/null 2>&1 || exit 1
    [ "$(awk '{ print $2 }' "$_sb_closure/.way-sums" | LC_ALL=C sort)" = \
      "$(cd "$_sb_closure" && find . -type f ! -name .way-sums | sed 's@^\./@@' | LC_ALL=C sort)" ] || exit 1
    # What decides: every closure file is, byte for byte, its source in the tool root selected now.
    # The closure helper's list (.way-closure: "toolroot <file> <sha256> <source below the root>")
    # names each; every source must resolve physically inside that root; a file without a row, a
    # row without a file, a program given from outside the root, or any other row: incomplete.
    [ -f "$_sb_closure/.way-closure" ] && [ ! -L "$_sb_closure/.way-closure" ] || exit 1
    _sb_rows=$(grep -v '^#' "$_sb_closure/.way-closure") || exit 1
    [ "$(printf '%s\n' "$_sb_rows" | awk '{ print $2 }' | LC_ALL=C sort)" = \
      "$(cd "$_sb_closure" && find . -type f ! -name .way-sums ! -name .way-closure | sed 's@^\./@@' | LC_ALL=C sort)" ] || exit 1
    printf '%s\n' "$_sb_rows" | while read -r _sb_kind _sb_file _sb_sum _sb_source _sb_more; do
        [ "$_sb_kind" = toolroot ] && [ -n "$_sb_source" ] && [ -z "$_sb_more" ] || exit 1
        case "$_sb_file$_sb_source" in *..*) exit 1 ;; esac
        _sb_real=$(realpath -e -- "$_sb_root/$_sb_source") || exit 1
        case "$_sb_real" in "$_sb_root"/*) ;; *) exit 1 ;; esac
        cmp -s -- "$_sb_closure/$_sb_file" "$_sb_real" || exit 1
    done || exit 1
)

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
        # The emulator is the selected tool root's, as recorded (prepare.sh): any difference remakes it.
        secureboot_swtpm_current "$1" || return 1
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
