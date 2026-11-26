# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by the release scripts after they set WL and enter it: their shared
# settings, and the one place that ends the life of the private test keys.
#
# The keys of a scratch directory are made by build-test-image.sh and are gone
# when a script that used them ends, unless that script succeeded and was asked
# with WL_RELEASE_KEEP_TEST_KEYS=1 to leave them for the next step. A step that
# fails or is interrupted always retires them; tests/way-release/run.sh, the
# last step, retires them whatever it is asked.

XDG_RUNTIME_DIR=/run/user/"$(id -u)"
export XDG_RUNTIME_DIR
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
export WL_SECUREBOOT_SCRATCH="${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-releasekeys/build}"
export WL_SECUREBOOT_OUT="${WL_SECUREBOOT_OUT:-$WL/local/build/way-releasekeys}"
export WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
# One output for the release variant: the Secure Boot fragments of
# kernel/variants.conf and the release module certificate.
export WL_KERNEL_OUT="${WL_KERNEL_OUT:-$WL/local/build/kernel-release}"
# The one kernel that is built while the heavy lane is held (tools/kernel-variant.sh
# refuses every other there): it embeds the module certificate that this suite's first
# step makes, so it cannot be built before the suite begins.
export WL_KERNEL_BUILD_IN_LANE=release
export TMPDIR="$WL_SECUREBOOT_SCRATCH"
export PYTHONDONTWRITEBYTECODE=1
# No firmware or PE library of this machine's is put on PYTHONPATH: the release steps that use
# them run in the builder guest, with Debian's. The release scripts are the Debian base's alone.
case "${WL_INSTANCE_DIST:-debian}" in
debian) ;;
*) echo "way-release: WL_INSTANCE_DIST is debian, not $WL_INSTANCE_DIST: the earlier base's release path has left the tree" >&2
   exit 2 ;;
esac
# Every scratch, and every folder the release scripts remove recursively, lies strictly under
# local/tmp/way-releasekeys. release_contained <path> checks one: an absolute path with no ., .. or
# empty component and no symbolic link below that folder, strictly under it once resolved.
release_keys_root=$(realpath -m -s -- "$WL/local/tmp/way-releasekeys" && echo .)
release_keys_root=${release_keys_root%?}; release_keys_root=${release_keys_root%?}
release_keys_root_resolved=$(realpath -m -- "$WL/local/tmp/way-releasekeys" && echo .)
release_keys_root_resolved=${release_keys_root_resolved%?}; release_keys_root_resolved=${release_keys_root_resolved%?}
release_contained() {
    case "$1" in /*) ;; *) return 1 ;; esac
    case "$1/" in */./*|*/../*|*//*) return 1 ;; esac
    release_resolved=$(realpath -m -- "$1" && echo .) || return 1
    release_resolved=${release_resolved%?}; release_resolved=${release_resolved%?}
    case "$1" in "$release_keys_root"/?*) ;; *) return 1 ;; esac
    case "$release_resolved" in "$release_keys_root_resolved"/?*) ;; *) return 1 ;; esac
    # The same path below the folder as spelled and as resolved: no link redirects it.
    [ "${1#"$release_keys_root"/}" = "${release_resolved#"$release_keys_root_resolved"/}" ]
}
release_contained "$WL_SECUREBOOT_SCRATCH" || {
    echo "way-release: WL_SECUREBOOT_SCRATCH ($WL_SECUREBOOT_SCRATCH) must be a path strictly under local/tmp/way-releasekeys, with no ., .. or symbolic link in it" >&2
    exit 1
}

release_space() {
    df -h .
    [ "$(df -P . | awk 'NR == 2 {gsub(/%/, "", $5); print $5}')" -le 85 ] || {
        echo 'way-release: drive above 85%; stopping' >&2; exit 1;
    }
}

# The UNIX sockets the guest steps make under the scratch: the software TPM's, and QEMU's for the
# walk. A socket address holds 107 bytes, and a tool that is given a longer path says only
# "AF_UNIX path too long", in the middle of a run. A step that boots a guest calls this first
# and is refused in a sentence instead. (The audit and the path scan read disks through a
# socket too, but name it through its open directory: tests/way-reprobuild/check.py.)
release_socket_room() {
    release_longest=
    for release_socket in \
        "$WL_SECUREBOOT_SCRATCH/quote-run-00000000/tpm.sock" \
        "$WL_SECUREBOOT_SCRATCH/permissive-run-00000000/tpm.sock" \
        "$WL_SECUREBOOT_SCRATCH/fw-000000/revoked-old/qmp.sock"; do
        [ "$(printf '%s' "$release_socket" | wc -c)" -le "$(printf '%s' "$release_longest" | wc -c)" ] ||
            release_longest=$release_socket
    done
    release_bytes=$(printf '%s' "$release_longest" | wc -c)
    [ "$release_bytes" -le 107 ] && return 0
    echo "way-release: the scratch path is too long for the sockets of the guest steps: $release_longest would be $release_bytes bytes and a UNIX socket address holds 107; use a WL_SECUREBOOT_SCRATCH with a shorter name, or a checkout at a shorter path ($((release_bytes - 107)) bytes too many)" >&2
    return 1
}

# Every user of the private keys holds the scratch's keys.lock (image/secureboot/keys.sh) shared
# for as long as it uses them: build-test-image.sh through secureboot_keys, the later steps
# through release_hold_keys. A child inherits that hold with the descriptor and keeps it until it
# ends. Retirement first gives up this step's own hold, then takes the lock exclusively on a fresh
# open of keys.lock, so it waits for every other holder, inherited ones included, for up to
# WL_RELEASE_RETIRE_WAIT seconds (default 60). It never removes a key without that lock.
# <scratch>/retire-pending is written before the first removal and removed only once a complete
# scan finds no private key in the scratch (release_private_keys); on any failure, a scan error
# included, it stays, retirement fails loudly, and the next release step to start retires the keys
# before anything else (release_key_lifetime) and refuses to start until that succeeds.

# Prints the private keys in scratch $1 as NUL-terminated paths: the key files of the hierarchy and
# of prepare.sh, any file under 64 KiB holding a PEM private key, under any name, anywhere but
# the unpacked tools, and any symbolic link named *.key or *.pem at any depth. Fails when any part
# of the scratch could not be read: that is no proof.
release_private_keys() {
    release_scan_failed=0
    for release_dir in release keys; do
        # Never through a link: a release or keys entry that is one may name another scratch's
        # keys or a folder outside; it is reported and the scan fails.
        if [ -L "$1/$release_dir" ]; then
            echo "way-release: $1/$release_dir is a symbolic link, not this scratch's own folder" >&2
            release_scan_failed=1
            continue
        fi
        for release_key in "$1/$release_dir/"*.key "$1/$release_dir/"*.pem; do
            [ ! -f "$release_key" ] || [ -L "$release_key" ] || printf '%s\0' "$release_key"
        done
    done
    # A key-named link, at any depth, is listed and never followed: the removal refuses and names
    # it, so retirement fails while the scratch still reaches a key through it.
    find "$1" -xdev -path "$1/tools" -prune -o -type l \( -name '*.key' -o -name '*.pem' \) -print0 ||
        release_scan_failed=1
    # find fails on a directory it cannot read; grep's status 2 (a file it cannot read) fails it.
    find "$1" -xdev -path "$1/tools" -prune -o -type f -size -64k -exec sh -c '
        grep -lZE -- "-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----" "$@"
        [ $? -le 1 ]' release-scan {} + || release_scan_failed=1
    [ "$release_scan_failed" -eq 0 ]
}
# Removes the NUL-terminated paths on stdin, each only if it is a regular file (not a link) whose
# resolved path is strictly inside scratch $1 and the same below it as spelled: no directory on the
# way is a link. Anything else is refused, named, and fails the removal.
release_remove_keys() {
    xargs -0r sh -c '
        spelled=$1
        resolved=$(realpath -e -- "$1" && echo .) || exit 1
        resolved=${resolved%?}; resolved=${resolved%?}
        shift
        failed=0
        for key; do
            # Listed twice (by name and by content), or already gone: nothing to remove.
            [ -e "$key" ] || [ -L "$key" ] || continue
            if [ -L "$key" ] || [ ! -f "$key" ]; then
                echo "way-release: not removing $key: not a regular file" >&2
                failed=1
                continue
            fi
            where=$(realpath -e -- "$key" && echo .) || { failed=1; continue; }
            where=${where%?}; where=${where%?}
            case "$key" in "$spelled"/?*) ;; *) where= ;; esac
            case "$where" in "$resolved"/?*) ;; *)
                echo "way-release: not removing $key: it is not inside $spelled" >&2
                failed=1
                continue ;;
            esac
            if [ "${key#"$spelled"/}" != "${where#"$resolved"/}" ]; then
                echo "way-release: not removing $key: a symbolic link is on its way" >&2
                failed=1
                continue
            fi
            rm -f -- "$key" || failed=1
        done
        exit "$failed"' release-remove "$1"
}
# The private keys left in scratch $1, one per line for a message; a line not starting with /
# when the scan failed. Empty only after a complete scan found none.
release_keys_left() {
    { release_private_keys "$1" || printf '(the scan of %s failed)\0' "$1"; } | tr '\0' '\n'
}
release_retire_keys() {
    [ -d "$WL_SECUREBOOT_SCRATCH" ] || return 0
    release_scratch=$(CDPATH= cd -- "$WL_SECUREBOOT_SCRATCH" && pwd && echo .)
    release_scratch=${release_scratch%?}; release_scratch=${release_scratch%?}
    # A fresh open: converting this step's own descriptor would succeed under a child sharing it.
    exec 3>&-
    unset WL_SECUREBOOT_KEYS_HELD
    exec 3>>"$release_scratch/keys.lock"
    if ! flock -x -w "${WL_RELEASE_RETIRE_WAIT:-60}" 3; then
        : > "$release_scratch/retire-pending" || :
        echo "way-release: keys.lock is still held by a user of the keys after ${WL_RELEASE_RETIRE_WAIT:-60} s;" \
             'private test keys NOT retired; the next release step retires them first' >&2
        return 1
    fi
    if ! : > "$release_scratch/retire-pending"; then
        echo "way-release: cannot record $release_scratch/retire-pending; private test keys NOT retired" >&2
        return 1
    fi
    release_failed=0
    rm -f "$release_scratch/keys-complete" || release_failed=1
    # NUL-separated: a path with spaces or newlines is one path. Whether every key went is
    # decided by the scan after, not by this pass.
    release_private_keys "$release_scratch" | release_remove_keys "$release_scratch" || release_failed=1
    release_left=$(release_keys_left "$release_scratch")
    if [ "$release_failed" -ne 0 ] || [ -n "$release_left" ]; then
        printf 'way-release: private test keys NOT retired (retire-pending kept: the next release step retires them first); left in the scratch:\n%s\n' \
            "$release_left" >&2
        return 1
    fi
    rm -f "$release_scratch/retire-pending"
}

# The hierarchy of `release.py init` (the root and its roles) and the next kernel subkey
# `issue` adds: every key and certificate.
release_hierarchy_names='root approval boot kernel kernel-next module model'
release_hierarchy_complete() {
    for release_name in $release_hierarchy_names; do
        [ -s "$1/release/$release_name.key" ] && [ -s "$1/release/$release_name.crt" ] || return 1
    done
}

# Makes the release hierarchy of the scratch with `<tool> init` and `<tool> issue`, holding
# keys.lock exclusively (the caller holds it shared on descriptor 3, from secureboot_keys), then
# holds it shared again. <scratch>/keys-creating is written first and removed only after
# keys-complete, which is written once every key and certificate is there. Completeness is checked
# again once the lock is exclusive: another build may have made the hierarchy meanwhile, and it is
# used as it is. A scratch that is still not complete (retired, keys-creating left by an
# interrupted creation, or any key or certificate missing) has its hierarchy removed and a new one
# made, under the exclusive lock. No step enters a scratch that is not complete (release_need_keys).
release_keys_ready() {
    [ -e "$1/keys-complete" ] && [ ! -e "$1/keys-creating" ] && release_hierarchy_complete "$1"
}
release_create_keys() {
    release_scratch=$WL_SECUREBOOT_SCRATCH
    release_keys_ready "$release_scratch" && return 0
    flock -x 3
    if release_keys_ready "$release_scratch"; then
        flock -s 3
        return 0
    fi
    if [ -e "$release_scratch/keys-creating" ] || [ -e "$release_scratch/keys-complete" ] ||
        [ -e "$release_scratch/release" ] || [ -L "$release_scratch/release" ]; then
        echo "way-release: $release_scratch has no complete release hierarchy (retired, or an interrupted creation); making a new one" >&2
        release_contained "$release_scratch/release" || {
            echo "way-release: refusing to remove $release_scratch/release: not strictly under local/tmp/way-releasekeys" >&2
            return 1
        }
        rm -f "$release_scratch/keys-complete"
        rm -rf "$release_scratch/release"
        [ ! -e "$release_scratch/release" ] && [ ! -L "$release_scratch/release" ] || {
            echo "way-release: cannot remove the incomplete hierarchy $release_scratch/release" >&2
            return 1
        }
    fi
    : > "$release_scratch/keys-creating"
    "$@" init "$release_scratch/release"
    "$@" issue "$release_scratch/release" kernel-next
    release_hierarchy_complete "$release_scratch" || {
        echo "way-release: the new release hierarchy of $release_scratch lacks a key or certificate" >&2
        return 1
    }
    : > "$release_scratch/keys-complete"
    rm -f "$release_scratch/keys-creating"
    flock -s 3
}

# Holds the scratch's keys.lock shared until this step ends, then checks the keys are there.
# Lock order: a step takes its kernel output (tools/kernel-out.sh) before this.
release_hold_keys() {
    release_scratch=$(CDPATH= cd -- "$WL_SECUREBOOT_SCRATCH" 2>/dev/null && pwd && echo .) || release_need_keys
    release_scratch=${release_scratch%?}; release_scratch=${release_scratch%?}
    exec 3>>"$release_scratch/keys.lock"
    flock -s 3
    WL_SECUREBOOT_KEYS_HELD=$release_scratch
    export WL_SECUREBOOT_KEYS_HELD
    release_need_keys
}

release_finish() {
    release_status=$?
    trap - EXIT
    if [ "$release_status" -ne 0 ] || [ "${WL_RELEASE_KEEP_TEST_KEYS:-0}" != 1 ]; then
        if release_retire_keys; then
            echo 'way-release: private test keys retired' >&2
        elif [ "$release_status" -eq 0 ]; then
            release_status=1
        fi
    fi
    exit "$release_status"
}

# Call once, before the first key is made or used, and before any lock is taken: keys an earlier
# step could not retire are retired here first, and the step does not start while they are held.
release_key_lifetime() {
    if [ -e "$WL_SECUREBOOT_SCRATCH/retire-pending" ]; then
        echo 'way-release: an earlier step could not retire the private test keys; retiring them now' >&2
        release_retire_keys || exit 1
        exec 3>&-
        echo 'way-release: private test keys retired' >&2
    fi
    trap release_finish EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

# A scratch whose keys are complete (keys-complete) and not due for retirement. A step that
# refuses here used no key, and the keys it found (if any) are another run's: it leaves them be.
release_need_keys() {
    if [ -e "$WL_SECUREBOOT_SCRATCH/retire-pending" ]; then
        release_refusal='the private test keys of this scratch are due for retirement (retire-pending)'
    elif [ -e "$WL_SECUREBOOT_SCRATCH/keys-creating" ] ||
        { [ ! -e "$WL_SECUREBOOT_SCRATCH/keys-complete" ] && [ -e "$WL_SECUREBOOT_SCRATCH/release/root.key" ]; }; then
        release_refusal='the private test keys of this scratch are still being made or their creation was interrupted (keys-creating, or no keys-complete)'
    elif [ ! -e "$WL_SECUREBOOT_SCRATCH/keys-complete" ] || [ ! -f "$WL_SECUREBOOT_SCRATCH/release/approval.key" ]; then
        release_refusal='the private test keys of this scratch are retired'
    elif ! release_hierarchy_complete "$WL_SECUREBOOT_SCRATCH"; then
        release_refusal='the release hierarchy of this scratch lacks a key or certificate'
    else
        return 0
    fi
    echo "way-release: $release_refusal; build again with WL_RELEASE_KEEP_TEST_KEYS=1 and a fresh WL_SECUREBOOT_SCRATCH" >&2
    trap - EXIT
    exit 1
}
