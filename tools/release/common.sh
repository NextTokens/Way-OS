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
export TMPDIR="$WL_SECUREBOOT_SCRATCH"
export PYTHONDONTWRITEBYTECODE=1
# The firmware and PE libraries image/secureboot/prepare.sh unpacks into the scratch.
export PYTHONPATH="$WL_SECUREBOOT_SCRATCH/tools/usr/lib/python3/dist-packages"
case "$WL_SECUREBOOT_SCRATCH" in
"$WL"/local/tmp/way-releasekeys/?*) ;;
*) echo 'way-release: WL_SECUREBOOT_SCRATCH must be under local/tmp/way-releasekeys' >&2; exit 1 ;;
esac

release_space() {
    df -h .
    [ "$(df -P . | awk 'NR == 2 {gsub(/%/, "", $5); print $5}')" -le 85 ] || {
        echo 'way-release: drive above 85%; stopping' >&2; exit 1;
    }
}

# Every user of the private keys holds the scratch's keys.lock (image/secureboot/keys.sh) shared
# for as long as it uses them: build-test-image.sh through secureboot_keys, the later steps
# through release_hold_keys. Retirement removes them under the lock held exclusively, from this
# run's own shared hold when it has one, else anew, waiting up to WL_RELEASE_RETIRE_WAIT seconds
# (default 60). It never removes a key without that lock: when a holder still has it, nothing is
# removed, <scratch>/retire-pending records that the keys are due, retirement fails, and the
# next release step to start retires them before anything else (release_key_lifetime).
release_retire_keys() {
    [ -d "$WL_SECUREBOOT_SCRATCH" ] || return 0
    release_scratch=$(cd "$WL_SECUREBOOT_SCRATCH" && pwd)
    [ "${WL_SECUREBOOT_KEYS_HELD:-}" = "$release_scratch" ] ||
        exec 3>>"$release_scratch/keys.lock"
    if ! flock -x -w "${WL_RELEASE_RETIRE_WAIT:-60}" 3; then
        : > "$release_scratch/retire-pending"
        echo "way-release: keys.lock is still held by a user of the keys after ${WL_RELEASE_RETIRE_WAIT:-60} s;" \
             'private test keys NOT retired; the next release step retires them first' >&2
        return 1
    fi
    for release_key in "$release_scratch/release/"*.key \
        "$release_scratch/release/"*.pem \
        "$release_scratch/keys/"*.key \
        "$release_scratch/keys/"*.pem; do
        [ ! -f "$release_key" ] || rm -f "$release_key"
    done
    rm -f "$release_scratch/retire-pending"
}

# Holds the scratch's keys.lock shared until this step ends, then checks the keys are there.
# Lock order: a step takes its kernel output (tools/kernel-out.sh) before this.
release_hold_keys() {
    release_scratch=$(cd "$WL_SECUREBOOT_SCRATCH" 2>/dev/null && pwd) || release_need_keys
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

release_need_keys() {
    [ -f "$WL_SECUREBOOT_SCRATCH/release/approval.key" ] || {
        echo 'way-release: the private test keys of this scratch are retired; build again with WL_RELEASE_KEEP_TEST_KEYS=1 and a fresh WL_SECUREBOOT_SCRATCH' >&2
        exit 1
    }
}
