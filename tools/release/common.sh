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

# Retirement removes files the scratch's keys.lock protects (image/secureboot/keys.sh), so it
# takes that lock exclusively: from this run's own shared hold when it has one, else anew. It
# waits at most a minute; keys must not outlive the step, so they are removed even then.
release_retire_keys() {
    if [ -d "$WL_SECUREBOOT_SCRATCH" ]; then
        release_scratch=$(cd "$WL_SECUREBOOT_SCRATCH" && pwd)
        [ "${WL_SECUREBOOT_KEYS_HELD:-}" = "$release_scratch" ] ||
            exec 3>>"$release_scratch/keys.lock"
        flock -x -w 60 3 ||
            echo 'way-release: keys.lock still held after 60 s; retiring the keys anyway' >&2
    fi
    for release_key in "$WL_SECUREBOOT_SCRATCH/release/"*.key \
        "$WL_SECUREBOOT_SCRATCH/release/"*.pem \
        "$WL_SECUREBOOT_SCRATCH/keys/"*.key \
        "$WL_SECUREBOOT_SCRATCH/keys/"*.pem; do
        [ ! -f "$release_key" ] || rm -f "$release_key"
    done
}

release_finish() {
    release_status=$?
    trap - EXIT
    if [ "$release_status" -ne 0 ] || [ "${WL_RELEASE_KEEP_TEST_KEYS:-0}" != 1 ]; then
        release_retire_keys
        echo 'way-release: private test keys retired' >&2
    fi
    exit "$release_status"
}

# Call once, before the first key is made or used.
release_key_lifetime() {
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
