# SPDX-License-Identifier: GPL-3.0-or-later
# Shared by the host scripts of tools/debvm/ (make-vm.sh, demonstrate.sh, collect.sh), sourced
# once WL is the repository root (resolved physically). Nothing here changes this machine: the
# checks read /sys, /dev/kvm's mode, the drive's use and the process table, and everything
# written is under local/.

debvm_fail() { echo "debvm: $*" >&2; exit 2; }

# The drive's limits (the project's own: builds refuse above 85%): a run starts only at 75% or
# below, and demonstrate.sh ends its run once the drive passes 85%.
DEBVM_START_PERCENT=75
DEBVM_STOP_PERCENT=85
DEBVM_DIR=$WL/local/tmp/debvm

debvm_disk_percent() {
    df -P -- "$WL/local" | awk 'NR == 2 { sub(/%$/, "", $5); print $5 }'
}
debvm_disk_start() {
    _dp=$(debvm_disk_percent)
    case "$_dp" in ''|*[!0-9]*) debvm_fail "the use of the drive of $WL/local cannot be read" ;; esac
    [ "$_dp" -le "$DEBVM_START_PERCENT" ] ||
        debvm_fail "the drive of $WL/local is $_dp% full: a run starts only at $DEBVM_START_PERCENT% or below"
}

# Nested virtualisation, read only: the VM's own guests (builder, image builders, walks) need it.
debvm_nested() {
    for _dn in /sys/module/kvm_amd/parameters/nested /sys/module/kvm_intel/parameters/nested; do
        [ -r "$_dn" ] || continue
        case "$(cat "$_dn")" in 1|Y|y) echo "$_dn=$(cat "$_dn")"; return 0 ;; esac
    done
    return 1
}

# Is this run under the heavy lane? The same rule as tools/kernel-variant.sh (under_lane): an
# ancestor is "flock <...>/lane-heavy.lock <command>". The VM is a heavy guest for its whole run;
# it is never started outside the lane.
debvm_under_lane() {
    _dl=$$
    while [ "${_dl:-1}" -gt 1 ]; do
        if tr '\0' ' ' < "/proc/$_dl/cmdline" 2>/dev/null |
            grep -q -E '^flock( -[A-Za-z]+)* [^ ]*lane-heavy\.lock '; then
            return 0
        fi
        _dl=$(ps -o ppid= -p "$_dl" 2>/dev/null | tr -d ' ')
    done
    return 1
}

# The kept layer of run A, named by what makes it: the package list, the provision step and the
# base's pins. A change to any of them is a new layer beside the old one.
debvm_layer() {
    _dd=$(cat "$WL/tools/debvm/packages.list" "$WL/tools/debvm/provision.sh" \
        "$WL/tools/instance/debian/image.env" "$WL/tools/instance/debian/archive-pins" | sha256sum | cut -c1-12)
    printf 'debvm-host-%s\n' "$_dd"
}

# debvm_packages: the package names of packages.list, one a line.
debvm_packages() {
    sed -e 's/#.*//' "$WL/tools/debvm/packages.list" | awk 'NF && !seen[$1]++ { print $1 }'
}

# debvm_results <runner log>: the results folder of a run that passed, from the runner's own line,
# and only one under local/tmp.
debvm_results() {
    _dr=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$1" | tail -n 1)
    [ -n "$_dr" ] || _dr=$(sed -n 's@^run-instance: FAIL .*see \(.*\)/serial\.log$@\1/results@p' "$1" | tail -n 1)
    case "$_dr" in "$WL"/local/tmp/*) printf '%s\n' "$_dr" ;; *) return 1 ;; esac
}

# The three inputs run B takes from this machine, each checked before it is staged (the guest
# checks them again): the bundle of main, the pinned cloud image, the pinned kernel release with
# kernel.org's list. Nothing else of this machine goes into the VM.
# debvm_check_bundle <bundle> <commit>: a valid bundle whose one head, refs/heads/main, is <commit>.
debvm_check_bundle() {
    git bundle verify -q "$1" > /dev/null 2>&1 || { echo "debvm: $1 is not a valid bundle" >&2; return 1; }
    _db=$(git bundle list-heads "$1") || return 1
    [ "$_db" = "$2 refs/heads/main" ] ||
        { echo "debvm: the bundle $1 holds '$_db', not refs/heads/main at $2 alone" >&2; return 1; }
}
# debvm_check_image <file>: the image tools/instance/debian/image.env pins (both digests); needs
# tools/instance/base.sh sourced.
debvm_check_image() {
    instance_image_verified "$1" || { echo "debvm: $1 is not the pinned cloud image" >&2; return 1; }
}
# debvm_check_kernel <tarball> <sha256sums.asc>: the release kernel/base.env pins, listed with
# the same digest in kernel.org's list (tools/fetch-kernel.sh checks both again in the VM).
debvm_check_kernel() {
    (
        . "$WL/kernel/base.env"
        _dk=$(sha256sum < "$1" | cut -d ' ' -f 1)
        [ -n "$WL_KERNEL_SHA256" ] && [ "$_dk" = "$WL_KERNEL_SHA256" ] ||
            { echo "debvm: $1 has the SHA-256 $_dk, not the $WL_KERNEL_SHA256 kernel/base.env pins" >&2; exit 1; }
        _dl=$(awk -v name="linux-$WL_KERNEL_VERSION.tar.xz" '$2 == name { print $1 }' "$2")
        [ "$_dl" = "$_dk" ] ||
            { echo "debvm: $2 does not list linux-$WL_KERNEL_VERSION.tar.xz with that digest" >&2; exit 1; }
    )
}
