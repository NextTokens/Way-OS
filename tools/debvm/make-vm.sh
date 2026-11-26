#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run A of the clean Debian 13 VM (tools/debvm/README.md): the pinned Debian cloud image
# (tools/instance/debian/image.env, both digests checked) booted by the project's own instance
# runner under the image's own kernel, with the packages of tools/debvm/packages.list installed
# from the pinned snapshot (tools/debvm/provision.sh). The disk is kept as the layer
# debvm-host-<digest> (tools/debvm/common.sh, debvm_layer) in local/build/instance-debian/, the
# environment tools/debvm/demonstrate.sh starts from; the record of every installed package and
# version goes to local/tmp/debvm/evidence/<layer>/provision/.
#
# Usage, under the heavy lane (the VM is a heavy guest; it refuses to start outside it):
#   flock -x local/locks/lane-heavy.lock prlimit --core=1:1 -- sh tools/debvm/make-vm.sh
#   sh tools/debvm/make-vm.sh --stage-only <new folder>   stage the payload only (no lane, no guest)
# Refused: without nested virtualisation on this machine, without a writable /dev/kvm, with the
# drive above 75%, outside the lane, when the layer exists already (a layer is never made over;
# remove it by its literal path to make it again).
set -eu
unset CDPATH
WL=$(CDPATH= cd -P -- "${0%"${0##*/}"}../.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tools/debvm/common.sh"
usage() { echo "usage: make-vm.sh [--stage-only <new folder>]" >&2; exit 2; }
stage=
case "${1:-}" in
--stage-only) [ $# -eq 2 ] || usage; stage=$2 ;;
'') [ $# -eq 0 ] || usage ;;
*) usage ;;
esac
WL_INSTANCE_DIST=debian
export WL_INSTANCE_DIST
. "$WL/tools/instance/base.sh"
layer=$(debvm_layer)

# stage_payload <new folder>: run.sh (provision.sh), bases, packages.txt; nothing else.
stage_payload() {
    [ ! -e "$1" ] && [ ! -L "$1" ] || debvm_fail "the payload folder $1 exists already"
    mkdir -p -- "$1"
    install -m 755 "$WL/tools/debvm/provision.sh" "$1/run.sh"
    printf 'debian\n' > "$1/bases"
    debvm_packages > "$1/packages.txt"
    chmod 644 "$1/bases" "$1/packages.txt"
    [ -s "$1/packages.txt" ] || debvm_fail "tools/debvm/packages.list names no package"
}

if [ -n "$stage" ]; then
    stage_payload "$stage"
    echo "debvm: staged run A for the layer $layer in $stage"
    exit 0
fi

nested=$(debvm_nested) || debvm_fail "this machine offers no nested virtualisation (kvm_amd or kvm_intel, parameter nested): the VM's own guests could not run"
[ -w /dev/kvm ] || debvm_fail "/dev/kvm is not usable by this user"
debvm_disk_start
debvm_under_lane || debvm_fail "the VM is a heavy guest: run it under flock -x $WL/local/locks/lane-heavy.lock"
kept=$INSTANCE_OUT/$layer.qcow2
[ ! -e "$kept" ] || debvm_fail "the layer $kept exists already: it is never made over"
[ -f "$INSTANCE_IMAGE" ] || debvm_fail "no pinned image at $INSTANCE_IMAGE (sh tools/instance/fetch-image.sh)"
instance_image_verified "$INSTANCE_IMAGE" || debvm_fail "$INSTANCE_IMAGE is not the image $INSTANCE_ENV pins"

# The VM runs the pinned image's own kernel (its modules, kvm among them, are on its own disk).
kernel=$(sh "$WL/tools/instance/debian/image-kernel.sh") || debvm_fail "the pinned image's own kernel could not be taken out of the image"
# The base disk, made by the project's first boot when this checkout has none.
if [ ! -f "$INSTANCE_OUT/$(instance_prepared base)" ]; then
    WL_KERNEL_OUT=$kernel sh "$WL/tools/instance/prepare.sh"
fi

run=$DEBVM_DIR/$layer
mkdir -p "$DEBVM_DIR"
[ ! -e "$run" ] || debvm_fail "$run exists already (an earlier attempt: remove it by its literal path)"
mkdir -m 700 "$run"
stage_payload "$run/payload"
echo "debvm: run A for $layer ($nested; the image's own kernel $kernel)"
status=0
WL_KERNEL_OUT=$kernel WL_INSTANCE_NET=1 WL_INSTANCE_COMMIT=$layer WL_VM_CPUS=4 WL_VM_MEMORY=4096 \
    WL_VM_SECONDS=2400 WL_INSTANCE_RESULTS_SIZE=256M \
    sh "$WL/tools/instance/run-instance.sh" "$run/payload" > "$run/runner.log" 2>&1 || status=$?
cat "$run/runner.log"
evidence=$DEBVM_DIR/evidence/$layer/provision
mkdir -p "$evidence"
cp "$run/runner.log" "$evidence/"
if results=$(debvm_results "$run/runner.log") && [ -d "$results" ]; then
    cp -R "$results/." "$evidence/"
    results_dir=$(dirname -- "$results" && echo .)
    results_dir=${results_dir%?}; results_dir=${results_dir%?}
    [ ! -f "$results_dir/serial.log" ] || cp "$results_dir/serial.log" "$evidence/"
fi
grep -h '^WAY-DEBVM' "$evidence/output.log" 2>/dev/null > "$evidence/verdicts.txt" || :
echo "run-instance status=$status" >> "$evidence/verdicts.txt"
if [ "$status" -ne 0 ] || [ ! -f "$kept" ]; then
    debvm_fail "run A did not pass (status $status): $evidence"
fi
sha256sum "$kept" > "$evidence/layer.sha256"
echo "debvm: the layer $kept is the clean Debian 13 environment; record in $evidence"
