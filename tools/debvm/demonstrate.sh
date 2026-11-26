#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run B of the clean Debian 13 VM (tools/debvm/README.md): the layer run A kept
# (tools/debvm/make-vm.sh) booted once, long, with nested virtualisation; inside it, as its
# ordinary user and with nothing set, the default build, tests and boot of every supported variant:
# every suite the interface documents give for the default path (tools/debvm/steps.tsv, run by
# tools/debvm/guest-demonstrate.sh; tools/debvm/README.md, Scope). From this machine it takes
# three inputs and nothing else: a bundle of main, the pinned cloud image and the pinned kernel
# release with kernel.org's list, each checked here (tools/debvm/common.sh) and again in the VM.
# The evidence (every step's command, status, time, verdict lines and log tail; the package record;
# the commit; the inputs' digests) comes back on the results disk and is copied to
# local/tmp/debvm/evidence/<layer>/demonstrate-<time>/ with SUMMARY.txt. A FAILED step also
# brings back what it left inside the VM, within fixed caps (guest-demonstrate.sh, evidence), and
# SUMMARY.txt has a line of numbers for each.
#
# Usage, under the heavy lane (it also holds one of the two kernel build slots for its whole run,
# as it builds kernels inside):
#   flock -x local/locks/lane-heavy.lock prlimit --core=1:1 -- sh tools/debvm/demonstrate.sh
#   sh tools/debvm/demonstrate.sh --stage-only <new folder>   stage the payload only
#   --steps <step>[,<step>...] (with either): a TARGETED run B, of the named steps of steps.tsv and
#       every step they need, in the list's order (tests/way-debvm/lists.py --subset says which);
#       it looks into those steps and is never the demonstration, and its record and SUMMARY.txt
#       say so.
# The run is stopped (every process of its session: the runner, its boot pipeline, QEMU) when the
# drive passes 85% or its use cannot be read, and when this script gets TERM, INT or HUP; it
# starts only at 75% or below.
set -eu
unset CDPATH
WL=$(CDPATH= cd -P -- "${0%"${0##*/}"}../.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tools/debvm/common.sh"
usage() { echo "usage: demonstrate.sh [--steps <step>[,<step>...]] [--stage-only <new folder>]" >&2; exit 2; }
stage= steps=
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] && [ -n "$2" ] || usage
    case $1 in
    --stage-only) [ -z "$stage" ] || usage; stage=$2 ;;
    --steps) [ -z "$steps" ] || usage; steps=$2 ;;
    *) usage ;;
    esac
    shift 2
done
WL_INSTANCE_DIST=debian
export WL_INSTANCE_DIST
. "$WL/tools/instance/base.sh"
. "$WL/kernel/base.env"
layer=$(debvm_layer)
# The VM: its memory, the memory scope's headroom above it (QEMU itself, its disks' page cache),
# and its kernel's extra command line: no-kvmapf, so that the kernel takes no asynchronous page
# faults from the host (a guest page the host has paged out then stalls the vCPU instead; Debian's
# kernel panicked on such a fault in kernel mode under host memory pressure). It starts only when
# the host has the VM's memory and MEMORY_MARGIN MiB more available (the headroom and the host's
# own work).
VM_MEMORY=24576
VM_HEADROOM=3072
VM_APPEND=no-kvmapf
MEMORY_MARGIN=8192
TARBALL=$WL/local/downloads/linux-$WL_KERNEL_VERSION.tar.xz
SUMS=$WL/local/downloads/sha256sums.asc

# stage_payload <new folder>: run.sh, bases, steps.tsv, py313-check.py, commit, layer, and
# (a targeted run) subset, the names asked for, with steps.tsv holding those steps and what they
# need (tests/way-debvm/lists.py --subset, which refuses a name that is no step before anything is
# staged); and
# inputs/ with the three inputs and their digests. Nothing else.
stage_payload() {
    [ ! -e "$1" ] && [ ! -L "$1" ] || debvm_fail "the payload folder $1 exists already"
    commit=$(git -C "$WL" rev-parse --verify -q 'refs/heads/main^{commit}') || debvm_fail "no branch main"
    chosen=
    if [ -n "$steps" ]; then
        chosen=$(python3 -I -B "$WL/tests/way-debvm/lists.py" "$WL" --subset "$steps") && [ -n "$chosen" ] ||
            debvm_fail "refused: --steps $steps (tests/way-debvm/lists.py --subset)"
    fi
    mkdir -p -- "$1/inputs"
    git -C "$WL" bundle create -q "$1/inputs/main.bundle" refs/heads/main 2> /dev/null ||
        debvm_fail "the bundle of main could not be made"
    debvm_check_bundle "$1/inputs/main.bundle" "$commit" || debvm_fail "the bundle is not main at $commit"
    debvm_check_image "$INSTANCE_IMAGE" || debvm_fail "refused: the image"
    debvm_check_kernel "$TARBALL" "$SUMS" || debvm_fail "refused: the kernel release"
    cp "$INSTANCE_IMAGE" "$1/inputs/$WL_INSTANCE_IMAGE"
    cp "$TARBALL" "$SUMS" "$1/inputs/"
    # The copies, checked as staged (a copy is what goes in).
    debvm_check_image "$1/inputs/$WL_INSTANCE_IMAGE" || debvm_fail "refused: the staged image"
    debvm_check_kernel "$1/inputs/${TARBALL##*/}" "$1/inputs/sha256sums.asc" || debvm_fail "refused: the staged kernel release"
    (cd "$1/inputs" && sha256sum -- * > ../inputs.sha256)
    install -m 755 "$WL/tools/debvm/guest-demonstrate.sh" "$1/run.sh"
    install -m 644 "$WL/tools/debvm/steps.tsv" "$WL/tools/debvm/py313-check.py" "$1/"
    if [ -n "$steps" ]; then
        printf '%s\n' "$chosen" > "$1/steps.tsv"
        printf '%s\n' "$steps" > "$1/subset"
        chmod 644 "$1/subset"
    fi
    printf 'debian\n' > "$1/bases"
    printf '%s\n' "$commit" > "$1/commit"
    printf '%s\n' "$layer" > "$1/layer"
    printf 'folder=%s image=%s\n' "$WL_INSTANCE_FOLDER" "$WL_INSTANCE_IMAGE" > "$1/image"
    chmod 755 "$1/inputs"
    chmod 644 "$1/bases" "$1/commit" "$1/layer" "$1/image" "$1/inputs.sha256" "$1/inputs/"*
}

# steps_note <payload folder>: the run's steps, in one line.
steps_note() {
    if [ -f "$1/subset" ]; then
        echo "steps TARGETED, not the demonstration: $(grep -c . "$1/steps.tsv") steps for --steps $(cat "$1/subset")"
    else
        echo "steps all: $(grep -c -v -e '^#' -e '^[[:space:]]*$' "$1/steps.tsv") of tools/debvm/steps.tsv"
    fi
}
if [ -n "$stage" ]; then
    stage_payload "$stage"
    echo "debvm: staged run B of main $(cat "$stage/commit") on the layer $layer in $stage ($(steps_note "$stage"))"
    exit 0
fi

nested=$(debvm_nested) || debvm_fail "this machine offers no nested virtualisation"
[ -w /dev/kvm ] || debvm_fail "/dev/kvm is not usable by this user"
debvm_disk_start
debvm_under_lane || debvm_fail "the VM is a heavy guest: run it under flock -x $WL/local/locks/lane-heavy.lock"
debvm_memory_check "$VM_MEMORY" "$MEMORY_MARGIN" /proc/meminfo || exit 1
[ -f "$INSTANCE_OUT/$layer.qcow2" ] || debvm_fail "no layer $layer: run A first (tools/debvm/make-vm.sh)"
kernel=$(sh "$WL/tools/instance/debian/image-kernel.sh") || debvm_fail "the pinned image's own kernel could not be taken out of the image"

# One of the two kernel build slots, held until this script exits (tools/build-kernel.sh's rule:
# no more than two kernel builds at once on this machine; the VM builds kernels inside).
mkdir -p "$WL/local/locks"
exec 9>"$WL/local/locks/build.0"
if ! flock -n 9; then
    exec 9>"$WL/local/locks/build.1"
    if ! flock -n 9; then
        echo "debvm: two kernel builds are running; waiting for a slot" >&2
        flock 9
    fi
fi

when=$(date -u +%Y%m%dT%H%M%SZ)
run=$DEBVM_DIR/$layer/demonstrate-$when
mkdir -p "$DEBVM_DIR/$layer"
mkdir -m 700 "$run"
stage_payload "$run/payload"
echo "debvm: run B of main $(cat "$run/payload/commit") on $layer ($nested)"
steps_note "$run/payload" > "$run/steps-note"
echo "debvm: $(cat "$run/steps-note")"
# The runner in a session of its own, watched (tools/debvm/common.sh, debvm_watched): once the
# drive passes 85%, or its use cannot be read, or this script gets TERM, INT or HUP, every process
# of that session (the runner, its boot pipeline, timeout, QEMU) is stopped and the stop recorded
# in watch.log; the runner's own exit removes its disks (nothing signals it while it does).
# The VM has the invariant TSC (WL_VM_INVTSC=1, tools/instance/boot.sh): its kernel keeps the TSC
# as its clock, so the guests its steps boot get a stable one; without it every one of them warns
# "Unstable clock detected" and fails its judge. Its own boot is judged with the word debvm-vm too
# (tools/kernel-log.allow: the one warning the invariant TSC brings, on an AMD processor).
status=0
debvm_watched "$run/watch.log" 60 env WL_KERNEL_OUT="$kernel" WL_INSTANCE_BASE="$layer" WL_INSTANCE_NET=1 \
    WL_VM_INVTSC=1 WL_INSTANCE_SCOPE=debvm-vm WL_VM_APPEND="$VM_APPEND" \
    WL_PEAK_OVERLAY_MARKER="$run/active-disks" \
    WL_VM_CPUS=12 WL_VM_MEMORY="$VM_MEMORY" WL_VM_MEMORY_HEADROOM="$VM_HEADROOM" WL_INSTANCE_SCRATCH_SIZE=320G \
    WL_INSTANCE_RESULTS_SIZE=12288M WL_VM_SECONDS=216000 \
    sh "$WL/tools/instance/run-instance.sh" "$run/payload" > "$run/runner.log" 2>&1 || status=$?
# The runner names its disk folder in active-disks and removes the marker after the folder. A
# marker still there means its cleanup did not finish (a stop that had to kill it, or a runner
# that died): the folder is removed here, contained (tools/debvm/common.sh, debvm_remove_disks).
debvm_remove_disks "$run/active-disks" "$INSTANCE_OUT" "$run/watch.log" || { [ "$status" -ne 0 ] || status=1; }

# The evidence: the results disk as it came back, the runner's log and serial log, the summary.
evidence=$DEBVM_DIR/evidence/$layer/demonstrate-$when
mkdir -p "$evidence"
cp "$run/runner.log" "$run/payload/commit" "$run/payload/inputs.sha256" "$evidence/"
[ ! -f "$run/watch.log" ] || cp "$run/watch.log" "$evidence/"
if results=$(debvm_results "$run/runner.log") && [ -d "$results" ]; then
    cp -R "$results/." "$evidence/"
    results_dir=$(dirname -- "$results" && echo .)
    results_dir=${results_dir%?}; results_dir=${results_dir%?}
    [ ! -f "$results_dir/serial.log" ] || cp "$results_dir/serial.log" "$evidence/"
fi
# evidence_lines <evidence folder>: for each failed step that brought back what it left in the VM
# (its vm-files.tsv), the archive's bytes as this machine reads them and the files kept and left as
# counted here; then their sum. Numbers only: a path in the list is the VM's word.
evidence_lines() {
    _n=0 _sum=0
    for _list in "$1"/demo/*/vm-files.tsv; do
        [ -f "$_list" ] || continue
        _dir=${_list%/vm-files.tsv}
        _bytes=0
        [ ! -f "$_dir/vm.tar.gz" ] || _bytes=$(stat -c %s "$_dir/vm.tar.gz")
        echo "EVIDENCE ${_dir##*/} archive_bytes=$_bytes kept=$(grep -c "$(printf '\t')kept" "$_list" || :) left=$(grep -c "$(printf '\t')left: " "$_list" || :)"
        _n=$((_n + 1)) _sum=$((_sum + _bytes))
    done
    [ "$_n" -eq 0 ] || echo "EVIDENCE $_n failed steps, $_sum bytes of archives (caps: 16 MiB a file, 128 MiB a step, 3 GiB a run)"
}
{
    echo "main $(cat "$run/payload/commit")"
    echo "layer $layer"
    cat "$run/steps-note"
    echo "vm memory=$VM_MEMORY headroom=$VM_HEADROOM append=$VM_APPEND invtsc=1"
    echo "run-instance status=$status"
    [ ! -f "$run/watch.log" ] || cat "$run/watch.log"
    grep -h '^run-instance: ' "$run/runner.log" | tail -n 3
    [ ! -f "$evidence/demo/steps.txt" ] || cat "$evidence/demo/steps.txt"
    evidence_lines "$evidence"
    [ ! -f "$evidence/demo/record/toolroot/digests.txt" ] || sed 's/^/toolroot /' "$evidence/demo/record/toolroot/digests.txt"
} > "$evidence/SUMMARY.txt"
# The payload's copies of the inputs are this run's alone: removed by their literal folder.
rm -rf -- "${run:?}/payload/inputs"
cat "$evidence/SUMMARY.txt"
echo "debvm: evidence in $evidence"
[ "$status" -eq 0 ]
