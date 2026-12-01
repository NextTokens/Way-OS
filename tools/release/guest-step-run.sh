#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs one step that signs, issues or finalises in a Debian builder guest (tools/release/guest-step.sh),
# so that none of it happens on this machine (owner decision 10).
#   sh tools/release/guest-step-run.sh <name> <folder>
# <folder>, below the checkout's local/tmp, holds what the caller prepared: steps.sh (the step, run
# from the tree's root in the guest with IN, KEYS, WORK and OUT set), in/ (its inputs, optional)
# and keys/ (the private keys it uses, optional). Its results land in <folder>/out. Before the run
# the tracked tree at HEAD is packed for the guest (git archive), nothing untracked. After it:
# every returned file against the guest's digest list and no other; unless the step returns keys
# (WL_GUEST_STEP_KEYS_BACK=1, the issuance), no private byte of any staged key in what came back.
# The staged keys are removed from the payload when the run ends, and the run's own copy of the
# results is emptied of private keys once copied (the runner deletes the payload disk itself).
# Private keys: every file this script and the runner make is this user's only (umask 077, so the
# runner's payload image, which holds the staged keys, is 0600); the staged keys are 0600 in a 0700
# folder; and on any exit (a failure, an interrupt, the end) every private key that is not the
# step's result is shredded and removed: the payload's copy, the runner's payload image and its
# copy of the results (local/build/instance-debian/run-*-<pid>, local/tmp/way-instance-debian/
# run-*-<pid>), and, unless the step ended well, the keys it returned (<folder>/out).
# The guest boots one of WL_GUEST_STEP_KERNEL, WL_KERNEL_GUEST_BOOT and WL_KERNEL_OUT, or, when none
# is named, the pinned Debian image's own kernel: a guest-built output (tools/kernel-guest-verify.sh
# --guest) or the image's kernel (tools/instance/debian/image-kernel.sh --verify), one the caller
# holds when it can (tools/kernel-out.sh: kernel outputs are held before the Secure Boot keys).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
umask 077
fail() { echo "way-guest-step: $*" >&2; exit 1; }
# retire <path>...: every file below each path that is a key or holds one, shredded, then removed.
retire() {
    for retire_path in "$@"; do
        [ -e "$retire_path" ] || continue
        find "$retire_path" -type f \( -name '*.key' -o -name '*.pem' -o -name 'payload.img' \) -exec shred -u -- {} + 2>/dev/null || :
        find "$retire_path" -type f -exec grep -l -Z -e 'PRIVATE KEY-----' -- {} + 2>/dev/null |
            xargs -0 -r shred -u -- 2>/dev/null || :
    done
}
child= done_well=0
cleanup() {
    status=$?
    trap - EXIT INT TERM HUP
    if [ -n "$child" ]; then
        kill -TERM "$child" 2>/dev/null || :
        wait "$child" 2>/dev/null || :
        for run_folder in "$WL"/local/tmp/way-instance-debian/run-*-"$child" "$WL"/local/build/instance-debian/run-*-"$child"; do
            [ -d "$run_folder" ] && retire "$run_folder"
        done
    fi
    retire "${payload:-/nonexistent}/keys" "${payload:-/nonexistent}/payload.img"
    [ "$done_well" = 1 ] || retire "$folder/out"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP
[ $# -eq 2 ] || fail 'usage: guest-step-run.sh <name> <folder>'
name=$1
folder=$(CDPATH= cd -P -- "$2" && pwd -P && echo .) || fail "no folder $2"
folder=${folder%?}; folder=${folder%?}
_tmp_root=$(CDPATH= cd -P -- "$WL/local/tmp" && pwd -P && echo .) || fail "no folder $WL/local/tmp"
_tmp_root=${_tmp_root%?}; _tmp_root=${_tmp_root%?}
case "$folder" in "$_tmp_root"/*) ;; *) fail "the folder $folder is not below local/tmp" ;; esac
[ -f "$folder/steps.sh" ] || fail "no steps.sh in $folder"
[ ! -e "$folder/out" ] || fail "$folder/out exists already"
if [ "${WL_GUEST_STEP_OUT_DISK:-0}" = 1 ]; then
    [ ! -e "$folder/keys" ] && [ "${WL_GUEST_STEP_KEYS_BACK:-0}" != 1 ] ||
        fail "the step $name has keys or returns keys: its OUT stays on the guest's tmpfs (WL_GUEST_STEP_OUT_DISK refused)"
fi
# The first of them the caller already holds (WL_KERNEL_HELD, by physical path): a caller that holds
# the keys can take no other kernel output (tools/kernel-out.sh); else the first that is there.
kernel=
for candidate in "${WL_GUEST_STEP_KERNEL:-}" "${WL_KERNEL_GUEST_BOOT:-}" "${WL_KERNEL_OUT:-}"; do
    [ -n "$candidate" ] && [ -f "$candidate/arch/x86/boot/bzImage" ] || continue
    physical=$(CDPATH= cd -P -- "$candidate" && pwd -P && echo .)
    physical=${physical%?}; physical=${physical%?}
    case ":${WL_KERNEL_HELD:-}:" in *":$physical:"*) kernel=$candidate; break ;; esac
done
if [ -z "$kernel" ]; then
    for candidate in "${WL_GUEST_STEP_KERNEL:-}" "${WL_KERNEL_GUEST_BOOT:-}" "${WL_KERNEL_OUT:-}"; do
        [ -n "$candidate" ] && [ -f "$candidate/arch/x86/boot/bzImage" ] && { kernel=$candidate; break; }
    done
fi
# None named: the pinned Debian image's own kernel (tools/instance/debian/image-kernel.sh), as every
# guest build takes it. One named but none there: refused (a caller that names one means it).
if [ -z "$kernel" ] && [ -z "${WL_GUEST_STEP_KERNEL:-}${WL_KERNEL_GUEST_BOOT:-}${WL_KERNEL_OUT:-}" ]; then
    kernel=$(sh tools/instance/debian/image-kernel.sh) || fail "the pinned image's own kernel could not be taken out of the image"
fi
[ -n "$kernel" ] && [ -f "$kernel/arch/x86/boot/bzImage" ] ||
    fail "the step $name runs in a builder guest: the kernel it boots (WL_GUEST_STEP_KERNEL, WL_KERNEL_GUEST_BOOT or WL_KERNEL_OUT) is not there"
if [ -e "$kernel/.way-image-kernel" ] || [ -L "$kernel/.way-image-kernel" ]; then
    sh tools/instance/debian/image-kernel.sh --verify "$kernel" || fail "the kernel $kernel does not pass the image kernel's check"
else
    WL_KERNEL_REQUIRE_GUEST_BOOT=1 sh tools/kernel-guest-verify.sh --guest "$kernel" || fail "the kernel $kernel is not a guest build whose boot kernel chain passes the allowlist"
fi
payload=$folder/payload
mkdir -m 700 "$payload"
cp tools/release/guest-step.sh "$payload/run.sh"
printf 'debian\n' > "$payload/bases"
printf '%s\n' "$name" > "$payload/name"
# Files 0644 and folders 0755 (not git archive's default 0664 and 0775): the builder guest test
# runs only files owned by root and writable by no one else (tools/builder-guest.sh).
git -c tar.umask=0022 archive --format=tar HEAD > "$payload/tree.tar"
# The qemu-utils a step writes a shipped qcow2 with: the tool root's [host-run] version.
sh tools/guest-qemu-utils.sh > "$payload/qemu-utils.version"
cp "$folder/steps.sh" "$payload/steps.sh"
[ ! -d "$folder/in" ] || cp -a "$folder/in" "$payload/in"
staged_keys=
if [ -d "$folder/keys" ]; then
    mkdir -m 700 "$payload/keys"
    cp -a "$folder/keys/." "$payload/keys/"
    find "$payload/keys" -type f -exec chmod 600 {} +
    staged_keys=$(find "$folder/keys" -name '*.key' | LC_ALL=C sort)
fi
# Where the guest's OUT is (tools/release/guest-step.sh): a step that returns keys says so to the
# guest (keys-back), whose OUT then stays on its tmpfs; a step that returns a whole image asks for
# OUT on the disk (WL_GUEST_STEP_OUT_DISK=1, refused above for a step with keys or keys back).
[ "${WL_GUEST_STEP_KEYS_BACK:-0}" != 1 ] || : > "$payload/keys-back"
[ "${WL_GUEST_STEP_OUT_DISK:-0}" != 1 ] || : > "$payload/out-on-disk"
log=$folder/guest.log
[ "$(umask)" = 0077 ] || fail 'the umask is not 077: the payload image would be readable by others'
# In the background, so that an interrupt reaches the trap above while the guest runs.
env WL_KERNEL_OUT="$kernel" WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=base WL_INSTANCE_NET=1 \
    ${WL_GUEST_STEP_SCRATCH_SIZE:+WL_INSTANCE_SCRATCH_SIZE=$WL_GUEST_STEP_SCRATCH_SIZE} \
    WL_INSTANCE_RESULTS_SIZE=${WL_GUEST_STEP_RESULTS_SIZE:-1024M} WL_VM_MEMORY=${WL_GUEST_STEP_MEMORY:-4096} \
    WL_VM_SECONDS=1800 sh tools/instance/run-instance.sh "$payload" > "$log" 2>&1 &
child=$!
run_status=0
wait "$child" || run_status=$?
retire "$payload/keys"
[ "$run_status" = 0 ] || {
    grep -E 'WAY-|run-instance:' "$log" | tail -n 20 >&2; fail "the step $name failed in the guest"; }
grep -E '^WAY-STEP ' "$log" >&2
[ "$(grep -c "^WAY-STEP done in the guest: $name\$" "$log")" = 1 ] || fail "the guest did not finish the step $name"
results=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$log" | tail -n 1)
case "$results" in "$WL"/local/tmp/*) ;; *) fail 'invalid results folder' ;; esac
(cd "$results/out" && prlimit --core=1:1 -- sha256sum --quiet --strict -c ../out.sha256) ||
    fail 'a returned file does not match the guest digest list'
listed=$(awk '{ print $2 }' "$results/out.sha256" | LC_ALL=C sort)
found=$(cd "$results/out" && find . -type f | sed 's@^\./@@' | LC_ALL=C sort)
[ "$listed" = "$found" ] || fail 'the guest returned files its digest list does not name'
if [ "${WL_GUEST_STEP_KEYS_BACK:-0}" != 1 ]; then
    for key in $staged_keys; do
        toolroot_python_core --site tools/key-absent.py "$key" "$results" > /dev/null ||
            fail "the private bytes of $key are in what the guest returned"
    done
fi
cp -a "$results/out" "$folder/out"
cp "$results/tools.tsv" "$folder/tools.tsv"
[ ! -f "$results/steps.log" ] || cp "$results/steps.log" "$folder/steps.log"
retire "$results"
done_well=1
echo "way-guest-step: $name done in the builder guest ($(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$folder/tools.tsv"))" >&2
