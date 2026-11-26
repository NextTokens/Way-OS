#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boots the small guest of tools/run-vm.sh N times for one case of README.md and judges what
# the kernel said on the console from the guest program's "console-open" line to the
# kernel's own last line ("reboot: Power down" or "reboot: Restarting system").
#
# Usage: sh tests/way-kshutdown/run.sh <case> [boots, default 20] [poweroff|reboot]
#   cases: net, net-toggle, anchor, anchor-flood, anchor-stop, anchor-kill (README.md)
#   WL_KERNEL_OUT   the kernel build to boot (see tools/kernel-out.sh); without it the audit
#                   variant of linux/ (dev with the virtual TPM proxy), or of WL_KERNEL_SRC
#   WL_KSHUTDOWN_NAPI_TX  0 or 1: the network driver's TX mode for the net cases, set on the
#                   kernel command line (virtio_net.napi_tx=); default the driver's (1)
#   WL_KSHUTDOWN_SCRATCH  where the boots' consoles go (default local/tmp/way-kshutdown/runs)
# The emulator is resolved to an absolute path once, and a qemu-system-x86_64 first on PATH
# for this run runs it (quoted) and keeps its exit status for this script; for the net cases
# it adds one paravirtual network device with no network backend at all: the emulator's
# network core drops each frame it sends (and says so once at start, "nic ... has no peer"),
# so nothing leaves the emulator process (no relay, no host network). A device on a hub with
# no other port would not do: the hub then takes no frame, and the transmit ring never
# completes. tools/run-vm.sh has no option for a device or for its emulator's status.
# A boot passes when the emulator ended with status 0 within its time limit, the guest said
# going-down once, for the case and mode asked for, then console-open, and the kernel's last
# line of that mode came (and no other), within the case's bound after going-down, tools/judge-log.sh finds nothing in the console's failure markers or in the
# kernel lines from going-down on (and the early records), and:
#   net, net-toggle, anchor, anchor-flood   no kernel line came at all;
#   anchor-stop     the Way module said nothing (the TPM driver's own lines about a TPM that
#                   does not answer are the case's, and only those);
#   anchor-kill     the module warned when the TPM emulator was killed during the run (its
#                   lines and the TPM driver's are the case's).
# The run passes when every one of the boots passed. The guest does not end through the
# hand-over (it powers itself off with its load still running), so tools/run-vm.sh judges
# each boot FAIL; its verdict is not used here.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-system-x86_64 (and the rest of tools/toolroot-bin) by name
HERE=$WL/tests/way-kshutdown
CASE=${1:?usage: run.sh <case> [boots] [poweroff|reboot]}
BOOTS=${2:-20}
MODE=${3:-poweroff}
fail() { echo "way-kshutdown: $*" >&2; exit 2; }
case "$CASE" in net|net-toggle|anchor|anchor-flood|anchor-stop|anchor-kill) ;; *) fail "unknown case $CASE" ;; esac
case "$BOOTS" in ''|*[!0-9]*) fail "the boot count must be a number of 1 or more: $BOOTS" ;; esac
[ "$BOOTS" -ge 1 ] || fail "the boot count must be 1 or more: $BOOTS"
case "$MODE" in poweroff|reboot) ;; *) fail "unknown mode $MODE" ;; esac
case "$CASE" in anchor-stop|anchor-kill) [ "$MODE" = poweroff ] || fail "$CASE powers off" ;; esac
# The time limit of a boot and the bound on its way down (seconds from going-down to the
# kernel's last line). A stopped TPM emulator: the TPM driver waits up to 120 s for each
# command under way and for its own shutdown command (TPM2_DURATION_DEFAULT), with or without
# the Way module.
case "$CASE" in
anchor-stop) LIMIT=${WL_VM_SECONDS:-400} BOUND=260 ;;
anchor-kill) LIMIT=${WL_VM_SECONDS:-90}  BOUND=10 ;;
*)           LIMIT=${WL_VM_SECONDS:-90}  BOUND=5 ;;
esac
EXPECT=
case "$CASE" in
anchor-stop) EXPECT='tpm tpm' ;;
anchor-kill) EXPECT='tpm tpm|audit chain: TPM register' ;;
esac
APPEND=${WL_VM_APPEND:-}
case "$CASE" in
net*) case "${WL_KSHUTDOWN_NAPI_TX:-}" in
      '') ;;
      0|1) APPEND="$APPEND virtio_net.napi_tx=$WL_KSHUTDOWN_NAPI_TX" ;;
      *) fail "WL_KSHUTDOWN_NAPI_TX must be 0 or 1" ;;
      esac ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
. "$WL/tools/kernel-out.sh"
kernel_out audit
export WL_KERNEL_OUT
NAME=way-kshutdown-$CASE
SCRATCH=${WL_KSHUTDOWN_SCRATCH:-$WL/local/tmp/way-kshutdown/runs}/$CASE-$MODE-napi${WL_KSHUTDOWN_NAPI_TX:-d}-$(date +%Y%m%d-%H%M%S)-$$
mkdir -p "$SCRATCH/bin"
payload=$(sh "$HERE/build.sh" "$CASE" "$MODE")
WL_GUEST_PAYLOAD="$payload" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME" > /dev/null

real=$(command -v qemu-system-x86_64) || fail "no qemu-system-x86_64"
case "$real" in /*) ;; *) fail "qemu-system-x86_64 is not an absolute path: $real" ;; esac
[ -x "$real" ] || fail "$real is not executable"
# shell-quoted: every ' becomes '\''
quoted="'$(printf '%s' "$real" | sed "s/'/'\\\\''/g")'"
device=
case "$CASE" in net*) device="-device virtio-net-pci,mac=02:00:00:00:00:0f" ;; esac
cat > "$SCRATCH/bin/qemu-system-x86_64" <<WRAP
#!/bin/sh
# Written by tests/way-kshutdown/run.sh: the emulator it resolved, and its exit status kept.
status=0
$quoted "\$@" $device || status=\$?
[ -z "\${WL_KSHUTDOWN_QEMU_STATUS:-}" ] || echo "\$status" > "\$WL_KSHUTDOWN_QEMU_STATUS"
exit "\$status"
WRAP
chmod 755 "$SCRATCH/bin/qemu-system-x86_64"
PATH=$SCRATCH/bin:$PATH

scopes="--scope guest:small --scope vm:$(printf %s "$NAME" | tr -c 'A-Za-z0-9._+-' '_')"
if [ -f "$WL_KERNEL_OUT/.way-fragments" ]; then
    while IFS= read -r fragment; do
        frag_name=$(basename -- "$fragment" .config && echo .)
        frag_name=${frag_name%?}; frag_name=${frag_name%?}
        scopes="$scopes --scope config:$(printf '%s' "$frag_name" | tr -c 'A-Za-z0-9._+-' '_')"
    done < "$WL_KERNEL_OUT/.way-fragments"
fi

echo "way-kshutdown: $CASE $MODE napi_tx=${WL_KSHUTDOWN_NAPI_TX:-default}, $BOOTS boots of $WL_KERNEL_OUT, bound ${BOUND}s ($SCRATCH)"
passed=0 down=0 txq=0 anchor=0 tpm=0 other=0 controls=0 i=0 slowest=0
while [ "$i" -lt "$BOOTS" ]; do
    i=$((i + 1))
    b=$SCRATCH/boot-$i
    rm -f "$b.qemu"
    WL_KSHUTDOWN_QEMU_STATUS=$b.qemu WL_VM_SECONDS=$LIMIT WL_VM_APPEND=$APPEND \
        sh "$WL/tools/run-vm.sh" "$NAME" > "$b.console" 2> "$b.err" || true
    qemu=none
    [ -f "$b.qemu" ] && read -r qemu < "$b.qemu"
    if [ -n "$EXPECT" ]; then
        old_ifs=$IFS; IFS='|'
        # shellcheck disable=SC2086  # the expected texts are split on |
        set -- $EXPECT
        IFS=$old_ifs
    else
        set --
    fi
    prlimit --core=1:1 -- python3 -B -I "$HERE/judge.py" "$b.console" "$b.kernel" "$CASE" "$MODE" "$@" > "$b.verdict"
    # shellcheck disable=SC2086  # the scopes are single words
    if prlimit --core=1:1 -- sh "$WL/tools/judge-log.sh" --console "$b.console" --kernel "$b.kernel" $scopes > "$b.judge" 2>&1; then
        judged=pass
    else
        judged=fail
    fi
    line=$(head -n 1 "$b.verdict")
    echo "way-kshutdown: boot $i: $line qemu=$qemu judge-log=$judged"
    tail -n +2 "$b.verdict" | head -n 6
    [ "$judged" = pass ] || grep -v '^judge-log: records of priority 0 to 4 passed' "$b.judge" | head -n 4 | sed 's/^/  judge-log: /'
    v() { printf '%s\n' "$line" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
    [ "$(v down)" = yes ] && down=$((down + 1))
    txq=$((txq + $(v txq))); anchor=$((anchor + $(v anchor))); tpm=$((tpm + $(v tpm))); other=$((other + $(v other)))
    [ "$(v control)" = yes ] && controls=$((controls + 1))
    seconds=$(v seconds)
    in_bound=no
    if [ "$seconds" != - ] && [ -n "$seconds" ]; then
        awk -v s="$seconds" -v b="$BOUND" 'BEGIN { exit !(s >= 0 && s <= b) }' && in_bound=yes
        slowest=$(awk -v s="$seconds" -v m="$slowest" 'BEGIN { print (s > m ? s : m) }')
    fi
    ok=no
    if [ "$qemu" = 0 ] && [ "$(v valid)" = yes ] && [ "$(v start)" = yes ] && [ "$(v down)" = yes ] &&
       [ "$in_bound" = yes ] && [ "$(v failed)" = 0 ] && [ "$(v early)" = 0 ] && [ "$judged" = pass ]; then
        case "$CASE" in
        anchor-kill) [ "$(v control)" = yes ] && [ "$(v anchor)" -ge 1 ] && [ "$(v txq)$(v other)" = 00 ] && ok=yes ;;
        anchor-stop) [ "$(v txq)$(v anchor)$(v other)" = 000 ] && ok=yes ;;
        *) [ "$(v txq)$(v anchor)$(v tpm)$(v other)" = 0000 ] && ok=yes ;;
        esac
    fi
    case "$CASE" in
    net*) [ -z "${WL_KSHUTDOWN_NAPI_TX:-}" ] || [ "$(v napi_tx)" = "$([ "$WL_KSHUTDOWN_NAPI_TX" = 1 ] && echo Y || echo N)" ] ||
              { ok=no; echo "  the driver's napi_tx is $(v napi_tx), not the mode asked for"; } ;;
    esac
    [ "$ok" = yes ] && passed=$((passed + 1))
    # A boot whose setup failed says nothing of the way down: the run stops there.
    if [ "$(v start)" != yes ]; then
        echo "way-kshutdown: boot $i did not reach the way down; stopping (see $b.console)"
        break
    fi
done
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "way-kshutdown: $CASE $MODE napi_tx=${WL_KSHUTDOWN_NAPI_TX:-default} boots=$BOOTS ran=$i down=$down passed=$passed slowest=${slowest}s txq-lines=$txq anchor-lines=$anchor tpm-lines=$tpm other-lines=$other controls=$controls"
if [ "$passed" -eq "$BOOTS" ]; then
    echo "way-kshutdown: PASS"
    exit 0
fi
echo "way-kshutdown: FAIL ($((BOOTS - passed)) of $BOOTS boots)"
exit 1
