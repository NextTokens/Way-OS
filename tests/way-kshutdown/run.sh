#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boots the small guest of tools/run-vm.sh N times for one case of README.md and counts what
# the kernel said on the console between the guest program's "going-down" line and its own
# last line ("reboot: Power down" or "reboot: Restarting system").
#
# Usage: sh tests/way-kshutdown/run.sh <net|anchor|anchor-kill> [boots, default 20] [poweroff|reboot]
#   WL_KERNEL_OUT   the kernel build to boot (see tools/kernel-out.sh); without it the audit
#                   variant of linux/ (dev with the virtual TPM proxy), or of WL_KERNEL_SRC
#   WL_KSHUTDOWN_SCRATCH  where the boots' consoles go (default local/tmp/way-kshutdown/runs)
# net: the guest gets one paravirtual network device with no network backend at all: the
# emulator's network core drops each frame it sends (and says so once at start, "nic ... has
# no peer"), so nothing leaves the emulator process (no relay, no host network). A device on
# a hub with no other port would not do: the hub then takes no frame, and the device's
# transmit ring never completes. tools/run-vm.sh has no option for a device, so a
# qemu-system-x86_64 first on PATH for this run adds it and runs the real one.
# Passes when every boot went down within its time limit (WL_VM_SECONDS, 90 s) and:
#   net, anchor   the kernel said nothing after "going-down" (priority 0 to 4), and nothing
#                 of priority 0 to 4 before;
#   anchor-kill   the module warned when the TPM emulator was killed during the run.
# The guest does not end through the hand-over (it powers itself off with its load still
# running), so tools/run-vm.sh judges each boot FAIL; its verdict is not used here.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE=$WL/tests/way-kshutdown
CASE=${1:?usage: run.sh <net|anchor|anchor-kill> [boots] [poweroff|reboot]}
BOOTS=${2:-20}
MODE=${3:-poweroff}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
. "$WL/tools/kernel-out.sh"
kernel_out audit
export WL_KERNEL_OUT
NAME=way-kshutdown-$CASE
SCRATCH=${WL_KSHUTDOWN_SCRATCH:-$WL/local/tmp/way-kshutdown/runs}/$CASE-$MODE-$(date +%Y%m%d-%H%M%S)-$$
mkdir -p "$SCRATCH/bin"
payload=$(sh "$HERE/build.sh" "$CASE" "$MODE")
WL_GUEST_PAYLOAD="$payload" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME" > /dev/null
if [ "$CASE" = net ]; then
    real=$(command -v qemu-system-x86_64) || { echo "way-kshutdown: no qemu-system-x86_64" >&2; exit 2; }
    cat > "$SCRATCH/bin/qemu-system-x86_64" <<WRAP
#!/bin/sh
exec $real "\$@" -device virtio-net-pci,mac=02:00:00:00:00:0f
WRAP
    chmod 755 "$SCRATCH/bin/qemu-system-x86_64"
    PATH=$SCRATCH/bin:$PATH
fi
echo "way-kshutdown: $CASE $MODE, $BOOTS boots of $WL_KERNEL_OUT ($SCRATCH)"
down=0 clean=0 txq=0 anchor=0 other=0 controls=0 i=0
while [ "$i" -lt "$BOOTS" ]; do
    i=$((i + 1))
    WL_VM_SECONDS=${WL_VM_SECONDS:-90} sh "$WL/tools/run-vm.sh" "$NAME" > "$SCRATCH/boot-$i.console" 2> "$SCRATCH/boot-$i.err" || true
    prlimit --core=1:1 -- python3 -B -I "$HERE/judge.py" "$SCRATCH/boot-$i.console" > "$SCRATCH/boot-$i.verdict"
    line=$(head -n 1 "$SCRATCH/boot-$i.verdict")
    echo "way-kshutdown: boot $i: $line"
    tail -n +2 "$SCRATCH/boot-$i.verdict" | head -n 6
    v() { printf '%s\n' "$line" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
    [ "$(v down)" = yes ] && down=$((down + 1))
    txq=$((txq + $(v txq))); anchor=$((anchor + $(v anchor))); other=$((other + $(v other)))
    ok=no
    if [ "$(v start)" = yes ] && [ "$(v down)" = yes ] && [ "$(v failed)" = 0 ] && [ "$(v early)" = 0 ]; then
        case "$CASE" in
        anchor-kill) [ "$(v control)" = yes ] && [ "$(v anchor)" -ge 1 ] && ok=yes ;;
        *) [ "$(v txq)$(v anchor)$(v other)" = 000 ] && ok=yes ;;
        esac
    fi
    [ "$ok" = yes ] && clean=$((clean + 1))
    [ "$(v control)" = yes ] && controls=$((controls + 1))
    # A boot whose setup failed says nothing of the way down: the run stops there.
    if [ "$(v start)" != yes ]; then
        echo "way-kshutdown: boot $i did not reach the way down; stopping (see $SCRATCH/boot-$i.console)"
        BOOTS=$i
        break
    fi
done
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "way-kshutdown: $CASE $MODE boots=$BOOTS down=$down passed=$clean txq-lines=$txq anchor-lines=$anchor other-lines=$other controls=$controls"
if [ "$clean" -eq "$BOOTS" ]; then
    echo "way-kshutdown: PASS"
    exit 0
fi
echo "way-kshutdown: FAIL ($((BOOTS - clean)) of $BOOTS boots)"
exit 1
