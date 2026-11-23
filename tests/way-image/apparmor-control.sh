#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the package step's AppArmor rule: a shipped enabled profile must appear
# in the kernel's loaded list after the transactions. Stage the Debian builder and add a profile
# whose policy load the test guest refuses. The package step must stop and name it. An ordinary
# image build is the positive control. One builder guest, under the shared lane. The earlier
# base's builder left the tree: WL_INSTANCE_DIST=ubuntu is refused by name, before anything is staged.
#     sh tests/way-image/apparmor-control.sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export WL_INSTANCE_DIST=${WL_INSTANCE_DIST:-debian}
case "$WL_INSTANCE_DIST" in
debian) step='python3 -I packages/debian.py sync make gcc libc6-dev libcurl4-openssl-dev' ;;
ubuntu) echo "apparmor control: WL_INSTANCE_DIST=ubuntu is the retired earlier base; the control stages the debian builder only" >&2; exit 2 ;;
*) echo "apparmor control: WL_INSTANCE_DIST is debian, not $WL_INSTANCE_DIST" >&2; exit 2 ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-apparmor-control-$WL_INSTANCE_DIST}
mkdir -p "$scratch"
WL_IMAGE_SCRATCH=$scratch WL_IMAGE_OUT=$scratch/out sh image/build.sh --stage-only > "$scratch/stage.log" 2>&1 || {
    tail -n 20 "$scratch/stage.log"; echo 'apparmor control: ERROR the builder could not be staged'; exit 2;
}
builder=$scratch/builder/test.sh
[ "$(grep -cxF "$step" "$builder")" = 1 ] || { echo "apparmor control: ERROR $builder has no single package step"; exit 2; }
# The fault: a shipped profile file whose load the kernel refused.
{
    printf 'set -u\n'
    printf 'printf "profile way-control-refused /usr/bin/way-control-refused {\\n}\\n" > /etc/apparmor.d/way-control-refused\n'
    printf 'apparmor_parser -S /etc/apparmor.d/way-control-refused > /run/way-control.bin\n'
    printf 'size=$(wc -c < /run/way-control.bin)\n'
    printf 'head -c $((size / 2)) /run/way-control.bin > /run/way-control-half.bin\n'
    printf 'if cat /run/way-control-half.bin > /sys/kernel/security/apparmor/.replace; then\n'
    printf '    echo "apparmor control: the kernel took the policy cut short"\n'
    printf 'else\n'
    printf '    echo "apparmor control: the kernel refused the load of way-control-refused"\n'
    printf 'fi\n'
} > "$scratch/builder/aa-fault.sh"
awk -v step="$step" '$0 == step { print ". /way/payload/aa-fault.sh" } { print }' "$builder" > "$builder.new"
mv "$builder.new" "$builder"
log=$scratch/control-instance.log
status=0
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_RESULTS_SIZE=1024M \
    WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$scratch/builder" > "$log" 2>&1 || status=$?
serial=$(sed -n 's/^run-instance: .*see \(.*serial\.log\)$/\1/p; s/^run-instance: PASS .*(\(.*serial\.log\),.*/\1/p' "$log" | tail -n 1)
[ -n "$serial" ] && [ -f "$serial" ] || { echo "apparmor control: ERROR no serial log of the run in $log"; exit 2; }
grep -aE '^apparmor control|^WAY-PACKAGES (FAILED|apparmor|synced)|^WAY-IMAGE FAILED|^run-instance:' "$log" "$serial" |
    sed 's/^[^:]*://; s/^/apparmor control: /'
if [ "$status" -ne 0 ] && grep -aq '^apparmor control: the kernel refused the load of way-control-refused' "$serial" &&
    grep -aq '^WAY-PACKAGES FAILED 1 AppArmor profiles shipped and not loaded after sync: way-control-refused' "$serial" &&
    ! grep -aq '^WAY-PACKAGES synced' "$serial" && ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo "apparmor control: PASS ($WL_INSTANCE_DIST: a shipped profile the kernel refused stops the image build after the package step, named)"
    exit 0
fi
echo "apparmor control: FAIL ($WL_INSTANCE_DIST; status $status; see $log and $serial)"
exit 1
