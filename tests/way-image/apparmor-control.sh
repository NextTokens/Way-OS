#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the package step's AppArmor rule: a shipped enabled profile must appear
# in the kernel's loaded list after the transactions. Stage the Debian builder and, directly
# before its package step (its first line that runs packages/debian.py, read from the staged
# builder: tests/way-image/control-start.sh), add to the root the step runs in (through in_root:
# the target root) a profile whose policy load the kernel refused. The package step must stop
# and name it. An ordinary image build is the positive control. One builder guest, started as
# image/build.sh starts it, under the shared lane. The earlier base's builder left the tree:
# WL_INSTANCE_DIST=ubuntu is refused by name, before anything is staged.
#     sh tests/way-image/apparmor-control.sh [--plant <staged builder>]
#   --plant: the fault put into that staged builder (a copy), its place and the expected line
#   printed; nothing is staged and nothing boots (tests/way-image/control_plant_test.py).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tests/way-image/control-start.sh"
export WL_INSTANCE_DIST=${WL_INSTANCE_DIST:-debian}
case "$WL_INSTANCE_DIST" in
debian) ;;
ubuntu) echo "apparmor control: WL_INSTANCE_DIST=ubuntu is the retired earlier base; the control stages the debian builder only" >&2; exit 2 ;;
*) echo "apparmor control: WL_INSTANCE_DIST is debian, not $WL_INSTANCE_DIST" >&2; exit 2 ;;
esac
plant=
case "${1:-}" in
'') ;;
--plant) [ $# -eq 2 ] || { echo 'usage: apparmor-control.sh [--plant <staged builder>]' >&2; exit 2; }; plant=$2 ;;
*) echo 'usage: apparmor-control.sh [--plant <staged builder>]' >&2; exit 2 ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-apparmor-control-$WL_INSTANCE_DIST}
control_stage 'apparmor control' "$scratch" "$plant"
builder=$payload/test.sh
control_package_step 'apparmor control' "$builder"
# The fault: a shipped profile file, in the step's root, whose load the kernel refused (the
# policy cut short; compiled by that root's own parser, loaded into the one kernel).
{
    printf 'set -u\n'
    printf 'root=$1\n'
    printf 'printf "profile way-control-refused /usr/bin/way-control-refused {\\n}\\n" > "$root/etc/apparmor.d/way-control-refused"\n'
    printf 'chroot "${root:-/}" apparmor_parser -S /etc/apparmor.d/way-control-refused > /run/way-control.bin\n'
    printf 'size=$(wc -c < /run/way-control.bin)\n'
    printf 'head -c $((size / 2)) /run/way-control.bin > /run/way-control-half.bin\n'
    printf 'if cat /run/way-control-half.bin > /sys/kernel/security/apparmor/.replace; then\n'
    printf '    echo "apparmor control: the kernel took the policy cut short"\n'
    printf 'else\n'
    printf '    echo "apparmor control: the kernel refused the load of way-control-refused"\n'
    printf 'fi\n'
} > "$payload/aa-fault.sh"
root_word=
[ -z "$step_root" ] || root_word="\"\$$step_root\""
awk -v at="$step_at" -v fault="sh /way/payload/aa-fault.sh ${root_word:-''}" 'NR == at { print fault } { print }' "$builder" > "$builder.new"
mv "$builder.new" "$builder"
expect='^WAY-PACKAGES FAILED 1 AppArmor profiles shipped and not loaded after [a-z-]+: way-control-refused'
control_planted 'apparmor control' "$plant" "$builder" '^[[:space:]]*sh /way/payload/aa-fault\.sh' "$expect"
control_boot 'apparmor control' "$scratch"
grep -aE '^apparmor control|^WAY-PACKAGES (FAILED|apparmor)|^WAY-IMAGE FAILED|^run-instance:' "$log" "$serial" |
    sed 's/^[^:]*://; s/^/apparmor control: /'
if [ "$status" -ne 0 ] && grep -aq '^apparmor control: the kernel refused the load of way-control-refused' "$serial" &&
    grep -aEq "$expect" "$serial" &&
    ! control_after "$serial" 'apparmor control: the kernel refused' '^WAY-PACKAGES apparmor ' &&
    ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo "apparmor control: PASS ($WL_INSTANCE_DIST: a shipped profile the kernel refused stops the image build at the package step, named)"
    exit 0
fi
echo "apparmor control: FAIL ($WL_INSTANCE_DIST; status $status; the package step did not stop naming the refused profile; it stopped at: $(control_stopped "$log" "$serial"); see $log and $serial)"
exit 1
