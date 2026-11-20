#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the scheduler guard of the image builders (image/guest/scheduler.sh): a
# builder guest in which one daily job runs and finishes before the guard looks must fail the
# build. The job is dpkg-db-backup.service, a one-shot job (it writes a backup of dpkg's status into
# /var/backups) of both bases: it goes from inactive to activating and back, and never enters the
# active state, which is all the earlier guard asked about; and once it has finished, systemd unloads
# it and its timestamps read as never started. This control stages the image's builder, starts that
# job by hand right before the guard, and requires the build to stop at the guard naming it (from
# the boot's journal, which holds the start); from the guard's own record it also shows that the
# earlier rule (active state and entry into it) would have let it pass. A heavy command (one builder
# guest).
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh     (the default: debian)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export WL_INSTANCE_DIST=${WL_INSTANCE_DIST:-debian}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-scheduler-control}
mkdir -p "$scratch"
WL_IMAGE_SCRATCH=$scratch WL_IMAGE_OUT=$scratch/out sh image/build.sh --stage-only > "$scratch/stage.log" 2>&1 || {
    tail -n 20 "$scratch/stage.log"; echo 'scheduler control: ERROR the builder could not be staged'; exit 2;
}
builder=$scratch/builder/test.sh
step='sh guest/scheduler.sh stop "$WAY_RESULTS"'
[ "$(grep -cxF "$step" "$builder")" = 1 ] || { echo "scheduler control: ERROR $builder has no single guard step"; exit 2; }
# The fault: a daily job runs, and finishes, before the guard looks.
sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i systemctl start dpkg-db-backup.service" "$builder"
log=$scratch/control-instance.log
status=0
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_RESULTS_SIZE=1024M \
    WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$scratch/builder" > "$log" 2>&1 || status=$?
serial=$(sed -n 's/^run-instance: .*see \(.*serial\.log\)$/\1/p; s/^run-instance: PASS .*(\(.*serial\.log\),.*/\1/p' "$log" | tail -n 1)
[ -n "$serial" ] && [ -f "$serial" ] || { echo "scheduler control: ERROR no serial log of the run in $log"; exit 2; }
record=$(dirname "$serial")/results/scheduler.txt
grep -aE '^WAY-IMAGE (scheduler|FAILED)|^run-instance:' "$log" "$serial" | sed 's/^[^:]*://; s/^/scheduler control: /'
line=$(grep '^stop dpkg-db-backup.service ' "$record" 2>/dev/null || :)
echo "scheduler control: the guard's record: $line"
# The earlier rule: ActiveState inactive and ActiveEnterTimestampMonotonic 0 meant "never ran".
case "$line" in
*' active=inactive entered=0 '*) earlier='the earlier rule would have passed it' ;;
*) earlier='the earlier rule would have caught it too' ;;
esac
if [ "$status" -ne 0 ] && grep -aqE '^WAY-IMAGE FAILED scheduler: (ran in this boot:.* dpkg-db-backup\.service|dpkg-db-backup\.service ran in this boot)' "$serial" &&
        ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo "scheduler control: PASS (a daily job that ran and finished before the guard fails the build; $earlier)"
    exit 0
fi
echo "scheduler control: FAIL (status $status; the build did not stop at the guard on the job; see $serial)"
exit 1
