#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative controls of the scheduler guard of the image builders (image/guest/scheduler.sh). A heavy
# command each (one builder guest).
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh            (the default: debian)
#         A daily job runs and finishes before the guard looks: the build must stop at the guard
#         naming it. The job is dpkg-db-backup.service, a one-shot job (it writes a backup of dpkg's
#         status into /var/backups) of both bases: it goes from inactive to activating and back and
#         never enters the active state, which is all the earlier guard asked about; and once it has
#         finished, systemd unloads it and its timestamps read as never started. The boot's journal
#         holds the start; from the guard's own record (scheduler-stop.txt) the control also shows
#         that the earlier rule (active state and entry into it) would have let it pass.
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh --blind
#         The guard is given a journal reader that answers nothing at all (a `journalctl` first on
#         the guard's PATH that prints nothing and exits 0): the build must stop at the guard, which
#         requires the journal daemon's own start in the boot's journal before it trusts an empty
#         answer. An earlier guard took the empty answer for "no job ran".
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh --dropin
#         A drop-in of dpkg-db-backup.timer (in /run, this builder guest only) names another job,
#         a one-shot service that runs and finishes before the guard looks: the build must stop
#         at the guard naming that job, which it takes from the service manager (the timer's
#         effective Unit=). An earlier guard read the job from the timer's main file only, and
#         looked at dpkg-db-backup.service, which did not run.
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh --noisy
#         The guard's journal reader prints a warning on its error stream, nothing on its output,
#         and exits 0: the build must stop at the guard, which requires the journal daemon's start
#         record on the output. An earlier guard took the warning for that record.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
mode=job
case "${1:-}" in
'') ;;
--blind) mode=blind ;;
--dropin) mode=dropin ;;
--noisy) mode=noisy ;;
*) echo 'usage: scheduler-control.sh [--blind|--dropin|--noisy]' >&2; exit 2 ;;
esac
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
if [ "$mode" = job ]; then
    # The fault: a daily job runs, and finishes, before the guard looks.
    sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i systemctl start dpkg-db-backup.service" "$builder"
    expect='^WAY-IMAGE FAILED scheduler: (ran in this boot:.* dpkg-db-backup\.service|dpkg-db-backup\.service ran in this boot)'
elif [ "$mode" = dropin ]; then
    # The fault: the timer's drop-in redirects it to another job, which runs before the guard.
    fault=$scratch/builder/dropin-fault.sh
    {
        printf '#!/bin/sh\nset -eu\n'
        printf 'printf "[Service]\\nType=oneshot\\nExecStart=/bin/true\\n" > /run/systemd/system/way-control-job.service\n'
        printf 'mkdir -p /run/systemd/system/dpkg-db-backup.timer.d\n'
        printf 'printf "[Timer]\\nUnit=way-control-job.service\\n" > /run/systemd/system/dpkg-db-backup.timer.d/way-control.conf\n'
        printf 'systemctl daemon-reload\n'
        printf 'systemctl start way-control-job.service\n'
        printf 'echo "scheduler control: dpkg-db-backup.timer triggers $(systemctl show -P Triggers dpkg-db-backup.timer)"\n'
    } > "$fault"
    sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i sh /way/payload/dropin-fault.sh" "$builder"
    expect='^WAY-IMAGE FAILED scheduler: (ran in this boot:.* way-control-job\.service|way-control-job\.service ran in this boot)'
elif [ "$mode" = noisy ]; then
    # The fault: the guard's journal reader prints a warning on its error stream and nothing
    # else, and exits 0 (the stand-in lives in /run, in this builder guest only).
    fault=$scratch/builder/noisy-fault.sh
    {
        printf 'mkdir -p /run/way-noisy-journal\n'
        printf 'printf "#!/bin/sh\\necho \\"Warning: journal files were found to be corrupted\\" >&2\\nexit 0\\n" > /run/way-noisy-journal/journalctl\n'
        printf 'chmod 755 /run/way-noisy-journal/journalctl\n'
    } > "$fault"
    sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i . /way/payload/noisy-fault.sh; export PATH=/run/way-noisy-journal:\$PATH" "$builder"
    expect='^WAY-IMAGE FAILED scheduler: the journal of this boot shows no start of its own daemon'
else
    # The fault: the guard's journal reader answers nothing (the stand-in lives in /run, in this
    # builder guest only).
    sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i mkdir -p /run/way-blind-journal; printf '#!/bin/sh\\\\nexit 0\\\\n' > /run/way-blind-journal/journalctl; chmod 755 /run/way-blind-journal/journalctl; export PATH=/run/way-blind-journal:\$PATH" "$builder"
    expect='^WAY-IMAGE FAILED scheduler: the journal of this boot shows no start of its own daemon'
fi
log=$scratch/control-instance.log
status=0
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_RESULTS_SIZE=1024M \
    WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$scratch/builder" > "$log" 2>&1 || status=$?
serial=$(sed -n 's/^run-instance: .*see \(.*serial\.log\)$/\1/p; s/^run-instance: PASS .*(\(.*serial\.log\),.*/\1/p' "$log" | tail -n 1)
[ -n "$serial" ] && [ -f "$serial" ] || { echo "scheduler control: ERROR no serial log of the run in $log"; exit 2; }
record=$(dirname "$serial")/results/scheduler-stop.txt
grep -aE '^WAY-IMAGE (scheduler|FAILED)|^run-instance:' "$log" "$serial" | sed 's/^[^:]*://; s/^/scheduler control: /'
if [ "$mode" = job ]; then
    line=$(grep '^stop dpkg-db-backup.service ' "$record" 2>/dev/null || :)
    echo "scheduler control: the guard's record: $line"
    # The earlier rule: ActiveState inactive and ActiveEnterTimestampMonotonic 0 meant "never ran".
    case "$line" in
    *' active=inactive entered=0 '*) earlier='the earlier rule would have passed it' ;;
    *) earlier='the earlier rule would have caught it too' ;;
    esac
    what="a daily job that ran and finished before the guard fails the build; $earlier"
elif [ "$mode" = dropin ]; then
    grep -aq '^scheduler control: dpkg-db-backup.timer triggers way-control-job\.service' "$serial" ||
        { echo "scheduler control: FAIL (the drop-in did not redirect the timer; see $serial)"; exit 1; }
    what='a timer whose drop-in redirects it to a job that ran fails the build, the job named from the service manager'
elif [ "$mode" = noisy ]; then
    what='a journal reader that prints only a warning on its error stream fails the build; the earlier guard took the warning for the start record'
else
    what='a journal reader that answers nothing fails the build; the earlier guard took the empty answer for "no job ran"'
fi
if [ "$status" -ne 0 ] && grep -aqE "$expect" "$serial" && ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo "scheduler control: PASS ($what)"
    exit 0
fi
echo "scheduler control: FAIL (status $status; the build did not stop at the guard as the control requires; see $serial)"
exit 1
