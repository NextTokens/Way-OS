#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative controls of the scheduler guard of the image builders (image/guest/scheduler.sh). A heavy
# command each (one builder guest, started as image/build.sh starts it:
# tests/way-image/control-start.sh). The guard is the builder's first step, before the package
# source step, so a run it stops has proved no index: the runner then also fails it for the
# indexes ("the package indexes of this run are not the pinned ones (check-run.sh)": a run with
# the network that brought back no record of them), which is not this control's signal.
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh            (the default: debian)
#         A daily job runs and finishes before the guard looks: the build must stop at the guard
#         naming it. The job is dpkg-db-backup.service, a one-shot job (it writes a backup of dpkg's
#         status into /var/backups) of both bases. The boot's journal holds its start even after
#         it finishes; the control shows the guard's record in scheduler-stop.txt.
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh --blind
#         The guard is given a journal reader that answers nothing at all (a `journalctl` first on
#         the guard's PATH that prints nothing and exits 0): the build must stop at the guard, which
#         requires the journal daemon's own start in the boot's journal before it trusts an empty
#         answer.
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh --dropin
#         A drop-in of dpkg-db-backup.timer (in /run, this builder guest only) names another job,
#         a one-shot service that runs and finishes before the guard looks: the build must stop
#         at the guard naming that job, which it takes from the service manager (the timer's
#         effective Unit=).
#     WL_INSTANCE_DIST=debian sh tests/way-image/scheduler-control.sh --noisy
#         The guard's journal reader prints a warning on its error stream, nothing on its output,
#         and exits 0: the build must stop at the guard, which requires the journal daemon's start
#         record on the output.
#     ... [--plant <staged builder>]
#         The fault put into that staged builder (a copy), its place and the expected line
#         printed; nothing is staged and nothing boots (tests/way-image/control_plant_test.py).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tests/way-image/control-start.sh"
usage() { echo 'usage: scheduler-control.sh [--blind|--dropin|--noisy] [--plant <staged builder>]' >&2; exit 2; }
mode=job plant=
while [ $# -gt 0 ]; do
    case "$1" in
    --blind) mode=blind ;;
    --dropin) mode=dropin ;;
    --noisy) mode=noisy ;;
    --plant) [ $# -ge 2 ] || usage; plant=$2; shift ;;
    *) usage ;;
    esac
    shift
done
export WL_INSTANCE_DIST=${WL_INSTANCE_DIST:-debian}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-scheduler-control}
control_stage 'scheduler control' "$scratch" "$plant"
builder=$payload/test.sh
step='sh guest/scheduler.sh stop "$WAY_RESULTS"'
[ "$(grep -cxF "$step" "$builder")" = 1 ] || { echo "scheduler control: ERROR $builder has no single guard step"; exit 2; }
if [ "$mode" = job ]; then
    # The fault: a daily job runs, and finishes, before the guard looks.
    sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i systemctl start dpkg-db-backup.service" "$builder"
    expect='^WAY-IMAGE FAILED scheduler: (ran in this boot:.* dpkg-db-backup\.service|dpkg-db-backup\.service ran in this boot)'
    marker='^systemctl start dpkg-db-backup\.service$'
elif [ "$mode" = dropin ]; then
    # The fault: the timer's drop-in redirects it to another job, which runs before the guard.
    fault=$payload/dropin-fault.sh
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
    marker='^sh /way/payload/dropin-fault\.sh$'
elif [ "$mode" = noisy ]; then
    # The fault: the guard's journal reader prints a warning on its error stream and nothing
    # else, and exits 0 (the stand-in lives in /run, in this builder guest only).
    fault=$payload/noisy-fault.sh
    {
        printf 'mkdir -p /run/way-noisy-journal\n'
        printf 'printf "#!/bin/sh\\necho \\"Warning: journal files were found to be corrupted\\" >&2\\nexit 0\\n" > /run/way-noisy-journal/journalctl\n'
        printf 'chmod 755 /run/way-noisy-journal/journalctl\n'
    } > "$fault"
    sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i . /way/payload/noisy-fault.sh; export PATH=/run/way-noisy-journal:\$PATH" "$builder"
    expect='^WAY-IMAGE FAILED scheduler: the journal of this boot shows no start of its own daemon'
    marker='^\. /way/payload/noisy-fault\.sh;'
else
    # The fault: the guard's journal reader answers nothing (the stand-in lives in /run, in this
    # builder guest only).
    sed -i "\\|^sh guest/scheduler.sh stop \"\$WAY_RESULTS\"\$|i mkdir -p /run/way-blind-journal; printf '#!/bin/sh\\\\nexit 0\\\\n' > /run/way-blind-journal/journalctl; chmod 755 /run/way-blind-journal/journalctl; export PATH=/run/way-blind-journal:\$PATH" "$builder"
    expect='^WAY-IMAGE FAILED scheduler: the journal of this boot shows no start of its own daemon'
    marker='^mkdir -p /run/way-blind-journal;'
fi
control_planted 'scheduler control' "$plant" "$builder" "$marker" "$expect"
control_boot 'scheduler control' "$scratch"
serial_dir=$(dirname -- "$serial" && echo .)
serial_dir=${serial_dir%?}; serial_dir=${serial_dir%?}
record=$serial_dir/results/scheduler-stop.txt
grep -aE '^WAY-IMAGE (scheduler|FAILED)|^run-instance:' "$log" "$serial" | sed 's/^[^:]*://; s/^/scheduler control: /'
if [ "$mode" = job ]; then
    line=$(grep '^stop dpkg-db-backup.service ' "$record" 2>/dev/null || :)
    echo "scheduler control: the guard's record: $line"
    what='a daily job that ran and finished before the guard fails the build'
elif [ "$mode" = dropin ]; then
    grep -aq '^scheduler control: dpkg-db-backup.timer triggers way-control-job\.service' "$serial" ||
        { echo "scheduler control: FAIL (the drop-in did not redirect the timer; see $serial)"; exit 1; }
    what='a timer whose drop-in redirects it to a job that ran fails the build, the job named from the service manager'
elif [ "$mode" = noisy ]; then
    what='a journal reader that prints only a warning on its error stream fails the build'
else
    what='a journal reader that answers nothing fails the build'
fi
if [ "$status" -ne 0 ] && grep -aqE "$expect" "$serial" && ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo "scheduler control: PASS ($what)"
    exit 0
fi
echo "scheduler control: FAIL ($mode; status $status; the build did not stop at the guard as the control requires; it stopped at: $(control_stopped "$log" "$serial"); see $serial)"
exit 1
