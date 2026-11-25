#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host side, after the guest has stopped: judges the serial log of one run.
# Usage: sh tests/way-sched/check-log.sh <serial.log>
#
# Sound only as tests/way-sched/run.sh calls it: on the console of a boot that
# vm_boot (tools/instance/guest-lines.sh) has passed, a run folder of this boot
# whose hand-over tools/run-vm.sh authenticated (bound to the init's secret,
# whole from the boot's first record, ended) and whose guest printed its lines.
# Alone this script would accept a truncated or forged file that holds the end
# marker; never call it on its own as a verdict.
#
# The guest's init hands the whole kernel log over at the end as records
# "<priority>,<sequence>,<time>,<flags>;<message>" (tools/guest/init), and
# tools/run-vm.sh passes a run only when that hand-over is whole and ended.
# Kernel records carry facility 0, so a warning is priority 4. sched_ext warns
# at that priority about a scheduler it loads but considers misconfigured (the
# rescue check in kernel/sched/ext/sub.c), while the expected ejections of the
# test scheduler are errors (priority 3). No sched_ext warning is expected from
# any scheduler this suite loads: each one fails the run.
set -eu
log=${1:?usage: check-log.sh <serial.log>}
[ -f "$log" ] || { echo "way-sched: no serial log at $log" >&2; exit 2; }
grep -aq 'WAY-KMSG-END ' "$log" || {
    echo 'WAY-SCHED FAILED: the kernel log was not handed over'
    exit 1
}
warnings=$(grep -aE '^4,[0-9]+,[0-9]+,[^;]*;sched_ext: ' "$log" | tr -d '\r' || true)
if [ -n "$warnings" ]; then
    printf '%s\n' "$warnings"
    echo "WAY-SCHED FAILED: $(printf '%s\n' "$warnings" | wc -l) sched_ext warning(s) in the kernel log"
    exit 1
fi
echo 'WAY-SCHED kernel log: no sched_ext warning'
