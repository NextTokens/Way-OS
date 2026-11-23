# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by a suite whose verdict rests on its guest's own lines: one boot through
# tools/instance/run-instance.sh that passes on the guest's evidence, never on the runner's exit
# status alone. A runner that exits 0 and boots or prints nothing fails it.
#
#   INSTANCE_SUITE    the suite's name, for its messages (set before the first boot)
#   INSTANCE_FAILED   the start of the guest's failure line, e.g. "WAY-AUDITLOG FAILED"
#
#   instance_boot <label> <payload> <guest lines> [NAME=value...]
#       Runs the runner on <payload> with the given environment. Its standard output is shown
#       as it comes and kept in $TMPDIR/<label>-<pid>.out; its standard error is not kept. The
#       boot passes when all of these hold:
#         - the runner exits 0;
#         - the last line it writes is its own PASS line;
#         - the console that line names is a file that is not empty;
#         - no line of that console begins with INSTANCE_FAILED;
#         - every guest line is matched by a whole line of that console. The guest lines are
#           given one per line, each an extended regular expression.
#       Otherwise it says why on standard error and exits the suite: with the runner's status
#       when that was not 0, else with 1. The console of the boot is left in $instance_console.
instance_refuse() {
    echo "$INSTANCE_SUITE: FAIL $*" >&2
    exit 1
}
instance_boot() {
    instance_label=$1 instance_payload=$2 instance_want=$3
    shift 3
    [ -n "$instance_want" ] || instance_refuse "$instance_label: no guest lines to look for"
    instance_out=$TMPDIR/$instance_label-$$.out
    rm -f "$instance_out" "$instance_out.status"
    { instance_status=0
      env "$@" sh "$WL/tools/instance/run-instance.sh" "$instance_payload" || instance_status=$?
      echo "$instance_status" > "$instance_out.status"; } | sh "$WL/tools/copy-stream.sh" "$instance_out"
    instance_status=255
    read -r instance_status < "$instance_out.status" || true
    rm -f "$instance_out.status"
    [ "$instance_status" -eq 0 ] || exit "$instance_status"
    instance_console=$(sed -n '$s/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p' "$instance_out")
    [ -n "$instance_console" ] ||
        instance_refuse "$instance_label: the runner exited 0, but its last line is not its PASS line (see $instance_out)"
    [ -f "$instance_console" ] && [ -s "$instance_console" ] ||
        instance_refuse "$instance_label: the console the runner names is missing or empty: $instance_console"
    instance_bad=$(tr -d '\r' < "$instance_console" | awk -v p="$INSTANCE_FAILED" 'index($0, p) == 1 { print; exit }')
    [ -z "$instance_bad" ] || instance_refuse "$instance_label: the guest failed: $instance_bad ($instance_console)"
    instance_missing=$(printf '%s\n' "$instance_want" | while IFS= read -r instance_line; do
        [ -n "$instance_line" ] || continue
        tr -d '\r' < "$instance_console" | grep -a -q -x -E -e "$instance_line" || printf '%s\n' "$instance_line"
    done)
    [ -z "$instance_missing" ] ||
        instance_refuse "$instance_label: the guest's console $instance_console lacks: $(printf '%s' "$instance_missing" | awk 'BEGIN { ORS = "" } NR > 1 { print " | " } { print }')"
}
