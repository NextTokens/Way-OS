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
#         - the last line it writes is its own PASS line, with its time in whole seconds, the
#           console and the results folder;
#         - that console is a regular file, not a symbolic link, and not empty;
#         - that results folder is a folder and not a symbolic link;
#         - the console and the results folder are in the same folder, the run's own, by their
#           physical paths; when INSTANCE_SCRATCH is set (tools/instance/base.sh), that run
#           folder lies directly in it, as the runner makes it;
#         - no line of that console begins with INSTANCE_FAILED;
#         - every guest line is matched by a whole line of that console. The guest lines are
#           given one per line, each an extended regular expression; blank lines are skipped,
#           and a list without a line to look for fails. A line given n times needs n console
#           lines that match it.
#       Otherwise it says why on standard error and exits the suite: with the runner's status
#       when that was not 0, else with 1. The console of the boot is left in $instance_console,
#       its results folder in $instance_results.
instance_refuse() {
    echo "$INSTANCE_SUITE: FAIL $*" >&2
    exit 1
}
# guest_lines_check <label> <console> <guest lines>: the console checks above, for a console
# whose run is already judged.
guest_lines_check() {
    guest_label=$1 guest_console=$2 guest_want=$3
    [ ! -L "$guest_console" ] && [ -f "$guest_console" ] && [ -s "$guest_console" ] ||
        instance_refuse "$guest_label: the console the runner names is not a regular file that is not empty: $guest_console"
    guest_bad=$(tr -d '\r' < "$guest_console" | awk -v p="$INSTANCE_FAILED" 'index($0, p) == 1 { print; exit }')
    [ -z "$guest_bad" ] || instance_refuse "$guest_label: the guest failed: $guest_bad ($guest_console)"
    guest_checked=0 guest_missing=''
    guest_counts=$(printf '%s\n' "$guest_want" | awk 'NF { n[$0]++ } END { for (l in n) print n[l] "\t" l }')
    while IFS='	' read -r guest_n guest_line; do
        [ -n "$guest_line" ] || continue
        guest_checked=$((guest_checked + 1))
        guest_got=$(tr -d '\r' < "$guest_console" | grep -a -c -x -E -e "$guest_line" || :)
        [ "${guest_got:-0}" -ge "$guest_n" ] || guest_missing="$guest_missing${guest_missing:+ | }$guest_line ($guest_got of $guest_n)"
    done <<GUEST_LINES
$guest_counts
GUEST_LINES
    [ "$guest_checked" -gt 0 ] || instance_refuse "$guest_label: no guest lines to look for"
    [ -z "$guest_missing" ] || instance_refuse "$guest_label: the guest's console $guest_console lacks: $guest_missing"
}
instance_boot() {
    instance_label=$1 instance_payload=$2 instance_want=$3
    shift 3
    instance_out=$TMPDIR/$instance_label-$$.out
    rm -f "$instance_out" "$instance_out.status"
    { instance_status=0
      env "$@" sh "$WL/tools/instance/run-instance.sh" "$instance_payload" || instance_status=$?
      echo "$instance_status" > "$instance_out.status"; } | sh "$WL/tools/copy-stream.sh" "$instance_out"
    instance_status=255
    read -r instance_status < "$instance_out.status" || true
    rm -f "$instance_out.status"
    [ "$instance_status" -eq 0 ] || exit "$instance_status"
    instance_pass=$(sed -n '$s/^run-instance: PASS in [0-9][0-9]*s (\(.*\), results in \(.*\))$/\1\
\2/p' "$instance_out")
    instance_console=$(printf '%s\n' "$instance_pass" | sed -n 1p)
    instance_results=$(printf '%s\n' "$instance_pass" | sed -n 2p)
    [ -n "$instance_console" ] && [ -n "$instance_results" ] ||
        instance_refuse "$instance_label: the runner exited 0, but its last line is not its PASS line (see $instance_out)"
    [ ! -L "$instance_results" ] && [ -d "$instance_results" ] ||
        instance_refuse "$instance_label: the results folder the runner names is not a folder of its own: $instance_results"
    instance_run=$(cd -P "$(dirname "$instance_results")" 2>/dev/null && pwd -P) || instance_run=
    instance_console_run=$(cd -P "$(dirname "$instance_console")" 2>/dev/null && pwd -P) || instance_console_run=
    [ -n "$instance_run" ] && [ "$instance_run" = "$instance_console_run" ] ||
        instance_refuse "$instance_label: the console and the results folder are not in one run folder: $instance_console, $instance_results"
    if [ -n "${INSTANCE_SCRATCH:-}" ]; then
        instance_root=$(cd -P "$INSTANCE_SCRATCH" 2>/dev/null && pwd -P) || instance_root=
        [ -n "$instance_root" ] && [ "$(dirname "$instance_run")" = "$instance_root" ] ||
            instance_refuse "$instance_label: the run folder $instance_run is not in the runner's scratch folder $INSTANCE_SCRATCH"
    fi
    guest_lines_check "$instance_label" "$instance_console" "$instance_want"
}
