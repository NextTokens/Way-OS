# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by a suite whose verdict rests on its guest's own lines: one boot through
# tools/instance/run-instance.sh (instance_boot) or tools/run-vm.sh (vm_boot) that passes on the
# guest's evidence, never on the runner's exit status alone. A runner that exits 0 and boots or
# prints nothing fails it.
#
#   INSTANCE_SUITE    the suite's name, for its messages (set before the first boot)
#   INSTANCE_FAILED   the start of the guest's failure line, e.g. "WAY-AUDITLOG FAILED"
#   INSTANCE_LOCK     when set, a lock file the runner of instance_boot is run under (flock)
#   GUEST_LINES_OUT   when set, the file the next boot's output is kept in, instead of
#                     $TMPDIR/<label>-<pid>.out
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
#       its results folder in $instance_results. The output is kept under TMPDIR, or under
#       local/tmp/guest-lines when TMPDIR is not set.
#
#   vm_boot <label> <name> <guest lines> [NAME=value...]
#       Runs tools/run-vm.sh <name> with the given environment. Its output, standard output and
#       standard error together as the runner writes them, is shown as it comes and kept in
#       $TMPDIR/<label>-<pid>.out. The boot passes when all of these hold:
#         - the runner exits 0;
#         - the last line it writes is its own "run-vm: PASS (<console>)";
#         - that console is a regular file, not a symbolic link, and not empty;
#         - the console's folder, by its physical path, lies directly in the runner's local/tmp
#           and is named vm-<name>-..., as the runner makes its run folder;
#         - that run folder's record of reasons (tools/run-reasons.sh) is a regular file, not a
#           symbolic link, and empty: the runner gave no reason to fail the run;
#         - the console checks of instance_boot (failure line, guest lines).
#       Otherwise it says why and exits the suite as instance_boot does. The console is left in
#       $vm_console.
instance_refuse() {
    echo "$INSTANCE_SUITE: FAIL $*" >&2
    exit 1
}
# guest_lines_check <label> <console> <guest lines>: the console checks above, for a console
# whose run is already judged.
guest_lines_check() {
    guest_label=$1 guest_console=$2 guest_want=$3
    [ -n "${INSTANCE_FAILED:-}" ] || instance_refuse "$guest_label: the suite names no failure line (INSTANCE_FAILED)"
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
    instance_out=${GUEST_LINES_OUT:-${TMPDIR:-$WL/local/tmp/guest-lines}/$instance_label-$$.out}
    mkdir -p "$(dirname "$instance_out")"
    rm -f "$instance_out" "$instance_out.status"
    { instance_status=0
      if [ -n "${INSTANCE_LOCK:-}" ]; then
          env "$@" flock "$INSTANCE_LOCK" sh "$WL/tools/instance/run-instance.sh" "$instance_payload" || instance_status=$?
      else
          env "$@" sh "$WL/tools/instance/run-instance.sh" "$instance_payload" || instance_status=$?
      fi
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
vm_boot() {
    vm_label=$1 vm_name=$2 vm_want=$3
    shift 3
    vm_out=${GUEST_LINES_OUT:-${TMPDIR:-$WL/local/tmp/guest-lines}/$vm_label-$$.out}
    mkdir -p "$(dirname "$vm_out")"
    rm -f "$vm_out" "$vm_out.status"
    { vm_status=0
      env "$@" sh "$WL/tools/run-vm.sh" "$vm_name" 2>&1 || vm_status=$?
      echo "$vm_status" > "$vm_out.status"; } | sh "$WL/tools/copy-stream.sh" "$vm_out"
    vm_status=255
    read -r vm_status < "$vm_out.status" || true
    rm -f "$vm_out.status"
    [ "$vm_status" -eq 0 ] || exit "$vm_status"
    vm_console=$(sed -n '$s/^run-vm: PASS (\(.*\))$/\1/p' "$vm_out")
    [ -n "$vm_console" ] ||
        instance_refuse "$vm_label: the runner exited 0, but its last line is not its PASS line (see $vm_out)"
    vm_run=$(cd -P "$(dirname "$vm_console")" 2>/dev/null && pwd -P) || vm_run=
    vm_root=$(cd -P "$WL/local/tmp" 2>/dev/null && pwd -P) || vm_root=
    case ${vm_run##*/} in
    "vm-$vm_name-"*) ;;
    *) vm_run= ;;
    esac
    [ -n "$vm_run" ] && [ -n "$vm_root" ] && [ "$(dirname "$vm_run")" = "$vm_root" ] ||
        instance_refuse "$vm_label: the console $vm_console is not in a run folder vm-$vm_name-... of the runner's local/tmp"
    [ ! -L "$vm_run/reasons" ] && [ -f "$vm_run/reasons" ] && [ ! -s "$vm_run/reasons" ] ||
        instance_refuse "$vm_label: the run's record of reasons is not an empty file of its own: $vm_run/reasons"
    guest_lines_check "$vm_label" "$vm_console" "$vm_want"
}
