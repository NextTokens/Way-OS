# SPDX-License-Identifier: GPL-3.0-or-later
# How a caller reads tools/run-vm.sh, sourced. The runner's exit status is its verdict of record
# (0 is PASS). Its own verdict line is the LAST line it writes, standard output and error taken
# together in the order written ("> file 2>&1"). The guest writes what it likes onto the console,
# which the runner passes on, so a line of the verdict's shape anywhere else may be the guest's:
# a caller takes neither the verdict nor the log's path from such a line.
#
#   run_vm_log <output> <status>
#       The log the runner's verdict names: printed, and status 0, when the output's last line
#       is the verdict the status gives (PASS for 0, FAIL for any other); else nothing, and 1.
#   run_vm_failed_for <output> <status> [reason]
#       This run failed, with this reason and for no other: the status is not 0, the last line
#       is the runner's FAIL, and among the lines that are not the console's (the log's lines are
#       the guest's) the reason stands (a fixed string; without one, the judge's FAIL line or
#       QEMU's status), and no other line of the runner's or the copier's own: no failed console
#       copy, early or late, no run stopped before its verdict, no verdict that was not written,
#       no QEMU status that is not the reason. Status 0 when it holds; else 1, why in
#       $run_vm_why. Writes <output>.own (the output's own lines) beside the output.

run_vm_log() {
    run_vm_last=$(sed -n '$p' "$1" 2> /dev/null) || return 1
    case $2 in
    0) run_vm_path=$(printf '%s\n' "$run_vm_last" | sed -n 's/^run-vm: PASS (\(.*\))$/\1/p') ;;
    *) run_vm_path=$(printf '%s\n' "$run_vm_last" | sed -n 's/^run-vm: FAIL, see \(.*\)$/\1/p') ;;
    esac
    [ -n "$run_vm_path" ] || return 1
    printf '%s\n' "$run_vm_path"
}

run_vm_failed_for() {
    run_vm_why=""
    if [ "$2" -eq 0 ]; then
        run_vm_why="the run passed"
        return 1
    fi
    if ! run_vm_console=$(run_vm_log "$1" "$2"); then
        run_vm_why="its last line is not the runner's FAIL: $(sed -n '$p' "$1" 2> /dev/null | cut -c1-200)"
        return 1
    fi
    if [ -r "$run_vm_console" ]; then
        sed '$d' "$1" | grep -a -v -x -F -f "$run_vm_console" > "$1.own" || :
    else
        sed '$d' "$1" > "$1.own"
    fi
    if [ -n "${3:-}" ]; then
        grep -a -q -F -e "$3" "$1.own" || { run_vm_why="without the reason '$3'"; return 1; }
        run_vm_other=$(grep -a -e '^run-vm: ' -e '^copy-stream: ' "$1.own" | grep -a -v -F -e "$3" | head -n 1 || :)
    else
        grep -a -q -e '^judge-boot: .*: FAIL (' -e '^run-vm: QEMU ended with status ' "$1.own" ||
            { run_vm_why="without a FAIL of the judge or QEMU's status"; return 1; }
        run_vm_other=$(grep -a -e '^run-vm: ' -e '^copy-stream: ' "$1.own" | grep -a -v '^run-vm: QEMU ended with status ' | head -n 1 || :)
    fi
    [ -z "$run_vm_other" ] || { run_vm_why="for another reason too: $(printf '%s' "$run_vm_other" | cut -c1-200)"; return 1; }
}

#   run_vm_failing_copies <folder>
#       Stand-ins for a test of the above: <folder>/early/python3 and <folder>/late/python3,
#       each first on PATH for a run, make the runner's console copy (tools/copy-stream.py)
#       fail: early, after 100 bytes, without reading on; late, after the whole console. Every
#       other python3 is the real one.
run_vm_failing_copies() {
    run_vm_python=$(command -v python3)
    mkdir -p "$1/early" "$1/late"
    printf '%s\n' '#!/bin/sh' 'case "$*" in *tools/copy-stream.py*) ;; *) exec '"$run_vm_python"' "$@" ;; esac' \
        'for file; do :; done' 'head -c 100 > "$file"; cat "$file"' \
        'echo "copy-stream: writing the output failed: a stand-in" >&2; exit 1' > "$1/early/python3"
    printf '%s\n' '#!/bin/sh' 'case "$*" in *tools/copy-stream.py*) ;; *) exec '"$run_vm_python"' "$@" ;; esac' \
        'for file; do :; done' "$run_vm_python"' "$@" || exit $?' \
        'echo "copy-stream: closing $file failed: a stand-in" >&2; exit 1' > "$1/late/python3"
    chmod 755 "$1/early/python3" "$1/late/python3"
}
