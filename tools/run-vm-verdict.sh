# SPDX-License-Identifier: GPL-3.0-or-later
# How a caller reads tools/run-vm.sh, sourced after tools/run-reasons.sh. The runner's exit status
# is its verdict of record (0 is PASS). Its own verdict line is the LAST line it writes, standard
# output and error taken together in the order written ("> file 2>&1"). Why a run failed is in
# the record of reasons of THIS invocation: the caller names a file in WL_VM_RECORD (removed
# before the run, exported to it), the runner writes its record there whole before its verdict
# line, and these functions read that file alone, never a record found through a line of the
# output, where the guest may have printed a line of the verdict's shape (rule C).
#
#   run_vm_log <output> <status>
#       The log the runner's verdict names: printed, and status 0, when the output's last line
#       is the verdict the status gives (PASS for 0, FAIL for any other); else nothing, and 1.
#   run_vm_failed_for <output> <status> <code>...
#       This run failed for exactly these reasons: the status is not 0; the record named by
#       WL_VM_RECORD was read without error; the output's last line is the runner's FAIL for
#       this run (the folder it names holds that very record, byte for byte: a line of the
#       guest's naming another run, when the runner's own line could not be written, fails
#       closed); and the record's set of codes EQUALS the set given (at least one;
#       tools/run-reasons.sh lists the codes). Status 0 when it holds; else 1, with why in
#       $run_vm_why. Every failure to read or parse is a refusal.
#   run_vm_reason <output> <status> <code>
#       The detail of the first reason of that code in the same record, under the same
#       conditions; status 1, and nothing, when there is none or they do not hold.

run_vm_log() {
    run_vm_last=$(sed -n '$p' "$1" 2> /dev/null) || return 1
    case $2 in
    0) run_vm_path=$(printf '%s\n' "$run_vm_last" | sed -n 's/^run-vm: PASS (\(.*\))$/\1/p') ;;
    *) run_vm_path=$(printf '%s\n' "$run_vm_last" | sed -n 's/^run-vm: FAIL, see \(.*\)$/\1/p') ;;
    esac
    [ -n "$run_vm_path" ] || return 1
    printf '%s\n' "$run_vm_path"
}

# run_vm_record <output> <status>: the record of this failed invocation (WL_VM_RECORD) in
# $run_vm_reasons, when the output's last line is the runner's FAIL for it; else status 1, why in
# $run_vm_why.
run_vm_record() {
    case $2 in
    ""|*[!0-9]*) run_vm_why="no status"; return 1 ;;
    0) run_vm_why="the run passed"; return 1 ;;
    esac
    [ -n "${WL_VM_RECORD:-}" ] && [ -f "$WL_VM_RECORD" ] && [ -r "$WL_VM_RECORD" ] ||
        { run_vm_why="its record of reasons cannot be read"; return 1; }
    if ! run_vm_console=$(run_vm_log "$1" "$2") || ! cmp -s "$WL_VM_RECORD" "${run_vm_console%/*}/reasons"; then
        run_vm_why="its last line is not the runner's FAIL for this run: $(sed -n '$p' "$1" 2> /dev/null | cut -c1-200)"
        return 1
    fi
    run_vm_reasons=$WL_VM_RECORD
}

run_vm_failed_for() {
    run_vm_why=""
    [ "$#" -ge 3 ] || { run_vm_why="no expected reason was named"; return 1; }
    command -v reasons_codes > /dev/null 2>&1 || { run_vm_why="tools/run-reasons.sh is not sourced"; return 1; }
    run_vm_record "$1" "$2" || return 1
    if ! run_vm_got=$(reasons_codes "$run_vm_reasons"); then
        run_vm_why="its record of reasons cannot be read"
        return 1
    fi
    shift 2
    run_vm_want=$(printf '%s\n' "$@" | LC_ALL=C sort -u)
    [ "$run_vm_got" = "$run_vm_want" ] ||
        { run_vm_why="its reasons are $(printf '%s' "$run_vm_got" | tr '\n' ' '), not $(printf '%s' "$run_vm_want" | tr '\n' ' ')"; return 1; }
}

run_vm_reason() {
    run_vm_record "$1" "$2" || return 1
    [ -r "$run_vm_reasons" ] || return 1
    awk -v code="$3" '$1 == code { sub(/^[^ ]* /, ""); print; found = 1; exit } END { exit !found }' "$run_vm_reasons"
}

#   run_vm_failing_copies <folder>
#       Stand-ins for a test of the above: <folder>/early/python3 and <folder>/late/python3,
#       each first on PATH for a run, make the runner's console copy (tools/copy-stream.py)
#       fail: early, after 100 bytes, without reading on; late, after the whole console. Every
#       other python3 (the copier's --say among them) is the real one.
run_vm_failing_copies() {
    run_vm_python=$(command -v python3)
    mkdir -p "$1/early" "$1/late"
    # Which program Python runs: the first argument that is no option; the stand-in acts only
    # for the copier in its copy form (not --say), and is the real python3 for anything else.
    run_vm_which='script=""; for argument; do case $argument in -*) ;; *) script=$argument; break ;; esac; done
case $script in */tools/copy-stream.py) ;; *) exec '"$run_vm_python"' "$@" ;; esac
case " $* " in *" --say "*) exec '"$run_vm_python"' "$@" ;; esac
for file; do :; done'
    printf '%s\n' '#!/bin/sh' "$run_vm_which" 'head -c 100 > "$file"; cat "$file"' \
        'echo "copy-stream: writing the output failed: a stand-in" >&2; exit 1' > "$1/early/python3"
    printf '%s\n' '#!/bin/sh' "$run_vm_which" "$run_vm_python"' "$@" || exit $?' \
        'echo "copy-stream: closing $file failed: a stand-in" >&2; exit 1' > "$1/late/python3"
    chmod 755 "$1/early/python3" "$1/late/python3"
}
