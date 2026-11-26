# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by a suite whose verdict rests on its guest's own lines: one boot through
# tools/instance/run-instance.sh (instance_boot) or tools/run-vm.sh (vm_boot) that passes on the
# guest's evidence, never on the runner's exit status alone. A runner that exits 0 and boots or
# prints nothing fails it; so does one that names a run folder this boot did not make.
#
#   INSTANCE_SUITE    the suite's name, for its messages (set before the first boot)
#   INSTANCE_FAILED   the guest's failure markers, one a line, e.g. "WAY-AUDITLOG FAILED": a
#                     console line that holds one anywhere fails the boot (at least one)
#   INSTANCE_LOCK     when set, a lock file the runner of instance_boot is run under (flock)
#   INSTANCE_SCRATCH  the runner's scratch folder (tools/instance/base.sh); instance_boot
#                     refuses to run without it
#   GUEST_LINES_OUT   when set, the file the next boot's output is kept in, instead of
#                     $TMPDIR/<label>-<pid>.out
#
#   instance_boot <label> <payload> <guest lines> [NAME=value...]
#       Runs the runner on <payload> with the given environment, as a process of its own whose
#       PID names its run folder (run-<date>-<time>-<PID>, tools/instance/run-instance.sh). Its
#       standard output is shown as it comes and kept in $TMPDIR/<label>-<pid>.out; its standard
#       error is not kept. The boot passes when all of these hold:
#         - the runner exits 0;
#         - the last line it writes is its own PASS line, with its time in whole seconds:
#             run-instance: PASS in <n>s (<run>/serial.log, results in <run>/results)
#           the same <run> twice;
#         - <run> is named run-<8 digits>-<6 digits>-<the runner's PID>, lies directly in
#           INSTANCE_SCRATCH by its physical path, is a folder of this user and not a symbolic
#           link, was not there before this boot, and no earlier boot of this shell passed on
#           it;
#         - <run>/results is a folder and not a symbolic link;
#         - the console <run>/serial.log passes the console checks below.
#       Otherwise it says why on standard error and exits the suite: with the runner's status
#       when that was not 0, else with 1. The console of the boot is left in $instance_console,
#       its results folder in $instance_results. The output is kept under TMPDIR, or under
#       local/tmp/guest-lines when TMPDIR is not set.
#
#   vm_boot <label> <name> <guest lines> [NAME=value...]
#       Runs tools/run-vm.sh <name> with the given environment and WL_VM_RECORD set to a file of
#       this boot's (removed first), as a process of its own. Its output, standard output and
#       standard error together as the runner writes them, is shown as it comes and kept in
#       $TMPDIR/<label>-<pid>.out. The boot passes when all of these hold:
#         - the runner exits 0;
#         - the last line it writes is its own "run-vm: PASS (<run>/serial.log)";
#         - <run> is named vm-<name>-<8 digits>-<6 digits>-<the runner's PID>, lies directly in
#           the runner's local/tmp by its physical path, and is new as instance_boot's is;
#         - its record of reasons <run>/reasons (tools/run-reasons.sh) and the record the runner
#           wrote to WL_VM_RECORD are regular files of this user with one link, not symbolic
#           links, and empty: this invocation wrote its record, and gave no reason to fail;
#         - the console <run>/serial.log passes the console checks below.
#       Otherwise it says why and exits the suite as instance_boot does. The console is left in
#       $vm_console.
#
#   The console checks (guest_lines_check):
#     - the console is a regular file of this user with one link, not a symbolic link, and not
#       empty;
#     - no line of it, with carriage returns removed, holds a failure marker (INSTANCE_FAILED)
#       anywhere in the line; nor does a line of it rejoined as below;
#     - it holds this boot's hand-over (tools/guest/handover.c, judged by tools/judge-boot.sh):
#       read as tools/judge-boot.sh reads it (the kernel's time-stamped messages taken out and
#       the lines they cut joined again), the first "WAY-INIT commit=<digest>", a later
#       "WAY-KMSG-END <secret> last=<n> status=0 tail=<console|shutdown>" whose secret's SHA-256
#       is that digest (the first such), and a WAY-KMSG-BEGIN between them. The test's output
#       is the console's own lines (carriage returns removed, nothing joined) that stand between
#       the commitment and that WAY-KMSG-BEGIN;
#     - the guest lines are given one per line, each an extended regular expression matched
#       against whole lines of the test's output; blank lines are skipped, and a list without
#       a line to look for fails. A line given n times is matched by EXACTLY n lines of the
#       test's output, no more, and the guest lines are matched in the order given, each by a
#       line of its own after the one the guest line before it took.
#   A host program that writes the console can still write all of this: the checks bind the
#   verdict to a run folder this boot made and to the guest's hand-over in it, not to a guest
#   that could not be imitated.
instance_refuse() {
    echo "$INSTANCE_SUITE: FAIL $*" >&2
    exit 1
}
# guest_file_own <path>: a regular file of this user with one link, not a symbolic link.
guest_file_own() {
    [ ! -L "$1" ] && [ -f "$1" ] && [ -O "$1" ] && [ "$(stat -c %h -- "$1" 2> /dev/null)" = 1 ]
}
# guest_lines_check <label> <console> <guest lines>: the console checks above, for a console
# whose run is already judged.
guest_lines_check() {
    guest_label=$1 guest_console=$2 guest_want=$3
    [ -n "${INSTANCE_FAILED:-}" ] || instance_refuse "$guest_label: the suite names no failure line (INSTANCE_FAILED)"
    guest_file_own "$guest_console" && [ -s "$guest_console" ] ||
        instance_refuse "$guest_label: the console the runner names is not a regular file of its own that is not empty: $guest_console"
    guest_work=${TMPDIR:-$WL/local/tmp/guest-lines}/$guest_label-$$
    _gl_dir=$(dirname -- "$guest_work" && echo .)
    _gl_dir=${_gl_dir%?}; _gl_dir=${_gl_dir%?}
    mkdir -p "$_gl_dir"
    rm -f "$guest_work.txt" "$guest_work.map" "$guest_work.joined" "$guest_work.test"
    tr -d '\r' < "$guest_console" > "$guest_work.txt"
    # tools/judge-boot.sh's apart: a kernel message's time stamp starts a message the console
    # printed into a line; it is taken out, and what it cut is joined to the rest of its line.
    # Each joined line keeps the number of the console line it ends on, before a tab.
    awk -v stamp='(<[0-9]+>)?\\[ *[0-9]+\\.[0-9][0-9][0-9][0-9][0-9][0-9]\\] ' '
        { if (match($0, stamp)) { if (RSTART > 1) carry = carry substr($0, 1, RSTART - 1); next }
          print NR "\t" carry $0; carry = "" }
        END { if (carry != "") print NR "\t" carry }' "$guest_work.txt" > "$guest_work.map"
    cut -f 2- "$guest_work.map" > "$guest_work.joined"
    guest_bad=$(GUEST_LINES_MARKERS=$INSTANCE_FAILED awk 'BEGIN { n = split(ENVIRON["GUEST_LINES_MARKERS"], m, "\n") }
        { for (i = 1; i <= n; i++) if (m[i] != "" && index($0, m[i])) { print $0; exit } }' \
        "$guest_work.txt" "$guest_work.joined" | head -n 1)
    [ -z "$guest_bad" ] || instance_refuse "$guest_label: the guest failed: $guest_bad ($guest_console)"
    # This boot's hand-over: the commitment, the end line that opens it, the WAY-KMSG-BEGIN between.
    guest_commit_at=$(grep -n -a -m 1 -x -E 'WAY-INIT commit=[0-9a-f]{64}' "$guest_work.joined" | cut -d: -f1)
    guest_end_at='' guest_begin_at=''
    if [ -n "$guest_commit_at" ]; then
        guest_commit=$(sed -n "${guest_commit_at}s/^WAY-INIT commit=//p" "$guest_work.joined")
        guest_end_at=$(tail -n "+$((guest_commit_at + 1))" "$guest_work.joined" |
            grep -n -a -x -E 'WAY-KMSG-END [0-9a-f]{64} last=-?[0-9]+ status=[0-9]+ tail=(console|shutdown)' | head -n 500 |
            while IFS=: read -r guest_at guest_end; do
                guest_secret=${guest_end#WAY-KMSG-END }
                guest_secret=${guest_secret%% *}
                if [ "$(printf %s "$guest_secret" | sha256sum | cut -c1-64)" = "$guest_commit" ]; then
                    case $guest_end in *" status=0 tail="*) echo "$((guest_commit_at + guest_at))" ;; *) echo status ;; esac
                    break
                fi
            done)
        case $guest_end_at in
        status) instance_refuse "$guest_label: the hand-over on the console gives the test's status as not 0 ($guest_console)" ;;
        ?*) guest_begin_at=$(sed -n "$((guest_commit_at + 1)),$((guest_end_at - 1))p" "$guest_work.joined" |
                grep -n -a -x 'WAY-KMSG-BEGIN' | tail -n 1 | cut -d: -f1) ;;
        esac
    fi
    [ -n "$guest_commit_at" ] && [ -n "$guest_end_at" ] && [ -n "$guest_begin_at" ] ||
        instance_refuse "$guest_label: the console holds no hand-over of this boot (WAY-INIT commit=, WAY-KMSG-BEGIN, the WAY-KMSG-END that opens it): $guest_console"
    # The test's output: the console's own lines between the commitment and WAY-KMSG-BEGIN, as
    # the guest printed them (a guest line may hold a time stamp of a record it quotes).
    guest_from=$(sed -n "${guest_commit_at}s/	.*//p" "$guest_work.map")
    guest_upto=$(sed -n "$((guest_commit_at + guest_begin_at))s/	.*//p" "$guest_work.map")
    # None when WAY-KMSG-BEGIN is the line after the commitment (sed would print the first line
    # of an inverted range).
    : > "$guest_work.test"
    [ "$((guest_from + 1))" -gt "$((guest_upto - 1))" ] ||
        sed -n "$((guest_from + 1)),$((guest_upto - 1))p" "$guest_work.txt" > "$guest_work.test"
    # Exactly n lines for a line given n times.
    guest_checked=0 guest_wrong=''
    guest_counts=$(printf '%s\n' "$guest_want" | awk 'NF { if (!($0 in n)) order[++k] = $0; n[$0]++ }
        END { for (i = 1; i <= k; i++) print n[order[i]] "\t" order[i] }')
    while IFS='	' read -r guest_n guest_line; do
        [ -n "$guest_line" ] || continue
        guest_checked=$((guest_checked + 1))
        guest_status=0
        guest_got=$(grep -a -c -x -E -e "$guest_line" "$guest_work.test") || guest_status=$?
        [ "$guest_status" -le 1 ] || instance_refuse "$guest_label: not a pattern grep -E can read: $guest_line"
        [ "$guest_got" -eq "$guest_n" ] || guest_wrong="$guest_wrong${guest_wrong:+ | }$guest_line ($guest_got, not $guest_n)"
    done <<GUEST_LINES
$guest_counts
GUEST_LINES
    [ "$guest_checked" -gt 0 ] || instance_refuse "$guest_label: no guest lines to look for"
    [ -z "$guest_wrong" ] ||
        instance_refuse "$guest_label: the test's output on $guest_console does not hold each guest line exactly as often as given: $guest_wrong"
    # In the order given, each on a line of its own after the line the one before took.
    guest_at=0
    while IFS= read -r guest_line; do
        case $guest_line in *[![:space:]]*) ;; *) continue ;; esac
        guest_next=$(grep -a -n -x -E -e "$guest_line" "$guest_work.test" | cut -d: -f1 |
            awk -v at="$guest_at" '$1 > at + 0 { print; exit }')
        [ -n "$guest_next" ] ||
            instance_refuse "$guest_label: the test's output on $guest_console does not hold the guest lines in the order given: none after its line $guest_at is $guest_line"
        guest_at=$guest_next
    done <<GUEST_LINES
$guest_want
GUEST_LINES
}
# guest_run_new <out> <scratch> <prefix> <runner PID>: the run folder $guest_run of the PASS
# line, judged a new one of this runner's; its physical path in $guest_phys.
guest_run_new() {
    if guest_root=$(CDPATH= cd -P -- "$2" 2> /dev/null && pwd -P && echo .); then
        guest_root=${guest_root%?}; guest_root=${guest_root%?}
    else
        guest_root=
    fi
    [ -n "$guest_root" ] || instance_refuse "$guest_label: the runner's scratch folder $2 is not there"
    guest_base=${guest_run##*/}
    case $guest_base in
    "$3"[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]-"$4") ;;
    *) instance_refuse "$guest_label: the run folder $guest_run is not named $3<date>-<time>-$4, as this boot's runner names its own" ;;
    esac
    if guest_phys=$(CDPATH= cd -P -- "$guest_run" 2> /dev/null && pwd -P && echo .); then
        guest_phys=${guest_phys%?}; guest_phys=${guest_phys%?}
    else
        guest_phys=
    fi
    [ ! -L "$guest_run" ] && [ -d "$guest_run" ] && [ -O "$guest_run" ] && [ "$guest_phys" = "$guest_root/$guest_base" ] ||
        instance_refuse "$guest_label: the run folder $guest_run is not a folder of its own directly in $2"
    ! grep -q -x -F -e "$guest_base" "$1.before" ||
        instance_refuse "$guest_label: the run folder $guest_run was there before this boot"
    case "
${GUEST_LINES_USED:-}
" in
    *"
$guest_phys
"*) instance_refuse "$guest_label: an earlier boot passed on the run folder $guest_run" ;;
    esac
}
# guest_launch <out> <stderr too: 0|1> <lock or ""> <command...>: runs the command as a process
# of its own (its standard input the caller's), under the lock when one is given, its output
# shown and copied to <out> as it comes; its PID in $guest_pid, its status in $guest_status.
guest_launch() {
    guest_out=$1 guest_both=$2 guest_lock=$3
    shift 3
    _gl_dir=$(dirname -- "$guest_out" && echo .)
    _gl_dir=${_gl_dir%?}; _gl_dir=${_gl_dir%?}
    mkdir -p "$_gl_dir"
    rm -f "$guest_out" "$guest_out.status" "$guest_out.pid"
    { guest_status=0
      ( if [ -n "$guest_lock" ]; then
            exec 9>> "$guest_lock" || exit 2
            flock -x 9 || exit 2
        fi
        if [ "$guest_both" = 1 ]; then exec "$@" 2>&1; else exec "$@"; fi ) <&3 3<&- &
      echo "$!" > "$guest_out.pid"
      wait "$!" || guest_status=$?
      echo "$guest_status" > "$guest_out.status"; } 3<&0 | sh "$WL/tools/copy-stream.sh" "$guest_out"
    guest_status=255 guest_pid=
    read -r guest_status < "$guest_out.status" || true
    read -r guest_pid < "$guest_out.pid" || true
    rm -f "$guest_out.status" "$guest_out.pid"
    [ -n "$guest_pid" ] || guest_status=255
}
instance_boot() {
    instance_label=$1 instance_payload=$2 instance_want=$3 guest_label=$1
    shift 3
    [ -n "${INSTANCE_SCRATCH:-}" ] || instance_refuse "$instance_label: INSTANCE_SCRATCH is not set (source tools/instance/base.sh first)"
    instance_out=${GUEST_LINES_OUT:-${TMPDIR:-$WL/local/tmp/guest-lines}/$instance_label-$$.out}
    _gl_dir=$(dirname -- "$instance_out" && echo .)
    _gl_dir=${_gl_dir%?}; _gl_dir=${_gl_dir%?}
    mkdir -p "$_gl_dir"
    { [ ! -d "$INSTANCE_SCRATCH" ] || ls -A "$INSTANCE_SCRATCH"; } > "$instance_out.before"
    guest_launch "$instance_out" 0 "${INSTANCE_LOCK:-}" env "$@" sh "$WL/tools/instance/run-instance.sh" "$instance_payload"
    instance_status=$guest_status
    [ "$instance_status" -eq 0 ] || exit "$instance_status"
    guest_run=$(sed -n '$s/^run-instance: PASS in [0-9][0-9]*s (\(.*\)\/serial\.log, results in \1\/results)$/\1/p' "$instance_out")
    [ -n "$guest_run" ] ||
        instance_refuse "$instance_label: the runner exited 0, but its last line is not its PASS line for one run folder (see $instance_out)"
    guest_run_new "$instance_out" "$INSTANCE_SCRATCH" run- "$guest_pid"
    instance_console=$guest_run/serial.log instance_results=$guest_run/results
    [ ! -L "$instance_results" ] && [ -d "$instance_results" ] ||
        instance_refuse "$instance_label: the results folder the runner names is not a folder of its own: $instance_results"
    guest_lines_check "$instance_label" "$instance_console" "$instance_want"
    GUEST_LINES_USED="${GUEST_LINES_USED:-}
$guest_phys"
}
vm_boot() {
    vm_label=$1 vm_name=$2 vm_want=$3 guest_label=$1
    shift 3
    vm_out=${GUEST_LINES_OUT:-${TMPDIR:-$WL/local/tmp/guest-lines}/$vm_label-$$.out}
    _gl_dir=$(dirname -- "$vm_out" && echo .)
    _gl_dir=${_gl_dir%?}; _gl_dir=${_gl_dir%?}
    mkdir -p "$_gl_dir" "$WL/local/tmp"
    ls -A "$WL/local/tmp" > "$vm_out.before"
    vm_record=$vm_out.record
    rm -f "$vm_record"
    guest_launch "$vm_out" 1 "" env "$@" WL_VM_RECORD="$vm_record" sh "$WL/tools/run-vm.sh" "$vm_name"
    vm_status=$guest_status
    [ "$vm_status" -eq 0 ] || exit "$vm_status"
    guest_run=$(sed -n '$s/^run-vm: PASS (\(.*\)\/serial\.log)$/\1/p' "$vm_out")
    [ -n "$guest_run" ] ||
        instance_refuse "$vm_label: the runner exited 0, but its last line is not its PASS line (see $vm_out)"
    guest_run_new "$vm_out" "$WL/local/tmp" "vm-$vm_name-" "$guest_pid"
    vm_console=$guest_run/serial.log
    guest_file_own "$guest_run/reasons" && [ ! -s "$guest_run/reasons" ] ||
        instance_refuse "$vm_label: the run's record of reasons is not an empty file of its own: $guest_run/reasons"
    guest_file_own "$vm_record" && [ ! -s "$vm_record" ] ||
        instance_refuse "$vm_label: this invocation's record of reasons (WL_VM_RECORD) is not an empty file of its own: $vm_record"
    guest_lines_check "$vm_label" "$vm_console" "$vm_want"
    GUEST_LINES_USED="${GUEST_LINES_USED:-}
$guest_phys"
}
