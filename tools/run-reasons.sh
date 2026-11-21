# SPDX-License-Identifier: GPL-3.0-or-later
# A run's record of reasons, sourced: why a run failed, for programs.
#
# Rule C: what a guest prints is never evidence of why its run failed. The runner alone writes
# this record, into the run's folder (tools/run-vm.sh: <run>/reasons, beside serial.log); the
# console never reaches it. One line a reason: a CODE (a word of small letters, digits, "." and
# "-"), a space, and its detail on one line. An empty record: no reason (the run passed). It is
# written whole (a new file, then renamed) before the verdict line.
#
# The codes of tools/run-vm.sh:
#   judge.<rule>  a failing rule of tools/judge-boot.sh (the identifiers of its --reasons)
#   judge         the judge failed and named no rule (detail: its status)
#   emulator      QEMU, through its launcher, ended with a status that is neither 0 nor the time
#                 limit's (detail: the status)
#   time-limit    the guest's time limit ended it
#   copy          the console copy failed (detail: output, log, both, or the copier's status)
#   signal        the runner was stopped by a signal (detail: its number)
#   stopped       a command of the runner failed (detail: its status)
#   deadline      the run's processes outlived the run's deadline
#   left-alive    members of the run's session still ran after KILL (detail: how many)
#   unwritten     the PASS line could not be written
#   no-statuses   the run's processes ended without giving their statuses
#
#   reasons_add CODE [DETAIL]    add a reason (in this shell); a malformed code is refused (1)
#   reasons_write FILE           write the reasons added so far, whole; not 0 when it could not
#   reasons_codes FILE           the record's codes, sorted, once each, one a line; status 1 when
#                                the file cannot be read or a line is not of the form

RUN_REASONS=""

reasons_add() {
    case $1 in
    ""|*[!a-z0-9.-]*|[!a-z]*) return 1 ;;
    esac
    RUN_REASONS="$RUN_REASONS$1 $(printf '%s' "${2:-}" | tr -d '\r\n' | cut -c1-300)
"
}

reasons_write() {
    printf '%s' "$RUN_REASONS" > "$1.new" && mv -f "$1.new" "$1"
}

reasons_codes() {
    [ -f "$1" ] && [ -r "$1" ] || return 1
    reasons_found=$(awk '
        $0 !~ /^[a-z][a-z0-9.-]* / { bad = 1; exit }
        { print $1 }
        END { exit bad }' "$1") || return 1
    [ -z "$reasons_found" ] || printf '%s\n' "$reasons_found" | LC_ALL=C sort -u
}
