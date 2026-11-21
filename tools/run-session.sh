# SPDX-License-Identifier: GPL-3.0-or-later
# A run's signals and its private session, for a runner in sh (tools/run-vm.sh), sourced.
# Set RUN_TOOLS to the tools folder before it is sourced.
#
# Rule A, signals by NUMBER: RUN_SIGNALS is every signal number from 1 to 64 but these, for the
# reasons said:
#   9 KILL, 19 STOP                cannot be caught by any process;
#   32, 33                         cannot be caught by this shell: the C library keeps them for
#                                  its threads and refuses a handler (they end the runner as
#                                  KILL does);
#   4 ILL, 5 TRAP, 7 BUS, 8 FPE, 11 SEGV
#                                  the shell's own faults: a handler that returns would run the
#                                  faulting step again, so they are left to end it;
#   17 CHLD, 18 CONT, 23 URG, 28 WINCH
#                                  do not end a process (ignored by default); CHLD comes with
#                                  every child's end;
#   20 TSTP, 21 TTIN, 22 TTOU      stop a process, which goes on when it is continued.
# Every other signal ends a process that does not catch it, so the runner catches each:
#   run_signals_trap   on each, set RUN_CAUGHT to its number and exit with status 128 + it
#                      (the EXIT handler then runs)
#   run_signals_hold   ignore each (while the handler cleans up, and while the verdict is given)
#
# Rule B, one private session per run:
#   run_session_start COMMAND [ARGUMENT...]
#       run as a background job ("run_session_start ... &"): the job becomes the leader of a new
#       session and then COMMAND, so $! is the session's id. Everything the run starts is to be
#       started by COMMAND, inside it.
#   run_session_stop SID [TERM-BOUND]
#       TERM to every member of the session, TERM-BOUND seconds (default 10), KILL to every
#       member still running, two seconds more; prints what still runs. Status 0 when the
#       session is empty, 1 when members still run, 2 when it could not look.
#   run_session_members SID
#       the members that run, one process id a line.
# The session is addressed as a whole, never a bare process group and never by whether its
# first process still runs; a member is signalled only after it was seen to be one (pidfd).
# Not covered: a member that leaves the session on purpose (setsid of its own).

RUN_SIGNALS="" RUN_CAUGHT=""
run_signal=1
while [ "$run_signal" -le 64 ]; do
    case $run_signal in
    9|19|32|33|4|5|7|8|11|17|18|23|28|20|21|22) ;;
    *) RUN_SIGNALS="$RUN_SIGNALS $run_signal" ;;
    esac
    run_signal=$((run_signal + 1))
done
unset run_signal

run_signals_trap() {
    for run_signal in $RUN_SIGNALS; do
        # shellcheck disable=SC2064  # the status is fixed here, per signal
        trap "RUN_CAUGHT=$run_signal; exit $((128 + run_signal))" "$run_signal"
    done
}

run_signals_hold() {
    for run_signal in $RUN_SIGNALS; do trap '' "$run_signal"; done
}

run_session_start() {
    exec python3 -I -B "${RUN_TOOLS:?}/run-session.py" start -- "$@"
}

run_session_stop() {
    python3 -I -B "${RUN_TOOLS:?}/run-session.py" stop "$1" "${2:-10}"
}

run_session_members() {
    python3 -I -B "${RUN_TOOLS:?}/run-session.py" members "$1"
}
