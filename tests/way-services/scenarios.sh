#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The services as a whole, from outside: real processes that talk over
# sockets in a private directory, judged by what a requester, a person at the
# prompt and the audit trail can see.
#
#   sh scenarios.sh BIN TESTBIN WORKDIR [SCENARIO...]
#
# BIN holds the services as built, TESTBIN the helpers of this directory.
# Every scenario gets its own directory under WORKDIR and its own set of
# processes, and stops only the processes it started, by their ids.
# With run.sh's /proc/self/cwd WORKDIR, call this script only with the run
# directory as the caller's cwd, so children resolve the same socket paths.
# WORKDIR must exist.  The scenarios' folders are made and removed through its
# real path (cd -P resolves /proc/self/cwd too): GNU mkdir -p makes a path's
# folders by entering each in turn, so through /proc/self/cwd it ends up in
# /proc/<its own pid> and fails (coreutils 9.7, Debian 13's).  The services and
# their arguments keep WORKDIR as given, short enough for a socket's name.
# The services' socket address stays /proc/self/cwd/... for now, in this test
# only (as before): a socket's name holds 108 bytes, a 32-byte endpoint and
# ".sock" leave 69 for its folder, and a real absolute folder of a checkout
# (a worktree's local/tmp/...) is longer; the services require an absolute
# WAY_RUNTIME_DIR.  A later change may give them the pattern of the display
# socket instead (fchdir to the verified folder, then a relative name).
# Run through run.sh, which builds both first.

set -u
BIN=$1
TBIN=$2
WORK=$3
shift 3
WORK_REAL=$(CDPATH= cd -P -- "$WORK" 2>/dev/null && pwd -P && echo .) ||
    { echo "scenarios.sh: WORKDIR $WORK is not a folder" >&2; exit 2; }
WORK_REAL=${WORK_REAL%?}; WORK_REAL=${WORK_REAL%?}
ONLY=$*
UIDN=$(id -u)
CLI="$BIN/wayagent-cli"
RAW="$TBIN/t_rawcall"

passed=0
failed=0
current=
failed_here=0
RUN=
PIDS=
DAEMONS=
rc=0

fail() {
    failed_here=1
    printf '    FAIL [%s] %s\n' "$current" "$*"
}

# wait_for FILE PATTERN [SECONDS]
wait_for() {
    _n=$(( ${3:-10} * 20 ))
    while [ "$_n" -gt 0 ]; do
        grep -q -- "$2" "$1" 2>/dev/null && return 0
        sleep 0.05
        _n=$((_n - 1))
    done
    return 1
}

count() {
    if [ -f "$1" ]; then grep -c -- "$2" "$1" || true; else echo 0; fi
}

# wait_count FILE PATTERN N [SECONDS]
wait_count() {
    _n=$(( ${4:-10} * 20 ))
    while [ "$_n" -gt 0 ]; do
        [ "$(count "$1" "$2")" -ge "$3" ] && return 0
        sleep 0.05
        _n=$((_n - 1))
    done
    return 1
}

has() { grep -q -- "$2" "$RUN/$1" 2>/dev/null || fail "$3 (no '$2' in $1)"; }
hasnt() { if grep -q -- "$2" "$RUN/$1" 2>/dev/null; then fail "$3 ('$2' in $1)"; fi; }
same() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; }

# records with this key in the audit trail
audit() { count "$RUN/audit.log" "key=$1 "; }
# sequence number of the first record that matches
audit_seq() { grep -m1 -- "$1" "$RUN/audit.log" 2>/dev/null | cut -d' ' -f1; }
# the records matching each pattern were written in this order
audit_order() {
    _last=0
    for _k in "$@"; do
        _s=$(audit_seq "$_k")
        if [ -z "$_s" ]; then fail "no audit record '$_k'"; return; fi
        [ "$_s" -gt "$_last" ] || fail "audit record '$_k' ($_s) is not after $_last"
        _last=$_s
    done
}
restarts() { cat "$RUN/restarts"; }

# wait_exit PID [SECONDS]: sets rc
wait_exit() {
    _n=$(( ${2:-15} * 20 ))
    while kill -0 "$1" 2>/dev/null && [ "$_n" -gt 0 ]; do
        sleep 0.05
        _n=$((_n - 1))
    done
    if kill -0 "$1" 2>/dev/null; then
        fail "process $1 did not finish"
        kill "$1" 2>/dev/null
    fi
    wait "$1" 2>/dev/null
    rc=$?
}

# Every process started in the background here closes the descriptors the scenario writes its
# FIFOs through (3, 4, 5): one that kept a write end would keep the reader's input from closing
# (a plane started after the session held the prompt's input open until the plane was stopped).
start_plane() {
    "$BIN/agentd" > "$RUN/agentd.log" 2>&1 3>&- 4>&- 5>&- &
    PLANE=$!
    DAEMONS="$DAEMONS $PLANE"
    _n=100
    until "$RAW" poll 0 2>/dev/null | grep -q 'status=-13'; do
        _n=$((_n - 1))
        [ "$_n" -gt 0 ] || { fail "the consent plane did not start"; return; }
        sleep 0.05
    done
}

# start_gate [ARGS...]; rights and policy from GATE_RIGHTS, POLICY_DENY, POLICY_APPROVE
start_gate() {
    WAY_STUB_RIGHTS="${GATE_RIGHTS-agent,fs,process}" \
    WAY_STUB_POLICY_DENY="${POLICY_DENY-}" \
    WAY_STUB_POLICY_APPROVE="${POLICY_APPROVE-}" \
    WAY_RESTART_RECORD="$RUN/restarts" \
        "$TBIN/wayagent-rec" --setup-file "$RUN/setup" "$@" >> "$RUN/wayagent.log" 2>&1 3>&- 4>&- 5>&- &
    GATE=$!
    DAEMONS="$DAEMONS $GATE"
    _n=100
    until "$CLI" ping > /dev/null 2>&1; do
        _n=$((_n - 1))
        [ "$_n" -gt 0 ] || { fail "the action gate did not start"; return; }
        sleep 0.05
    done
}

stop_gate() {
    kill "$GATE" 2>/dev/null
    wait "$GATE" 2>/dev/null
    same "$?" 0 "the gate's exit status"
    DAEMONS=$(echo " $DAEMONS " | sed "s/ $GATE / /")
}

# The session supervisor's stand-in and, as its child, the terminal prompt.
# The prompt reads what "say" writes.
start_session() {
    mkfifo "$RUN/prompt.in"
    WAY_STUB_RIGHTS=session,nominate "$BIN/way-session" --uid "$UIDN" -- \
        "$BIN/wayconsent" < "$RUN/prompt.in" > "$RUN/prompt.out" 2>&1 3>&- 4>&- 5>&- &
    SESSION=$!
    DAEMONS="$DAEMONS $SESSION"
    exec 3> "$RUN/prompt.in"
    wait_for "$RUN/prompt.out" "session uid=$UIDN" || fail "the session did not come up"
    wait_for "$RUN/prompt.out" "ready pid=" || fail "the prompt did not start"
}

say() { printf '%s\n' "$1" >&3; }

# ask ARGS...: a requester in the background; its output in cli.out
ask() {
    "$CLI" ask "$@" > "$RUN/cli.out" 2>&1 3>&- 4>&- 5>&- &
    ASK=$!
    PIDS="$PIDS $ASK"
}

# ask_held ARGS...: the same, but it collects nothing until "release"
ask_held() {
    mkfifo "$RUN/ask.in"
    "$CLI" ask --hold "$@" < "$RUN/ask.in" > "$RUN/cli.out" 2>&1 3>&- 4>&- 5>&- &
    ASK=$!
    PIDS="$PIDS $ASK"
    exec 4> "$RUN/ask.in"
}
release() { echo go >&4; }

# card_shown [N]: wait for the Nth card on the prompt; sets T and C
card_shown() {
    wait_count "$RUN/prompt.out" "prompt task=" "${1:-1}" || { fail "no card was shown"; return 1; }
    _line=$(grep -- "prompt task=" "$RUN/prompt.out" | sed -n "${1:-1}p")
    T=$(echo "$_line" | sed 's/.*task=\([0-9]*\).*/\1/')
    C=$(echo "$_line" | sed 's/.*corr=\([0-9]*\).*/\1/')
}

finish() {
    exec 3>&- 4>&- 5>&-
    # Its input closed, the prompt leaves, and its session ends after it. Let both end first:
    # killing the session at once has it kill the prompt while the prompt is still leaving, under
    # the sanitizer in its leak check at exit, which then fails ("ptrace appears to be blocked")
    # whenever the check takes longer than the session's 100 ms poll (a loaded host).
    case " $DAEMONS " in
    *" $SESSION "*)
        wait_for "$RUN/prompt.out" "session ended" ||
            fail "the session did not end when its prompt's input closed" ;;
    esac
    for _p in $PIDS; do kill "$_p" 2>/dev/null; done
    for _p in $PIDS; do wait "$_p" 2>/dev/null; done
    # the plane last: the others say goodbye to it
    _order=
    for _p in $DAEMONS; do _order="$_p $_order"; done
    for _p in $_order; do
        kill "$_p" 2>/dev/null
        wait "$_p" 2>/dev/null
        _rc=$?
        [ "$_rc" = 0 ] || fail "a service (pid $_p) ended with status $_rc"
    done
    if grep -l -E 'Sanitizer|runtime error' "$RUN"/*.log "$RUN"/*.out > /dev/null 2>&1; then
        fail "a sanitizer reported: $(grep -l -E 'Sanitizer|runtime error' "$RUN"/*.log "$RUN"/*.out | tr '\n' ' ')"
    fi
}

scenario() {
    current=$1
    if [ -n "$ONLY" ]; then
        case " $ONLY " in *" $1 "*) ;; *) return ;; esac
    fi
    failed_here=0
    RUN="$WORK/$1"
    rm -rf -- "${WORK_REAL:?}/$1"
    mkdir -- "$WORK_REAL/$1"
    WAY_RUNTIME_DIR="$RUN"
    export WAY_RUNTIME_DIR
    PIDS=
    DAEMONS=
    unset GATE_RIGHTS POLICY_DENY POLICY_APPROVE
    : > "$RUN/restarts"
    : > "$RUN/audit.log"
    "$1"
    finish
    if [ "$failed_here" = 0 ]; then
        passed=$((passed + 1))
        printf '  ok    %s  %s\n' "$1" "$2"
    else
        failed=$((failed + 1))
        printf '  FAIL  %s  %s  (kept: %s)\n' "$1" "$2" "$RUN"
    fi
}

# ---- the scenarios ------------------------------------------------------

s01() {
    start_plane; start_gate; start_session
    say "approve restart"       # typed before any card: it must meet none
    sleep 0.6
    ask --budget 2 --repoll 2 service.restart netd
    card_shown || return
    has prompt.out "tier=2 noun=restart" "the card is a SYSTEM card with its noun"
    has prompt.out "Risk: SYSTEM" "the card shows its risk"
    has prompt.out "Verb: service.restart" "the card shows its verb"
    has prompt.out "Args: netd" "the card shows the exact argument"
    hasnt prompt.out "WAYOS-CONSENT/1" "the wire version line is not shown"
    say "approve restart"       # at once: the approval is not armed yet
    wait_for "$RUN/prompt.out" "approve .*task=$T corr=$C" || fail "the prompt did not react"
    if grep -q "approve not sent task=$T" "$RUN/prompt.out"; then
        has prompt.out "Wait for the approval to arm" "the early approval is explained"
        sleep 0.8
        say "approve"           # armed, but the noun is missing
        say "approve netd"      # the argument is not the noun
        say "yes"               # not an answer
        wait_count "$RUN/prompt.out" "approve not sent" 3 || fail "an approval without the noun was sent"
        wait_for "$RUN/prompt.out" "Not an answer" || fail "a stray line was taken for an answer"
        hasnt cli.out "outcome" "the requester has no outcome before the decision"
        same "$(restarts)" "" "the executor before approval"
        same "$(audit agentd.consent.approve)" 0 "approvals recorded so far"
        say "approve restart"
    elif grep -q "approve task=$T corr=$C result=0 age_ms=[0-5][0-9]\{0,2\}\$" "$RUN/prompt.out"; then
        fail "an approval inside 600 ms was sent"
    else
        # the first line reached the prompt after the card had armed: this
        # machine is too busy to show the arming rule here (unit/t_prompt.c
        # shows it with a clock of its own)
        printf '    note [%s] too slow to try an early approval\n' "$current"
    fi
    wait_for "$RUN/prompt.out" "approve task=$T corr=$C result=0" || fail "the approval was not accepted"
    wait_exit "$ASK"
    same "$rc" 0 "the requester's exit status"
    has cli.out "asked task=$T corr=$C" "the requester was told a card was raised"
    has cli.out "outcome status=0" "the requester's outcome"
    has cli.out "service.restart approved: restart accepted for netd" "the outcome text"
    same "$(count "$RUN/cli.out" "^repoll status=0")" 2 "later polls repeat the outcome"
    same "$(restarts)" "restart netd" "the executor ran exactly once"

    has audit.log "key=wayagent.consent.asked val=corr=$C task=$T asker_uid=$UIDN asker_pid=$ASK verb=service.restart " "the gate's asked record"
    audit_order "key=agentd.consent.raise " \
        "key=agentd.consent.offered " "key=agentd.consent.approve " \
        "key=agentd.consent.approve.result " "key=agentd.consent.begin " \
        "key=wayagent.authority .*verb=service.restart.*status=0" \
        "key=agentd.consent.done " "key=wayagent.consent.execute "
    has audit.log "key=agentd.consent.raise val=asker_uid=$UIDN asker_pid=$ASK " "the raise names the kernel's asker"
    has audit.log "key=agentd.consent.done val=corr=$C task=$T result=0 " "the done record"
    has audit.log "key=wayagent.consent.execute val=corr=$C task=$T verb=service.restart .*status=0 done=0" "the gate's effect record"
    same "$(audit agentd.consent.begin)" 1 "claims recorded"
    same "$(audit agentd.consent.done)" 1 "completions recorded"

    # The approval has been used.  Nobody gets a second use out of it.
    _out=$("$CLI" poll "$T" "$C")
    case $_out in *"status=-4"*"consent belongs to another asker"*) ;;
        *) fail "another process collected the outcome: $_out" ;; esac
    same "$("$RAW" approve "$T")" "status=-13" "a stranger approving the finished card"
    same "$("$RAW" begin "$T" "$C")" "status=-13" "a stranger claiming the finished card"
    same "$("$RAW" done "$T" 0)" "status=-13" "a stranger finishing the card"
    say "approve restart"
    sleep 0.5
    same "$(restarts)" "restart netd" "the executor after the replays"
    same "$(audit agentd.consent.begin)" 1 "claims recorded after the replays"
}

s02() {
    start_plane; start_gate; start_session
    ask --budget 2 service.restart netd
    card_shown || return
    say ""                      # Enter
    wait_for "$RUN/prompt.out" "deny task=$T corr=$C result=0" || fail "Enter did not deny"
    wait_exit "$ASK"
    same "$rc" 3 "the requester's exit status"
    has cli.out "outcome status=-11" "the requester is told it was denied"
    has cli.out "you denied" "the outcome text"
    same "$(restarts)" "" "the executor after a denial"
    audit_order "key=agentd.consent.raise " "key=agentd.consent.deny " "key=agentd.consent.deny.result "
    same "$(audit agentd.consent.begin)" 0 "claims after a denial"
    same "$(audit agentd.consent.approve)" 0 "approvals after a denial"
    # a denied card cannot be approved afterwards, even by the prompt
    say "approve restart"
    sleep 0.4
    same "$(restarts)" "" "the executor after a late approval"
}

s03() {
    start_plane; start_gate --consent-wait-ms 1500; start_session
    ask --budget 2 service.restart netd
    card_shown || return
    wait_exit "$ASK" 10
    same "$rc" 3 "the requester's exit status"
    has cli.out "outcome status=-7" "the requester is told the card expired"
    has cli.out "approval timed out" "the outcome text"
    has audit.log "key=agentd.consent.raise .*wait_ms=1500 " "the raise carries the wait"
    same "$(audit agentd.consent.expire)" 1 "expiry records"
    wait_for "$RUN/prompt.out" "gone task=$T" || fail "the prompt kept an expired card up"
    # too late: neither the prompt nor anyone else can approve it now
    say "approve restart"
    sleep 0.4
    same "$("$RAW" approve "$T")" "status=-13" "a stranger approving the expired card"
    same "$(audit agentd.consent.approve)" 0 "approvals of the expired card"
    same "$(restarts)" "" "the executor after expiry"
}

s04() {
    start_plane; start_session
    WAY_STUB_RIGHTS=agent "$TBIN/t_raiser" claim > "$RUN/raiser.out" 2>&1 3>&- 4>&- 5>&- &
    RAISER=$!
    PIDS="$PIDS $RAISER"
    card_shown || return
    sleep 0.8
    say "approve restart"
    wait_exit "$RAISER" 40
    same "$rc" 0 "the raiser's exit status"
    has raiser.out "^state=1$" "the card was approved"
    # live, but not the requester: another process of the same user
    has raiser.out "^begin.other_process=-13$" "a claim with another process's handle"
    # a socket connected to the plane itself, passed off as a caller
    has raiser.out "^begin.forged_handle=-13$" "a claim with a forged handle"
    has raiser.out "^begin.no_handle=-13$" "a claim with no handle"
    has raiser.out "^begin.wrong_corr=-13$" "a claim under another correlation"
    has raiser.out "^done.unclaimed=-22$" "a DONE for an unclaimed approval"
    has raiser.out "^begin.ok=0$" "the rightful claim"
    # the approval is used once
    has raiser.out "^begin.replay=-114$" "the claim replayed"
    has raiser.out "^done.first=0$" "the DONE"
    has raiser.out "^done.repeat=0$" "the DONE repeated is acknowledged"
    has raiser.out "^done.different=-114$" "a different DONE"
    has raiser.out "^begin.after_done=-114$" "a claim after the DONE"
    same "$(audit agentd.consent.begin)" 1 "claims recorded"
    same "$(audit agentd.consent.done)" 1 "completions recorded"
    [ "$(audit agentd.consent.begin.refused)" -ge 5 ] || fail "the refused claims left no records"
    # without the agent right nothing is raised at all
    _out=$(WAY_STUB_RIGHTS= "$TBIN/t_raiser" raise < /dev/null)
    same "$_out" "raise=-13" "a raiser without the agent right"
    same "$(audit agentd.capability.deny.unauthorized)" 1 "the refused raiser's record"
}

s05() {
    start_plane; start_gate; start_session
    ask_held --budget 2 service.restart netd
    card_shown || return
    sleep 0.8
    say "approve restart"
    wait_for "$RUN/prompt.out" "approve task=$T corr=$C result=0" || fail "the approval was not accepted"
    # Approved and not yet collected.  Another process that learned the two
    # numbers asks for the outcome.
    _out=$("$CLI" poll "$T" "$C")
    case $_out in *"status=-4"*"consent belongs to another asker"*) ;;
        *) fail "another process collected the approval: $_out" ;; esac
    same "$("$RAW" begin "$T" "$C")" "status=-13" "a stranger claiming at the plane"
    same "$(restarts)" "" "the executor after the intruder"
    same "$(audit agentd.consent.begin)" 0 "claims after the intruder"
    # the requester itself still can
    release
    wait_exit "$ASK"
    same "$rc" 0 "the requester's exit status"
    same "$(restarts)" "restart netd" "the executor ran exactly once"
}

s06() {
    start_plane; start_gate; start_session
    ask_held --budget 2 service.restart netd
    card_shown || return
    kill "$ASK"
    wait "$ASK" 2>/dev/null
    wait_for "$RUN/audit.log" "key=agentd.consent.withdraw val=corr=$C task=$T asker_pid=$ASK" 5 ||
        fail "the card of a requester that died was not withdrawn"
    wait_for "$RUN/prompt.out" "gone task=$T" || fail "the prompt kept the card of a dead requester up"
    say "approve restart"
    sleep 0.4
    same "$("$RAW" approve "$T")" "status=-13" "a stranger approving the withdrawn card"
    same "$(audit agentd.consent.approve)" 0 "approvals of the withdrawn card"
    same "$(restarts)" "" "the executor after the requester died"
    # the gate lets go of the dead requester's card, and the user can ask again
    wait_for "$RUN/audit.log" "key=wayagent.consent.settle val=corr=$C task=$T" 12 ||
        fail "the gate did not settle the dead requester's card"
    exec 4>&-
    ask --budget 2 service.restart netd
    card_shown 2 || return
    sleep 0.8
    say "approve restart"
    wait_exit "$ASK"
    same "$rc" 0 "the second requester's exit status"
    same "$(restarts)" "restart netd" "the executor ran once, for the second request"
}

s07() {
    start_plane; start_gate; start_session
    ask_held --budget 2 service.restart netd
    card_shown || return
    # the same user asks again while the first card waits
    _out=$("$CLI" ask --budget 2 service.restart other)
    same "$?" 3 "the second requester's exit status"
    case $_out in *"status=-12"*"consent busy; try later"*) ;;
        *) fail "the second request was not refused as busy: $_out" ;; esac
    # and through another agent service, where only the plane's limit stands
    _out=$(WAY_STUB_RIGHTS=agent "$TBIN/t_raiser" raise < /dev/null)
    same "$_out" "raise=-16" "a second card for the user at the plane"
    same "$(audit agentd.consent.raise)" 1 "cards raised"
    same "$(count "$RUN/prompt.out" "prompt task=")" 1 "cards shown"
    say ""
    release
    wait_exit "$ASK"
    same "$rc" 3 "the first requester's exit status"
    has cli.out "outcome status=-11" "the first requester's outcome"
}

s08() {
    start_plane; start_gate; start_session
    ask --budget 2 service.restart netd
    card_shown || return
    # a second prompt program that nobody nominated
    mkfifo "$RUN/rogue.in"
    "$BIN/wayconsent" < "$RUN/rogue.in" > "$RUN/rogue.out" 2>&1 3>&- 4>&- 5>&- &
    ROGUE=$!
    DAEMONS="$DAEMONS $ROGUE"
    exec 5> "$RUN/rogue.in"
    wait_for "$RUN/rogue.out" "ready pid=" || fail "the second prompt did not start"
    sleep 1.2
    hasnt rogue.out "prompt task=" "the card reached a prompt that was not nominated"
    printf 'approve restart\n' >&5
    sleep 0.4
    same "$("$RAW" next 0)" "status=-13" "a stranger asking for the card"
    same "$("$RAW" approve "$T")" "status=-13" "a stranger approving"
    same "$("$RAW" reject "$T")" "status=-13" "a stranger denying"
    same "$("$RAW" cancel "$T")" "status=-13" "a stranger cancelling"
    # nor can it make itself the prompt or the session
    same "$("$RAW" nominate "$ROGUE")" "status=-13" "a nomination without the right"
    same "$("$RAW" session "$UIDN" 9)" "status=-13" "a session announced without the right"
    has audit.log "key=agentd.consent.deny.unauthorized val=verb=CONSENT_NEXT " "the refused look is recorded"
    has audit.log "key=agentd.consent.deny.unauthorized val=verb=TASK_APPROVE target=$T " "the refused approval is recorded"
    hasnt cli.out "outcome" "the card was decided by a stranger"
    same "$(restarts)" "" "the executor after the strangers"
    same "$(audit agentd.consent.approve)" 0 "approvals after the strangers"
    # the nominated prompt still decides
    say "approve restart"
    wait_exit "$ASK"
    same "$rc" 0 "the requester's exit status"
    same "$(restarts)" "restart netd" "the executor ran exactly once"
    has audit.log "key=agentd.consent.approve val=corr=$C task=$T actor_pid=" "the approval names its actor"
}

s09() {
    start_plane; start_gate; start_session
    _text="The quick brown fox jumps over the lazy dog, and then does it again, and again, until this line is long."
    printf '%s' "$_text" > "$RUN/note.txt"

    _out=$("$CLI" ask sys.uptime)
    same "$?" 0 "sys.uptime exit status"
    echo "$_out" | grep -q '^reply status=0 risk=0 ' || fail "sys.uptime was not served: $_out"
    echo "$_out" | grep -q '^output: [0-9][0-9]*$' || fail "sys.uptime gave no number: $_out"
    # no card, no question: but a record before the verb ran
    audit_order "key=wayagent.observe.skip val=decision=skip entry=direct verb=sys.uptime " \
        "key=wayagent.authority .*verb=sys.uptime .*status=0" \
        "key=verb.dispatch .*verb=sys.uptime status=0 risk=0"
    _seq=$(audit_seq "key=verb.dispatch .*verb=sys.uptime")
    echo "$_out" | grep -q "audit=$_seq " || fail "the reply does not name its audit record ($_seq): $_out"

    _out=$("$CLI" ask fs.read "$RUN/note.txt")
    case $_out in *"output: $_text"*) ;; *) fail "fs.read: $_out" ;; esac
    _out=$("$CLI" ask fs.stat "$RUN/note.txt")
    case $_out in *"output: size=${#_text} type=file"*) ;; *) fail "fs.stat: $_out" ;; esac
    _out=$("$CLI" ask fs.stat "$RUN")
    case $_out in *"type=dir"*) ;; *) fail "fs.stat of a directory: $_out" ;; esac
    _out=$("$CLI" ask fs.list "$RUN")
    echo "$_out" | grep -q 'note\.txt$' || fail "fs.list: $_out"
    echo "$_out" | grep -q 'audit\.log$' || fail "fs.list: $_out"
    _out=$("$CLI" ask proc.list)
    echo "$_out" | grep -q '^output: processes=[1-9][0-9]*$' || fail "proc.list: $_out"
    _out=$("$CLI" ask sys.meminfo)
    echo "$_out" | grep -q '^output: total=[1-9][0-9]* free=[0-9]* available=[0-9]*$' || fail "sys.meminfo: $_out"

    # what an OBSERVE verb will not do
    _out=$("$CLI" ask fs.read note.txt)
    case $_out in *"status=-1 "*) ;; *) fail "fs.read of a relative path: $_out" ;; esac
    _out=$("$CLI" ask fs.read "$RUN/prompt.in")
    case $_out in *"status=-6 "*"not a file or a directory"*) ;; *) fail "fs.read of a FIFO: $_out" ;; esac
    _out=$("$CLI" ask fs.read "$RUN/missing")
    case $_out in *"status=-6 "*) ;; *) fail "fs.read of nothing: $_out" ;; esac
    _out=$("$CLI" ask fs.list "$RUN/note.txt")
    case $_out in *"status=-6 "*"not a directory"*) ;; *) fail "fs.list of a file: $_out" ;; esac

    same "$(audit wayagent.observe.skip)" 11 "one record for each OBSERVE verb"
    same "$(audit agentd.consent.raise)" 0 "cards raised for OBSERVE verbs"
    hasnt prompt.out "prompt task=" "an OBSERVE verb put a card on the prompt"
    same "$(restarts)" "" "the executor"
}

verb() { # verb WANT-STATUS WANT-TEXT ARGS...: one request, judged
    _want=$1; _text=$2; shift 2
    _out=$("$CLI" ask "$@")
    case $_out in *"status=$_want "*"$_text"*) ;;
        *) fail "ask $*: want status=$_want '$_text', got: $_out" ;; esac
}

s10() {
    start_plane; start_gate
    verb -2 "verb not registered" no.such.verb
    verb -3 "verb not opted into effective-agent authority" --budget 3 fs.write /tmp/x:y
    verb -3 "verb not opted into effective-agent authority" --budget 3 proc.kill 1
    verb -1 "a service name is at most 20" --budget 2 service.restart "../etc"
    verb -1 "a service name is at most 20" --budget 2 service.restart "netd; rm"
    verb -1 "a service name is at most 20" --budget 2 service.restart ""
    # the caller's budget must cover the verb, and is never an approval
    verb -5 "risk-budget below verb threshold" service.restart netd
    verb -5 "risk-budget below verb threshold" --budget 1 service.restart netd
    # every check passed, and still nothing runs without someone to ask
    verb -13 "log in at the display to approve" --budget 3 service.restart netd
    same "$(audit agentd.consent.raise)" 0 "cards raised"

    # the owner's setup answer comes before every other check of a verb
    printf 'ai=disabled\nagents=disabled\n' > "$RUN/setup"
    verb -14 "agents=disabled" sys.uptime
    verb -14 "agents=disabled" fs.stat "$RUN"
    verb -14 "agents=disabled" --budget 2 service.restart netd
    verb -14 "agents=disabled" --budget 3 fs.write /tmp/x:y
    printf 'agents=disabledX\n# agents=disabled\n' > "$RUN/setup"
    verb 0 "" sys.uptime
    stop_gate

    # the agent's own rights: before the budget
    GATE_RIGHTS=agent
    start_gate
    verb -3 "missing effective-agent capability" fs.stat "$RUN"
    verb -3 "missing effective-agent capability" service.restart netd
    verb 0 "" sys.uptime
    stop_gate
    # an agent service without the agent right cannot raise a card
    GATE_RIGHTS=fs
    start_gate
    verb -8 "action cannot be shown for approval" --budget 2 service.restart netd
    same "$(audit agentd.capability.deny.unauthorized)" 1 "the refused raise is recorded"
    stop_gate

    # policy: after the budget, before consent
    unset GATE_RIGHTS
    POLICY_DENY=sys.observe,fs.mutate
    POLICY_APPROVE=fs.observe
    start_gate
    verb -4 "policy denied verb" sys.uptime
    verb -5 "policy requires approval" fs.stat "$RUN"
    verb 0 "processes=" proc.list
    verb -5 "risk-budget below verb threshold" service.restart netd
    verb -4 "policy denied verb" --budget 2 service.restart netd
    has audit.log "key=wayagent.policy.deny val=provenance=BUILTIN verb=sys.uptime" "the policy refusal is recorded"
    has audit.log "key=wayagent.policy.needs_approval val=provenance=BUILTIN verb=fs.stat" "the policy answer is recorded"
    same "$(audit agentd.consent.raise)" 0 "cards raised"
    same "$(restarts)" "" "the executor"
    # every refusal above left an authority record with its status
    has audit.log "key=verb.dispatch .*verb=no.such.verb status=-2 " "dispatch record: unknown verb"
    has audit.log "key=wayagent.authority .*verb=fs.write .*status=-3" "authority record: a verb not carried"
    has audit.log "key=wayagent.authority .*verb=service.restart .*status=-5" "authority record: budget"
    has audit.log "key=wayagent.authority .*verb=sys.uptime .*status=-14" "authority record: setup"
    has audit.log "key=wayagent.authority .*verb=fs.stat .*caps=80 required=40 .*status=-3" "authority record: rights"
    has audit.log "key=wayagent.authority .*verb=sys.uptime .*status=-4" "authority record: policy"
}

s11() {
    start_plane; start_gate; start_session
    ask --budget 2 service.restart failme
    card_shown || return
    sleep 0.8
    say "approve restart"
    wait_exit "$ASK"
    same "$rc" 3 "the requester's exit status"
    has cli.out "outcome status=-6" "the requester is told the action failed"
    has cli.out "service.restart failed: service manager refused" "the outcome text"
    same "$(restarts)" "refused failme" "the executor was asked exactly once"
    has audit.log "key=agentd.consent.done val=corr=$C task=$T result=-6 " "the failure is the card's recorded end"
    has audit.log "key=wayagent.consent.execute val=corr=$C task=$T verb=service.restart .*status=-6 done=0" "the gate's effect record"
}

s12() {
    start_plane; start_gate; start_session
    ask --budget 2 service.restart netd
    card_shown || return
    # the session ends under the waiting card
    kill "$SESSION"
    wait_exit "$ASK"
    same "$rc" 3 "the requester's exit status"
    has cli.out "outcome status=-13" "the requester is told the approval was withdrawn"
    has cli.out "approval withdrawn" "the outcome text"
    same "$(audit agentd.consent.withdraw)" 1 "withdrawals recorded"
    same "$(restarts)" "" "the executor"
    # and with no session nothing new can be asked
    verb -13 "log in at the display to approve" --budget 2 service.restart netd
}

s13() {
    start_plane; start_gate; start_session
    ask --budget 2 service.restart netd
    card_shown || return
    # the plane goes away under the waiting card, and another takes its place
    # that knows nothing of the card, the session or the prompt
    kill "$PLANE"
    wait "$PLANE" 2>/dev/null
    same "$?" 0 "the first plane's exit status"
    DAEMONS=$(echo " $DAEMONS " | sed "s/ $PLANE / /")
    start_plane
    wait_exit "$ASK"
    same "$rc" 3 "the requester's exit status"
    has cli.out "outcome status=-13" "the requester is told consent is unavailable"
    has cli.out "consent service unavailable; nothing done" "the outcome text"
    say "approve restart"
    sleep 0.4
    same "$("$RAW" approve "$T")" "status=-13" "approving a card the new plane never raised"
    same "$(restarts)" "" "the executor"
    verb -13 "log in at the display to approve" --budget 2 service.restart netd
}

# The prompt runs only once it is nominated. The plane is held stopped while
# the session starts, so a prompt started before its nomination asks first
# and is refused (one agentd.consent.deny.unauthorized per session start).
s14() {
    start_plane
    kill -STOP "$PLANE"
    mkfifo "$RUN/prompt.in"
    WAY_STUB_RIGHTS=session,nominate "$BIN/way-session" --uid "$UIDN" -- \
        "$BIN/wayconsent" < "$RUN/prompt.in" > "$RUN/prompt.out" 2>&1 3>&- 4>&- 5>&- &
    SESSION=$!
    DAEMONS="$DAEMONS $SESSION"
    exec 3> "$RUN/prompt.in"
    sleep 0.5
    kill -CONT "$PLANE"
    wait_for "$RUN/prompt.out" "session uid=$UIDN" || fail "the session did not come up"
    wait_for "$RUN/prompt.out" "ready pid=" || fail "the prompt did not start"
    sleep 0.6
    same "$(audit agentd.consent.nominate)" 1 "nominations"
    same "$(audit agentd.consent.deny.unauthorized)" 0 "refusals of the prompt at the session's start"
}

scenario s01 "restart: asked, card raised, approved, claimed, executed once, done"
scenario s02 "denial: Enter denies and nothing runs"
scenario s03 "expiry: an unanswered card expires and cannot be approved late"
scenario s04 "the claim at the plane: wrong claimers refused, a replay refused"
scenario s05 "an approval collected by another process than the requester is refused"
scenario s06 "the requester disappears: the card is withdrawn"
scenario s07 "a second card for the same user is refused while one waits"
scenario s08 "a prompt that is not the nominated one is refused"
scenario s09 "OBSERVE verbs need no card and are audited"
scenario s10 "the gate's order of checks"
scenario s11 "an approved action that fails is a recorded failure"
scenario s12 "the session ends: the waiting card is withdrawn"
scenario s13 "the consent plane is replaced: the requester is told, nothing runs"
scenario s14 "the prompt is started only after its nomination: no refusal at a session's start"

printf '  scenarios: %d passed, %d failed\n' "$passed" "$failed"
[ "$failed" = 0 ]
