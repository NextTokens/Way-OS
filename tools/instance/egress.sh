# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by a runner that gives a guest the network, once WL is the repository root:
#     . "$WL/tools/instance/egress.sh"
#
# The guest is to reach nothing but the egress relay (tools/egress-relay.py): the emulator's
# user network in its restricted mode, with one forwarded address whose every connection the
# connector (tools/egress-connect.c) joins to the relay's socket. These functions start the
# relay for one run, name what the emulator needs, stop the relay and judge its record
# (tools/check-egress.py). They are called in the runner's own shell (not in a command
# substitution or a pipeline), so that the relay is this shell's child.
#
# A run is bound to its base's list: egress_start and egress_judge take the base's word, as the
# runner has it from its own selection (tools/instance/base.sh: INSTANCE_DIST), never a list or a
# path; the list is the one of tools/egress-sources named after that base, and a word that is
# not a base's is refused.
#
# egress_start <run folder> <base> <seconds>
#   Makes <run folder>/egress (mode 0700; it must not exist), builds the connector there, and
#   starts the relay on <run folder>/egress/sock for the base's list, its record
#   <run folder>/egress.log, its duration bound <seconds>.
#   The relay watches a pipe whose writing end this shell holds open on descriptor 8 (and
#   every program it starts after, the emulator among them): when the last of them ends, so
#   does the relay. Returns once the relay listens; fails, with the reason on stderr, when the
#   run folder's path holds a character the emulator's option cannot carry, when the connector
#   does not build or the relay does not start. The run folder may lie at any depth: the relay
#   and the connector enter the socket's verified folder (fchdir to its descriptor) and bind or
#   connect by the relative name sock, so its path is not held to the 107 bytes of an address.
#   Sets EGRESS_SOCK, EGRESS_CONNECT, EGRESS_RECORD, EGRESS_PID (the time limit's process, this
#   shell's child) and EGRESS_RELAY_PID (the relay's own, from its record).
# egress_socket
#   Prints the socket's path.
# egress_netdev
#   Prints the emulator's network option for the guest (-netdev <it> -device
#   virtio-net-pci,netdev=net0): restricted, without IPv6, and the forwarded address
#   10.0.2.100:3128 alone, each of its connections given to the connector.
# egress_seal [<seconds>]
#   Seals the relay (SIGUSR1 to its process number) and waits, up to <seconds> (default 10), for
#   its acknowledgement: the record's seal line, which the relay writes only after every tunnel
#   that was open has been closed and has ended (no connection is admitted from the signal on).
#   Returns 0 only on that acknowledgement (closed-all); a caller starts what must run offline
#   only then. A connection after the seal is refused and recorded, which fails the run.
# egress_stop
#   Stops the relay (SIGTERM to its process number), waits for it and closes descriptor 8;
#   its socket is gone after. Safe to call twice. Returns the relay's exit status, and keeps it
#   (EGRESS_STATUS) for egress_judge.
# egress_tripped
#   For the runner to poll while the guest runs: true (status 0) as soon as the relay has recorded
#   a limit (a bound, the total bound, the connectors' overflow), has ended for any reason (its
#   end line, its process gone, its socket gone) while the run goes on, or a connector has left
#   the overflow mark. WHEN IT TRIPS, THE RUNNER ENDS THE GUEST AT ONCE: that, and only that,
#   bounds how many connectors a guest can make the emulator start (one per connection it opens,
#   before any code of this project runs). After egress_stop it trips on the mark or a limit line.
# egress_judge <name> <base> [--may-be-quiet]
#   After egress_stop: judges the record against the base's own pairs (tools/check-egress.py; its
#   verdict line on standard output). Fails when the run does not pass, and when the relay was
#   not stopped or did not exit with status 0 (a record it could not write out, say), whatever
#   the record says: that status is part of the one verdict line (--relay-status), which then
#   says FAIL. --may-be-quiet (a run that may open no tunnel) is the caller's named
#   argument, the only one taken.
EGRESS_TOOLS=$WL/tools
EGRESS_PID=""
EGRESS_RELAY_PID=""
EGRESS_STATUS=""
EGRESS_SOCK=""
EGRESS_RECORD=""

egress_fail() { echo "egress: $*" >&2; return 1; }

# egress_list <base>: the base's list, by its name; refuses a word that names no base.
egress_list() {
    case $1 in
    debian) printf '%s\n' "$1" ;;
    *) egress_fail "$1 is not the name of a base (tools/instance/base.sh)"; return 1 ;;
    esac
}

egress_start() {
    [ $# -eq 3 ] || { egress_fail "usage: egress_start <run folder> <base> <seconds>"; return 1; }
    case $1 in /*) ;; *) egress_fail "the run folder $1 is not an absolute path"; return 1 ;; esac
    case $1 in *[!A-Za-z0-9/_.-]*) egress_fail "the run folder's path holds a character the emulator's option cannot carry: $1"; return 1 ;; esac
    egress_list=$(egress_list "$2") || return 1
    case $3 in ""|*[!0-9]*) egress_fail "the seconds are a whole number, not $3"; return 1 ;; esac
    [ -z "$EGRESS_PID" ] || { egress_fail "a relay of this shell runs already"; return 1; }
    [ -d "$1" ] || { egress_fail "no run folder at $1"; return 1; }
    EGRESS_DIR=$1/egress
    EGRESS_SOCK=$EGRESS_DIR/sock
    EGRESS_CONNECT=$EGRESS_DIR/connect
    EGRESS_RECORD=$1/egress.log
    EGRESS_STATUS=""
    mkdir -m 700 "$EGRESS_DIR" || { egress_fail "cannot make $EGRESS_DIR (it must not exist)"; return 1; }
    # The selected tool root's compiler (tools/toolroot-bin), whatever the runner's PATH holds.
    prlimit --core=1:1 timeout 120 "$EGRESS_TOOLS/toolroot-bin/cc" -O2 -Wall -Wextra -Werror -o "$EGRESS_CONNECT" "$EGRESS_TOOLS/egress-connect.c" ||
        { egress_fail "tools/egress-connect.c did not build"; return 1; }
    mkfifo -m 600 "$EGRESS_DIR/watch" || { egress_fail "cannot make the watched pipe"; return 1; }
    # Opened for reading and writing, so that neither side waits for the other; the relay
    # itself does not hold it (8>&-): its end comes when this shell and its children are gone.
    exec 8<> "$EGRESS_DIR/watch"
    # The relay's own bound ends it at <seconds>; the outer limit is for a relay that hangs.
    prlimit --core=1:1 timeout -k 10 "$(($3 + 60))" python3 -I "$EGRESS_TOOLS/egress-relay.py" \
        --socket "$EGRESS_SOCK" --record "$EGRESS_RECORD" --list "$egress_list" --max-duration "$3" \
        --watch-fd 0 < "$EGRESS_DIR/watch" > "$EGRESS_DIR/relay.out" 2>&1 8>&- &
    EGRESS_PID=$!
    egress_wait=0
    until grep -q '^egress-relay: listening' "$EGRESS_DIR/relay.out" 2>/dev/null; do
        if ! kill -0 "$EGRESS_PID" 2>/dev/null || [ "$egress_wait" -ge 100 ]; then
            sed 's/^/egress: /' "$EGRESS_DIR/relay.out" >&2
            egress_stop
            egress_fail "the relay did not start"
            return 1
        fi
        sleep 0.1
        egress_wait=$((egress_wait + 1))
    done
    EGRESS_RELAY_PID=$(sed -n '1s/.*"pid":\([0-9][0-9]*\)}$/\1/p' "$EGRESS_RECORD")
    [ -n "$EGRESS_RELAY_PID" ] || { egress_stop; egress_fail "the relay's record names no process"; return 1; }
}

egress_socket() { printf '%s\n' "$EGRESS_SOCK"; }

egress_netdev() {
    printf 'user,id=net0,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:3128-cmd:%s %s\n' "$EGRESS_CONNECT" "$EGRESS_SOCK"
}

egress_seal() {
    egress_seconds=${1:-10}
    case $egress_seconds in ""|*[!0-9]*) egress_fail "the seconds are a whole number, not $egress_seconds"; return 1 ;; esac
    [ -n "$EGRESS_RELAY_PID" ] || { egress_fail "no relay runs"; return 1; }
    kill -USR1 "$EGRESS_RELAY_PID" || { egress_fail "the relay could not be signalled"; return 1; }
    egress_wait=0
    while [ "$egress_wait" -lt $((egress_seconds * 10)) ]; do
        # One read of the seal's line, judged as read (two reads could see it appear in between).
        egress_line=$(grep -m 1 '"kind":"seal",' "$EGRESS_RECORD" 2>/dev/null) || egress_line=""
        case $egress_line in
        "") ;;
        *'"kind":"seal","host":"-","port":0,"up":0,"down":0,"reason":"closed-all",'*) return 0 ;;
        *) egress_fail "the seal did not close every tunnel"; return 1 ;;
        esac
        sleep 0.1
        egress_wait=$((egress_wait + 1))
    done
    egress_fail "the relay did not acknowledge the seal within ${egress_seconds}s"
    return 1
}

egress_stop() {
    if [ -z "$EGRESS_PID" ]; then
        exec 8>&-
        return 0
    fi
    # The relay itself, by its number (its time limit's process, this shell's child, has not
    # been waited for, so the relay under it is still the one started): the time limit takes a
    # signal it is given for its own expiry, and would report that.
    if [ -n "$EGRESS_RELAY_PID" ]; then
        kill -TERM "$EGRESS_RELAY_PID" 2>/dev/null || true
    else
        kill -TERM "$EGRESS_PID" 2>/dev/null || true
    fi
    EGRESS_STATUS=0
    wait "$EGRESS_PID" || EGRESS_STATUS=$?
    exec 8>&-
    EGRESS_PID=""
    EGRESS_RELAY_PID=""
    return "$EGRESS_STATUS"
}

egress_judge() {
    case $# in
    2) egress_quiet="" ;;
    3) [ "$3" = --may-be-quiet ] || { egress_fail "egress_judge takes --may-be-quiet and nothing else, not $3"; return 1; }
       egress_quiet=$3 ;;
    *) egress_fail "usage: egress_judge <name> <base> [--may-be-quiet]"; return 1 ;;
    esac
    egress_name=$1
    egress_list=$(egress_list "$2") || return 1
    egress_expect=$(prlimit --core=1:1 timeout 30 python3 -I "$EGRESS_TOOLS/egress-relay.py" --print-list "$egress_list" |
        while read -r egress_host egress_port; do printf -- '--expect %s:%s\n' "$egress_host" "$egress_port"; done)
    [ -n "$egress_expect" ] || { egress_fail "the list of the base $2 has no pairs"; return 1; }
    # The relay's exit status (none: not stopped) is folded into the one verdict line by the judge.
    # shellcheck disable=SC2086  # each word is one --expect or one pair; the switch is one word or none
    prlimit --core=1:1 timeout 60 python3 -I "$EGRESS_TOOLS/check-egress.py" --name "$egress_name" $egress_expect $egress_quiet \
        --relay-status "${EGRESS_STATUS:-none}" "$EGRESS_RECORD"
}

egress_tripped() {
    # Cheap, and reads nothing a guest wrote: a file's existence, a process, the relay's own
    # fixed words in its record (its fields hold no quote a guest could give).
    [ -n "$EGRESS_SOCK" ] || return 1
    [ ! -e "${EGRESS_SOCK%/*}/overflow" ] || return 0
    grep -q '"kind":"limit",' "$EGRESS_RECORD" 2>/dev/null && return 0
    if [ -n "$EGRESS_PID" ]; then
        grep -q '"kind":"end",' "$EGRESS_RECORD" 2>/dev/null && return 0
        { [ -n "$EGRESS_RELAY_PID" ] && kill -0 "$EGRESS_RELAY_PID" 2>/dev/null; } || return 0
        [ -S "$EGRESS_SOCK" ] || return 0
    fi
    return 1
}
