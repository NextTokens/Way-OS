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
# egress_start <run folder> <list> <seconds>
#   Makes <run folder>/egress (mode 0700; it must not exist), builds the connector there, and
#   starts the relay on <run folder>/egress/sock for the list of tools/egress-sources named
#   <list> (a base's name), its record <run folder>/egress.log, its duration bound <seconds>.
#   The relay watches a pipe whose writing end this shell holds open on descriptor 8 (and
#   every program it starts after, the emulator among them): when the last of them ends, so
#   does the relay. Returns once the relay listens; fails, with the reason on stderr, when the
#   run folder's path holds a character the emulator's option cannot carry, when the socket's
#   path is too long, when the connector does not build or the relay does not start.
#   Sets EGRESS_SOCK, EGRESS_CONNECT, EGRESS_RECORD, EGRESS_LIST, EGRESS_PID (the time limit's
#   process, this shell's child) and EGRESS_RELAY_PID (the relay's own, from its record).
# egress_socket
#   Prints the socket's path.
# egress_netdev
#   Prints the emulator's network option for the guest (-netdev <it> -device
#   virtio-net-pci,netdev=net0): restricted, without IPv6, and the forwarded address
#   10.0.2.100:3128 alone, each of its connections given to the connector.
# egress_seal
#   Seals the relay (SIGUSR1 to its process number): every tunnel open is closed, every new
#   connection refused and recorded, which fails the run.
# egress_stop
#   Stops the relay (SIGTERM to its process number), waits for it and closes descriptor 8;
#   its socket is gone after. Safe to call twice. Returns the relay's exit status.
# egress_judge <name> [--may-be-quiet]
#   Judges the record against the list's own pairs (tools/check-egress.py; its verdict line
#   on standard output). Fails when the run does not pass.
EGRESS_TOOLS=$WL/tools
EGRESS_PID=""
EGRESS_RELAY_PID=""

egress_fail() { echo "egress: $*" >&2; return 1; }

egress_start() {
    [ $# -eq 3 ] || { egress_fail "usage: egress_start <run folder> <list> <seconds>"; return 1; }
    case $1 in /*) ;; *) egress_fail "the run folder $1 is not an absolute path"; return 1 ;; esac
    case $1 in *[!A-Za-z0-9/_.-]*) egress_fail "the run folder's path holds a character the emulator's option cannot carry: $1"; return 1 ;; esac
    case $2 in ""|*[!a-z0-9-]*) egress_fail "the list is one word of letters, digits and -, not $2"; return 1 ;; esac
    case $3 in ""|*[!0-9]*) egress_fail "the seconds are a whole number, not $3"; return 1 ;; esac
    [ -z "$EGRESS_PID" ] || { egress_fail "a relay of this shell runs already"; return 1; }
    [ -d "$1" ] || { egress_fail "no run folder at $1"; return 1; }
    EGRESS_DIR=$1/egress
    EGRESS_SOCK=$EGRESS_DIR/sock
    EGRESS_CONNECT=$EGRESS_DIR/connect
    EGRESS_RECORD=$1/egress.log
    EGRESS_LIST=$2
    [ "$(printf '%s' "$EGRESS_SOCK" | wc -c)" -le 107 ] ||
        { egress_fail "the socket path $EGRESS_SOCK is longer than the 107 bytes a socket address holds"; return 1; }
    mkdir -m 700 "$EGRESS_DIR" || { egress_fail "cannot make $EGRESS_DIR (it must not exist)"; return 1; }
    prlimit --core=1:1 timeout 120 cc -O2 -Wall -Wextra -Werror -o "$EGRESS_CONNECT" "$EGRESS_TOOLS/egress-connect.c" ||
        { egress_fail "tools/egress-connect.c did not build"; return 1; }
    mkfifo -m 600 "$EGRESS_DIR/watch" || { egress_fail "cannot make the watched pipe"; return 1; }
    # Opened for reading and writing, so that neither side waits for the other; the relay
    # itself does not hold it (8>&-): its end comes when this shell and its children are gone.
    exec 8<> "$EGRESS_DIR/watch"
    # The relay's own bound ends it at <seconds>; the outer limit is for a relay that hangs.
    prlimit --core=1:1 timeout -k 10 "$(($3 + 60))" python3 -I "$EGRESS_TOOLS/egress-relay.py" \
        --socket "$EGRESS_SOCK" --record "$EGRESS_RECORD" --list "$EGRESS_LIST" --max-duration "$3" \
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
    [ -n "$EGRESS_RELAY_PID" ] || { egress_fail "no relay runs"; return 1; }
    kill -USR1 "$EGRESS_RELAY_PID"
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
    egress_status=0
    wait "$EGRESS_PID" || egress_status=$?
    exec 8>&-
    EGRESS_PID=""
    EGRESS_RELAY_PID=""
    return "$egress_status"
}

egress_judge() {
    [ $# -ge 1 ] || { egress_fail "usage: egress_judge <name> [--may-be-quiet]"; return 1; }
    egress_name=$1
    shift
    egress_expect=$(prlimit --core=1:1 timeout 30 python3 -I "$EGRESS_TOOLS/egress-relay.py" --print-list "$EGRESS_LIST" |
        while read -r egress_host egress_port; do printf -- '--expect %s:%s\n' "$egress_host" "$egress_port"; done)
    [ -n "$egress_expect" ] || { egress_fail "the list $EGRESS_LIST has no pairs"; return 1; }
    # shellcheck disable=SC2086  # each word is one --expect or one pair
    prlimit --core=1:1 timeout 60 python3 -I "$EGRESS_TOOLS/check-egress.py" --name "$egress_name" $egress_expect "$@" "$EGRESS_RECORD"
}
