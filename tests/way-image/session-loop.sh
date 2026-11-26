#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the image's consent session loop, image/guest/session.
#
#   sh tests/way-image/session-loop.sh [SESSION-SCRIPT]
#
# The loop runs as an ordinary user against stand-in loginctl, systemctl,
# getent, id, sleep and way-launch on PATH, in a private directory under
# local/tmp/way-image/. Each scenario is a list of seat states, one per pass of
# the loop; the stand-in sleep moves to the next state and stops the loop after
# the last. A state can also change in the middle of a pass: when the loop asks
# systemctl whether a named kiosk is active, the stand-in first applies the
# hand-back (desktop or greeter active, kiosk stopped), exactly as a prompt's
# `session-control leave` can complete between the loop's two reads.
#
# Nothing is installed and no service of this machine is asked anything.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
script=${1:-$WL/image/guest/session}
base=${WL_SESSION_LOOP_SCRATCH:-$WL/local/tmp/way-image}/session-loop-$$
mkdir -p "$base"
export TMPDIR=$base
REAL_SLEEP=$(command -v sleep)
export REAL_SLEEP
failures=0
pids=

say() { printf 'session-loop: %s\n' "$*"; }
fail() { say "FAIL $*"; failures=$((failures + 1)); }

stubs() { # stubs DIR
    mkdir -p "$1/bin"
    cat > "$1/bin/loginctl" <<'EOF'
#!/bin/sh
# Fields of $S/now/sessions: id uid seat active
S=${0%/bin/*}
case "$1" in
list-sessions)
    while read -r id uid seat active; do
        printf '%s %s u%s %s -\n' "$id" "$uid" "$uid" "$seat"
    done < "$S/now/sessions" ;;
show-session)
    id=$2 prop=$4
    while read -r sid uid seat active; do
        [ "$sid" = "$id" ] || continue
        case "$prop" in
        Active) echo "$active" ;; User) echo "$uid" ;; Seat) echo "$seat" ;;
        esac
        exit 0
    done < "$S/now/sessions"
    exit 1 ;;
*) exit 1 ;;
esac
EOF
    cat > "$1/bin/systemctl" <<'EOF'
#!/bin/sh
S=${0%/bin/*}
[ "$1" = is-active ] || { echo "systemctl $*" >> "$S/log"; exit 0; }
[ "$2" = --quiet ] && shift
unit=$2
if [ -f "$S/now/flip" ] && [ "$(cat "$S/now/flip")" = "$unit" ]; then
    # The hand-back completes between the loop's reads.
    mv "$S/now/after-sessions" "$S/now/sessions"
    mv "$S/now/after-units" "$S/now/units"
    rm "$S/now/flip"
    echo "flip at $unit" >> "$S/log"
fi
grep -qx "$unit active" "$S/now/units"
EOF
    cat > "$1/bin/getent" <<'EOF'
#!/bin/sh
[ "$1" = passwd ] || exit 2
case "$2" in 1000|1001) printf 'u%s:x:%s:%s::/nonexistent:/bin/sh\n' "$2" "$2" "$2" ;; *) exit 2 ;; esac
EOF
    cat > "$1/bin/id" <<'EOF'
#!/bin/sh
[ "$1" = -nG ] || exit 2
printf '%s way-prompt-desktop\n' "$2"
EOF
    cat > "$1/bin/sleep" <<'EOF'
#!/bin/sh
# One loop pass ended: load the next seat state, or stop the loop.
S=${0%/bin/*}
n=$(($(cat "$S/pass") + 1))
echo "$n" > "$S/pass"
if [ -d "$S/p$n" ]; then
    rm -rf "$S/now"
    cp -R "$S/p$n" "$S/now"
    exit 0
fi
echo end >> "$S/log"
kill -KILL "$PPID"
EOF
    cat > "$1/bin/way-launch" <<'EOF'
#!/bin/sh
S=${0%/bin/*}
case "$1" in
session)
    shift
    echo "session $*" >> "$S/log"
    echo $$ >> "$S/children"
    exec "$REAL_SLEEP" 120 ;;
ordinary)
    shift
    echo "ordinary $*" >> "$S/log" ;;
*) exit 2 ;;
esac
EOF
    chmod 755 "$1/bin/"*
}

# The loop as installed, with its paths moved into the test directory.
loop_copy() { # loop_copy DIR
    sed -e 's|^\[ -c /dev/way-consent \] && \[ -f /etc/way/image-version \] \|\| exit 2$|:|' \
        -e "s|/usr/lib/way-w1/way-launch|$1/bin/way-launch|g" \
        -e "s|/etc/way-prompt/desktop|$1/desktop|g" "$script" > "$1/session"
    if grep -q -e /dev/way-consent -e /usr/lib/way-w1/way-launch -e /etc/way-prompt "$1/session"; then
        say "FAIL the loop could not be relocated: $script"; exit 1
    fi
}

state() { # state DIR PASS SESSIONS UNITS [FLIP-UNIT AFTER-SESSIONS AFTER-UNITS]
    d=$1/p$2
    mkdir -p "$d"
    printf '%s\n' "$3" | tr ';' '\n' > "$d/sessions"
    printf '%s\n' "$4" | tr ';' '\n' > "$d/units"
    if [ $# -ge 7 ]; then
        printf '%s\n' "$5" > "$d/flip"
        printf '%s\n' "$6" | tr ';' '\n' > "$d/after-sessions"
        printf '%s\n' "$7" | tr ';' '\n' > "$d/after-units"
    fi
}

run_loop() { # run_loop DIR
    echo 1 > "$1/pass"
    cp -R "$1/p1" "$1/now"
    : > "$1/log"
    : > "$1/children"
    status=0
    PATH="$1/bin:$PATH" timeout 30 sh "$1/session" > "$1/out" 2>&1 || status=$?
    # 137: the stand-in sleep stopped the loop after its last state.
    _run_name=$(basename -- "$1" && echo .)
    _run_name=${_run_name%?}; _run_name=${_run_name%?}
    [ "$status" = 137 ] || fail "$_run_name: loop exited $status: $(cat "$1/out")"
    grep -qx end "$1/log" || fail "$_run_name: the scenario did not reach its end"
}

count() { grep -c -- "$2" "$1/log" || :; }
alive() { kill -0 "$1" 2>/dev/null; }
first_child() { sed -n 1p "$1/children"; }

check() { # check DIR SESSIONS LEAVES FIRST-ALIVE(yes|no) [LAST-UID]
    name=$(basename -- "$1" && echo .)
    name=${name%?}; name=${name%?}
    s=$(count "$1" '^session ')
    l=$(count "$1" '^ordinary .*session-control leave$')
    [ "$s" = "$2" ] || fail "$name: $s sessions started, expected $2"
    [ "$l" = "$3" ] || fail "$name: $l teardowns (leave), expected $3"
    c=$(first_child "$1")
    if [ -z "$c" ]; then
        fail "$name: no session was started"
    elif alive "$c"; then
        [ "$4" = yes ] || fail "$name: the first user's session was kept after the user left"
    else
        [ "$4" = no ] || fail "$name: the first user's session was torn down"
    fi
    if [ $# -ge 5 ]; then
        grep '^session ' "$1/log" | tail -1 | grep -q -- "--uid $5 " ||
            fail "$name: the last session is not for uid $5"
    fi
    pids="$pids $(cat "$1/children")"
    if [ "$failures" = "$before" ]; then say "PASS $name"; fi
}

A='2 1000 seat0'
B='4 1001 seat0'
K='c5 61200 seat0'
SAK='c7 61200 seat0'
G='c1 120 seat0'
NONE='way-prompt-kiosk.service inactive;way-sak-kiosk.service inactive'
CARD='way-prompt-kiosk.service active;way-sak-kiosk.service inactive'
ATTN='way-prompt-kiosk.service inactive;way-sak-kiosk.service active'

scenario() { # scenario NAME: a fresh directory with the stubs and the loop
    dir=$base/$1
    stubs "$dir"
    loop_copy "$dir"
    before=$failures
}

# 1. The race of run22: the pass reads the kiosk's seat (no local user), then
#    the approved card's leave hands the seat back and stops the kiosk before
#    the pass asks systemctl. The session must survive.
scenario card-handback-race
state "$dir" 1 "$A yes" "$NONE"
state "$dir" 2 "$A no;$K yes" "$CARD"
state "$dir" 3 "$A no;$K yes" "$CARD" way-prompt-kiosk.service "$A yes" "$NONE"
state "$dir" 4 "$A yes" "$NONE"
state "$dir" 5 "$A yes" "$NONE"
run_loop "$dir"; check "$dir" 1 0 yes

# 2. The same for the attention screen (Ctrl+Alt+F10) returning to the desktop.
scenario attention-handback-race
state "$dir" 1 "$A yes" "$NONE"
state "$dir" 2 "$A no;$SAK yes" "$ATTN"
state "$dir" 3 "$A no;$SAK yes" "$ATTN" way-sak-kiosk.service "$A yes" "$NONE"
state "$dir" 4 "$A yes" "$NONE"
run_loop "$dir"; check "$dir" 1 0 yes

# 3. The kiosk stops but the seat goes to the greeter: the user left. The
#    re-read must not keep the session.
scenario card-handback-to-greeter
state "$dir" 1 "$A yes" "$NONE"
state "$dir" 2 "$A no;$K yes" "$CARD"
state "$dir" 3 "$A no;$K yes" "$CARD" way-prompt-kiosk.service "$A no;$G yes" "$NONE"
state "$dir" 4 "$A no;$G yes" "$NONE"
run_loop "$dir"; check "$dir" 1 1 no

# 4. Attention screen, then the greeter (the user switched away from it).
scenario attention-to-greeter
state "$dir" 1 "$A yes" "$NONE"
state "$dir" 2 "$A no;$SAK yes" "$ATTN"
state "$dir" 3 "$A no;$SAK yes" "$ATTN" way-sak-kiosk.service "$A no;$G yes" "$NONE"
state "$dir" 4 "$A no;$G yes" "$NONE"
run_loop "$dir"; check "$dir" 1 1 no

# 5. Two users: Switch User to the greeter, the second user logs in.
scenario two-users-via-greeter
state "$dir" 1 "$A yes" "$NONE"
state "$dir" 2 "$A no;$G yes" "$NONE"
state "$dir" 3 "$A no;$G no;$B yes" "$NONE"
state "$dir" 4 "$A no;$B yes" "$NONE"
run_loop "$dir"; check "$dir" 2 1 no 1001

# 6. Two users: the seat goes straight to the second user's live desktop.
scenario two-users-direct
state "$dir" 1 "$A yes;$B no" "$NONE"
state "$dir" 2 "$A no;$B yes" "$NONE"
state "$dir" 3 "$A no;$B yes" "$NONE"
run_loop "$dir"; check "$dir" 2 1 no 1001

# 7. A card shown and answered with no race: the kiosk holds the nominee.
scenario card-held
state "$dir" 1 "$A yes" "$NONE"
state "$dir" 2 "$A no;$K yes" "$CARD"
state "$dir" 3 "$A no;$K yes" "$CARD"
state "$dir" 4 "$A yes" "$NONE"
run_loop "$dir"; check "$dir" 1 0 yes

for pid in $pids; do
    if alive "$pid"; then kill "$pid" 2>/dev/null || :; fi
done
if [ "$failures" = 0 ]; then
    say "PASS ($script)"
    rm -rf "$base"
else
    say "FAILED: $failures check(s); evidence in $base"
    exit 1
fi
