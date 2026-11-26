#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The interface headers are enough, on the host: a client that is not part of waylinux
# (client/, Apache-2.0), built from the four Apache-2.0 interface headers and system headers
# alone and linked with none of the project's objects, is served by the services.
#
#  1. The build: only client/ and copies of the interface headers are read (the compiler's own
#     dependency list), and no symbol of the project's libraries is in the programs.
#  2. The broker, as shipped (services/broker/Makefile with TEST_MOCK=0, the build the image's
#     image/guest-build.sh uses; it needs no kernel): with no provider set up it answers the
#     client with its typed "AI not configured" error. Its test build (TEST_MOCK=1, the only
#     one with the mock provider) answers it through the mock: a whole answer, no network.
#  3. The consent plane and the gate, as the host stand-ins: the shipping plane and gate need
#     this project's kernel and are driven in a guest by guest.sh. Here the client built for
#     the stand-in wire (-DWAY_STANDIN_WIRE, the internal switch the stand-in build uses) raises
#     a card and polls it, and pings, lists and runs an observe verb; built as shipped (the
#     header's default, the shipping wire) it is refused by both stand-ins, which is the proof
#     that the default is no longer the stand-in's wire.
#
# Every process runs as this user, with sockets in a private folder, and is stopped by its id.
#   sh tests/way-interface/run.sh        WL_IFACE_SCRATCH: scratch (default local/tmp/way-interface)
set -u
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
S=${WL_IFACE_SCRATCH:-$WL/local/tmp/way-interface}/run-$$
. "$WL/tests/way-interface/common.sh"
mkdir -p "$S/sock" "$S/config" "$S/keys"
S=$(CDPATH= cd -- "$S" && pwd && echo .)  # absolute, whatever WL_IFACE_SCRATCH was
S=${S%?}; S=${S%?}
chmod 700 "$S/keys"
export TMPDIR="$S" WAY_RUNTIME_DIR="$S/sock"
cases=0 wrong=0 pids=
expect() { # expect NAME COMMAND...: the command's status is 0
    _name=$1
    shift
    cases=$((cases + 1))
    if "$@"; then echo "way-interface: ok $_name"; else echo "way-interface: WRONG $_name"; wrong=$((wrong + 1)); fi
}
has() { grep -q -- "$2" "$1"; }
stop_all() {
    for p in $pids; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done
    pids=
}
trap stop_all EXIT
ready() { # ready LOG PATTERN
    _n=200
    until grep -q -- "$2" "$1" 2>/dev/null; do
        _n=$((_n - 1)); [ "$_n" -gt 0 ] || return 1
        sleep 0.05
    done
}

# --- 1. the build -----------------------------------------------------------------------------
iface_include "$S/include" || exit 1
expect "the shipping-wire client builds from the interface headers alone" iface_build "" "$S/ship"
expect "the stand-in-wire client builds from them too" iface_build "" "$S/standin" -DWAY_STANDIN_WIRE
make -s -C "$WL/services" OUT_ROOT="$S/svc" > "$S/svc.log" 2>&1 ||
    { cat "$S/svc.log"; echo "way-interface: FAIL the stand-in services build"; exit 1; }
for mock in 0 1; do
    make -s -C "$WL/services" -f broker/Makefile OUT_ROOT="$S/ask" TEST_MOCK=$mock EXTRA_CFLAGS=-Werror \
        > "$S/ask-$mock.log" 2>&1 ||
        { cat "$S/ask-$mock.log"; echo "way-interface: FAIL the broker build (TEST_MOCK=$mock)"; exit 1; }
done
expect "no client defines a symbol of the project's libraries or of protocol.o" \
    iface_no_project_symbols "$S/ship" "$S"/svc/plain/lib/*.a "$S/ask/product/obj/broker/protocol.o"
expect "the stand-in-wire clients neither" \
    iface_no_project_symbols "$S/standin" "$S"/svc/plain/lib/*.a "$S/ask/product/obj/broker/protocol.o"

# A service built with both the kernel flag and the stand-in wire flag is refused at compile time.
both_refused() {
    for f in gate/gate.c consent/consent_plane.c; do
        cc -std=gnu11 -fsyntax-only -DWAY_KERNEL -DWAY_STANDIN_WIRE "$WL/services/$f" > "$S/both.log" 2>&1 &&
            return 1
        grep -q 'WAY_KERNEL or WAY_STANDIN_WIRE, never both' "$S/both.log" || return 1
    done
}
expect "the gate and the plane refuse to build with both wire flags" both_refused

# --- 2. the broker as shipped, and its test build ------------------------------------------
# broker VARIANT PROVIDER: start that build with no provider set up, ask once, stop it.
broker() {
    "$S/ask/$1/bin/wayllm-broker" --config "$S/config" --keys "$S/keys" > "$S/broker-$1.log" 2>&1 &
    pids="$pids $!"
    ready "$S/broker-$1.log" ': ready' ||
        { cat "$S/broker-$1.log"; echo "way-interface: FAIL the broker ($1) did not start"; }
    "$S/ship/broker_client" "$2" 'independent client' > "$S/broker-$1.out" 2>&1
    sed 's/^/way-interface:   /' "$S/broker-$1.out"
    stop_all
}
broker product ''
expect "the broker as shipped answers the independent client (version 3, typed error: AI not configured)" \
    has "$S/broker-product.out" 'answer status=-21 version=3 provenance=0 error="AI not configured.'
broker plain mock
expect "its test build serves the independent client through the mock (status 0, version 3, mock provenance)" \
    has "$S/broker-plain.out" 'answer status=0 version=3 provenance=1 '

# --- 3. the consent plane and the gate, host stand-ins ----------------------------------------
B=$S/svc/plain/bin
"$B/agentd" > "$S/agentd.log" 2>&1 &
pids="$pids $!"
ready "$S/agentd.log" 'ready' || sleep 1
mkfifo "$S/prompt.in"
WAY_STUB_RIGHTS=session,nominate "$B/way-session" --uid "$(id -u)" -- "$B/wayconsent" \
    < "$S/prompt.in" > "$S/prompt.out" 2>&1 &
pids="$pids $!"
exec 3> "$S/prompt.in"
ready "$S/prompt.out" 'ready pid=' || { cat "$S/prompt.out"; echo "way-interface: FAIL no prompt"; }
WAY_STUB_RIGHTS=agent "$S/standin/consent_client" iface-raiser > "$S/consent.out" 2>&1
sed 's/^/way-interface:   /' "$S/consent.out"
expect "the stand-in plane takes the independent raise (task, correlation) and its poll (waiting)" \
    sh -c "grep -q '^raise=[1-9][0-9]* corr=[1-9]' '$S/consent.out' && grep -q '^poll=0 state=0 ' '$S/consent.out'"
WAY_STUB_RIGHTS=agent "$S/ship/consent_client" iface-raiser2 > "$S/consent-ship.out" 2>&1
sed 's/^/way-interface:   /' "$S/consent-ship.out"
expect "the stand-in plane refuses the shipping-wire raise (verb 31 is not the stand-in's)" \
    sh -c "grep -q '^raise=-[0-9]* corr=0 verb=31' '$S/consent-ship.out'"

: > "$S/setup"
WAY_STUB_RIGHTS=agent,fs,process "$B/wayagent" --setup-file "$S/setup" > "$S/gate.log" 2>&1 &
pids="$pids $!"
_n=100
until "$S/standin/gate_client" ping > /dev/null 2>&1; do
    _n=$((_n - 1)); [ "$_n" -gt 0 ] || break
    sleep 0.05
done
for what in ping list "observe fs.list $S/include"; do
    "$S/standin/gate_client" $what >> "$S/gate-standin.out" 2>&1
    "$S/ship/gate_client" $what >> "$S/gate-ship.out" 2>&1
done
sed 's/^/way-interface:   stand-in wire: /' "$S/gate-standin.out"
sed 's/^/way-interface:   shipping wire: /' "$S/gate-ship.out"
expect "the stand-in gate serves the stand-in-wire client: ping, list, an observe verb" \
    sh -c "grep -q '^ping status=0 version=1 ' '$S/gate-standin.out' &&
           grep -q '^list status=0 version=1 total=[1-9]' '$S/gate-standin.out' &&
           grep -q '^observe status=0 version=1 ' '$S/gate-standin.out'"
expect "the stand-in gate refuses the shipping-wire client on every request (version mismatch)" \
    sh -c "[ \$(grep -c 'status=-1 .*error=\"version mismatch\"' '$S/gate-ship.out') -eq 3 ]"
exec 3>&-
stop_all

echo "way-interface: $cases cases, $wrong wrong (scratch: $S)"
if [ "$wrong" -eq 0 ]; then
    rm -rf "${S:?}"
    echo "way-interface: PASS"
else
    echo "way-interface: FAIL"
    exit 1
fi
