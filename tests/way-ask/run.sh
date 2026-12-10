#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Ordinary-user host tests. All fixtures, credentials, sockets and logs are private.
set -eu
root=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); root=${root%?}; root=${root%?}
WL=$root
. "$WL/env.sh"
# The Rust wrappers run on the tool root's own sh (toolroot_sh, decision 23).
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
work="${WAY_ASK_SCRATCH:-$root/local/tmp/way-ask}/run-$$"
mkdir -p "$work"
chmod 700 "$work"
export TMPDIR="$work"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export ASAN_OPTIONS=detect_leaks=1:exitcode=97 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=97
builds=${*:-plain san}
# Where the broker builds go (services/broker/Makefile's OUT_ROOT). A harness that runs this suite
# with outputs of its own sets WAY_ASK_OUT_ROOT (and WAY_ASK_SCRATCH) instead of rewriting a copy.
# make is always told where: an OUT_ROOT left in the environment would otherwise build elsewhere
# while the suite tests what is here.
out=${WAY_ASK_OUT_ROOT:-$root/local/build/way-ask}
# The setup helper and its client, test builds: fixture paths, a principal fixture instead of
# the kernel's, a stand-in polkit check (tests/way-ask/serve_test.py).
cc -std=gnu11 -O2 -Wall -Wextra -Werror -DWAY_AI_SETUP_TEST -c "$root/image/ai_setup_peer.c" \
    -o "$work/ai_setup_peer-test.o"
toolroot_sh "$WL/tools/toolroot-bin/rustc" --edition=2024 -D warnings --cfg way_ai_setup_test -C link-arg="$work/ai_setup_peer-test.o" \
    "$root/image/ai_setup.rs" -o "$work/way-ai-setup-test"
cc -std=gnu11 -O2 -Wall -Wextra -Werror -DWAY_AI_SETUP_TEST "$root/image/ai_setup_client.c" \
    -o "$work/way-ai-setup-client-test"
if [ "$builds" = local-commands ]; then
    make -C "$root/services" -f broker/Makefile way-ask "OUT_ROOT=$out" TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror
    install -D -m 755 "$root/image/guest/way-system-question" "$work/command-lib/way/way-system-question"
    mkdir "$work/command-bin"
    cat > "$work/command-bin/way-diagnose" <<'FIXTURE'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = way-w1-harmless ] || exit 2
if [ -e /usr/local/bin/diagnostic-size-fixture ]; then
    n=0; while [ "$n" -lt 33 ]; do echo "fixture row"; n=$((n + 1)); done
    exit 0
fi
printf 'Diagnostic fixture, ordinary uid %s\n' "$(id -u)"
FIXTURE
    cat > "$work/command-bin/way-pressure" <<'FIXTURE'
#!/bin/sh
[ "$#" = 0 ] || exit 2
if [ -e /usr/local/bin/pressure-empty-fixture ]; then
    echo 'No usable pressure averages are visible.'
    exit 1
fi
printf '%s\n' 'pressure fixture'
FIXTURE
    chmod 755 "$work/command-bin/way-diagnose" "$work/command-bin/way-pressure"
    cat > "$work/run-command-mode.sh" <<'FIXTURE'
set -eu
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python --site "$WL/tests/way-ask/modes.py" "$2/product/bin" \
    "$1/way-ai-setup-test" "$1/commands-$3" "$3"
FIXTURE
    for mapping in current-user root-user; do
        WL="$root" unshare --user "--map-$mapping" --keep-caps --mount --propagation private sh -c '
            set -eu
            mount --bind "$1/command-lib" /usr/local/lib
            mount --bind "$1/command-bin" /usr/local/bin
            mode=--local-commands
            [ "$(id -u)" != 0 ] || mode=--provider-optout
            exec setpriv --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
                sh "$1/run-command-mode.sh" "$1" "$2" "$mode"
        ' sh "$work" "$out"
    done
    exit
fi
if [ "$builds" = sample-explanation ] || [ "$builds" = assist-bridge ]; then
    make -C "$root/services" -f broker/Makefile way-ask "OUT_ROOT=$out" TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror
    toolroot_python --site "$root/tests/way-ask/modes.py" "$out/product/bin" \
        "$work/way-ai-setup-test" "$work/$builds" "--$builds"
    exit
fi
if [ "$builds" = provider-routing ] || [ "$builds" = local-facts ]; then
    make -C "$root/services" -f broker/Makefile way-ask "OUT_ROOT=$out" TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror
    toolroot_python --site "$root/tests/way-ask/modes.py" "$out/product/bin" \
        "$work/way-ai-setup-test" "$work/questions" --provider-routing
    WL="$root" unshare --user --map-root-user --mount --propagation private sh -c '
        . "$WL/tools/toolroot-select.sh"
        toolroot_select && toolroot_python --site "$@"
    ' sh "$root/tests/way-ask/modes.py" "$out/product/bin" \
        "$work/way-ai-setup-test" "$work/optout" --provider-optout
    exit
fi
# The product builds compile as image/build.sh compiles them (they run only in a guest).
uapi="${WL_KERNEL_SRC:-$root/linux}/include/uapi"
if [ -f "$uapi/linux/way.h" ]; then
    cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-cpp -I "$uapi" -c "$root/services/compat/way_audit_kernel.c" \
        -o "$work/ai_setup_audit.o"
    cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-cpp -I "$uapi" -c "$root/image/ai_setup_peer.c" \
        -o "$work/ai_setup_peer.o"
    # The C objects as an archive, as image/programs.sh links them: rustc places a native
    # library before the C library, which a static link with GNU ld needs (an object given as
    # a link argument comes after it; only a linker that ignores the order resolves it).
    ar rcs "$work/libaisetup.a" "$work/ai_setup_audit.o" "$work/ai_setup_peer.o"
    toolroot_sh "$WL/tools/toolroot-bin/rustc" --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static \
        -L "$work" -l static=aisetup "$root/image/ai_setup.rs" -o "$work/way-ai-setup-product"
    cc -static -std=gnu11 -O2 -Wall -Wextra -Werror "$root/image/ai_setup_client.c" \
        -o "$work/way-ai-setup-client-product"
    if grep -Fqa WAY_AI_SETUP_TEST "$work/way-ai-setup-product" "$work/way-ai-setup-client-product"; then
        echo "FAIL a product setup build carries test code"; exit 1
    fi
    echo "== product setup helper and client compiled (no test code)"
else
    echo "== product setup helper and client: NOT COMPILED (no kernel uapi; set WL_KERNEL_SRC)"
fi
# The sanitizer variant's programs load the selected tool root's sanitizer runtimes (libasan8,
# libubsan1, the ones its compiler linked them against), never the machine's: serve_test.py starts
# the service as systemd does, with an environment of its own, and the service starts the broker
# (a sanitizer build in that variant) with the service's; on a machine with no libasan8 of its own
# the broker could not start, and on one with it, it ran on the machine's. A folder holding only
# links to those two (as tests/way-agentic/host.sh makes it) is given to serve_test.py, which puts
# it on LD_LIBRARY_PATH for the broker alone.
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 2
san_runtimes=$work/san-runtimes
mkdir -p "$san_runtimes"
for runtime in libasan.so.8 libubsan.so.1; do
    toolroot_inside "usr/lib/x86_64-linux-gnu/$runtime" "$runtime" 2>/dev/null && [ -f "$toolroot_real" ] || {
        echo "way-ask: the selected tool root has no $runtime (sh tools/fetch-toolroot.sh)" >&2; exit 2; }
    ln -sf "$toolroot_real" "$san_runtimes/$runtime"
done
for variant in $builds; do
    if [ "$variant" = mutations ]; then
        # Each guard of the setup service removed must fail its own check (minutes; not a default).
        make -C "$root/services" -f broker/Makefile way-ask "OUT_ROOT=$out" TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror \
            > "$work/mutations-build.log" 2>&1 || { cat "$work/mutations-build.log"; exit 1; }
        python3 -B "$root/tests/way-ask/serve_mutations.py" "$out/product/bin" "$work/mutations"
        continue
    fi
    case "$variant" in plain) san=0 ;; san) san=1 ;; *) exit 2 ;; esac
    mkdir -p "$work/$variant"
    echo "== way-ask $variant"
    if ! make -C "$root/services" -f broker/Makefile way-ask "OUT_ROOT=$out" TEST_MOCK=0 SAN="$san" EXTRA_CFLAGS=-Werror \
        > "$work/$variant/product-build.log" 2>&1; then
        cat "$work/$variant/product-build.log"
        exit 1
    fi
    product=product
    [ "$san" = 0 ] || product=product-san
    toolroot_python --site "$root/tests/way-ask/modes.py" "$out/$product/bin" \
        "$work/way-ai-setup-test" "$work/$variant/modes"
    if [ "$variant" = plain ]; then
        toolroot_python "$root/tests/way-assist/test.py"
        toolroot_python "$root/tests/way-assist/test_trace.py"
        toolroot_python --site "$root/tests/way-ask/modes.py" "$out/$product/bin" \
            "$work/way-ai-setup-test" "$work/$variant/provider-routing" --provider-routing
    fi
    runtimes=
    [ "$san" = 0 ] || runtimes=$san_runtimes
    WAY_ASK_SAN_RUNTIMES=$runtimes toolroot_python "$root/tests/way-ask/serve_test.py" "$out/$product/bin" \
        "$work/way-ai-setup-test" "$work/way-ai-setup-client-test" "$work/$variant/serve"
    if ! make -C "$root/services" -f broker/Makefile way-ask "OUT_ROOT=$out" TEST_MOCK=1 SAN="$san" EXTRA_CFLAGS=-Werror \
        > "$work/$variant/build.log" 2>&1; then
        cat "$work/$variant/build.log"
        exit 1
    fi
    toolroot_python --site "$root/tests/way-ask/scenarios.py" "$out/$variant/bin" \
        "$work/$variant/test"
done
echo "PASS way-ask (logs: $work)"
