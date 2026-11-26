#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build the services and their tests, then run every test, as an ordinary
# user and inside this repository only.
#
#   sh tests/way-services/run.sh            both builds: plain, then sanitizers
#   sh tests/way-services/run.sh plain      one of them
#   sh tests/way-services/run.sh san s05    one build, chosen scenarios
#   sh tests/way-services/run.sh plain unit one build, the unit tests alone
#
# Build output goes to local/build/way-services/<build>, everything the tests
# create to local/tmp/way-services/run-<pid>, which is removed when every test
# passed and kept when one failed.  The processes the tests start talk over
# sockets in that directory and are stopped by their ids.  Nothing is
# installed, nothing needs root, and no service of the machine is touched:
# service.restart is given an executor that only writes down what it was
# asked.

set -u
here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}
root=$(CDPATH= cd -- "$here/../.." && pwd && echo .)
root=${root%?}; root=${root%?}
work="${WL_SERVICE_TEST_ROOT:-$root/local/tmp/way-services}/run-$$"

builds=
only=
units_only=
for arg in "$@"; do
    case $arg in
        plain|san) builds="$builds $arg" ;;
        s[0-9][0-9]) only="$only $arg" ;;
        unit) units_only=1 ;;
        *) echo "usage: sh run.sh [plain] [san] [unit] [sNN...]" >&2; exit 2 ;;
    esac
done
[ -n "$builds" ] || builds="plain san"

mkdir -p "$work"
work=$(CDPATH= cd -- "$work" && pwd && echo .) || { echo 'run.sh: cannot resolve private work directory' >&2; exit 2; }
work=${work%?}; work=${work%?}
# Every child keeps this private directory as its cwd.  Socket names through
# /proc/self/cwd stay short even when the checkout's absolute path is long.
cd "$work" || { echo "run.sh: cannot enter private work directory: $work" >&2; exit 2; }
runtime_work=/proc/self/cwd
status=0

build() { # build DIR SAN LOG
    if ! make -C "$1" ${2:+SAN=1} EXTRA_CFLAGS=-Werror > "$3" 2>&1; then
        cat "$3"
        return 1
    fi
    if grep -q 'warning:' "$3"; then
        cat "$3"
        echo "run.sh: the build has warnings"
        return 1
    fi
}

unit() { # unit NAME [ENV=VALUE...]
    _name=$1
    shift
    if env "$@" "$out/tests/$_name" > "$work/$variant/$_name.out" 2>&1; then
        sed 's/^/  /' "$work/$variant/$_name.out" | tail -1
    else
        sed 's/^/  /' "$work/$variant/$_name.out"
        echo "  FAIL $_name (exit status non-zero)"
        status=1
    fi
}

saved_library_path=${LD_LIBRARY_PATH-}
for variant in $builds; do
    san=
    [ "$variant" = san ] && san=1
    if [ -n "$saved_library_path" ]; then LD_LIBRARY_PATH=$saved_library_path; export LD_LIBRARY_PATH
    else unset LD_LIBRARY_PATH; fi
    # The sanitizer build is linked by the selected tool root's compiler (tools/toolroot-bin/cc)
    # against that root's sanitizer runtimes (libasan8, libubsan1; the default Debian root
    # carries them), and its programs load them from its library folder, not the machine's. A
    # root without them makes the sanitizer link fail with the wrapper's refusal: it is never
    # handed to the machine's compiler (docs/DECISIONS.md, decision 22).
    if [ -n "$san" ]; then
        WL=$root
        . "$root/tools/toolroot-select.sh"
        toolroot_select || exit 2
        library=
        if library=$(toolroot_library usr/lib/x86_64-linux-gnu "library folder" 2>/dev/null && echo .); then
            library=${library%?}; library=${library%?}
        else
            library=
        fi
        if [ -n "$library" ] && [ -e "$library/libasan.so.8" ] &&
            [ -e "$library/libubsan.so.1" ]; then
            LD_LIBRARY_PATH="$library${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            export LD_LIBRARY_PATH
        fi
    fi
    out="$root/local/build/way-services/$variant"
    mkdir -p "$work/$variant/ipc"
    echo "== $variant build"
    if ! build "$root/services" "$san" "$work/$variant/build-services.log" ||
       ! build "$here" "$san" "$work/$variant/build-tests.log"; then
        echo "  FAIL the $variant build"
        status=1
        continue
    fi
    echo "  built without warnings (-Wall -Wextra -Werror)"

    # A sanitizer report ends the process with status 97, wherever it is.
    ASAN_OPTIONS=detect_leaks=1:exitcode=97
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=97
    export ASAN_OPTIONS UBSAN_OPTIONS

    if [ -z "$only" ]; then
        echo "== $variant unit tests"
        unit t_fsm
        unit t_card
        unit t_audit_policy
        unit t_prompt
        unit t_plane
        unit t_ipc "WAY_RUNTIME_DIR=$runtime_work/$variant/ipc"
        unit t_rights WAY_STUB_RIGHTS=agent,fs,bogus
    fi

    [ -z "$units_only" ] || continue
    echo "== $variant scenarios"
    # shellcheck disable=SC2086
    sh "$here/scenarios.sh" "$out/bin" "$out/tests" "$runtime_work/$variant" $only || status=1
done

cd "$root"
if [ "$status" = 0 ]; then
    rm -rf "${work:?}"
    echo "PASS way-services"
else
    echo "FAIL way-services (kept: $work)"
fi
exit "$status"
