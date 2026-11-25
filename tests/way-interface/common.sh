# SPDX-License-Identifier: GPL-3.0-or-later
# Shared by run.sh and guest-build.sh: the interface set, and the build and checks of the
# independent client in client/. Sourced with WL (the repository) and S (a private scratch
# folder) set.
export LC_ALL=C

# The services' interface headers (docs/LICENSING.md): the only project files the client sees.
IFACE_HEADERS="services/gate/wayagent.h services/consent/agentd_consent.h
services/consent/consent_card.h services/broker/protocol.h"
CLIENTS="gate_client broker_client consent_client"

# iface_include DIR: copy exactly the interface headers into DIR, each one checked to be Apache-2.0.
iface_include() {
    mkdir -p "$1"
    for h in $IFACE_HEADERS; do
        head -1 "$WL/$h" | grep -q 'SPDX-License-Identifier: Apache-2.0' ||
            { echo "way-interface: FAIL $h is not Apache-2.0"; return 1; }
        cp "$WL/$h" "$1/"
    done
}

# iface_build CC_PREFIX OUT [-DWAY_STANDIN_WIRE]: build the three client programs into OUT from
# client/ and the copied headers only; then prove what went in. CC_PREFIX is "" or "-static".
iface_build() {
    _static=$1 _out=$2
    shift 2
    mkdir -p "$_out"
    for c in $CLIENTS; do
        # What the compiler read: the client's own files, the copied headers and system headers.
        cc -std=gnu11 -MM -I "$S/include" "$@" "$WL/tests/way-interface/client/$c.c" \
            "$WL/tests/way-interface/client/transport.c" > "$_out/$c.deps" || return 1
        # Every path made canonical first, so that ../ cannot pass for the client's folder.
        # The target before the colon is dropped; every prerequisite counts, relative or not.
        sed 's/^[^:]*://' "$_out/$c.deps" | tr ' \\' '\n\n' | grep . | xargs realpath -e |
            sort -u > "$_out/$c.files"
        _root=$(realpath -e "$WL" && echo .); _root=${_root%?}; _root=${_root%?}
        _inc=$(realpath -e "$S/include" && echo .); _inc=${_inc%?}; _inc=${_inc%?}
        _own=$(realpath -e "$WL/tests/way-interface/client" && echo .); _own=${_own%?}; _own=${_own%?}
        if grep -v -e "^$_inc/" -e "^$_own/" "$_out/$c.files" |
                grep -e "^$_root/" > "$_out/$c.foreign"; then
            echo "way-interface: FAIL $c read project files other than the interface headers:"
            cat "$_out/$c.foreign"
            return 1
        fi
        cc -std=gnu11 -O2 -Wall -Wextra -Werror $_static -I "$S/include" "$@" -o "$_out/$c" \
            "$WL/tests/way-interface/client/$c.c" "$WL/tests/way-interface/client/transport.c" ||
            return 1
    done
}

# iface_nm ARG...: the selected tool root's nm (tools/toolroot-select.sh), by path, with that
# root's library folder, each resolving physically inside the root, as tools/toolroot-bin/ar runs
# the tool root's binutils; never the machine's: a clean Debian machine has no binutils. A root
# without it, or whose nm or folder leads outside it, fails with that line.
iface_nm() {
    (
        . "$WL/tools/toolroot-select.sh"
        toolroot_select || exit 1
        _nm=$(toolroot_program usr/bin/x86_64-linux-gnu-nm nm && echo .) || exit 1
        _nm=${_nm%?}; _nm=${_nm%?}
        _libs=$(toolroot_library usr/lib/x86_64-linux-gnu "library folder" && echo .) || exit 1
        _libs=${_libs%?}; _libs=${_libs%?}
        LD_LIBRARY_PATH=$_libs exec "$_nm" "$@"
    )
}

# iface_no_project_symbols OUT OBJECT...: no global symbol the project's objects define is defined
# in a client program (nothing of theirs was linked in).
iface_no_project_symbols() {
    _out=$1
    shift
    iface_nm --version > /dev/null || { echo "way-interface: FAIL no nm of the selected tool root"; return 1; }
    iface_nm -g --defined-only "$@" 2>/dev/null | awk 'NF == 3 { print $3 }' | sort -u > "$_out/project.syms"
    [ -s "$_out/project.syms" ] || { echo "way-interface: FAIL no project symbols to compare"; return 1; }
    for c in $CLIENTS; do
        iface_nm --defined-only "$_out/$c" | awk 'NF == 3 { print $3 }' | sort -u > "$_out/$c.syms"
        if comm -12 "$_out/project.syms" "$_out/$c.syms" | grep . > "$_out/$c.shared"; then
            echo "way-interface: FAIL $c defines symbols of the project's objects:"
            cat "$_out/$c.shared"
            return 1
        fi
    done
}
