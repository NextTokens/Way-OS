#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the payload of guest.sh; never executes a guest binary on the host. Prints its folder.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
SRC=${WL_KERNEL_SRC:-$WL/linux}
: "${TMPDIR:?}"
S=$TMPDIR/guest-build
PAYLOAD=$TMPDIR/payload
rm -rf "${S:?}" "${PAYLOAD:?}"
mkdir -p "$S" "$PAYLOAD/bin" "$PAYLOAD/ship" "$PAYLOAD/old" "$PAYLOAD/systemd" "$PAYLOAD/swtpm/lib"
S=$(CDPATH= cd -- "$S" && pwd && echo .)
S=${S%?}; S=${S%?}
PAYLOAD=$(CDPATH= cd -- "$PAYLOAD" && pwd && echo .)
PAYLOAD=${PAYLOAD%?}; PAYLOAD=${PAYLOAD%?}
. "$WL/tests/way-interface/common.sh"
make -C "$WL/services" BACKEND=kernel OUT="$S/w1" KERNEL_SRC="$SRC" >&2
cp "$S"/w1/bin/* "$PAYLOAD/bin/"
cp "$WL/services/tools/way-agent-run" "$PAYLOAD/bin/"
cp "$WL"/services/systemd/way-w1-*.service "$PAYLOAD/systemd/"
iface_include "$S/include" >&2
iface_build -static "$S/ship" >&2
iface_build -static "$S/old" -DWAY_STANDIN_WIRE >&2
# The project's objects of the shipping build, to show none of them is in a client.
objs=$(find "$S/w1" -name '*.o' 2>/dev/null)
if [ -z "$objs" ]; then
    for f in compat/way_ipc.c compat/way_proc.c compat/way_rights_kernel.c compat/way_audit_kernel.c \
             compat/way_ticket_kernel.c compat/sha256.c gate/gate.c gate/verb_registry.c \
             gate/verb_handlers.c consent/consent_plane.c consent/prompt_rules.c broker/protocol.c; do
        obj_base=$(basename -- "$f" .c && echo .)
        obj_base=${obj_base%?}; obj_base=${obj_base%?}
        cc -std=gnu11 -O2 -DWAY_KERNEL -I "$S/w1/include" -c "$WL/services/$f" -o "$S/$obj_base.o"
    done
    objs=$(ls "$S"/*.o)
fi
iface_no_project_symbols "$S/ship" $objs >&2
iface_no_project_symbols "$S/old" $objs >&2
for c in $CLIENTS; do
    cp "$S/ship/$c" "$PAYLOAD/ship/"
    cp "$S/old/$c" "$PAYLOAD/old/"
done
SWTPM=${WL_SWTPM:-$(sh "$WL/tools/toolroot-closure.sh" --which swtpm)}
sh "$WL/tools/toolroot-closure.sh" --tool "$SWTPM" --into "$PAYLOAD/swtpm" >&2
cp "$WL"/tests/way-interface/guest/*.sh "$PAYLOAD/"
cp "$WL/tests/way-interface/guest/bases" "$PAYLOAD/"
chmod 755 "$PAYLOAD"/bin/* "$PAYLOAD"/ship/* "$PAYLOAD"/old/* "$PAYLOAD"/*.sh
printf '%s\n' "$PAYLOAD"
