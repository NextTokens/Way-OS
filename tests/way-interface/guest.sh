#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The interface headers are enough for the gate AS SHIPPED, which needs this project's kernel:
# one instance run (tools/instance/run-instance.sh) with the shipping services (services/kernel.mk,
# the build image/build.sh uses), started as the W1 instance test starts them, and the
# independent client of client/ built in two ways:
#   - as shipped: the interface headers' default, the shipping wire. It must be served: ping and
#     the verb list answered with status 0 at wire version 2, and an observe verb answered
#     (whatever the policy says) and never refused as a version mismatch;
#   - the old way: built so that it speaks what the gate header selected by default before the
#     shipping wire became the default (version 1, no poll token; -DWAY_STANDIN_WIRE gives
#     exactly those frames). It must be refused, every request, as a version mismatch.
# The client runs as an agent of the instance (services/tools/way-agent-run), like any agent.
# Heavy: wrap it in the heavy lane (flock local/locks/lane-heavy.lock sh tests/way-interface/guest.sh).
#   WL_KERNEL_OUT  the instance kernel build (default: tools/kernel-variant.sh instance)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=${WL_IFACE_SCRATCH:-$WL/local/tmp/way-interface}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-interface/guest-build.sh")
sh "$WL/tools/instance/run-instance.sh" "$payload"
