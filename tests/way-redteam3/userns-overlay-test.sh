#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd /way
./userns_overlay
# An agent in a user namespace of its own, refused a signal and a perf event on another
# principal's task (the rt battery's lsm/agent-userns, which needs user namespaces).
./rt lsm-userns
