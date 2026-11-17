#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Each invocation keeps its payload and captured logs apart from earlier runs.
set -eu
case ${1:-} in
  ''|*[!a-z0-9-]*) echo 'run label must be lower-case letters, digits or hyphens' >&2; exit 2 ;;
esac
wl=$(cd "$(dirname "$0")/../.." && pwd)
base="$wl/local/tmp/way-redteam3/leg4/runs"
mkdir -p "$base"
mktemp -d "$base/$1.XXXXXXXX"
