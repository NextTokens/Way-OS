#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What a push would publish holds no machine, personal or secret data. No network.
#   sh tools/publish-check.sh                  the tree of HEAD
#   sh tools/publish-check.sh --rev REV        the tree of REV
#   sh tools/publish-check.sh --history REV    every blob and commit record reachable from REV
# The classes, the allow-list (tools/publish-allow.txt) and the exit codes are described in
# tools/publish-check.py (findings of past versions only: tools/publish-allow-history.txt, read
# by --history). Host cases: tests/way-tools/publish_check_test.py.
set -eu
# Isolated (-I): no environment path, no user site, the script's folder not put on the path, so the
# documented start does not depend on the caller's environment.
here=$(dirname -- "$0" && echo .)
here=${here%?}; here=${here%?}
exec python3 -I -B "$here/publish-check.py" "$@"
