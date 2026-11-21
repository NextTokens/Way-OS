#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The ELF files under BUILD that no row of ROWS names (tools/linkpolicy.py --rows): every
# regular file whose first bytes are an ELF header, whatever its mode, but the intermediate
# objects and the audit log's test program. Names are compared as fixed strings.
#   sh tests/way-linkpolicy/unjudged.sh BUILD ROWS     prints the paths, one per line
set -eu
[ $# -eq 2 ] || { echo 'usage: unjudged.sh BUILD ROWS' >&2; exit 2; }
rows=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
cd "$1"
find . -type f ! -name '*.o' ! -name 'auditlog-tests' | sed 's@^\./@@' | LC_ALL=C sort |
    while read -r path; do
        [ "$(head -c 4 "$path" | od -An -c | tr -d ' ')" = '177ELF' ] || continue
        cut -f2,3 "$rows" | tr '\t' '/' | grep -Fqx "$path" || printf '%s\n' "$path"
    done
