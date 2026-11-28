#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run a command with Debian 13's Python 3.13 as its python3: the TEST interpreter that proves the
# host scripts run on the Python of a Debian 13 machine (the development machine's is newer).
#
# Usage: sh tests/way-tools/py313.sh <command> [args...]
#   e.g. sh tests/way-tools/py313.sh sh tests/way-tools/run.sh
#
# The interpreter is python3.13 of the selected tool root's [host-run] section (tools/toolroot-
# packages.list), run through that section's own Debian loader and C library, never the
# machine's (tools/toolroot-run.sh: --inhibit-cache, --library-path, the loader's library list
# checked first). It is no name of tools/toolroot-bin: nothing selects it but this script.
# A folder of the run's own (WL_PY313_DIR, default local/tmp/py313) is laid out as a virtual
# environment over it:
#   bin/python3, bin/python3.13, bin/python   a shell script that execs the loader on the program
#                                             with --argv0 <that script>
#   pyvenv.cfg                                home = <root>/host-run/usr/bin, the system site
#                                             packages included
# and bin/python3 sets TZ=UTC0, OPENSSL_CONF (<root>/usr/lib/ssl/openssl.cnf), OPENSSL_MODULES and
# OPENSSL_ENGINES (host-run's ossl-modules and engines-3) for every start: the root's OpenSSL
# library has no built-in folders.
# so Python finds its standard library and Debian's dist-packages under <root>/host-run/usr
# (sys.base_prefix) with -I and -E too, and sys.executable is bin/python3: a child a script
# starts through sys.executable runs this interpreter, through the same loader, again.
# PATH gets bin/ first for the command, so `python3` and `#!/usr/bin/env python3` reach it.
# Refused: a tool root without the packages, LD_PRELOAD or LD_AUDIT, and a section whose
# usr/lib/python3.13/sitecustomize.py (Python's site imports it at every start) is not a regular
# file inside host-run: Debian's package carries it as a link to /etc/python3.13/sitecustomize.py,
# the machine's file (a Debian 13 machine has one), which tools/fetch-toolroot.py replaces by the
# package's own copy (a link-pin row of host-run/MANIFEST).
set -eu

[ $# -ge 1 ] || { echo "usage: sh tests/way-tools/py313.sh <command> [args...]" >&2; exit 2; }
WL=$(CDPATH= cd -P -- "$(dirname -- "$0")/../.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-select.sh"
toolroot_select || exit 1
. "$WL/tools/toolroot-run.sh"
toolroot_run_require python3.13 python3.13-minimal libpython3.13-stdlib python3-cryptography \
    python3-zstandard python3-pil python3-pefile python3-virt-firmware
toolroot_run_prepare python3.13 usr/bin/python3.13
toolroot_run_closed
toolroot_run_inside "$toolroot_run_root/usr/lib/python3.13/sitecustomize.py" "Python site customization" -f > /dev/null
home=$(toolroot_run_inside "$toolroot_run_root/usr/bin" "Python program folder" -d && echo .) || exit 1
home=${home%?}; home=${home%?}
# OpenSSL: the root's libcrypto has no built-in folders (tools/toolroot-loader.py blanks the
# machine's /usr/lib/ssl and provider folder), so the interpreter names the root's own: Debian's
# openssl.cnf as the root pins it (usr/lib/ssl/openssl.cnf, the file a Debian machine's
# OPENSSLDIR names) and host-run's provider and engine folders (python3-cryptography loads the
# legacy provider at import and fails without it).
toolroot_inside usr/lib/ssl/openssl.cnf "OpenSSL configuration" && [ -f "$toolroot_real" ] ||
    toolroot_run_fail "the selected tool root $WL_TOOLROOT_SELECTED has no regular usr/lib/ssl/openssl.cnf inside it: run sh tools/fetch-toolroot.sh"
ossl_conf=$toolroot_real
mtoolsrc=/dev/null
[ ! -f "$WL_TOOLROOT_SELECTED/etc/mtools.conf" ] || [ -L "$WL_TOOLROOT_SELECTED/etc/mtools.conf" ] ||
    mtoolsrc=$WL_TOOLROOT_SELECTED/etc/mtools.conf
ossl_modules=$(toolroot_run_inside "$toolroot_run_root/usr/lib/x86_64-linux-gnu/ossl-modules" "OpenSSL provider folder" -d && echo .) || exit 1
ossl_modules=${ossl_modules%?}; ossl_modules=${ossl_modules%?}
ossl_engines=$(toolroot_run_inside "$toolroot_run_root/usr/lib/x86_64-linux-gnu/engines-3" "OpenSSL engine folder" -d && echo .) || exit 1
ossl_engines=${ossl_engines%?}; ossl_engines=${ossl_engines%?}

dir=${WL_PY313_DIR:-$WL/local/tmp/py313}
mkdir -p "$dir/bin"
dir=$(CDPATH= cd -P -- "$dir" && pwd -P && echo .)
dir=${dir%?}; dir=${dir%?}
umask 022
{
    echo '#!/bin/sh'
    echo '# Made by tests/way-tools/py313.sh: Debian'\''s Python 3.13 through its own loader.'
    echo '[ -z "${LD_PRELOAD:-}" ] && [ -z "${LD_AUDIT:-}" ] || { echo "py313: LD_PRELOAD or LD_AUDIT set: refused" >&2; exit 1; }'
    # No caller's bytecode folder either: -B stops writes, not reads of PYTHONPYCACHEPREFIX.
    echo 'unset PYTHONHOME PYTHONPYCACHEPREFIX'
    # The root's OpenSSL configuration, providers and engines, never a caller's or the machine's.
    # UTC by rule: no machine /etc/localtime or zone file.
    echo 'TZ=UTC0; export TZ'
    # No machine configuration by name (as toolroot_host_env): e2fsck, libblkid, mtools.
    printf 'E2FSCK_CONFIG=/dev/null BLKID_FILE=/dev/null BLKID_CONF=/dev/null MTOOLSRC=%s\nexport E2FSCK_CONFIG BLKID_FILE BLKID_CONF MTOOLSRC\n' \
        "'$mtoolsrc'"
    printf 'OPENSSL_CONF=%s OPENSSL_MODULES=%s OPENSSL_ENGINES=%s\nexport OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES\n' \
        "'$ossl_conf'" "'$ossl_modules'" "'$ossl_engines'"
    # -B: the tool root is never written (no __pycache__ under host-run).
    printf 'exec %s --inhibit-cache --library-path %s --argv0 %s %s -B "$@"\n' \
        "'$toolroot_run_loader'" "'$toolroot_run_libs'" "'$dir/bin/python3'" "'$toolroot_run_program'"
} > "$dir/bin/python3.new"
chmod 755 "$dir/bin/python3.new"
mv "$dir/bin/python3.new" "$dir/bin/python3"
for alias in python3.13 python; do
    ln -sf python3 "$dir/bin/$alias"
done
printf 'home = %s\ninclude-system-site-packages = true\nversion = 3.13\n' "$home" > "$dir/pyvenv.cfg"
version=$("$dir/bin/python3" -I -c 'import sys; print(sys.version.split()[0], sys.base_prefix)') ||
    toolroot_run_fail "the test interpreter does not start"
echo "py313: python3 is $toolroot_run_program ($version), through $toolroot_run_loader" >&2
PATH="$dir/bin:$PATH"
export PATH
exec "$@"
