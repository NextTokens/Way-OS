#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base (WL_INSTANCE_DIST=debian, WL_INSTANCE_NET=1): which packages
# of the pinned archive carry a kernel of the distribution, a shim, a MOK manager or an EFI
# program that the distribution signed. Staged and run by tools/boot-packages.sh, which puts the
# release tools' reader of signed programs (signatures.py) beside derive.py. The answer is
# derived from the pinned indexes alone (derive.py says how) and brought back on the results disk
# under boot-packages/; the tracked purge and pin of the Debian base (image/debian/boot-purge.sh,
# image/debian/way-boot.pref) are held to its recorded copy (image/debian/boot-packages.txt) by
# tests/way-image/boot_packages_test.py, and the signers it names (signers.txt) are
# tools/distributor-signers.txt. Run it again whenever the pin of
# tools/instance/debian/archive-pins or the reader moves (docs/interfaces/way-image.md, "The
# Debian base").
set -eu
here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}
results=${WAY_RESULTS:-/way/results}
# The pinned snapshot is the only package source, its indexes compared with their pins.
sh "$here/.way-apt-snapshot.sh"
mkdir -p "$results/boot-packages"
python3 -I -B "$here/derive.py" /var/tmp/way-boot-packages "$results/boot-packages"
