#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The derivation of the Debian base's boot packages (tools/instance/payloads/boot-packages): its
# payload staged with the release tools' reader of signed programs, then run in a Debian instance
# with the network, under the pinned snapshot. Run it under the heavy lane:
#     flock <locks>/lane-heavy.lock sh tools/boot-packages.sh
# The staging is this script's whole build step: the payload folder's files and
# tools/release/signatures.py, copied byte for byte into a new folder named boot-packages (the
# name its runs are judged under); derive.py loads the reader from beside itself and records its
# SHA-256 in the answer, which tests/way-image/boot_packages_test.py compares with the tracked
# file. The answer and the signers are in the run's results under boot-packages/ (answer.txt,
# signers.txt): copied to image/debian/boot-packages.txt and tools/distributor-signers.txt by
# hand, after review.
# Settings: WL_VM_SECONDS (default 7200: about 1700 package versions are downloaded and read),
# WL_VM_MEMORY (default 4096), and what tools/instance/run-instance.sh reads.
set -eu
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
mkdir -p "$WL/local/tmp"
stage=$(mktemp -d "$WL/local/tmp/boot-packages-stage.XXXXXX")
trap 'rm -rf -- "${stage:?}"' EXIT
mkdir "$stage/boot-packages"
for file in run.sh derive.py bases; do
    cp -- "tools/instance/payloads/boot-packages/$file" "$stage/boot-packages/$file"
done
cp -- tools/release/signatures.py "$stage/boot-packages/signatures.py"
cmp -s tools/release/signatures.py "$stage/boot-packages/signatures.py" ||
    { echo 'boot-packages: the staged reader is not the tracked one' >&2; exit 1; }
# The run passes on derive.py's own lines (tools/instance/guest-lines.sh): its reader, the
# architectures, the indexes, the versions it examines, the answer's counts and "done", in order.
export WL_INSTANCE_DIST=debian
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=boot-packages INSTANCE_FAILED='WAY-BOOTPACKAGES FAILED
WAY-ARCHIVE FAILED'
instance_boot boot-packages "$stage/boot-packages" 'WAY-BOOTPACKAGES reader signatures.py sha256=[0-9a-f]{64}
WAY-BOOTPACKAGES architectures native=amd64 foreign=none
WAY-BOOTPACKAGES indexes=[0-9]+ stanzas=[0-9]+ packages=[0-9]+
WAY-BOOTPACKAGES examine versions=[0-9]+ \(no file list: [0-9]+\) bytes=[0-9]+
WAY-BOOTPACKAGES answer=[0-9]+ kernel=[0-9]+ signed-efi=[0-9]+ unexamined=[0-9]+ info=[0-9]+
WAY-BOOTPACKAGES done' \
    WL_INSTANCE_NET=1 WL_VM_SECONDS="${WL_VM_SECONDS:-7200}" \
    WL_VM_MEMORY="${WL_VM_MEMORY:-4096}" WL_INSTANCE_RESULTS_SIZE="${WL_INSTANCE_RESULTS_SIZE:-256M}"
echo "boot-packages: PASS (the answer and the signers in $instance_results/boot-packages)"
