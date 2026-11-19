# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by the instance scripts once WL is the repository root:
#     . "$WL/tools/instance/base.sh"
#
# The base selector. An instance is made from one distribution's cloud image, its base;
# several bases live side by side, each with its own environment file (image pin, root
# partition, account, package archive), seed, prepared disks and scratch folder. One
# variable chooses:
#   WL_INSTANCE_DIST   ubuntu (the default: every path is what it was before bases
#                      existed) or debian
# Sets, for the chosen base:
#   INSTANCE_DIST      its name; the runner gives the kernel-log judge the scope base:<name>
#                      and names the base in the run's report
#   INSTANCE_ENV       its environment file (sourced here, so its WL_INSTANCE_* values are set)
#   INSTANCE_SEED      the folder of cloud-init seed files (user-data, network-config)
#   INSTANCE_GUEST     the folders whose files the seed carries under way/, the later ones
#                      adding to or replacing the earlier ones' files
#   INSTANCE_OUT       the folder of its prepared disks and seed disk
#   INSTANCE_SCRATCH   its scratch folder (run folders, seed staging)
#   INSTANCE_IMAGE     the pinned image, under local/downloads
#   INSTANCE_IMAGE_REL the same, relative to INSTANCE_OUT (how a prepared disk names it)
# Disks of kernel modules (tools/instance/mk-modules.sh) belong to a kernel build, not to a
# base: both bases use the ones in local/build/instance.
# instance_disk_base <disk>
#   Fails, with the reason on stderr, unless the disk's chain of backing files ends at the
#   chosen base's pinned image: a disk of another base (or of none) is never booted under
#   this base's root partition, scopes and report.

case "${WL_INSTANCE_DIST:-ubuntu}" in
ubuntu)
    INSTANCE_DIST=ubuntu
    INSTANCE_ENV="$WL/tools/instance/image.env"
    INSTANCE_SEED="$WL/tools/instance/seed"
    INSTANCE_GUEST="$WL/tools/instance/guest"
    INSTANCE_OUT="$WL/local/build/instance"
    INSTANCE_SCRATCH="$WL/local/tmp/way-instance"
    ;;
debian)
    INSTANCE_DIST=debian
    INSTANCE_ENV="$WL/tools/instance/debian/image.env"
    INSTANCE_SEED="$WL/tools/instance/debian/seed"
    INSTANCE_GUEST="$WL/tools/instance/guest"
    INSTANCE_OUT="$WL/local/build/instance-debian"
    INSTANCE_SCRATCH="$WL/local/tmp/way-instance-debian"
    ;;
*)
    echo "base: WL_INSTANCE_DIST is ubuntu or debian, not ${WL_INSTANCE_DIST:-}" >&2
    exit 2
    ;;
esac
. "$INSTANCE_ENV"
# The Ubuntu file predates bases and names its download folder by the serial alone.
INSTANCE_IMAGE_DIR="${WL_INSTANCE_FOLDER:-instance-$WL_INSTANCE_SERIAL}"
INSTANCE_IMAGE="$WL/local/downloads/$INSTANCE_IMAGE_DIR/$WL_INSTANCE_IMAGE"
INSTANCE_IMAGE_REL="../../downloads/$INSTANCE_IMAGE_DIR/$WL_INSTANCE_IMAGE"

instance_disk_base() {
    _bottom=$(qemu-img info -U --backing-chain "$1" 2>/dev/null | sed -n 's/^image: //p' | tail -n 1)
    if [ -z "$_bottom" ]; then
        echo "base: $1 cannot be read as a disk" >&2
        return 1
    fi
    if [ "$(readlink -f "$_bottom")" != "$(readlink -f "$INSTANCE_IMAGE")" ]; then
        echo "base: $1 is not made from the $INSTANCE_DIST base's image (its chain ends at $_bottom," \
            "not $INSTANCE_IMAGE); choose its base with WL_INSTANCE_DIST" >&2
        return 1
    fi
}
