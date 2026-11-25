# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by the instance scripts once WL is the repository root:
#     . "$WL/tools/instance/base.sh"
#
# The base selector. An instance is made from one distribution's cloud image, its base;
# the Debian base has its own environment file (image pin, root partition, account,
# package archive), seed, prepared disks and scratch folder.
#   WL_INSTANCE_DIST   debian (the only supported base)
# Sets, for the chosen base:
#   INSTANCE_DIST      its name; the runner gives the kernel-log judge the scope base:<name>
#                      and names the base in the run's report
#   INSTANCE_ENV       its environment file (sourced here, so its WL_INSTANCE_* values are set)
#   INSTANCE_SEED      the folder of cloud-init seed files (user-data, network-config)
#   INSTANCE_GUEST     the folder whose files the seed carries under way/ (one for both bases)
#   INSTANCE_OUT       the folder of its prepared disks and seed disk
#   INSTANCE_SCRATCH   its scratch folder (run folders, seed staging)
#   INSTANCE_IMAGE     the pinned image, under local/downloads
#   INSTANCE_IMAGE_REL the same, relative to INSTANCE_OUT (how a prepared disk names it)
# and the base's package-source step, the one contract every payload has for packages ("make the
# pinned snapshot the only package source": sh /way/payload/.way-apt-snapshot.sh, which prints
# WAY-ARCHIVE snapshot=<id> or WAY-ARCHIVE FAILED ...), served by each base's own script:
#   INSTANCE_ARCHIVE_STEP       the script run-instance.sh puts on the payload disk as
#                               .way-apt-snapshot.sh
#   INSTANCE_ARCHIVE_TOOL       a helper it needs beside it (.way-apt-keyring.py), or empty
#   INSTANCE_ARCHIVE_VARIABLES  the environment file's values the step reads, in the order its
#                               record (.way-archive) carries them
#   INSTANCE_ARCHIVE_PINS       the tracked pin file of the indexes it serves:
#                               tools/instance/debian/archive-pins, from which this
#                               file sets WL_ARCHIVE_SNAPSHOT (its snapshot line) and
#                               WL_ARCHIVE_INDEX_PINS (every line but comments and empty ones)
#   INSTANCE_ARCHIVE_CHECK      the host's check of a run's record of the indexes against those
#                               pins (run-instance.sh calls it for every run whose console or
#                               results show the step)
#   INSTANCE_BASE_DISK the name of its prepared base disk in INSTANCE_OUT (the environment
#                      file's WL_INSTANCE_BASE_DISK; "base" when it names none)
# instance_prepared <name>
#   Prints the file name, in INSTANCE_OUT, of the prepared disk a runner is asked for by name
#   (WL_INSTANCE_BASE): the name "base" is the base disk, INSTANCE_BASE_DISK; any other name is
#   itself. So every caller of the base follows the environment file, and a disk of another name
#   is never reached through "base".
# Disks of kernel modules (tools/instance/mk-modules.sh) belong to a kernel build, not to a
# base: they live in local/build/instance.
# instance_image_verified <file>
#   Fails, with the reason on stderr, unless the file has the SHA-256 the environment file pins
#   and, when it pins one, the SHA-512: fetch-image.sh checks a download with it before it is
#   moved into place, and prepare.sh the image before it makes a disk on it.
# instance_disk_base <disk>
#   Fails, with the reason on stderr, unless the disk's chain of backing files ends at the
#   chosen base's pinned image: a disk of another base (or of none) is never booted under
#   this base's root partition, scopes and report.

. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name

# Every package-source value the environment file may set.
INSTANCE_ARCHIVE_ALL="WL_ARCHIVE_URL WL_ARCHIVE_SNAPSHOT WL_ARCHIVE_SUITES WL_ARCHIVE_COMPONENTS
    WL_ARCHIVE_KEY WL_ARCHIVE_SECURITY_URL WL_ARCHIVE_SECURITY_SUITES WL_ARCHIVE_SECURITY_KEY
    WL_ARCHIVE_INDEX_PINS"

case "${WL_INSTANCE_DIST:-debian}" in
debian)
    INSTANCE_DIST=debian
    INSTANCE_ENV="$WL/tools/instance/debian/image.env"
    INSTANCE_SEED="$WL/tools/instance/debian/seed"
    INSTANCE_GUEST="$WL/tools/instance/guest"
    INSTANCE_OUT="$WL/local/build/instance-debian"
    INSTANCE_SCRATCH="$WL/local/tmp/way-instance-debian"
    # Two archives, each under its one key (tools/instance/debian/apt-snapshot.sh).
    INSTANCE_ARCHIVE_STEP="$WL/tools/instance/debian/apt-snapshot.sh"
    INSTANCE_ARCHIVE_TOOL="$WL/tools/instance/debian/keyring.py"
    INSTANCE_ARCHIVE_VARIABLES="WL_ARCHIVE_URL WL_ARCHIVE_SNAPSHOT WL_ARCHIVE_SUITES WL_ARCHIVE_COMPONENTS
    WL_ARCHIVE_KEY WL_ARCHIVE_SECURITY_URL WL_ARCHIVE_SECURITY_SUITES WL_ARCHIVE_SECURITY_KEY
    WL_ARCHIVE_INDEX_PINS"
    # The indexes it serves, pinned (each run compares them in the guest and again here).
    INSTANCE_ARCHIVE_PINS="$WL/tools/instance/debian/archive-pins"
    INSTANCE_ARCHIVE_CHECK="$WL/tools/instance/debian/check-run.sh"
    ;;
*)
    echo "base: WL_INSTANCE_DIST is debian, not ${WL_INSTANCE_DIST:-}" >&2
    exit 2
    ;;
esac
# What an environment file says about its base is its alone: a value the file does not set is
# empty, never one from the caller's environment (where it would redirect the base's
# download folder, account, masked units or package sources).
unset WL_INSTANCE_RELEASE WL_INSTANCE_SERIAL WL_INSTANCE_IMAGE WL_INSTANCE_FOLDER WL_INSTANCE_SITE \
    WL_INSTANCE_SHA512 WL_INSTANCE_SHA256 WL_INSTANCE_SIGNER WL_INSTANCE_ROOT_TYPE \
    WL_INSTANCE_ROOT_PARTUUID WL_INSTANCE_USER WL_INSTANCE_MASKED WL_INSTANCE_BASE_DISK \
    WL_INSTANCE_KERNEL_RELEASE WL_INSTANCE_KERNEL_SHA256 WL_INSTANCE_INITRD_SHA256 $INSTANCE_ARCHIVE_ALL
. "$INSTANCE_ENV"
# The snapshot time and the index pins come from the pin file alone (a missing file leaves both
# empty, and the step and the host's check then refuse the run).
if [ -n "$INSTANCE_ARCHIVE_PINS" ]; then
    WL_ARCHIVE_INDEX_PINS=$(sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$INSTANCE_ARCHIVE_PINS" 2>/dev/null) ||
        WL_ARCHIVE_INDEX_PINS=""
    WL_ARCHIVE_SNAPSHOT=$(printf '%s\n' "$WL_ARCHIVE_INDEX_PINS" | sed -n 's/^snapshot //p' | head -n 1)
fi
INSTANCE_BASE_DISK=${WL_INSTANCE_BASE_DISK:-base}
case "$INSTANCE_BASE_DISK" in
.*|*[!A-Za-z0-9._-]*) echo "base: $INSTANCE_ENV names the base disk $INSTANCE_BASE_DISK, not a plain name" >&2; exit 2 ;;
esac
instance_prepared() {
    case "$1" in base) printf '%s.qcow2\n' "$INSTANCE_BASE_DISK" ;; *) printf '%s.qcow2\n' "$1" ;; esac
}
INSTANCE_IMAGE_DIR="$WL_INSTANCE_FOLDER"
INSTANCE_IMAGE="$WL/local/downloads/$INSTANCE_IMAGE_DIR/$WL_INSTANCE_IMAGE"
INSTANCE_IMAGE_REL="../../downloads/$INSTANCE_IMAGE_DIR/$WL_INSTANCE_IMAGE"

instance_disk_base() {
    _bottom=$(qemu-img info -U --backing-chain "$1" 2>/dev/null | sed -n 's/^image: //p' | tail -n 1)
    if [ -z "$_bottom" ]; then
        echo "base: $1 cannot be read as a disk" >&2
        return 1
    fi
    _bottom_real=$(readlink -f -- "$_bottom" && echo .) || _bottom_real=
    [ -z "$_bottom_real" ] || { _bottom_real=${_bottom_real%?}; _bottom_real=${_bottom_real%?}; }
    _img_real=$(readlink -f -- "$INSTANCE_IMAGE" && echo .) || _img_real=
    [ -z "$_img_real" ] || { _img_real=${_img_real%?}; _img_real=${_img_real%?}; }
    if [ "$_bottom_real" != "$_img_real" ]; then
        echo "base: $1 is not made from the $INSTANCE_DIST base's image (its chain ends at $_bottom," \
            "not $INSTANCE_IMAGE); choose its base with WL_INSTANCE_DIST" >&2
        return 1
    fi
}

instance_image_verified() {
    if [ -z "${WL_INSTANCE_SHA256:-}" ]; then
        echo "base: $INSTANCE_ENV pins no SHA-256 for its image" >&2
        return 1
    fi
    _have=$(sha256sum < "$1" | cut -d' ' -f1) || return 1
    if [ "$_have" != "$WL_INSTANCE_SHA256" ]; then
        echo "base: $1 has the SHA-256 $_have, not the $WL_INSTANCE_SHA256 $INSTANCE_ENV pins" >&2
        return 1
    fi
    if [ -n "${WL_INSTANCE_SHA512:-}" ]; then
        _have=$(sha512sum < "$1" | cut -d' ' -f1) || return 1
        if [ "$_have" != "$WL_INSTANCE_SHA512" ]; then
            echo "base: $1 has the SHA-512 $_have, not the one $INSTANCE_ENV pins" >&2
            return 1
        fi
    fi
}
