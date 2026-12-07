#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base (image/build.sh with WL_INSTANCE_DIST=debian): the fresh-root
# builder (unit B3b, slice F3; local/tmp/lead/EXPLORE-freshroot.md). The image's root is NOT this
# builder's own disk: it is installed fresh, from the pinned package list, onto the empty target
# drive the runner attaches (WL_INSTANCE_TARGET: /dev/disk/by-id/virtio-way-target), whose
# partition table and file systems are this project's from the start (image/debian/layout:
# root, an XBOOTLDR boot partition, BIOS boot, an EFI system partition for two unified kernel
# images and the boot manager). Only that drive and the root's archives leave the guest; the
# builder (the hash-pinned Debian cloud instance) is thrown away.
#
# The steps, in order; each a function below. Three are the marked places of other units:
#   builder_tools     the builder's own tools from the pinned snapshot (mmdebstrap, the build
#                     tools); never installed into the root
#   target_disk       the layout's table (image/disklayout.py), the file systems made with their
#                     final labels and identities (kernel/repro-ids), the root mounted at $TARGET
#   PLACE brand-build (unit way-debbrand1): this project's own packages built here into
#                     $BRAND_DEBS, before the bootstrap, which takes them as one more local source
#   bootstrap_root    mmdebstrap of the list into $TARGET, from the lists the snapshot step
#                     verified; the boot partition mounted at $TARGET/boot
#   PLACE guest-build (unit way-guestbld): the general guest build, its destination root $TARGET
#   root_packages     the package step's verify, run in the target root
#   PLACE brand       (unit way-debbrand1): one call of its own script, after the package steps
#   root_configure    this project's files, accounts, units, desktop, in the target root
#   PLACE agentic     (unit way-agfresh): the agentic image's package into the target root; inert
#                     unless the payload carries agentic/ (services/agentic/image.sh stages it)
#   root_kernel       our kernel, its modules and the initrd, in the target root
#   PLACE loader      (unit way-bootnames): the loader onto the target's boot and EFI partitions;
#                     one replaceable step (today Debian's unsigned BIOS GRUB)
#   root_finish       identity, accounts, the shipped state; nothing of the builder left
#   archive_target    the package seal, then the root's and the boot partition's archives
#   finalise_target   the disk made final HERE, with Debian's own tools from the snapshot: the
#                     host's normaliser (image/reproducible.py normalize-target, staged) rebuilds
#                     both file systems from their archives, writes the table, canonicalises the
#                     EFI partition; its result is copied onto the target drive, checked, and its
#                     digest recorded; from it, the shipped qcow2 and its record (the host then
#                     only checks it and reads it)
# The steps that run inside the target root are image/debian/root.sh's, through in_root.
set -euo pipefail
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
# The target drive is the runner's, by its serial; the builder's own disk stays /dev/vda.
TARGET_DRIVE=/dev/disk/by-id/virtio-way-target
TARGET=/var/tmp/way-target
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] &&
    [ -c /dev/way-consent ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] && [ -b "$TARGET_DRIVE" ] &&
    [ "$(readlink -f "$TARGET_DRIVE")" != /dev/vda ] || {
    echo 'WAY-IMAGE FAILED refusing installation outside the builder guest, or without its target drive'; exit 2;
}
started=$(date +%s)
release=$(cat kernel/kernel.release)
[ "$(uname -r)" = "$release" ] || fail 'builder kernel differs from package'
export SOURCE_DATE_EPOCH=$(cat kernel/source-date-epoch)
case "$SOURCE_DATE_EPOCH" in ''|*[!0-9]*) fail 'invalid source date epoch';; esac
. kernel/repro-ids
. kernel/commits
DISK=$(readlink -f "$TARGET_DRIVE")
part() { printf '%s-part%s\n' "$TARGET_DRIVE" "$1"; }
# The package lists into a root, EXACTLY the set the package-source step proved: the names of its
# record ($WAY_RESULTS/archive-list-files, required); the root's list folder then holds those and
# no other file (checked). A script, so that the bootstrap's setup hook runs the same copy.
cat > /run/way-copy-lists <<'COPY'
set -eu
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
lists=$1/var/lib/apt/lists record=${WAY_RESULTS:-/way/results}/archive-list-files
mkdir -p "$lists"
[ -f "$record" ] && [ ! -L "$record" ] && [ -s "$record" ] || fail "no list record $record"
names=$(cat "$record")
for name in $names; do
    case "$name" in */*|.*) fail "an invalid list name: $name";; esac
    [ -f "/var/lib/apt/lists/$name" ] || fail "the list $name is not on the builder"
    # A name already in the root (a link too) is replaced, never written through.
    cp -p --remove-destination "/var/lib/apt/lists/$name" "$lists/$name"
done
# Every direct entry of the root's list folder, whatever its kind: APT's own housekeeping only
# (lock, a regular file; partial and auxfiles, folders), and otherwise exactly the record's
# names, each a regular file and not a link. Checked here, before the bootstrap tool reads them.
wanted=$(printf '%s\n' $names | LC_ALL=C sort)
others=$(find "$lists" -mindepth 1 -maxdepth 1 ! \( -name lock -type f \) ! \( -name partial -type d \) \
    ! \( -name auxfiles -type d \) -printf '%f\n' | LC_ALL=C sort)
[ "$wanted" = "$others" ] || fail "the root's package list folder is not exactly the proven set: $(printf '%s\n' "$others" | grep -vxF "$wanted" | head -3 | tr '\n' ' ')"
for name in $names; do
    [ -f "$lists/$name" ] && [ ! -L "$lists/$name" ] || fail "the list $name in the root is not a regular file"
done
echo "WAY-IMAGE package lists into $1: $(printf '%s\n' $names | grep -c .) files, exactly the proven set"
COPY
copy_lists() { sh /run/way-copy-lists "$1"; }

# A file system of the target is released: unmounted in every mount namespace, so that the kernel
# has written it clean (no needs_recovery, no orphan_present; the normaliser compares its
# superblock). If it is not, the processes whose mount tables still hold it are named and the
# build fails (nothing of the builder is ended).
released() {
    dev=$(readlink -f "$1") name=${dev##*/}
    majmin=$(lsblk -dno MAJ:MIN "$dev" | tr -d ' ')
    case "$majmin" in *[!0-9:]*|'') fail "no device numbers for $dev";; esac
    for wait in 1 2 3 4 5 6 7 8 9 10; do
        [ -e "/sys/fs/ext4/$name" ] || { echo "WAY-IMAGE $name released"; return 0; }
        sleep 1
    done
    for pid in $(grep -l " $majmin " /proc/[0-9]*/mountinfo 2>/dev/null | cut -d/ -f3 | sort -un); do
        echo "WAY-IMAGE $name still mounted for $pid $(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-160)"
    done
    fail "$name is not released: its file system is still mounted somewhere"
}

# This project's own packages (own.list), built in this guest before the bootstrap (brand_build).
# On the results disk, which the target root has bound at the same path (mount_in_root): the
# package step's enforce and seal, run in the root, read their versions from these files
# (packages/debian.py OWN_DEBS), and the host keeps them with the run's results.
BRAND_DEBS=/way/results/way-brand

# The pinned indexes, proved again immediately before each package transaction (the package-source
# step's --recheck): the builder's tools, the bootstrap, the enforce and the seal; inside the
# root the package step rechecks before each of its own transactions (packages/guest.py).
recheck() {
    sh /way/payload/.way-apt-snapshot.sh --recheck "$1" ||
        fail "the package indexes in use are not the pinned ones (before $1)"
}

# The commands of root.sh, inside the target root, with the payload and the results bound in.
in_root() {
    chroot "$TARGET" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C.UTF-8 \
        SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" DEBIAN_FRONTEND=noninteractive WAY_RESULTS=/way/results \
        /bin/sh -c 'cd /way/payload && exec "$@"' in-root "$@"
}
mount_in_root() {
    mkdir -p "$TARGET/way/payload" "$TARGET/way/results"
    mount --bind /way/payload "$TARGET/way/payload"
    mount --bind "$WAY_RESULTS" "$TARGET/way/results"
    mount --bind /dev "$TARGET/dev"
    mount -t proc proc "$TARGET/proc"
    mount -t sysfs sysfs "$TARGET/sys"
    # The package step's AppArmor check reads it (image/packages/guest.py apparmor_check).
    mount -t securityfs securityfs "$TARGET/sys/kernel/security"
    mount -t tmpfs -o mode=755 tmpfs "$TARGET/run"
}
umount_in_root() {
    for place in run sys/kernel/security sys proc dev way/results way/payload; do
        ! mountpoint -q "$TARGET/$place" || umount "$TARGET/$place"
    done
    rmdir "$TARGET/way/payload" "$TARGET/way/results" "$TARGET/way"
}

builder_tools() {
    # The builder's own tools, from the pinned snapshot only (the step above made it the one
    # source and verified its indexes): never installed into the root.
    recheck builder-tools
    # The guest build's tools (unit way-guestbld): the builder's, never part of the new root.
    # libarchive: mke2fs -d loads it to read the root's archive when the normaliser runs here.
    # qemu-utils: exactly the staged version (the tool root's [host-run] one), for the shipped
    # qcow2 this guest writes at the end (finalise_target; tools/guest-qemu-img.sh).
    apt-get install -y --no-install-recommends mmdebstrap make gcc libc6-dev libcurl4-openssl-dev \
        rustc libpam0g-dev libssl-dev libarchive13t64 "qemu-utils=$(cat qemu-utils.version)" \
        > "$WAY_RESULTS/builder-tools.log" 2>&1 || { tail -20 "$WAY_RESULTS/builder-tools.log"; fail 'the builder tools'; }
    sh guest-qemu-img.sh check qemu-utils.version
    # The builder's own identity, for the host's check that none of it is in the image.
    printf 'root_uuid=%s\nroot_partuuid=%s\n' "$(blkid -s UUID -o value /dev/vda1)" \
        "$(blkid -s PARTUUID -o value /dev/vda1)" > "$WAY_RESULTS/builder-ids"
    echo "WAY-IMAGE builder tools: mmdebstrap $(dpkg-query -W -f='${Version}' mmdebstrap)"
}

# BLKRRPART refuses an open partition. The locked first attempt normally excludes udev probes;
# this bounded fallback runs after the lock is released if another opener made it busy.
reread_target() {
    udevadm settle || fail 'udev did not settle before retrying the target partition re-read'
    for attempt in 1 2 3 4 5; do
        if error=$(LC_ALL=C blockdev --rereadpt "$DISK" 2>&1); then
            return 0
        fi
        echo "WAY-IMAGE target partition re-read attempt $attempt/5: $error"
        case "$error" in
            *'Device or resource busy'*) ;;
            *) fail 'the target partition table could not be re-read' ;;
        esac
        [ "$attempt" != 5 ] || break
        udevadm settle || fail 'udev did not settle between target partition re-read attempts'
        sleep 1
    done
    # Name a persistent opener if it is still present. A mount may live in another
    # service's namespace, so inspect every process's mount table as well as open fds.
    disk_name=${DISK##*/}
    devices=$(lsblk -nrpo NAME "$DISK" | tr '\n' ' ') || devices=''
    for path in /sys/block/"$disk_name" /sys/block/"$disk_name"/"$disk_name"*; do
        [ -d "$path/holders" ] || continue
        for holder in "$path"/holders/*; do
            [ -e "$holder" ] || continue
            echo "WAY-IMAGE target device ${path##*/} held by ${holder##*/}"
        done
        [ -f "$path/dev" ] || continue
        majmin=$(cat "$path/dev")
        for mountinfo in /proc/[0-9]*/mountinfo; do
            [ -r "$mountinfo" ] || continue
            grep -q " $majmin " "$mountinfo" 2>/dev/null || continue
            pid=${mountinfo#/proc/}; pid=${pid%/mountinfo}
            echo "WAY-IMAGE target device ${path##*/} mounted for pid $pid"
        done
    done
    for fd in /proc/[0-9]*/fd/*; do
        [ -L "$fd" ] || continue
        opened=$(readlink "$fd" 2>/dev/null) || continue
        case " $devices " in
            *" $opened "*)
                pid=${fd#/proc/}; pid=${pid%%/*}
                command=$({ tr '\0' ' ' < "/proc/$pid/cmdline" | cut -c1-160; } 2>/dev/null) || command=''
                echo "WAY-IMAGE target device $opened open by pid $pid fd ${fd##*/} $command"
                ;;
        esac
    done
    fail 'the target partition table remained busy after 5 re-read attempts'
}

target_disk() {
    # The table of the layout, its identifiers from the two commits (the writer is the host's own).
    [ "$(blockdev --getsize64 "$DISK")" = "$(python3 -I disklayout.py check layout >/dev/null && \
        python3 -I -c 'import sys; sys.path.insert(0, "."); import disklayout; print(disklayout.load("layout")["disk"])')" ] ||
        fail 'the target drive is not the size of the layout'
    # A close after the GPT write starts udev's probes. As with the final writer, keep the
    # whole-disk lock through the write, verification and kernel re-read so probes wait.
    udevadm settle || fail 'udev did not settle before writing the target partition table'
    if flock -x "$DISK" sh -c '
        python3 -I disklayout.py write "$1" layout "$2" "$3" &&
        python3 -I disklayout.py verify "$1" layout "$2" "$3" || exit 1
        if error=$(LC_ALL=C blockdev --rereadpt "$1" 2>&1); then exit 0; fi
        printf "%s\n" "$error" >&2
        case "$error" in *"Device or resource busy"*) exit 2;; *) exit 1;; esac
    ' sh "$DISK" "$outer_commit" "$kernel_commit"; then
        :
    else
        status=$?
        [ "$status" -eq 2 ] || fail 'the target partition table was not written, verified and re-read'
        echo 'WAY-IMAGE initial locked partition re-read busy; retrying after udev settles'
        reread_target
    fi
    udevadm settle || fail 'udev did not settle after the target partition re-read'
    for number in 1 2 3 4; do
        [ -b "$(part "$number")" ] || fail "no partition $number on the target drive"
    done
    # The file systems with their final labels and identities, made as the host rebuilds them
    # (this project's mke2fs.conf and features; image/reproducible.py), so nothing is renamed later.
    export MKE2FS_CONFIG=/way/payload/mke2fs.conf
    features=$(cat mke2fs.features)
    mkfs.ext4 -q -F -t ext4 -b 4096 -I 256 -L waylinux-root -U "$root_uuid" -O "$features" \
        -E lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0 "$(part 1)"
    mkfs.ext4 -q -F -t ext4 -b 4096 -I 256 -L waylinux-boot -U "$boot_uuid" -O "$features" \
        -E lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0 "$(part 2)"
    mkfs.vfat -F 32 -n WAYLINUXEFI "$(part 4)" > "$WAY_RESULTS/esp-mkfs.log" 2>&1 || fail 'EFI partition not made'
    echo "WAY-IMAGE root features after mkfs: $(dumpe2fs -h "$(part 1)" 2>/dev/null | sed -n 's/^Filesystem features: *//p')"
    unset MKE2FS_CONFIG
    mkdir -p "$TARGET"
    # The target's mounts must not propagate: the builder's sandboxed services (udevd, resolved,
    # networkd, logind: mount namespaces of their own, slaves of this one) received the root's
    # mount and kept it after its umount, so its file system was never written clean (the
    # normaliser refused its superblock). The mount point is a private mount of its own first.
    mount --bind "$TARGET" "$TARGET"
    mount --make-private "$TARGET"
    mount "$(part 1)" "$TARGET"
    echo "WAY-IMAGE target disk: $(python3 -I disklayout.py check layout | tr '\n' ';')"
}

bootstrap_root() {
    # The list's standard kind, each at the snapshot's candidate (the pinned indexes make it one).
    awk '!/^#/ && NF && (NF == 1 || $2 == "standard") { print $1 }' packages/preview.list > /run/way-names
    apt-cache policy $(cat /run/way-names) > /run/way-policy 2>&1
    awk '/^[^ ].*:$/ { name = substr($0, 1, length($0) - 1) } /^  Candidate: / { print name "=" $2 }' /run/way-policy > /run/way-include
    ! grep -q '=(none)' /run/way-include && [ "$(wc -l < /run/way-names)" -eq "$(wc -l < /run/way-include)" ] ||
        fail 'a listed package has no candidate at the snapshot'
    . ./brand/brand.conf
    case "$DEFAULT_HOSTNAME" in ''|*[!a-z0-9-]*) fail 'invalid host name';; esac
    # This project's own packages, when brand_build made any: each its own --include of the one
    # transaction (the list may need what they provide: waylinux-brand provides desktop-base),
    # except waylinux-base-files, which diverts configuration files of base-files: with
    # --variant=custom every --include goes through the tool's essential stage, one forced
    # dpkg --install that unpacks all before it configures any (no Pre-Depends order), and a
    # diversion added there before base-files is configured leaves base-files' new /etc/issue
    # files unplaced and unrecorded (rule N2 of the image check). It is installed by dpkg in the
    # new root once the bootstrap has configured every package (a customize hook), after the pin
    # recheck brand-install.
    set --
    late=
    for deb in "$BRAND_DEBS"/*.deb; do
        [ -f "$deb" ] || continue
        case "${deb##*/}" in
            waylinux-base-files.deb) late=$deb ;;
            *) set -- "$@" "--include=$deb" ;;
        esac
    done
    echo "WAY-IMAGE bootstrap: $# own packages from $BRAND_DEBS${late:+, ${late##*/} after it}"
    if [ -n "$late$*" ]; then
        # The tool's apt runs dpkg chrooted: each --include file must be at its own path inside the
        # new root too ("not accessible from chroot directory" otherwise). A copy there for the one
        # transaction (a setup hook), removed after it with the folders made for it (a customize
        # hook), so none of it ships; enforce and seal read the builder's own files through the
        # results bind (mount_in_root).
        set -- "$@" --setup-hook="mkdir -p \"\$1$BRAND_DEBS\" && cp $BRAND_DEBS/*.deb \"\$1$BRAND_DEBS/\""
        [ -z "$late" ] || set -- "$@" \
            --customize-hook="sh /way/payload/.way-apt-snapshot.sh --recheck brand-install > /run/way-brand-install 2>&1 && chroot \"\$1\" dpkg --install $late"
        set -- "$@" \
            --customize-hook="rm \"\$1$BRAND_DEBS\"/*.deb && rmdir \"\$1$BRAND_DEBS\" \"\$1/way/results\" \"\$1/way\""
    fi
    # The pin is proved for the bootstrap as for every package step: the recheck of the builder's
    # lists right here, which the setup hook then copies into the root unchanged; --skip=update
    # fetches no index, so the bootstrap's solver sees those proven lists and no other.
    recheck bootstrap
    # The tool copies the builder's host name and resolver file into a root that has none, the
    # resolver file before the setup hooks run: the hook writes the root's own host name and
    # replaces that copy with the final link (N5 of the check refuses the builder's).
    mmdebstrap --mode=root --format=directory --variant=custom --include="$(paste -sd, /run/way-include)" "$@" \
        --aptopt='APT::Install-Recommends "false"' --aptopt='APT::Install-Suggests "false"' \
        --dpkgopt=force-unsafe-io --skip=update \
        --setup-hook='sh /run/way-copy-lists "$1"' \
        --setup-hook="mkdir -p \"\$1/etc\" && printf '%s\\n' $DEFAULT_HOSTNAME > \"\$1/etc/hostname\" && ln -sfn ../run/systemd/resolve/stub-resolv.conf \"\$1/etc/resolv.conf\"" \
        trixie "$TARGET" /etc/apt/sources.list.d/way-snapshot.sources > "$WAY_RESULTS/bootstrap.log" 2>&1 ||
        { [ ! -f /run/way-brand-install ] || cat /run/way-brand-install; tail -30 "$WAY_RESULTS/bootstrap.log"; fail 'the bootstrap of the list'; }
    # The hook's recheck line on the console, where the host's console check requires it.
    [ -z "$late" ] || cat /run/way-brand-install
    [ -z "$late" ] || [ "$(dpkg-query --admindir="$TARGET/var/lib/dpkg" -W -f='${db:Status-Abbrev}' waylinux-base-files)" = 'ii ' ] ||
        fail 'waylinux-base-files is not installed after the bootstrap'
    # The tool's own settings, the build's source and the builder's resolver backup do not ship.
    rm -f "$TARGET/etc/apt/apt.conf.d/99mmdebstrap" "$TARGET/etc/dpkg/dpkg.cfg.d/99mmdebstrap" \
        "$TARGET/etc/apt/sources.list.d/0000way-snapshot.sources" "$TARGET/etc/.resolv.conf.systemd-resolved.bak"
    [ -z "$(find "$TARGET/boot" -mindepth 1 -print -quit)" ] || fail 'the bootstrap wrote into /boot'
    mount "$(part 2)" "$TARGET/boot"
    mount_in_root
    echo "WAY-IMAGE bootstrap: $(wc -l < /run/way-include) packages in $(grep -o 'success in [0-9.]* seconds' "$WAY_RESULTS/bootstrap.log")"
}

# PLACE brand-build (unit way-debbrand1). This project's own packages, built here (on the builder,
# from the brand's staged sources) into "$BRAND_DEBS", after target_disk and before
# bootstrap_root, which installs them with the list in its one transaction. Required: the image
# has no build without them (own.list declares both; the host's strict brand check passes only
# with them).
brand_build() {
    [ -f ./debian-brand.sh ] || fail 'the brand step (debian-brand.sh) is not staged'
    sh ./debian-brand.sh build "$TARGET" "$BRAND_DEBS"
}

# PLACE guest-build (unit way-guestbld). The general guest build of this project's programs, with
# its destination root: compiled here, on the builder, with the builder's tools (builder_tools),
# against the libraries the root has at the same versions from the same snapshot, and installed
# into "$TARGET" (its record $TARGET/etc/way/guest-built). Called once, after bootstrap_root and
# before root_packages; nothing else of this script compiles.
guest_build() {
    # Every program of image/programs.policy, compiled here from the staged sources with the
    # builder's tools from the snapshot, installed into the new root with its record
    # (/etc/way/guest-built), which the image check requires.
    [ -f ./guest-build.sh ] || fail 'the guest build (guest-build.sh) is not staged'
    sh ./guest-build.sh "$TARGET"
    [ -s "$TARGET/etc/way/guest-built" ] || fail 'the guest build left no record in the root'
}

root_packages() {
    # The package step's verify in the root (packages/debian.py enforce: nothing unlisted to
    # purge in a fresh root; every package installed, of the list, at the snapshot's version),
    # with the step's verified sources, keyrings and lists, which the seal then withdraws.
    install -d "$TARGET/etc/apt/keyrings"
    cp /etc/apt/sources.list.d/way-snapshot.sources "$TARGET/etc/apt/sources.list.d/"
    cp /etc/apt/keyrings/way-archive.pgp /etc/apt/keyrings/way-security.pgp "$TARGET/etc/apt/keyrings/"
    cp /etc/apt/apt.conf.d/50way-snapshot "$TARGET/etc/apt/apt.conf.d/"
    copy_lists "$TARGET"
    printf '# The package sources of this instance are in /etc/apt/sources.list.d/.\n' > "$TARGET/etc/apt/sources.list"
    install -m 644 guest/way-boot.pref "$TARGET/etc/apt/preferences.d/way-boot.pref"
    recheck enforce
    # The builder may have booted without the profiles that the fresh root ships.
    # Load the fresh root's enabled profiles in the builder's kernel before checking them.
    in_root apparmor_parser --replace --skip-cache /etc/apparmor.d \
        > "$WAY_RESULTS/apparmor-load.log" 2>&1 ||
        { cat "$WAY_RESULTS/apparmor-load.log"; fail 'load the fresh root AppArmor profiles'; }
    in_root python3 -I packages/debian.py enforce
}

# PLACE brand (unit way-debbrand1). One call of the brand's own script, after the package steps
# (root_packages) and before root_configure: both packages installed in "$TARGET", desktop-base
# not, the root's os-release the brand's. Required, as brand_build.
brand() {
    [ -f ./debian-brand.sh ] || fail 'the brand step (debian-brand.sh) is not staged'
    sh ./debian-brand.sh check "$TARGET"
}

root_configure() {
    in_root sh ./root.sh configure
}

# PLACE agentic (unit way-agfresh). The agentic image (services/agentic/image.sh stages the payload's
# agentic/ folder; every other image has none, and this step does nothing): its two programs are
# the guest build's (guest_build compiles the policy's agentic rows when agentic/ is staged, and
# records them), checked here in the root's record; its runtime files, units, examples and its
# manifest (/etc/way/agentic-manifest, by which the image check knows the agentic image) are
# installed into the target root by its own script, after root_configure, before root_finish.
# That script runs as root in the new root, and what it installs is not judged by the image check
# unless it is a program; so first, here (agentic_verify): the script and agentic.manifest each
# exactly once in the payload's manifest with their own digests, and every file of the staged
# agentic/ folder (the script's inputs: it installs from there only) exactly once in
# agentic.manifest with its own digest, each entry with its file. A file added to the folder
# without an entry, a changed file and a duplicate entry are refused before the script runs.
agentic_verify() {
    for file in agentic.manifest agentic/install-guest.sh; do
        # Every line naming the file (its name, then a space or the end) must be the whole entry:
        # 64 hexadecimal digits, two spaces, the name, nothing after; exactly one such line.
        pattern=$(printf '%s' "$file" | sed 's/[.]/[.]/g')
        mentions=$(grep -E "  $pattern( |\$)" manifest) || :
        [ "$(printf '%s\n' "$mentions" | grep -c .)" = 1 ] &&
            printf '%s\n' "$mentions" | grep -Eqx "[0-9a-f]{64}  $pattern" ||
            fail "agentic: $file is not in the payload's manifest exactly once as a whole entry"
        [ "${mentions%%  *}" = "$(sha256sum < "$file" | cut -d ' ' -f 1)" ] ||
            fail "agentic: $file differs from its digest in the payload's manifest"
    done
    [ -s agentic.manifest ] || fail 'agentic: agentic.manifest is empty'
    bad=$(grep -Evx '[0-9a-f]{64}  agentic/[A-Za-z0-9@._/-]+' agentic.manifest | head -n 1) || :
    [ -z "$bad" ] && ! grep -q '/\.\.\?/' agentic.manifest || fail "agentic: an invalid line of agentic.manifest: $bad"
    odd=$(find agentic ! -type f ! -type d | head -n 1)
    [ -z "$odd" ] || fail "agentic: $odd is neither a file nor a folder"
    listed=$(cut -c 67- agentic.manifest | LC_ALL=C sort)
    twice=$(printf '%s\n' "$listed" | uniq -d | head -n 1)
    [ -z "$twice" ] || fail "agentic: $twice is in agentic.manifest more than once"
    files=$(find agentic -type f | LC_ALL=C sort)
    extra=$(printf '%s\n' "$files" | grep -vxF "$listed" | head -n 1) || :
    [ -z "$extra" ] || fail "agentic: $extra has no entry in agentic.manifest"
    missing=$(printf '%s\n' "$listed" | grep -vxF "$files" | head -n 1) || :
    [ -z "$missing" ] || fail "agentic: $missing is in agentic.manifest but not staged"
    while read -r digest path; do
        [ "$(sha256sum < "$path" | cut -d ' ' -f 1)" = "$digest" ] ||
            fail "agentic: $path differs from its digest in agentic.manifest"
    done < agentic.manifest
    # The two programs are the guest build's alone: a staged one would replace it.
    [ ! -e agentic/way-agentic ] && [ ! -e agentic/console-drain ] ||
        fail 'agentic: a program is staged in agentic/ (on this base they are built in the guest)'
    echo "WAY-AGENTIC payload verified: $(grep -c . agentic.manifest) files of agentic/ by agentic.manifest; it and the installer by the manifest"
}

agentic() {
    [ -d agentic ] || return 0
    agentic_verify
    for path in /usr/lib/way-agentic/way-agentic /usr/lib/way-agentic/console-drain; do
        grep -q "^[0-9a-f]\{64\}  $path\$" "$TARGET/etc/way/guest-built" ||
            fail "the agentic program $path is not in the guest build's record"
    done
    echo 'WAY-AGENTIC programs built in the guest: way-agentic console-drain'
    in_root sh ./agentic/install-guest.sh --image || fail 'the agentic image package'
}

root_kernel() {
    # Our kernel's modules, from the read-only modules drive mounted on the builder's own
    # /lib/modules/<release>, copied into the root; samples and test modules stay out.
    [ ! -e "$TARGET/usr/lib/modules/$release" ] || fail 'the root already has modules of our release'
    mkdir -p "$TARGET/usr/lib/modules"
    cp -R "/lib/modules/$release" "$TARGET/usr/lib/modules/$release"
    rm -rf "${TARGET:?}/usr/lib/modules/${release:?}/kernel/samples"
    sed -i '/^kernel\/samples\//d' "$TARGET/usr/lib/modules/$release/modules.order"
    in_root sh ./root.sh kernel
}

# PLACE loader (unit way-bootnames). The loader, onto the target's boot partition ($TARGET/boot,
# XBOOTLDR) and EFI system partition (for two unified kernel images and the boot manager), and
# the BIOS boot partition. One replaceable step; the Secure Boot image builds on this layout.
loader() {
    # Today: Debian's unsigned BIOS GRUB (the named exception of decision 9 on this base), its
    # core in the BIOS boot partition, its files on the boot partition; the EFI partition empty.
    mkdir -p "$TARGET/etc/default/grub.d"
    cat > "$TARGET/etc/default/grub.d/99-way-image.cfg" <<'GRUB'
GRUB_DEFAULT=0
GRUB_TIMEOUT=1
GRUB_TIMEOUT_STYLE=menu
GRUB_TERMINAL='console serial'
GRUB_SERIAL_COMMAND='serial --unit=0 --speed=115200'
GRUB_CMDLINE_LINUX='console=tty0 console=ttyS0,115200 security=apparmor panic=-1 sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400'
GRUB_CMDLINE_LINUX_DEFAULT='quiet splash plymouth.ignore-serial-consoles'
GRUB_DISABLE_OS_PROBER=true
GRUB_DISABLE_RECOVERY=true
GRUB
    [ -z "$(find "$TARGET/etc/default/grub.d" -mindepth 1 ! -name 99-way-image.cfg -print -quit)" ] ||
        fail "GRUB settings of no owner: $(ls "$TARGET/etc/default/grub.d")"
    in_root grub-install --target=i386-pc --core-compress=none --boot-directory=/boot "$DISK" \
        > "$WAY_RESULTS/grub-install.log" 2>&1 || { cat "$WAY_RESULTS/grub-install.log"; fail 'grub-install'; }
    in_root update-grub > "$WAY_RESULTS/update-grub.log" 2>&1 || { cat "$WAY_RESULTS/update-grub.log"; fail 'update-grub'; }
    cfg=$TARGET/boot/grub/grub.cfg
    [ "$(in_root grub-probe --target=fs_uuid /boot/grub)" = "$boot_uuid" ] || fail 'GRUB is not on the boot partition'
    grep -q "vmlinuz-$release root=UUID=$root_uuid " "$cfg" && ! grep -q 'PARTUUID' "$cfg" ||
        fail 'the boot entry does not name the root file system by its final UUID'
    first_kernel=$(sed -n 's/^[[:space:]]*linux[[:space:]].*\/vmlinuz-\([^[:space:]]*\).*/\1/p' "$cfg" | head -1)
    [ "$first_kernel" = "$release" ] || fail "default kernel is $first_kernel"
    # The Secure Boot image (image/secureboot/build-debian.sh stages secureboot/): its boot chain made and
    # signed here, in the guest, with Debian's tools: the kernel, systemd-boot and the UKI on the
    # EFI partition, and the firmware files (image/secureboot/debian-loader.sh).
    [ -d secureboot ] || return 0
    sh ./secureboot/loader.sh "$TARGET" "$(part 4)" "$release" "$root_uuid" || fail 'the Secure Boot boot chain'
}

root_finish() {
    in_root sh ./root.sh finish
}

archive_target() {
    # The last package change is behind: the seal (the archive entries disabled, the refusals,
    # the step's sources, keyrings and lists withdrawn) runs in the root.
    recheck seal
    in_root python3 -I packages/debian.py seal
    rm -f "$TARGET/etc/apt/keyrings/way-archive.pgp" "$TARGET/etc/apt/keyrings/way-security.pgp"
    rmdir "$TARGET/etc/apt/keyrings" 2>/dev/null || :
    in_root apt-get clean
    umount_in_root
    mkdir -p "$TARGET/var/log/journal"
    [ ! -d "$TARGET/var/lib/logrotate" ] || touch -m -d "@$SOURCE_DATE_EPOCH" "$TARGET/var/lib/logrotate"
    sh guest/scheduler.sh masks "$WAY_RESULTS"
    # The archives as image/debian/archive.sh made them (the same tar settings, the same
    # excludes); the root's is of its own file system alone (the boot partition is the other).
    tar --one-file-system --sort=name --numeric-owner --format=posix \
        --pax-option=delete=atime,delete=ctime \
        --mtime="@$SOURCE_DATE_EPOCH" --clamp-mtime --xattrs --acls \
        -C "$TARGET/boot" -cf - . | gzip -n -1 > "$WAY_RESULTS/boot.tar.gz"
    fstrim "$TARGET/boot" || :
    umount "$TARGET/boot"
    # The root's archive with the boot partition unmounted: its /boot is the root's own folder
    # (the mount point, as the normaliser finds it in the root's file system), not the top of the
    # boot partition.
    find "$TARGET/var/log" -mindepth 1 -maxdepth 1 -type d -printf 'var/log/%P\0' | LC_ALL=C sort -z > /run/way-log-dirs
    tar --one-file-system --sort=name --numeric-owner --format=posix \
        --pax-option=delete=atime,delete=ctime \
        --mtime="@$SOURCE_DATE_EPOCH" --clamp-mtime --xattrs --acls \
        --exclude-from=archive-excludes \
        -C "$TARGET" -cf - . --no-recursion --null -T /run/way-log-dirs |
        gzip -n -1 > "$WAY_RESULTS/root.tar.gz"
    fstrim "$TARGET" || :
    df -BM --output=size,used,avail "$TARGET" | tail -1 | sed 's/^/WAY-IMAGE root MiB: /'
    umount "$TARGET"
    umount "$TARGET"  # the private mount point itself
    sync
    released "$(part 2)"
    released "$(part 1)"
    echo "WAY-IMAGE root features after the root: $(dumpe2fs -h "$(part 1)" 2>/dev/null | sed -n 's/^Filesystem features: *//p')"
    echo "WAY-IMAGE boot features after the root: $(dumpe2fs -h "$(part 2)" 2>/dev/null | sed -n 's/^Filesystem features: *//p')"
    echo 'WAY-IMAGE deterministic archives complete'
}

finalise_target() {
    # A working tree of the normaliser on the results disk (the builder's own disk is too small for
    # its scratch): its code as staged, its scratch in local/; its tools Debian's e2fsprogs in
    # /usr/sbin (image/compare_ext4.py E2FSPROGS_DIR in the guest: no link on the results disk,
    # whose read-back refuses links).
    work=/way/results/way-normalise
    rm -rf /way/results/way-normalise
    mkdir -p "$work/image" "$work/tools" "$work/local"
    cp normalise/reproducible.py normalise/compare_ext4.py normalise/disklayout.py mke2fs.conf "$work/image/"
    cp normalise/bounded.py "$work/tools/"
    mv "$WAY_RESULTS/root.tar.gz" "$WAY_RESULTS/boot.tar.gz" "$work/local/"
    cp layout archive-excludes "$work/local/"
    echo "WAY-IMAGE finalise tools: $(dpkg-query -W -f='${Package} ${Version}, ' e2fsprogs libarchive13t64 dosfstools python3 util-linux coreutils)"
    started_final=$(date +%s)
    # Not -I: the normaliser imports its siblings (compare_ext4, disklayout) from its own folder,
    # this project's staged copy; the environment's and the user's Python paths stay ignored.
    WL_NORMALISE_IN_GUEST=1 python3 -E -s -B "$work/image/reproducible.py" normalize-target "$TARGET_DRIVE" "$work/local/layout" \
        "$work/local/root.tar.gz" "$work/local/boot.tar.gz" "$work/local/final.raw" "$SOURCE_DATE_EPOCH" \
        "$outer_commit" "$kernel_commit" "$work/local/archive-excludes" > "$WAY_RESULTS/normalise.log" 2>&1 ||
        { cat "$WAY_RESULTS/normalise.log"; fail 'the disk was not made final'; }
    sed 's/^/WAY-IMAGE normalise: /' "$WAY_RESULTS/normalise.log" | grep -E 'PASS|normalised|named' || :
    WL_NORMALISE_IN_GUEST=1 python3 -E -s -B "$work/image/reproducible.py" scan-target "$work/local/final.raw" "$work/local/layout" \
        "$outer_commit" "$kernel_commit" "$(blkid -s UUID -o value /dev/vda1)" "$(blkid -s PARTUUID -o value /dev/vda1)" ||
        fail 'an identifier of the builder is in the final disk'
    # The final bytes onto the target drive: zeroed whole first, then every block that is not zero.
    # The zero, the write and the one re-read of the table, all under one exclusive lock on the
    # whole disk (util-linux flock), which systemd-udevd honours (systemd.io/BLOCK_DEVICE_LOCKING):
    # while it is held, udevd re-reads no table (its own re-read on a close after a write takes
    # the lock without waiting first, and skips the re-read when it cannot) and runs no event of
    # the disk or its partitions (they wait until the lock is released). Without it, the re-read
    # that blkdiscard's close starts could land while dd had written the primary GPT but not yet
    # the backup at the disk's end, and the kernel logged "Alternate GPT is invalid" (a
    # priority-4 record the boot judge rightly fails). The re-read is inside the lock: after the
    # lock, udevd's probes hold the partitions open, and a re-read then fails with EBUSY. The
    # kernel's re-read (BLKRRPART) does not look at BSD locks: it refuses only while a partition
    # is open or the disk is claimed exclusively, which nothing does while the lock is held. udev
    # settles first (nothing of the earlier steps still probing) and right after the lock (the
    # events of the re-read, and any that waited, done before the disk is read back).
    udevadm settle
    flock -x "$DISK" sh -c 'blkdiscard -z "$1" && dd if="$2" of="$1" bs=4M conv=sparse,notrunc,fsync status=none && blockdev --rereadpt "$1"' \
        sh "$DISK" "$work/local/final.raw" || fail 'the final disk was not written onto the target drive'
    udevadm settle
    sync
    final=$(sha256sum "$work/local/final.raw" | cut -d' ' -f1)
    written=$(head -c "$(blockdev --getsize64 "$DISK")" "$DISK" | sha256sum | cut -d' ' -f1)
    [ "$final" = "$written" ] || fail 'the target drive does not hold the final disk'
    printf 'sha256 %s size %s\n' "$final" "$(blockdev --getsize64 "$DISK")" > "$WAY_RESULTS/target-disk.sha256"
    # The shipped qcow2, written here from the final disk with the pinned qemu-utils, and its
    # record; the host only checks it, reads it and moves it into place. The archives are not
    # needed any more: removed first, so that the results disk holds the final disk and the qcow2.
    rm -f "$work/local/root.tar.gz" "$work/local/boot.tar.gz"
    sh guest-qemu-img.sh ship "$WAY_RESULTS/way-image.qcow2.sha256" qemu-utils.version \
        -O qcow2 -S 4k "$work/local/final.raw" "$WAY_RESULTS/way-image.qcow2"
    rm -rf /way/results/way-normalise
    echo "WAY-IMAGE final disk made in the guest: sha256 $final seconds=$(( $(date +%s) - started_final ))"
}

sh guest/scheduler.sh stop "$WAY_RESULTS"
sh /way/payload/.way-apt-snapshot.sh || fail 'the archive snapshot could not be used'
builder_tools
target_disk
brand_build
bootstrap_root
guest_build
root_packages
brand
root_configure
agentic
root_kernel
loader
root_finish
sh guest/scheduler.sh check "$WAY_RESULTS"
echo "WAY-IMAGE installed kernel=$release seconds=$(( $(date +%s) - started ))"
archive_target
finalise_target
