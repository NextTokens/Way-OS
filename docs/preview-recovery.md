# Recovering a preview VM from outside

Owner decision 9: the replaceable VM preview carries this project's kernels only, and a VM that
no longer boots can be recovered with a tested procedure that needs nothing from inside it.
This document is that procedure, what it keeps and loses, and its limits. The removal of the
distribution kernel and of the distributor's loaders, and the check that proves it on every
built image, are in [interfaces/way-image.md](interfaces/way-image.md), "Kernel files, what can
boot them".

**Read this first.** This is for the virtual-machine preview only. It does not make the boot
chain completely trusted or enforced (see "Limits" below), and the recovery policy for physical
machines is decided later, at hardware acceptance.

**Update and recovery contract:** This preview has no in-place update or
rollback. A new preview means a new virtual disk and explicit migration of
user data. The “previous” UKI is a copy of the same build, not an older
release. Debian's update timers remain disabled.

## What you need

- The VM's disk file (a qcow2 image). Shut the VM down first: the tool refuses a disk that
  QEMU (a running VM, `qemu-nbd`, another `qemu-img`) has open, by the image lock `qemu-img`
  reports ("Failed to get shared "write" lock"); it cannot see a disk held by another
  hypervisor, or by a QEMU started with `locking=off`.
- Use the pristine image for the **same build and variant** you installed. Keep the
  signed `MANIFEST` from that installation. Verify the candidate download against
  its image name, size and SHA-256, including the reassembled image if the download
  came in parts. For Secure Boot, the same manifest also identifies the enrolled
  `-vars.fd` asset. The VM recipe shows how to check the signer fingerprint and
  verify the bundle. Run the VM on a separate copy of the verified image.
  [Download verification](preview-vm.md)
- Free space beside the output: `boot-chain` makes two raw copies of the disk's virtual size
  (12 GiB each for today's image, sparse where the file system allows) in a temporary folder
  next to the output, plus the output disk; a `.raw` output needs its full virtual size
  (sparse where supported). `save-home` makes one raw copy next to its folder, plus the copied
  files.
- An output folder on a filesystem that supports hard links. `boot-chain` uses a hard link to
  publish the verified disk without replacing another path. If the final destination lacks
  hard-link support, recover into a folder that has it, then copy the finished disk after the
  command succeeds and verify the copy before booting it.
- The repository's pinned Debian tool root at `local/toolroot-debian`, including its
  `qemu-img` wrapper, run as an ordinary user. In an offline reader environment,
  provide the verified pinned Debian package and index cache separately, copy it to
  `local/downloads/debian-toolroot` in the reader's checkout, and run
  `sh tools/fetch-toolroot.sh --offline` there before starting recovery. Build the
  root in that checkout; an assembled root copied from another path will fail its
  location check. Nothing is mounted, no device is opened and nothing inside the
  broken VM is run or needed.
- This repository's `tools/preview-recover.py` and the reader it uses for level 3,
  `tools/readback.py` with `tools/release/ext4.py` (Python 3, no other module), or the plain
  commands they stand for, given under each level. See the consolidated
  [Debian 13 host prerequisites](preview-vm.md#debian-13-host-prerequisites) for exact host
  package names; host-side recovery requires a writable checkout for its pinned Debian tool
  root and Level 3 work folders under `local/tmp`.

## The three levels

| | When | What it does | Kept | Lost |
|---|---|---|---|---|
| 1. Previous UKI | the current unified kernel image (UKI) is damaged or refused | nothing to do: the firmware starts the previous UKI by itself | everything | nothing; the current UKI stays damaged until level 2 |
| 2. Boot chain restore | the VM does not boot at all: both UKIs damaged, GRUB menu or command line broken, boot files lost | replaces the boot chain (BIOS boot code, BIOS boot partition, EFI system partition, boot partition) with the pristine image's | the whole root filesystem: the account and password, the setup choices (`/etc/way/setup`), home folders, the audit journal, anything installed | any change made to the boot or EFI partitions since installation (the preview makes none) |
| 3. Fresh disk | the root filesystem itself is damaged | copies regular files and directories from `/home`, plus `/etc/way/setup` when present, then you install a fresh disk | those copied files and directories, plus the setup record when present, on the host | symbolic links and special files from `/home` (reported as an omitted count), and everything else on the old disk; the account is created again at first boot |

### Level 1: the previous UKI (automatic, Secure Boot preview)

The Secure Boot preview's EFI system partition holds two UKIs, `\EFI\Linux\way.efi` (current)
and `\EFI\Linux\way-previous.efi` (previous), both signed by this project. The preview's
firmware variable file names them as boot entries in that order
(`image/secureboot/boot-entries.sh`). The firmware tries the current one; when it cannot load
it or its signature does not verify (a damaged file, an altered command line, kernel or
initrd), it says so on the console and starts the previous one (as the preview stack's guest
runs showed: `BdsDxe: failed to load Boot0000 "file way.efi" from \EFI\Linux\way.efi: Access Denied -- rejected probably by Secure Boot`, then `BdsDxe: starting Boot0001 "file way-previous.efi" from
\EFI\Linux\way-previous.efi`; which entry number each has is the variable store's business,
and no test depends on it). A store without these entries (a fresh firmware variable file) starts the
removable path `\EFI\BOOT\BOOTX64.EFI`, systemd-boot signed by this project, which boots the
current UKI and offers both in its menu (hold a key while it starts).

The first preview has no earlier release: its previous slot holds **the same UKI** (built
once, signed twice). It therefore recovers a damaged *file*, not a faulty *kernel*: a kernel
that fails to boot fails in both slots, and then level 2 or 3 applies.

Where it works: with the preview's own variable file and Secure Boot on (`secure` mode), the
firmware's signature check refuses a damaged UKI. With Secure Boot off (`uefi` mode) nothing is
verified, so a damaged UKI may start and fail later; with BIOS, the Secure Boot image boots
through GRUB, which has no fallback. Both then need level 2.

### Level 2: restore the boot chain from the pristine image

```sh
python3 tools/preview-recover.py boot-chain broken.qcow2 way-preview.qcow2 repaired.qcow2
```

`repaired.qcow2` is the broken disk with its boot chain copied from the pristine image; start
the VM on it (keep `broken.qcow2` until it does). A `.raw` output is also accepted and contains
a raw disk of the same virtual size; give the output its intended lowercase `.qcow2` or `.raw`
suffix. Other suffixes are refused. The tool publishes the output only after checking its format
and virtual size. Before copying boot data, the tool compares the virtual disk sizes,
GPT partition types, identifiers and extents, and the ext4 root filesystem UUID.
The Debian builder derives these identifiers from the source revisions. The standard
BIOS and Secure Boot images can have the same identifiers and different boot files.
If the installed root has a readable build record at `/etc/way/image-manifest`,
the pristine image must contain the same record. Recovery stops before copying
boot data if the records differ or the pristine record is unavailable. An older or
damaged installed root can lack a readable record. In that case the tool reports
that it could check only the layout and root UUID. Use the signed download
manifest from the original installation to verify the exact recovery image.

The tool also refuses links, devices, an existing output, a disk in use and a damaged
primary GPT header or partition table. A checksum failure prevents it from checking
the original partition layout. Such a disk was installed with the pristine
image's layout, so the plain commands below still apply with the sector numbers read from the
pristine copy (`/usr/sbin/sgdisk -p pristine.raw`, since Debian 13 installs `sgdisk` under
`/usr/sbin`, outside a non-root user's default `PATH`), and copying sectors 0 to 33 from it as well
(`dd if=pristine.raw of=broken.raw bs=512 count=34 conv=notrunc`) restores the primary table;
the root filesystem's identity is then yours to check. If that filesystem is damaged too,
level 3 applies; its plain command needs only the root partition's byte offset, read
from the pristine copy in the same way. For the Secure Boot preview, also copy the published firmware variable
file over the VM's if the firmware's settings may have changed (the boot entries and the keys
live there, not on the disk).

What it does, as plain commands (the sector numbers are the image's own; read them from
`/usr/sbin/sgdisk -p`, and check the two tables are the same first):

```sh
qemu-img convert -O raw broken.qcow2 broken.raw
qemu-img convert -O raw way-preview.qcow2 pristine.raw
/usr/sbin/sgdisk -p broken.raw; /usr/sbin/sgdisk -p pristine.raw   # must be identical
dd if=pristine.raw of=broken.raw bs=440 count=1 conv=notrunc       # BIOS boot code
# for each of: BIOS boot partition, EFI system partition, boot partition (start S, end E):
dd if=pristine.raw of=broken.raw bs=512 skip=S seek=S count=$((E - S + 1)) conv=notrunc
rm -f pristine.raw                                                 # free raw scratch before converting
qemu-img convert -O qcow2 broken.raw repaired.qcow2
```

(The tool also compares the root filesystem's UUID, which the plain commands leave to you.)

### Level 3: keep a copy of the home folders, then start fresh

From a writable repository root, save this block as a shell script (or pass it to `sh -s --`) and give it
the kept run folder under `local/tmp` printed by the [VM recipe](preview-vm.md) (or use the
two-argument form below if your kept run folder lives outside `local/`, such as under
`WAY_PREVIEW_WORKDIR`). That folder holds
both the broken VM disk (`installed.qcow2`) and the previously verified pristine image
(`medium.qcow2`). The script leaves both inputs untouched, creates a fresh private (`0700`)
recovery folder under `local/tmp` on each run so earlier outputs are never overwritten, saves
`/home` (and `/etc/way/setup` when present), installs a fresh 12 GiB replacement disk through
`image/install.py`, and compares the virtual disk contents against the pristine medium.

```sh
#!/bin/sh
set -eu
if [ "$#" -eq 1 ]; then
    vm_run=${1%/}
    broken=$vm_run/installed.qcow2
    pristine=$vm_run/medium.qcow2
elif [ "$#" -eq 2 ]; then
    broken=$1
    pristine=$2
else
    echo 'usage: recover-fresh.sh <kept-preview-vm-folder> | <broken.qcow2> <local-pristine.qcow2>' >&2
    exit 2
fi
test -f "$broken"
test -f "$pristine"
WL=$(pwd -P)
. "$WL/tools/toolroot-path.sh"
mkdir -p local/tmp
out=$(mktemp -d local/tmp/preview-recover.XXXXXX)
chmod 700 "$out"
out=$(CDPATH= cd -- "$out" && pwd -P)
printf 'Recovery folder: %s\n' "$out"
python3 tools/preview-recover.py save-home "$broken" "$out/saved-home"
qemu-img create -f qcow2 "$out/fresh.qcow2" 12G
python3 image/install.py "$pristine" "$out/fresh.qcow2"
qemu-img compare "$pristine" "$out/fresh.qcow2"
```

The script prints the new recovery folder path (`local/tmp/preview-recover.XXXXXX` inside this
checkout). Inside that folder:
- `saved-home/home` holds the rescued home folders and, when `/etc/way/setup` is present,
  `saved-home/etc-way/setup` holds the setup record. When `/etc/way/setup` is absent (for example
  after an interrupted setup or on an older disk), `save-home` copies `/home` alone and reports
  `/etc/way/setup is absent` in its last line; `saved-home/etc-way` is not created.
- `fresh.qcow2` is the fresh replacement disk, verified by `image/install.py` and matched against
  the pristine medium by `qemu-img compare`. Keep the old `installed.qcow2` and `saved-home` until
  the replacement disk starts and you have copied what you need into the new account.

`image/install.py` accepts only private (`nlink == 1`), regular, standalone `qcow2` files under
this checkout's `local/`, with no symbolic links on their path, and refuses to overwrite a
non-blank target. If your verified pristine image lives outside this checkout's `local/` (for
example in a separate `WAY_PREVIEW_WORKDIR` run folder, a download folder, or another checkout)
or has extra hard links, keep the original download unchanged: create a private folder under
`local/tmp` (`mktemp -d local/tmp/preview-medium.XXXXXX` and `chmod 700`), copy the verified
pristine image into it as a regular file (`cp -- ...`), check that copy's SHA-256 against the
signed `MANIFEST`, and pass the broken disk path (which may remain in your `WAY_PREVIEW_WORKDIR`
run folder) and that private copy under `local/tmp` as the script's two arguments.

Only regular files and folders are copied, within fixed bounds (the byte bounds are the root
filesystem's size). If `/home` is missing or not a folder, an existing `/etc`, `/etc/way` or
`/etc/way/setup` has the wrong kind or cannot be read, or the filesystem is refused, nothing is
copied and one line says why.
Four things to know about the copy:
- Symbolic links, pipes, sockets and devices are not copied, and only their number is reported, in the
  last line (nothing is said when there are none): a setting kept in your home folder as a link (a
  linked configuration file, say) does not come back, and you are not told which one it was.
- The disk is read as it stands: a journal the broken VM did not finish writing is not replayed
  (the last line then says `the disk's journal was not finished`), so the last changes made
  before a crash can be missing from the copy. Such a disk can also be refused as a whole: when
  a folder still names a file the unfinished journal had already freed, the tool copies nothing
  and says `refused: the root filesystem was not read, nothing was copied: an entry names the
  freed inode <number>`. Nothing is copied from a disk in that state on purpose. If the VM still
  starts, starting it and shutting it down cleanly finishes the journal, and the copy can then
  be made again.
- Every copied file and folder gets its owner's read and write (and a folder its search)
  permission, and loses group and world write: nothing in the copy is writable by others.
  Owners, set-id and sticky bits are not kept.
- A file with holes (parts never written, such as a disk image or a database file) keeps them:
  it takes on the host only what was written, though its size is the full one. A later copy
  that does not keep holes (to another drive, some backup tools) can need the full size.

The fresh disk asks for the account and the two consent questions again at first boot. Plain
equivalent, on the raw copy made as in level 2, with the tool's own reader and bounds (the tool
also checks first that `/home` is a folder, and that `/etc/way/setup` is either a regular file
under folder parents or genuinely absent; omit `/etc/way/setup etc-way/setup` when the record is
absent):

```sh
python3 tools/readback.py --skip-special --offset <root partition byte offset> \
    --entries 1000000 --depth 64 --directory 16777216 --metadata 2147483648 --seconds 3600 \
    --path 3072 broken.raw saved-home /home home /etc/way/setup etc-way/setup
```

## First boot refused

The first-boot setup (`docs/interfaces/way-image.md`, "The setup screen") never deletes an
account it did not make in the attempt that was interrupted. When it finds a set-up system
without a readable setup record, it refuses to start, keeps every account and home folder,
and says on the serial console `... refusing startup and keeping every account
(docs/preview-recovery.md, "First boot refused")`; neither the login screen nor a login prompt
starts. The causes: accounts of a setup (`wayuser`, or a member of `way-prompt-desktop`)
without `/etc/way/setup`; a record that exists but cannot be read; an unreadable
`/etc/way/setup.pending`, or one that does not show an account to be the attempt's own (another
uid, a home folder of another device, inode or birth time, a home whose birth time cannot be
read, another shadow day, or a planned account that exists without having been noted as made, as a
crash right after a `useradd` leaves it); an account it could not remove. Nothing is deleted
in any of these cases, not even the accounts the marker does prove.

Recovery is [level 3 above](#level-3-keep-a-copy-of-the-home-folders-then-start-fresh), from
outside the VM, run from a writable repository root against the kept run folder under `local/tmp`
(or, if the VM run folder lives under a separate `WAY_PREVIEW_WORKDIR`, against its
`installed.qcow2` and a private verified pristine copy under `local/tmp`).

When `/etc/way/setup` is absent, `save-home` copies `/home` alone and reports that the record is
absent. When `/etc/way/setup` is still there as a regular file that first boot could not accept,
`save-home` copies it too. `save-home` still refuses a record that is not a regular file, a
non-folder `/etc` or `/etc/way`, or an unreadable record; if you still need `/home` alone in that
case, convert the disk to raw and find the root partition byte offset as in level 2, then run the
plain reader on `/home` alone:

```sh
python3 tools/readback.py --skip-special --offset <root partition byte offset> \
    --entries 1000000 --depth 64 --directory 16777216 --metadata 2147483648 --seconds 3600 \
    --path 3072 broken.raw saved-home /home home
```

The fresh disk (`fresh.qcow2` in the new recovery folder under `local/tmp`) asks the questions
again at first boot; copy what you need from `saved-home/home` inside that recovery folder into
the new account afterwards. Nothing is repaired inside the refused VM: a record written back
by hand would have to match the choices the accounts were made under, which this tool cannot know.

## Chosen, and not chosen

Chosen: the firmware's own fallback between two signed UKIs (level 1), and repair or
replacement from the host with only `qemu-img` and the pristine image (levels 2 and 3), because
they need nothing from inside the VM, no second image to publish and keep current, and no root
login (the preview's account is not an administrator and root is locked).

Considered and not chosen as the procedure:
- **A snapshot before first boot** (`qemu-img snapshot -c pristine vm.qcow2`, restored with
  `qemu-img snapshot -a pristine vm.qcow2`). Sound advice, but it helps only those who took it,
  loses everything since the first boot, and is specific to qcow2 and QEMU.
- **A helper VM** (the project's small guest, or a second copy of the preview) with the broken
  disk attached. It does what level 2 does, but needs a rescue image to publish, sign and keep
  current, and root inside it; the host-side copy needs neither.
- **A separate data disk.** The preview has one disk; splitting `/home` onto a second one is a
  change to the image, not to recovery, and is left to the installer work.

## What the image gave up with the distribution kernel

Before decision 9 every image also carried the distribution's kernel, its 72 MB initrd and its
modules, bootable from GRUB's menu (BIOS) or its command line (UEFI, through the distributor's
shim). That was a second way in when this project's kernel failed. It is gone, on purpose:
- a kernel of ours that does not boot is no longer bypassed by booting the distribution's; the
  first preview's previous UKI is the same kernel, so such a failure needs level 2 or 3, and a
  kernel that fails in every build needs a new preview;
- no hardware the distribution kernel drives and ours does not (the preview targets virtual
  machines; see the product kernel's hardware table in the release plan) can be used through it;
- the distributor's ZFS modules, its headers and its kernel meta packages are gone, and an APT
  pin (`image/debian/way-boot.pref`, Debian's; the earlier base's `image/guest/way-boot.pref` left
the tree with it) refuses them and the distributor's Secure Boot loaders in
  any later install or upgrade; installing one by hand with `dpkg -i` as root is still possible
  and would be a deliberate act, not an upgrade;
- the distributor's signed firmware-update program goes with `fwupd-signed` (its EFI binary,
  which applies firmware capsules at the next boot under Secure Boot): fwupd can no longer
  update firmware through capsules on the preview. It is moot in a VM (the firmware is the
  hypervisor's, and the image masks `fwupd-refresh.timer`), and it is listed for completeness;
  physical machines are decided at hardware acceptance;
- the Secure Boot preview boots only with its own variable store (or with Secure Boot off): it
  no longer carries a Microsoft-signed shim, so firmware that trusts only Microsoft's keys
  refuses it. Physical machines, which need that, are decided at hardware acceptance.

## Limits

- **No complete, enforced boot trust is claimed.** What is verified today, per image kind:
  the standard and agentic images (BIOS GRUB) verify nothing at boot: GRUB, its configuration,
  the kernel, the initrd and the command line are unsigned, modules are unsigned and there is
  no lockdown; the build-time check proves which files ship, not what boots later. The Secure
  Boot and release images, in `secure` mode with their own variable store, have the firmware
  verify the UKI (kernel, initrd, command line, `.osrel` together) or the project-signed
  systemd-boot and then the UKI, against this project's certificate only; the kernel then
  enforces module signatures and integrity lockdown. Not verified there: the root filesystem
  and everything in it, the BIOS path's GRUB menu, the firmware variable store itself (the VM's
  owner can rewrite it, keys included), systemd-boot's `loader.conf` on the EFI partition, and
  which project-signed UKI starts: any UKI signed with the key and not revoked boots (no
  revocation is published for the preview and there is no anti-rollback), which is also what
  lets the previous slot work. systemd-boot is the distributor's build of it, signed by this
  project: its code is trusted, the distributor's keys are not. Measured boot records
  what ran; nothing here enforces a measurement.
- **Physical machines** get their recovery policy at hardware acceptance (decision 9). Nothing
  here was tried on hardware.
- **No update rollback.** Level 1 falls back between two files of the same build,
  level 2 copies the image you installed, and level 3 starts again.
- The fallback is the firmware's: OVMF in these tests. Another hypervisor's firmware may treat
  a refused boot entry differently; level 2 does not depend on it.

## Test

On the host, without a guest: `python3 tests/way-recovery/host.py` builds small disks and
checks the tool and published level 3 recipe: the boot chain copied, the root partition kept byte
for byte, another build's disk, an existing output and a link refused, a disk held open (by
`qemu-nbd` serving it on a UNIX socket, which takes the same image lock a running QEMU holds)
refused for both commands with nothing written, `/home` saved, and repeated level 3 recovery and
reinstall runs from repository root leaving inputs and earlier outputs intact.

`tests/way-recovery/run.sh` breaks an installed preview on purpose and recovers it by this
document, judged from outside; every boot that reaches the login ends in a judged power-off
(`tools/judge-boot.sh`), boots that start no kernel, or that panic on purpose, are said to be
unjudged. A heavy-lane command:

```sh
flock local/locks/lane-heavy.lock sh tests/way-recovery/run.sh uki    # Secure Boot preview
flock local/locks/lane-heavy.lock sh tests/way-recovery/run.sh grub   # standard image
```

`uki`: first boot and setup, a file written in the home folder; an altered command line in the
current UKI (the firmware refuses it and starts the previous one, the file and setup are there);
both UKIs altered (the firmware refuses both, nothing starts); level 2; the current UKI boots,
everything kept. `grub`: every GRUB entry naming a missing kernel (GRUB stops); level 2; a wrong
kernel command line (`init=` of a missing program, on purpose: the image's initramfs finds no
such init and stops in its emergency mode, behind the locked root account; a kernel without an
initramfs would panic); level 2;
everything kept. Both end with level 3's copy holding the file, and the tool refusing another
image's boot chain. Results are recorded in the unit report of the change that added them.
