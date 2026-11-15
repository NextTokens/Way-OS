# Build path hygiene for the Way test image

`tools/build-kernel.sh` passes the kernel's C and Rust compilers prefix maps for
its source tree, output tree, repository and build user's home. Kbuild already
maps C `__FILE__` and Rust macro paths; these extra maps cover debug data and
Rust strings from the kernel and modules. The maps use `/src`, `/build`,
`/waylinux` and `/home/build` as neutral names. The script fixes the kernel
build user and host, build number and commit-derived timestamp for repeatable
build metadata. The values to replace are discovered at build time; they are
not stored in source files. A missing or root-valued `HOME` adds no home map,
and the more specific source and output maps take precedence. The build records
the ordered configuration fragment paths beside `.config`; changing that set
recreates the configuration before compiling.
Kernel WARN/BUG file names consequently appear as `/src/mm/...` instead of
`mm/...` in diagnostics; the file and line numbers still identify the source.
For a kernel tree without Git metadata, the script uses `SOURCE_DATE_EPOCH`
or the Unix epoch for its build timestamp.

`image/build.sh` passes equivalent maps to every C and Rust service build that
it stages, including the broker, consent services, audit collector, desktop
presenters and first-boot program. Each service's output directory is remapped
to a stable `/build/...` name too; without that, debug paths change the service
ELFs and their build IDs when the image output folder changes. The service
makefiles force these maps even if `REPRO_CFLAGS` is passed on the make command
line. The Secure Boot signing key stays in the
private kernel output directory and its configuration names it relatively, so
copying the kernel configuration into the image does not disclose the key's
build-machine location. None of these mappings changes the runtime paths the
installed programs use.
The separate agentic service and its image helper use the same maps.

Before publishing **each** image variant, run the check against the fresh
kernel, staged payload and completed image:

```sh
mkdir -p local/tmp/way-reprobuild
export TMPDIR=$PWD/local/tmp/way-reprobuild
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$PWD/local/build/kernel-way-reprobuild
export WL_IMAGE_SCRATCH=$PWD/local/tmp/way-reprobuild/image
export WL_IMAGE_OUT=$PWD/local/build/way-reprobuild
sh tools/fetch-toolroot.sh
WL_JOBS=8 WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/instance.config $PWD/image/kernel.config $PWD/kernel/configs/way-sak.config" sh tools/build-kernel.sh dev
sh image/build.sh
sh tests/way-reprobuild/run.sh
```

With these overrides, `run.sh` checks the kernel output, staged payload
and image paths shown above, and prints all three paths before scanning. It
first runs a private self-test that plants every identifier pattern in scratch
files and exercises the non-Git timestamp and fragment-set fallback with a
stub kernel tree. The self-test also plants hidden identifiers in a compressed
initramfs, a compressed module, a real compressed journal and an embedded
kernel configuration, then checks a private GPT/ext4 image containing those
guest files and a compressed `vmlinuz` with a hidden identifier. Crafted ext4
fixtures include a traversal name, a symlink/regular-file collision and a
newline name that forges a text listing
row pointing to a huge sparse inode. A newline-only name and a real
`initrd.img-*` entry pointing to a huge sparse inode are rejected too. The
self-test checks unsafe directory flags, a needs-recovery superblock, metadata
limits, a crafted directory loop and preservation of an existing extraction
target. Private FAT32 fixtures check traversal and dot names, cyclic and
cross-linked clusters, a directory cycle, a bad long-name checksum and a
non-FAT32 EFI partition. PE fixtures reject overlapping, out-of-file and
oversized virtual sections. A UKI initrd bomb trips the normal 256 MiB limit.
The self-test also checks that a missing installed or UKI kernel fails, raw
`vmlinuz` setup and trailer bytes are scanned, and a needle split across two
nonadjacent ext4 data extents is found by the extracted-file scan even though
the physical partition scan cannot find it. Unsupported kernel compression
fails, and the zstd frame walk stops at its block cap. Compressed bombs stop writes and
clean up after failure.
The checker requires `bzImage`, its uncompressed `vmlinux`, every module listed in `modules.order`,
the staged manifest and service ELF files, and a standalone qcow2. It reads the
whole virtual disk through a read-only QEMU NBD export on a private UNIX socket
under unit scratch. It scans all partitions and free sectors as well as the
filesystem, so deleted build data cannot evade the check. It searches for the
repository's resolved and unresolved absolute paths, the kernel worktree path,
the current user's home, user name and host name
in both UTF-8 and UTF-16LE. Those values are obtained at run time and are never
recorded in the repository. The user name is matched as a complete name token;
an unrelated longer package author's name does not count as the build user's
identity. A hit fails with the artifact category and pattern
label; a missing artifact or disk read error also fails. The QEMU NBD process
is stopped by its exact PID at the end.

The second pass reads a checked GPT through NBD and copies ext4 and FAT32
partitions into private sparse files. For ext4 it reads length-delimited
directory entries by inode, checks each entry against its inode's type and
size, then streams only selected regular files with the tool root's `debugfs`
to checker-chosen numeric filenames. Directory traversal has a 100,000-entry
cap, a 32 MiB metadata budget and a 180-second reader deadline; time spent by
the caller scanning a yielded file is excluded. Inline-data,
encrypted and casefold directories, and filesystems needing recovery, fail
closed. The file's inode size limits its extraction stream. Both zero and
65535 encode a full directory record in a 64 KiB block. Guest names are
report data only; symlinks are never created on the host. Invalid, duplicate
or control-character guest names fail the check. It scans the decompressed initrds,
including an uncompressed early cpio followed by a compressed archive, any
compressed modules inside them, and installed `.ko.gz`, `.ko.xz`, `.ko.zst`
and `.ko.lz4` files. `journalctl --output=export` expands compressed journal
fields using the tool root's journal binary and shared library. The gzip, xz,
zstd and lz4 tools also come from the local tool root. The checker expands
`IKCONFIG` from `vmlinux` and scans the embedded configuration.
`tools/fetch-toolroot.sh` unpacks e2fsprogs, mtools and dosfstools into that
tool root for the scanner and its private fixtures.

The EFI FAT32 partition is traversed by numeric cluster chains. Each file is
copied to a checker-chosen name using its directory-entry size, with the same
object and run budgets; extra clusters, loops, cross-links, misplaced dot
entries, duplicate or unsafe names fail. Cluster tracking is charged to the
metadata budget. All FAT files are scanned. For every file beginning with
`MZ`, a bounded PE parser finds the
UKI's `.linux`, `.initrd`, `.cmdline` and `.osrel` sections. It uses PE
`VirtualSize` to exclude alignment padding, scans each section, then expands
and scans the UKI initrd and its compressed modules. An EFI partition with an
unsupported filesystem fails instead of being skipped.

The checker also extracts each regular `vmlinuz` file from ext4 and the UKI's
`.linux` section, then uses the x86 boot header's bounded payload range to
decompress and scan the kernel inside the image. Every extracted kernel file
is scanned raw too, including setup code, the EFI stub and bytes after the
compressed frame; this catches a pattern split across disk extents. Kernel
payload compression supports gzip and zstd. Xz, lz4, lzma and unknown formats
fail closed, although the checker supports xz and lz4 for other artifacts.
The zstd frame walk has a 65,536-block cap and excludes relocation bytes after
the frame from decompression. The image's kernel is checked directly, so a
saved kernel output from a different image build cannot substitute for it.
The standard variant must contain an installed `vmlinuz`; the Secure Boot
variant must contain a UKI `.linux` section. The checker infers UKI coverage
from the disk's `EFI/Linux` directory even when build markers are absent; a
directory without a scanned `.linux` section fails. A complete UKI in another
EFI location also selects UKI coverage. The stage's
`secureboot-builder.sh` and the image output's `public-key-fingerprints`
must agree and additionally require UKI coverage when present. A missing
required kernel or disagreement between those markers fails the scan.

Each selected guest file and compressed input is limited to 256 MiB. Extracted
and expanded output share a 2 GiB per-check budget, with a 256 MiB per-object
limit; this includes journal exports and modules inside initrds. IKCONFIG is
limited to 4 MiB. An ext4 partition may be at most
16 GiB, and the sparse copy loop may write at most 8 GiB of nonzero blocks in
total. A host filesystem that forces preallocation can still allocate the
partition's full size; the partition-size and 85% disk-use guards cover that
case. All private copies are removed on success and failure. Unset `TMPDIR`
defaults to `local/tmp/way-reprobuild`; a value resolving outside `local/tmp/`
is an error.

For another variant, set `WL_KERNEL_OUT`, `WL_IMAGE_SCRATCH` and `WL_IMAGE_OUT`
to that variant's build locations before invoking `run.sh`; set
`WL_REPRO_IMAGE` when its image filename differs. The check is a
publishing gate, not a claim that the image is otherwise ready for release.

## Two-folder comparison, 2026-11-14

Two clean output directories built the same kernel `main` commit with the
instance, image and secure-attention configuration fragments. The two
`bzImage` files, two `vmlinux` files and all 17 modules matched byte for byte.
This variant has `CONFIG_MODULE_SIG=n`; signed modules with per-build keys were
not compared. Their signatures would differ when the keys differ.

Two image builds from the same kernel and outer commit produced 107 identical
staged files, including every service ELF, the manifest and the kernel. The
installed initrds also have the same SHA-256 after pinning their cpio member
timestamps to the kernel commit time with `SOURCE_DATE_EPOCH`. Before that fix,
the 962 initrd members had identical contents but 333 member timestamps
differed.

The completed qcow2 images still differ. `qemu-img compare` first reports a
different byte at 1,049,600, the boot ext4 superblock; its mount and
write times differ between guest runs. The root ext4 superblock times differ
too. This recipe starts from a prepared Ubuntu filesystem and modifies it in
a live builder guest. Its filesystem metadata, journal and other guest writes
still depend on run time. It does not produce a bit-for-bit reproducible disk
image. The publishing check is a path-hygiene gate, and its PASS should not be
read as an image-reproducibility claim.

The fresh image passed `sh tests/way-reprobuild/run.sh`: two kernel images,
17 modules, 70 staged ELFs and 6,905 expanded guest files were checked. The
installed-image enabled, returning and disabled walk also passed in 79.5 s.

## Expanded EFI scan, 2026-11-14

The wave 6 standard image passed the complete path check with 17 modules,
70 staged ELFs and 6,915 expanded files, including eight FAT files and two
installed kernels scanned decompressed. Its minimum filesystem reader margin
was 111.0 s. The wave 6 Secure Boot image passed with 16 modules, 70 staged
ELFs and 6,921 expanded files, including nine FAT files, all four UKI
sections, the UKI initrd and three decompressed in-image kernels (the UKI
`.linux` section and two installed kernels). Its minimum reader margin was
95.9 s. The checks used saved wave 5 kernel outputs for the separate output
scan because the wave 6 Secure Boot output had been removed; both images and
staging trees were current wave 6 artifacts. The checker scans each in-image
kernel independently of those saved outputs. It still reports path hygiene,
not bit-for-bit disk reproducibility.

## Required in-image kernels, 2026-11-14

The round-3 check requires an installed `vmlinuz` in the standard image and a
UKI `.linux` section in the Secure Boot image. Both scans passed: the standard
image had two installed kernels, 6,915 expanded files and a 101.2 s minimum
reader margin; Secure Boot had two installed kernels, one UKI kernel, 6,921
expanded files and a 116.3 s minimum reader margin. Each extracted kernel was
scanned raw and decompressed. The Secure Boot stage and image output markers
agreed. These checks used the current wave 6 images and staging trees.

## Deterministic disk construction, 2026-11-14

The earlier comparison found a disk-data mismatch at byte 1,049,600. A
partition-by-partition comparison of two fresh builds from the same commits
found identical GPT headers and entries, BIOS boot partition and EFI FAT32
partition. The boot ext4 partition differed in 1,368 4 KiB blocks and the root
ext4 partition in 16,444. `dumpe2fs -h` showed changing mount/write times,
superblock and journal checksums, and root lifetime-write accounting; the
filesystem UUIDs, directory hash seeds and mount counts were already fixed by
the pinned base disk. Extracting both file trees found identical boot files and
the same 118,745 root paths. Only 17 root file contents differed: boot logs,
package logs, entropy state, chrony/NetworkManager state, and the dynamic
linker cache. These records are generated by the builder guest, not the
installed product.

The builder now captures sorted, numeric-owner root and boot tar streams with
file modification times clamped to the kernel commit's `SOURCE_DATE_EPOCH`.
It omits the runtime records above and generated Ubuntu Pro APT cache and index
files, whose contents changed between otherwise identical guest runs. Access
and change times are omitted from tar headers; extended attributes and ACLs
are retained. `image/reproducible.py`
recreates both ext4 partitions offline with `mke2fs -d` and a fixed e2fsprogs
clock. Filesystem UUIDs and directory hash seeds come from the outer and
kernel commit IDs. It restores attributes that `mke2fs` does not import from
tar, rebuilds indexed directories with `e2fsck -D`, and leaves initialized,
clean journals. The primary and backup superblocks have fixed mount, write,
check and creation times and zeroed mount/write counters with a recomputed
CRC32C. An intermediate comparison had byte-identical root and boot archives
but differed at the first backup ext4 superblock: `debugfs` had changed the
primary directory hash seed while the backups kept `mke2fs`'s random seed.
The normalizer now copies the fixed seed to every backup superblock. With
that repair, both raw disks and qcow2 files converted from them matched byte
for byte. A later pair captured another unit's concurrent audit-collector
source edit between staging runs, so its staged manifests and images differed.
Compare manifests before attributing an image difference to filesystem code.

The standard and Secure Boot recipes retain the pinned GPT layout and
partition identifiers. The final EFI FAT32 volume has a commit-derived serial
number, fixed directory entry times and unknown free-cluster hints; the
builder's EFI boot UUID reference is rewritten in place. Both recipes convert
the canonical sparse raw disk to standalone qcow2 with the same conversion
options. Secure Boot signs the fixed UKI and kernel with a fixed **test** key
for repeatability; changing that key changes the signed image. Its signing
path fixes `sbsign`'s authenticated `signingTime` to the kernel commit time;
otherwise identical input and key produce different signatures seconds
apart. The builder sets journald to volatile storage while retaining the
empty `/var/log/journal` directory required by the image path scanner. The
initramfs does not embed the builder disk's old root UUID: its root device
comes from the installed GRUB or UKI command line, which names the rebuilt
filesystem. The standard builder rewrites both the GRUB filesystem search and
`root=UUID=` references before archiving. This keeps the ordinary installed
boot and the signed boot in agreement with the offline filesystem UUID.

Two clean standard builds from outer commit
`7af34a62f3107e6be70558bd1ed2993b9beb2343` and kernel commit
`74626cdfdb6e1bbd6985b1a54fe4212b69c1d239`, in separate scratch and
output folders, had identical staged manifests. Their qcow2 SHA-256 was
`f258b22b1084d045e7b75d0e983398746cb0dd08e3a1de1b17c2dc80b411c3ad`;
both `cmp` and `qemu-img compare` reported equality. Two Secure Boot builds
from those same commits and the same fixed test key also had identical staged
manifests, valid signatures, and matching qcow2 files. Their SHA-256 was
`826d97fa5c4c46142b54c5cd20476a7c57450fb533d86d621e4f0e4bf3875bf6`.
The default-path normal BIOS artifact passed `tests/way-image/run.sh`,
`tests/way-seats/run.sh`, and `tests/way-phrase/run.sh`; the Secure Boot artifact
passed `tests/way-secureboot/run.sh` with lockdown enforced. The final normal
artifact also passed `tests/way-reprobuild/run.sh`: two extracted kernels, 17
modules, 71 staged ELF files, and 6,915 expanded image files were scanned.
The final Secure Boot artifact passed the same scan with two extracted kernels,
one UKI kernel, 16 modules, 71 staged ELF files, and 6,920 expanded image files.
