# Build path hygiene for the Way test image

`tools/build-kernel.sh` passes the kernel's compilers prefix maps for its
source tree, output tree, repository (checkout) and build user's home, in the
three flag sets Kbuild takes from the environment: `KCFLAGS` (C), `KCPPFLAGS`
(the preprocessor; Kbuild adds it to the flags of `.S` files and of the boot,
compressed and EFI stubs, which drop `KCFLAGS`, and GCC hands the map to the
assembler as `--debug-prefix-map`) and `KRUSTFLAGS` (Rust). Kbuild already maps
C `__FILE__`; these maps cover debug data and Rust panic locations in the
kernel and modules. `tools/build-kernel.sh` also passes GNU Make
`--eval=KBUILD_RUSTFLAGS:=$(filter-out --remap-path-scope=macro,$(KBUILD_RUSTFLAGS))`
so Linux's out-of-tree `--remap-path-scope=macro` (added when `rustc` accepts
it, 1.96+) does not limit `KRUSTFLAGS` to macros and leave raw paths in Rust
debug data, without overriding Makefile `rustflags-remove-y` assignments or
other scopes (`python3 -B tests/way-reprobuild/selftest.py --rust-debug-remap`
runs the focused real-Kbuild/compiler check when kernel sources and a
scope-capable compiler are present). The maps use `/src`, `/build`, `/waylinux` and
`/home/build` as neutral names. The script fixes the kernel build user and
host, build number and commit-derived timestamp for repeatable build metadata.
The values to replace are discovered at build time; they are not stored in
source files. The build records the ordered configuration fragment paths beside
`.config`; changing that set recreates the configuration before compiling.

Kbuild compiles under resolved paths: the source tree is `$(realpath)` of the
directory make enters, the output `$(realpath)` of `O=`, an external module
`$(realpath)` of `M=`, and the compilers take the working directory from
`getcwd()`. So a directory reached through a symbolic link (such as `linux/`
in a unit worktree) is compiled under the link's target. The script resolves
each directory once, physically (`cd -P`, so `..` after a link leaves the
link's target, as the kernel's own lookup does), and uses that one value
everywhere: make gets `-C`, `O=` and `M=` resolved, its environment gets the
resolved `HOME`, `RUSTUP_HOME` and `CARGO_HOME` (each when set) and the tool
paths of `env.sh` built from the resolved checkout, and the maps name the
resolved directories. The output's record of its fragments (`.way-fragments`)
names each fragment with its directory resolved. An output configured before
this rule whose record holds another spelling of the same fragments (a link or
a relative path) is configured afresh once on its next build, as for any
change of the record: Kconfig resolves the same fragments to the same
`.config`, and the record is rewritten resolved; later builds of it find the
record equal and do not configure again. No spelling a caller used is
handed to make or a compiler, so none needs a map. Two inherited variables are
passed on as they are because they cannot reach the kernel image or a module
(below): `TMPDIR`, and what a caller appended to `PATH`, `LD_LIBRARY_PATH`,
`C_INCLUDE_PATH` and `LIBRARY_PATH` after `env.sh`'s own entries.
`WL_KERNEL_FRAGMENTS` is a list split on blanks, so a fragment path holding a
blank cannot be named in it (its pieces are refused as missing files). `HOME`
unset or empty adds no home map, and so does a home that resolves to `/`; a
relative `HOME` or one that is not a directory is refused. GCC and rustc apply
the last map that matches, so the maps go shortest directory first and the
most specific one wins.

The kernel's Rust toolchain is rustup's (`kernel/base.env` names it, and
`rustc` on `PATH` is rustup's proxy, here and inside Kbuild). The proxy takes
its home from `RUSTUP_HOME`, else `HOME/.rustup` (with `HOME` unset or empty,
from the password database); it creates that home if it is missing, and when
the toolchain named by `RUSTUP_TOOLCHAIN` (which overrides every other choice
of toolchain) is not installed there it downloads and installs it. So no
rustc runs until it is certain the proxy only has to run an installed
toolchain: `RUSTUP_TOOLCHAIN` is a plain name; `RUSTUP_HOME` and `CARGO_HOME`,
when set, are existing directories; rustup's home is `RUSTUP_HOME`, or
`HOME/.rustup` with `HOME` set; that home exists with its `settings.toml`, and
the toolchain is installed there. The proxy completes a toolchain name without
a target with its default host triple: the one `settings.toml` names
(`default_host_triple`, a top-level key, any blanks around `=`, either quote),
else the host it detects. That detection is read without running anything
only where it is known, Linux on x86_64 (`x86_64-unknown-linux-gnu`, for the
distribution's rustup this project uses); elsewhere, with no triple in the
settings, the build is refused. An empty `default_host_triple` in quotes (`""`
or `''`) is not a triple: it is refused before `rustc` is asked, never taken as
no triple named. Installed means as rustup and its installer
leave a release toolchain: `bin/rustc`, the installer's records under
`lib/rustlib` (`rust-installer-version`, the `components` list naming
`rustc-<host>`, and that component's `manifest-rustc-<host>`) and rustup's own
(`multirust-channel-manifest.toml`, `multirust-config.toml`); with any of them
missing or empty rustup might take the toolchain as not installed and install
it again in place. Otherwise the build is
refused before rustc is asked anything. Asked then for its sysroot (where
Kbuild compiles Rust's core library from, `rust/Makefile`), the answer must be
a resolved path, that toolchain, and inside a mapped directory, since Kbuild
uses it as reported and its file names stay in the kernel (a main build's
`vmlinux` holds 109 of them, 38 in `.rodata`).

What is refused, with one line and before anything is written (the output is
created last, after every check, and rustc is asked only once the conditions
above hold): a directory of the build (checkout, kernel tree, output, `HOME`,
`RUSTUP_HOME`, `CARGO_HOME`, `M=`, any configuration fragment, and the Rust
sysroot) that is the root directory where it would be mapped (the checkout,
the kernel tree, the output: refused as soon as each is resolved), or spelled with any character but
letters, digits and `. _ / + , @ -`, or beginning with `-`. Kbuild expands the
three flag sets unquoted in the shell of its recipes, so a quote, backslash,
`$`, backquote, glob character or blank would be read again by that shell
(a paired quote is stripped silently, an unmatched one breaks every compile);
`=` ends the old path of a map; a trailing newline is checked before any
command substitution could strip it. Also refused: a missing fragment; an
output that is an existing file or a link to nothing, that lies under a file,
or that has `.` or `..` in the part of its path that does not exist yet (where
`mkdir -p` would create directories the walk up the path cannot check);
`KCFLAGS`, `KCPPFLAGS` or `KRUSTFLAGS` set by the caller (no caller sets them;
a flag of the caller's, an include directory or a define, could put any path
into the kernel); `M=` that is relative or lies outside the checkout, the
kernel tree and `HOME` (the output does not exist yet when this is checked;
no suite builds an external module from one checkout against an output another
checkout configured: `tests/way-decide/build.sh`, and the copies of it the
store and decide regression harnesses run, build in the scratch of the checkout
that configured the output); the Rust toolchain and sysroot cases above.
Not mapped and not refused, because they cannot reach the kernel image or a
module: `TMPDIR` (the compilers' scratch files: a C, `.S` and Rust object
built with a distinctive `TMPDIR`, with and without `-pipe`, holds no trace of
it, and a real build with `TMPDIR` outside every mapped directory passed the
path scan), the caller's additions to the tool search paths (GCC still searches
`C_INCLUDE_PATH` with `-nostdinc`, but after the kernel's own `-I` directories,
which hold every header the kernel includes: the real builds of this change,
with `env.sh`'s tool-root headers there, read none of them, and their scan found
no path of the drive the tool root is on), and the host tools Kbuild builds and runs
(objtool, `resolve_btfids`, the proc-macro libraries), which stay in the output
and are not shipped. `CARGO_HOME` is passed on resolved, though the kernel
build runs no cargo, because rustup's proxy reads it.

Which layouts the byte-for-byte promise covers: two builds of one commit and
variant give the same kernel image and modules whatever checkout path they run
from and however the kernel tree, the output and `HOME` are spelled (links,
`..`, a trailing or doubled slash), as long as the four directories are
separate or nested as this project nests them (the output inside the
checkout). An output inside the kernel tree now maps to `/build` (before this
change `/src/...` won). GCC matches a map as a plain string prefix, so a map
for `/a/b` would also rewrite a sibling `/a/bd`; rustc matches whole path
components. A compiler input lies in the kernel tree, the output or the Rust
sysroot under `HOME`, and none of this project's layouts has an input in a
sibling whose name extends a mapped directory's.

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
export WL_IMAGE_SCRATCH=$PWD/local/tmp/way-reprobuild/image
export WL_IMAGE_OUT=$PWD/local/build/way-reprobuild
sh tools/fetch-toolroot.sh
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh image)   # built from main when absent
sh image/build.sh
sh tests/way-reprobuild/run.sh
```

With these overrides, `run.sh` checks the kernel output, staged payload
and image paths shown above, and prints all three paths before scanning. It
first runs a private self-test that plants every identifier pattern in scratch
files and exercises the non-Git timestamp and fragment-set fallback with a
stub kernel tree. It also builds that stub through symbolic links to the source
tree, output, checkout, home and an external module, and with `..` after a
link, and requires that make receives the resolved directories and the
resolved `HOME`, that no link spelling reaches make, and that each resolved
directory maps to its neutral name in `KCFLAGS`, `KCPPFLAGS` and `KRUSTFLAGS`
by each compiler's own matching rule; that every spelling of `HOME` gives the
same maps; and that each refused path, flag set, module, rustup home, toolchain
and sysroot is refused with one line, creating nothing and running no make, and
that rustc is not even asked where asking could write or download. Its rustc is
a stub of rustup's proxy over a stub rustup home (the real proxy, given a home
of the test's, would create it and download a toolchain), and the test refuses
to run a build unless the rustc the build script would run is that stub. A stub cannot prove what
Kbuild and the compilers do with the flags: that needs real builds (the
byte-identity proof). The self-test also plants hidden identifiers in a compressed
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
under unit scratch. The socket lies in a private temporary directory under the scratch and is named
through that directory's open descriptor (`/proc/self/fd/<n>/disk.sock`, the descriptor
inherited by the NBD process), so the scan and the release audit, which reads disks the
same way, do not depend on how long the scratch path is: a UNIX socket address holds 107
bytes, and under a deep checkout the path itself was longer (`AF_UNIX path too long`).
The self-test pads its scratch folder until the socket path a disk reader would need there
(`<scratch>/nbd-00000000/disk.sock`) is more than 100 bytes over the 107-byte limit of a UNIX
socket address, so the folder's own path is over about 184 bytes, and reads a disk through it. It scans all partitions and free sectors as well as the
filesystem, so deleted build data cannot evade the check. It searches for the
repository's resolved and unresolved absolute paths, the kernel worktree path,
the current user's home, user name and host name
in both UTF-8 and UTF-16LE. Those values are obtained at run time and are never
recorded in the repository. The user name is matched as a complete name token;
an unrelated longer package author's name does not count as the build user's
identity. An account whose name (from LOGNAME and USER, or the real user's own)
is a word of the image's base, a name in the stage's bases file (`debian`), cannot
be judged: every image of that base carries the word, so the scan refuses to run,
with status 2 and its own `REFUSED` line, before it reads anything. Build and scan
as an account of another name; the clean Debian VM's steps run as one that run A
names for its layer (`tools/debvm/provision.sh`, `account_name`). A hit fails with the artifact category and pattern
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
`secureboot/loader.sh` (staged by `image/secureboot/build-debian.sh`) and the image output's
`public-key-fingerprints` must agree and additionally require UKI coverage when present. A missing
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

The builder captures sorted, numeric-owner POSIX PAX archives with file times
clamped to the kernel commit's `SOURCE_DATE_EPOCH`. Non-recursive bind mounts
expose the root and boot directories hidden beneath `/boot`, `/run`, `/tmp` and
the EFI mount. The common exclusion list in `image/archive-excludes` removes
runtime log contents, logrotate status, entropy state and regenerated package
indexes; the package-owned immediate directories under `/var/log` retain their source
ownership, modes and ACLs. The full source and rebuilt trees are compared
offline on every standard, Secure Boot and agentic image build. A mismatch in
path, type, uid/gid, mode, size or content hash, xattr, ACL, hardlink group,
symlink target or device number fails the build. Only the declared exclusions
are ignored. The comparison reads ext4 through `debugfs`; it never mounts an
image on the build machine. A fixture with an ACL and hardlink passed, while
removing its ACL or changing its mode made the comparison fail. The real
builder root also passed with its journal ACL intact.
Logrotate may create a status file during one builder run but not another;
that runtime file is excluded and its containing directory gets a fixed
archive modification time.

`image/reproducible.py` rebuilds both ext4 partitions with `mke2fs -d`, restores
xattrs and ACLs from the PAX archive, restores special mode bits that `mke2fs`
drops, and retains the source reserved-block count. The normalizer uses the
tool-root `mke2fs`, `tune2fs`, `debugfs` and `e2fsck` at e2fsprogs **1.47.2**;
`image/mke2fs.conf` pins their configuration and the build rejects another
tool version. The current builder root happens to reserve zero blocks, but the
recipe reads and preserves that value rather than forcing zero. UUIDs and
directory hash seeds derive from the outer and kernel commits. `e2fsck -D`
rebuilds indexed directories; primary and backup superblocks receive fixed
times, counters, hash seeds and recomputed CRC32C checksums. An intermediate
comparison had matching archives but a random seed in backup superblocks;
copying the fixed seed to every backup removed that difference.
On the build volume, extending a large work file with either a seek/write or
`ftruncate` intermittently returned `EINVAL`. The normalizer now grows those
temporary files with checked sequential zero writes. The final qcow2
conversion still omits zero clusters.

The standard and Secure Boot recipes retain the pinned GPT layout and
partition identifiers. The final EFI FAT32 volume has a commit-derived serial
number, fixed directory entry times, zeroed free-cluster data and unknown
free-cluster hints. The BIOS builder generates an uncompressed GRUB core so
its embedded filesystem UUID can be replaced after the source comparison.
The normalizer rewrites old UUID references across the final raw disk,
including both copies of `core.img`, EFI GRUB binaries and configuration,
then scans the whole disk for either old UUID. The Secure Boot path repeats
that scan after UKI signing and FAT canonicalization. Both recipes convert
the canonical sparse raw disk to standalone qcow2 with the same conversion
options. Secure Boot signs the fixed UKI and kernel with a fixed **test** key
for repeatability; changing that key changes the signed image. Its signing
path fixes `sbsign`'s authenticated `signingTime` to the kernel commit time;
otherwise identical input and key produce different signatures seconds
apart. Journald keeps the distribution's persistent storage behavior, with
the source `/var/log/journal` owner, setgid mode and ACL retained. The
initramfs does not embed the builder disk's old root UUID: its root device
comes from the installed GRUB or UKI command line, which names the rebuilt
filesystem. The standard builder rewrites both the GRUB filesystem search and
`root=UUID=` references before archiving. This keeps the ordinary installed
boot and the signed boot in agreement with the offline filesystem UUID.

The medium contains an empty `/etc/machine-id`, no SSH host keys and no
cloud-init state. Systemd commits a fresh machine ID on first boot, and a
one-shot service creates fresh SSH host keys before SSH could be enabled.
Two installs of one medium produced different machine IDs and Ed25519 host
keys. GPT and partition GUIDs stay fixed so two builds of the **test medium**
are identical; the outside walks attach only one installed copy to a guest.
A production installer would need to reassign disk and filesystem identities
before multiple clones can coexist on one machine.

An earlier two-build proof, before the filesystem-faithfulness gate, used outer commit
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

## Faithful rebuild and filesystem reliability, 2026-11-15

The offline ext4 comparator now gates every image variant against the live
builder's source partitions. It compares the complete path set, file type,
owner, group, mode, content and size, xattrs and ACLs, hardlink groups, link
targets, device numbers, reserved blocks, clamped modification times including
nanoseconds, product inode flags, project IDs, filesystem features, inode size,
label and default mount options. NTFS compatibility `$LX*` attributes and
ext4 allocation flags are declared layout metadata and are excluded. The
comparison reads the exclusion list from the staged copy used by the guest,
and uses `debugfs` for content hashes and symlink targets. A host self-test
changes each compared attribute in turn and requires rejection, including
empty xattrs, capabilities and both ACL forms. Only the documented runtime
exclusions are ignored. It preserves the package-owned `/var/log` directories,
the underlying mount-point directories and their hidden contents, and the
persistent journal's ACL and setgid mode. It also removes logrotate's optional
runtime status file and fixes the containing directory's archive time. The
standard builder's root and boot comparisons passed at 118,712 and 640 paths.
The gate also checks that `/var/log/journal` exists without `Storage=volatile`
or `Storage=none`, and rejects a builder NetworkManager secret, systemd
credential secret or snakeoil private key in either source or rebuilt tree.
The NetworkManager runtime state files are excluded; that service rewrites them
after the guest archive is captured. Immediate package-owned log directories
are archived in sorted order.

Temporary raw files and the builder qcow2 are removed after their last use.
The image scripts record the observed shared-volume peak for each build in
`disk-peak.log`; the figure may include other units using the same volume.
Raw conversion uses a checked sequentially allocated destination and writes
all blocks without sparse resize or hole punching on NTFS3.

Three consecutive standard builds from outer commit
`9a99816931e22c8ab8ba25ea9686c2d2216149f1` and kernel commit
`74626cdfdb6e1bbd6985b1a54fe4212b69c1d239` produced matching staged
manifests and byte-identical qcow2 files: SHA-256
`bbd54d5f39cc7111654dc5934e6e1fc2c20574f134b2d162c8b49ef4cbe26a1b`.
Both `cmp` and `qemu-img compare` agreed. These builds exercise the checked,
sequential zero-fill of temporary partition and image files; the build volume
had intermittently rejected sparse-file growth with `EINVAL`. The normal
artifact passed the installed-image walk, including enabled and disabled
installs, the two-user walk and the phrase-change walk. Its path scan covered
two installed kernels, 17 modules, 71 staged ELF files and 6,915 expanded
image files. The release test image also built and passed its outside walk,
including refusal of the revoked UKI and boot of the
new signer. Its source root and boot comparisons passed at 119,149 and 641
paths.

Two Secure Boot builds from the same commits and fixed test key produced
matching manifests and byte-identical signed qcow2 files: SHA-256
`5dacd03e43f1d4b3be0b91d6442a0ab39fc6f3730cf3defef705f61f46dd7116`.
Both `cmp` and `qemu-img compare` agreed. Their source root and boot
comparisons passed at 119,149 and 641 paths. The kernel modules were signed
with the project test signer before staging; the image passed the outside
Secure Boot walk with integrity lockdown enforced. The path scan covered two
installed kernels, one UKI kernel, 16 modules, 71 staged ELF files and 6,920
expanded image files.

The agentic variant archives only after its package is installed. Its source
root and boot comparisons passed at 118,755 and 640 paths; the fresh artifact
passed both the installed-image outside walk and the Ask Bar action walk.

## Round-3 exact fidelity and boot proof, 2026-11-15

`python3 tests/way-qcow2repro/selftest.py` checks one baseline ext4 fixture and
requires rejection after separately changing a path, type, mode, owner, size,
content, xattr (including an empty value and `security.capability`), both ACL
forms, hardlink group, symlink target, device number, reserved blocks, mtime
seconds and nanoseconds, product inode flags, project ID, features, inode size,
label and mount options. It also checks staged exclusions, clamped times,
persistent journal policy and absence of clone secrets. The test passed.

Three consecutive standard builds from outer commit
`571254063847dae0b7a718935a34cd5473427d23` and kernel commit
`74626cdfdb6e1bbd6985b1a54fe4212b69c1d239` produced matching manifests
and byte-identical qcow2 files, SHA-256
`b8619e11fca9e656f6a05ec7e96289217bac4667b42ce9a5cd013e38893de14b`.
`cmp` and `qemu-img compare` both agreed. Each build's root and boot comparison
passed at 118,712 and 640 paths. The observed shared-volume peak was 71.3%,
71.8% and 70.3% for those three runs; these figures include concurrent users
of the volume. The retained normal artifact passed the image, two-user and
phrase-change outside walks. Its path scan passed across 17 modules, 71 staged
ELFs, two installed kernels and 6,915 expanded files.

Two Secure Boot builds from outer commit
`bd1716fe9e1198c31255fca8d137ba4d5f8790e3` and the same kernel commit,
using fixed test keys, produced matching manifests and byte-identical project-
signed images, SHA-256
`625d60075a5788f08fccc71f8f318749cde6df5acf52ac5be1935c132e4e270f`.
Both source comparisons passed at 119,145 root and 641 boot paths, and both
post-signing UUID scans passed. The Secure Boot outside walk passed with
lockdown enforced when run with the matching project-key firmware template.
The ordinary release test-image path and its outside walk passed, including
revocation of the old UKI and boot of the new signer. The signed image path
scan passed across 16 modules, 71 staged ELFs, one UKI kernel, two installed
kernels and 6,920 expanded files. The observed shared-volume peaks for the
two signed builds were 71.7% and 73.9%.

The agentic variant also passed its source comparison at 118,751 root and 640
boot paths after its package was installed. Its action outside judge passed.
The generic installed-image walk passed on the required retry after one
consent approval was withdrawn in a timed-out run; that run's journal
and screenshots remain in test scratch. Its observed shared-volume build peak
was 72.0%.

After broadening the inode gate to compare every flag except documented ext4
allocation flags, two more clean standard builds from outer commit
`d20d36b40bf41fc09dfc792f6f8356a29b727c5b` and the same kernel commit
produced identical manifests and qcow2 bytes, SHA-256
`3efe1a938464e1a1a26826c48b1bf3b1d969bd30d68d26e292f406a1f3c85e73`.
Both `cmp` and `qemu-img compare` passed. Each source comparison passed at
118,712 root and 640 boot paths. The final normal image passed the outside
image, two-user and phrase-change walks, and its path scan covered two
installed kernels, 17 modules, 71 staged ELF files and 6,915 expanded files.
The two observed shared-volume peaks were 63.9% and 64.4%, each about 40.1 GB
above its starting allocation. This is a shared-volume measure; temporary
source partitions, raw disks and the builder qcow2 are removed after use.

## Round-4 guarded UUID rewrite and disk limit, 2026-11-15

The final-disk UUID rewrite now locates every match across read boundaries,
maps ext4 data blocks through `debugfs icheck` and `ncheck`, maps EFI FAT
clusters to file paths with the bounded FAT reader, and recognizes the BIOS
core partition. It refuses matches outside declared boot-reference files and
logs each changed disk offset with its inode or EFI path. The root and boot
partition copies pass `e2fsck -fn` after the rewrite; the copied EFI partition
passes `fsck.fat -n`. Rebuilt `$LX*` attributes are rejected even on runtime
files excluded from the source comparison. The committed host runner checks
each comparison attribute, a split UUID match, an undeclared rewrite target,
the log-directory exception, and a real timeout/sleep process tree stopped at
the 85% disk limit with its scratch removed.

The final qcow2 is scanned again for the old UUID inside compressed initrds,
modules, journals and UKI sections with the independent bounded image reader.
Shared-drive contention made its former 180-second reader deadline time out
nondeterministically. The image-build bound is now 600 seconds per reader, is
logged explicitly, and keeps the same expansion and size limits. Four full
standard builds passed this scan on their first attempt in 133.1, 89.9,
103.0 and 103.6 seconds, leaving at least 466.9 seconds of measured reader
margin. A signed release build passed it in 104.0 seconds across 6,920 files.
An earlier build with the 180-second bound timed out; its diagnostic rescan
with the new bound passed. No scan retries are part of the publishing path.

Two standard builds from outer commit
`245cc52a119c31966644d93b32d0b92a7e450855` and kernel commit
`74626cdfdb6e1bbd6985b1a54fe4212b69c1d239` passed root and boot
fidelity checks at 118,712 and 640 paths, mapped four UUID changes to GRUB
files, passed the post-rewrite checks, and produced identical manifests and
qcow2 bytes. Both `cmp` and `qemu-img compare` passed; SHA-256 was
`ebbcbcdc61a3e1d6cc015fff12ba51f602a84477b26d79a0ef7d2d1e37a6c952`.
The normal artifact passed the image, two-user and phrase outside walks and
the independent image path scan across 6,915 expanded files. The current
image walk passed after concurrent prompt-walk changes; two preceding attempts
failed at a short-noun assertion and their logs and screenshots remain in
scratch. The release test-image path passed its build, Secure Boot outside
walk, release revocation walk and signed-image path scan.

The image monitor samples the shared volume during each build and signals
exact PIDs in the private session it started at 85%, including QEMU beneath
`timeout`'s separate process group. It removes the private builder disk,
the `run-YYYYmmdd-HHMMSS-PID` overlay folder, expanded-scan and NBD scratch,
and large build files after their writers stop. A bad marker or scratch entry
is reported without preventing cleanup of the other private files. The
builder-disk marker accepts only the standard, Secure Boot and agentic
image-builder names. The monitor refuses
scratch or output paths resolving outside `local/tmp/` and `local/build/`
respectively; it reports status 1 and retains scratch if a process remains.
Raw and checked partition
work files are deleted at their last use. The two standard proof runs observed
69.3% and 66.9% shared-volume peaks; other units' allocations affect these
figures. A three-attempt 10 GiB sparse-file probe on the NTFS3 volume consumed
the full 10 GiB each time, so sparse targets did not reduce its allocation.

## Two builds, one image

For a Debian preview comparison, record the exact outer Git commit and kernel
Git commit before building. Keep the kernel commit's timestamp and verify that
its tree matches `kernel/series.tree`. The image manifest records both commits.
The disk identities use both, the kernel build uses its committer time, and the
brand packages use the outer commit as their build ID. A fresh `git am` can
reproduce the kernel tree with a different commit ID. For two independent
builders, give each the same verified revisions, Debian archive and cloud-image
pins, tool versions and, for signed test media, the same test signing identity.

Build fresh media before anyone boots them. Record each builder's source,
inputs, command, result and output digest. On a second machine, use its own
checkout, scratch disk and build outputs. Record any shared inputs such as a
prebuilt kernel so readers can see which steps ran independently.

| Debian image | Builder | Compare byte for byte |
| --- | --- | --- |
| Standard | `image/build.sh` | `way-test.qcow2` and `manifest` |
| Secure Boot | `image/secureboot/build.sh` | `way-test.qcow2`, `manifest`, `tools.tsv`, `pcr11.txt` and `signed.sha256` |
| Agentic | `services/agentic/image.sh` | `way-agentic.qcow2`, `SHA256SUMS`, and the staged `builder/manifest` and `builder/agentic.manifest` |

For fresh agentic builds, set `first_dir` and `second_dir` to the two image
output directories. Check each shipped checksum against its local disk and
compare the two checksum files byte for byte. These commands also work after
moving either output directory.

```sh
(cd "$first_dir" && test -s SHA256SUMS && sha256sum way-agentic.qcow2 | cmp - SHA256SUMS) &&
(cd "$second_dir" && test -s SHA256SUMS && sha256sum way-agentic.qcow2 | cmp - SHA256SUMS) &&
cmp "$first_dir/SHA256SUMS" "$second_dir/SHA256SUMS"
```

Earlier agentic builds wrote the output path into `SHA256SUMS`. Their archived
disks and staged manifests can still be compared using the procedure below.

For the standard pair, run `sh tests/way-reprobuild/two-builds.sh` in a prepared
checkout with fresh `local/tmp/way-repro-debian-{a,b}` and
`local/build/way-repro-debian-{a,b}` paths. The driver takes the heavy lane for
each build and the comparison. It prints `two-builds: PASS` after both builds
and the comparison succeed. Also compare the listed manifests with `cmp`.

To judge two existing builds of the same variant, set `WL_KERNEL_SRC` and
`WL_KERNEL_OUT` to the first build's kernel source and matching verified kernel
output. Set `first` and `second` to the separate image files and `stage` to the
first build's retained `builder` directory. Hold the shared lane for the
standalone comparison:

```sh
flock "$PWD/local/locks/lane-heavy.lock" \
    sh tests/way-reprobuild/two-builds.sh --compare "$first" "$second" "$stage"
```

This compares SHA-256, container bytes, virtual disk contents, packages and
guest-built programs, and scans the first kernel, staged payload and image for
build paths. Its verdict begins `two-builds: comparison PASS`. Keep the
per-build receipts alongside it to establish how the two images were made.

## Preflight disk-headroom guard

Before a disk-heavy build or virtual-machine job starts, `tools/preflight-reclaim.py`
checks whether current shared-volume usage plus the planned footprint, optional
measured inputs (`--measure-input`), and a safety reserve buffer (`--buffer-mib`,
default `512` MiB) fits below the configured start ceiling (default `70%`, strictly
capped at the `85%` build ceiling). When projected usage already fits under that
ceiling, the guard exits `0` with zero filesystem changes. Legacy build behavior
remains unchanged whenever preflight reclaim is unconfigured.

When projected usage exceeds the start ceiling, `guard --apply` or `run --apply`
requires both an explicit protected-pins manifest (`--pins`, checked before and after
reclaim) and an explicit owner-selected reclaim manifest (`--manifest`). Every
candidate must be a single git-ignored regular file (`st_nlink == 1`) strictly under
`local/` outside protected subtrees (never directories, symlinks, hardlinks, open
files, git or export stores, reference images, or historical lease assets) with a
closed receipt verified against a pinned SHA-256, expected JSON fields, or both.
The projected allocation must remain strictly below the ceiling. Only two
lossless reclaim modes are accepted:

- `verified-duplicate`: checks size and full SHA-256 readback against a live
  distinct-inode external immutable duplicate before and after unlink.
- `lossless-archive`: compresses with `zstd --check`, verifies full streaming
  `zstd -qdc` decode SHA-256 readback before unlink, writes an fsynced restoration
  receipt, skips already-archived entries on subsequent runs, and restores exact
  bytes, mode, and timestamps through `tools/preflight-reclaim.py restore`.

Reclaim enforces real kernel lock ownership on `local/locks/lane-heavy.lock`
(non-blocking acquire, explicit `--held-lock-fd`, or verified strict-ancestor
`flock` via `/proc/<pid>/fdinfo`, with no environment override) and requires idle
secondary build locks before touching any file. `image/disk_peak.py` invokes this
guard ahead of its baseline check only when `WL_PREFLIGHT_RECLAIM_PINS` is set
(with optional `WL_PREFLIGHT_RECLAIM_MANIFEST`, `WL_PREFLIGHT_RECLAIM_LIMIT_PERCENT`,
`WL_PREFLIGHT_RECLAIM_EXPECTED_MIB`, and `WL_PREFLIGHT_RECLAIM_BUFFER_MIB`), writing
`preflight-reclaim.json` beside `disk-peak.log`:

```sh
flock -x local/locks/lane-heavy.lock \
  python3 -I -B tools/preflight-reclaim.py run --apply \
    --limit-percent 70 --expected-mib 4096 --buffer-mib 512 \
    --pins protected-pins.json \
    --manifest reclaim-manifest.json \
    -- sh image/build.sh
```

Operational cleanup receipts (such as archiving nine closed scratch walk disks and
evicting a redundant local ISO cache copy to recover headroom below `70%`) remain
private host records outside tracked documentation. Focused host tests, including
synthetic constrained-budget and `flock`-wrapped `image/disk_peak.py` checks, live in
`tests/way-tools/preflight_reclaim_test.py` (wired into `tests/way-tools/run.sh`).
