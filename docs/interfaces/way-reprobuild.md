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
presenters and first-boot program. The Secure Boot signing key stays in the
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
export WL_KERNEL_SRC=$PWD/.worktrees/way-reprobuild
export WL_KERNEL_OUT=$PWD/local/build/kernel-way-reprobuild
export WL_IMAGE_SCRATCH=$PWD/local/tmp/way-reprobuild/image
export WL_IMAGE_OUT=$PWD/local/build/way-reprobuild
WL_JOBS=8 WL_KERNEL_FRAGMENTS="$PWD/kernel/configs/instance.config $PWD/image/kernel.config $PWD/kernel/configs/way-sak.config" sh tools/build-kernel.sh dev
sh image/build.sh
sh tests/way-reprobuild/run.sh
```

With no overrides, `run.sh` checks this unit's kernel output, staged payload
and image paths shown above, and prints all three paths before scanning. It
first runs a private self-test that plants every identifier pattern in scratch
files and exercises the non-Git timestamp and fragment-set fallback with a
stub kernel tree.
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

The whole-disk pass reads compressed bytes as stored; it does not decompress
the installed initramfs, compressed installed modules or compressed journal
files. It also reads the `bzImage` wrapper in compressed form, while separately
scanning the uncompressed `vmlinux` and built `.ko` files. Thus PASS does not
rule out an identifier present only inside one of those compressed guest files.

For another variant, set `WL_KERNEL_OUT`, `WL_IMAGE_SCRATCH` and `WL_IMAGE_OUT`
to that variant's build locations before invoking `run.sh`; set
`WL_REPRO_IMAGE` when its image filename differs. The check is a
publishing gate, not a claim that the image is otherwise ready for release.

Bit-for-bit equality of two full kernel builds in different directories has
not been measured. This check establishes that the inspected outputs contain
none of the build-machine identifiers. Secure Boot builds also use temporary
signing keys, and image assembly performs package transactions and filesystem
updates; those artifacts are not expected to have identical hashes across
independent runs without further controls.
