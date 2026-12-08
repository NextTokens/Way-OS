# The instance: a distribution guest on this project's kernel

Scripts in `tools/instance/`, kernel fragment `kernel/configs/instance.config`. This page is
what the next units use to run services, the desktop and acceptance tests on our kernel.
Where it and the scripts differ, the scripts are right.

The instance is a distribution's user space, unmodified, booted in a virtual machine with the
kernel built from `linux/`: Debian 13, the one base (see "Bases" below). The hosting machine is not touched: every step is an ordinary
user process, nothing is mounted or installed, and guests are QEMU/KVM processes bounded in
memory, CPU and time, named `waylinux-instance-*`.

## Quick start

```sh
sh tools/instance/fetch-image.sh        # the pinned cloud image, verified (328 MiB, once)
sh tools/instance/prepare.sh            # first boot, under the image's own kernel: the base disk
sh tools/kernel-variant.sh instance    # the instance kernel (kernel/variants.conf), built when
                                        # absent, in the builder guest, which starts from that disk
sh tools/instance/run-instance.sh tools/instance/payloads/gate    # the gate: PASS or FAIL
sh tools/instance/console.sh            # look around by hand on the serial console
```

### Rerun after a runner or judge change

After changing a shared runner or judge input, run **every guest suite that boots another
suite's test**. The checked map starts at the ten instance, small-guest, session and judge
entry runners. It scans paths they source, run, compile, copy or read as rules, and follows
specific referenced files recursively. Every tracked file in the folder of a reached file
also counts as a shared input. This includes `tools/instance/`, `tools/instance/guest/`,
`tools/instance/debian/`, `tools/guest/`, and other reached folders. Documentation (`*.md`)
does not enter through this folder rule. The top-level `tools/` folder has many unrelated
tools, so only derived paths count there. The same applies to `tools/release/`, where
`readback.py` imports `ext4.py` and the Secure Boot builder calls the guest-step scripts,
and `tests/way-hook/`, reached through the staged `compare-off.py`: only their specifically
referenced files count. Folder siblings count as
inputs elsewhere; their own dependencies are scanned when a specific reference reaches them.
Files copied into a guest are host inputs as bytes; paths they use only at guest runtime do
not extend the host input scan.

The map also parses `kernel/variants.conf` for variants selected by cross-suite harnesses
and the test scripts they call. It includes each variant's config fragments, all tracked
files in its `+module` folders, and its `@builder` script. Builder references are scanned
recursively. A change to any of these inputs requires the cross-suite guest reruns.

The derived paths are checked against `tests/way-tools/runner-reruns-paths.txt`. A new input
fails the host tools suite until the manifest is regenerated and reviewed:

```sh
python3 -I -B tests/way-tools/runner-reruns.py --write-manifest
python3 -I -B tests/way-tools/runner-reruns.py --check
```

The scan includes relative paths, Python import and path construction, and command
substitutions even inside `echo`, `printf`, `fail`, or `die`. An unresolved path-like token
fails `--check` until it is mapped or has a source-specific reason in the tracked
`runner-reruns-exclusions.tsv`. Wildcard exclusions are allowed only under these generated
run, build, and scratch variables: `DISKS`, `INSTANCE_SCRATCH`, `KERNEL_OUT`, `OUT`, `RUN`,
`SCRATCH`, `STAGE`, `TMPDIR`, `WL_KERNEL_GUEST_BOOT`, `WL_KERNEL_OUT`, `check`, `payload`,
`results`, `scratch`, and `work`. Other variables require an exact token. The checker
normalizes `${name}` to `$name`, refuses wildcards in the first path segment and any token
containing `..`, and matches each path segment separately, so `*` cannot cover `/`.
The scan covers the path forms used by this tree and plausible refactors; deliberately
obfuscated references remain a limit. A change to a cross-suite
harness requires its owning guest suite. Print the rerun list for a change:

```sh
python3 -I -B tests/way-tools/runner-reruns.py BASE..TIP
```

`BASE..TIP` means `git diff BASE TIP`, including paths deleted or renamed between the two
trees. The command derives and unions the mappings at both commits, so it works from any
checkout. A range refuses a TIP whose mapping check fails. Run each printed suite's
cross-suite harnesses on the guest and record each kernel-log verdict. The host tools suite
checks the derived map and the harnesses found by
`boot-names.py`; a newly used runner path or cross-suite harness without a mapping fails it.
`python3 -I -B tests/way-tools/runner-reruns.py --list` prints the full path-to-suite map.
A host stand-in run does not supply the guest evidence.

The `boot-names.py` inventory marks these scripts `own-test`. Each places **its own** test
in a different payload, so none boots that payload's suite test:

| Script | Reason |
|---|---|
| `tests/way-release/quote.sh` | Builds the way-auditquote payload and puts its own test in a copy. |
| `tests/way-redteam3/run-audit-lag-cap.sh` | Builds the way-auditquote payload and puts its own test in it. |
| `tests/way-redteam3/run-audit-lag-pending.sh` | Same way-auditquote own-test payload. |
| `tests/way-redteam3/run-audit-live-race.sh` | Same way-auditquote own-test payload. |
| `tests/way-redteam3/run-quote-rotation.sh` | Same way-auditquote own-test payload. |
| `tests/way-auditload/run.py` | Builds the way-prompt payload and puts its own test in it. |
| `tests/way-phrase/unavailable-run.sh` | Builds the way-prompt payload and puts its own test in it. |
| `tests/way-redteam5/run.sh` | Builds a way-sak or way-agentic payload and puts its own test in it. |
| `tests/way-sak/build.sh` | Builds the way-prompt payload and puts its own test in it. |
| `tests/way-seats/system-run.sh` | Copies the way-agentic payload and puts its own test in the copy. |

The boot-name scan has a separate known limit: a dynamic suite path such as
`sh "$WL/tests/$suite/$f.sh"` is not recognized as a cross-suite boot. Review new forms
and add an explicit inventory rule before relying on this command.

## The pieces

| File | What it does |
|---|---|
| `base.sh` | The base selector (`WL_INSTANCE_DIST`): sourced by `fetch-image.sh`, `prepare.sh`, `mk-seed.sh`, `boot.sh`, `console.sh` and `run-instance.sh`; see "Bases" |
| `debian/` | The Debian base: `image.env` (pin, root partition, account, archives), `seed/`, the two-archive step `apt-snapshot.sh` and its `keyring.py`, the index pins `archive-pins`, the host's check of a run against them `check-run.sh`, and `pin-update.sh` (with its payload `pin-update/`), the one way the pins change |
| `fetch-image.sh` | Downloads the image and checks it against Debian's published hash list (which carries no signature: "What the image pin rests on") and the pins, before it is moved into place, and the root partition id |
| `mk-seed.sh` | Builds the cloud-init seed disk (FAT, label `CIDATA`) from `seed/` and `guest/` with `mkfs.vfat` and `mcopy` |
| `mk-modules.sh` | Packs the built kernel's modules into an ext4 image |
| `prepare.sh` | Checks the image against its pins, boots it once with the seed and keeps the result as the base's base disk, `<WL_INSTANCE_BASE_DISK>.qcow2` (`tools/instance/debian/image.env`) |
| `run-instance.sh` | **The judge.** Boots a throwaway copy of a prepared disk with a payload, enforces the time limit, prints `PASS` or `FAIL` |
| `console.sh` | Boots a throwaway copy with the serial console on the terminal |
| `boot.sh` | The one place that starts QEMU; used by the three above |
| `screenshot.sh` | Takes a picture of a running instance's display from outside |
| `guest/` | What the first boot installs in the instance: the payload runner, its unit, the modules unit |
| `payloads/gate` | The gate payload |
| `payloads/desktop`, `payloads/desktop-check` | Make the GNOME desktop disk (a profile the kernel refused to load during its install fails it: `apparmor-loads.sh`, control in `tests/way-apparmor`); check its session |

## How a run works

`run-instance.sh <payload directory>` boots the instance with four disks:

| Disk | Label | Content |
|---|---|---|
| instance disk | (root found by partition id) | A new copy-on-write overlay of the prepared disk; deleted after the run |
| payload disk | `way-payload` | The payload directory as a read-only ext4 image (`mkfs.ext4 -d`), files owned by root |
| results disk | `way-results` | An empty ext4 image, mounted read-write at `/way/results` |
| modules disk | `way-modules` | The running kernel's modules, read-only (see below) |

QEMU is given our kernel directly (`-kernel`); the image's own kernel, initramfs and boot
loader are never used and never changed. There is no initramfs. The kernel command line is

```
root=PARTUUID=<pinned> ro console=ttyS0 panic=-1 security=apparmor
systemd.mask=<units, below> way.modules way.payload=<seconds>
```

Inside, `way-payload.service` (started only when `way.payload` is on the command line) waits
for the boot to finish (`systemctl is-system-running --wait`), mounts the two disks, runs
`/way/payload/run.sh` as root, and powers the instance off. It reports on the serial console
in the convention of `tools/guest/init`, one fact per line:

```
WAY-BOOT kernel=7.3.4-way+ state=running uptime=4.14     state: running, or degraded if a unit failed
WAY-LSM capability,landlock,yama,ipe,way,apparmor,bpf,ima  the order of tests/way-lsmorder/lsm-order
WAY-UNIT failed <unit>                                   one line per failed unit
WAY-UNITS failed=0
WAY-PAYLOAD start
...                                                      everything run.sh prints
WAY-TEST exit=0                                          run.sh's exit status
WAY-DONE
```

The judge exits 0 only if all of these hold: QEMU ended by itself with status 0 (the instance
powered itself off), the log has `WAY-TEST exit=0` and `WAY-DONE`, and it has no line matching
`^WAY-[A-Z]+ FAILED`, no `Kernel panic`, no non-zero `WAY-TEST`. A failed unit of the
distribution is reported but does not fail the run; a payload that cares checks for itself.

Units kept from starting, by `systemd.mask=` on the command line (the disk is unchanged;
`WL_INSTANCE_UNMASK=1` lets them start): `snapd.service`, `snapd.socket`,
`snapd.seeded.service`, `apt-daily.timer`, `apt-daily-upgrade.timer`,
`unattended-upgrades.service`, `motd-news.timer`, `update-notifier-download.timer`,
`fwupd-refresh.timer`, and the base's own `WL_INSTANCE_MASKED` (Debian:
`systemd-timesyncd.service`, `chrony.service`). The Debian image has no snapd, `motd-news`,
update notifier or `fwupd`, so those masks change nothing there; the apt timers and
`unattended-upgrades` would start package work in the background that would hold the package
lock against a payload. Measured on the earlier base, which had snapd: it added 0.5 s to a boot
and 3 s to every shutdown and called its store when there was a network. `serial-getty@ttyS0` is masked in judged runs
so that no login prompt lands in the log.

### Options

| Variable | Default | Meaning |
|---|---|---|
| `WL_KERNEL_OUT` | `local/build/kernel-instance-guest` | Kernel build to boot; it must exist (`WL_KERNEL_BUILD=1` builds the instance variant there). Without it, the instance variant, built from `linux/` in the Debian builder guest by `tools/kernel-variant.sh` when stale. The run holds the build (`tools/kernel-out.sh`) until it ends. Its modules image is made when missing or older |
| `WL_INSTANCE_BASE` | `base` | Prepared disk to start from (`local/build/instance-debian/<name>.qcow2`) |
| `WL_INSTANCE_COMMIT` | unset | Keep the disk of a passing run as a prepared disk of this name |
| `WL_INSTANCE_TARGET`, `WL_INSTANCE_TARGET_SIZE` | unset, `12G` | Attach an empty target drive (`/dev/disk/by-id/virtio-way-target`) and keep it after a passing run as `<name>.target.qcow2` ("A target drive"); not with `WL_INSTANCE_COMMIT` |
| `WL_INSTANCE_NET=1` | off | A network card on QEMU's user-mode network: outbound only, address by DHCP, no host configuration |
| `WL_INSTANCE_DISPLAY=1` | off | A display, keyboard and pointer, reachable only through sockets in the run directory |
| `WL_INSTANCE_UNMASK=1` | off | Let the units above start |
| `WL_INSTANCE_NO_SCHEDULER=1` | off | Also mask `timers.target`, `cron`, `anacron`, `atd` and `sysstat` (which starts its own timers): no timer or scheduled job starts. The image builders set it for their builder guest, so that no daily job writes into the root being built ([way-image.md](way-image.md), "No scheduled job in a builder guest") |
| `WL_INSTANCE_VERBOSE=1` | off | Show the whole console, not only `WAY-` lines |
| `WL_VM_MEMORY`, `WL_VM_CPUS` | 2048 MiB, 4 | Guest size; the process is capped at memory + 1 GiB |
| `WL_VM_SECONDS` | 300 | Limit for the whole run. Above 120, `run.sh` itself is stopped 60 s earlier (`WAY-TEST exit=124`) so that a hung payload still reports and powers off |
| `WL_VM_APPEND` | empty | Extra kernel command line |
| `WL_VM_INVTSC` | 0 | 1 gives the guest the invariant TSC (`-cpu host,+invtsc`), so a guest it boots itself gets a stable clock (the clean Debian VM, `tools/debvm/demonstrate.sh`) |
| `WL_INSTANCE_RESULTS_SIZE` | 64M | Size of the results disk |

## Writing a payload

A directory with a program named `run.sh`. In the instance the directory is mounted
read-only at `/way/payload`, and `run.sh` is started there as root with no input. The judge
marks `run.sh` executable on the payload disk itself, because a checkout with `core.fileMode`
false does not keep file modes: there `git commit -- <path>` records a new script as not
executable whatever `chmod` or `git update-index --chmod=+x` said.

Packages come from one place, on every base, by one contract. Every payload disk also
carries `.way-apt-snapshot.sh`, the base's own step, and its values `.way-archive` (the
`WL_ARCHIVE_*` of the base's environment file, `tools/instance/debian/image.env`; see
"Bases"): a payload that installs
packages runs `sh /way/payload/.way-apt-snapshot.sh` first (with `WL_INSTANCE_NET=1`), which
makes the base's dated archive snapshot the instance's only package source and fetches its
indexes, prints `WAY-ARCHIVE snapshot=<id>` when it has, and `WAY-ARCHIVE FAILED ...` (exit 1)
when the snapshot service cannot be used. The step is `tools/instance/debian/apt-snapshot.sh`
(two archives, each under its one key, with `.way-apt-keyring.py` beside it); the earlier
base's step and environment file left the tree with that base. A payload must not name these files, nor `.way-base`,
itself. `tests/way-packages/run.sh` fails when a guest script installs packages without it.

- Exit 0 for success. Print facts as `WAY-<TAG> ...` lines. A run fails, even if the exit
  status is 0, on a failure marker at the start of a line (`WAY-<TAG> FAILED ...` or
  `WAY-<TAG>-FAILED ...`, `<TAG>` being capitals and digits) and on a kernel splat in the
  kernel log of the boot (a warning with its call trace, BUG, Oops, a lockdep or sanitizer
  report, a stall or lockup: `tools/judge-log.sh` has both lists). What a payload prints is
  never taken for the kernel's word, and neither is what it writes into `/dev/kmsg`.
- A kernel record of priority 0 to 4 (emergency to warning) fails the run as well, splat or
  not, unless `tools/kernel-log.allow` names it for this run. The run's scope words there
  are `guest:instance`, `payload:<the payload folder's name>`, `suite:<the name of the
  folder it lies in>` (the suites build their payloads in a scratch folder of their own
  name; a caller that points a suite at another scratch folder changes that word; the
  suite's entries are then out of scope and the judge is only stricter; a word added through
  `WL_INSTANCE_SCOPE` cannot stand in for it, because its colon is rewritten),
  `config:<fragment>` for each configuration fragment
  of the kernel, and what `WL_INSTANCE_SCOPE` adds. A payload that makes the kernel warn on
  purpose needs an entry with a reason, scoped to itself.
- The judge runs `run.sh` through a `run.sh` of its own on the payload disk, the static
  program `tools/guest/handover.c`: the payload's is there as `.way-run.sh` (its `$0`),
  started from the same directory, in a control group of its own, its output read by that
  program and passed to the serial console and to `results/output.log` byte for byte (a
  NUL byte too; output that cannot be written fails the run). When it has
  returned, that group is killed, every other process of the instance is stopped (frozen,
  the system manager too), the payload's exit status and the kernel log are printed on the
  serial console, from where the judge takes them, and the instance is powered off at once.
  `WAY-TEST exit=` and `WAY-DONE` come from that program, and the instance's own shutdown
  does not run: for the instance this end is a loss of power. A payload must not have a file
  named `.way-run.sh`.
- The status that counts is that of `run.sh` itself, as that program saw it end. Work that a
  payload detaches (a background process, a unit it starts) is not in it: a payload that
  hands work off must wait for it and judge it itself before it exits.
- `WL_INSTANCE_SHUTDOWN=judged` has the instance end in the normal way instead: nothing of
  the payload's is killed or stopped by the judge, the instance shuts down as a system does
  (what the payload left running is stopped by that shutdown), and the kernel's messages of
  the shutdown are judged with the rest. It is for payloads that are not hostile (a process
  a payload left running could tamper with the console then), and it is what a kept disk
  (`WL_INSTANCE_COMMIT`) always gets: its file systems are unmounted, and a first boot that
  is to be followed by a second one ends as a real system's does.
- Write files to keep under `$WAY_RESULTS` (`/way/results`).
- The boot has finished when `run.sh` starts. For a session that starts later (a desktop
  login), wait for it.
- Nothing survives the run. A payload that installs packages for later runs is run with
  `WL_INSTANCE_COMMIT=<name>`, and later runs start from it with `WL_INSTANCE_BASE=<name>`.
- With a display, printing `WAY-SCREENSHOT <name>` has the judge take a picture of the
  screen at that moment; leave the screen alone for a few seconds afterwards.

## Reading results

Everything about a run is under `local/tmp/way-instance/run-<stamp>-<pid>/`, whose path the
judge prints:

| File | Content |
|---|---|
| `serial.log`, `serial.txt` | The serial console, raw and without carriage returns |
| `results/` | The results disk, read back by `tools/readback.py` (no mount, no root; below) |
| `results/output.log` | What `run.sh` printed |
| `results/journal.log`, `dmesg.log`, `failed-units.log`, `boot-blame.log` | The record of that boot as the instance's own service writes it when the shutdown is the normal one (`WL_INSTANCE_SHUTDOWN=judged`); not written otherwise, and never part of the verdict, which is made from the kernel log on the serial console (`tools/judge-boot.sh`) |
| `screenshots/<name>.png` | Pictures taken on `WAY-SCREENSHOT` |

A run ended by the outer time limit has its serial log, but the results disk then holds only
what had reached the disk.

The guest writes the results disk, so the host reads it back within fixed bounds
(`tools/readback.py --strict`): it parses the file system itself, with no tool run on it, and
copies only regular files and folders, at most 10000 entries, 16 folders deep, no file and no
sum of files larger than the disk (64 MiB by default, `WL_INSTANCE_RESULTS_SIZE`), every name a
single component without control characters, every entry an inode in use past the reserved ones;
nothing it makes is group- or world-writable. No tool repairs or replays the disk first: a run
that can pass ends through the hand-over's freeze or a normal shutdown, which write its journal
out; a disk whose journal was not finished (a run cut off by the time limit, a guest that
crashed) is read as it stands and fails the run: `run-instance: the results disk's journal was
not finished: its results were read as they stand, without replay`. The reader runs with a core
limit of exactly 1 byte (soft and hard): no core of it reaches the host's crash handler. Files are streamed into folders the host makes
new, beside `results/`, and moved into it only when the whole disk was read. Otherwise nothing
is kept in `results/` and the run fails: `run-instance: the results disk was not read back:
refused: <why>`. The largest results folder on record holds 39 entries and 1.38 GB (an image
build's root archive, on its 4 GiB results disk), two folders deep.

## Bases

The instance's base is Debian 13's cloud image. `tools/instance/base.sh` names it for
`fetch-image.sh`, `prepare.sh`, `mk-seed.sh`, `boot.sh`, `console.sh` and `run-instance.sh`;
`WL_INSTANCE_DIST` unset means `debian`, and any other value is refused (exit 2). The earlier
base has left the tree.

| | `debian` |
|---|---|
| Environment file | `tools/instance/debian/image.env` |
| Image | Debian 13 genericcloud amd64 20261116-2664 |
| Seed | `tools/instance/debian/seed/` |
| Prepared disks | `local/build/instance-debian/` |
| Scratch, run folders | `local/tmp/way-instance-debian/` |
| Root partition | partition 1, type Linux root (x86-64), no name |
| Account (`WL_INSTANCE_USER`) | `debian` |
| Package sources for payloads | Debian's archive and security archive on the snapshot service, each under its own key, each index pinned (`debian/archive-pins`) |
 Disks of kernel modules belong to a kernel build and are shared
(`local/build/instance/modules-*.img`).

A run cannot use the wrong base silently. `run-instance.sh` refuses, before anything is built
or booted, a payload without a file named `bases` (one name a line) that lists the chosen
base, and a prepared disk whose
chain of backing files does not end at the chosen base's pinned image (so a disk of the other
base, or of none, is never booted under this base's root partition and allow-list scopes).
`console.sh` checks the disk the same way. A run's report names its base (`run-instance: base
debian (trixie, <image>)`, and the file `base` in its run folder), and the kernel-log judge is
given the scope word `base:<name>`. An allow-list entry that holds for one base only joins its
words with `&` (`payload:desktop&base:debian`: that payload, on that base). Host cases:
`tests/way-tools/run.sh`, section 3.

What a base's environment file says is its alone: `base.sh` clears every value such a file
may set before it reads the file, so a value it does not set is empty, never one from the
caller's environment (host case: a hostile environment changes neither base's pin, folders,
account, masked units nor package sources).

**Which suites run on the base.** Every tracked payload's `bases` file names `debian` alone, and
the builders that stage payloads write the same. The standard image (`image/build.sh`) and the
Secure Boot image (`image/secureboot/build-debian.sh`) are built on Debian's fresh root
([way-image.md](way-image.md), "The Debian base").

Every payload disk carries `.way-base` (`WL_INSTANCE_DIST`, `WL_INSTANCE_USER`), so a payload
reads where it is and the account name there. Each base's package-source step (above): `INSTANCE_ARCHIVE_STEP`, `INSTANCE_ARCHIVE_TOOL` and
`INSTANCE_ARCHIVE_VARIABLES` in `tools/instance/base.sh`; the record holds those values and
no others, each double-quoted whole.

### The Debian base

**What the image pin rests on.** Debian publishes, beside each dated cloud image build on
`cloud.debian.org/images/cloud/trixie/<serial>/`, a `SHA512SUMS` file and a JSON manifest per
image (package list and the image's SHA-512), and **no signature**: there is no
`SHA512SUMS.sign`, `.gpg` or `.asc` (checked on 2026-11-19: all three are 404). So the pinned
SHA-512 and SHA-256 in `debian/image.env` fix the bytes, and who supplied them rests on the
TLS certificate of `cloud.debian.org` at the moment of the first fetch, and on nothing else.
`fetch-image.sh` checks the download against `SHA512SUMS` and both pins before it moves it into
place, and finds the root partition by type; it says that no signature exists. `prepare.sh`
checks both pins again before it makes a disk on the image. The hash-only pin is for internal use.
For builds from signed media, a Debian 13.7.0 builder installed from the verified official
netinst ISO has produced a standard WayLinux BIOS/GRUB image. The engineering cloud image
has a separate proposed verification method: compare each package-owned file with the
corresponding file from Debian's signed archive, then review the generated files. Dated builds stayed on the
site from 20250806 (41 builds on 2026-11-19); the fetched copy is kept under
`local/downloads/instance-debian-<serial>/` all the same.

**Signed installer media verification.** The default Debian cloud engineering builder
(`tools/instance/debian/image.env`, `fetch-image.sh`, `prepare.sh`) remains unchanged for
development builds (`docs/DECISIONS.md`, Decision 17). For signed installation media provenance,
`tools/verify-debian-installer.py` provides an opt-in, offline, fail-closed, read-only verifier for
pinned Debian 13 (`trixie`) installer media. It reuses `tools/instance/debian/keyring.py`,
`tools/check-sources.py`, and system `sqv` or `gpgv` across four separated stages:

1. `keyring_and_signer_trust`: isolates the single pinned OpenPGP certificate from an external
   Debian keyring through `tools/instance/debian/keyring.py`, checks its fingerprint, primary
   public-key packet body SHA-256, and User ID against an explicit JSON pin file, and optionally
   verifies the local pinned Debian archive trust chain (`image.env`, `archive-pins`, signed
   `InRelease`, `Packages.xz`, `debian-keyring`, and archive installer `SHA256SUMS`).
2. `signed_checksums`: checks detached OpenPGP signature(s) on `SHA512SUMS` (and optional
   `SHA256SUMS`) against that isolated single-key keyring alone, refusing weak signature hashes
   and malformed checksum grammar.
3. `release_media_selection`: enforces Debian 13 (`trixie`) release, architecture, media type,
   canonical filename `debian-<version>-<arch>-<media>.iso`, and exact agreement with the pinned
   digests.
4. `iso_bytes_validation`: requires either `--iso <path>` or `--metadata-only` (omitting both
   exits with status 2).

Offline full-ISO verification hashes the ISO stream read-only (SHA-512 and SHA-256 when provided
or pinned), checks the pinned byte size, and validates the ISO-9660 Primary Volume Descriptor
(`CD001`, sector 16, volume identifier, volume space size, logical block size 2048, and Volume
Descriptor Set Terminator) without mounting or booting:

```sh
python3 -I -B tools/verify-debian-installer.py \
  --pin debian-13.7.0-amd64-netinst.pin.json \
  --keyring debian-role-keys.pgp \
  --checksums SHA512SUMS --signature SHA512SUMS.sign \
  --checksums-sha256 SHA256SUMS --signature-sha256 SHA256SUMS.sign \
  --iso debian-13.7.0-amd64-netinst.iso \
  --json-out receipt.json
```

Pass `--archive-inrelease`, `--archive-keyring-src`, `--archive-packages-xz`,
`--archive-installer-sha256sums`, `--archive-pins tools/instance/debian/archive-pins`, and
`--image-env tools/instance/debian/image.env` to bind verification to the local pinned Debian
archive trust chain offline. Replace `--iso <path>` with `--metadata-only` to check stages 1 to 3
without an ISO file on disk:

```sh
python3 -I -B tools/verify-debian-installer.py \
  --pin debian-13.7.0-amd64-netinst.pin.json \
  --keyring debian-role-keys.pgp \
  --checksums SHA512SUMS --signature SHA512SUMS.sign \
  --metadata-only --json-out receipt.json
```

**Limits of `--metadata-only` and verifier scope.** Passing `--metadata-only` verifies signer
isolation, detached checksum signatures, and release/media digest selection only. It records
`stages.iso_bytes_validation.status = "NOT_VERIFIED_METADATA_ONLY"` and
`provenance_claims.iso_bytes_verified = false`. It does not read, hash, or validate any `.iso`
file bytes and does not authenticate downloaded media. In both modes, the tool never downloads
files, mounts images, boots virtual machines, or installs a builder disk, and always records
`provenance_claims.builder_root_installed_and_verified = false`.

**Pinned Debian 13.7.0 `amd64` `netinst` media.** Against this repository's pinned `debian/trixie`
13.7 archive snapshot (`20261118T000000Z`, import `20261117T203056Z`, `InRelease` SHA-256
`0584fba32e13e0ab8285fb16c27adea1ec03a73669c18702821094fd6ca86675`), independent verification
established the following pinned Debian 13.7.0 installation media:

- **CD signing key:** Debian CD signing key, fingerprint
  `DF9B9C49EAA9298432589D76DA87E80D6294BE9B`, 525-byte RSA-4096 primary public-key packet body
  SHA-256 `0382a83c601d4af7ee9c4b6f8c80e6d6c858ba2df0e1f001ea49f9a0573b2876`. Grounded through
  `main/binary-all/Packages.xz` (`55bef3400f6614ac8bfdd05922310d9ff456e458d0bf9a0a201e6d9359144108`)
  to `debian-keyring` `2025.07.26` (`33,751,188` bytes, SHA-256
  `b201fc5165cb91c0a8712c9a0fa8dded15729cb25cbe9d5e743986ec9b1256fb`) and its
  `usr/share/keyrings/debian-role-keys.pgp` (`26,383` bytes, SHA-256
  `f8d801993560d6a21349b73974f8dbcec444c69298d33a350c86200dba7b5251`), whose isolated `4,469`-byte
  certificate (SHA-256 `b170997fa60b664a5fa0b8f69fde618c8f3fd1209a7bb50739f59666be4b1f22`) matched
  `salsa.debian.org/debian-keyring/keyring` (`debian-role-keys-pgp/0xDA87E80D6294BE9B`)
  byte-for-byte and matched `www.debian.org/CD/key-DA87E80D6294BE9B.txt` on the primary public-key
  packet body byte-for-byte.
- **Signed checksums (`cdimage.debian.org/cdimage/archive/13.7.0/amd64/iso-cd/`):** `SHA512SUMS`
  (`494` bytes, SHA-256 `5ecd51efd8ec5e1e33a2775af2fbefc106b8bf011441e3fe3fbe27be30ba7482`) and
  `SHA256SUMS` (`302` bytes, SHA-256
  `de6d320c52b0fa02787e4a6f58115ace89f821865baaeba86115c723f34cbab4`), both verified with detached
  signatures dated `2026-09-12`. Archive-signed installer manifest:
  `main/installer-amd64/20250803+deb13u7/images/SHA256SUMS` (`80,699` bytes, `640` entries,
  SHA-256 `31a1a4fc99c5b0a729d261f137cd7e1599bfa6f214f83fe4e596543d8ccf2dec`).
- **Media artifact:** `debian-13.7.0-amd64-netinst.iso` (`792,723,456` bytes, SHA-512
  `ef04d0276850d70e4aaec0b55003628660e9631b26e35215a70ab3c8c707294a4b12731bc73c75a932902f703a7c278310ca99df28d6b36fb06d5618d8d0f678`,
  SHA-256 `a7ef94ac2fb9a7fec454552abd629b7cc9d5155c886165a45649f5ce6167e355`, ISO-9660 volume ID
  `Debian 13.7.0 amd64 n`, `387,072` blocks of `2,048` bytes).

Host tests live in `tests/way-tools/debian_installer_verify_test.py` (also run by
`tests/way-tools/run.sh`). Separate native checks installed a clean 199-package Debian builder from
this ISO and used its prepared layer to build a fresh 812-package WayLinux BIOS image.
On the first offline boot, GRUB loaded `7.3.4-way+`, the user completed setup and
signed in to the Wayland desktop through GDM. On a second boot, the same user
signed in again with the saved setup. The standard installer also wrote
that image to a blank 12 GiB virtual disk. The two disks had identical virtual contents,
and the source image retained its SHA-256. [Build and boot evidence](../STATUS.md#toward-the-first-release)

**Pristine builder disk from signed installation media.** As an opt-in step built on top of
`tools/verify-debian-installer.py`, `tools/install-debian-builder.py` (with helpers and tracked
inputs under `tools/signed-installer/`) installs or independently verifies a standalone pristine
Debian 13 builder disk offline without altering the default Debian cloud engineering builder
(`docs/DECISIONS.md`, Decision 17). Tracked public inputs are
`tools/signed-installer/debian-13.7.0-amd64-netinst.pin.json` (matching the pinned Debian 13.7.0
`amd64` `netinst` media above) and `tools/signed-installer/debian-13-builder.preseed` (offline,
`firmware=never`, `main`-only, GPT `/dev/vda1` ext4 root + `/dev/vda2` `bios_grub`, ordinary user
`debian` in `sudo`, no SSH server, no passwordless serial autologin, and linted against Debian 13
`cdebconf 0.280` parser and `rfc822db` round-trip rules).

1. **Offline preflight (0 VMs):** checks the pin, preseed hygiene and `cdebconf 0.280` lint,
   `tools/instance/debian/{image.env,archive-pins,keyring.py}`, optional verified media receipt or
   live `tools/verify-debian-installer.py` inputs, optional ISO-9660 `pool/main` closure, pinned
   toolroot QEMU binaries, and host KVM/headroom admission (add `--offline-only` to check inputs
   without requiring `/dev/kvm` or host headroom):

```sh
python3 -I -B tools/install-debian-builder.py preflight \
  --verify-receipt receipt.json \
  --iso debian-13.7.0-amd64-netinst.iso \
  --json-out preflight.json
```

2. **Offline signed ISO to pristine builder disk (`install`):** never downloads files and refuses
   unverified ISOs or `--metadata-only` receipts. Pass either `--verify-receipt <full-iso-receipt>`
   from `tools/verify-debian-installer.py --iso` or `--keyring`/`--checksums`/`--signature` (to
   invoke `tools/verify-debian-installer.py --iso` directly). The tool serializes on the project's
   shared `local/locks/lane-heavy.lock` (plus `signed-installer.lock`), enforces proactive storage
   headroom admission before staging and immediately before each guest start, seals the verified ISO
   into a read-only `memfd`, appends `/preseed.cfg` with a per-run in-memory disposable `$6$`
   password hash to a copy of `/install.amd/initrd.gz` without modifying the ISO, runs Boot 1
   (offline `-nic none`, `-no-reboot`, rejecting host `SIGTERM` as guest poweroff) and Boot 2
   (normal SeaBIOS/GRUB disk boot without `-kernel`/`-initrd`, ordinary user `debian` + `sudo` probe
   and clean poweroff), inspects the stopped disk rootlessly via `tools/readback.py` and
   `tools/release/ext4.py` (never reading `/etc/shadow`), scans the sealed raw disk stream and
   staged image in bounded memory to ensure the disposable plaintext password never persisted while
   keeping the guest's own `/etc/shadow` verifier confined to the owner-only disk, verifies 100% of
   installed packages against ISO `pool/main`, verifies `/boot/vmlinuz` and
   `/usr/lib/binfmt.d/python3.13.conf`, proves `tools/instance/debian/keyring.py` extracts both
   `WL_ARCHIVE_KEY` and `WL_ARCHIVE_SECURITY_KEY` from the installed `debian-archive-keyring.pgp`,
   re-hashes the ISO after exit, audits persisted logs and staged sidecars for disposable plaintext
   or crypt-hash leakage, and publishes `<output>.qcow2` (`0400`, owner-readable only),
   `<output>.qcow2.installed-packages.tsv`, `<output>.qcow2.record`, and `<output>.qcow2.proof.json`
   using atomic no-clobber links with rollback on partial failure only on PASS:

```sh
python3 -I -B tools/install-debian-builder.py install \
  --verify-receipt receipt.json \
  --iso debian-13.7.0-amd64-netinst.iso \
  --output local/build/pristine-debian-13.7.0.qcow2
```

3. **Offline independent disk verification (`verify-disk`, 0 VMs):** verifies a standalone pristine
   `.qcow2` (refusing overlays with backing chains) and stopped-disk GPT/ext4 contents. By default,
   authenticated release-eligible verification (`verification_tier=authenticated-release-eligible`)
   requires `--iso <verified.iso>` or `--iso-fd <sealed-memfd>`, signed media verification
   (`--verify-receipt` or `--keyring`/`--checksums`/`--signature`), and a verified `.qcow2.record`,
   deriving the full `pool/main` package table, kernel digest, and archive keyring digest directly
   from the authenticated ISO. Non-release diagnostic checks (such as `--iso-packages-tsv`, omitted
   media signature verification, or `--no-record`) fail closed unless
   `--allow-unauthenticated-diagnostic` is passed explicitly, in which case the verdict is marked
   `DIAGNOSTIC_PASS` with `release_eligible=false`:

```sh
python3 -I -B tools/install-debian-builder.py verify-disk \
  --disk local/build/pristine-debian-13.7.0.qcow2 \
  --iso debian-13.7.0-amd64-netinst.iso \
  --verify-receipt receipt.json \
  --json-out verify-disk.json
```

**Scope boundary.** `tools/install-debian-builder.py` covers authenticated pristine builder disk
installation and independent stopped-disk verification (`builder_root_installed_and_verified=true`,
`builder_layer_prepared=false`, `waylinux_product_image_built=false`). Offline host, admission, and
mocked-VM tests live in `tests/way-tools/signed_installer_builder_test.py` and
`tests/way-tools/signed_installer_admission_test.py` (both wired into `tests/way-tools/run.sh`).

**Opt-in Layer 1 builder preparation over a pristine disk.** Built on top of the verified Layer 0
pristine `.qcow2`, `tools/prepare-debian-builder.py` (with helpers in
`tools/signed-installer/layer.py` and offline tests in
`tests/way-tools/signed_installer_layer_test.py`, wired into `tests/way-tools/run.sh`) prepares and
independently verifies a reusable, read-only (`0400`) Layer 1 copy-on-write WayLinux builder
overlay without modifying the immutable Layer 0 disk or changing the default Debian cloud
engineering builder (`tools/instance/`, `image/`, Decision 17):

1. **Offline preflight (0 VMs):** validates the immutable Layer 0 `.qcow2` and `.record`, tracked
   helper digests, deterministic `layer_tag`, toolroot QEMU/e2fsprogs binaries, and host KVM/headroom
   admission (pass `--offline-only` to skip live `/dev/kvm` and headroom checks):

```sh
python3 -I -B tools/prepare-debian-builder.py preflight \
  --pristine local/build/pristine-debian-13.7.0.qcow2 \
  --expected-pristine-sha256 <pristine-sha256> \
  --json-out preflight-layer.json
```

2. **Prepare reusable Layer 1 overlay (`prepare`):** serializes under `local/locks/lane-heavy.lock`,
   enforces strict `<70%` storage admission, creates a CoW overlay backed by the immutable `0400`
   Layer 0 disk, installs only the pinned WayLinux builder preparation units/hooks offline, runs
   validation boots (optionally including a verified guest-built WayLinux kernel via
   `--probe-kernel-out`), confirms Layer 0 bytes are unchanged, and publishes a frozen `0400` Layer
   1 `.qcow2` with `.record` and `.proof.json` sidecars via atomic no-clobber links:

```sh
python3 -I -B tools/prepare-debian-builder.py prepare \
  --pristine local/build/pristine-debian-13.7.0.qcow2 \
  --expected-pristine-sha256 <pristine-sha256> \
  --output local/build/prepared-builder.qcow2 \
  --json-out prepare-layer.json
```

3. **Offline Layer 1 verification (`verify-layer`, 0 VMs):** verifies the frozen `0400` Layer 1
   `.qcow2`, its two-link backing chain to the immutable Layer 0 disk, `.record` metadata, and
   expected pristine SHA-256 without starting a VM:

```sh
python3 -I -B tools/prepare-debian-builder.py verify-layer \
  --layer local/build/prepared-builder.qcow2 \
  --expected-pristine-sha256 <pristine-sha256> \
  --json-out verify-layer.json
```

Wiring the opt-in Layer 1 overlay into default `image/build.sh` or public release pipelines remains
separate follow-on work; the default Debian cloud engineering builder stays unchanged per Decision
17.

**Package sources.** `debian/apt-snapshot.sh` removes every source the image has, writes
Debian's archive (`trixie trixie-updates`) and security archive (`trixie-security`), `main`
only, both at the snapshot time of the pin file on `snapshot.debian.org`, each with a
`Signed-By` keyring that holds exactly one certificate, cut out of the image's keyrings by
fingerprint (`keyring.py`): `WL_ARCHIVE_KEY` for the archive, `WL_ARCHIVE_SECURITY_KEY` for
the security archive. After `apt-get update` it checks once more with `sqv` that each
`InRelease` is signed by its own archive's key, and then that each is the pinned one (below).
`Check-Valid-Until: no` is needed for a snapshot; the freshness it gave up is this project's to
watch (below).

**Index pins.** A snapshot time and a key do not pin the package set: a changed or compromised
snapshot host could serve another validly signed index for the same time, resolve the time to
another import, or withhold the security index. So the indexes themselves are pinned, in the
tracked file `tools/instance/debian/archive-pins`:

```
snapshot 20261118T000000Z
index debian/trixie 20261117T203056Z 0584fba32e13e0ab8285fb16c27adea1ec03a73669c18702821094fd6ca86675
index debian/trixie-updates 20261117T203056Z 871ca324ca5e0d5e848fafbd9be0b6ff245563ef2362f685d15ccefc55a0a294
index debian-security/trixie-security 20261117T223407Z 619dd69e766c1f8ea8dd5bb1741154960804a8b9849b021e14c8fd1c6af269ab
```

One `snapshot` line (the time asked of the service); per signed index the archive (the last part
of its address), the suite, the import the service resolved the time to for that archive, and
the SHA-256 of the `InRelease` file. `base.sh` reads the file: its snapshot line is
`WL_ARCHIVE_SNAPSHOT` (set nowhere else) and its lines but comments and empty ones are
`WL_ARCHIVE_INDEX_PINS`, which the payload disk's record carries whole. Where it is compared:

- **In the guest, on every run** (`apt-snapshot.sh`): before any network use, every pin line
  must be one of the two forms exactly (one space between fields, lowercase digest, a time of the
  service's form, names of lowercase letters, digits, `.`, `+` and `-` not beginning with `-` or
  `.` and without `..`), the snapshot pinned once and for the time asked, at least one index, no
  index twice; APT must read its sources and keep its lists and caches in the usual places only,
  and every setting that would accept an unsigned or weakly signed archive
  (`AllowInsecureRepositories`, `AllowWeakRepositories`, `AllowDowngradeToInsecureRepositories`,
  `AllowUnauthenticated`, `Trusted`, `TrustCDROM`, wherever in APT's tree) must be plainly false
  (`0`, `no`, `false`, `without`, `off`, `disable`: anything else is refused, as APT takes `with`,
  `enable` or `0x1` for true). After the update and `sqv`: every index the sources ask for is
  there and no other, no `Release` or `Release.gpg`, and every other list APT keeps is a regular
  file (no folder, no link) of one of those indexes and of a component the sources ask for
  (`main`); the service is asked
  which import the time resolves to (it answers a dated folder, `<archive>/<time>/dists/`, with a
  redirect to `<archive>/<import>/dists/`) and, for that import, which `InRelease` it serves
  (its redirect names the file by SHA-1), which must be the bytes APT accepted; then every pinned
  index fetched with its digest and import (compared as text), and every fetched index pinned.
  Each fault is a line `WAY-ARCHIVE FAILED index <archive>/<suite>: ...` (or `... pin line
  '<line>' ...`), and the step exits 1. **On every exit that is not the end of a completed pinned
  run** (a fault before or after the sources are written, a usage fault, a step stopped under
  `set -e`, the end of `--unpinned`, a `HUP`, `INT`, `QUIT`, `PIPE` or `TERM`) the step withdraws
  every package source (all of `sources.list.d` and `sources.list`, the image's own too, a kept
  layer's earlier ones, and what APT would read in any other place it is configured to use),
  every list APT fetched (partial ones too), APT's caches and the downloaded packages, and then
  says so (`WAY-ARCHIVE withdrawn: ...`); a step stopped before its end also says that
  (`WAY-ARCHIVE FAILED the step stopped before its end (exit status <n>)`). The exit handler is
  set before the first exit that could leave a source behind, withdraws before it writes
  anything, and does not depend on any write succeeding (a full or closed output); the command of
  `--unpinned` runs as a program of its own, so no shell builtin given as that command reaches
  the handler. What no handler can catch: the step killed outright (`SIGKILL`) or the instance
  stopped in the middle; only the payload that runs the step, or the machine, can do that, and a
  kept layer is not committed from a run that fails. Shown in instances: after each kind of
  failure, `apt-get update` and then an install fail (below); and on the host, by the step's own
  code played in a folder of the test's with stand-ins for APT, `sqv` and the service
  (`tests/way-tools/run.sh`). The service's answers are read whole,
  never split into words or globbed, and bounded. It prints `WAY-ARCHIVE index <archive>/<suite> import=<import>
  sha256=<digest> date=<Date of the signed text> signer=<key>` per index, `WAY-ARCHIVE pin
  snapshot=<time> age-days=<days>` and `WAY-ARCHIVE snapshot=<time>`, and keeps the record
  (`archive-indexes.txt`) and a copy of each index (`archive-indexes/`) in the results.
- **In the guest, before each later package transaction** (`sh /way/payload/.way-apt-snapshot.sh
  --recheck <step>`, after a pinned run): nothing is fetched (no step fetches the indexes again
  after the proof, and a pinned index that is gone is a fault); the list folder has exactly the
  file names recorded at the proof, every pinned index is there at its pinned SHA-256, and every other list is the
  file its pinned index names (its SHA-256 in the signed text, of the file or, when APT keeps it
  compressed, of its text); APT's caches are dropped, to be made again from those lists. It
  prints `WAY-ARCHIVE recheck <step>: <n> indexes as pinned, <m> lists as they name them:
  <archive>/<suite>=<sha256> ...`; a fault is a `WAY-ARCHIVE FAILED index ...`,
  `WAY-ARCHIVE FAILED list ...`, or `WAY-ARCHIVE FAILED the package lists in use ...` line and
  withdraws everything, as above. The Debian image's builder runs it before each package
  transaction ([way-image.md](way-image.md), "The Debian base"), the desktop layer before its one
  install.
- **On the host, from the run's record** (`tools/instance/debian/check-run.sh`, which
  `run-instance.sh` calls for every run of this base that had the network (`WL_INSTANCE_NET=1`:
  such a run must have used the step, as the network of this base is for the package archives
  alone), and for every other run whose console shows a `WAY-ARCHIVE` line or the unpinned mark
  or whose results hold the record or the mark; `INSTANCE_ARCHIVE_CHECK` in `base.sh`): no mark of an unpinned snapshot anywhere; the record is there; the
  console's index lines are exactly its lines; every recheck line on the console names exactly
  the record's indexes at the record's digests; each index was
  fetched for the pinned time (APT's file name holds it); each copy brought back has the recorded
  SHA-256; and the record against the tracked pin file by the step's own comparison
  (`apt-snapshot.sh --check-pins`). Any fault fails the run (`run-instance: the package indexes
  of this run are not the pinned ones`), with lines `archive-pins: index <archive>/<suite>:
  ...`. What the guest brought back is read only as regular files of its own (no
  links), in folders of its own (once `results/`
  or `results/archive-indexes/` is a link or another kind of file, nothing below it is opened,
  hashed or told of), within a bound of size; the record is read once, line by line (its last
  line too when it has no newline), into lines of one form (six fields, one space apart, no byte
  but letters, digits, spaces and `. _ + : , / -`) that every later reading takes, and an entry
  whose file name is not the pinned time's is not opened; nothing of it is split into words or
  globbed on the host, no value of the guest's reaches `awk` as program text or as a variable
  with escapes, and a console whose index lines differ from the record never passes. The bounds
  are this check's own: they apply to the files as the runner read them back; the reading
  back itself is the runner's. A guest that says its indexes matched while it
  used others is caught by the digests it brought back. `--unpinned` leaves its mark on the
  step's output, as a record of the kernel log (passed on whole by the hand-over) and as
  `.way-archive-unpinned` on the results disk whatever `WAY_RESULTS` says, so a run that used it
  fails even when its output is sent elsewhere. Not claimed: a payload with root that sets out
  to forge the record and the copies as well as the console, or that brings back genuine copies
  of the pinned indexes and then installs from elsewhere (an image built on this base must check
  its installed packages against the pinned indexes itself), as for the instance's other
  judgements ("How a run works").
- Host cases: `tests/way-tools/run.sh`, section 3 (the pin file's reading, the comparison, the
  host check on made-up run folders, links, pipes and globs among them, and the runner's call of
  it).

**Moving the pin.** Only by `tools/instance/debian/pin-update.sh <time> [package...]` (under the
heavy lane). In an instance it checks the current pins as every run does, takes for every
package of an installed set (what the base disk has installed, and the named packages with what
they would pull in) the highest version the snapshot's sources offer (not APT's candidate, which
stays the installed version when that is newer), fetches the new time with the step's
`--unpinned` mode (steps as above, no pin compared, its record under `new/`), takes the
installed set's versions there (what the base disk has installed, and the named packages with
what they would pull in under the new sources) as the command that mode runs, and then the step
withdraws everything. A package only one side's sources pull in is shown as `(not-in-the-set)`
on the other. Package names are lowercase letters, digits, `.`, `+` and `-`, not beginning with
`-` or `.`, and reach APT after `--`. The host's check fails that run by design; the command
reads its results all the same (after checking that QEMU, the kernel log's judge and the
current pins were content; its folders before any file in them, each a folder of the run's own;
the new record read as the host's check reads every record, `check-run.sh --record`; and each
new copy hashed itself against that reading), prints
the old and new import and digest of each index and every version that changes, and writes the
new pin file (the tracked file by default, `WL_PIN_OUT` for another path) for review with `git
diff`. It commits nothing; no build calls it and nothing else writes the pin file, so a pin never
changes silently. It refuses a time less than two days old: the service resolves a time to the
latest import at or before it and caches its answers for up to a day (`max-age=86400`), so its
answer for a recent time can still change and can differ between two requests of one run. That
was seen on 2026-11-20 for `20261120T000000Z`: APT got one `trixie-updates` and one
`trixie-security` for the dated request, while the import the service then named for the dated
folder (`20261119T203050Z`, `20261119T235312Z`) served others; the step failed on both indexes,
naming each (`the import ... serves another index ... than the one APT accepted`).

**Freshness.** With the expiry check off, nothing in APT warns that the pinned security index is
old. Every run of this base that uses the step prints the pin's age: in the guest (`WAY-ARCHIVE
pin snapshot=<time> age-days=<days>`) and on the host (`archive-pins: pinned snapshot <time>, <n>
days old`, and `archive-pin` in the run folder: `snapshot=<time> age-days=<days>
pins-sha256=<digest of the pin file>`), the age counted from the snapshot time. A published
image needs a pin no older than a bound; the release work sets that bound, and no bound is set
here.

**The two keys.** `WL_ARCHIVE_KEY` (`04B54C3CDCA79751B16BC6B5225629DF75B188BD`, Debian Archive
Automatic Signing Key (13/trixie)) and `WL_ARCHIVE_SECURITY_KEY`
(`5E04A1E3223A19A20706E20F9904613D4CCE68C6`, Debian Security Archive Automatic Signing Key
(13/trixie)) were first read from the image's `debian-archive-keyring` 2025.1, whose bytes rest
on `cloud.debian.org`'s TLS alone. On 2026-11-20, 03:48 to 03:51 UTC, from the host, over HTTPS from Debian's own
sites only (every fetch with its SHA-256 in the unit's report), four sources that do not pass
through the image agreed, each key's primary key packet byte for byte (SHA-256 of the packet
body `0a5adec3207421e86bdf451a5733ef862a645d6758b2b50a7457a49f96d3a69f` for the archive key, `a7457ac0425e1763a997a5f235184f4e458ba4980e237fa2d080566085c74c61` for the security key):

| Source | Host | What agreed |
|---|---|---|
| Debian's archive key page, `keys.html`, and the key files `keys/archive-key-13.asc`, `keys/archive-key-13-security.asc` | `ftp-master.debian.org` | The page's two fingerprints; the files' fingerprints and primary key packets |
| The announcement of the keys, debian-devel-announce, April 2025 (`2025/04/msg00001`) | `lists.debian.org` | Both fingerprints and both subkeys; the SHA-256 it gives for each key file (`6f1d277429dd7ffedcc6f8688a7ad9a458859b1139ffa026d1eeaadcbffb0da7`, `844c07d242db37f283afab9d5531270a0550841e90f9f1a9c3bd599722b808b7`) is the digest of the files fetched from ftp-master; its inline key blocks' packets |
| The keyring's source repository, `release-team/debian-archive-keyring`, `active-keys/add-trixie-automatic` and `add-trixie-security-automatic` (added in commit `a7cb838d3839`, April 2025) | `salsa.debian.org` | Fingerprints and primary key packets |
| The keyring package as the pinned snapshot serves it, `debian-archive-keyring_2025.1_all.deb`, reached from the pinned trixie `InRelease` (fetched again on the host: the pinned digest), whose signature by the archive key's signing subkey `B8E5F13176D2A7A75220028078DBA3BC47EF2265` (the one the announcement names) `gpgv` verified with the ftp-master key file, to `main/binary-all/Packages.xz` and the package by their SHA-256 there | `snapshot.debian.org` | Both keys in `debian-archive-keyring.pgp`; its `trixie-automatic.asc` and `trixie-security-automatic.asc` are the ftp-master files byte for byte |

The host's fetches of the three pinned `InRelease` files have the pinned digests, and each
verifies (`gpgv`) under its own archive's ftp-master key and not under the other's. The
image's own `/usr/share/keyrings/debian-archive-keyring.pgp`, read in an instance
(`tests/way-debpin` install payload), is the package's byte for byte (SHA-256
`506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017`, package 2025.1 on both
sides), and `dpkg --verify debian-archive-keyring` there is clean.

So the pinned fingerprints rest on four Debian hosts having served the same keys to this host
within three minutes, over HTTPS (the certificates were checked by `curl` against the host's
certificate authorities, not recorded), and they no longer rest on the cloud image alone. The
four are not independent roots of trust: the announcement's signature was not checked (it
counts as a fourth host's copy of the text, nothing more), and the snapshot's index was verified
with the key from ftp-master, which shows the four consistent, not a second root. **Not established:** the announcement's
own signature (it needs the FTP master's key from Debian's developer keyring; not checked); the
keys' certifications by the FTP masters and by the bookworm keys (not checked); anything beyond
what the WebPKI and Debian's hosts served on that day (all four are reached over the same
network from the same host, under the same certificate authorities); and the builder image's
own bytes, which still rest on `cloud.debian.org`'s TLS alone (a later unit).

**Negative controls.** In instances (`tests/way-debpin/run.sh control <name>`, each run once,
each must fail with the line that names the index; the step itself unchanged, its record changed
as the control says): `other-snapshot` (another time served under these pins), `other-key` (the
security archive's source answered with the main archive's `trixie-updates`, validly signed by
the main archive's key), `security-missing` (the security index not fetched; simulated by a
record that does not ask for it, as the service cannot be made to withhold it: what it shows is
the pin and host check catching the missing index, not APT's handling of a refused one, which
`other-key` shows), `no-match`, `malformed`, `duplicate`, `abort` (the step stopped under
`set -e` by a copy that does not fit its results), `full-output` (the step's output on
`/dev/full`, so every write it makes fails, its handler's too), `hangup` (a `SIGHUP` once its
sources are written), `pipe` (its output into a pipe whose reader has gone: in an instance its
writes fail, as the payload service runs with `SIGPIPE` ignored, systemd's default; `SIGPIPE`
itself, with `HUP` and `QUIT`, is shown on the host),
`unpinned-exec` (`--unpinned` given the builtin `exec true` as its command), `insecure-config`
(`Acquire::AllowInsecureRepositories "enable";` in APT's configuration), `stray-release` and
`stray-component` (a `Release` file, and a list of `non-free` under a pinned suite, put among
APT's lists during the update by an APT hook); after each, `apt-get update` and an install of a
package the disk does not have fail, on the base disk and (`malformed`) on a kept layer.
Runs only the host can fail: `no-step` (a run with the network that installs from the image's
own sources without the step) and `hidden-unpinned` (`--unpinned` with its output and results
sent elsewhere). And on the host the same and more as host cases (above).

The step accepted the same three indexes, with the dates below, in every networked run of the
unit that made this base and of this one:

| Index | SHA-256 | Date | Import |
|---|---|---|---|
| `trixie` | `0584fba32e13e0ab8285fb16c27adea1ec03a73669c18702821094fd6ca86675` | Sat, 12 Sep 2026 07:55:41 UTC | 20261117T203056Z |
| `trixie-updates` | `871ca324ca5e0d5e848fafbd9be0b6ff245563ef2362f685d15ccefc55a0a294` | Tue, 17 Nov 2026 20:11:06 UTC | 20261117T203056Z |
| `trixie-security` | `619dd69e766c1f8ea8dd5bb1741154960804a8b9849b021e14c8fd1c6af269ab` | Tue, 17 Nov 2026 22:33:40 UTC | 20261117T223407Z |

**What differs from the earlier base, and what does not.** cloud-init 25.1 reads the same
NoCloud seed; the network is rendered by netplan for systemd-networkd as it was there; the root
partition is grown on the first boot by cloud-init's growpart (`cloud-guest-utils`), so the
GPT warning (`GPT:Primary header thinks Alt. header is not at the end of the disk.`, priority 4)
is printed by `prepare.sh`'s boot only, which is not judged, and by no later boot. The image
carries AppArmor 4.1 (`aa-enabled`; 106 profiles load), kmod 34, systemd 257, Python 3.13 and
`sqv` (no gpg). The clock service is masked as well (`WL_INSTANCE_MASKED`), as it would ask
public time servers whenever the instance has a network card. The gate passes unchanged; its
judged boot prints no kernel record of priority 0 to 4 (see "Nothing in flight at the
power-off" below for the one that did, on this base and the earlier one), and 109 audit records (at most 106 in
any second) against the limiter's 400.

## Disks and layers

```
local/downloads/instance-<serial>/<image>     pinned, read-only, never booted
  └─ local/build/instance-debian/<base disk>.qcow2  prepare.sh: first boot done (about 28 MiB)
       ├─ run-<id>/disk.qcow2                 one run; deleted afterwards
       └─ desktop.qcow2                       a kept layer (WL_INSTANCE_COMMIT=desktop)
            └─ run-<id>/disk.qcow2
```

Backing files are named relative to the overlay, so the folder can move. The base disk's name
is `WL_INSTANCE_BASE_DISK` in the base's environment file, and every runner reads the
prepared-disk name `base` (`WL_INSTANCE_BASE=base`, the default) as that disk
(`tools/instance/base.sh`, `instance_prepared`). `prepare.sh` makes it once and never replaces
it: a new base disk takes a new name, beside the old one, which a run still holding it keeps;
every layer made from the old one must then be made again (it says so). Its record
(`<base disk>.record`) names the kernel the first boot ran under (`made-under boot-kernel ...`).
The base disk `base-debian-image-<12 hex>` is made under the pinned image's own kernel
(`tools/instance/debian/image-kernel.sh`), whose SHA-256 begins with those digits, and prepare.sh
refuses any other kernel for it:
`WL_KERNEL_OUT=$(sh tools/instance/debian/image-kernel.sh) sh tools/instance/prepare.sh`.

What the first boot does, from the seed: cloud-init sets the host name, makes the default
user (`WL_INSTANCE_USER`: `debian`, no password), grows the root partition to the
disk (12 GiB by default, `WL_INSTANCE_DISK_SIZE`), then runs `guest/install.sh` from the seed
disk. That installs the two units, gives the serial console a root login without a password
(the console belongs to whoever runs the virtual machine; nothing in the instance has a
password and no secret is in this repository), zeroes every inode table of the disk's ext4
file systems (below), and turns cloud-init off for later boots. The seed needs no network.

### Nothing in flight at the power-off

ext4 zeroes in the background the inode tables a file system has not zeroed yet (the kernel
thread `ext4lazyinit`, one group at a time, from a few seconds after each mount). The prepared
disks of both bases of the time had most groups not zeroed (the earlier base 68 of 88, Debian 72 of 95: the
images' own groups and those the first boot's grow added), and the results disk had its one
group's not zeroed either. Every run starts from the prepared disk again, so before this was
found every boot zeroed the same groups anew, and a request of it in flight when the hand-over
powered the instance off failed: `I/O error, dev vda, sector ... op 0x9:(WRITE_ZEROES)`,
priority 3, on the console's tail, which fails the judge (way-debbase fix round 1: 9 of 143
gate runs before the fix, 2 of them on the earlier base). The changes:

- The results disk, made new for every run, is made with its inode tables zeroed
  (`mkfs.ext4 -E lazy_itable_init=0`); before, the instance zeroed them during the payload.
- `guest/install.sh` zeroes them on the first boot, once, at full speed (`init_itable=0`), and
  checks that every group of every writable ext4 file system says `ITABLE_ZEROED`
  (`WAY-PREPARE inode tables ...`); a prepared disk without that is not kept. Later boots have
  nothing to zero. A prepared disk made before this change must be made again.
- The hand-over (`tools/guest/handover.c`), after everything else is stopped and synced,
  freezes every file system on a block device (writers drained, journal written out; ext4's
  thread leaves a frozen file system alone) and then waits until no disk has a request in
  flight, reads ahead included, before its end line. A failure of either is a `WAY-INIT
  FAILED` line. What the payload wrote was already safe before: the hand-over syncs after the
  stop, the failed requests were the kernel's own zeroing of unused inode tables, and a disk
  that is kept is shut down in the normal way, whose kernel messages are judged.

### A target drive

`WL_INSTANCE_TARGET=<name>` gives the instance one more disk: empty (a new qcow2 file of
`WL_INSTANCE_TARGET_SIZE`, default `12G`, a whole number of `M` or `G`), writable, attached with
the serial `way-target`, so the guest finds it as `/dev/disk/by-id/virtio-way-target` whatever
the order of its disks. It is how an image builder installs a root onto a disk of its own and
hands only that disk out of the guest (unit B3b, the fresh root: `image/debian/layout`,
`image/disklayout.py`), instead of keeping its own disk (`WL_INSTANCE_COMMIT`).

- A passing run keeps it as `<name>.target.qcow2` in the base's folder of prepared disks
  (`local/build/instance-debian/` on the Debian base); a run that did not pass deletes it with
  its other disks and says so. It is never kept over a file of that name: the name is refused
  before anything boots when such a file exists, and a file that appeared during the run fails it.
- The instance disk stays the guest's first disk, `/dev/vda` (the image builders' guards name
  it): the target drive has a PCI slot of its own (`0x18`), after every slot the instance's other
  devices are given, so it is the last virtio disk the guest finds. Without it, a disk given as
  `-device` is created before the other disks and takes the first name.
- A run with a target drive is always shut down in the normal way, its shutdown judged
  (`WL_INSTANCE_SHUTDOWN=judged`), so that the guest's file systems on it are unmounted; the
  drive honours the guest's flushes (`cache=writeback`).
- Refused before anything boots: together with `WL_INSTANCE_COMMIT` (a run keeps its target
  drive or its own disk, not both); a name that is not plain (letters, digits and `._-`, not
  first a dot); a size that is not a whole number of `M` or `G`; `WL_INSTANCE_TARGET_SIZE`
  without `WL_INSTANCE_TARGET`.
- The kept drive is guest bytes, and on the build machine only these take them:
  `image/disklayout.py verify` (the two table copies at the layout's fixed places);
  `image/reproducible.py` (`normalize-target`, `scan-target`, `scan-expanded`) and the path-leak
  scanner it runs, `tests/way-reprobuild/check.py`. Both run with a core limit of exactly 1 byte,
  and every program either of them starts on guest bytes (e2fsprogs, `fsck.fat`, `qemu-img`,
  `qemu-nbd`, the decompressors, `journalctl`) starts through ONE helper, `tools/bounded.py`: a
  core limit of 1 byte read back before the program runs, memory, the size of what it writes, a
  deadline, and a bound on its output (a stream's by the scanner's expansion budget); a self-test
  reads their source and fails on any other way of starting a program. A guest's archive is
  checked member by member from its headers before any program parses it (names inside the
  root, kinds a root holds, links, counts, a deadline), expanded within the partition's size, and
  a guest file system's counts are checked against its partition before a program is given them.
  A call removes nothing it was given and, on failure, exactly what it made; a refusal is one
  line naming the program.
- Cases: `tests/way-tools/run.sh` (attached once under its serial, kept with what the guest wrote,
  deleted after a failing run, each refusal); one instance run proves it end to end (a payload
  writes a known pattern onto the drive, the kept drive holds exactly the pattern, and a failing
  twin leaves no drive; the payload fails unless the root is on `/dev/vda` and the target is the
  last virtio disk).

## The kernel

`kernel/configs/instance.config` is merged after the development configuration. Each option
is there because a boot showed the need:

| Option | Why |
|---|---|
| `VIRTIO_PCI`, `VIRTIO_BLK`, `EXT4_FS`, `VFAT_FS` | Already on; pinned here because without an initramfs they must be built in |
| `USER_NS`, `CFS_BANDWIDTH` | systemd's sandboxing and CPU quotas; desktop sandboxes (bubblewrap) |
| `FUNCTION_TRACER`, `DYNAMIC_FTRACE` | Without them **no BPF security program can be attached**, although `BPF_LSM` is on: systemd logged `bpf-restrict-fs: Failed to link program`. With them: `LSM BPF program attached`. The plain development kernel logs the same failure |
| `DM_MULTIPATH` | `multipathd.service` failed three times without it |
| `I2C_CHARDEV` | The image loads `i2c_dev` by name at every boot (`Failed to find module`) |
| `SECURITY_APPARMOR` | The distribution confines its services with it (106 profiles load on the Debian image; 179 did on the earlier base) |
| `BLK_DEV_LOOP`, `SQUASHFS` with XZ, ZSTD, LZO, xattrs | Snap packages (the earlier base's; the Debian image has no snapd) |

AppArmor is named in `CONFIG_LSM` (`kernel/configs/way-dev.config`), before bpf:
`landlock,yama,ipe,way,apparmor,bpf`. A kernel that builds AppArmor (this fragment) runs it
with or without a parameter, and the instance and both images still pass `security=apparmor`,
which then changes nothing. The kernel reports `capability,landlock,yama,ipe,way,apparmor,bpf,ima`
(capability first, ima last; the Secure Boot and release kernels, which build lockdown as an
early module, report `lockdown,` in front of it); `tests/way-lsmorder/lsm-order` holds that line,
`sh tests/way-lsmorder/run.sh` fails when a boot reports another, and
`python3 tests/way-lsmorder/order-check.py` fails when a tracked file states another.

Why bpf is last. The BPF LSM registers every hook from boot and answers each with its default
until a BPF program is attached (this project attaches none). Most hooks ask every module and
pass over a default answer, so there the order of apparmor and bpf changes nothing. A few ask
only the first module that registered the hook: `/proc/<pid>/attr/current` (and `exec`,
`prev`), and the audit subject and object when one module provides contexts. Before,
`CONFIG_LSM` ended in bpf and `security=apparmor` appended AppArmor after it; those lookups got
BPF's "not supported": every audit record with a subject lost its `subj=` with `audit: error
in audit_log_subj_ctx` at error priority (user-space messages such as D-Bus's AUDIT_USER_AVC
included), the kernel refused every audit configuration change once auditing was on (the
change's record could not carry its subject), `AUDIT_SIGNAL_INFO` failed, OBJ_PID records lost
`obj=`, and the attribute file read `EINVAL`. The kernel's audit code now also asks the module
that provides subject contexts by its ID (kernel commit "audit: ask the subject-context LSM by
its ID"), so an `lsm=` list with bpf ahead of apparmor keeps the audit subject; the object
context and the attribute file still need the order (AppArmor does not announce itself to audit
as an object provider). Upstream's own default lists put bpf last too.

What remains with a user's own order. A user who boots with an `lsm=` list of their own that puts
bpf ahead of apparmor keeps the audit subject (the kernel asks the subject's module by its ID) but
still loses two things: the `obj=` of OBJ_PID records (`audit_log_obj_ctx()` still asks the first
module with the hook, since AppArmor announces itself to audit as a subject provider only) and the
unnamed `/proc/<pid>/attr/*` files (`security_getprocattr()` with no module named takes the first
one; `/proc/<pid>/attr/apparmor/*` keeps working). Our own boots never pass such a list:
`python3 tests/way-lsmorder/order-check.py` fails on any tracked `lsm=` list or `CONFIG_LSM` with
bpf ahead of apparmor, except the bpf-first mode of `tests/way-lsmorder/run.sh`, which boots one
on purpose.

**Linux-audit records in the kernel log.** No audit daemon runs and journald does not collect audit messages, so the kernel log is the
ONLY place Linux-audit records go: the kernel copies each one there (`kauditd_printk_skb`,
kernel/audit.c), under printk's shared rate limiter, by default ten copies in five seconds (two
a second). A boot of the earlier base made 185 to 199 such records (wave 13 census, every serial present when the
limiter was opened; the Debian gate's judged boot made 109, "The Debian base"), about 181 of them AppArmor's profile loads by `apparmor_parser` within one
second, the rest the audit start record and the distribution's own denials
(systemd-detect-virt, fusermount3, who); with the default limit about 175 of them were dropped
at every boot and the kernel said so ("kauditd_printk_skb: N callbacks suppressed", priority
4), which fails a run under the warning rule (no allow-list entry excuses it).

The instance's command line (`tools/instance/boot.sh`) therefore carries `sysctl.kernel.printk_ratelimit=1
sysctl.kernel.printk_ratelimit_burst=400`: the limiter stays on, with a one-second window and
room for 400 copies in it, set by the kernel's `sysctl.` arguments before user space and kept
for the whole run (wave 13, round 10). Both values are needed: the kernel takes a new burst
only when the limiter's window turns over (lib/ratelimit.c), and the first window opens with
the audit start record, a fraction of a second into the boot, with the default burst, so with
the five-second window the boot's profile loads (3 to 4.4 s in) fell inside it whatever the
burst. What it costs: a local program that provokes Linux-audit records can now put up to 400
lines a second into the kernel log instead of two; journald's own default limit for one
service is of the same order (10000 messages in 30 seconds). More than 400 in a window are still
dropped. What the judged runs guarantee (wave 13, round 11): the kernel says how many copies it
dropped only when the limiter is called again after its window has turned over
(lib/ratelimit.c), so every judged ending flushes it: trusted code waits out the guest's own
window (`kernel.printk_ratelimit`, read there) and makes one Linux-audit record of its own, after
the last test action of the boot. A suppression anywhere in a judged run before that record is
thus said in the judged log, and fails the run. Per ending, the flush and what still follows it,
not covered by it:
- the hand-over's own power-off ending (instances, small guests): the hand-over, before its last
  read of the kernel log; after it, the kernel's power-off work (its console lines of priority 0
  to 4 are judged, a suppression there is not said);
- a judged normal shutdown of an instance: the hand-over, before its last read; after it, that
  shutdown;
- a walk that ends a boot from outside (`kernel_log`: the seats and phrase walks, the red-team
  image mode): through the login, right before the export; after it, nothing judged (the machine
  is stopped from outside);
- a walk's power-off through the login (`poweroff`: the image and Secure Boot walks' second and
  third boots, the agentic and release walks): through the login, the last command before
  `systemctl poweroff`; after it, the power-off request and the shutdown it starts, up to the
  journal's stop (the walk's own shutdown unit flushes once more within it);
- the desktop power-off (`desktop_poweroff`: the image and Secure Boot walks' first boots), whose
  last interaction is the click that confirms it: a test-only unit of the walk's private disk
  flushes as the guest goes down, after every ordinary service, every session and the display
  manager have stopped (it is ordered before basic.target, the user slice and the display
  manager); after it, the stop of the early-boot units it is ordered after (journald, the local
  file systems, /tmp, securityfs and the rest of sysinit.target) up to the journal's stop.
The walk's flush records carry a token: through the login a fresh one for each ending (`who` is
asked to read /tmp/way-flush-<token>, which its AppArmor profile denies), at shutdown one fresh
for each installed disk (AppArmor refuses to remove the profile way-walk-flush-<token>, which
only a process with CAP_MAC_ADMIN can ask); each boot's export is its own, so no earlier boot's
record can satisfy another ending. Scope: the walk's flush through the login is checked for
the programs the walks themselves run, as the image's ordinary user; it is not a guarantee
against a hostile program of that user. For hostile payloads the hand-over's flush, bound to its
secret, is the one that holds. The first window: the command-line setting takes effect before
user space, but the audit start record has already opened a window with the default burst of
ten; the one-second interval lets it run out before the profile loads on every boot measured,
which is timing, not a guarantee: a boot fast enough to lose copies in that window is
reported by the ending's flush and fails, it is not impossible. The limiter is global: every
kernel caller of `printk_ratelimit()` (memory, scheduler and fault paths among them) shares
the loosened limit, and across a window's turn up to twice 400 lines can pass in less than a
second; that is part of the cost. An
audit daemon (or journald's audit transport) remains the fuller answer: every record kept,
the kernel log and its limiter out of the path (the owner's follow-up).
The installed images carry the same pair (docs/interfaces/way-image.md).
`tests/way-tools/audit-flood-instance.sh` is the control: ordinary boots keep every record
(`tests/way-tools/audit-serials.py` checks the serials of a log), and a flood fails the run.

To boot the instance with a unit's kernel, build the instance variant from the unit's tree
and name its output. For new kernel work, start the temporary branch from `main` first:

```sh
git -C linux worktree add ../.worktrees/<unit> -b tmp/<unit> main
WL_KERNEL_SRC=$PWD/.worktrees/<unit> sh tools/kernel-variant.sh instance
WL_KERNEL_OUT=$PWD/local/build/kernel-instance-<unit>-guest sh tools/instance/run-instance.sh <payload>
```

`tools/kernel-variant.sh` prints the output it built: by default (`tools/kernel-builder.sh`) the
variant is built in the Debian builder guest, from the tracked tarball and `kernel/series`, which
must give the tree `WL_KERNEL_SRC` names, committed and clean: the checkout carries the unit's
exported series first (`kernel/README.md`, which also gives the development-mode build of a
unit's commits, compiled here and booted nowhere). A fragment of
the unit's own goes on the variant's line in `kernel/variants.conf`. A kernel built on this
machine (`WL_KERNEL_BUILDER=host-development`) is refused at boot.

`tools/kernel-variant.sh --stamp` and `tools/build-kernel-guest.sh --identity` only check an
existing prepared builder layer. If it is absent, both queries fail;
neither query starts a guest. `tools/build-kernel-guest.sh --prepare-layer` explicitly creates
the layer. A normal variant build runs that step before computing its stamp, and a direct guest
build prepares the layer within its build slot. Layer creation and building each hold one of
`local/locks/build.0` and `build.1`, limiting builder guests to two at once per checkout. They
do not take the heavy guest lane. A suite that checks a stamp while holding the lane never
prepares a layer.
A complete layer is checked without taking a build slot; a missing or incomplete one takes a slot
before preparation.
The stamp includes the builder script's bytes, so changing that script invalidates earlier stamps
even when an existing layer's identity is unchanged.

**Modules.** Everything the distribution needs is built in. What a build produces as
modules (today the engine, the decision core and a few netfilter and tunnel modules) reaches the
instance on the modules disk: `mk-modules.sh` stages them with `modules.builtin` and runs
`depmod` on the staging directory, and `way-modules.service` mounts the image read-only as
`/lib/modules/$(uname -r)` before modules are loaded. So `modprobe <name>` works for our
modules, and for built-in ones it answers "built in" instead of failing. The distribution's
own module directories stay as they are. A test module can also simply travel in the payload
and be loaded with `insmod`.

## Measured

Measured on the earlier base (Ubuntu 26.04 user space) on 2026-11-14, before the move to
Debian; the Debian base's own figures are in "The Debian base" above and in "The desktop" below.
On the development machine, KVM, 4 guest CPUs, 2048 MiB, instance kernel built from
`linux/` with the Way security module merged (`way` and AppArmor both active).

| What | Value |
|---|---|
| Kernel build with the fragment, 8 jobs | 4 to 5 minutes |
| First boot (`prepare.sh`), whole script | about 9 s; cloud-init finished about 6 s after the kernel started |
| QEMU start to first kernel message | 0.4 s |
| QEMU start to `WAY-PAYLOAD start` | 4.3 to 4.8 s (kernel about 1 s, user space about 3 s) |
| Whole judged run of the gate | 6 to 7 s (9 s with snapd unmasked) |
| Failed units | none (`state=running`) |
| Memory in use at the payload | 184 MiB of 2048; the gate also passes with 256 MiB |
| Root file system | 1.9 GiB used of 10.7 GiB |
| Disk: image / prepared disk / modules image / seed | 819 MiB / 21 MiB / 23 MiB / 4 MiB |
| Disk: one run, while it runs | about 80 MiB (the 64 MiB results disk, 8 MiB written to the overlay) |
| Disk: kernel build directory | 6.1 GiB (debug information) |

With the plain development kernel (no fragment) the same image also boots, in 3.6 s, but
`degraded`: `multipathd.service` fails and AppArmor is off, so the gate fails.

What the earlier base's distribution said on our kernel, none of it a failure:

- `Couldn't write '1' to 'kernel/apparmor_restrict_unprivileged_userns'`: that switch is a
  patch in the distribution's kernel. Here unprivileged user namespaces are not restricted.
- snapd (when unmasked): `apparmor is enabled but some kernel features are missing: network`.
  It runs, with partial confinement of snaps. The distribution's kernel carries AppArmor
  patches that mainline lacks.
- `tmp.mount: ... usrquota ... not available` (`TMPFS_QUOTA` is off), `failed to load
  regulatory.db` (no wireless data in the image), and on the first boot only `GPT: Use GNU
  Parted to correct GPT errors` (the disk is larger than the image; the first boot fixes it).

## Limits

- x86-64 with KVM, one pinned image per base. A new image means a new pin (hashes and root
  partition id; `fetch-image.sh` prints the hashes when no hash is pinned and the partition id
  when none is, and `prepare.sh` refuses an image without a pinned hash) and a new
  `prepare.sh`.
- No initramfs for our kernel: a root on LVM or an encrypted disk cannot be found. The image's
  own kernel, with the initramfs the image carries, boots only to make the base disk and, by
  default, the kernel builder guest (`tools/instance/debian/image-kernel.sh`); its packages still
  rebuild their initramfs when asked, which only costs time.
- Every run starts from the same disk, so machine id and host keys are the same in all runs.
- No network unless asked for. With `WL_INSTANCE_NET=1` it is QEMU's user-mode network:
  the instance reaches out, nothing reaches in.
- The display sockets are unix sockets under the run directory; a project path so long that
  the socket path passes 108 bytes will not work.
- The root login on the serial console and the default user without a password are for a
  test instance. An installable image (W6) must not inherit them.
- Not tried: a software TPM in the instance (`tools/run-vm.sh` has the recipe), sound, more
  than one display, input events through the control socket.

## The desktop

Tried once the gate passed, because it turned out to be quick. It is a first step, not yet
an acceptance test.

**What the layer installs** (`payloads/desktop/packages.debian`, one `apt-get install
--no-install-recommends`, from Debian's `main` through the base's pinned snapshot only):
`gnome-core` (Debian's minimal GNOME, GNOME 48), `network-manager`, and `fonts-dejavu-core` (the
face the trusted screens name). No recommended packages: no browser, no office or printing
tools. Never `gnome-session-xsession` nor an X server: `payloads/desktop/wayland-only.sh` fails
the layer when one is installed or comes in as a dependency ([way-desktop.md](way-desktop.md),
"Wayland only"). On the Debian base this is 805 packages, 499 MB to download and 1993 MB
installed (from `apt-get` inside the instance, on top of the base disk; the same in three runs at
the current pin). The earlier base's package sets left the tree with that base.

**Making the desktop disk** (measured on the Debian base: install 91 to 128 s, layer 2.9 GiB):

```sh
WL_INSTANCE_NET=1 WL_INSTANCE_COMMIT=desktop WL_VM_SECONDS=1800 \
    sh tools/instance/run-instance.sh tools/instance/payloads/desktop
```

It works through user-mode networking with no further setup. Before its one transaction the
payload makes the base's archive snapshot the only package source (`.way-apt-snapshot.sh`) and
checks again that the indexes in use are the pinned ones (`--recheck desktop-install`); a profile
the kernel refused to load during the install fails the layer (`apparmor-loads.sh`). The payload
also hands the network to NetworkManager, as the distribution's desktop does (left to the cloud
image's network service, every boot waited two minutes for a link), makes the graphical target
the default (Debian's cloud image boots to the console target), and has GDM log the default user
in (`/etc/gdm3/daemon.conf`: automatic login, `WaylandEnable=true`, `XorgEnable=false`). It
prints the versions it installed: on the Debian base `gnome-shell` 48.7-0+deb13u2, `gdm3`
48.0-2, `gnome-session` 48.0-1+deb13u1, `xwayland` 2:24.1.6-1, `libgtk-4-1` 4.18.6+ds-2, `gjs`
1.82.3-1.

**Checking the session** (20 s of it waiting for the picture):

```sh
WL_INSTANCE_BASE=desktop WL_INSTANCE_DISPLAY=1 WL_VM_MEMORY=4096 \
    sh tools/instance/run-instance.sh tools/instance/payloads/desktop-check
```

Result on our kernel, on the Debian base: `gnome-shell` of the default user (`debian`) running
4.2 to 4.7 s after the kernel started, an active Wayland session and no X11 one, no X session
offered, no failed system or user unit, and a picture of GNOME 48's Overview (the search entry,
the workspace over Debian 13's default wallpaper, the dash) in `screenshots/desktop.png`: Shell
48 starts the session in the Overview ([way-desktop.md](way-desktop.md)). Memory in use 583 to
589 MiB of 3837 (`gnome-shell` 261 to 263 MiB). No kernel option beyond the fragment was needed:
`DRM_VIRTIO_GPU`, `VIRTIO_INPUT` and `INPUT_EVDEV` are in the development configuration.

**How the display is reached.** `WL_INSTANCE_DISPLAY=1` adds a `virtio-vga` display
(1280x800), a virtio keyboard and a virtio tablet, with QEMU's own display switched off.
Nothing appears in the session of whoever runs it. Two sockets are left in the run directory:

- `qmp.sock`, QEMU's control socket. `screenshot.sh <run directory> <file.png>` asks it for
  a picture (`screendump`); the judge does this on `WAY-SCREENSHOT`. The same socket takes
  key and pointer events (`send-key`, `input-send-event`); that is not tried yet.
- `vnc.sock`, a VNC server on a unix socket, for a person with a viewer that can open one.
  Not tried yet.

The display has no 3D acceleration, so the shell draws with the software renderer. That is
enough for tests; it says nothing about graphics performance.

**Left for the desktop work:**

- Input from outside (clicks and keys through `qmp.sock`), and a way for a test to wait for
  a picture instead of sleeping.
- The default user has no password, so a password prompt (polkit) cannot be answered. The
  consent prompt work has to decide how its test user authenticates.
- The shell's log (`gnome-shell-warnings.log` in the results) holds four warnings on the Debian
  base: three times no RealtimeKit service to raise the KMS thread's priority, and once `Could not
  issue 'GetUnit' systemd call`.

## Tracked source guard

`python3 -B tools/check-base-sources.py` keeps the tracked list of fetches from the earlier
base's vendor and through the build machine's package configuration from growing by an ordinary
edit, and shows it shrink. It reads tracked build and test inputs from `git ls-files`.
The lexical tripwire counts the fixed `tools/base-source-vocabulary.tsv`: the vendor's DNS names
in addresses or source text, package and registry tools, download tools, and exact Internet
programming interfaces. Tool words are whole tokens; Git and Snap count only beside a
fetching subcommand on the same logical line. It does not count generic unit, CI or container keys, local
sockets, or English words about sources and addresses. Comments remain counted because shell
here-documents make broad comment subtraction uncertain; this costs 31 comment rows in the
current baseline. The reader subtracts a token only when
a local rule identifies its span as a pinned or non-fetching use; uncertain syntax leaves a
count. Prose, licence texts, pictures and known binary formats are excluded for the reasons
beside the selection rule in the tool. Added lines of kernel patches are scanned. An
unrecognized binary input is refused cleanly.

Files that can change a fetch through configuration alone are guarded by one file and SHA-256
digest row in `tools/base-source-configs.tsv`. Recognition covers workflows under
`.github/workflows/` and `.github/actions/`, cloud-init seeds and the cloud-init marker,
container and Compose files, `.gitmodules`, APT sources, preferences and snippets, image
package selection lists, `.env` pins, Debian control files, and language package, lock,
toolchain and registry configuration. A new file of those kinds or a changed digest fails
until its reviewed row changes. `config-local` means the current file names no network fetch.
The file and class pair is listed in the sorted, tracked
`tools/base-source-config-classes.tsv`. Each digest change also requires its reason to repeat
the new digest prefix. That prefix asks a reviewer to reconsider the reason; it does not prove
the reason or class is true of the changed content.

`tools/base-source-helpers.tsv` declares forwarding functions and command-list bindings. Its
sorted, tracked rows are the review seal. A declaration can cover a shape the derivation does
not find; a newly derived, undeclared binding is reported as `NEW HELPER`. Their names count in the defining file and
in files that source it through literal paths or the tree-root variable, including transitive
source users.

`tools/base-sources-baseline.tsv` has file, word, count, class, owner and reason rows,
sorted by the whole TSV line in `LC_ALL=C` order. The remaining count per file and word
must equal the sum of its rows exactly. A mention's reason
is a true kind: comment, fixture, no-network switch, runtime client, guard text, local data,
diagnostic message, local operand or no source. The tracked baseline is the word inventory seal: counts may fall freely, while a rise
or new row requires a visible baseline line edit. Configuration digests can be replaced in
a visible review. `--suggest` prints candidate TSV rows; raised rows keep their owner, show
`?` for the class, and name the former class in a review comment, while new rows also need
classification and explanation by a person. It changes no file. Strict mode fails on vendor and
host-configuration rows.
The `guest-pin` class is used only where the Debian guest snapshot check covers that run;
`pinned-source` covers host fetches constrained to a pinned source. Computed sources have an
owner and a specific reason.
Approved paths derive from the tracked Debian image, archive and kernel pins.

This guard does not defend against an author who deliberately assembles a tool name or encodes
a program. Builder and test guests need a recording relay limited to approved hosts for that
purpose. The derivation rule reports newly derived forwarding bindings; dynamically sourced
helpers and same-count changes remain limits of static text counting. The relay must check
actual destinations.
