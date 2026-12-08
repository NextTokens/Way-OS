# The installable Way test image

`image/` builds a standalone, preinstalled x86-64 qcow2 disk. `image/install.py`
copies it onto a new blank virtual disk under `local/`. The installed disk boots
its own BIOS GRUB, Way kernel and initramfs. No external kernel, modules disk,
payload, seed, shared directory or network is needed for the acceptance walk.

This is a private testing image, not a published distribution or a production
release. A preinstalled disk plus account/consent setup is smaller to maintain
than a second live installer environment: there is one installation recipe and
one boot path to exercise. The installer accepts only standalone qcow2 regular
files inside `local/`, rejects symlinks, hardlinks, backing chains and nonblank
targets, and requires equal virtual sizes. It never accepts `/dev/*`.

Every image is built on Debian 13 (decision 10): the standard, Secure Boot, release and agentic
images, by the fresh-root builder `image/debian/builder.sh` ("The Debian base", the last
section, and the builder's own header). The sections before it record the image as it was built
on the earlier base, Ubuntu 26.04 LTS user space, which decision 15 of
[../DECISIONS.md](../DECISIONS.md) kept as the baseline until it left the tree. The files of that
base those sections name left the tree with it: `image/builder.sh`, `image/archive.sh`,
`image/brand.sh`, `image/brand-stage.sh`, `image/ask-build.sh`, `image/guest/boot-purge.sh`,
`image/guest/way-boot.pref`, the lists `image/packages/*.list`, `image/secureboot/builder.sh`,
`sign.sh` and `sign-disk.py`, and `tools/instance/image.env`. A behaviour those sections
describe holds on Debian only as the last section says.

## Build, install and run

From the repository root, using the existing tool root, pinned base image and
prepared `desktop` instance described in [way-instance.md](way-instance.md):

```sh
mkdir -p local/tmp/way-image-debian
export TMPDIR=$PWD/local/tmp/way-image-debian
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh image)   # built from main when absent
sh image/build.sh
sh tests/way-image/run.sh
sh tests/way-image/regressions.sh
sh tests/way-image/services.sh
```

The unit's kernel baseline was `dc080d59b`, now an ancestor of `main`. This unit makes no kernel
source changes. The normal development and instance configurations include the
store, engine, decision core, LSM and consent. The `image` variant
(`kernel/variants.conf`) adds the kernel self-protection every variant carries
(`kernel/configs/way-hardening.config`), the product fragment
(`kernel/configs/way-product.config`: no sample, test or injection facilities, UBSAN in trap mode
with the bounds check only, and the defconfig debug options it lists removed;
DEBUG_MEMORY_INIT stays, because it has no prompt without CONFIG_EXPERT, which would
change other defaults, and it only checks memory initialisation once at boot;
`/proc/config.gz` stays, so a running kernel shows the configuration it was built with)
and `image/kernel.config`, which adds only the virtual TPM proxy. No Way test switch is
accepted, no sample module is built, and no `sched_ext` scheduler or scorer is started. The
reasoned list in `kernel/configs/product-test-options.tsv` is named off in that fragment for
the image, secureboot, release and instance variants. The auditquote-delay and sak guest test
variants merge the fragment but explicitly override one test facility each; they cannot pass
the artifact check. The build guard,
image build and artifact check all read it and name a listed option they refuse. The build refuses a kernel
whose embedded configuration lacks any option `way-hardening.config` or
`way-product.config` names, with its value (`tools/product-kernel.py`, run on the
packed kernel; see `kernel/README.md`).

**What a UBSAN trap does on a product kernel.** The bounds check compiles to an invalid
instruction (GCC emits `ud2`) at the faulting index, with no record of the source file or
line. When it runs, the kernel finds no bug-table entry for that address and handles it as an
invalid opcode in kernel mode: an oops (`Oops: invalid opcode`, with the registers and the
function the instruction is in, not the words "UBSAN" or "out of bounds"). Every variant sets
`CONFIG_PANIC_ON_OOPS=y` (`kernel/configs/way-dev.config`), so the oops becomes a panic; the
images' command lines carry `panic=-1`, so the machine restarts at once, and the work in
progress and anything not yet written to disk are lost. The test kernels instead print a
UBSAN report naming the file and line and run on, and their runners fail the run on it. **This
has not been exercised in a guest:** no UBSAN check, in either mode, has fired in any run of
this project (764 logs of the hardening's heavy-guest proof), and no test triggers one on
purpose. What is described here is read from the kernel's trap handling, not observed.

**This is the unsigned development image.** Its kernel has no module signing and no
lockdown; [way-secureboot.md](way-secureboot.md) and the release image are the
kernels with enforced module signatures and integrity lockdown. The image is booted
by BIOS GRUB, which checks no signature; its modules are the build's own, unsigned
(the builder guest gets them on the instance's modules disk, the installed system
loads `way_engine` and `way_decide` at boot); its TPM is a process inside the guest;
and its builds are byte for byte reproducible, which a per-build signing key would
end. What a user gives up on it: root can load an unsigned module and `kexec` an
unsigned kernel, which the Secure Boot and release kernels refuse, and can replace
the kernel or initramfs on disk for the next boot, which nothing checks.
What the Way security module refuses an agent ([way-lsm.md](way-lsm.md)) does not
depend on signing or lockdown; nothing refuses these to the owner's root.

`image/build.sh` stages private service builds, static Rust helpers and their
distribution libraries. The real W1 backend is selected explicitly. It then
calls `tools/instance/run-instance.sh` on a private desktop overlay. Only the
builder guest installs files/packages, prepares initramfs and installs GRUB.
The guest installs `grub-pc-bin`, `gnome-terminal`, `cage` and `wayland-utils` from its distribution
repository when needed. The base desktop contains the other dependencies.
Host staging downloads no source, installs nothing, and runs no guest binary.
The final rootless conversion flattens the successful overlay, so the resulting
medium has no backing file. The image, manifest and SHA-256 are under
`local/build/way-image-debian/`; builder logs are under `local/tmp/way-image-debian/` and the
instance run directory printed by the builder. `--stage-only` prepares the
guest installer without booting it.

To install manually, create a **12 GiB blank virtual disk** of the same size as
the medium, then run:

```sh
qemu-img create -f qcow2 local/build/way-image-debian/installed.qcow2 12G
python3 image/install.py local/build/way-image-debian/way-test.qcow2 \
    local/build/way-image-debian/installed.qcow2
mkdir -p local/tmp/way-image-debian/console
WL_INSTANCE_DISK_BOOT=1 WL_INSTANCE_CONSOLE=1 WL_INSTANCE_DISPLAY=1 \
WL_VM_MEMORY=3072 WL_VM_SECONDS=900 sh tools/instance/boot.sh way-image-console \
    "$PWD/local/build/way-image-debian/installed.qcow2" \
    "$PWD/local/tmp/way-image-debian/console/serial.log"
```

`WL_INSTANCE_DISK_BOOT=1` is an additive instance-runner option. It omits
`-kernel`, `-append` and the external modules disk, and honors guest flushes with
QEMU's writeback cache mode. Existing instance behavior
is unchanged by default. QMP and VNC remain private UNIX sockets beside the
serial log. These commands never boot or install onto a host disk.

## Installed files and authority

| Installed path | Purpose |
|---|---|
| `/boot/vmlinuz-7.3.4-way+`, `initrd.img-*`, `config-*`, `System.map-*` | Documented kernel file package; first GRUB entry points at Way |
| `/lib/modules/7.3.4-way+` | Matching modules and depmod indexes; engine and decision modules load at boot |
| `/usr/lib/way-w1` | Real plane, gate, clients, launcher, session supervisor and quota recorder; no desktop presenter (the retired desktop dialog is refused, [way-desktop.md](way-desktop.md)) |
| `/opt/way-ask/bin`, `/usr/local/bin/{ai,wayllm-broker,way-askd}` | Broker, answer route and labelled CLI, compiled and linked in the builder guest against the image's own C library and libcurl (hashes and tool versions in `/etc/way/guest-built`); wrappers drop Way rights |
| `/etc/wayllm/providers.d`, `/etc/wayllm/keys` | Empty provider table means AI not configured; the broker alone reads 0600 credentials from its 0700 directory after setup |
| `/usr/share/gnome-shell/extensions/way-desktop@waylinux` | System Ask Bar extension and compiled schema; it holds no consent client |
| `/usr/lib/way-prompt`, `/etc/way-prompt` | Separate Cage/GTK presenter, session-control helper and trusted return-session binding |
| `/usr/lib/way-image` | First boot, session launcher and audit-check wrapper/verifier (the standard image's software TPM is the distribution's `swtpm` package, `/usr/bin/swtpm`) |
| `/usr/lib/way-auditlog`, `/var/lib/way-auditlog/audit.wal` | Persistent collector and its journal, including links across boots |
| `/etc/way/{image-manifest,distribution-packages,archive-snapshot}` | Source identity, binary hashes, the archive snapshot, and the distribution package versions |
| `/etc/apt/preferences.d/way-boot.pref` | APT pin: no distribution kernel, kernel module, header or meta package, and no distributor Secure Boot loader, is ever installed |
| `/etc/sysctl.d/99-way-kernel-exposure.conf` | Kernel exposure settings of this project (below) |
| `/etc/way/setup` | Durable owner choices; created only after successful first boot |

No distribution kernel is installed (owner decision 9; "Kernel files, what can boot them"
below): the Way kernel is the only one, and an APT pin keeps distribution kernels out.
Its package database is not told that Way is the distribution kernel.
Updating the Way files requires rebuilding the image; there is no package
repository, transactional update or rollback manager in this unit.

`way-ask` is a dedicated unprivileged service user. `way-agent` has W1's fixed
uid 61111 and no login. `way-auditlog` owns its private journal directory and
has read access to the guest TPM; the collector drops to AUDIT_READ. The root
plane retains PRESENT/AUDIT_WRITE and the gate REDEEM/AUDIT_WRITE. The root
session supervisor nominates the separate `way-prompt` presenter, retaining
POLICY_ADMIN while its child holds PRESENT. These are the existing
[W1 rights and confinement rules](way-w1.md), not a second implementation.

`way-restart-demo` asks systemd to start exactly one fixed client unit. That
unit mints an agent with ISSUE, uid 61111, W1's Landlock rules, 48 MiB memory,
12 tasks and 20% CPU. It requests only `service.restart way-w1-harmless` and
polls through the real consent protocol. The trusted card requires the typed
noun `restart` and an armed approval click. The only executor target remains
W1's harmless sleep service. A narrow polkit rule lets the image owner start
this request client and the read-only audit-check unit, including from the
seatless serial login, and power off the guest; it grants no direct control of
the restart target or other systemd units.

`ai restart way-w1-harmless`, the exact request the preview guide documents, uses
the same request units. `ai` (`services/ask/ai.c`) hands it to an action client
with three fixed arguments. The image's `ai` wrapper names the base client,
`/usr/lib/way-image/way-action` (`image/guest/way-action`). That client accepts
only `action service.restart way-w1-harmless` and refuses anything else with
status 2 before it calls systemd. It runs as the caller with no rights and sets
its own `PATH`. It starts `way-image-restart.service` for the image owner, or
`way-seats-restart@<user>.service` for another account, using
`systemctl --no-ask-password`, so polkit never offers a password prompt in place
of the rule. Both request units are `Type=oneshot` with `TimeoutStartSec=130`
(covering the 120-second kernel ticket and consent-plane deadline plus startup,
restart, and repoll headroom, matching `way-agentic-restart*.service`), so the
unit does not withdraw a pending card while the displayed countdown still has
time remaining. Its exit status is the request unit's: 0 after an approved card, and
not 0 after a refused or expired card or when agents are disabled. The agentic
image keeps its own client (see [way-agentic](way-agentic.md)) and does not carry
this one. The image check's rule R1 (`image/packages/check.py`) and the shipment
guard judge the whole route through one module, `image/packages/action_route.py`.
They compare `ai`'s wrapper (`/usr/local/bin/ai`) byte for byte with the image's
one wrapper, never by a line in it. On a standard or Secure Boot image that
wrapper names the base client and then runs `ai` through the ordinary launcher; on
the agentic image it names no client. So a wrapper that names the client and then
runs anything else, such as `exec /bin/true`, is refused. The base client must
carry `image/guest/way-action`'s bytes; the agentic image must not carry it, and
must carry its package's client. The desktop's Ask entry
(`/usr/lib/way-desktop/ask`) is compared byte for byte too. Each of these files
must be a regular file with one name and mode 0755, owned by root (user and group
0:0; an owner the check cannot read is refused). Every folder on the way to these
files (`/`, `/usr`, `/usr/local`, `/usr/local/bin`, `/usr/lib`, `/usr/lib/way-image`,
`/usr/lib/way-agentic`, `/usr/lib/way-desktop`, and `/usr/local/sbin`), when it is
there, must be a real folder, not a link, owned by 0:0, that neither its group nor
others may write. A folder that is not there is kept from being made by its parent,
which is judged. No `ai` may stand in
`/usr/local/sbin`, ahead of the wrapper in `PATH`. Both checks take the image kind
from the builder's word (`--agentic`, which only `services/agentic/image.sh`
passes), never from the wrapper being judged, and the word must agree with the
agentic package's manifest (`/etc/way/agentic-manifest`, on the agentic image
only). Without a word the route is a finding. So a standard image swapped whole
to the agentic route is refused. On the agentic image the package's client must
have the bytes of the commit the image's manifests name, as rule A1 reads them.
`ai`'s launcher and `ai` itself are held programs (`image/programs.policy`). `tests/way-image/action_route_test.py` tests
the client, `root.sh`'s wrapper lines and planted bypasses on the host;
`tests/way-image/shipguard_test.py` and `tests/way-packages/selftest.py` plant
them in ext4 disks. The image walk sends its approved and refused cards, and the
refusal with agents disabled, through this command.

The [isolated prompt](way-prompt.md) runs as uid 61200 on VT 8. Its device DAC,
PAM configuration, private runtime directory and desktop D-Bus switching policy
are installed before the first owner login. `/dev/way` and `/dev/way-consent`
are root:way-requesters 0660. The owner is not in that group; the fixed agent
gid and audit collector are. `way-launch` now verifies its own shrunken rights
through `lsm_get_self_attr`, so an ordinary `ai` launch does not need access
to the cross-process query device. This adds no authority and preserves the
exact-rights check for every launcher role.

The trusted image supervisor discovers the created account's active seat0
session, writes its private return-session binding, and nominates the presenter.
The prompt switches seats, freezes the user's slice, accepts its own hardware
input, then restores the desktop. Logout revokes the nomination; the next login
gets a fresh binding. No Shell presenter fallback is started. The Ask Bar still
runs in GNOME and uses the ordinary answer-only CLI.

Each 0.5-second pass of the supervisor (`image/guest/session`) reads the active
seat0 session. A reading that is not the bound user ends the consent session only
when neither kiosk is active **and** a second reading, taken after the kiosk
check, still differs. Without the second reading, a prompt's `leave` that handed
the seat back and stopped its kiosk between the pass's two reads ended the
session under an approved card. The plane then withdrew the card before its
requester claimed it, and the requester was told "approval withdrawn" (wave-12
Secure Boot walk, 1 in 21 walks with two guest CPUs). `session-control` stops a
kiosk only after logind reports the returning session active, bounded at three
seconds, so a kiosk stopped by `session-control` means that the hand-back has finished, unless
logind took longer than those three seconds: then the kiosk is stopped all the same and the
loop may still end the session, which can lose an approval and never makes one. (A kiosk
ended by its runtime limit reads as stopped while its stop hook is still restoring the desktop;
any ticket is long final by then.) The second
reading cannot keep a session for a user who has left: once the kiosks are
stopped it shows the greeter or the other user, and the session ends in the
same pass. A card still cannot count as approved without an approval; the race
only lost real approvals. `way-session` starts the presenter only after the
plane has accepted the session and the nomination, so a session start no longer
writes an `agentd.consent.deny.unauthorized` record.

`way-audit-check` re-walks the kernel chain, compares PCR 13 in the guest TPM,
then verifies the persistent journal against the live chain. Its output, verdict
and reasons, is readable at `/run/way-image/audit.txt`, and it exits with the
journal verifier's status (0, 2 incomplete, 3 collector lag, 1 otherwise; see
[way-auditlog.md](way-auditlog.md)). The software TPM runs **inside** the
guest, via `/dev/vtpmx`, with fresh state each boot. It is useful test evidence,
not a physical trust anchor against guest root. Archived journal checkpoints
are recorded PCR observations, not signed TPM quotes.

## The root's packages

The distribution, archive snapshot, packages and builder files named in this section are those of
the earlier base, which left the tree (see the start of this document); Debian's lists are
`image/packages/debian/*.list`, its environment file `tools/instance/debian/image.env` and its
builder `image/debian/builder.sh` ("The Debian base").

The image is still made on the distribution's cloud image (the builder guest's own
disk), but its packages are this project's list: `image/packages/preview.list` names
every installed binary package of the distribution exactly, with no distributor metapackage
(1,112 in the standard image, 1,119 in the Secure Boot and release images), and
`image/packages/own.list` names this project's own two (`waylinux-brand`,
`waylinux-base-files`, built from `brand/`). The builder guest takes
packages only from the dated archive snapshot `WL_ARCHIVE_SNAPSHOT` of
`tools/instance/image.env` (`tools/instance/guest/apt-snapshot.sh`; phased updates are
all taken, so the result does not depend on the disk's identity), brings every listed
package to the snapshot's version, and purges every package the list does not name.

The builder's steps, in this order (`image/builder.sh`, then `image/archive.sh`), and why:
1. **The snapshot** becomes the guest's only package source (`.way-apt-snapshot.sh`).
2. **Purge and pin** (`image/guest/boot-purge.sh`): every distribution kernel and distributor
   loader goes, after `apt-get -s` shows that nothing else does, and `way-boot.pref` refuses
   them. First, so that the package step's solver never sees one; its plain purge of what the
   list leaves out would otherwise take them without that plan check.
3. **Package sync** (`image/packages/guest.py sync`): one solver run for the list, the two own
   packages (from the payload's `brand/*.deb`) and the Ask build tools. `waylinux-brand`
   provided `ubuntu-wallpapers` (that base's gnome-shell depended on it by name) and replaced
   the distributor's artwork in the same run. Then the Ask build, then `enforce`: everything not
   listed is purged (the distributor's session, extensions, theme and artwork among it).
4. **Brand** (`image/brand.sh`): it now installs nothing. It requires the distributor's look to
   be gone and `gnome-session` present, and sets the splash, GRUB's distributor name and the
   host name. It runs after the package step and before the initrd and GRUB's menu, which
   take those.
5. **Our files, our kernel, its initrd, GRUB**, then the clean-up of the instance's identity.
6. **Seal** (`image/archive.sh` calls `guest.py seal`): `enforce` again, so that nothing a
   later step installed is left; then the archive entry is shipped disabled, the refusals are
   written and the indexes are dropped. Last before the archive, so that it records the final
   package set.
7. **Checks, on the host, on the built disk:** the strict brand check, `image/packages/check.py`
   and `tools/preview-kernels.py`. They read what was built, not what the builder meant.

Which step proves what:
- **In the builder guest** (`image/packages/guest.py`, while the snapshot's indexes are
  there), the build fails unless:
  - the installed set equals the list plus the own packages, the latter at the staged files'
    versions;
  - every installed version, except the held boot chain, stands in the snapshot's
    signed indexes;
  - installing the list again would change nothing;
  - after package sync, each enforce step and the final seal, the name of every enabled
    AppArmor profile shipped in `/etc/apparmor.d` occurs in the kernel's loaded list. The base's `apparmor_parser -N`
    lists the directory's profile names without loading policy; the builder compares those
    names with `/sys/kernel/security/apparmor/profiles`, using the kernel's namespace spelling
    for namespaced profiles. A newly shipped name that the kernel refused is missing and fails
    the build. The shipped and loaded lists are saved with the package results for each check;
    the seal's enforce pass has its own result files.
- **On the host**, `image/packages/check.py` reads the built image. The indexes are not
  shipped, so it cannot compare versions with the snapshot. It checks names, install
  states and refusals, and that the image's version record
  (`/etc/way/distribution-packages`) agrees with its package database.
- **Two builds of different days** install the same packages at the same versions: that
  is `tests/way-reprobuild/packages.py`, which compares two images.

Left out, by the categories of the base-distribution investigation (an engineering
reading of the distributor's policy, not legal advice): commercial-service clients and
their notices and APT hooks, update and release-upgrade notifiers, crash reporting,
store and container tooling, cloud provisioning (with its account, network and sysctl
leftovers) and the metapackages (`image/packages/refused.list`).

A hardened preview also ships, by default, none of these:
- **Remote login**: the remote-login daemon (`openssh-server`, `openssh-sftp-server`,
  `ssh-import-id`).
- **Tracing and BPF**: `bpftool`, `bpfcc-tools`, `python3-bpfcc`, `bpftrace`, `strace`.
- **Binary tools**: the `binutils` set.
- **Orphans**: the libraries and development files that only these needed.
- **The distribution kernel's tools**: `linux-tools-*` and `linux-perf`, built for a kernel the
  image does not have.

Kept, because a kept package depends on them:
- the C pre-processor `cpp`: `x11-xserver-utils` needs it for `xrdb`;
- `packagekit`: `gstreamer1.0-packagekit` and `software-properties-common`;
- `aptdaemon`: `language-selector-gnome`.

The package services cannot fetch anything, since the archive entry is disabled.

`pkexec` is not in the image: nothing needs it, and it is refused (`refused.list`, category
`setuid-elevation`), so a dependency cannot bring it back. The owner configures AI through the
setup service (`way-ai-setup.socket`, `docs/interfaces/way-ai-modes.md`, "The setup service"), which
asks polkit itself with `pkcheck` from `polkitd`; the builder fails when `pkexec` is installed or
`pkcheck` is missing after the package step. The image's polkit pieces for it are
`/usr/share/polkit-1/actions/org.waylinux.ai-setup.policy` and `49-way-ai-setup.rules`. The polkit
version the snapshot installs is written in `/etc/way/distribution-packages` and
`results/packages-installed.tsv`.
`openssh-client` stays because its `ssh-keygen` makes each clone's host keys. `chrony`
stays as the only time service.

The earlier base's image shipped
`/etc/apt/sources.list.d/ubuntu.sources` pointing at the snapshot and **disabled**, and
`/etc/apt/preferences.d/waylinux-refused.pref`, which refused those packages from any
source; no package index was shipped. The distribution's artwork and trade dress are refused
too, replaced by the two own packages. The distribution's kernels and the distributor's loaders
are not in the list: `way-boot.pref` refuses them, and `image/packages/check.py` requires that
file to be the project's own and allows no other APT preference. Only the BIOS boot chain
(GRUB) is held at the base disk's version during the sync (`image/packages/held.list`). The
message-of-the-day parts of the refused services also go: `50-landscape-sysinfo`, which no
package owns, and base-files' `50-motd-news`. The image's package step deletes both after
every sync, and the strict brand check fails a built image that has one. dpkg's own rule, that a
conffile the administrator deleted stays deleted, holds on an upgrade only while the new
package does not change that file. The partitions carry this project's names and identities
(`waylinux-root`, `waylinux-boot`, `waylinux-bios`, `waylinux-efi`; disk and partition
GUIDs derived from the commits, `image/reproducible.py`), and the root file system is
labelled `waylinux-root`.

No file of the build machine is in an image. On the Debian base every program of ours the
image carries (each row of `image/programs.policy`; the agentic image's two only on the agentic
image, `services/agentic/image.sh`) is compiled in the
builder guest by `image/guest-build.sh`, with Debian's own compilers from the pinned snapshot,
which are purged again, from the tracked sources `image/build.sh` stages, and linked as its row
states: dynamically against the image's own libraries, statically only in `/usr/lib/way-w1`
(an agent's Landlock domain) and without any library for `no-xwayland.so`. The desktop extension
is staged from its tracked files only. The staging check (`image/packages/check.py --payload`)
refuses a staged file that begins as an ELF object or an object archive, a link or special file,
and any member of the staged extension that is not one of its tracked files; it reads each file's
first bytes only and does not look inside a tar, a compressed file or a script. On the built disk
a program of ours is admitted only as recorded in `/etc/way/guest-built` and holding its policy
row, compiled by the recorded Debian compilers (`docs/interfaces/way-linkpolicy.md`); a staged
file's hash admits no program there. The agentic image on the Debian base is the standard image's fresh root with one step more: the payload's `agentic/` folder makes the guest build compile its two programs, and the builder's `agentic` step (`image/debian/builder.sh`) checks them in the guest build's record and installs the package into the target root (`services/agentic/install-guest.sh --image`) before the guest makes the disk final; without that folder the step does nothing. Its files are staged from the bytes of the commit the manifest names (`git show <commit>:<path>`), never the working tree's; the step checks the installer and every staged file by digest before the installer runs, and the image check, told by its caller that this is the agentic image (`--agentic`: without it a disk carrying the package's manifest or either program is refused; with it the manifest, both programs and their rows are required), compares each installed file at the package's paths, and `/etc/way/agentic-manifest`, with that commit's bytes and refuses any other file in the package's folders. The comparison of compiler records shows which toolchain
made a file, not where it was made: the place is shown by the record the guest step writes. The kernel, its modules and its boot files are not
programs of the policy: they come from the kernel build and are checked as `kernel/README.md` and
`tools/preview-kernels.py` say. On the earlier base, before it left the tree, only the Ask
programs were compiled in the guest (by its `image/ask-build.sh`) and the others were staged
built, ours by their hash in the manifest. The Ask programs are built as the product
(`TEST_MOCK=0`, `image/guest-build.sh`).
`image/product_ai_check.py` judges them twice: in the guest right after they are built, and
on the built image through `image/packages/check.py`. Its payload check runs in every image
build. The AI setup helper `/usr/lib/way-image/way-ai-setup`, its client
(`/usr/local/bin/way-ai-setup`), its socket and service units, its polkit action and its rule
are this repository's: the two programs built as above, the rest staged files. Every image build ends with
`image/packages/check.py`, which reads the built qcow2 itself (GPT, both ext4 file
systems, the package database) and fails the build when a partition name, the package
set, the archive entry or the refusals are wrong, or when a program file (any ELF
object) is neither a package's file as dpkg recorded it, nor one this project staged,
nor one linked in the guest on the image's loader and packaged libraries, nor a module
of the image's kernel, nor a byte-for-byte copy of a package's file. The host self-test
is `sh tests/way-packages/run.sh`.

The same check runs the shipment guard (`image/packages/shipguard.py`, host cases
`python3 -I -B tests/way-image/shipguard_test.py`): no private walk probe, test key, preloaded
provider file, mock marker or fault-injection file, and no part of the retired desktop approval
dialog ([way-desktop.md](way-desktop.md), "Retired desktop approval dialog", has its rules).
**Scope of the retired-dialog check (lead's decision).** It exists to catch the retired approval
dialog shipping *by accident*: a stale or leftover package, file, unit or extension, or a
regression of our builder. It does not defend against someone who controls the builder, who
could as well disable the guard itself. Within that model it catches every form our builder or
Debian's packaging could plausibly produce, in valid systemd and GNOME syntax, and fails closed on
what it cannot judge (a settings file too large to read, a folder link that leaves the image
root, a generator no package recorded, an extension it does not pin). Forms outside that model
(a deliberately obfuscated client, a program that assembles the old socket's name at run time)
are a documented limit, not findings.

What that rule does not cover, and what stands in for it:
- **A non-program file outside `/opt`** (a script, a configuration, data) is not judged
  by its origin. The builder scripts copy only files of this repository (the payload
  that `image/build.sh` stages and hashes into the manifest); review of those scripts is
  what keeps a build-machine file out.
- **The EFI partition's bytes** are not verified file by file. They are staged by the
  project and normalised by `image/reproducible.py`. The boot loaders there are copies
  of package files, and the two-build `cmp` shows that they are stable, not where they
  came from.
- **Our own staged programs** are judged by their hashes in the manifest, not by what
  they link against.

The packages' source and notices are produced by a later step: U9 "Source and notices"
of the base-distribution compliance plan (no unit runs it yet). It takes these records
from this one, all in the image:
- the snapshot's id and address, its suites and components, and the SHA-256 of every
  signed index (`InRelease`) the build used: `/etc/way/archive-snapshot`;
- the snapshot id: also `archive_snapshot=` in `/etc/way/image-manifest` and in the
  build and release manifests;
- every installed package's name and version: `/etc/way/distribution-packages`; the
  source package of each is in the image's package database;
- the build tools of the guest-built Ask programs, with their versions:
  `/etc/way/guest-built`.

## Kernel exposure settings

The image sets these in `/etc/sysctl.d/99-way-kernel-exposure.conf`, read after every
file of the distribution, so they no longer depend on a distribution package (before,
`procps` set `kptr_restrict` 1 and `ptrace_scope` 1, and the others were the kernel's
build defaults). The image walk reads them back under `/proc/sys` in each booted image
and fails on a weaker value; `image/packages/check.py` fails an image in which a later
sysctl file sets one of them. Each row was checked against the project's kernel source
(kernel main `0d3c4405f`) and the built configurations; "undo" means a later write that
the kernel accepts.

| Setting | Value | Compiled default | Undo | Why |
|---|---|---|---|---|
| `kernel.kptr_restrict` | 2 | 0 | Root (`CAP_SYS_ADMIN`) may write 0 or 1 | Kernel addresses are hidden from every reader, root included. `%pK` prints zeros, and `/proc/kallsyms` shows none (`kernel/ksyms_common.c`, `kallsyms_show_value`). They help an exploit, and nothing in the image needs them |
| `kernel.dmesg_restrict` | 1 | 1 (`CONFIG_SECURITY_DMESG_RESTRICT=y`) | Root (`CAP_SYS_ADMIN`) may write 0 | The kernel log only for `CAP_SYSLOG` |
| `kernel.perf_event_paranoid` | 2 | 2 | Root may write any value | No kernel profiling, CPU-wide events or raw tracepoints without `CAP_PERFMON`; a process can still profile itself. `kernel/events/core.c` tests only above 1, above 0 and above -1, so no higher value does more |
| `kernel.unprivileged_bpf_disabled` | 1 | 2 (`CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`) | None until the next boot | No BPF for unprivileged users, locked. Once the value is 1, `bpf_unpriv_handler` (`kernel/bpf/syscall.c`) refuses every other write; `Documentation/admin-guide/sysctl/kernel.rst` agrees. 2 also refuses unprivileged BPF, but an administrator may write 0 or 1 to it. So 1 is the strongest value, stronger than the compiled default; the walk accepts only 1 |
| `kernel.yama.ptrace_scope` | 2 | 1 | `CAP_SYS_PTRACE` may lower it | Attaching with ptrace (and `PTRACE_TRACEME`) needs `CAP_SYS_PTRACE`, so a program cannot attach to another program of the same user (an agent and its user's session). 3 would refuse every attach, root's too, until the next boot (`security/yama/yama_lsm.c`): not chosen, so the administrator can still diagnose |
| `kernel.kexec_load_disabled` | 1 | 0 | None until the next boot (the setting accepts only 1) | Neither `kexec_load` nor `kexec_file_load` can load another kernel (`kernel/kexec_core.c`). Nothing in the image or its recovery uses kexec |

## Kernel files, what can boot them, what checks them

The distribution kernels, GRUB entries and loaders named in this section are those of the old base,
but in the paragraph "Decision 9 on the Debian base".

**Owner decision 9.** The replaceable VM preview carries this project's kernels only, with a
tested procedure for recovering the VM from outside ([../preview-recovery.md](../preview-recovery.md)).
Removing the distribution's fallback kernel means removing the boot path, not hiding a menu
entry. This does not by itself establish a complete, enforced boot trust (what is and is not
verified in each image kind is listed below and in the recovery document), the recovery policy
for physical machines is decided later, at hardware acceptance, and nothing here is a rollback
mechanism for updates, which do not exist yet.

**What booted before** (outer `3e9479e`, kernel `a28e212b8`; read from the built standard,
Secure Boot and release images by `tools/preview-kernels.py --list`, and from their dpkg
database). Every image carried, besides the Way kernel, the distribution's kernel
`7.0.0-38-generic`: `/boot/vmlinuz-7.0.0-38-generic` with its initrd, `config` and `System.map`,
the links `vmlinuz`, `vmlinuz.old`, `initrd.img` and `initrd.img.old` to it, the module tree
`/usr/lib/modules/7.0.0-38-generic` (with the distributor's ZFS modules), and the packages
`linux-image-7.0.0-38-generic`, `linux-modules-7.0.0-38-generic`,
`linux-main-modules-zfs-7.0.0-38-generic`, `linux-image-virtual` and `linux-virtual` (plus
`linux-headers-virtual`, `linux-headers-generic` and the version's headers). GRUB's menu
(`/boot/grub/grub.cfg`, and `way-bios.cfg` in the Secure Boot image) listed `Ubuntu, with Linux
7.0.0-38-generic` under `Advanced options`, and GRUB's command line (no password) could start
any kernel file on the disk. The Secure Boot and release images booted
firmware → the distributor's shim (re-signed by the project, still embedding the distributor's
vendor certificate) → the distributor-signed GRUB → `Way signed system`, chainloading
`/EFI/Linux/way.efi`; the same shim also accepts the distributor-signed kernel, so a
distribution kernel booted from GRUB's command line under Secure Boot. The ESP also held the
MOK manager, a second shim and GRUB under `/EFI/ubuntu` (the standard image: the cloud image's
shim, GRUB, MOK manager and `fbx64.efi` fallback, unused by BIOS). Had the Way kernel been
missing, GRUB's default entry would have failed and the distribution kernel stayed one menu
choice (or one command) away. What would have brought it back after removal: the meta
packages (`linux-virtual` pulls a new `linux-image-*` with every kernel update), a later
`apt upgrade` or `do-release-upgrade` inside the guest, and the distributor's `shim-signed`,
`grub-efi-amd64-signed` and `fwupd-signed` packages, whose upgrades re-install their signed
loaders onto the ESP.

**What is removed, and what holds it out.** (The earlier base's account, as it was written;
Debian's files are `image/debian/boot-purge.sh` and `image/debian/way-boot.pref`, "Decision 9 on
the Debian base".) `image/guest/boot-purge.sh`, run by that base's `image/builder.sh` on our own
kernel after its initrd is made, purges every installed package
of the kernel set (`linux-image-*`, `linux-modules-*`, `linux-main-modules-*`, `linux-headers-*`,
the `linux-generic*`/`linux-virtual*` meta packages and the like) and of the loader set
(`shim-signed`, `grub-efi-amd64-signed`, `fwupd-signed`, ...), after `apt-get -s` shows the purge
removes nothing else; deletes what their scripts leave (module trees and initramfs state of
other kernels, other kernels' files and links in `/boot`); and clears the cloud image's
`/EFI/ubuntu` and `/EFI/BOOT` from the EFI system partition. `image/guest/way-boot.pref`
(installed as `/etc/apt/preferences.d/way-boot.pref`) pins both sets to priority -1, so apt
never installs one, asked or as a dependency or an upgrade; the builder proves it on the
archive's own indexes (no candidate with the pin, a candidate without it; `apt-get -s install
linux-generic` refused; no kernel or loader in `apt-get -s dist-upgrade`). The image's tools
assumed nothing else about that kernel: initramfs and GRUB regeneration now find only ours, and
nothing of ours read the running kernel's name except to require ours (`uname -r` in the
builder and the walks). The purge's guard (`image/guest/purge-plan.sh`, host test
`tests/way-image/purge_plan_test.py`) reads every way apt can name a removal in the simulated
plan (`Purg` and `Remv` lines, the "will be REMOVED" list, the count in its summary) and
refuses a plan that removes anything unlisted, installs or upgrades anything, or removes more
packages than it names, so it does not depend on the apt version's output. What the image
loses is said in [../preview-recovery.md](../preview-recovery.md): a boot when our kernel
fails, and the distributor's signed firmware-update program (`fwupd-signed`).

| Image | What can boot | How | Verified at boot |
|---|---|---|---|
| standard, agentic (BIOS) | `/boot/vmlinuz-7.3.4-way+` with `initrd.img-7.3.4-way+`, the only kernel | BIOS GRUB (built by `grub-install` from `grub-pc-bin`): `Ubuntu` (the earlier base's entry name) and `Advanced options` → `with Linux 7.3.4-way+`; its command line can start any kernel file it can read, and the only one on the disk is ours | nothing: BIOS checks no signature; GRUB, its configuration, kernel, initrd and command line are unsigned |
| Secure Boot, release (UEFI, `secure`, own variable store) | `/EFI/Linux/way.efi`, then `/EFI/Linux/way-previous.efi`: project-signed UKIs of the same build (release: release-signed) | the firmware itself, through the store's boot entries in that order (`image/secureboot/boot-entries.sh`): no shim, no GRUB, no MOK manager | the firmware verifies the UKI (kernel, initrd, command line, `.osrel` in one signature) against this project's certificate, the only one in `db`; the kernel enforces module signatures and integrity lockdown |
| Secure Boot, release (UEFI, store without the entries) | the same UKIs | the removable path `/EFI/BOOT/BOOTX64.EFI`: systemd-boot (the distributor's build, signed by this project), `loader.conf` default `way.efi`, no auto-detected entries | as above when Secure Boot is on; nothing when it is off (`uefi` mode) |
| Secure Boot (BIOS mode) | `/boot/vmlinuz-7.3.4-way+` (project-signed) with its initrd | BIOS GRUB's ordinary menu, now our kernel only | nothing at boot; the kernel still enforces module signatures and lockdown |

GRUB has no password, and recovery entries are off (`GRUB_DISABLE_RECOVERY=true`).

**Decision 9 on the Debian base.** The preview's images boot this project's kernels only. No
distribution kernel, no shim, no MOK manager and no loader that the distribution signed for
Secure Boot is in an image or can be installed by APT. The set is derived from the pinned
archive itself, not from a list kept by hand: `tools/instance/payloads/boot-packages`, staged and
run on the Debian base by `tools/boot-packages.sh` (under the heavy lane). Its rule is that nothing is skipped in silence: an input it
needs that is missing or does not parse fails the run, and a package version that may carry boot
code is examined to its end or denied. It reads every package index of the pinned snapshot that
the suites declare (names, sources, what each package provides and was built using) and the
snapshot's file lists (`Contents`, fetched by the digests the pinned `InRelease` gives). It
downloads through the pinned indexes and examines, file by file, every version of every package
whose file list names an EFI program or a kernel image, every package built from a signed
source's output, and every package version that no file list covers (the security suite's and
the updates suite's amd64 file lists are empty at this snapshot, so each of their versions is
examined itself, unless the same file has a list in another suite). A kernel is a kernel by its
content where the format is known (the x86 boot header) and by its path otherwise (a kernel
image's name in an installer, netboot or boot folder). A PE file (an MZ header pointing to a PE
signature) is parsed whole by the release tools' reader, `tools/release/signatures.py`, the same
code the check below uses (staged beside the derivation, byte for byte; the answer records its
SHA-256): its headers, data directories, section table, sections and certificate table; a file
without a certificate directory is unsigned only once it parsed whole. It is then judged by its
signatures and by an embedded shim certificate, each signing certificate checked against the one
Debian's shim embeds. Kernel packages by name are denied by that name without a download. A package that
cannot be downloaded or unpacked, or that holds a PE file the reader cannot parse whole, or a
signature or a certificate that cannot be read, is put in the answer as `unexamined` and denied as a boot package is. The
answer is recorded in `image/debian/boot-packages.txt`: its header names the reader, the indexes, suites,
component and architectures read and how many versions were examined and denied; its closing
line gives its number of rows and the SHA-256 of all before it. At snapshot `20261118T000000Z`
it holds 1719 examined versions, 1717 to their end, and names Debian's kernel packages
(`linux-image-*`, `linux-headers-*`, `linux-kbuild-*`), `shim-signed`, `shim-signed-common`,
`shim-unsigned`, `shim-helpers-amd64-signed` (the MOK manager and the fallback loader),
`grub-efi-amd64-signed`, `fwupd-amd64-signed`, `systemd-boot-efi-amd64-signed`, the installer's
netboot images of all five architectures (each a Debian kernel; amd64's and arm64's also Debian's
signed shim and GRUB), and two packages unexamined: `golang-1.24-src` (a PE file named as a
kernel in its test data does not parse) and `ipxe` (its riscv64 EFI program repeats a section
name). Every row, whatever its class, is purged when present
(`image/debian/boot-purge.sh`), pinned to priority -1 (`image/debian/way-boot.pref`), and refused
in the dpkg database by the check below; the build proves the pin on the archive's indexes for a
kernel, the shim, the signed GRUB, the signed systemd-boot and a netboot image.
`tests/way-image/boot_packages_test.py` holds the recorded answer and signer list to their
closing lines, every row's class to the purge, the pin and the check, and the header's scope to
what the image's package sources name; it fails when the archive pin moves until the payload is
run again and its output recorded. The signers it finds (Debian's Secure Boot CA and the signer
certificates it issued, and the firmware vendor's chain on Debian's shim) are
`tools/distributor-signers.txt`, by which the check refuses a signed program whatever its name.

Two pieces of the distribution's own code stay in the boot path, named here as exceptions:

- Debian's unsigned BIOS GRUB (`grub-pc-bin`). It starts this project's kernel on BIOS
  machines and verifies nothing, as BIOS verifies nothing.
- Debian's builds of systemd-boot and of the UKI stub (`systemd-boot-efi`, unsigned as Debian
  ships them). On UEFI they are signed by this project and trusted for their code, not for any
  key of the distribution's.

The firmware variable store of the Secure Boot preview holds this project's certificate only in
`db`, and the release audit's preview profile takes no vendor anchor (`tools/release/audit.sh`;
[way-release.md](way-release.md)). Physical machines remain decided at hardware acceptance.

**The check on the built image.** `tools/preview-kernels.py IMAGE --release <release> --kind
grub|uki --kernel <checked kernel>` (the kernel file is required: without it the tool refuses
to run unless given `--version-only`, which compares kernels by their version string alone and
says so in a warning and in its verdict; every build passes the file) reads the built disk through the release audit's bounded
readers (nothing mounted, no guest name becomes a host path) and fails the build when anything
other than this project's boot chain is present: a Linux kernel by content anywhere but
`/boot/vmlinuz-<release>` (whose version and, with `--kernel`, bytes it compares), a UKI other
than the two slots (both required for `uki`, none allowed for `grub`), any other file on the EFI
partition (for `uki`: only the signed systemd-boot, which must carry no vendor certificate, the
two UKIs and a `loader.conf` naming one of them, which must be there; for `grub`: nothing that
runs), a shim anywhere, a PE file the release tools' reader cannot parse whole (its headers,
data directories, section table, sections or certificate table, or a signature on it) anywhere
on the disk, while a well-formed program without a certificate directory reads as unsigned, an EFI program a distribution signed anywhere on the disk (by a
certificate of `tools/distributor-signers.txt` in its signature, its own key identifier or its
issuer's, whatever its name, and a program by the names of the signed loader packages' files,
`*.efi.signed` and `*.efi.stub.signed`; this project's own signed files pass, and so does dpkg's
text record of an alternative by such a name),
a kernel, initrd or companion file of another release in a boot area or a `/boot` link that
does not lead to ours, a module tree other than ours or a module outside it, another kernel's
initramfs state or package archive, a GRUB loader command (`linux`, `initrd`, `chainloader`,
`multiboot`, ...) naming anything else or hidden behind a variable or `eval` (commands are read
as GRUB splits them, at `;` and braces, past `if`/`then`/...), a command that reads another
script (`source`, `configfile`, `normal FILE`) unless it names a `.cfg` in a grub folder the
check reads itself (literally, or as GRUB's `$prefix`/`$config_directory`), a configuration
in another loader's language (`legacy_configfile`, `syslinux_configfile`, ...), a script that
points `$prefix` or `$config_directory` anywhere but a grub folder (GRUB's own `load.cfg`
sets `prefix=($root)/grub`, which passes), a kernel or loader
package in the dpkg database (by its name, any `-signed` name among them, or by a `-signed`
source package), and a missing or altered pin. `image/build.sh` (`--kind grub`),
`services/agentic/image.sh` (`grub`), `image/secureboot/build.sh` (`uki`) and
`tools/release/build-test-image.sh` (`uki`, with the gate-signed kernel, beside the release
audit, which runs with `--preview`: no vendor anchor, no vendor-signed file may ship) run it before the image
is kept. Host test: `python3 tests/way-image/preview_kernels_test.py`, a good disk of each kind
and one deliberately wrong disk per rule. What it does not cover: which kernel a running guest's
root installs later by hand (`dpkg -i`, or a file copied into `/boot` and started from GRUB's
command line on the BIOS images: that remains possible to root, as the table says; the pin
stops apt, not root).

## First boot

The first-boot setup asks for a password for the local account `wayuser`,
then explicitly asks **Enable AI questions when a provider is configured?** and **Enable agent
automation?**, then whether to add a second local user. It accepts only `yes` or `no`, without
defaults. It asks on two frontends at once, the serial console and the VM's screen (below, "The
setup screen"); one root program judges every answer. The wording and
record format come from WayOS `userland/coreutils/firstboot.c:400–466` at
`a581659e`; provisioning and durable writes are new Rust code with no crates.
The image explains that AI questions are unavailable until `way-ai-setup set` configures
an HTTPS provider and credential. It contains no mock provider or test credential; the
build checks the staged payload and refuses a test artifact.
After login, the local owner can run `way-ai-setup set`, `replace` or `remove` from a
terminal. Polkit authenticates that owner for this one root helper. The helper reads the
credential from the terminal with echo disabled; the broker account owns its 0600 file.
The separate answer-route account and a second local user cannot read it.

The password is entered without echo, passed to `chpasswd` on stdin, and never
placed on argv, in tracked files or in the medium. After provisioning succeeds,
the wizard fsyncs and atomically renames the root-owned record:

```text
recorded=1
ai=enabled
agents=enabled
```

The record is validated on later boots and the questions are skipped. A failed
or interrupted setup leaves no completion record, and no account or password before
the answers are complete; startup of the Way services
and display login depends on successful setup. The image is a fresh root, not an
instance's disk: it has no instance account, and the package check refuses SSH host
keys, cloud-init and a machine ID on it. Root is locked and SSH is disabled. Each
installed clone gets a new machine ID. The local user can log in with its
chosen password on serial or GDM; it is not a passwordless administrator.

With AI off, the configured broker rejects every invocation before provider
work, including direct protocol callers, with a typed denial that `ai` displays
politely. The new optional broker `--setup-file` requires an exact, complete,
root-owned, non-writable-by-others regular record and fails closed if it is
missing, unsafe or malformed. Existing broker deployments that do not supply
this option keep their prior behavior. With agents off, the existing gate
re-reads `/etc/way/setup` and refuses actions with status -14. First-boot
choices are independent. There is no later preferences UI in this image.

### The setup screen

`way-firstboot.service` (root, its terminal the serial console `ttyS0`) runs
`/usr/lib/way-image/way-firstboot` (`image/firstboot.rs`). With no record it opens the screen's
channel, `/run/way-firstboot/screen.sock` (folder root 0700, socket 0600: no account but root
reaches it), and the reply folder `/run/way-firstboot-reply` (root:`way-prompt` 0750), ends a
boot splash (`plymouth quit`), starts `way-firstboot-screen.service` and asks the serial
questions, word for word as before, while it serves the channel; one poll loop reads both. The
first complete, valid set of answers, from either frontend, is provisioned; the other is told
(`ELSEWHERE` to a connected screen; "The answers were given on the setup screen." on the
console, whose echo is restored).

**The channel.** The screen cannot open a channel of its own. Its unit has
`StandardOutput=file:/run/way-firstboot/screen.sock`: the service manager connects, as root,
the standard output of each process of the unit to the socket before that process takes the
kiosk account (a start step's, such as `kiosk-session check`, and the screen's main process's,
which `way-launch` passes on to Cage and the presenter: it closes descriptors from 3 up, not
0 to 2). As a second layer the root program takes a connection as the screen only when its
connector's uid is root (`SO_PEERCRED`) and its process (the pidfd the connection pinned,
`SO_PEERPIDFD`, still that process afterwards) is the unit's main process; a start step's
output is read and discarded, never greeted or taken as answers. Once the screen is connected
the socket is closed and removed, so nothing else can connect. Removing the path does not revoke
a descriptor, so no process outside the setup screen's trusted base, the service manager, Cage and
the presenter, may hold it: the unit's start moves the channel
off standard output at once (`sh -c 'exec 3>&1 1>/dev/null; exec ...'`: descriptor 3, standard
output `/dev/null`), Cage (which starts nothing but the presenter: no Xwayland) passes it on,
and the presenter's first step, before its toolkit loads, takes descriptor 3 onto a
close-on-exec copy of its own (`GUnixFDList`) and closes 3, so nothing it or a library in it
starts inherits the channel. Cage keeps its inherited copy, which is why it is part of that
trusted base. Cage delivers the keyboard input the presenter reads and draws
what the person sees, so a compromised Cage could already answer by injecting input or showing
something else; holding the channel adds no capability to that, and nothing is built around it.
The service manager holds it too: the unit has `PAMName=` (its logind session, which Cage needs
for the seat), so the service manager forks its PAM session process, `(sd-pam)`, from the main
process before the start runs, and that process keeps the standard output it was given, the
channel, until the session ends. It runs the service manager's code and the root-installed
modules of the unit's PAM stack (`pam_unix`, `pam_systemd`), under the kiosk
account, which can neither attach to it nor take its descriptors (`kernel.yama.ptrace_scope = 2`
in the image, and the unit has no capabilities); it is the service manager that connects the
channel in the first place. What the static checks keep is that nothing else holds it: standard
output is `/dev/null` for Cage and the presenter, Cage's only client is the presenter, the
presenter's copy is close-on-exec, and the PAM session process stays out of the kiosk account's
reach (ptrace scope 2, an empty capability bounding set). A channel takes up to 10 requests, each judged by the serial console's rules, so
a refused one (a mistyped password) can be corrected; it closes, shut both ways, once a request
is taken, at the tenth refusal (answered `REFUSED limit`; the console remains), or after a
request longer than 4,096 bytes with its line end, however many writes bring it (answered
`REFUSED oversize`). Replies go the other way, in
`/run/way-firstboot-reply/reply` (0640, replaced whole), `<number> <reply>`: `WAYSETUP1 ready`,
`REFUSED <rule>`, `REFUSED limit`, `REFUSED oversize`, `DONE`, `ELSEWHERE`, `FAILED`, none of them secret; the kiosk account can read
the file and change nothing there, and root never writes into the socket. The presenter sends
one line, `SETUP`, the two passwords, the three answers as the words `yes` or `no`, and the
second user's name and passwords (empty for no), tab-separated, bounded at 4,096 bytes; a
longer request is refused and ends the screen (the console remains). Refusal rules
(`protocol`, `choices`, `password`, `mismatch`, `name`, `second-password`, `second-mismatch`) are
the serial console's, and the owner's name is never a second account.

**Provisioning** is a journaled sequence in two phases, with the commands and order of the
serial-only wizard. The plan: each account with the uid it will get (the lowest uids of the
local range free in `/etc/passwd` and `/etc/group`); if any planned name or uid already exists
(`id`, `getent passwd`), setup fails and nothing is made. The marker `/etc/way/setup.pending`
(root, 0600) is written: `way-setup-pending 2` and `planned <name> <uid>` per account. Each
account is then made with `useradd --uid`, and only after that useradd succeeded and the account
is there with that uid is it noted `created <name> <uid> <major>:<minor> <inode> <birth>
<day>`: its home folder's device, inode and birth time (`statx`; a folder made later in its place
has another birth time even when its inode number is used again; a home without a birth time
cannot be noted, and setup fails keeping the account), and its shadow entry's last-change day,
noted again after the password and the expiry are set. A failed useradd deletes nothing. Then the record is
staged as `/etc/way/setup.new`; the frontends told; the screen stopped (after it has shown its
answer for two seconds) and its stop confirmed; only then is the record committed by rename,
and the marker removed last. A stop is confirmed only when `systemctl stop` succeeds
and `systemctl show -p ActiveState --value` then succeeds and prints exactly `inactive` or
`failed`; a failure, any other output or no answer within 10 seconds fails setup, so the
login manager and the getty stay held. A failure during setup runs the recovery below at once.

**Recovery deletes only what the interrupted attempt made, and only all or nothing.** A start
without a record first judges the whole marker against the accounts as they are: a `created`
account must be there with its uid, its home folder's device, inode and birth time and its
shadow day exactly as noted, a birth time being readable (it will be removed); a planned
account never noted created must have neither its name nor its uid taken; one noted `removed`
must be gone. Only when every entry passes are the created accounts removed, each removal noted
`removed <name>` in the marker so that an interrupted recovery can go on, and then the marker
and a staged record; then the questions are asked again. Startup is refused, and nothing is
deleted, when:
- an account of a setup (`wayuser`, or a member of `way-prompt-desktop`) exists with no record
  and no marker naming it: a set-up system whose record is lost;
- the marker is unreadable (any line out of its grammar), or any entry does not pass: an
  account with another uid or another home, a planned name or uid taken by an account the marker
  does not show as made (a crash between a useradd and its note leaves such an account, kept);
- an account the marker names cannot be removed;
- the record exists but cannot be read (a folder, no permission, an I/O error): it is never
  taken for a missing one; a record that is not exactly one of the four valid forms is refused
  as before.
The refusal says so on the serial console ("refusing startup and keeping every account"); nothing
after first boot starts. The recovery is in [docs/preview-recovery.md](../preview-recovery.md),
"First boot refused". A marker beside a committed record is removed.

The screen (`image/guest/way-firstboot-screen.service`, `image/guest/firstboot-screen.js`) is
the trusted screens' kiosk on VT 1: the `way-prompt` account and PAM service, distribution
Cage without VT switching running one GTK/GJS client under `way-launch ordinary`, the
no-Xwayland start gate, a private 0700 runtime folder, no network, private `/tmp` and IPC, no
capabilities, the same session class and `kiosk-session check` as its first start step
(`desktop/prompt/kiosk-session` judges it wherever it is installed). Each yes/no pair starts
with neither button chosen. The unit cannot start once `/etc/way/setup` exists, is started and
stopped only by the root program, is enabled by nothing, and has no `Conflicts=` or `Wants=`:
those would replace the login manager's and VT 1 getty's start jobs, queued behind first boot,
with stops.

The trusted-path rules are unchanged. First boot runs before any account, desktop, agent or
login screen exists, so the setup screen is the only thing on the display, drawn by the same
privileged presenter account as the consent card and the attention screen. It never shows or
asks for a private phrase (none exists yet; each holder sets one after login with
Ctrl+Alt+F10) and tells the person that it appears once, before any account exists, and that a
later screen asking these questions is not the system's. While it runs, Ctrl+Alt+F10 brings it
back (`session-control attention`: with no record and the screen's unit active it activates
the screen's session; while setup is starting it does nothing); after setup the gesture is as
before. The serial console remains a complete recovery path: if the screen cannot start (a
channel or reply folder that is not a folder, a refused unit start) the console says "The setup
screen is unavailable. Answer here." and setup runs there alone; if the console's input ends
while the screen is served, setup continues on the screen. Host test:
`python3 tests/way-image/firstboot_test.py` (the product and a test build from the tracked
source; stand-ins for the account tools and systemd; the console transcript word for word,
each refusal, both winners, the connector checks, a start step's output read away, the socket
gone once the screen is connected, the bounds, failure, a kill at each of the twelve steps of
provisioning and the start after it, the refusals above with every account kept, each way a
stop is not confirmed, the record, the static rules of the presenter, unit and wiring, a model
of the presenter whose child writes a request on every descriptor it has, the channel shut
after the request taken and at the tenth refusal, useradd races, a planned uid in use, a later
mismatch in a two-account marker, a replacement home with the same device and inode born later,
another shadow day, a home without a birth time (at creation and at recovery), and 27 controls: copies of the source, unit or presenter with one rule broken each,
which must fail the cases or the static checks),
run by the tools suite. A guest walk of an image built from `main` showed the rest: systemd
connects the presenter's standard output to the socket as root and reports its main process as
the connecting one, the screen appears on a blank installed VM, is answered with QMP keyboard
input alone, and reaches the greeter (`tests/way-image/evidence/README.md`, "The first-boot setup
screen"). On the test-signed Debian Secure Boot preview, a reader completed graphical first-boot
setup with the virtio keyboard and signed in at GDM. [First-use guide](../preview-guide.md#first-boot-and-login)

## Outside walk and old acceptance rows

`tests/way-image/walk.py` creates a blank qcow2, installs, then interacts only
through the real serial login and QMP keyboard/pointer/screenshot interfaces.
The enabled boot uses `install_with_kiosk_probe`, which installs into that
private disk and adds the test-only root probe before it returns a token bound
to the disk. `on_walk` requires that token and reads both `WAY-KIOSK PASS`
results. The installer compares the entire boot and EFI partitions before and
after the root change. That installer is also where the disk gets its test-only
shutdown flush unit (`install_flush_at_stop`, written by `install` into every
private walk disk, with the same partition check): it checks the unit's token on
the disk before it returns the probe token, and `on_walk` refuses a disk without
it, since the desktop power-off requires the unit's record. The returning boot reuses that installed disk; the
separate AI-off boot does not assert live kiosk isolation. The Secure Boot and
agentic full image walks use the same enabled-boot contract. The agentic image
action (`tests/way-agentic/image-action.py`), which reaches the approval card by
its own path (the extension, the polkit bridge and a confined requester), installs
through the same combined installer and asserts both `WAY-KIOSK PASS` lines too:
the attention kiosk's once the phrase is set through the secure attention screen, the
card's after the approval.

It supplies a generated test password from memory. No test payload is attached
and no test entry point is installed in the product. Commands run as the local
user; privileged work goes through installed units and their authorization.

Other consumers of the shared `Boot`, `install`, or kernel-log helpers do not
call `on_walk`: the agentic action, seats, phrase, red-team image, and release
walks test their own behavior and do not claim both kiosk probe results.
Secure Boot refusals and regressions use their own signed probe or small guests;
the audit-quote Secure Boot script boots a signed test UKI with no private
writable root filesystem for this probe. Kiosk isolation is asserted by the
standard, Secure Boot, and agentic full image walks, rather than by those
specialized walks.

The judge also checks refusal to overwrite a nonblank disk, all five Way
devices, a clean systemd boot, labelled CLI and Ask Bar answers, the real
presenter result, one changed systemd invocation, two harmless repeat polls,
all four consent transition kinds, complete audit history and no dropped events.
Holding Super+/ for two seconds must keep the Ask Bar open; the walk first
reads the session's keyboard settings and requires repeat to be on with at
least ten repeats in the hold, so the hold would toggle the bar without the
binding's ignore-autorepeat flag. A short noun's refusal passes only once the
presenter journal records it. `way-audit-check` exit status 3 (collector lag,
see [way-auditlog.md](way-auditlog.md)) fails the walk under that name.

A second boot of the same installed disk must skip setup, retain choices,
answer again and verify two linked audit boots. A separately installed disk
answers `no` to both questions and must refuse `ai`, a direct broker request,
and a gate action without restarting the target. Every guest powers itself
off; an outer timeout, QEMU failure or assertion prevents PASS.

After the approval, the walk requires the plane's `consent begin` for the
approved card. It also requires exactly one `[way-session] session` line and no
`session ended` in the supervisor's journal, so a claim lost to a torn-down
session is named as such, not as a restart timeout, and no `DENY CONSENT_NEXT`
in the plane's journal (a prompt that polled before its nomination). After the first, the
returning and the AI-off boot, it requires `wayllm-broker` and `way-ask` to be
active with `Result=success` and `NRestarts=0` (see [way-ask.md](way-ask.md)).
When a boot's steps fail, the walk saves unit states, seats, the consent and
answer journals, the boot journal and `way-audit-check` from the guest's serial
shell to `diagnosis-<boot>.txt` in that boot's evidence folder. The Secure Boot
walk reuses all of this.

Host-side tests, no guest: `sh tests/way-image/session-loop.sh` runs the
supervisor loop against stand-in `loginctl`, `systemctl`, `getent`, `id`,
`sleep` and `way-launch`, with the seat changing between the loop's two reads
(hand-back races, greeter and two-user switches, the attention screen).
`python3 tests/way-image/walk_checks_test.py` runs the walk's new checks on the
journal lines of real failed and passing walks.
`python3 tests/way-image/probe_contract_test.py` (also run by `sh tests/way-tools/run.sh`)
checks that every `on_walk` caller in `tests/**/*.py` passes the token of the combined
installer, that the installer gives the disk the kiosk probe and the shutdown flush unit,
and that `on_walk` refuses a token for another disk or a disk without the unit; it finds
callers by the name `on_walk` in Python under `tests/` only, and the runtime check in
`on_walk` is the primary guard.

The older project's `docs/beta.md:48–66` at `a581659e` is restated for this
Linux/Ubuntu **test** system below. These rows do not claim the old release
qualification, a real local language model, VMware or hardware acceptance.

| Old row | Restated check |
|---|---|
| 1 | One committed image recipe and binary manifest; same medium for the whole walk |
| 2 | Install onto a newly created blank virtual disk; second overwrite refused |
| 3 | Boot the installed disk through GRUB and complete account setup |
| 4 | Ask and persist both consent questions; exercise disabled choices too |
| 5 | Password login on the serial console |
| 6 | Shell commands execute under the created account |
| 7 | With no provider, `ai` explains AI is not configured and exits 3, including when `mock` is named |
| 8 | A confined agent's restart requires approved consent and kernel redemption |
| 9 | Guest poweroff causes QEMU to end by itself |
| 10 | Boot settles to systemd `running`, with no failed unit |
| D1 | Password login through GDM |
| D2 | Graphical keystrokes do not appear on the serial console |
| D3 | Open the installed GNOME terminal with its desktop shortcut |
| D4 | Type a command in that terminal, observe its file/output, then close it |
| D5 | Ask Bar visibly explains AI is not configured; exact actions still enter the consent path |
| D6 | Type `restart` and click the armed graphical consent button; exactly one restart |
| D7 | Open GNOME's power-off dialog from the desktop terminal and confirm with a pointer click |

The first reported terminal failure appeared in a signed image: the shortcut opened
GNOME Terminal's Preferences window. Guest diagnostics found the distribution's
`xdg-terminal-exec` default choosing the `gnome-terminal --preferences` desktop
action. A later clean standard image reproduced the same failure, so the observed
split between the earlier passing standard artifact and the signed artifact was
not caused by Secure Boot. Image provisioning now selects `gnome-terminal` and
compiles that dconf default when it is written, independently of builder script order.

The test prints `way-image outside judge: PASS` only after the enabled,
returning and disabled boots all pass. Logs, commands, screenshots and the
machine-readable verdict are kept under its printed `local/tmp/way-image/walk-*`
directory. Screenshots show actual guest pixels, not generated illustrations.

All 17 restated rows passed in the complete walk, including the isolated
presenter's actual seat transition and `frozen=yes` observation. The enabled,
returning and disabled runs together took **72.9 s** with guest flushes honored.
The returning run reported
two intact linked audit boots; the disabled run rejected both `ai` and a direct
broker-protocol request, and the gate reported status -14 without a restart.
The pictures of that walk were of an earlier build on the earlier base, from before the private
phrase; they left the tree by decision 14 ([DECISIONS.md](../DECISIONS.md)). The pictures under
[`tests/way-image/evidence/debian13/`](../../tests/way-image/evidence/debian13/) come from a
passing walk of the standard image on the *Debian* base on 2026-11-29 (main `f53f527d`; its
verdict beside them, [README](../../tests/way-image/evidence/README.md)): the card there shows
the walk's throwaway private phrase and the advice lines ([way-sak.md](way-sak.md)).

Required existing guest suites passed on the same kernel branch/build: LSM
19/19, audit notpm 16/16 (correctly UNANCHORED), and consent 8/8. The unchanged
broker suite passed all 53 checks in plain and ASan/UBSan builds, with private
build and scratch directories. `services.sh` also ran the unchanged real W1
instance gate with the updated launcher: PASS in 10 s, TPM VERIFIED, including
exact role rights, confinement, quotas, hostile root-capability agent probes
and token replay/foreign-requester refusal. The guest image itself verifies a TPM-anchored
chain and the cross-boot journal; the notpm regression does not claim anchoring.

Development runs found and fixed a busy transient modules mount, the minimal
desktop's missing terminal package, seatless-console polkit authorization and
the launcher's dependency on a now-private device for self inspection. Judge
fixes handled split terminal OSC metadata, the actual power-dialog position and
the gate's immediate-refusal reply. These are resolved; their failed logs remain
in scratch. None was turned into a skipped acceptance check.

## Measurements and limits

**The boot's audit records in the kernel log.** No audit daemon runs and journald does not collect audit messages, so the kernel log is the
ONLY place Linux-audit records go: the kernel copies each one there (`kauditd_printk_skb`,
kernel/audit.c), under printk's shared rate limiter, by default ten copies in five seconds (two
a second). A boot makes 185 to 199 such records (wave 13 census, every serial present when the
limiter was opened), about 181 of them AppArmor's profile loads by `apparmor_parser` within one
second, the rest the audit start record and the distribution's own denials
(systemd-detect-virt, fusermount3, who); with the default limit about 175 of them were dropped
at every boot and the kernel said so ("kauditd_printk_skb: N callbacks suppressed", priority
4), which fails a run under the warning rule (no allow-list entry excuses it).

The command line therefore carries `sysctl.kernel.printk_ratelimit=1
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
  Control (tests/way-tools/image-flush.py): a burst of about 800 audit records at the
  confirmation (`--mode confirm`) passes the walk of b6edf11, its copies lost unsaid, and fails
  the current walk on the kernel's notice: the two-sided proof. A burst while the dialog is
  shown (`--mode dialog`) is one-sided: the old code failed it too (measured in round 13: the
  shutdown's own audit records, about seven seconds later, come after the limiter's window has
  turned over and have the kernel say the drop), so only the current walk is run, and it must
  fail for the burst's reason alone.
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
Where it is written: `GRUB_CMDLINE_LINUX` in `image/debian/builder.sh` (the standard and
agentic images, both of GRUB's entries) and the UKI's embedded command line in
`image/secureboot/debian-loader.sh` (the Secure Boot and release images; the release path keeps
the UKI's `.cmdline` as built). Measured values it changes: GRUB's measurement of the `linux`
command line (PCR 8) in the GRUB-booted images; the UKI's `.cmdline` section (PCR 11, measured
by the stub) and so the UKI's own hash as the firmware or shim measures it, in the Secure Boot
and release images; and every enrolled digest or expected value that rests on them (those
suites enrol per run).

**Core dumps of privileged processes after a package operation (wave 13, row 23).** At boot
systemd-sysctl applies systemd's `/usr/lib/sysctl.d/10-coredump-debian.conf`
(`kernel.core_pattern=core`) while `fs.suid_dumpable` is still 0, and `apport.service` then
sets the pipe `|/usr/share/apport/apport ...` and `fs.suid_dumpable=2`, a pair the kernel
accepts. A later package operation whose dpkg trigger restarts the sysctl service (procps)
writes `core_pattern=core` again under `suid_dumpable=2`: the kernel says "Unsafe core_pattern
used with fs.suid_dumpable=2" (priority 4), and until the pipe handler is set again (the next
boot, or apport's own restart) this kernel refuses a privileged process's core dump to that
relative path ("this process can only dump core to a fully qualified path, skipping core
dump", fs/coredump.c): such dumps are lost, not written. Measured on the instance's desktop
install, the one place the allow-list excuses the line (entry desktop-layer-sysctl-restart).

Measured with KVM, four guest CPUs, 3072 MiB, BIOS and a 1280×800 virtual display:
the normal kernel build took about 324 s; bzImage is 19.3 MiB. The builder guest
installation took 12–17 s and its complete judged run 15–22 s, excluding the
outer flattening/hash pass. The standalone image is approximately 3.3 GiB with
12 GiB virtual capacity; its root filesystem uses about 3.0 GiB of 10.5 GiB.
An enabled/returning/disabled walk retains two installed virtual disks of that
size plus logs and screenshots. The prepared desktop base, kernel build and
private service builds are additional storage. Timing varies with other units.

The presenter retains [way-prompt.md](way-prompt.md)'s trust boundaries: no
secure-attention gesture, no signed visual indicator, and no accessible prompt
input path yet. The fixed single-user/agent uid mapping needs a
multiuser supervisor before broader deployment. No real provider, GPU/NPU
import, signed model provisioning, active learned scheduling, encrypted root,
UEFI boot or physical installation is tested. Default scheduling and shadow
decision behavior remain in place. Timer-driven distribution updates are
masked for deterministic, network-free tests; this is not a deployment policy.

Secure Boot is out of scope and disabled in the tested BIOS guest. Supporting
it would require a tested UEFI boot path, owner-controlled signing/enrollment
for the bootloader and Way kernel (or a signed unified kernel image), integrity
coverage for the initramfs/command line, signed modules and an enforced module
trust policy, plus rotation/revocation and tamper tests. Keys are not supplied
or enrolled by this unit. Model-store signer provisioning is separate from
boot signing. The build-path publishing check is in
[way-reprobuild.md](way-reprobuild.md).

This image is not published. Canonical's [intellectual-property policy](https://canonical.com/legal/intellectual-property-policy)
allows internal modifications; for redistribution with its marks it calls for
approval/certification, otherwise replacement of the marks and recompilation
into one's own binaries, without reducing rights in individual open-source
components. The owner has since decided the route: the published system is built from
Debian 13, with the aim that nothing taken directly from Canonical's archives, images or sites
is in a published artifact (decision 10 in [../DECISIONS.md](../DECISIONS.md)); package, source and
licence obligations, branding, update delivery and signing are still to be reviewed before any
publication.

## The WayLinux brand and the build-time brand check

This section describes the brand on the old-base image ("the distributor" is that base's), under
the working name "WayLinux", which is not the settled public name (decision 13). The Debian
image's brand is in "The Debian base" (its table's row "Brand") and `brand/README.md`.

The image presents itself as WayLinux (all choices PROPOSED until the owner confirms them; one
place, `brand/brand.conf`; see `brand/README.md`). On the earlier base `image/brand-stage.sh`
built two packages from `brand/` on the build machine, the image's package step installed them
with the package list in one solver run (above), and `image/brand.sh` finished the brand right
after the desktop's settings database, before the kernel's initrd and GRUB's menu were made
(those files left the tree with that base):

- `waylinux-base-files`: `os-release`, `lsb-release`, `issue`, `issue.net`, `legal` (the factual
  attribution) and the message-of-the-day header and help text. The distributor's copies are
  diverted to `*.distrib`, so an upgrade of `base-files` cannot put its name back. GRUB's menu
  entries and the Secure Boot image's UKI `.osrel` follow `os-release`.
- `waylinux-brand`: the mark (`waylinux-logo`), the wordmark, two wallpapers rendered from SVG at
  build time, the Plymouth theme (default), the GSettings defaults (wallpaper, accent, Adwaita,
  login logo, no overview at start-up). The shipped command lines carry
  `quiet splash plymouth.ignore-serial-consoles`: GRUB's `GRUB_CMDLINE_LINUX_DEFAULT` in
  `image/debian/builder.sh` and the UKI's line in `image/secureboot/debian-loader.sh`, the two
  places they are built today. With `splash`, the screen shows the theme instead of boot text until the login screen.
  Plymouth leaves the serial console alone: first boot asks its questions there
  (`way-firstboot.service`, `/dev/ttyS0`), and with `splash` alone Plymouth managed that console
  too and took keystrokes. The stack's walks lost the answer at a hidden "Repeat password:"
  prompt while `plymouth-quit-wait` was pending.
- The plain GNOME session (`gnome-session`) replaces the distributor's; its session, desktop
  extensions (dock, desktop icons), shell theme, settings, artwork and desktop metapackage are
  purged. GDM's default session is `gnome.desktop`; the host name is `waylinux`.

`image/brand-check.py` reads the canonical disk (or a qcow2, through a private raw copy) with
`tools/release/ext4.py` and mtools, never mounting it, and fails on an installed deny-listed
package, a deny-listed path, or a file shown to a person (identity files, motd scripts, GSettings
overrides and dconf databases, session and application names, GRUB menu entries, the `.osrel`
of every PE file on the EFI and boot partitions) naming the distributor outside the attribution,
or on an enabled archive source (`services`). It does not open compiled resources (GResource
bundles, compiled GSettings schemas, icon caches, message catalogs) or GRUB and Plymouth theme
folders, because the distributor's marks reach such files only through its own packages
(`yaru-*`, `ubuntu-settings`, `ubuntu-wallpapers*`, `plymouth-theme-ubuntu*` and the others in the
script's deny list), and an installed one of those is a finding by itself. Its rules come in groups owned by the
units that remove what they find: `brand`, `dress`, `identity` (this brand), `services`
(the preview root's removals) and `boot` (the preview kernels and boot chain; the seam for its
kernel, boot-entry and signature rules). All five groups have landed with the preview stack. The standard, Secure Boot and agentic image
builds and `tools/release/build-test-image.sh` run it strict: every group enforced, which is also
what `--builder` means now. Its one profile is Debian's (`--base debian`; `--base ubuntu`, the
retired earlier base, is refused): Debian's names beside the earlier vendor's, whose mark lists
it keeps (`EARLIER_VENDOR_*` in the script) as what the Debian image must not show either. The
earlier base had four exact exceptions, packages a rule denied but a kept package needed
(`libsnapd-glib-2-1`, `libwhoopsie0`, `libwhoopsie-preferences0`, `whoopsie-preferences`); they
left with it, and the Debian profile has none.

The shell's mode file of the distributor's session (`modes/ubuntu.json` of
`gnome-shell-common`) is path-excluded and removed, like the dock's Settings panel.
`tests/way-packages/selftest.py` holds the package list against these rules, the kernel pin
and `tools/preview-kernels.py`. Host cases: `sh tests/way-brand/run.sh`.

The walk detectors key on markers of our own (`tests/way-image/screens.py`): the desktop is ready
when the WayLinux wallpaper (`brand/marker.py`) shows unobscured over the screen's centre; a
terminal is ready when `user@waylinux: ~` is read in its header band wherever the window is.

## Two local accounts on seat0

First boot now offers a second account with an initial password after the two AI/agent consent questions. GDM requires that account to change its password at first login. Neither account receives a phrase from the wizard. Each holder sets one with Ctrl+Alt+F10 in the trusted prompt session; consent cards are denied until then. GDM Switch User retains both desktops; the trusted supervisor nominates only the active one. The first account can still use the original demo unit; each account has its own fixed restart unit. The greeter attention screen is generic and reveals no user phrase. The outside walk and boundary are in [way-seats.md](way-seats.md), and phrase rotation is in [way-sak.md](way-sak.md). The earlier single-user descriptions above record the original image build.

## The Debian base

Every image builds on Debian 13 by the fresh-root builder (`image/debian/builder.sh`): the
builder guest (the hash-pinned Debian cloud instance) installs the image's root fresh, from the
pinned package list, onto an empty target drive whose partition table and file systems are this
project's from the start (`image/debian/layout`), makes that disk final itself, and is thrown
away; the host then only converts the container and checks the disk. The builder's header lists
its steps in order. (The earlier in-place pipeline, which modified the builder guest's own cloud
image, is what the sections above record.) One selector names the base, as for the instance
([way-instance.md](way-instance.md), "Bases"):

```sh
export WL_INSTANCE_DIST=debian
sh image/build.sh            # local/build/way-image-debian/way-test.qcow2
sh tests/way-image/run.sh    # the walk, scratch local/tmp/way-image-debian
```

The selector's default is debian. Support for `WL_INSTANCE_DIST=ubuntu`, the retired earlier base,
has been removed; the selector refuses that value by name. When this section was first written,
the default was the earlier base and the Secure Boot and agentic builders refused the selector;
since that base left the tree every builder is Debian's.

### What differs, and why

The table compares the Debian image with the earlier base's (its column records that base, whose
files left the tree).

| | Earlier base (retired) | Debian base |
|---|---|---|
| Builder disk | Ubuntu 26.04 cloud image + `desktop` layer | Debian 13 genericcloud image + `desktop` layer (`gnome-core`, no recommends) |
| Guest steps | `image/builder.sh`, `image/archive.sh` (gone) | `image/debian/builder.sh`, `image/debian/archive.sh` (the fresh root: its steps in the builder's header) |
| Package step | `image/packages/guest.py` | the same file, through `image/packages/debian/debian.py`, which replaces only what names the sources |
| Lists | `image/packages/*.list` (gone) | `image/packages/debian/*.list` (below) |
| Package sources | one archive at the snapshot | Debian's archive and security archive at the pinned snapshot (`tools/instance/debian/archive-pins`), the host's check of the indexes passing for the build run; the image ships both entries disabled (`debian.sources`) |
| Kernel and loader purge, APT pin | `image/guest/boot-purge.sh`, `way-boot.pref` (gone) | `image/debian/boot-purge.sh`, `image/debian/way-boot.pref` (`linux-image-*`, `linux-headers-*`, `linux-kbuild-*`; Debian's shim, signed GRUB, signed systemd-boot and helpers, the installer's netboot images: derived from the pinned archive, "Decision 9 on the Debian base"; `grub-cloud-amd64`, which depends on them, goes with them); `check.py --base debian` and `preview-kernels.py --pin` require that pin |
| Partitions | root, boot, BIOS, EFI | root, BIOS, EFI: `/boot` is a folder of the root file system (`reproducible.py` reads both layouts; `uuids --no-boot`, `normalize` with `-` for the boot archive) |
| EFI partition | the cloud image's, FAT32 | Debian's is FAT16; after the purge it holds nothing, and a BIOS image does not use it, so the builder makes it again as FAT32 (what the normaliser and the readers of the built disk read) and does not mount it |
| Root in `fstab` and GRUB | by label | the cloud image names root and EFI by partition id (`root=PARTUUID=`, from its GRUB settings), which the build replaces: root by its label in `fstab`, by its file system UUID in GRUB's entries (checked); the cloud image's GRUB settings and its EFI GRUB copy in `/boot/grub/x86_64-efi` go |
| Initrd | dracut (the base's default) | initramfs-tools, Debian's own and the cloud image's, chosen explicitly: generic (`MODULES=most`, no resume device), reproducible under `SOURCE_DATE_EPOCH`; the build fails if dracut is there |
| Login manager's file | `/etc/gdm3/custom.conf` | `/etc/gdm3/daemon.conf`, with `WaylandEnable=true` and `XorgEnable=false`; the desktop layer's Wayland-only check runs on the image as built |
| GDM's unit | `gdm3.service` | `gdm.service` (`gdm3` is its alias); the first-boot drop-in goes to that name |
| Software TPM | `swtpm` with a local AppArmor rule | Debian's `swtpm` 0.7 ships no AppArmor profile: none is added (the build fails if one appears) |
| Brand | the WayLinux packages, strict brand check | the same two packages, built for this base (`brand/brand.py --base debian`) in the builder guest, not on the build machine: `image/debian/brand.sh build` at the builder's `brand_build` place (after the target disk, before the bootstrap; the pin recheck `brand-build` before its one package transaction, python3-pil, which stays on the builder), its two `.deb` files each an `--include` of the bootstrap's one transaction (`waylinux-brand` provides `desktop-base`, which `gnome-control-center` needs by name), and `image/debian/brand.sh check` at the `brand` place (both installed, `desktop-base` not, `os-release` the brand's); both places are required. `waylinux-base-files` diverts base-files' identity files without rename (the originals at `*.distrib`, which rule N2 of `check.py` judges as dpkg's record). On the host the strict brand check runs with `--base debian` and only its pass builds the image (`tests/way-brand/gate_test.py`) |
| Desktop background | the WayLinux wallpaper | the WayLinux wallpaper (the brand's GSettings defaults; `image/debian/root.sh` writes no background of its own once `own.list` declares the packages); Debian's artwork (`desktop-base`) is not installed |
| Terminal shortcut | the distribution binds Ctrl+Alt+T | upstream GNOME 48 has no terminal shortcut (no such key in the settings daemon): the image binds Ctrl+Alt+T to `gnome-terminal` as a custom shortcut |
| Session start | the desktop | Shell 48 starts in the Overview; the walk leaves it with Esc right after a login, nowhere else |
| Kernel log limiter's first window | AppArmor loads its profiles 3 to 4.4 s into the boot, after the first window | Debian loads them about a second in, inside the first window, which keeps the default burst it opened with (ten; `lib/ratelimit.c`): the walk's judge failed on `kauditd_printk_skb: 24 callbacks suppressed` at 1.07 s. `way-ratelimit-window.service` (`image/debian/ratelimit-window`), ordered before `apparmor.service`, waits until the kernel log's own time of the first audit record (the window's start: the limiter's first call prints it) plus the limiter's interval plus 50 ms has passed, so that the next record opens a window with the raised burst; bounded (never longer than the interval plus 50 ms from when it starts, and the interval it uses is at most 10 s: a larger value on the command line would otherwise hold the boot that long; the journal says when the cap applies), and when the kernel log cannot be read, or holds no audit record, it waits that whole bound and the journal names which. Had another caller of the limiter opened the window earlier, that window would close sooner than the deadline: the safe side. Host case: `tests/way-image/ratelimit_window_test.sh` (a late first record, at 2.5 s, which the earlier bound, PID 1's start plus the interval, ended two seconds too soon). No allow-list entry; the limiter and its values are unchanged. **A stop-gap of the Debian preview:** the real fix is the kernel's (its limiter keeps the burst a window opened with, so the boot-time `sysctl.` values reach it only at its next window: re-arm the limiter when they are written, or apply them before the first window), a kernel unit's work; this unit goes then |
| Firewall, scheduler, log daemon | `ufw` and `nftables` installed (no rule set loaded, the product turns neither on); `cron`, `anacron`, `logrotate`, `rsyslog` | none of them: the product turns no firewall on and listens on no network port (no remote-login server); its daily work runs as systemd timers (below); journald keeps and rotates the system log itself, and the audit chain is the project's own collector. No security property of the product rests on any of them |

**The pinned indexes hold for the whole build.** The package-source step proves the signed
indexes once, at the start (`tools/instance/debian/apt-snapshot.sh`: each signed by its archive's
key, served by the snapshot service for the pinned time, each at its pinned SHA-256), and no
later step fetches them again: a step that finds them missing fails (the boot purge's pin proof
too). Immediately before each package transaction of the build (each boot-purge APT command,
including its plans, and every `apt-get`, `apt-mark` and `dpkg` command of the package step,
simulations included, and the
seal) the step checks them again with `--recheck`, fetching nothing: the list folder holds only
the pinned indexes and their components' lists, each pinned index at its pinned SHA-256, and every
other list is the file that its pinned index names (its SHA-256 in the signed text). A fault
withdraws every package source and stops the build with the line that names the index. The
package tool's own periodic refresh (`apt-daily.timer`) cannot run in a builder guest: the
scheduler guard (below) masks every timer before the proof and fails the build if any job ran.
The seal records the digests of the signed indexes in use at its end (`/etc/way/archive-snapshot`),
and the build machine compares them with the tracked pins before it accepts the image
(`image/packages/check.py --base debian`, reading the built disk: every pinned index at its pinned
digest, and no other), as its check of the run compares each recheck the console shows with the
first proof's record (`tools/instance/debian/check-run.sh`). Host cases: a seal with one digest
changed, with a pinned index missing and with an extra one each fail (`tests/way-packages/selftest.py`,
which also holds the Debian build's guest steps to no index refresh); a recheck naming another
digest or leaving one out fails the run (`tests/way-tools/run.sh`). The guest control
`tests/way-image/index-control.sh` replaces, right after the proof, a pinned index with another
validly signed one of the same archive, and the build must stop at the builder's next check naming
it; with `--late` it does so directly before the package step (the builder's first line that runs
`packages/debian.py`, found in the staged builder), in the lists of the root that step runs in,
and the package step's own first check must stop it. No check of the indexes passes after the
fault. Like every negative control of the image build, it starts the builder exactly as
`image/build.sh` does (`tests/way-image/control-start.sh`), and `--plant` puts its fault into a
staged builder on the host without a guest (`tests/way-image/control_plant_test.py`, in
`tests/way-tools/run.sh`). The desktop layer (`tools/instance/payloads/desktop`)
installs in one transaction right after its own proof and fetches nothing after it; it checks the
indexes again immediately before that transaction in the same way.

**What the pin guarantees, and what it does not.** Every package installed in the Debian image,
at every version, comes from the pinned signed indexes: the package tool takes nothing from any
other index during the build, and the installed versions are checked against those indexes. Its
limits: the packages' own maintainer scripts run as the administrator in a builder guest that has
the network, and nothing confines what they fetch or write outside the package tool, so the pin
covers the packages and their versions, not every byte a script could bring in. This project's
own programs are compiled in the builder guest with compilers from the same pinned indexes
(below).

**This project's own programs** in the Debian image are all compiled in the builder guest by
`image/guest-build.sh`, against the image's own libraries ("No file of the build machine is in
an image", above). When this unit landed, all but the Ask programs were still compiled on the
build machine, as on the earlier base; the move of the rest was the next unit.

**The boot layout is provisional** for the boot-chain unit (B7; what it enforces already:
"Decision 9 on the Debian base" above): an empty, unmounted FAT32 EFI
partition, no `grub-pc` package, Debian's unsigned BIOS GRUB (`grub-pc-bin`, installed by
`grub-install --target=i386-pc`); GRUB's entries name the root by its file system's UUID, the mount
table (`fstab`) by its label. What boots the Debian
image today: BIOS, then that GRUB from Debian's `main` (signed by no one), then this project's
kernel, the only one on the disk (`tools/preview-kernels.py`).

### The package list, derived on Debian

`image/packages/debian/preview.list` (812 packages, `swtpm` and `swtpm-libs` limited to the
standard kind) was derived on the Debian desktop disk, not translated from the earlier base's
list: the closure, over `Depends` and `Pre-Depends` (no `Recommends`; an alternative already taken
wins, otherwise the first one installed), of these roots:

- **A. The cloud image's own set**: every package it installs explicitly (`apt-mark showmanual`),
  less the left-out ones below.
- **B. Debian's base system**: every installed package of priority `required` or `important`,
  and dpkg's essential and protected packages.
- **C. GNOME from Debian's `gnome-core`**, without the metapackage: those of its 55 members the
  earlier base's image ships by the same name (`gdm3`, `gnome-shell`, `gnome-session`,
  `gnome-settings-daemon`, `gnome-control-center`, `gnome-menus`, `nautilus`, `yelp`,
  `gnome-terminal`, `tecla`, `zenity`, `adwaita-icon-theme`, `gsettings-desktop-schemas`,
  `glib-networking`, `gvfs-backends`, `libatk-adaptor`, `libglib2.0-bin`, `pipewire-audio`,
  `gstreamer1.0-packagekit`, `gstreamer1.0-plugins-base`, `gstreamer1.0-plugins-good`), and
  `fonts-cantarell`, GNOME 48's interface font (Debian 13 has neither of the earlier base's
  Adwaita fonts).
- **D. The desktop layer's** `network-manager` and `fonts-dejavu-core`, the face the trusted
  screens name.
- **E. The product's own needs**: `gnome-terminal` (the walk's terminal rows), `cage` and
  `wayland-utils` (the trusted screens' kiosk), `swtpm` (the standard image's TPM), `polkitd`
  (`pkcheck` for the AI setup service), `grub-pc-bin` and `grub2-common` (the BIOS GRUB the builder
  installs), `dconf-cli`, `openssh-client` (`ssh-keygen` for each clone's host keys), `libcurl4t64`
  (the Ask programs), `initramfs-tools` (the initrd tool), `gjs` and `gir1.2-gtk-4.0` (the
  trusted screens' card), `python3` (the package step runs on it until the seal; the walk's kiosk
  probe runs on it).
- **F. Found by the image walk on Debian**: `gnome-keyring` with `libpam-gnome-keyring`: Debian's GDM PAM stack names `pam_gnome_keyring`, and without it every
  login logged a faulty module.

Left out, with the reason (`image/packages/debian/refused.list` refuses them by category):
cloud provisioning (`cloud-init`, `cloud-guest-utils`, `cloud-initramfs-growroot`,
`cloud-image-utils`, `cloud-utils`, `grub-cloud-amd64`); the automatic updater
(`unattended-upgrades`); the bug reporter that sends reports to Debian (`reportbug`) and usage
statistics; the package store (`gnome-software` and its plugins, `flatpak`); the cloud image's
network layer (`netplan.io` and its generator; NetworkManager manages the network); the
metapackages (`gnome-core`, `gnome`, `task-*`); remote login (`openssh-server`,
`openssh-sftp-server`, `ssh-import-id`); the cloud image's operator tools the product does not use
(`socat`, a general network relay, and `traceroute`, a route tracer; root A had taken them, and
the earlier base's image ships neither); tracing and BPF tools; the binary tools; `pkexec`; an X
session or X server. Not taken, by the rule of C: the 31 `gnome-core` members the earlier base's
image does not ship (its applications: calendar, contacts, maps, weather, clocks, calculator,
characters, connections, disk utility, font viewer, logs, system monitor, text editor, image
viewer, camera, scanner, video player, document viewer, disk usage, the screen reader, the help
pages, printing, the address book's server and the rest); with them went what only they needed
(329 packages of the desktop disk in all, the cloud provisioning and the distribution kernel
among them). The Debian kernels and Secure Boot loaders are not in the list: the boot purge and
the pin keep them out. No package is held: every installed package, GRUB too, is at the
snapshot's version (`image/packages/debian/held.list` is empty), and this project's own two
packages are installed with the list (`own.list`: `waylinux-brand`, `waylinux-base-files`).

What the build shows of it, as on the earlier base: in the guest, the installed set equals the
list and every version is in the pinned indexes; on the host, `image/packages/check.py --base
debian` reads the built disk (the list, install states, refusals, both archive entries disabled
and at the snapshot, the Debian pin, this base's partition layout, and that every program file
belongs to a package or to this project). Its host cases are in `tests/way-packages/selftest.py`
(a good Debian disk passes; a missing security entry, an enabled entry, the earlier base's pin, a
refused package, a file of the cloud image left in `/etc`, a boot partition, and an image of the
earlier base each fail). The check attributes program files only: a script, a configuration or a
data file is not judged by its origin (as on the earlier base, "The root's packages"). On the
Debian base it also fails a file of `/etc` whose path names the cloud image (its release note
`/etc/cloud-release` and an empty GRUB fragment `/etc/grub.d/enable_cloud`, which no package owns,
were left in the first builds; the builder removes them and fails if such an entry remains), or a
compiled Python file whose source is absent (the source counts when it is a regular file, or a
link that resolves inside the image to one; a dangling link, a link to a folder or a loop, and a
folder of the source's name do not): the remains of a purged package, as the refused
`netplan.io` left an empty `/etc/netplan` and the compiled files of its command under
`/usr/share/netplan` (no Debian package ships compiled files; they are made at installation beside
the sources it ships). The builder's package step removes those two folders when no installed
package owns them.

### No scheduled job in a builder guest

Two builds of the same commits on the earlier base differed in one file: anacron's daily stamp
(`/var/spool/anacron/cron.daily`), written in one builder guest, where the daily job happened to
run during the build, and not in the other. Fixed at the cause, for every image builder: the
builder guest boots with `timers.target`, `cron`, `anacron`, `atd` and `sysstat` (which starts
its own three timers, not through `timers.target`) masked on its command line
(`tools/instance/boot.sh`, `WL_INSTANCE_NO_SCHEDULER=1`, set by `image/build.sh`,
`image/secureboot/build.sh` and `services/agentic/image.sh`), so no timer starts;
`image/guest/scheduler.sh` then masks, for that boot only (in `/run`), every timer the system knows,
the job each starts and those daemons, before any package moves, so
that no maintainer script can start one. Before it masks any, it requires that no job and no
daemon ran in the boot: the boot's journal of each may name no start and no job, and none still
loaded may ever have left the inactive state or started its main process. The journal is the record
that holds: most daily jobs are one-shot and never enter the active state, and systemd unloads a
finished unit nothing refers to, after which its timestamps read as never started (a mask drops
them too); the unit's control showed both (a timer another unit started at boot is named, and
stopped before the build). Late in the build, while the boot's journal is still there (the
builder removes it for the clone's identity just after), the guard checks again that every one is
still masked and inactive (a masked unit cannot start) and that the journal names no start; the
archive step checks the masks once more. (Until this unit's last round that second journal check
ran at the archive, after the removal, and read nothing: the proven read below showed it.) The
journal's read is proven before an empty answer is trusted: the query must succeed and must show
the journal daemon's own start in the boot, which every boot has: the start record itself on the
query's standard output (journald's `Journal started`, or the service manager's `Started
systemd-journald.service`), its error stream kept apart and shown only when the query fails;
each unit's query must succeed, its error stream kept apart the same way;
a timer's job is looked up under its real name (an alias is never in the journal). The job is
the one the service manager has for the timer (its trigger: `Unit=` after every drop-in), exactly
one, resolved by the first step before it masks anything and kept in `/run` for the later steps
of the boot; the build fails when it cannot be resolved. A timer already masked when the guard
first reads it (the instance's command line masks the package tool's own timers) cannot start in
that boot; its job is taken from its unit file and drop-ins, the last `Unit=` in systemd's order.
The same job is masked and its journal read (on the earlier base as well, while it was built). Each step keeps
its own list in the build's results (`scheduler-stop.txt`, read before any mask, and
`scheduler-check.txt`). The control `tests/way-image/scheduler-control.sh`
runs one daily job (`dpkg-db-backup.service`) in a builder guest before the guard, and the build
must stop at the guard naming it from the journal. With `--blind` it gives the guard a journal
reader that answers nothing, and the build must stop because the daemon's start is absent. With
`--dropin` a drop-in of `dpkg-db-backup.timer` names another job, which runs before the guard;
the build must stop naming that effective job. With `--noisy` the reader prints a warning only
on its error stream and exits 0; the build must stop because the daemon's start is absent from
the output.
The shipped image is not touched by any of it: the image walk checks the booted image's own timer
set (`assert_shipped_timers`; host cases `tests/way-image/timer_set_test.py`): the trim timer, the
cleaning of temporary files, dpkg's status backup, the manual pages' index and the file systems'
scrub active, and masked only what the image masks on purpose (automatic package updates, no
archive being enabled; the walk knows Debian's set alone since the earlier base left). The image
does not turn automatic security updates on.
Two builds are compared by `tests/way-reprobuild/two-builds.sh` ([way-reprobuild.md](way-reprobuild.md)).
The Secure Boot and agentic builders carried the same fix (the variable, and the earlier base's
`image/builder.sh` in their guests, since gone) but were not built in the unit that made it: that their extra steps pass the guard
and their two builds agree is not shown. The guard found
the earlier base's `sysstat` timers armed by `sysstat.service` in the first build with it, before
that unit joined the boot mask. What they
would have written into the root: anacron's stamps and its daily jobs (`cron.daily`: the dpkg
status backup in `/var/backups`, log rotation, the manual pages' index), `dpkg-db-backup`
(`/var/backups`), `man-db` (`/var/cache/man`), `logrotate` (`/var/lib/logrotate`, rotated logs),
`apt-listchanges` (its database), `e2scrub_all` and `fstrim` (file system metadata), and
`systemd-tmpfiles-clean` (removals under `/tmp` and `/var/tmp`); `apt-daily`, `motd-news`,
`fwupd-refresh` and `update-notifier-download` were already masked for every instance.

### The walk on the Debian image

`WL_INSTANCE_DIST=debian sh tests/way-image/run.sh` walks the Debian image with the same rows and
checks; what reads the screen or the guest differently there, and why it still fails a wrong
screen:

- **The desktop is ready** when the image's own settings (read over the serial login) name the
  brand's wallpaper (`picture-uri`, the `DESKTOP_WALLPAPER` variant of `brand/brand.conf`) drawn
  with `zoom`, and that wallpaper (`brand/marker.py`) shows over the centre and over both side
  strips of the screen (`screens.wallpaper_desktop_visible`). The centre alone is not enough:
  Shell 48's Overview shows the workspace smaller on a plain surround (34, 34, 38); the walk
  leaves it with Esc at a session's start when the surround shows on a side strip and our
  wallpaper, at the workspace's size, over the workspace (`screens.wallpaper_overview_visible`;
  the greeter is the same surround). Controls (`tests/way-image/screens_test.py`, run by
  way-tools, and the kept Debian walks' screenshots): for the desktop, the Overview, with or
  without the next workspace's edge, a terminal over the centre, the Ask Bar, a window over one
  side strip, the greeter, a trusted screen, GNOME's default blue and another picture all fail,
  and both wallpaper variants and the wallpaper 8 off pass; for the Overview, the desktop, the
  greeter with or without its user list, the Overview of another picture, a terminal over it
  and a trusted screen all fail; a guest whose settings name Debian's background or no picture
  is refused.
- **The greeter's logo is ours** (`screens.greeter_logo_visible`, checked on `01-login`): the
  brand's dark wordmark, rendered here (`brand/svg.py`) at GDM's size, matches the screen's ink
  at some place within 6 pixels sideways and 20 up or down of (510, 700): GDM's logo moves with
  the greeter's content (692 and 706 measured). GDM's own defaults outrank the brand's override
  if they name another logo, so only the screen shows which one won. Controls: no logo, another
  logo of text, the wordmark 40 pixels sideways or too high and the desktop fail
  (`screens_test.py`); on the kept screenshots, Debian 13's and the earlier base's greeters fail
  and ours pass.
- **The serial console speaks the brand** (`walk.serial_brand_faults`, at each serial login): the
  issue line before the login prompt is the brand's `PRETTY_NAME` and names no base; the message
  of the day carries the brand's not-affiliated sentence and neither of Debian's own motd
  sentences; a systemd "Welcome to" banner names no base. The kernel's own log is not this
  check's. Controls (`screens_test.py`): Debian's issue line, Debian's message of the day (alone
  or beside ours), a banner naming the base, no attribution and no issue line fail; today's
  Debian image's kept consoles fail on all four counts.
- **The session starts in the Overview** on Shell 48: right after a login (the image walk's and the
  seats walk's logins, `wait_desktop(from_login=True)`), a screen the Overview detector recognises
  (the colour over the centre, a darkened side) is left with Esc, as a person would, and noted in
  `commands.log`. Anywhere else the Overview fails the wait.
- **Glyphs** are compared in the image's own interface font: GNOME 48's schema names Adwaita Sans,
  which Debian 13 lacks, and Debian's schema override sets Cantarell, shipped only as a variable
  font; `guest_ui_font` takes the override's family when the schema's has no file, and a variable
  font when the family has no Regular file (the earlier base found its Regular file as before).
  The greeter's name and the password screen's name then score 1.0 on the Debian screenshots.
- **The power-off dialog** of Shell 48 is shorter: the fourth of its four grey points moves from
  y 500, below it, to y 481, under its buttons; the colours, the other points and the button's
  column are the earlier base's (the dialog's grey is the same on 48 and 50).
- **The flush of the rate limiter through the login**: Debian's AppArmor has no profile for
  `who`; its enforced `tcpdump` profile audits a denial of every dot-file in the user's home, so
  the walk has `tcpdump` read one named by the ending's token and requires that denial in the
  export.
- **The kernel log is judged** with the scope `base:debian` too; no allow-list entry was added.

All rows of the walk pass on the Debian image (enabled, returning and AI-off boots), with the real
card approved through the attention screen and the live kiosk probe's `WAY-KIOSK PASS` for both
kiosks; the session unit peaked at 11 tasks of its 16 (the earlier base: 11 to 13).

Rules of the walks that accept more on both bases of the time since this unit, and why each is specific
enough: the fifth battery's foreign-kiosk race also reads systemd 257's `Failed to <start|stop>
way-prompt-kiosk.service: Interactive authentication required.` as a refusal (the verb and unit
named, the line anchored at its end; rc 0 stays OPEN, any other wording stays NOT RUN); the seats
walk also reads the exact line `Failed to start way-seats-restart@wayuser2.service: Interactive
authentication required.`, and still requires that the unit never started; `guest_ui_font` also
takes a schema override's family and a variable font when the schema's family has no Regular file
(the earlier base found its Regular file as before). Where the image names its interface font the
greeter's name, the password screen's name and GDM's password-change prompts are compared in that
font alone on the Debian image (`ui_text_score`: with the DejaVu Sans fallback at another size one
placeholder fitted another's place). Glyph checks that still allow the fallback, for a later unit:
the Ask Bar's caption and the terminal's title (on both bases of the time), the earlier base's greeter and
password-change prompts, and the seats walk's `Switch User…`; the trusted screens' checks compare
in DejaVu Sans, which is those screens' own face.
