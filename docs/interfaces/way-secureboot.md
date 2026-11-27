# UEFI and Secure Boot for the Way test image

This additive image variant uses the existing GPT disk, its EFI system partition
and project-signed unified kernel images (UKI) that the firmware starts itself.
Since owner decision 9 it carries no shim, no distributor-signed GRUB and no MOK
manager, and no distribution kernel ([way-image.md](way-image.md), "Kernel files,
what can boot them"; recovery: [../preview-recovery.md](../preview-recovery.md)). Its scripts are in `image/secureboot/`; its outside judges are in
`tests/way-secureboot/`. It makes no kernel source changes; its baseline was
`dc080d59b`, now an ancestor of `main`. The new kernel configuration fragment is
`image/secureboot/kernel.config`.

All firmware, signing and TPM operations target private files or virtual devices.
The host's firmware files are only copied. No host firmware variables, MOK list,
Secure Boot state or TPM are read or changed. Distribution tools are downloaded
as packages and unpacked under unit scratch; packages are installed only in the
builder VM. The existing instance runner bounds QEMU's memory, CPU and lifetime.

## Build and run

From the repository root, after preparing the desktop base documented in
[way-instance.md](way-instance.md):

```sh
mkdir -p local/tmp/way-secureboot-debian
export TMPDIR=$PWD/local/tmp/way-secureboot-debian
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=$PWD/linux
sh image/secureboot/build.sh   # prepares keys if needed; hands the build to image/secureboot/build-debian.sh
sh tests/way-secureboot/run.sh
WAY_SECUREBOOT_MODE=uefi sh tests/way-secureboot/run.sh
WAY_SECUREBOOT_MODE=bios sh tests/way-secureboot/run.sh
sh tests/way-secureboot/refusals.sh
sh tests/way-secureboot/regressions.sh
sh tests/way-image/run.sh
```

`prepare.sh` has short-lived test keys issued in a builder guest into `local/tmp/way-secureboot-debian/keys/`.
They persist for the corresponding test build, so rebuilding an image does not
silently change its trust anchors. To rotate them, remove that private scratch
directory and rebuild the kernel, modules, image and test fixtures together.
Never reuse these keys for a release. No private key enters any guest or image.

A scratch (`WL_SECUREBOOT_SCRATCH`) is written only by `prepare.sh`, holding
`<scratch>/keys.lock` exclusively, with every file moved into place. Everything
that signs or boots with the keys (`image/secureboot/build.sh`, the kernel build
script, the walk, the refusals and probes, `tests/way-auditquote/secureboot.sh`)
holds that lock shared for its whole run through `image/secureboot/keys.sh`,
which runs `prepare.sh` first, exclusively and only at most 85% disk, when a
required file is missing or `module.pem` is not the project key. A run holds one
scratch: a second one is refused. Lock order: the kernel output first, then the
keys, in every script; a run that holds keys and asks for an output is refused,
so a build holding the output and waiting for the keys cannot deadlock with it. The kernel carries the module key of its
scratch, so each scratch has its own kernel output: `local/build/kernel-secureboot-guest`
for the default one, `local/build/kernel-secureboot-<hash of the scratch path>-guest`
for any other (built in the Debian builder guest, the default builder). Its stamp includes the scratch's project certificate, module key
and signing fragment, so new keys rebuild and re-sign it.

The output is `local/build/way-secureboot-debian/way-test.qcow2`, with SHA-256, a staged
binary manifest and public key fingerprints alongside it. Installation uses the
unchanged `image/install.py` regular-file/blank-disk checks. Each boot makes a new
private OVMF variable file and software TPM state directory beside its serial log.
The emulator is an ordinary user process using private UNIX sockets; it is stopped
by its exact PID when that VM ends. Its copied executable avoids the host's
path-specific swtpm confinement without altering any host security settings.

The Secure Boot image is built by `image/secureboot/build-debian.sh` on the fresh-root builder
(`image/debian/builder.sh`), with its own `WL_IMAGE_SCRATCH` and `WL_IMAGE_OUT` so that it does
not overwrite the standard image's work. Everything of the boot chain is made in the builder
guest with Debian's tools from the pinned snapshot (`image/secureboot/debian-loader.sh`): the
kernel and systemd-boot signed, the UKI assembled by ukify with Debian's stub and signed, and the
firmware files made from Debian's OVMF. Nothing is signed on this machine: the guest makes the
disk final, and the host only copies bytes, converts the container and checks that each signed
file on the disk is the one the guest signed (`image/secureboot/guest-signed.py`). No host disk
is mounted or passed to an installer. (The earlier base's builder, which signed the ESP files
outside the guest, left the tree with that base.)

## Boot chain and enforcement

1. A copied Secure Boot capable OVMF code image runs with SMM and a private
   variable store. The store holds distinct ephemeral project PK and KEK
   certificates and a project signing certificate in `db`. It does not enroll
   Microsoft certificates. Offline variable-file provisioning was chosen over
   MOK interaction because it is reproducible, requires no unattended enrollment
   bypass in shim, and cannot target the host's variable store.
2. The variable store names two boot entries, `\EFI\Linux\way.efi` (current) and
   `\EFI\Linux\way-previous.efi` (previous), in that order
   (`image/secureboot/boot-entries.sh`). OVMF loads the first and authenticates it
   against `db`; when it cannot (a damaged or altered UKI) it says so and tries the
   previous one. As the preview stack's guest runs showed (2026-11-19):
   `BdsDxe: failed to load Boot0000 "file way.efi" from \EFI\Linux\way.efi: Access Denied -- rejected probably by Secure Boot`, then `BdsDxe: starting Boot0001 "file way-previous.efi" from
   \EFI\Linux\way-previous.efi`; no test matches the entry number, and the tests' patterns are
   kept in one place (`tests/way-secureboot/firmware.py`). Only this
   project's certificate is in `db`, so nothing the distributor signed can start:
   until decision 9 the image booted the distributor's shim (re-signed, still
   embedding the distributor's vendor certificate) and its signed GRUB, which also
   accepted a distributor-signed kernel. A store without the entries starts the
   removable path `EFI/BOOT/BOOTX64.EFI`: systemd-boot, the distributor's build
   signed by this project, whose `loader.conf` defaults to `way.efi` and disables
   auto-detected entries; it asks the firmware to load and verify the UKI.
3. Each UKI contains the systemd EFI stub, project kernel, initramfs, command line
   and OS metadata. Changing an authenticated section invalidates its PE signature.
   The signed stub uses the embedded command line under Secure Boot. The separate
   kernel file is also project-signed. The first preview's previous slot holds the
   same UKI. The BIOS menu (GRUB, our kernel only) retains the ordinary
   kernel/initrd path, which has no firmware authentication guarantee.
4. The kernel embeds the project module certificate and enforces
   `CONFIG_MODULE_SIG_FORCE=y`. Every module in `modules.order` is explicitly
   signed before the existing instance packer copies it. The product omits sample
   modules as before. A signature from an unrelated key grants no module authority.
5. `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y` and
   `CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y` activate integrity lockdown before
   the regular LSM initialization. This upstream kernel does not automatically
   enable lockdown merely from UEFI Secure Boot. A compiled-in policy avoids a
   custom EFI/LSM patch and a mutable command-line dependency. Consequently this
   image kernel is also locked down on BIOS and with Secure Boot disabled.

Unsigned external initrds and command-line changes cannot change the
authenticated UKI's contents. This is not a claim that every alternate boot path
is forbidden: the firmware owner can authorize other code, any UKI signed with the
project key and not revoked starts (no project anti-rollback policy is
implemented), and systemd-boot's `loader.conf`, the BIOS GRUB configuration and the
root filesystem are not authenticated.

## Model trust and audit

Boot/module signing and the model store have separate trust domains. Enrollment
in firmware `db` does not provision `.way-store` or `.fs-verity`. A trusted early
administrator still provisions the model certificates and seals `.way-store` as
described in [way-store.md](way-store.md). Lockdown does not prevent that keyring
operation. Once sealed, even root cannot add another model signer to that ring.
The normal image does not provision a production model signer. The diagnostic
fixture tests actual provision/seal, good/wrong/unsigned/altered model handling,
shared pages, engine integration and reclaim under this signed kernel.

The secure variant replaces the image's in-guest TPM proxy with a virtual TPM
visible to OVMF, GRUB, the EFI stub and the kernel from boot. The Way audit chain
continues using SHA-256 PCR 13. Boot measurements and runtime audit must have
distinct PCRs: the refusal judge checks that the boot event log does not extend
13, then the existing verifier checks the audit chain against its live value,
including the zero initial base. The existing image walk verifies persisted
journals across two boots with fresh virtual TPM state.

Measured boot records which components ran; Secure Boot decides whether a
component is authorized to run. The test reads SHA-256 PCRs directly through the
guest TPM and independently replays the firmware event log outside the guest.
It checks firmware/loader/Secure Boot policy measurements and the UKI measurement
against the actual PCR values. These measurements do not themselves prove that
the root filesystem or model trust provisioning is safe. A remote verifier still
needs a nonce-bound signed TPM quote, an enrolled attestation key, expected
measurements and event logs; this unit supplies none of those protocols.

The boot event log observed before decision 9 used PCR 0 for firmware, 4 for EFI
applications, 7 for Secure Boot policy/authorities, 8 for GRUB commands, 9 for files
GRUB and the EFI kernel stub read, 11 for UKI section names and contents, and 14 for
shim's MOK variables. With the firmware starting the UKI (or this project's
systemd-boot, then the UKI) and no shim or GRUB, PCRs 8 and 14 are expected to get no
boot-chain events and PCR 9 only the stub's; this is expected, not yet seen in a guest.
PCR 12 remains zero in the diagnostic boot (no external command-line override). PCR 13
has no boot-chain events and holds the Way audit extensions. The judge
(`tools/release/eventlog.py`) reproduces PCRs 0, 2, 4, 7, 8, 9, 11 and 12 from the
firmware event log, requires the signed UKI's image measurement in PCR 4 and its
sections in PCR 11, and refuses a PCR 4 image event naming the distributor's loaders
(`shimx64.efi`, `grubx64.efi`, `mmx64.efi`, `fbx64.efi`). That refusal is by name only:
an EFI program under another name that the firmware started before the UKI (which,
under Secure Boot, only a file signed with this project's key or authorised in `db`
can be) is replayed like any measurement and not refused. The trust model is the one
above: any project-signed file the firmware will load runs; the replay shows what ran,
it does not decide what may. The existing audit verifier separately verifies PCR 13.

## Keys for a release

Keep the platform-owner PK private key offline, preferably in an offline hardware
token with separately held recovery material. Use a distinct offline KEK for
authenticated updates to `db`/`dbx`; daily builds never receive either key.
Separate boot-signing, module-signing and model-signing certificates for releases.
The ephemeral test key combines boot/module roles only to keep tests reproducible.

Review hashes and provenance on the build system, transfer the unsigned artifacts
to an offline signer or tightly controlled signing service, return signatures and
public certificates, then verify them before publishing. Distribute only public
enrollment material. Rotate by first enrolling the new certificate and deploying
artifacts signed by it, testing recovery, then revoking the old certificate or
vulnerable hashes through an authenticated update. Define minimum versions,
shim SBAT/vendor revocations and recovery media before release. The test variable
template is initialized from blank firmware, not a maintained production dbx.

## Test boundary and remaining limits

The walk uses actual serial password login, QMP keyboard/pointer input and guest
screenshots. It imports the existing image walk's assertions, with only the VM
boot wrapper and readiness handling changed. It waits for the visible armed
consent button and verifies durable setup choices after login, because rendering
can be delayed under load and a getty reset can truncate the wizard's last line.

The shared installer adds the kiosk isolation test unit only to the root
filesystem of the walk's private installed disk. Its two files and enablement
link are outside the EFI system partition and the separate boot partition.
The installer verifies those two partitions are byte-for-byte unchanged (a
SHA-256 of each, before and after): that check covers the signed loader and both
UKIs (including kernel, initramfs and command line), and so the boot measurements
made of them. The signed modules live on the root filesystem, which the check
does not cover; they are unchanged by construction, since the installer only adds
the probe's two files and one link there (and, for the shutdown flush unit, its
script, unit, token and one link, under the same partition check). Firmware
variables are not on the disk and are not touched. The secure, UEFI and BIOS enabled walks each require live isolation
results for both kiosks. Their returning and AI-off boots do not repeat those
live assertions. With `WL_KERNEL_PRIORITY_LOG=1`, each finished boot also saves
its journal's kernel priority 0–4 records beside the serial log, and prints
them in the outside walk log; they are copied from the one journal export the
judge reads, not asked for again, and the judge's verdict on them is the one that
counts. The enrolment and quote tests still run on their own disks.

### Shutdown status (a diagnosis, off by default)

The installed image boots with `quiet`, so systemd shows only errors on its console, and a
walk's journal, read from the disk after the power-off, ends where the journal last reached
the disk: a shutdown that never ends names none of its units. `WL_WALK_SHUTDOWN_STATUS=1`
(for `tests/way-secureboot/run.sh`, and for every walk that installs through
`tests/way-image/walk.py`'s `install()`: the image and agentic walks too) adds one more
test-only file to each private installed disk, through the same installer as the shutdown
flush unit and under the same partition check: the systemd manager drop-in
`tests/way-image/shutdown-status.conf`, written root-owned and 0644 as
`/etc/systemd/system.conf.d/way-walk-shutdown-status.conf` (its folder is made, root-owned,
0755, only when the root has none) and read back byte for byte. It sets `ShowStatus=yes`
and `StatusUnitFormat=combined`, so the serial console shows each unit the boot starts and
the shutdown stops, by name, and the job a shutdown still waits on after 5 s. `LogLevel`
and `LogTarget` stay systemd's defaults on purpose: the walk reads systemd's own records from
the journal (the start counts of `way-w1-harmless`), which `LogTarget=console` would take
out of it. When a power-off does not end, the walk also prints the console's last 40 lines
in its log (`<boot>: shutdown status: ...`).

What does not change: the power-off limit (60 s), every check, every verdict and the failure
line (a line of systemd's that names the flush unit is quoted in it, as with any console);
the medium, which is only read; and the image builds, which never read the drop-in (no file
outside `tests/` and `docs/` names it, `tests/way-image/walk_checks_test.py`). With the switch
unset, empty or `0` the private disk gets exactly the debugfs steps it got before the switch
existed (the same test, against a fixed list), and any other value is refused before the disk
is touched. Status lines start with `[` or spaces and carry no kernel time stamp, so the
console judge's failure markers and kernel lines, and the brand check before the first login,
read them as program text; the switch accepts no other console lines.

### Hang probe (a diagnosis, off by default)

`WL_WALK_HANG_PROBE=1` (same values, same walks, same installer and partition check as the
shutdown status; the two can be on together) makes a power-off that did not end say where the
guest is stuck. The product kernel allows no SysRq function from the keyboard or the serial
line (`kernel/configs/way-hardening.config`, `CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE=0x0`), so the
switch first adds the test-only sysctl drop-in `tests/way-image/hang-probe.conf` to each private
installed disk, as `/etc/sysctl.d/zz-way-walk-hang-probe.conf` (last in sysctl.d's order;
root-owned, 0644, its folder made only when the root has none, read back byte for byte). It sets
`kernel.sysrq = 10`: the mask's bits 0x2 (the console's log level) and 0x8 (the task, CPU and
memory dumps), and nothing that kills, syncs, remounts, reboots or powers off. After the serial
login the walk prints the value the guest runs with (`walk: hang probe: kernel.sysrq is 10`).

Only when the walk's existing 60 s wait for a power-off runs out (`poweroff()`, `desktop_poweroff()`,
through `power_pending()`), and after the failure line's detail is taken, the walk presses
Alt+SysRq on the guest's keyboard through QMP with 8 (console log level 8: `quiet` leaves it at
4, and the dumps print at priority 6), then w (blocked tasks), l (every CPU's backtrace) and t
(every task), waiting after each until the console has been still for 2 s (30 s at most). It
keeps the console from the power-off request on as `hang-probe.log` beside `serial.log` (which
keeps the whole console), prints what it sent, and fails with the same line as without the
switch. A key QMP refuses ends the probe and changes nothing else. A power-off that ends sends
no key. It is opt-in rather than always on because the drop-in changes the guest's SysRq mask
from the product's: a walk without the switch keeps judging the product's setting.

It also waits briefly for the required restart/refusal journal record: completion
of a systemd job can precede journald draining that unit's stdout.
No test service or diagnostic payload is installed in the
product image. A separate signed test UKI carries the module and full store tests;
it uses the same normal kernel, with no Way test configuration switches.
Negative boot tests mutate the product UKI's kernel, initramfs or command line,
or replace it with an unsigned/wrong-key UKI, in both UKI slots (the firmware
would otherwise fall back to the intact previous one). They require an explicit
firmware refusal of the boot entries or of the loader's load request, not just a
timeout or absence of a login prompt. The fallback itself is tested by
`tests/way-recovery/run.sh uki`.

This is a test image. Secure Boot authenticates the selected boot code and the
kernel enforces module trust and lockdown. It does not authenticate the mutable
root filesystem, the administrator's pre-seal model policy, user-space services,
GNOME UI, provider configuration, journal storage or every action those services
take. It does not provide encryption, remote attestation, rollback protection,
physical-device acceptance or an update system; recovering the VM is a procedure
run from outside it ([../preview-recovery.md](../preview-recovery.md)). Its kernel
carries the secure-attention chord (the `secureboot` variant in `kernel/variants.conf`
includes `kernel/configs/way-sak.config`), on the virtio keyboard only
([way-sak.md](way-sak.md)). The virtual machine owner can rewrite its firmware and
TPM state; the software TPM is evidence for these tests, not an anchor against that
owner.

Still stand-ins: the keys, which are test keys made for the run; the software TPM;
and one seat (concurrent seats do not exist, [way-seats.md](way-seats.md)). No longer stand-ins: the image is staged by
`image/build.sh` as the product, with no mock provider (`image/guest-build.sh` builds
the AI programs with `TEST_MOCK=0` in the builder guest and `image/product_ai_check.py` refuses a test
double); it carries the project's proposed brand instead of the distribution's,
checked when it is built (`image/brand-check.py`, run by `image/secureboot/build-debian.sh`);
and the audit collector follows an anchored checkpoint with a TPM-signed quote
(a quote that fails leaves the checkpoint unquoted; [way-auditlog.md](way-auditlog.md),
"Signed quotes"). `image/secureboot/build.sh`
refuses a base other than Debian, the earlier one by name. Kernel debug/configuration data can contain build
paths; the path check in [way-reprobuild.md](way-reprobuild.md) is required
before publication. No hardware or host
Secure Boot enrollment is authorized by these scripts or tests.

## Verified result, 2026-11-14

The final standalone image passed the complete enabled, returning and disabled
walk in all three modes: Secure Boot **86.2 s**, UEFI without Secure Boot
**91.5 s**, and BIOS **80.7 s**. Each checked the real desktop, consent/restart,
persisted choices and TPM-backed audit history. All 16 built modules are signed;
the diagnostic guest loaded the project-signed sample and refused both unsigned
and unrelated-key copies with `EKEYREJECTED` (129).

GRUB explicitly refused all five negative images: altered kernel, altered
initramfs, altered command line, unsigned UKI and wrong-key UKI. The full store
suite passed under Secure Boot, including 2,000 golden cases with no mismatch
and four mappings sharing 4 MiB of physical model pages. The boot event-log
replay matched the checked PCRs; the audit verifier reported VERIFIED, complete
history and a zero initial PCR 13 base.

Required existing suites on this kernel passed: LSM 19/19, audit notpm 16/16
(correctly UNANCHORED), and consent 8/8. The unchanged default
`tests/way-image/run.sh` also passed its complete BIOS walk in 75.7 s.

The final image SHA-256, evidence directories, exact verdicts and resolved
development failures are recorded in
[`tests/way-secureboot/evidence/20261114.json`](../../tests/way-secureboot/evidence/20261114.json);
the signed guest's concise results are in
[`20261114.log`](../../tests/way-secureboot/evidence/20261114.log).
All final checks passed. The limits above are deployment work, not skipped tests.

## Intermittent walk failures, 2026-11-17

At two guest CPUs (`WL_VM_CPUS=2`), 4 of 21 bios and uefi walks of the wave-11
image failed. Two product races caused all four. Neither was a fault of the walk
or of the kernel.

- "approval withdrawn" about a second after "Approved." (1 walk). The image's
  session loop could end the consent session on a reading of the seat taken
  before the prompt's `leave` stopped its kiosk. The plane then withdrew the
  approved card before the requester claimed it. The fix and its argument are
  in [way-image.md](way-image.md).
- `ai` answering "answer route unavailable ... errno=2", or a boot reported
  `degraded` (3 walks). `way-ask.service` could start before the broker had
  made `/run/way-ask` and fail with `226/NAMESPACE` (see
  [way-ask.md](way-ask.md)).

Neither race could make a card count as approved without an approval. The first
lost a real approval; the second only stopped answers.

The Secure Boot image was rebuilt with both fixes and with way-session's
nominate-first start (outer `041b2d0`, kernel `94344112b`, image SHA-256
`6ba214472b6d…`). It then passed thirty walks at two guest CPUs, fifteen in
`bios` and fifteen in `uefi` mode, one at a time under the heavy-lane lock. Every
walk passed its enabled, returning and AI-off boots. The audit check reported
VERIFIED on every enabled and returning boot. Every approval was claimed within
one consent session, and the plane refused no early prompt poll. Both answer
units were active with no restart on all 90 boots. Each walk took 97–128
seconds, not counting waits for the lane.

The thirty passes are evidence, not proof. At the old combined rate, thirty
passes in a row had a chance of about 0.2%; for the answer race alone, about 1%.
For the session race alone, at 1 in 21, the chance was about 23%. That race is
shown fixed by the deterministic host test `tests/way-image/session-loop.sh`,
which fails on the old loop. `secure` mode was not repeated for this change.
